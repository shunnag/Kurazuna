import Foundation
import ISCSICore
import Network
import Testing

@testable import ISCSIFSBridge
@testable import ISCSINetwork

// tgt applied a WRITE accepted on a lost connection after a newer WRITE and SYNCHRONIZE CACHE
// on the reinstated session. These tests cover the ordering barrier that recovery now sends
// before anything else, on 512-byte and 4096-byte LUNs of the Disk.img route alike, the logins
// around it, and how long both wait.

/// Both sector sizes of the Disk.img route.
private let blockSizes: [UInt32] = [512, 4096]

/// A logical unit of 512 KiB with sectors of `blockSize` bytes.
private func recoveryBacking(blockSize: UInt32) -> RecoveryBacking {
    let backing = RecoveryBacking()
    backing.change {
        $0.blockSize = blockSize
        $0.lastBlock = UInt64(524_288 / blockSize - 1)
    }
    return backing
}

/// One sector of `byte`.
private func sector(_ byte: UInt8, _ blockSize: UInt32) -> Data {
    Data(repeating: byte, count: Int(blockSize))
}

private func count(_ opcode: UInt8, in opcodes: some Sequence<UInt8>) -> Int {
    opcodes.filter { $0 == opcode }.count
}

private final class Outcome<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var result: Result<Value, any Error>?
    var value: Result<Value, any Error>? { lock.withLock { result } }
    func finish(_ value: Result<Value, any Error>) { lock.withLock { result = value } }
}

/// Polls a condition, failing after `limit` of real time instead of hanging the run.
private func waitUntil(
    _ description: String, within limit: Duration = .seconds(2),
    _ condition: @Sendable () async -> Bool
) async throws {
    let deadline = ContinuousClock.now.advanced(by: limit)
    while !(await condition()) {
        guard ContinuousClock.now < deadline else {
            Issue.record("Timed out waiting for \(description)")
            throw ProtocolError.timedOut
        }
        try await Task.sleep(for: .milliseconds(1))
    }
}

/// The task's outcome, failing after `limit` of real time instead of hanging the run.
private func finished<Value: Sendable>(
    _ task: Task<Value, any Error>, _ description: String = "the operation",
    within limit: Duration = .seconds(2)
) async throws -> Result<Value, any Error> {
    let outcome = Outcome<Value>()
    Task { outcome.finish(await task.result) }
    try await waitUntil(description, within: limit) { outcome.value != nil }
    return try #require(outcome.value)
}

private func failure<Value>(_ result: Result<Value, any Error>) -> (any Error)? {
    if case .failure(let error) = result { return error }
    return nil
}

private func waitForRecoveryToStop(_ f: RecoveryFixture) async throws {
    let recovering = f.recovering
    try await recoveryPhase("recovery to stop") { await !recovering.isRecoveryTaskRunning }
}

/// The disk stays stopped: no further login however long it waits, later I/O fails at once.
private func expectStopped(
    _ f: RecoveryFixture, _ expected: SessionRecoveryError, loginAttempts: Int = 1
) async throws {
    #expect(await f.disk.connectionState() == .interrupted)
    try await waitForRecoveryToStop(f)
    let connections = f.backing.connections.count
    f.time.advance(by: .seconds(600))
    #expect(f.backing.connections.count == connections)
    #expect(await f.recovering.loginAttempts == loginAttempts)
    let read = Task { try await f.disk.read(offset: 0, length: 512) }
    #expect(
        failure(try await finished(read, "a latched read")) as? SessionRecoveryError == expected)
}

/// The queries that revalidate the logical unit after a login, with their statuses. The
/// fixture rejects the block limits page.
private let revalidation = [
    "0x12", "0x12 -> 0x0", "0x9E", "0x9E -> 0x0", "0x5A", "0x5A -> 0x0", "0x12", "0x12 -> 0x0",
    "0x12", "0x12 -> 0x2",
]

private func session(on backing: RecoveryBacking) async throws -> ISCSISession {
    let connection = backing.makeConnection()
    try await connection.connect()
    let session = try ISCSISession(
        transport: connection, configuration: configuration(normal: true))
    try await session.login()
    return session
}

/// The fixture alone, through raw sessions: a write the logical unit still holds from a lost
/// connection lands after a newer write and flush on the next session, unless an ORDERED
/// command is sent first and answered before the newer write.
@Test(.goldenTrace, arguments: blockSizes, [false, true])
func aLostWriteOvertakesANewerOneUnlessAnOrderedCommandWaitsForIt(
    _ blockSize: UInt32, ordered: Bool
) async throws {
    let backing = recoveryBacking(blockSize: blockSize)
    let lun = try LogicalUnit(0)
    let stale = sector(0x0D, blockSize)
    let newer = sector(0x4E, blockSize)
    let block = Int(blockSize)
    let write = try SCSICommand.write10(lba: 2, blocks: 1, blockSize: blockSize)
    let old = try await session(on: backing)
    backing.arm(.queue(dropping: true), on: 0x2A, phase: .dataOut)
    await #expect(throws: (any Error).self) {
        try await old.execute(write, lun: lun, output: stale)
    }
    #expect(backing.queuedWriteCount == 1)
    let new = try await session(on: backing)
    if ordered {
        let barrier = Task {
            try await new.executeCommand(
                .synchronizeCache10(), lun: lun, output: Data(), inspection: nil,
                attribute: .ordered)
        }
        try await recoveryPhase("the ORDERED command to wait") { backing.parkedCount == 1 }
        backing.completeQueuedWrites()
        _ = try await finished(barrier).get()
    }
    _ = try await new.execute(write, lun: lun, output: newer)
    _ = try await new.execute(.synchronizeCache10(), lun: lun)
    #expect(backing.stableMedia[(2 * block)..<(3 * block)] == newer)
    // The backing store finishes whatever it still holds, after the newer write.
    backing.completeQueuedWrites()
    backing.synchronize()
    #expect(backing.stableMedia[(2 * block)..<(3 * block)] == (ordered ? newer : stale))
    #expect(backing.wire(on: 1).contains("0x35 ORDERED") == ordered)
    await new.close()
}

/// The acceptance trace: a LUN whose WRITE was lost with its connection logs in again,
/// revalidates, sends the ORDERED barrier and nothing else until it is answered, and only then
/// sends the WRITE again. A newer write to the same block is what remains. On a 4096-byte LUN
/// this volume has no guard; the guarded one is in TrueFourKnWriteAdmissionTests.
@Test(.goldenTrace, arguments: blockSizes)
func aLostWriteIsSentAgainOnlyAfterTheBarrierFindsTheLogicalUnitIdle(_ blockSize: UInt32)
    async throws
{
    let f = try await RecoveryFixture(backing: recoveryBacking(blockSize: blockSize))
    let volume = LUNImageVolume(disk: f.disk, identifier: UUID())
    let first = sector(0x0D, blockSize)
    let newer = sector(0x4E, blockSize)
    let offset = 2 * Int(blockSize)
    f.backing.arm(.queue(dropping: true), on: 0x2A, phase: .dataOut)
    let write = Task {
        try await volume.write(contents: first, to: volume.imageItem, at: off_t(offset))
    }
    try await f.waitForBlockedCommands()
    #expect(f.backing.queuedWriteCount == 1)
    try await f.releaseNextAttempt()
    let backing = f.backing
    try await recoveryPhase("the barrier to wait for the lost write") { backing.parkedCount == 1 }
    // Nothing follows the barrier until its status, and the write still waits.
    #expect(f.backing.wire(on: 1) == ["login"] + revalidation + ["0x35 ORDERED"])
    #expect(await f.recovering.waitingCount == 1)
    #expect(await f.recovering.epoch == 0)
    #expect(await f.disk.connectionState() == .reconnecting)
    f.backing.completeQueuedWrites()
    #expect(try await finished(write).get() == Int(blockSize))
    #expect(await f.recovering.epoch == 1)
    // The resent WRITE and its flush, then the whole callback once more within the new epoch:
    // the barrier's GOOD is not counted as a flush of anything.
    #expect(
        f.backing.wire(on: 1)
            == ["login"] + revalidation + [
                "0x35 ORDERED", "0x35 -> 0x0", "0x2A", "0x2A -> 0x0", "0x35", "0x35 -> 0x0",
                "0x2A", "0x2A -> 0x0", "0x35", "0x35 -> 0x0",
            ])
    // The old connection was reset before the new one logged in.
    let wire = f.backing.wire
    let reset = try #require(wire.firstIndex(of: .reset(0)))
    let login = try #require(wire.firstIndex(of: .login(1)))
    #expect(reset < login)
    #expect(
        try await volume.write(contents: newer, to: volume.imageItem, at: off_t(offset))
            == Int(blockSize))
    #expect(f.backing.queuedWriteCount == 0)
    #expect(f.backing.read(offset: offset, count: Int(blockSize)) == newer)
    #expect(f.backing.stableMedia[offset..<(offset + Int(blockSize))] == newer)
    #expect(f.disk.coverage.isClean)
    await volume.shutdown()
}

/// The same barrier after a SYNCHRONIZE CACHE lost its answer, then the flush is sent again.
@Test(.goldenTrace, arguments: blockSizes)
func aLostFlushIsOrderedByTheBarrierBeforeItIsSentAgain(_ blockSize: UInt32) async throws {
    let f = try await RecoveryFixture(backing: recoveryBacking(blockSize: blockSize))
    try await f.disk.write(offset: 0, data: sector(0x5A, blockSize))
    f.backing.arm(.drop, on: 0x35)
    let flush = Task { try await f.disk.synchronize() }
    try await f.waitForBlockedCommands()
    try await f.releaseNextAttempt()
    try await finished(flush).get()
    #expect(
        f.backing.wire(on: 1)
            == ["login"] + revalidation + ["0x35 ORDERED", "0x35 -> 0x0", "0x35", "0x35 -> 0x0"])
    await f.disk.close()
}

/// The barrier's status, other than a unit attention, stops the disk: the logical unit may
/// still apply the lost write. Nothing more reaches the new session.
@Test(
    .goldenTrace,
    arguments: [
        RecoveryBacking.Fault.status(2, key: 5, asc: 0x20), .status(2, key: 3, asc: 0x0C),
        .status(2, key: 2, asc: 4), .status(8), .status(0x28), .status(0x18), .deferred,
    ], blockSizes)
func anyOtherAnswerToTheBarrierStopsTheDisk(
    _ answer: RecoveryBacking.Fault, _ blockSize: UInt32
) async throws {
    let f = try await RecoveryFixture(backing: recoveryBacking(blockSize: blockSize))
    f.backing.arm(.drop, on: 0x2A, phase: .dataOut)
    f.backing.arm(answer, on: 0x35)
    let write = Task { try await f.disk.write(offset: 0, data: sector(0xA5, blockSize)) }
    try await f.waitForBlockedCommands()
    try await f.releaseNextAttempt()
    #expect(failure(try await finished(write)) as? SessionRecoveryError == .unsettledMutation)
    // The session given up may also be reset.
    let sent = f.backing.wire(on: 1).filter { !$0.contains("->") && $0 != "reset" }
    #expect(sent == ["login", "0x12", "0x9E", "0x5A", "0x12", "0x12", "0x35 ORDERED"])
    #expect(count(0x2A, in: f.opcodes) == 1)
    #expect(await f.recovering.epoch == 0)
    try await expectStopped(f, .unsettledMutation)
}

private enum Attentions: String, CaseIterable {
    /// A reset: the device is revalidated, then the barrier is sent again.
    case reset
    /// Commands cleared by another initiator: the barrier is sent again at once.
    case cleared
    /// More attentions than the barrier is sent for.
    case endless

    var codes: [UInt8] {
        switch self {
        case .reset: [0x29]
        case .cleared: [0x2F]
        case .endless: [0x2F, 0x2F, 0x2F]
        }
    }
}

@Test(.goldenTrace, arguments: Attentions.allCases, blockSizes)
private func unitAttentionsToTheBarrierAreAbsorbedAFewTimes(
    _ attentions: Attentions, _ blockSize: UInt32
) async throws {
    let f = try await RecoveryFixture(backing: recoveryBacking(blockSize: blockSize))
    f.backing.arm(.drop, on: 0x2A, phase: .dataOut)
    f.backing.arm(.attentions(attentions.codes, losingCache: false), on: 0x35)
    let payload = sector(0xA5, blockSize)
    let write = Task { try await f.disk.write(offset: 0, data: payload) }
    try await f.waitForBlockedCommands()
    try await f.releaseNextAttempt()
    let refused = ["0x35 ORDERED", "0x35 -> 0x2"]
    switch attentions {
    case .reset, .cleared:
        try await finished(write).get()
        let again = attentions == .reset ? revalidation : []
        #expect(
            f.backing.wire(on: 1)
                == ["login"] + revalidation + refused + again + [
                    "0x35 ORDERED", "0x35 -> 0x0", "0x2A", "0x2A -> 0x0",
                ])
        #expect(f.backing.read(offset: 0, count: Int(blockSize)) == payload)
        #expect(await f.disk.connectionState() == .connected)
        await f.disk.close()
    case .endless:
        #expect(failure(try await finished(write)) as? SessionRecoveryError == .unsettledMutation)
        #expect(
            f.backing.wire(on: 1).filter { $0 != "reset" }
                == ["login"] + revalidation + refused + refused + refused)
        try await expectStopped(f, .unsettledMutation)
    }
}

/// The barrier waits for its status until the recovery window ends, past the session's
/// 30-second command deadline, then stops the disk. Both clocks run on the fixture.
@Test(.goldenTrace, arguments: blockSizes)
func aBarrierUnansweredUntilTheWindowEndsStopsTheDisk(_ blockSize: UInt32) async throws {
    let f = try await RecoveryFixture(
        laterSessionTime: ManualSessionTime(), backing: recoveryBacking(blockSize: blockSize))
    f.backing.arm(.queue(dropping: true), on: 0x2A, phase: .dataOut)
    let write = Task { try await f.disk.write(offset: 0, data: sector(0xA5, blockSize)) }
    try await f.waitForBlockedCommands()
    try await f.releaseNextAttempt()
    let backing = f.backing
    try await recoveryPhase("the barrier to wait") { backing.parkedCount == 1 }
    let window = SessionRecovery.defaultRecoveryWindow
    #expect(f.time.hasSleeper(until: window))
    f.advance(by: window - .milliseconds(1) - f.time.now)
    // The session still answers: a deadline that had passed would have ended it.
    let connection = try #require(f.backing.connections.last)
    try await connection.ping()
    try await recoveryPhase("the answer to the target's ping") { await connection.pingReplies == 1 }
    #expect(await f.recovering.health() == .reconnecting)
    f.advance(by: .milliseconds(1))
    #expect(failure(try await finished(write)) as? SessionRecoveryError == .unsettledMutation)
    // The session given up may also be reset.
    let sent = f.backing.wire(on: 1).filter { $0 != "reset" }
    #expect(sent == ["login"] + revalidation + ["0x35 ORDERED"])
    // A barrier answered after the stop releases nothing.
    f.backing.completeQueuedWrites()
    try await expectStopped(f, .unsettledMutation)
    #expect(count(0x2A, in: f.opcodes) == 1)
}

@Test(.goldenTrace, arguments: blockSizes)
func aConnectionLostDuringTheBarrierStopsTheDiskWithoutLoggingInAgain(_ blockSize: UInt32)
    async throws
{
    let f = try await RecoveryFixture(backing: recoveryBacking(blockSize: blockSize))
    f.backing.arm(.drop, on: 0x2A, phase: .dataOut)
    f.backing.arm(.drop, on: 0x35)
    let write = Task { try await f.disk.write(offset: 0, data: sector(0xA5, blockSize)) }
    try await f.waitForBlockedCommands()
    try await f.releaseNextAttempt()
    #expect(failure(try await finished(write)) as? SessionRecoveryError == .unsettledMutation)
    let sent = f.backing.wire(on: 1).filter { $0 != "reset" }
    #expect(sent == ["login"] + revalidation + ["0x35 ORDERED"])
    try await expectStopped(f, .unsettledMutation)
    #expect(f.backing.connections.count == 2)
}

/// A manual session clock that, once armed, holds each sleep cancelled meanwhile until
/// `release()`. A command's exchange waits for its cancelled deadline sleep before its last
/// deadline check, so this holds a command that already has its status before it returns it.
private final class HoldingSessionTime: @unchecked Sendable {
    private let manual = ManualSessionTime()
    private let lock = NSLock()
    private var armed = false
    private var held: [CheckedContinuation<Void, Never>] = []

    var source: SessionClock {
        SessionClock(now: { self.manual.now }, sleep: { try await self.sleep(until: $0) })
    }
    var heldCount: Int { lock.withLock { held.count } }

    func arm() { lock.withLock { armed = true } }

    /// Ends the held sleeps, and holds no more.
    func release() {
        let waiting: [CheckedContinuation<Void, Never>] = lock.withLock {
            armed = false
            defer { held.removeAll() }
            return held
        }
        for continuation in waiting { continuation.resume() }
    }

    private func sleep(until deadline: ContinuousClock.Instant) async throws {
        do {
            try await manual.source.sleep(until: deadline)
        } catch is CancellationError {
            await withCheckedContinuation { continuation in
                let holds = lock.withLock {
                    if armed { held.append(continuation) }
                    return armed
                }
                if !holds { continuation.resume() }
            }
            throw CancellationError()
        }
    }
}

private final class SessionBox: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: ISCSISession?
    var session: ISCSISession? { lock.withLock { stored } }
    func keep(_ session: ISCSISession) { lock.withLock { stored = session } }
}

/// The barrier answers GOOD, and the session stops being ready before it is adopted: here the
/// target asks to log out right after the barrier's status. The re-check after the barrier
/// stops the disk instead of publishing the closing session and releasing the write on it.
/// The barrier's exchange is held once it has its GOOD (see `HoldingSessionTime`), so the
/// target's request is handled before the barrier returns; the Logout Response is withheld,
/// so the session stays closing, with no failure that would fail the barrier itself.
@Test(.goldenTrace, arguments: blockSizes)
func aSessionThatStopsBeingReadyAfterTheBarriersGoodIsNotAdopted(_ blockSize: UInt32)
    async throws
{
    let backing = recoveryBacking(blockSize: blockSize)
    let time = HoldingSessionTime()
    let pending = SessionBox()
    let login = try configuration(normal: true)
    let address = TargetAddress(portal: try Portal("recovery.local"))
    let f = try await RecoveryFixture(
        backing: backing,
        connect: { timeout in
            let session = try await SessionConnector.connect(
                addresses: [address], configuration: login, timeout: timeout,
                clock: time.source, factory: { _, _ in backing.makeConnection() }
            ).session
            pending.keep(session)
            return session
        })
    backing.arm(.queue(dropping: true), on: 0x2A, phase: .dataOut)
    let write = Task { try await f.disk.write(offset: 0, data: sector(0xA5, blockSize)) }
    try await f.waitForBlockedCommands()
    try await f.releaseNextAttempt()
    try await recoveryPhase("the barrier to wait") { backing.parkedCount == 1 }
    let connection = try #require(backing.connections.last)
    let session = try #require(pending.session)
    await connection.pauseResponses(matching: 0x26)
    time.arm()
    backing.completeQueuedWrites()
    try await recoveryPhase("the barrier's GOOD to be held") { time.heldCount == 1 }
    try await connection.sendAsyncEvent(1)
    try await recoveryPhase("the session to close") { await session.state == .closing }
    #expect(await f.recovering.epoch == 0)
    time.release()
    #expect(failure(try await finished(write)) as? SessionRecoveryError == .unsettledMutation)
    #expect(
        backing.wire(on: 1).filter { $0 != "reset" }
            == ["login"] + revalidation + ["0x35 ORDERED", "0x35 -> 0x0"])
    #expect(count(0x2A, in: f.opcodes) == 1)
    #expect(await f.recovering.epoch == 0)
    try await expectStopped(f, .unsettledMutation)
}

/// The ways a login ends without its final Login Response. The fixture's login has two
/// exchanges, the security stage and the final operational one.
private enum UnansweredLogin: String, CaseIterable {
    /// The connection closes after the first Login request, or after the final one.
    case dropped, droppedAtFinalStage
    /// The first Login request, or the final one, is never answered.
    case silent, silentAtFinalStage
    /// The first Login request's send fails as a reset connection does (ECONNRESET), after the
    /// target took it.
    case sendFailed
    /// The first Login request's send fails on the initiator's own side (ENETDOWN), after the
    /// target took it; the target keeps the connection open.
    case sendFailedLocally
    /// The security stage is answered with a response the initiator refuses: the login ends
    /// after an intermediate response.
    case refusedIntermediateResponse

    var outcome: RecoveryBacking.Login {
        switch self {
        case .dropped: .dropAfterRequest
        case .droppedAtFinalStage: .atFinalStage(.dropAfterRequest)
        case .silent: .silent
        case .silentAtFinalStage: .atFinalStage(.silent)
        case .sendFailed: .failSend
        case .sendFailedLocally: .failSendLocally
        case .refusedIntermediateResponse: .malformedFirstResponse
        }
    }

    /// The target closed or reset the login's connection itself, at either stage: with a write
    /// unanswered, such a login is retried after the usual backoff. Every other way
    /// leaves a login the target may still hold.
    var isClosedByTarget: Bool { [.dropped, .droppedAtFinalStage, .sendFailed].contains(self) }

    /// Without a write unanswered, a lost or silent login is retried; a refused response stops
    /// the disk as it always did.
    var isRetriedWithoutAnUnansweredWrite: Bool { self != .refusedIntermediateResponse }
}

/// A Login request that got no final response may still be held by the target, which holds
/// only the first reinstating login until the old session's tasks end. With a write unanswered
/// it is never followed by another login, whichever stage it reached, unless the target closed
/// its connection (see `aLoginTheTargetClosesWhileAWriteIsUnansweredIsRetriedThenOrdered`).
/// The silent ones end at the connector's deadline, in real time, before the window ends: this
/// side closing their connection is not taken for the target closing it.
@Test(.goldenTrace, arguments: UnansweredLogin.allCases.filter { !$0.isClosedByTarget }, blockSizes)
private func aLoginLeftUnansweredWhileAWriteIsUnansweredStopsTheDisk(
    _ login: UnansweredLogin, _ blockSize: UInt32
) async throws {
    // A short window keeps the silent login's attempt to one second of real time.
    let f = try await RecoveryFixture(
        window: .seconds(3), backing: recoveryBacking(blockSize: blockSize))
    f.backing.scriptLogins([login.outcome])
    f.backing.arm(.drop, on: 0x2A, phase: .dataOut)
    let write = Task { try await f.disk.write(offset: 0, data: sector(0xA5, blockSize)) }
    try await f.waitForBlockedCommands()
    try await f.releaseNextAttempt()
    // A silent login ends with its one-second attempt deadline, in real time.
    let outcome = try await finished(write, "the attempt", within: .seconds(10))
    #expect(failure(outcome) as? SessionRecoveryError == .unsettledMutation)
    #expect(f.backing.wire(on: 1).filter { $0 != "reset" } == ["login"])
    #expect(f.backing.acceptedLogins == 1)
    try await expectStopped(f, .unsettledMutation)
}

@Test(.goldenTrace, arguments: UnansweredLogin.allCases.filter(\.isRetriedWithoutAnUnansweredWrite))
private func aLoginLeftUnansweredWithoutAnUnansweredWriteIsRetried(_ login: UnansweredLogin)
    async throws
{
    let f = try await RecoveryFixture(window: .seconds(3))
    f.backing.scriptLogins([login.outcome])
    f.backing.arm(.drop, on: 0x28)
    let read = Task { try await f.disk.read(offset: 0, length: 512) }
    try await f.waitForBlockedCommands()
    try await f.releaseNextAttempt()
    // The next attempt is scheduled after the usual backoff.
    let time = f.time
    let next = RecoveryFixture.initialDelay + SessionRecovery.backoff[0]
    // A silent login ends with its one-second attempt deadline, in real time.
    try await waitUntil("the next attempt", within: .seconds(10)) { time.hasSleeper(until: next) }
    #expect(await f.recovering.loginAttempts == 1)
    #expect(await f.recovering.health() == .reconnecting)
    time.advance(by: next - time.now)
    // The read waited its whole window meanwhile; the second login recovers the disk.
    #expect(
        failure(try await finished(read)) as? SessionRecoveryError == .recoveryWindowExpired)
    try await f.waitForHealth(.ready)
    #expect(await f.recovering.loginAttempts == 2)
    #expect(f.backing.wire.contains(.command(2, 0x35, attribute: 2)) == false)
    #expect(try await f.disk.read(offset: 0, length: 512) == Data(repeating: 0x11, count: 512))
    await f.disk.close()
}

/// A refused connection and a login answered with a status that can clear keep their backoff
/// while a write is unanswered; the session finally adopted still sends the barrier first.
@Test(.goldenTrace, arguments: blockSizes)
func refusedAndRejectedLoginsWhileAWriteIsUnansweredAreRetriedThenOrdered(_ blockSize: UInt32)
    async throws
{
    let f = try await RecoveryFixture(backing: recoveryBacking(blockSize: blockSize))
    f.backing.scriptLogins([.refuse, .reject(3, 1)])
    f.backing.arm(.drop, on: 0x2A, phase: .dataOut)
    let payload = sector(0xA5, blockSize)
    let write = Task { try await f.disk.write(offset: 0, data: payload) }
    try await f.waitForBlockedCommands()
    // DefaultTime2Wait, then 2 and 4 seconds after the refused connection and the 0301.
    for delay in [Duration.seconds(2), .seconds(2), .seconds(4)] {
        try await f.releaseNextAttempt(after: delay)
    }
    try await finished(write).get()
    #expect(await f.recovering.loginAttempts == 3)
    #expect(f.backing.wire(on: 1).isEmpty)
    #expect(f.backing.wire(on: 2) == ["login"])
    #expect(
        f.backing.wire(on: 3)
            == ["login"] + revalidation + ["0x35 ORDERED", "0x35 -> 0x0", "0x2A", "0x2A -> 0x0"])
    #expect(f.backing.read(offset: 0, count: Int(blockSize)) == payload)
    await f.disk.close()
}

/// A WRITE the target holds without answering ends its session at the command deadline,
/// which is recovered like a lost connection: through the same barrier.
@Test(.goldenTrace, arguments: blockSizes)
func aWriteThatTimesOutIsOrderedByTheSameBarrier(_ blockSize: UInt32) async throws {
    let sessionTime = ManualSessionTime()
    let f = try await RecoveryFixture(
        sessionTime: sessionTime, backing: recoveryBacking(blockSize: blockSize))
    f.backing.arm(.queue(dropping: false), on: 0x2A, phase: .dataOut)
    let payload = sector(0xA5, blockSize)
    let write = Task { try await f.disk.write(offset: 0, data: payload) }
    let backing = f.backing
    try await recoveryPhase("the held write") { backing.queuedWriteCount == 1 }
    try await recoveryPhase("the command deadline") { sessionTime.hasSleeper(after: .seconds(30)) }
    sessionTime.advance(by: .seconds(30), wakeTimers: true)
    try await f.waitForBlockedCommands()
    // The connection the target still held was reset, not closed gracefully.
    #expect(f.backing.wire(on: 0).last == "reset")
    try await f.releaseNextAttempt()
    try await recoveryPhase("the barrier to wait") { backing.parkedCount == 1 }
    #expect(f.backing.wire(on: 1) == ["login"] + revalidation + ["0x35 ORDERED"])
    f.backing.completeQueuedWrites()
    try await finished(write).get()
    #expect(
        f.backing.wire(on: 1)
            == ["login"] + revalidation + [
                "0x35 ORDERED", "0x35 -> 0x0", "0x2A", "0x2A -> 0x0",
            ])
    #expect(f.backing.read(offset: 0, count: Int(blockSize)) == payload)
    await f.disk.close()
}

private enum QuietOutage: String, CaseIterable { case idle, read, acknowledgedWrite }

/// Without a mutation left unanswered, recovery sends no barrier, and a graceful close
/// resets nothing.
@Test(.goldenTrace, arguments: QuietOutage.allCases, blockSizes)
private func anOutageWithoutAnUnansweredMutationSendsNoBarrier(
    _ outage: QuietOutage, _ blockSize: UInt32
) async throws {
    let f = try await RecoveryFixture(backing: recoveryBacking(blockSize: blockSize))
    switch outage {
    case .idle:
        await f.first.drop()
    case .read:
        f.backing.arm(.drop, on: 0x28)
    case .acknowledgedWrite:
        try await f.disk.write(offset: 0, data: sector(0x5A, blockSize))
        await f.first.drop()
    }
    let read = Task { try await f.disk.read(offset: 0, length: 512) }
    if outage != .read {
        let recovering = f.recovering
        try await recoveryPhase("eager recovery") { await recovering.isRecovering }
    }
    try await f.waitForBlockedCommands()
    try await f.releaseNextAttempt()
    _ = try await finished(read).get()
    #expect(f.backing.wire(on: 1) == ["login"] + revalidation + ["0x28", "0x28 -> 0x0"])
    #expect(!f.backing.wire.contains { if case .command(_, _, 2) = $0 { true } else { false } })
    await f.disk.close()
    #expect(!f.backing.wire.contains(.reset(1)))
}

/// The connector moves to the next address after a login that was cut off, at either stage or
/// in the send of its request, except while recovery has a write unanswered: that would be a
/// second login with the same ISID while the target may still hold the first. Even when the
/// target closed the first, only recovery logs in again, after its backoff: one login per
/// attempt.
@Test(
    .goldenTrace,
    arguments: [UnansweredLogin.dropped, .droppedAtFinalStage, .sendFailed, .sendFailedLocally],
    [false, true])
private func theConnectorTriesNoOtherAddressAfterAnUnansweredLoginWhileAWriteIsUnanswered(
    _ unanswered: UnansweredLogin, recording: Bool
) async throws {
    let backing = RecoveryBacking()
    backing.scriptLogins([unanswered.outcome])
    let addresses = [
        TargetAddress(portal: try Portal("first.local")),
        TargetAddress(portal: try Portal("second.local")),
    ]
    let login = try configuration(normal: true)
    let record = recording ? LoginExchangeRecord() : nil
    do {
        let connection = try await LoginExchangeRecord.$current.withValue(record) {
            try await SessionConnector.connect(
                addresses: addresses, configuration: login, timeout: .seconds(5),
                clock: .continuous, factory: { _, _ in backing.makeConnection() })
        }
        #expect(!recording)
        await connection.session.close()
    } catch {
        #expect(recording)
        switch unanswered {
        case .sendFailed: #expect(error as? NWError == .posix(.ECONNRESET))
        case .sendFailedLocally: #expect(error as? NWError == .posix(.ENETDOWN))
        default: #expect(error as? ProtocolError == .connectionClosed)
        }
    }
    #expect(backing.connections.count == (recording ? 1 : 2))
    #expect(backing.acceptedLogins == (recording ? 0 : 1))
    #expect(record?.leftUnanswered ?? true)
    #expect(record.map { $0.mayStillBeHeld == !unanswered.isClosedByTarget } ?? true)
}

/// What the session records for each way its login ends while recovery has a write unanswered.
/// Only the final Login Response, a rejection or a redirection answers a login, at either
/// exchange; an intermediate response does not, even when it is refused, and neither does a
/// Login request whose send failed, since the target may have it. Of those left unanswered,
/// only the ones whose connection the target closed or reset are no longer held; a silent one
/// ends at its deadline, which closes the connection from this side.
@Test(
    .goldenTrace,
    arguments: [
        RecoveryBacking.Login.accept, .reject(3, 1), .atFinalStage(.reject(3, 1)),
        .dropAfterRequest, .atFinalStage(.dropAfterRequest), .silent, .atFinalStage(.silent),
        .failSend, .failSendLocally, .malformedFirstResponse,
    ])
func aLoginIsAnsweredOnlyByItsFinalResponse(_ outcome: RecoveryBacking.Login) async throws {
    let backing = RecoveryBacking()
    backing.scriptLogins([outcome])
    let connection = backing.makeConnection()
    try await connection.connect()
    let session = try ISCSISession(
        transport: connection, configuration: configuration(normal: true))
    let record = LoginExchangeRecord()
    let answered: Bool
    switch outcome {
    case .accept, .reject, .atFinalStage(.reject): answered = true
    default: answered = false
    }
    let closedByTarget: Bool
    switch outcome {
    case .dropAfterRequest, .atFinalStage(.dropAfterRequest), .failSend: closedByTarget = true
    default: closedByTarget = false
    }
    // A silent login ends with its deadline, in real time; the others need none so short.
    let silent = outcome == .silent || outcome == .atFinalStage(.silent)
    let timeout: Duration = silent ? .milliseconds(300) : .seconds(10)
    do {
        try await LoginExchangeRecord.$current.withValue(record) {
            try await session.login(timeout: timeout)
        }
        #expect(outcome == .accept)
    } catch {
        #expect(outcome != .accept)
    }
    #expect(record.leftUnanswered == !answered)
    #expect(record.mayStillBeHeld == (!answered && !closedByTarget))
    await session.close()
}

/// The barrier pinned on the wire: a SYNCHRONIZE CACHE(10) of the whole logical unit (LBA 0,
/// length 0), IMMED clear so that only a completed flush answers it, sent with the ORDERED
/// task attribute and without the I bit, so it takes its place in the command order.
@Test(.goldenTrace, arguments: blockSizes)
func theBarrierIsAnOrderedNonImmediateSynchronizeCacheOfTheWholeLogicalUnit(_ blockSize: UInt32)
    async throws
{
    let f = try await RecoveryFixture(backing: recoveryBacking(blockSize: blockSize))
    f.backing.arm(.drop, on: 0x2A, phase: .dataOut)
    let write = Task { try await f.disk.write(offset: 0, data: sector(0xA5, blockSize)) }
    try await f.waitForBlockedCommands()
    try await f.releaseNextAttempt()
    try await finished(write).get()
    try await f.disk.synchronize()
    let barriers = f.backing.commandHeaders(on: 1, opcode: 0x35)
    #expect(barriers.count == 2)
    let barrier = try #require(barriers.first)
    // SCSI Command, not immediate.
    #expect(barrier[0] == 0x01)
    // Final, neither read nor write, ATTR 2 (ORDERED).
    #expect(barrier[1] == 0x82)
    // No data in either direction.
    #expect(Array(barrier[20..<24]) == [0, 0, 0, 0])
    #expect(Array(barrier[32..<48]) == [0x35] + Array(repeating: 0, count: 15))
    // The flush that follows is an ordinary SIMPLE one.
    #expect(barriers.dropFirst().allSatisfy { $0[1] == 0x81 })
    await f.disk.close()
}

/// A read that waits during the barrier is sent only after its GOOD; when the barrier fails,
/// the read fails with it and is never sent. The lost WRITE's own caller is gone (the WRITE is
/// lost on the session itself), so the read is what waits in recovery, as it would after a
/// cancelled flush: otherwise it would wait at the disk's gate behind that caller.
@Test(.goldenTrace, arguments: [false, true])
func aReadWaitingDuringTheBarrierIsSentOnlyAfterItsGood(refused: Bool) async throws {
    let f = try await RecoveryFixture()
    f.backing.arm(.queue(dropping: true), on: 0x2A, phase: .dataOut)
    if refused { f.backing.arm(.status(2, key: 5, asc: 0x20), on: 0x35) }
    await #expect(throws: (any Error).self) {
        try await f.recovering.initialSession.execute(
            .write10(lba: 0, blocks: 1, blockSize: 512), lun: f.recovering.lun,
            output: sector(0xA5, 512))
    }
    let recovering = f.recovering
    try await recoveryPhase("eager recovery") { await recovering.isRecovering }
    let read = Task { try await f.disk.read(offset: 4096, length: 512) }
    try await f.waitForBlockedCommands()
    try await f.releaseNextAttempt()
    if refused {
        #expect(failure(try await finished(read)) as? SessionRecoveryError == .unsettledMutation)
        #expect(
            f.backing.wire(on: 1).filter { $0 != "reset" }
                == ["login"] + revalidation + ["0x35 ORDERED", "0x35 -> 0x2"])
        try await expectStopped(f, .unsettledMutation)
        return
    }
    let backing = f.backing
    try await recoveryPhase("the barrier to wait") { backing.parkedCount == 1 }
    #expect(await f.recovering.waitingCount == 1)
    #expect(f.backing.wire(on: 1) == ["login"] + revalidation + ["0x35 ORDERED"])
    f.backing.completeQueuedWrites()
    #expect(try await finished(read).get() == Data(repeating: 0x11, count: 512))
    #expect(
        f.backing.wire(on: 1)
            == ["login"] + revalidation + ["0x35 ORDERED", "0x35 -> 0x0", "0x28", "0x28 -> 0x0"])
    await f.disk.close()
}

/// A WRITE answered with a status other than GOOD was answered: a connection lost afterwards
/// leaves nothing to order, and recovery sends no barrier.
@Test(.goldenTrace, arguments: [RecoveryBacking.Fault.status(2, key: 5, asc: 0x24), .status(8)])
func aMutationAnsweredWithAnotherStatusLeavesNothingToOrder(_ answer: RecoveryBacking.Fault)
    async throws
{
    let f = try await RecoveryFixture()
    f.backing.arm(answer, on: 0x2A)
    // Straight to the connection, so the disk doesn't latch the failed write.
    await #expect(throws: ProtocolError.self) {
        _ = try await f.recovering.execute(
            .write10(lba: 0, blocks: 1, blockSize: 512), output: sector(0xA5, 512))
    }
    #expect(await !f.recovering.initialSession.hasUnansweredMutation)
    await f.first.drop()
    let recovering = f.recovering
    try await recoveryPhase("eager recovery") { await recovering.isRecovering }
    let read = Task { try await f.disk.read(offset: 0, length: 512) }
    try await f.waitForBlockedCommands()
    try await f.releaseNextAttempt()
    _ = try await finished(read).get()
    #expect(f.backing.wire(on: 1) == ["login"] + revalidation + ["0x28", "0x28 -> 0x0"])
    await f.disk.close()
}

/// A mutation lost on the session itself, with no command waiting for it: the barrier's own
/// timer, a whole window after it was sent, stops the disk; nothing else would.
@Test(.goldenTrace) func aBarrierNoCommandWaitsForStopsTheDiskWhenItsWindowEnds() async throws {
    let f = try await RecoveryFixture()
    f.backing.arm(.queue(dropping: true), on: 0x2A, phase: .dataOut)
    await #expect(throws: (any Error).self) {
        try await f.recovering.initialSession.execute(
            .write10(lba: 0, blocks: 1, blockSize: 512), lun: f.recovering.lun,
            output: sector(0xA5, 512))
    }
    try await f.releaseNextAttempt()
    let backing = f.backing
    try await recoveryPhase("the barrier to wait") { backing.parkedCount == 1 }
    #expect(await f.recovering.waitingCount == 0)
    let window = SessionRecovery.defaultRecoveryWindow
    let start = f.time.now
    #expect(f.time.hasSleeper(until: start + window))
    f.time.advance(by: window - .milliseconds(1))
    #expect(await f.recovering.health() == .reconnecting)
    f.time.advance(by: .milliseconds(1))
    try await f.waitForHealth(.failed)
    #expect(
        f.backing.wire(on: 1).filter { $0 != "reset" } == ["login"] + revalidation + [
            "0x35 ORDERED"
        ])
    try await expectStopped(f, .unsettledMutation)
}

/// A read used up the window while the target was away, and the
/// target came back much later. The barrier then sent is not stopped by a timer that fires at
/// once; it waits a whole window of its own.
@Test(.goldenTrace) func aBarrierSentAfterTheWindowEndedWaitsAWholeWindowOfItsOwn() async throws {
    let f = try await RecoveryFixture()
    let window = SessionRecovery.defaultRecoveryWindow
    // The write's answer is lost on the session itself; then logins are refused.
    f.backing.arm(.drop, on: 0x2A, phase: .dataOut)
    f.backing.change { $0.refusing = true }
    await #expect(throws: (any Error).self) {
        try await f.recovering.initialSession.execute(
            .write10(lba: 0, blocks: 1, blockSize: 512), lun: f.recovering.lun,
            output: sector(0xA5, 512))
    }
    let recovering = f.recovering
    try await recoveryPhase("eager recovery") { await recovering.isRecovering }
    let read = Task { try await f.disk.read(offset: 0, length: 512) }
    try await f.waitForBlockedCommands()
    f.time.advance(by: window)
    #expect(
        failure(try await finished(read)) as? SessionRecoveryError == .recoveryWindowExpired)
    #expect(await f.recovering.health() == .reconnecting)
    // The target is back, and holds the barrier.
    f.backing.change { $0.refusing = false }
    f.backing.arm(.hold, on: 0x35)
    try await f.advanceToNextSleeper()
    let backing = f.backing
    try await recoveryPhase("the barrier to wait") { backing.held == 1 }
    let start = f.time.now
    #expect(start > window)
    #expect(f.time.hasSleeper(until: start + window))
    #expect(await f.recovering.health() == .reconnecting)
    f.time.advance(by: window - .milliseconds(1))
    #expect(await f.recovering.health() == .reconnecting)
    f.time.advance(by: .milliseconds(1))
    try await f.waitForHealth(.failed)
    let last = f.backing.connections.count - 1
    #expect(
        f.backing.wire(on: last).filter { $0 != "reset" }
            == ["login"] + revalidation + ["0x35 ORDERED"])
    #expect(count(0x2A, in: f.opcodes) == 1)
    let later = Task { try await f.disk.read(offset: 0, length: 512) }
    #expect(failure(try await finished(later)) as? SessionRecoveryError == .unsettledMutation)
}

/// A barrier the target answers 45 seconds after it was sent, past the session's
/// 30-second command deadline, or just before the window ends, still recovers the disk. The
/// target pings meanwhile and is answered; the initiator sends no ping of its own while the
/// barrier is outstanding.
@Test(.goldenTrace, arguments: [Duration.seconds(45), .seconds(117)], blockSizes)
func aBarrierAnsweredAfterTheCommandDeadlineStillRecoversTheDisk(
    _ answeredAfter: Duration, _ blockSize: UInt32
) async throws {
    let f = try await RecoveryFixture(
        laterSessionTime: ManualSessionTime(), backing: recoveryBacking(blockSize: blockSize))
    let payload = sector(0xA5, blockSize)
    f.backing.arm(.queue(dropping: true), on: 0x2A, phase: .dataOut)
    let write = Task { try await f.disk.write(offset: 0, data: payload) }
    try await f.waitForBlockedCommands()
    try await f.releaseNextAttempt()
    let backing = f.backing
    try await recoveryPhase("the barrier to wait") { backing.parkedCount == 1 }
    let connection = try #require(f.backing.connections.last)
    // A ping of our own would go unanswered and end the session.
    f.backing.change { $0.answersHeartbeats = false }
    try await connection.ping()
    try await recoveryPhase("the answer to the target's ping") { await connection.pingReplies == 1 }
    f.advance(by: answeredAfter)
    // Still answered: a deadline that had passed would have ended the session.
    try await connection.ping()
    try await recoveryPhase("the second answer") { await connection.pingReplies == 2 }
    #expect(await f.recovering.health() == .reconnecting)
    #expect(await !connection.isClosed)
    f.backing.change { $0.answersHeartbeats = true }
    f.backing.completeQueuedWrites()
    try await finished(write).get()
    #expect(
        f.backing.wire(on: 1)
            == ["login"] + revalidation + [
                "0x35 ORDERED", "0x35 -> 0x0", "0x2A", "0x2A -> 0x0",
            ])
    #expect(await connection.heartbeatsIgnored == 0)
    #expect(await f.recovering.loginAttempts == 1)
    #expect(f.backing.read(offset: 0, count: Int(blockSize)) == payload)
    await f.disk.close()
}

/// A login held at its first exchange or at its final one, on a disk of either sector size.
private struct HeldLogin: Sendable, CustomTestStringConvertible {
    let atFinalStage: Bool
    let blockSize: UInt32

    var outcome: RecoveryBacking.Login { atFinalStage ? .atFinalStage(.held) : .held }
    var testDescription: String {
        "\(atFinalStage ? "final" : "first") exchange, \(blockSize)-byte sectors"
    }

    static let all = [false, true].flatMap { atFinalStage in
        blockSizes.map { HeldLogin(atFinalStage: atFinalStage, blockSize: $0) }
    }
}

/// LIO holds the first reinstating login until the old session's commands end. A login
/// held 40 seconds, past the transport's 15-second and the login's usual 30-second limits, 100
/// seconds, past the attempt's usual 45, or until just before the window ends, is answered and
/// recovers the disk, whether the security stage was answered first or not. The TCP connection
/// itself keeps its 15-second timeout.
@Test(.goldenTrace, arguments: [Duration.seconds(40), .seconds(100), .seconds(117)], HeldLogin.all)
private func aLoginHeldWithinTheWindowIsAwaitedAndRecoversTheDisk(
    _ hold: Duration, _ held: HeldLogin
) async throws {
    let blockSize = held.blockSize
    let f = try await RecoveryFixture(
        laterSessionTime: ManualSessionTime(), backing: recoveryBacking(blockSize: blockSize))
    let payload = sector(0xA5, blockSize)
    f.backing.scriptLogins([held.outcome])
    f.backing.arm(.drop, on: 0x2A, phase: .dataOut)
    let write = Task { try await f.disk.write(offset: 0, data: payload) }
    try await f.waitForBlockedCommands()
    try await f.releaseNextAttempt()
    let backing = f.backing
    try await recoveryPhase("the held login") { backing.heldLoginCount == 1 }
    let connection = try #require(f.backing.connections.last)
    #expect(connection.operationTimeout == .seconds(15))
    f.advance(by: hold)
    #expect(await f.recovering.health() == .reconnecting)
    #expect(await !connection.isClosed)
    #expect(await connection.transportTimeouts == 0)
    f.backing.releaseHeldLogins()
    try await finished(write).get()
    #expect(
        f.backing.wire(on: 1)
            == ["login"] + revalidation + [
                "0x35 ORDERED", "0x35 -> 0x0", "0x2A", "0x2A -> 0x0",
            ])
    #expect(await f.recovering.loginAttempts == 1)
    #expect(f.backing.connections.count == 2)
    #expect(f.backing.read(offset: 0, count: Int(blockSize)) == payload)
    await f.disk.close()
}

/// A login held until the window ends stops the disk with `unsettledMutation`, whichever of
/// the waiting write and the login notices first, and no other login follows.
@Test(.goldenTrace, arguments: HeldLogin.all)
private func aLoginHeldUntilTheWindowEndsStopsTheDisk(_ held: HeldLogin) async throws {
    let f = try await RecoveryFixture(
        laterSessionTime: ManualSessionTime(), backing: recoveryBacking(blockSize: held.blockSize))
    f.backing.scriptLogins([held.outcome])
    f.backing.arm(.drop, on: 0x2A, phase: .dataOut)
    let write = Task { try await f.disk.write(offset: 0, data: sector(0xA5, held.blockSize)) }
    try await f.waitForBlockedCommands()
    try await f.releaseNextAttempt()
    let backing = f.backing
    try await recoveryPhase("the held login") { backing.heldLoginCount == 1 }
    f.advance(by: SessionRecovery.defaultRecoveryWindow - .milliseconds(1) - f.time.now)
    #expect(await f.recovering.health() == .reconnecting)
    f.advance(by: .milliseconds(1))
    #expect(failure(try await finished(write)) as? SessionRecoveryError == .unsettledMutation)
    #expect(f.backing.wire(on: 1).filter { $0 != "reset" } == ["login"])
    #expect(f.backing.acceptedLogins == 1)
    try await expectStopped(f, .unsettledMutation)
    // An answer that comes after the stop adopts nothing.
    f.backing.releaseHeldLogins()
    #expect(f.backing.wire(on: 1).filter { $0 != "reset" } == ["login"])
}

/// A connector that, unlike `SessionConnector`, logs in again after a Login request of the same
/// attempt went unanswered: the session it returns is not adopted, and nothing is sent on it.
@Test(.goldenTrace) func aLoginAfterAnUnansweredOneOfTheSameAttemptIsNotAdopted() async throws {
    let backing = RecoveryBacking()
    let login = try configuration(normal: true)
    let f = try await RecoveryFixture(
        backing: backing,
        connect: { timeout in
            let cut = backing.makeConnection()
            try await cut.connect()
            let abandoned = try ISCSISession(transport: cut, configuration: login)
            do { try await abandoned.login(timeout: timeout) } catch {}
            let next = backing.makeConnection()
            try await next.connect()
            let session = try ISCSISession(transport: next, configuration: login)
            try await session.login(timeout: timeout)
            return session
        })
    backing.scriptLogins([.dropAfterRequest])
    f.backing.arm(.drop, on: 0x2A, phase: .dataOut)
    let write = Task { try await f.disk.write(offset: 0, data: sector(0xA5, 512)) }
    try await f.waitForBlockedCommands()
    try await f.releaseNextAttempt()
    #expect(failure(try await finished(write)) as? SessionRecoveryError == .unsettledMutation)
    #expect(f.backing.wire(on: 1) == ["login"])
    #expect(f.backing.wire(on: 2).filter { $0 != "reset" } == ["login"])
    #expect(f.backing.acceptedLogins == 2)
    try await expectStopped(f, .unsettledMutation)
}

// With a write unanswered, a reinstating login that the target ended by closing the connection
// after reading the Login request once stopped the disk, where an earlier development build
// recovered. tgt closes logins that way while its service is configured after a restart, and a
// relay did the same. Such a login is retried; only a login the target may still hold stops.

/// With a write unanswered, the target closes a reinstating login after reading its request, at
/// either stage, or resets the connection as its send completes. The login is retried after the
/// usual backoff, and the session it opens is adopted only after its ORDERED barrier answers GOOD,
/// which waits for the write the logical unit still held from the lost connection. A newer write
/// to the same block is what remains.
@Test(.goldenTrace, arguments: UnansweredLogin.allCases.filter(\.isClosedByTarget), blockSizes)
private func aLoginTheTargetClosesWhileAWriteIsUnansweredIsRetriedThenOrdered(
    _ login: UnansweredLogin, _ blockSize: UInt32
) async throws {
    let f = try await RecoveryFixture(backing: recoveryBacking(blockSize: blockSize))
    let backing = f.backing
    let stale = sector(0x0D, blockSize)
    let newer = sector(0x4E, blockSize)
    let block = (2 * Int(blockSize))..<(3 * Int(blockSize))
    backing.scriptLogins([login.outcome])
    backing.arm(.queue(dropping: true), on: 0x2A, phase: .dataOut)
    let write = Task { try await f.disk.write(offset: Int64(block.lowerBound), data: stale) }
    try await f.waitForBlockedCommands()
    #expect(backing.queuedWriteCount == 1)
    try await f.releaseNextAttempt()
    // The closed login is followed by the usual backoff: no stop, and no other login meanwhile.
    let time = f.time
    let next = time.now + SessionRecovery.backoff[0]
    try await recoveryPhase("the next attempt to be scheduled") { time.hasSleeper(until: next) }
    #expect(backing.wire(on: 1).filter { $0 != "reset" } == ["login"])
    #expect(backing.connections.count == 2)
    #expect(await f.recovering.loginAttempts == 1)
    #expect(await f.recovering.health() == .reconnecting)
    #expect(await f.recovering.waitingCount == 1)
    try await f.releaseNextAttempt(after: SessionRecovery.backoff[0])
    try await recoveryPhase("the barrier to wait for the lost write") { backing.parkedCount == 1 }
    // Only the identification queries and the barrier reach the new session until its GOOD.
    #expect(backing.wire(on: 2) == ["login"] + revalidation + ["0x35 ORDERED"])
    #expect(await f.recovering.epoch == 0)
    #expect(await f.recovering.waitingCount == 1)
    #expect(await f.disk.connectionState() == .reconnecting)
    backing.completeQueuedWrites()
    try await finished(write).get()
    #expect(await f.recovering.epoch == 1)
    #expect(
        backing.wire(on: 2)
            == ["login"] + revalidation + [
                "0x35 ORDERED", "0x35 -> 0x0", "0x2A", "0x2A -> 0x0",
            ])
    #expect(await f.recovering.loginAttempts == 2)
    #expect(backing.connections.count == 3)
    #expect(backing.acceptedLogins == 2)
    try await f.disk.write(offset: Int64(block.lowerBound), data: newer)
    try await f.disk.synchronize()
    // Whatever the backing store still held, it finished before the barrier's GOOD.
    backing.completeQueuedWrites()
    backing.synchronize()
    #expect(backing.queuedWriteCount == 0)
    #expect(backing.stableMedia[block] == newer)
    await f.disk.close()
}

/// A target that keeps closing every login while a write is unanswered: each is retried after
/// the usual backoff, none is adopted, and only its Login request reaches any of them. When the
/// write has waited its whole window, between two attempts, the disk stops with
/// `recoveryWindowExpired`, as it does when connections keep being refused, and no login follows.
@Test(.goldenTrace, arguments: [UnansweredLogin.dropped, .droppedAtFinalStage], blockSizes)
private func aTargetThatKeepsClosingLoginsStopsTheDiskWhenTheWindowEnds(
    _ login: UnansweredLogin, _ blockSize: UInt32
) async throws {
    let window = Duration.seconds(30)
    let f = try await RecoveryFixture(
        window: window, backing: recoveryBacking(blockSize: blockSize))
    f.backing.scriptLogins(Array(repeating: login.outcome, count: 8))
    f.backing.arm(.queue(dropping: true), on: 0x2A, phase: .dataOut)
    let write = Task { try await f.disk.write(offset: 0, data: sector(0xA5, blockSize)) }
    try await f.waitForBlockedCommands()
    // DefaultTime2Wait, then the backoff after each closed login: attempts at 2, 4, 8 and 16 s.
    for delay in [RecoveryFixture.initialDelay] + SessionRecovery.backoff.prefix(3) {
        try await f.releaseNextAttempt(after: delay)
    }
    // The fifth would come at 31 s, after the window.
    let time = f.time
    try await recoveryPhase("the fifth attempt to be scheduled") {
        time.hasSleeper(until: .seconds(31))
    }
    #expect(await f.recovering.loginAttempts == 4)
    #expect(await f.recovering.health() == .reconnecting)
    #expect(f.backing.connections.count == 5)
    for index in 1...4 {
        #expect(f.backing.wire(on: index).filter { $0 != "reset" } == ["login"])
    }
    time.advance(by: window - time.now)
    #expect(
        failure(try await finished(write)) as? SessionRecoveryError == .recoveryWindowExpired)
    #expect(f.backing.acceptedLogins == 1)
    #expect(count(0x35, in: f.opcodes) == 0)
    try await expectStopped(f, .recoveryWindowExpired, loginAttempts: 4)
}

/// A login the target leaves silent with its connection open, at either stage, is awaited until
/// the window ends, past the transport's 15, the login's usual 30 and the attempt's usual 45
/// seconds, and no other login is made meanwhile. Then the disk stops with `unsettledMutation`
/// and still no other login follows.
@Test(.goldenTrace, arguments: [UnansweredLogin.silent, .silentAtFinalStage], blockSizes)
private func aSilentLoginIsAwaitedUntilTheWindowEndsAndNeverFollowedByAnother(
    _ login: UnansweredLogin, _ blockSize: UInt32
) async throws {
    let f = try await RecoveryFixture(
        laterSessionTime: ManualSessionTime(), backing: recoveryBacking(blockSize: blockSize))
    let backing = f.backing
    backing.scriptLogins([login.outcome])
    backing.arm(.queue(dropping: true), on: 0x2A, phase: .dataOut)
    let write = Task { try await f.disk.write(offset: 0, data: sector(0xA5, blockSize)) }
    try await f.waitForBlockedCommands()
    try await f.releaseNextAttempt()
    try await recoveryPhase("the next connection") { backing.connections.count == 2 }
    let connection = try #require(backing.connections.last)
    let requests = login == .silent ? 1 : 2
    try await recoveryPhase("the silent Login request") {
        await connection.loginRequests == requests
    }
    let logins = { backing.wire.filter { if case .login = $0 { true } else { false } }.count }
    let window = SessionRecovery.defaultRecoveryWindow
    for instant in [Duration.seconds(20), .seconds(35), .seconds(50), window - .milliseconds(1)] {
        f.advance(by: instant - f.time.now)
        #expect(await f.recovering.health() == .reconnecting)
        #expect(await !connection.isClosed)
        #expect(await connection.transportTimeouts == 0)
        #expect(await connection.loginRequests == requests)
        #expect(backing.connections.count == 2)
        #expect(logins() == 2)
        #expect(await f.recovering.loginAttempts == 1)
    }
    f.advance(by: .milliseconds(1))
    #expect(failure(try await finished(write)) as? SessionRecoveryError == .unsettledMutation)
    #expect(backing.connections.count == 2)
    #expect(logins() == 2)
    #expect(backing.acceptedLogins == 1)
    #expect(count(0x35, in: f.opcodes) == 0)
    try await expectStopped(f, .unsettledMutation)
}

/// The hosts a connector's factory was asked for, in order.
private final class ContactedHosts: @unchecked Sendable {
    private let lock = NSLock()
    private var hosts: [String] = []
    var values: [String] { lock.withLock { hosts } }
    func note(_ host: String) { lock.withLock { hosts.append(host) } }
}

/// While a write is unanswered, a login the target closed ends its attempt: the connector tries
/// no other address of the target meanwhile, recovery waits its backoff, and the next attempt
/// starts again from the first address. Its session is ordered by the barrier first.
@Test(.goldenTrace, arguments: blockSizes)
func recoveryLogsInAgainOnlyAfterItsBackoffWhenTheTargetClosesALogin(_ blockSize: UInt32)
    async throws
{
    let backing = recoveryBacking(blockSize: blockSize)
    let login = try configuration(normal: true)
    let addresses = [
        TargetAddress(portal: try Portal("first.local")),
        TargetAddress(portal: try Portal("second.local")),
    ]
    let contacted = ContactedHosts()
    let f = try await RecoveryFixture(
        backing: backing,
        connect: { timeout in
            try await SessionConnector.connect(
                addresses: addresses, configuration: login, timeout: timeout,
                clock: .continuous,
                factory: { portal, _ in
                    contacted.note(portal.host)
                    return backing.makeConnection()
                }
            ).session
        })
    backing.scriptLogins([.dropAfterRequest])
    backing.arm(.queue(dropping: true), on: 0x2A, phase: .dataOut)
    let payload = sector(0xA5, blockSize)
    let write = Task { try await f.disk.write(offset: 0, data: payload) }
    try await f.waitForBlockedCommands()
    try await f.releaseNextAttempt()
    let time = f.time
    let next = time.now + SessionRecovery.backoff[0]
    try await recoveryPhase("the next attempt to be scheduled") { time.hasSleeper(until: next) }
    #expect(contacted.values == ["first.local"])
    #expect(backing.connections.count == 2)
    #expect(await f.recovering.loginAttempts == 1)
    try await f.releaseNextAttempt(after: SessionRecovery.backoff[0])
    try await recoveryPhase("the barrier to wait") { backing.parkedCount == 1 }
    #expect(contacted.values == ["first.local", "first.local"])
    #expect(backing.wire(on: 2) == ["login"] + revalidation + ["0x35 ORDERED"])
    #expect(await f.recovering.epoch == 0)
    backing.completeQueuedWrites()
    try await finished(write).get()
    #expect(
        backing.wire(on: 2)
            == ["login"] + revalidation + [
                "0x35 ORDERED", "0x35 -> 0x0", "0x2A", "0x2A -> 0x0",
            ])
    #expect(contacted.values == ["first.local", "first.local"])
    #expect(backing.read(offset: 0, count: Int(blockSize)) == payload)
    await f.disk.close()
}

/// How this side gives up a login it is still waiting for.
private enum GivingUp: String, CaseIterable { case close, cancellation, deadline }

/// The fixture ends a receive with the same end of stream whichever side closes the connection.
/// A login this side gives up while its request awaits the final response, by closing the
/// session, by cancelling it or at its deadline, is still one the target may hold; only the
/// target's own close or reset is noted as such (`aLoginIsAnsweredOnlyByItsFinalResponse`).
@Test(
    .goldenTrace, arguments: [RecoveryBacking.Login.silent, .atFinalStage(.silent)],
    GivingUp.allCases)
private func aLoginThisSideGivesUpIsNotTakenForOneTheTargetClosed(
    _ outcome: RecoveryBacking.Login, _ givingUp: GivingUp
) async throws {
    let backing = RecoveryBacking()
    backing.scriptLogins([outcome])
    let connection = backing.makeConnection()
    try await connection.connect()
    let session = try ISCSISession(
        transport: connection, configuration: configuration(normal: true))
    let record = LoginExchangeRecord()
    let timeout: Duration = givingUp == .deadline ? .milliseconds(300) : .seconds(10)
    let login = Task {
        try await LoginExchangeRecord.$current.withValue(record) {
            try await session.login(timeout: timeout)
        }
    }
    let requests = outcome == .silent ? 1 : 2
    try await recoveryPhase("the silent Login request") {
        await connection.loginRequests == requests
    }
    switch givingUp {
    case .close: await session.close()
    case .cancellation: login.cancel()
    case .deadline: break
    }
    #expect(failure(try await finished(login, "the login")) != nil)
    #expect(await connection.isClosed)
    #expect(record.leftUnanswered)
    #expect(record.mayStillBeHeld)
    await session.close()
}

/// A point a connector waits at until `release()`, noting when it got there.
private final class ConnectGate: @unchecked Sendable {
    private let lock = NSLock()
    private var waiting: CheckedContinuation<Void, Never>?
    private var released = false
    private var arrived = false
    var hasArrived: Bool { lock.withLock { arrived } }

    func wait() async {
        await withCheckedContinuation { continuation in
            let resume = lock.withLock { () -> Bool in
                arrived = true
                if released { return true }
                waiting = continuation
                return false
            }
            if resume { continuation.resume() }
        }
    }

    func release() {
        let continuation = lock.withLock { () -> CheckedContinuation<Void, Never>? in
            released = true
            defer { waiting = nil }
            return waiting
        }
        continuation?.resume()
    }
}

/// A window that ends after the target closed a login, while its attempt has not returned yet,
/// is not taken for one that ended while a login the target may hold was awaited: the waiting
/// write fails with `recoveryWindowExpired`, as between two attempts, not with
/// `unsettledMutation`.
@Test(.goldenTrace, arguments: blockSizes)
func aWindowEndingAfterTheTargetClosedALoginIsNotTakenForAHeldOne(_ blockSize: UInt32)
    async throws
{
    let backing = recoveryBacking(blockSize: blockSize)
    let login = try configuration(normal: true)
    let gate = ConnectGate()
    let window = Duration.seconds(30)
    let f = try await RecoveryFixture(
        window: window, backing: backing,
        connect: { timeout in
            let connection = backing.makeConnection()
            try await connection.connect()
            let session = try ISCSISession(transport: connection, configuration: login)
            do {
                try await session.login(timeout: timeout)
            } catch {
                await gate.wait()
                throw error
            }
            return session
        })
    backing.scriptLogins([.dropAfterRequest])
    backing.arm(.queue(dropping: true), on: 0x2A, phase: .dataOut)
    let write = Task { try await f.disk.write(offset: 0, data: sector(0xA5, blockSize)) }
    try await f.waitForBlockedCommands()
    try await f.releaseNextAttempt()
    try await recoveryPhase("the closed login's attempt to wait") { gate.hasArrived }
    f.time.advance(by: window - f.time.now)
    #expect(
        failure(try await finished(write)) as? SessionRecoveryError == .recoveryWindowExpired)
    gate.release()
    #expect(backing.wire(on: 1).filter { $0 != "reset" } == ["login"])
    #expect(count(0x35, in: f.opcodes) == 0)
    try await expectStopped(f, .recoveryWindowExpired)
}

/// A WRITE of 64 KiB is sent as one send unit of seven Data-Out frames of 8 KiB, then the frame
/// carrying F alone (`ISCSISession.sendData`). A connection lost at the unit's fourth frame
/// leaves the WRITE unanswered: the new session's first media command is the ORDERED barrier,
/// and the WRITE sent again behind it lands whole.
@Test(.goldenTrace, arguments: blockSizes)
func aConnectionLostInsideASendUnitIsOrderedBehindTheBarrier(_ blockSize: UInt32) async throws {
    // No transfer limit: the 64 KiB are one WRITE command.
    let f = try await RecoveryFixture(
        backing: recoveryBacking(blockSize: blockSize), maximumTransferBlocks: 0)
    f.backing.arm(.drop, on: 0x2A, phase: .dataOut, skipping: 3)
    let payload = Data((0..<65_536).map { UInt8(truncatingIfNeeded: $0 &* 7 >> 3) })
    let write = Task { try await f.disk.write(offset: 0, data: payload) }
    try await f.waitForBlockedCommands()
    try await f.releaseNextAttempt()
    try await finished(write).get()
    #expect(
        f.backing.wire(on: 1)
            == ["login"] + revalidation + ["0x35 ORDERED", "0x35 -> 0x0", "0x2A", "0x2A -> 0x0"])
    #expect(count(0x2A, in: f.opcodes) == 2)
    #expect(f.backing.read(offset: 0, count: 65_536) == payload)
    await f.disk.close()
}

/// Without a fault, the eight frames of the two send units land in order behind one WRITE.
@Test(.goldenTrace, arguments: blockSizes)
func aWriteOfSeveralFramesPerSendUnitLandsWhole(_ blockSize: UInt32) async throws {
    let f = try await RecoveryFixture(
        backing: recoveryBacking(blockSize: blockSize), maximumTransferBlocks: 0)
    let payload = Data((0..<65_536).map { UInt8(truncatingIfNeeded: $0 &* 5 >> 2) })
    try await f.disk.write(offset: 8192, data: payload)
    #expect(f.backing.read(offset: 8192, count: 65_536) == payload)
    #expect(count(0x2A, in: f.opcodes) == 1)
    #expect(f.backing.connections.count == 1)
    await f.disk.close()
}
