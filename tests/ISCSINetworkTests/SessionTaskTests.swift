import Foundation
import ISCSICore
import Testing

@testable import ISCSINetwork

// The session's task core at one task at a time (§10.2, stage S3a):
// the task table, tag retirement, the command-window FIFO and the unanswered-mutation set,
// which must behave as the single task, tag and flags they replaced. The last tests drive the
// table alone at a limit of two; no session admits two tasks yet.

// MARK: - Fixture

/// A target that answers only when the test tells it to. Not traced (GoldenTrace.swift).
private actor TaskTarget: ByteTransport {
    private var logins: [Data]
    private var input = Data()
    private var reader: CheckedContinuation<Void, Never>?
    private var ended = false
    private var status: UInt32 = 2
    private var expectedCommand: UInt32 = 1
    private var maximumCommand: UInt32
    private(set) var writes: [PDU] = []
    private(set) var closed = false
    var commands: [PDU] { writes.filter { $0.opcode == 0x01 } }
    var dataOutCount: Int { writes.filter { $0.opcode == 0x05 }.count }
    var logout: PDU? { writes.last { $0.opcode == 0x06 } }

    /// `credits`: how many commands the login's window admits.
    init(credits: UInt32 = 32) throws {
        maximumCommand = credits
        var logins = try loginFixtures(normal: true)
        for index in logins.indices {
            var bytes = Array(logins[index])
            bytes.put(UInt32(1), at: 28)
            bytes.put(credits, at: 32)
            logins[index] = Data(bytes)
        }
        self.logins = logins
    }

    func send(_ bytes: Data) throws {
        guard !closed else { throw ProtocolError.connectionClosed }
        for frame in try FrameSplitter.frames(bytes) {
            writes.append(frame)
            switch frame.opcode {
            case 0x03: enqueue(logins.removeFirst())
            case 0x01: expectedCommand &+= 1
            default: break
            }
        }
    }

    func receive(maximumLength: Int) async throws -> Data {
        while input.isEmpty, !closed, !ended { await withCheckedContinuation { reader = $0 } }
        guard !closed else { throw ProtocolError.connectionClosed }
        if ended, input.isEmpty { return Data() }
        let bytes = Data(input.prefix(maximumLength))
        input.removeFirst(bytes.count)
        return bytes
    }

    func close() {
        closed = true
        reader?.resume()
        reader = nil
    }

    /// The status of the `index`th command: GOOD, or `status` with fixed-format `sense`.
    func respond(to index: Int, status code: UInt8 = 0, sense: [UInt8] = []) throws {
        var bytes = header(0x21, tag: commands[index].taskTag)
        bytes[3] = code
        let data = sense.isEmpty ? Data() : Data([0, UInt8(sense.count)] + sense)
        enqueue(try PDU(header: bytes, data: data).encoded())
    }

    /// Solicits the whole data of the `index`th command, a WRITE.
    func requestData(for index: Int) throws {
        let command = commands[index]
        var bytes = header(0x31, tag: command.taskTag, consuming: false)
        bytes.put(UInt32(73), at: 20)
        bytes.put(command.header.uint32(at: 20), at: 44)
        enqueue(try PDU(header: bytes).encoded())
    }

    /// Asks the initiator to log out at once (asynchronous event 1).
    func requestLogout() throws {
        var bytes = header(0x32, tag: UInt32.max)
        bytes[36] = 1
        enqueue(try PDU(header: bytes).encoded())
    }

    func answerLogout() throws {
        let request = try #require(logout)
        enqueue(try PDU(header: header(0x26, tag: request.taskTag)).encoded())
    }

    /// Raises MaxCmdSN with a NOP-In that asks for no reply.
    func openWindow(through maximum: UInt32) throws {
        maximumCommand = maximum
        enqueue(try PDU(header: header(0x20, tag: UInt32.max, consuming: false)).encoded())
    }

    func endStream() {
        ended = true
        reader?.resume()
        reader = nil
    }

    private func header(_ opcode: UInt8, tag: UInt32, consuming: Bool = true) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 48)
        bytes[0] = opcode
        bytes[1] = 0x80
        bytes.put(tag, at: 16)
        bytes.put(UInt32.max, at: 20)
        bytes.put(status, at: 24)
        bytes.put(expectedCommand, at: 28)
        bytes.put(maximumCommand, at: 32)
        if consuming { status &+= 1 }
        return bytes
    }

    private func enqueue(_ bytes: Data) {
        input.append(bytes)
        reader?.resume()
        reader = nil
    }
}

private func openSession(_ target: TaskTarget) async throws -> ISCSISession {
    let session = try ISCSISession(transport: target, configuration: configuration(normal: true))
    try await session.login()
    return session
}

private func taskPhase(_ condition: @Sendable () async -> Bool) async throws {
    let deadline = ContinuousClock.now.advanced(by: .seconds(5))
    while !(await condition()) {
        guard ContinuousClock.now < deadline else { throw ProtocolError.timedOut }
        try await Task.sleep(for: .milliseconds(1))
    }
}

/// ILLEGAL REQUEST, INVALID COMMAND OPERATION CODE (20h/00h), current.
private let invalidOpcode: [UInt8] = [0x70, 0, 5, 0, 0, 0, 0, 10, 0, 0, 0, 0, 0x20, 0, 0, 0, 0, 0]

// MARK: - The session at one task at a time

@Test func aWriteStaysAnUnansweredMutationUntilItsOwnStatus() async throws {
    let target = try TaskTarget()
    let session = try await openSession(target)
    #expect(await !session.hasUnansweredMutation)
    let write = Task {
        try await session.execute(
            .write10(lba: 0, blocks: 1, blockSize: 512), lun: LogicalUnit(0),
            output: Data(repeating: 7, count: 512))
    }
    try await taskPhase { await target.commands.count == 1 }
    #expect(await session.hasUnansweredMutation)
    try await target.requestData(for: 0)
    try await taskPhase { await target.dataOutCount == 1 }
    #expect(await session.hasUnansweredMutation)
    try await target.respond(to: 0)
    _ = try await write.value
    #expect(await !session.hasUnansweredMutation)
    #expect(await !session.hasUnconfirmedMutation)
    // A command that changes nothing is never a mutation.
    let probe = Task { try await session.execute(.testUnitReady(), lun: LogicalUnit(0)) }
    try await taskPhase { await target.commands.count == 2 }
    #expect(await !session.hasUnansweredMutation)
    try await target.respond(to: 1)
    _ = try await probe.value
    #expect(await session.state == .ready)
    await session.close()
}

@Test func aMutationAnsweredWithItsOwnFailureIsNoLongerUnanswered() async throws {
    let target = try TaskTarget()
    let session = try await openSession(target)
    let sync = Task { try await session.execute(.synchronizeCache10(), lun: LogicalUnit(0)) }
    try await taskPhase { await target.commands.count == 1 }
    #expect(await session.hasUnansweredMutation)
    try await target.respond(to: 0, status: 2, sense: invalidOpcode)
    await #expect(throws: ProtocolError.scsiFailure(status: 2, sense: Data(invalidOpcode))) {
        try await sync.value
    }
    #expect(await !session.hasUnansweredMutation)
    #expect(await session.state == .ready)
    await session.close()
}

@Test func aMutationLostWithItsConnectionStaysUnanswered() async throws {
    let target = try TaskTarget()
    let session = try await openSession(target)
    let sync = Task { try await session.execute(.synchronizeCache10(), lun: LogicalUnit(0)) }
    try await taskPhase { await target.commands.count == 1 }
    await target.endStream()
    await #expect(throws: ProtocolError.connectionClosed) { try await sync.value }
    #expect(await session.state == .failed)
    #expect(await session.hasUnansweredMutation)
}

@Test func aSecondCommandWhileOneIsAdmittedIsBusyAndTheSlotIsFreedAfterwards() async throws {
    let target = try TaskTarget()
    let session = try await openSession(target)
    let sync = Task { try await session.execute(.synchronizeCache10(), lun: LogicalUnit(0)) }
    try await taskPhase { await target.commands.count == 1 }
    await #expect(throws: ProtocolError.busy) {
        try await session.execute(.testUnitReady(), lun: LogicalUnit(0))
    }
    #expect(await target.commands.count == 1)
    try await target.respond(to: 0)
    _ = try await sync.value
    let probe = Task { try await session.execute(.testUnitReady(), lun: LogicalUnit(0)) }
    try await taskPhase { await target.commands.count == 2 }
    try await target.respond(to: 1)
    _ = try await probe.value
    // Each command had a tag of its own.
    let tags = await target.commands.map(\.taskTag)
    #expect(Set(tags).count == 2)
    await session.close()
}

@Test func aRetiredTagsLateStatusIsDroppedAndItsMutationStaysUnanswered() async throws {
    let target = try TaskTarget()
    let session = try await openSession(target)
    let sync = Task { try await session.execute(.synchronizeCache10(), lun: LogicalUnit(0)) }
    try await taskPhase { await target.commands.count == 1 }
    try await target.requestLogout()
    await #expect(throws: ProtocolError.targetEvent(1)) { try await sync.value }
    try await taskPhase { await target.logout != nil }
    // The SYNCHRONIZE CACHE's status after the request: acknowledged, then dropped.
    try await target.respond(to: 0)
    try await target.answerLogout()
    try await taskPhase { await session.state == .failed }
    #expect((await session.terminationReason as? ProtocolError) == .targetEvent(1))
    #expect(await session.hasUnansweredMutation)
    let logout = try #require(await target.logout)
    #expect(logout.taskTag != (await target.commands[0].taskTag))
}

@Test func aCommandWaitingForTheWindowIsSentOnceItOpens() async throws {
    let target = try TaskTarget(credits: 1)
    let session = try await openSession(target)
    let first = Task { try await session.execute(.testUnitReady(), lun: LogicalUnit(0)) }
    try await taskPhase { await target.commands.count == 1 }
    try await target.respond(to: 0)
    _ = try await first.value
    let second = Task { try await session.execute(.testUnitReady(), lun: LogicalUnit(0)) }
    try await taskPhase { await session.commandWindowWaitingCount == 1 }
    #expect(await target.commands.count == 1)
    try await target.openWindow(through: 2)
    try await taskPhase { await target.commands.count == 2 }
    #expect(await session.commandWindowWaitingCount == 0)
    try await target.respond(to: 1)
    _ = try await second.value
    let cmdSNs = await target.commands.map { $0.header.uint32(at: 24) }
    #expect(cmdSNs == [1, 2])
    await session.close()
}

@Test func aCommandWaitingForTheWindowFailsWithTheSession() async throws {
    let target = try TaskTarget(credits: 1)
    let session = try await openSession(target)
    let first = Task { try await session.execute(.testUnitReady(), lun: LogicalUnit(0)) }
    try await taskPhase { await target.commands.count == 1 }
    try await target.respond(to: 0)
    _ = try await first.value
    let second = Task { try await session.execute(.testUnitReady(), lun: LogicalUnit(0)) }
    try await taskPhase { await session.commandWindowWaitingCount == 1 }
    await target.endStream()
    await #expect(throws: ProtocolError.connectionClosed) { try await second.value }
    #expect(await session.commandWindowWaitingCount == 0)
    #expect(await target.commands.count == 1)
}

// MARK: - Cancellation before and after the stamping turn (§10.2 (vi), (x))

/// Answers the first command, after which a target of one credit has closed the window.
private func spendTheOnlyCredit(_ target: TaskTarget, _ session: ISCSISession) async throws {
    let first = Task { try await session.execute(.testUnitReady(), lun: LogicalUnit(0)) }
    try await taskPhase { await target.commands.count == 1 }
    try await target.respond(to: 0)
    _ = try await first.value
}

@Test func aCommandCancelledWhileWaitingForTheWindowIsWithdrawnWithoutUsingACmdSN() async throws {
    let target = try TaskTarget(credits: 1)
    let session = try await openSession(target)
    try await spendTheOnlyCredit(target, session)
    let write = Task {
        try await session.executeCommand(
            .write10(lba: 0, blocks: 1, blockSize: 512), lun: LogicalUnit(0),
            output: Data(repeating: 7, count: 512), inspection: nil)
    }
    try await taskPhase { await session.commandWindowWaitingCount == 1 }
    write.cancel()
    do {
        _ = try await write.value
        Issue.record("A cancelled command waiting for the window completed")
    } catch let withdrawn as NotIssued {
        #expect(withdrawn.reason is CancellationError)
    }
    #expect(await session.commandWindowWaitingCount == 0)
    #expect(await session.state == .ready)
    #expect(await session.terminationReason == nil)
    #expect(await !session.hasUnansweredMutation)
    // The same connection carries the next command, with the next CmdSN.
    try await target.openWindow(through: 2)
    let next = Task { try await session.execute(.testUnitReady(), lun: LogicalUnit(0)) }
    try await taskPhase { await target.commands.count == 2 }
    try await target.respond(to: 1)
    _ = try await next.value
    #expect(await target.commands.map { $0.header.uint32(at: 24) } == [1, 2])
    #expect(await target.commands.allSatisfy { $0.header[32] != 0x2A })
    #expect(await session.state == .ready)
    await session.close()
}

/// Callers other than `RecoveringSession` see a withdrawn command as the cancellation it was.
@Test func thePublicEntryPointReportsAWithdrawnCommandAsItsCancellation() async throws {
    let target = try TaskTarget(credits: 1)
    let session = try await openSession(target)
    try await spendTheOnlyCredit(target, session)
    let probe = Task { try await session.execute(.testUnitReady(), lun: LogicalUnit(0)) }
    try await taskPhase { await session.commandWindowWaitingCount == 1 }
    probe.cancel()
    await #expect(throws: CancellationError.self) { try await probe.value }
    #expect(await session.state == .ready)
    #expect(await target.commands.count == 1)
    await session.close()
}

@Test func aStampedCommandWhoseCallerIsCancelledFailsTheSessionWithTheCancellation()
    async throws
{
    let target = try TaskTarget()
    let session = try await openSession(target)
    let write = Task {
        try await session.execute(
            .write10(lba: 0, blocks: 1, blockSize: 512), lun: LogicalUnit(0),
            output: Data(repeating: 7, count: 512))
    }
    try await taskPhase { await target.commands.count == 1 }
    write.cancel()
    await #expect(throws: CancellationError.self) { try await write.value }
    #expect(await session.state == .failed)
    #expect(await session.terminationReason is CancellationError)
    // Its status never arrived: the WRITE stays unanswered (I5), for recovery to order.
    #expect(await session.hasUnansweredMutation)
    // A status that arrives now is not a protocol error: the reason stays the cancellation.
    try await target.respond(to: 0)
    #expect(await session.terminationReason is CancellationError)
    #expect(await target.commands.map { $0.header.uint32(at: 24) } == [1])
}

/// §10.2 (vi) on the reserved path, which tracks no write callback: a command withdrawn before
/// its stamping turn still fails the session with the cancellation, as before, so a callback
/// that sent earlier chunks this way is never resumed silently. Its fence stays unresolved.
@Test func aReservedCommandWithdrawnBeforeItsStampingTurnFailsTheSessionAsBefore() async throws {
    let store = IntentFixture()
    let target = ReservationTarget(store: store, narrowWindow: true)
    let session = try ISCSISession(transport: target, configuration: configuration(normal: true))
    try await session.login()
    let lease = ContinuousLeaseFixture()
    let reserved = try await ReservedRemoteDisk.acquire(
        session: session, lun: LogicalUnit(1), lease: lease, store: store, diagnostics: nil)
    await target.closeWindow()
    // This READ's answer closes the window.
    _ = try await reserved.disk.read(offset: 0, length: 512)
    let pins = lease.outstandingPins
    let commands = await target.dataCommands
    let write = Task {
        try await reserved.disk.write(offset: 0, data: Data(repeating: 7, count: 512))
    }
    try await taskPhase { await session.commandWindowWaitingCount == 1 }
    write.cancel()
    await #expect(throws: CancellationError.self) { try await write.value }
    #expect(await target.dataCommands == commands)
    #expect(await session.state == .failed)
    #expect(await session.terminationReason is CancellationError)
    #expect(await reserved.disk.connectionState() == .interrupted)
    #expect(lease.outstandingPins == pins + 1)
    await reserved.close()
}

/// A session clock that never advances. After `hold()`, a sleep that is cancelled doesn't end
/// until `release()`, which ends every sleep: an exchange whose task has stopped reading then
/// can't finish draining its deadline, so it stays where §10.2 (x)'s race happens.
private final class HeldSleeps: @unchecked Sendable {
    private let lock = NSLock()
    private let start = ContinuousClock.now
    private var holding = false
    private var sleepers: [UUID: CheckedContinuation<Void, any Error>] = [:]

    var source: SessionClock {
        SessionClock(now: { self.start }, sleep: { _ in try await self.sleep() })
    }

    func hold() { lock.withLock { holding = true } }

    func release() {
        let all: [CheckedContinuation<Void, any Error>] = lock.withLock {
            holding = false
            defer { sleepers.removeAll() }
            return Array(sleepers.values)
        }
        for sleeper in all { sleeper.resume(throwing: CancellationError()) }
    }

    private func sleep() async throws {
        let id = UUID()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let cancelled = lock.withLock {
                    if Task.isCancelled, !holding { return true }
                    sleepers[id] = continuation
                    return false
                }
                if cancelled { continuation.resume(throwing: CancellationError()) }
            }
        } onCancel: {
            let sleeper = self.lock.withLock {
                self.holding ? nil : self.sleepers.removeValue(forKey: id)
            }
            sleeper?.resume(throwing: CancellationError())
        }
    }
}

/// Waits until opened; open for good after that.
private actor Latch {
    private var isOpen = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func wait() async {
        guard !isOpen else { return }
        await withCheckedContinuation { waiters.append($0) }
    }

    func open() {
        isOpen = true
        for waiter in waiters { waiter.resume() }
        waiters.removeAll()
    }
}

/// §10.2 (x), deterministically. The session acts on the cancelled caller of a stamped WRITE only
/// after the WRITE's own reader has ended (the scheduler may order them so), and the exchange is
/// held where its task has just stopped reading. The WRITE's status, arriving then, meets a
/// session that has already failed with the cancellation, which recovery reconnects; without
/// (x) it met an unknown tag, a protocol error that stops the disk.
@Test func aStatusRightAfterACancelledTaskStoppedReadingMeetsTheCancellation() async throws {
    let time = HeldSleeps()
    let target = try TaskTarget()
    let session = try ISCSISession(
        transport: target, configuration: configuration(normal: true), clock: time.source)
    try await session.login()
    let notice = Latch()
    await session.delayCancellationNotices { await notice.wait() }
    time.hold()
    let write = Task {
        try await session.execute(
            .write10(lba: 0, blocks: 1, blockSize: 512), lun: LogicalUnit(0),
            output: Data(repeating: 7, count: 512))
    }
    try await taskPhase { await target.commands.count == 1 }
    write.cancel()
    // The WRITE's reader ends with the cancellation; the session's notice of it still waits.
    try await taskPhase { await session.routableTaskCount == 0 }
    try await target.respond(to: 0)
    // The receiver takes the status, and the session gives its connection up.
    try await taskPhase { await target.closed }
    #expect(await session.terminationReason is CancellationError)
    #expect(await session.hasUnansweredMutation)
    await notice.open()
    time.release()
    await #expect(throws: CancellationError.self) { try await write.value }
    #expect(await session.state == .failed)
    #expect(await session.terminationReason is CancellationError)
}

/// §10.2 (vi): a generation whose command was withdrawn before its stamping turn left nothing
/// in the target's cache. It never keeps the disk dirty, in its own epoch or a later one, and
/// one sent before it still needs its flush.
@Test func aWithdrawnGenerationNeedsNoFlush() {
    let coverage = SynchronizationCoverage()
    let alone = coverage.beginMutation(epoch: 0)
    #expect(!coverage.isClean)
    coverage.withdraw(alone)
    coverage.endMutation(alone)
    #expect(coverage.isClean && coverage.cleanGeneration == alone)
    let sent = coverage.beginMutation(epoch: 0)
    coverage.endMutation(sent)
    let withdrawn = coverage.beginMutation(epoch: 0)
    coverage.withdraw(withdrawn)
    coverage.endMutation(withdrawn)
    #expect(!coverage.isClean && coverage.cleanGeneration == alone)
    // A flush in a later epoch doesn't cover `sent`, and the withdrawn one waits behind it.
    coverage.synchronized(through: coverage.capture(), epoch: 1)
    #expect(!coverage.isClean && coverage.cleanGeneration == alone)
    coverage.supersede([sent])
    #expect(coverage.isClean && coverage.cleanGeneration == withdrawn)
    // Withdrawn while a sent one before it is still in flight: clean once that one is flushed.
    let inFlight = coverage.beginMutation(epoch: 1)
    let next = coverage.beginMutation(epoch: 1)
    coverage.withdraw(next)
    coverage.endMutation(next)
    #expect(!coverage.isClean)
    coverage.endMutation(inFlight)
    coverage.synchronized(through: coverage.capture(), epoch: 1)
    #expect(coverage.isClean && coverage.cleanGeneration == next)
}

// MARK: - The table, the queue and the classes

private func record(
    _ tag: UInt32, _ command: SCSICommand, _ taskClass: TaskClass = .exclusive
) -> SessionTaskRecord {
    SessionTaskRecord(tag: tag, command: command, taskClass: taskClass, context: nil)
}

@Test func theTableFollowsOneTaskThroughItsPhases() throws {
    var table = SessionTaskTable()
    let write = try SCSICommand.write10(lba: 8, blocks: 2, blockSize: 512)
    #expect(table.admission(for: .exclusive, blocks: nil, limit: .serial) == .grant)
    table.insert(record(5, write))
    #expect(table.count == 1 && table.contains(5) && !table.isEmpty)
    // Admitted but not past the window: nothing is routed to it yet.
    #expect(table[5]?.phase == .reserved)
    #expect(table.routable(5) == nil && table.routableTags.isEmpty)
    for taskClass in [TaskClass.read, .write(BatchToken()), .exclusive] {
        #expect(table.admission(for: taskClass, blocks: 0..<1, limit: .serial) == .wait)
    }
    table.activate(5, write: WriteAccounting(length: 1024, requiresExactTransfer: true))
    #expect(table[5]?.phase == .issuing && table.routableTags == [5])
    table.markStamped(5, commandSequenceNumber: 41)
    #expect(table[5]?.phase == .stamped && table[5]?.commandSequenceNumber == 41)
    table.beginDataOut(5, transferTag: 73)
    #expect(table[5]?.phase == .dataOut(transferTag: 73))
    table.noteDataOut(5, payload: 512, final: false)
    #expect(table[5]?.write?.submitted == 512 && table[5]?.write?.burstComplete == false)
    table.noteDataOut(5, payload: 512, final: true)
    #expect(table[5]?.write?.submitted == 1024 && table[5]?.write?.burstComplete == true)
    table.endDataOut(5)
    #expect(table[5]?.phase == .stamped && table.routable(5) != nil)
    // Answered: no longer routed or retired, but the slot stays taken until the call ends.
    table.finish(5)
    #expect(table[5]?.phase == .answered && table[5]?.write == nil)
    #expect(table.routable(5) == nil && table.routableTags.isEmpty)
    #expect(table.admission(for: .exclusive, blocks: nil, limit: .serial) == .wait)
    #expect(table.remove(5)?.tag == 5)
    #expect(table.isEmpty && table.remove(5) == nil)
    #expect(table.admission(for: .exclusive, blocks: nil, limit: .serial) == .grant)
}

@Test func aRecordTakesItsRangeAndMutationFromTheCommand() throws {
    let cases: [(SCSICommand, Range<UInt64>?, Bool)] = [
        (try .read10(lba: 7, blocks: 3, blockSize: 512), 7..<10, false),
        (try .read16(lba: 1 << 40, blocks: 2, blockSize: 4096), (1 << 40)..<((1 << 40) + 2), false),
        (try .write10(lba: 0, blocks: 1, blockSize: 512), 0..<1, true),
        (try .write16(lba: 9, blocks: 4, blockSize: 512), 9..<13, true),
        (.synchronizeCache10(), nil, true),
        (.synchronizeCache16(), nil, true),
        (.testUnitReady(), nil, false),
        (.inquiry(), nil, false),
    ]
    for (command, blocks, mutates) in cases {
        let task = record(2, command)
        #expect(task.blocks == blocks)
        #expect(task.mutates == mutates)
    }
}

@Test func onlyADiskReadOrABatchWriteLeavesTheExclusiveClass() throws {
    let read = try SCSICommand.read16(lba: 0, blocks: 1, blockSize: 512)
    let write = try SCSICommand.write16(lba: 0, blocks: 1, blockSize: 512)
    let batch = BatchToken()
    func classify(
        _ command: SCSICommand, _ context: IssueContext?,
        attribute: CommandTransfer.TaskAttribute = .simple,
        inspection: StorageInspectionTicket? = nil
    ) -> String {
        switch TaskClass.classify(
            command: command, attribute: attribute, context: context, inspection: inspection)
        {
        case .read: "read"
        case .write(let token): token === batch ? "write" : "other write"
        case .exclusive: "exclusive"
        }
    }
    #expect(classify(read, nil) == "exclusive")
    #expect(classify(read, .disk(read)) == "read")
    #expect(classify(read, .disk(read), attribute: .ordered) == "exclusive")
    #expect(classify(write, .disk(write)) == "exclusive")
    #expect(classify(.synchronizeCache10(), .disk(.synchronizeCache10())) == "exclusive")
    #expect(classify(write, IssueContext(taskClass: .write(batch), batch: batch)) == "write")
    #expect(classify(read, IssueContext(taskClass: .write(batch), batch: batch)) == "exclusive")
    #expect(classify(.inquiry(), IssueContext(taskClass: .read)) == "exclusive")
}

@Test func theWindowQueueResumesItsWaitersInArrivalOrder() {
    var queue = WaiterQueue<Int>()
    #expect(queue.isEmpty && queue.removeAll().isEmpty)
    queue.enqueue(1)
    #expect(queue.count == 1)
    #expect(queue.removeAll() == [1])
    #expect(queue.isEmpty)
    // Test-only: two waiters, as a limit of two would allow.
    queue.enqueue(2)
    queue.enqueue(3)
    #expect(queue.removeAll() == [2, 3])
    #expect(queue.isEmpty)
}

@Test func atALimitOfTwoTheTableKeepsClassesApartAndRangesDisjoint() throws {
    // Bookkeeping only: no session admits more than one task in this stage.
    let limit = try IOConcurrency(readTasks: 2, writeTasks: 2)
    let read = try SCSICommand.read10(lba: 0, blocks: 8, blockSize: 512)
    var table = SessionTaskTable()
    table.insert(record(2, read, .read))
    #expect(table.admission(for: .read, blocks: 8..<16, limit: limit) == .grant)
    table.insert(record(3, read, .read))
    #expect(table.count(of: .read) == 2)
    #expect(table.admission(for: .read, blocks: 16..<24, limit: limit) == .wait)
    #expect(table.admission(for: .exclusive, blocks: nil, limit: limit) == .wait)
    let batch = BatchToken()
    #expect(table.admission(for: .write(batch), blocks: 0..<1, limit: limit) == .wait)
    table.activate(2, write: nil)
    table.activate(3, write: nil)
    #expect(table.routableTags == [2, 3])
    table.remove(2)
    table.remove(3)

    let write = try SCSICommand.write10(lba: 0, blocks: 8, blockSize: 512)
    table.insert(record(4, write, .write(batch)))
    #expect(table.admission(for: .write(batch), blocks: 8..<16, limit: limit) == .grant)
    #expect(table.admission(for: .write(batch), blocks: 4..<12, limit: limit) == .wait)
    #expect(table.admission(for: .write(BatchToken()), blocks: 8..<16, limit: limit) == .wait)
    #expect(table.admission(for: .read, blocks: 8..<16, limit: limit) == .wait)
    table.insert(
        record(5, try .write10(lba: 8, blocks: 8, blockSize: 512), .write(batch)))
    #expect(table.count(of: .write(batch)) == 2)
    #expect(table.admission(for: .write(batch), blocks: 16..<24, limit: limit) == .wait)
    table.remove(4)
    table.remove(5)
    #expect(table.admission(for: .exclusive, blocks: nil, limit: limit) == .grant)
}

@Test func aBatchTokenRemembersItsStopAndFrontier() {
    let batch = BatchToken()
    #expect(!batch.isStopped && batch.frontier == nil)
    batch.recordFrontier(9)
    batch.stop()
    #expect(batch.isStopped && batch.frontier == 9)
}
