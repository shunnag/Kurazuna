import Foundation
import ISCSICore
import Testing

@testable import ISCSINetwork

// Receiver liveness (I14 and §10.2 (ii)-(iv)): the receiver applies
// a SCSI task's Data-In in its routing turn and leaves R2T, status and failure in the task's own
// slot, so it never waits for the task's consumer; a target's NOP-In is answered through the
// control outbox, so the receiver never waits for the send permit either. One delivery of this
// fixture is at most one receive of the session, so PDUs delivered together are routed in one
// turn, before the consumer can take any of them.

// MARK: - Fixture

/// A target the test drives PDU by PDU. Not traced (GoldenTrace.swift).
private actor LivenessTarget: ByteTransport {
    private var logins: [Data]
    private var chunks: [Data] = []
    private var reader: CheckedContinuation<Void, Never>?
    private var heldSend: CheckedContinuation<Void, any Error>?
    private var holdOpcode: UInt8?
    private var status: UInt32 = 2
    private var expectedCommand: UInt32 = 1
    private let maximumCommand: UInt32 = 32
    private(set) var writes: [PDU] = []
    /// The opcodes of the frames of each send, in order.
    private(set) var sends: [[UInt8]] = []
    private(set) var closed = false
    /// While set, `close()` leaves a held send held: it ends only by `releaseSend()` or
    /// `failSend(_:)`, as a send still pending when the session's close returns.
    private var parksHeldSendOnClose = false
    /// While set, cancelling the task of a held send closes the connection gracefully, as
    /// `TCPTransport` does (`closeGracefullyWhenAHeldSendIsCancelled()`).
    private var closesOnCancelledSend = false
    /// What ended the connection, in order: `reset` (`reset()`), `close` (`close()`) and
    /// `gracefulClose` (a held send's task cancelled while `closesOnCancelledSend` is set).
    /// Written synchronously in the cancellation handler, which runs inside `Task.cancel()`, so
    /// the order is the session's.
    nonisolated let endings = ConnectionEndings()
    var commands: [PDU] { writes.filter { $0.opcode == 0x01 } }
    var dataOut: [PDU] { writes.filter { $0.opcode == 0x05 } }
    var pingReplies: [PDU] { writes.filter { $0.opcode == 0x00 && $0.taskTag == .max } }
    /// The session's own NOP-Out pings (idle probes).
    var probes: [PDU] { writes.filter { $0.opcode == 0x00 && $0.taskTag != .max } }
    var logout: PDU? { writes.last { $0.opcode == 0x06 } }
    var isHoldingASend: Bool { heldSend != nil }

    init(maximumBurstLength: Int = 262_144) throws {
        var logins = try loginFixtures(normal: true, maximumBurstLength: maximumBurstLength)
        for index in logins.indices {
            var bytes = Array(logins[index])
            bytes.put(UInt32(1), at: 28)
            bytes.put(maximumCommand, at: 32)
            logins[index] = Data(bytes)
        }
        self.logins = logins
    }

    func send(_ bytes: Data) async throws {
        guard !closed else { throw ProtocolError.connectionClosed }
        let frames = try FrameSplitter.frames(bytes)
        writes += frames
        sends.append(frames.map(\.opcode))
        for frame in frames {
            switch frame.opcode {
            case 0x03: enqueue(logins.removeFirst())
            case 0x01: expectedCommand &+= 1
            default: break
            }
        }
        if let holdOpcode, frames[0].opcode == holdOpcode {
            self.holdOpcode = nil
            guard closesOnCancelledSend else {
                try await withCheckedThrowingContinuation { heldSend = $0 }
                return
            }
            let endings = endings
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { heldSend = $0 }
            } onCancel: {
                endings.note("gracefulClose")
                Task { await self.endHeldSendByCancellation() }
            }
        }
    }

    /// Records the reset, then ends the connection as `close()` does. On `TCPTransport` a reset
    /// (`forceCancel()`) discards what was not yet delivered only if no graceful close came first.
    func reset() {
        endings.note("reset")
        disconnect()
    }

    func receive(maximumLength: Int) async throws -> Data {
        while chunks.isEmpty, !closed { await withCheckedContinuation { reader = $0 } }
        guard !closed else { throw ProtocolError.connectionClosed }
        let bytes = Data(chunks[0].prefix(maximumLength))
        chunks[0].removeFirst(bytes.count)
        if chunks[0].isEmpty { chunks.removeFirst() }
        return bytes
    }

    /// Records the close, then ends the connection.
    func close() {
        endings.note("close")
        disconnect()
    }

    private func disconnect() {
        closed = true
        reader?.resume()
        reader = nil
        guard !parksHeldSendOnClose else { return }
        heldSend?.resume(throwing: ProtocolError.connectionClosed)
        heldSend = nil
    }

    func parkHeldSendOnClose() { parksHeldSendOnClose = true }

    /// From now on, cancelling the task of a held send ends that send with `CancellationError`
    /// and closes the connection gracefully, recording `gracefulClose` at the cancellation, as
    /// `TCPTransport.operation`'s cancellation handler calls `connection.cancel()` at once.
    func closeGracefullyWhenAHeldSendIsCancelled() { closesOnCancelledSend = true }

    private func endHeldSendByCancellation() {
        heldSend?.resume(throwing: CancellationError())
        heldSend = nil
        disconnect()
    }

    /// Takes the frames of the next send whose first frame has this opcode, then holds the send
    /// until `releaseSend()`: its sender keeps the session's send permit meanwhile.
    func holdNextSend(of opcode: UInt8) { holdOpcode = opcode }

    func releaseSend() {
        heldSend?.resume()
        heldSend = nil
    }

    /// Ends the held send with `error`, leaving the connection open.
    func failSend(_ error: any Error) {
        heldSend?.resume(throwing: error)
        heldSend = nil
    }

    /// Makes the PDUs one receive of the initiator.
    func deliver(_ parts: [Data]) {
        enqueue(parts.reduce(Data(), +))
    }

    /// The status of `command`: GOOD, or `code` with fixed-format `sense`.
    func status(of command: PDU, code: UInt8 = 0, sense: [UInt8] = []) throws -> Data {
        var bytes = header(0x21, tag: command.taskTag)
        bytes[3] = code
        let data = sense.isEmpty ? Data() : Data([0, UInt8(sense.count)] + sense)
        return try PDU(header: bytes, data: data).encoded()
    }

    /// Data-In for the READ `command`; `final` carries GOOD status with it.
    func dataIn(of command: PDU, sequence: UInt32, offset: Int, _ data: Data, final: Bool = false)
        throws -> Data
    {
        var bytes = header(0x25, tag: command.taskTag, consuming: final)
        bytes[1] = final ? 0x81 : 0
        bytes.put(sequence, at: 36)
        bytes.put(UInt32(offset), at: 40)
        return try PDU(header: bytes, data: data).encoded()
    }

    /// An R2T for the WRITE `command`.
    func r2t(
        of command: PDU, sequence: UInt32 = 0, offset: Int = 0, length: Int,
        transferTag: UInt32 = 73
    ) throws -> Data {
        var bytes = header(0x31, tag: command.taskTag, consuming: false)
        bytes.replaceSubrange(8..<16, with: command.header[8..<16])
        bytes.put(transferTag, at: 20)
        bytes.put(sequence, at: 36)
        bytes.put(UInt32(offset), at: 40)
        bytes.put(UInt32(length), at: 44)
        return try PDU(header: bytes).encoded()
    }

    /// A target NOP-In: with a transfer tag it asks for a reply.
    func ping(transferTag: UInt32 = .max) throws -> Data {
        var bytes = header(0x20, tag: .max, consuming: false)
        bytes.put(transferTag, at: 20)
        return try PDU(header: bytes).encoded()
    }

    /// A vendor-specific asynchronous event (255), which the session acknowledges and ignores.
    func vendorEvent() throws -> Data {
        var bytes = header(0x32, tag: .max)
        bytes[36] = 255
        return try PDU(header: bytes).encoded()
    }

    /// The target drops the connection (asynchronous event 2, Parameter1 0): a reconnect.
    func dropConnection() throws -> Data {
        var bytes = header(0x32, tag: .max)
        bytes[36] = 2
        return try PDU(header: bytes).encoded()
    }

    /// A request to log out at once (asynchronous event 1).
    func logoutRequest() throws -> Data {
        var bytes = header(0x32, tag: .max)
        bytes[36] = 1
        return try PDU(header: bytes).encoded()
    }

    /// A request to renegotiate (asynchronous event 4) whose Text Request must be issued within
    /// `seconds` (Parameter3).
    func renegotiationRequest(within seconds: UInt16) throws -> Data {
        var bytes = header(0x32, tag: .max)
        bytes[36] = 4
        bytes.put(seconds, at: 42)
        return try PDU(header: bytes).encoded()
    }

    func answerLogout() throws {
        let request = try #require(logout)
        enqueue(try PDU(header: header(0x26, tag: request.taskTag)).encoded())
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
        chunks.append(bytes)
        reader?.resume()
        reader = nil
    }
}

/// The order in which a fake's connection was ended (`LivenessTarget.endings`).
final class ConnectionEndings: @unchecked Sendable {
    private let lock = NSLock()
    private var events: [String] = []
    var all: [String] { lock.withLock { events } }
    func note(_ event: String) { lock.withLock { events.append(event) } }
}

private func openSession(
    _ target: LivenessTarget, commandTimeout: Duration = .seconds(30)
) async throws -> ISCSISession {
    let session = try ISCSISession(
        transport: target, configuration: configuration(normal: true),
        commandTimeout: commandTimeout)
    try await session.login()
    return session
}

private func phase(_ condition: @Sendable () async -> Bool) async throws {
    let deadline = ContinuousClock.now.advanced(by: .seconds(5))
    while !(await condition()) {
        guard ContinuousClock.now < deadline else { throw ProtocolError.timedOut }
        try await Task.sleep(for: .milliseconds(1))
    }
}

private func pattern(_ count: Int) -> Data {
    Data((0..<count).map { UInt8(truncatingIfNeeded: $0 &* 7 &+ $0 >> 8) })
}

/// MEDIUM ERROR, WRITE ERROR (3/0Ch/00h), current.
private let writeError: [UInt8] = [0x70, 0, 3, 0, 0, 0, 0, 10, 0, 0, 0, 0, 0x0C, 0, 0, 0, 0, 0]

/// Waits until opened; open for good after that.
private actor Gate {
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

// MARK: - I14: the receiver never waits for a SCSI task's consumer

/// The READ's consumer is still inside its Command PDU's send, so it can take nothing. The
/// receiver still applies its Data-In, answers a NOP-In (the reply waits for the send permit the
/// READ holds) and routes the final status; the READ then returns all its data.
@Test func theReceiverKeepsRoutingWhileAReadsConsumerCannotTakeItsEvents() async throws {
    let target = try LivenessTarget()
    let session = try await openSession(target)
    defer { Task { await session.close() } }
    await target.holdNextSend(of: 0x01)
    let read = Task {
        try await session.execute(.read10(lba: 0, blocks: 3, blockSize: 512), lun: LogicalUnit(0))
    }
    try await phase { await target.isHoldingASend }
    let command = try #require(await target.commands.first)
    let data = pattern(1536)
    await target.deliver([
        try await target.dataIn(of: command, sequence: 0, offset: 0, data[0..<512])
    ])
    await target.deliver([try await target.ping(transferTag: 42)])
    await target.deliver([
        try await target.dataIn(of: command, sequence: 1, offset: 512, data[512..<1024]),
        try await target.dataIn(
            of: command, sequence: 2, offset: 1024, data[1024..<1536], final: true),
    ])
    try await phase {
        let routed = await session.expectedStatusSequenceNumber == 3
        let queued = await session.queuedSendCount
        return routed && queued == 1
    }
    #expect(await target.pingReplies.isEmpty)
    #expect(await session.state == .ready)
    await target.releaseSend()
    #expect(try await read.value.data == data)
    try await phase { await target.pingReplies.count == 1 }
    #expect(await target.pingReplies.first?.transferTag == 42)
    #expect(await session.state == .ready)
}

/// Data-In split across receives at arbitrary byte positions, with NOP-Ins between its PDUs, is
/// applied in the order it was routed, while the consumer can take nothing.
@Test func dataInIsAppliedInRouteOrderAcrossInterleavedReceives() async throws {
    let target = try LivenessTarget()
    let session = try await openSession(target)
    defer { Task { await session.close() } }
    await target.holdNextSend(of: 0x01)
    let read = Task {
        try await session.execute(.read10(lba: 0, blocks: 8, blockSize: 512), lun: LogicalUnit(0))
    }
    try await phase { await target.isHoldingASend }
    let command = try #require(await target.commands.first)
    let data = pattern(4096)
    var stream = Data()
    for index in 0..<4 {
        let offset = index * 1024
        stream += try await target.dataIn(
            of: command, sequence: UInt32(index), offset: offset, data[offset..<(offset + 1024)],
            final: index == 3)
        if index < 3 { stream += try await target.ping(transferTag: index == 1 ? 43 : .max) }
    }
    var cursor = stream.startIndex
    while cursor < stream.endIndex {
        let end = min(cursor + 700, stream.endIndex)
        await target.deliver([Data(stream[cursor..<end])])
        cursor = end
    }
    try await phase { await session.expectedStatusSequenceNumber == 3 }
    await target.releaseSend()
    #expect(try await read.value.data == data)
    try await phase { await target.pingReplies.count == 1 }
    #expect(await target.pingReplies.first?.transferTag == 43)
    #expect(await session.state == .ready)
}

// MARK: - (ii) NOP-Out replies through the control outbox

/// A WRITE's first send unit (32 frames of its 512 KiB burst) is held, so the WRITE holds the
/// send permit. The receiver routes a target NOP-In and then a later PDU meanwhile; the reply goes
/// out when the unit's send returns, before the WRITE's next unit.
@Test func aTargetPingIsAnsweredBetweenSendUnitsWhileAWriteHoldsThePermit() async throws {
    let target = try LivenessTarget(maximumBurstLength: 1_048_576)
    let session = try await openSession(target)
    defer { Task { await session.close() } }
    let length = 524_288
    let write = Task {
        try await session.execute(
            .write10(lba: 0, blocks: UInt32(length / 512), blockSize: 512), lun: LogicalUnit(0),
            output: pattern(length))
    }
    try await phase { await target.commands.count == 1 }
    let command = try #require(await target.commands.first)
    await target.holdNextSend(of: 0x05)
    await target.deliver([try await target.r2t(of: command, length: length)])
    try await phase { await target.isHoldingASend }
    await target.deliver([try await target.ping(transferTag: 42)])
    await target.deliver([try await target.vendorEvent()])
    // The event after the ping was routed while the reply waits for the permit.
    try await phase {
        let routed = await session.expectedStatusSequenceNumber == 3
        let queued = await session.queuedSendCount
        return routed && queued == 1
    }
    #expect(await target.pingReplies.isEmpty)
    await target.releaseSend()
    try await phase { await target.dataOut.count == 64 }
    await target.deliver([try await target.status(of: command)])
    #expect(try await write.value.data.isEmpty)
    let sends = await target.sends.suffix(5)
    #expect(
        Array(sends) == [
            [0x01], Array(repeating: 0x05, count: 32), [0x00], Array(repeating: 0x05, count: 31),
            [0x05],
        ])
    #expect(await target.pingReplies.first?.transferTag == 42)
    #expect(await session.state == .ready)
}

// MARK: - (iii) A status replaces an undelivered R2T

/// R2T and CHECK CONDITION in one receive: the status replaces the R2T before the WRITE's consumer
/// takes it, so the command fails with its own status, no Data-Out is sent, and the session stays
/// ready. Repeated, because the outcome used to depend on scheduling.
@Test func anR2TAndACheckConditionInOneReceiveEndTheWriteWithoutDataOut() async throws {
    for _ in 0..<20 {
        let target = try LivenessTarget()
        let session = try await openSession(target)
        let write = Task {
            try await session.execute(
                .write10(lba: 0, blocks: 2, blockSize: 512), lun: LogicalUnit(0),
                output: pattern(1024))
        }
        try await phase { await target.commands.count == 1 }
        let command = try #require(await target.commands.first)
        await target.deliver([
            try await target.r2t(of: command, length: 1024),
            try await target.status(of: command, code: 2, sense: writeError),
        ])
        await #expect(throws: ProtocolError.scsiFailure(status: 2, sense: Data(writeError))) {
            try await write.value
        }
        #expect(await target.dataOut.isEmpty)
        #expect(await session.state == .ready)
        #expect(await !session.hasUnansweredMutation)
        await session.close()
    }
}

// MARK: - (iv) A second R2T while the first is undelivered

/// Two R2Ts of one WRITE in one receive (MaxOutstandingR2T is 1): the second arrives while the
/// first is still in the task's slot, a protocol error that fails the session. No Data-Out is
/// sent and the WRITE stays unanswered.
@Test func twoR2TsInOneReceiveFailTheSessionBeforeAnyDataOut() async throws {
    for _ in 0..<20 {
        let target = try LivenessTarget()
        let session = try await openSession(target, commandTimeout: .seconds(2))
        let write = Task {
            try await session.execute(
                .write10(lba: 0, blocks: 2, blockSize: 512), lun: LogicalUnit(0),
                output: pattern(1024))
        }
        try await phase { await target.commands.count == 1 }
        let command = try #require(await target.commands.first)
        await target.deliver([
            try await target.r2t(of: command, sequence: 0, offset: 0, length: 512),
            try await target.r2t(
                of: command, sequence: 1, offset: 512, length: 512, transferTag: 74),
        ])
        await #expect(throws: ProtocolError.malformed("outstanding R2T")) { try await write.value }
        #expect(await session.state == .failed)
        #expect(
            (await session.terminationReason as? ProtocolError) == .malformed("outstanding R2T"))
        #expect(await target.dataOut.isEmpty)
        #expect(await session.hasUnansweredMutation)
        try await phase { await target.closed }
    }
}

/// The control outbox holds at most `controlOutboxLimit` replies. While a routing turn runs, no
/// reply can leave, so pings in one receive fill it: a full outbox is answered in order, one more
/// fails the session.
@Test func theControlOutboxIsBounded() async throws {
    let limit = ISCSISession.controlOutboxLimit
    let target = try LivenessTarget()
    let session = try await openSession(target)
    var pings: [Data] = []
    for index in 0..<limit { pings.append(try await target.ping(transferTag: UInt32(index))) }
    await target.deliver(pings)
    try await phase { await target.pingReplies.count == limit }
    #expect(await target.pingReplies.map(\.transferTag) == (0..<UInt32(limit)).map { $0 })
    #expect(await session.state == .ready)
    pings = []
    for index in 0...limit { pings.append(try await target.ping(transferTag: UInt32(index))) }
    await target.deliver(pings)
    try await phase { await session.state == .failed }
    #expect(
        (await session.terminationReason as? ProtocolError) == .limitExceeded("NOP-Out replies"))
    try await phase { await target.closed }
}

/// How the session fails while the reply to a target NOP-In is pending in its send.
enum ReplySenderFailure: CaseIterable, Sendable {
    /// The WRITE's command deadline expires (30 s, on a manual clock).
    case commandDeadline
    /// The target drops the connection (asynchronous event 2).
    case dropConnection
}

/// A WRITE is between its send units, and the reply to a target NOP-In holds the send permit
/// with its send pending, as behind a target that stopped reading, when the session fails. The
/// failure resets the connection and leaves the pending send to that reset: it never cancels the
/// reply's sender (`stopReceiving`). On `TCPTransport` cancelling a task suspended in a send
/// closes its connection gracefully at once, and a reset after that discards nothing, so the
/// WRITE's Data-Out already buffered would still reach the target after the session was given up
/// (the loopback variant is in ControlReplyResetLoopbackTests.swift, which runs only with
/// KURAZUNA_LOOPBACK_TESTS=1). This fake closes gracefully the same way and records it.
/// Network processes the reset's `forceCancel()` on the connection's queue after the call has
/// returned, so the fake's reset leaves the held send pending (`parkHeldSendOnClose()`) until
/// the session's teardown has run to its end, and only then ends it as the reset does: a
/// cancellation of the reply's sender just after the reset is recorded as a graceful close as
/// well. The WRITE then sends nothing more and stays unanswered.
@Test(.timeLimit(.minutes(1)), arguments: ReplySenderFailure.allCases)
func aFailureLeavesAPendingReplysSendToTheReset(
    _ failure: ReplySenderFailure
) async throws {
    let time = ManualSessionTime()
    let target = try LivenessTarget(maximumBurstLength: 1_048_576)
    await target.closeGracefullyWhenAHeldSendIsCancelled()
    await target.parkHeldSendOnClose()
    // `stopReceiving` releases the clock as its last step, after the reset and after anything it
    // cancels: the test marks that in `endings` as `teardownEnded`.
    let manual = time.source
    let clock = SessionClock(
        now: { manual.now }, sleep: { try await manual.sleep(until: $0) },
        releaseWhenIdle: { target.endings.note("teardownEnded") })
    let session = try ISCSISession(
        transport: target, configuration: configuration(normal: true), clock: clock)
    try await session.login()
    let length = 524_288
    let write = Task {
        try await session.execute(
            .write10(lba: 0, blocks: UInt32(length / 512), blockSize: 512), lun: LogicalUnit(0),
            output: pattern(length))
    }
    try await phase { await target.commands.count == 1 }
    let command = try #require(await target.commands.first)
    await target.holdNextSend(of: 0x05)
    await target.deliver([try await target.r2t(of: command, length: length)])
    try await phase { await target.isHoldingASend }
    await target.deliver([try await target.ping(transferTag: 42)])
    try await phase { await session.queuedSendCount == 1 }
    // The WRITE's first unit returns: the reply takes the permit and its send is held, and the
    // WRITE waits for the permit for its next unit.
    await target.holdNextSend(of: 0x00)
    await target.releaseSend()
    try await phase {
        let held = await target.isHoldingASend
        let replied = await target.pingReplies.count == 1
        let queued = await session.queuedSendCount == 1
        return held && replied && queued
    }
    #expect(await target.dataOut.count == 32)
    #expect(target.endings.all.isEmpty)
    let expected: ProtocolError
    switch failure {
    case .commandDeadline:
        expected = .timedOut
        try await phase { time.hasSleeper(after: .seconds(30)) }
        time.advance(by: .seconds(31), wakeTimers: true)
    case .dropConnection:
        expected = .targetEvent(2)
        await target.deliver([try await target.dropConnection()])
    }
    // The first teardown has run past its reset, and the reply's send is still pending, as on
    // Network until it processes the reset.
    try await phase { target.endings.all.contains("teardownEnded") }
    #expect(await target.isHoldingASend, "\(target.endings.all)")
    // Network processes the reset: the pending send ends with the connection's error. Only then
    // does the WRITE, waiting for the permit, meet the failure.
    await target.failSend(POSIXError(.ECANCELED))
    await #expect(throws: expected) { try await write.value }
    try await phase { await target.closed }
    #expect(target.endings.all.first == "reset", "\(target.endings.all)")
    #expect(!target.endings.all.contains("gracefulClose"), "\(target.endings.all)")
    #expect(await session.state == .failed)
    #expect((await session.terminationReason as? ProtocolError) == expected)
    #expect(await target.dataOut.count == 32)
    #expect(await session.hasUnansweredMutation)
    await session.close()
}

/// A session on a manual clock whose `releaseWhenIdle`, the last step of `stopReceiving`, marks
/// `teardownEnded` in the target's endings.
private func openMarkedSession(
    _ target: LivenessTarget, time: ManualSessionTime
) async throws -> ISCSISession {
    let manual = time.source
    let clock = SessionClock(
        now: { manual.now }, sleep: { try await manual.sleep(until: $0) },
        releaseWhenIdle: { target.endings.note("teardownEnded") })
    let session = try ISCSISession(
        transport: target, configuration: configuration(normal: true), clock: clock)
    try await session.login()
    return session
}

/// The caller of a stamped WRITE is cancelled while a Data-Out unit of the WRITE is pending in its
/// send, as behind a target that stopped reading. That cancellation never reaches the send: the
/// session acts on it (`callerCancelled`), and its failure resets the connection, which ends the
/// send. On `TCPTransport` a cancelled send closes its connection gracefully at once, before the
/// session has even seen the cancellation, and the reset that follows then discards nothing: the
/// Data-Out already buffered would reach the target after the session was given up (measured with
/// the loopback variant, `aGivenUpWritesPendingDataOutIsResetOverLoopback`, before this change: a
/// clean end of stream in 18 of 18 rounds). This fake closes gracefully the same way and records
/// it.
@Test(.timeLimit(.minutes(1)))
func aCancelledCallersPendingDataOutIsLeftToTheReset() async throws {
    let target = try LivenessTarget(maximumBurstLength: 1_048_576)
    await target.closeGracefullyWhenAHeldSendIsCancelled()
    let session = try await openSession(target)
    let length = 524_288
    let write = Task {
        try await session.execute(
            .write10(lba: 0, blocks: UInt32(length / 512), blockSize: 512), lun: LogicalUnit(0),
            output: pattern(length))
    }
    try await phase { await target.commands.count == 1 }
    let command = try #require(await target.commands.first)
    await target.holdNextSend(of: 0x05)
    await target.deliver([try await target.r2t(of: command, length: length)])
    try await phase { await target.isHoldingASend }
    #expect(await target.dataOut.count == 32)
    #expect(target.endings.all.isEmpty)
    write.cancel()
    await #expect(throws: CancellationError.self) { try await write.value }
    try await phase { await target.closed }
    #expect(target.endings.all.first == "reset", "\(target.endings.all)")
    #expect(!target.endings.all.contains("gracefulClose"), "\(target.endings.all)")
    #expect(!target.endings.all.contains("close"), "\(target.endings.all)")
    #expect(await session.state == .failed)
    #expect(await session.terminationReason is CancellationError)
    #expect(await target.dataOut.count == 32)
    #expect(await session.hasUnansweredMutation)
    await session.close()
}

/// The WRITE's command deadline expires while its consumer is in the send of a Data-Out unit,
/// pending as behind a target that stopped reading. The failure resets the connection, and the
/// cancellation of the exchange's work that follows it (`withDeadline`'s `cancelAll()`) never
/// reaches the send: only the reset ends it. On `TCPTransport` that cancellation, a few actor hops
/// after the reset, ended the send by its own cancellation and asked Network to close the
/// connection being reset gracefully (on loopback the send ended so in 15 of 18 rounds before this
/// change, though no clean end of stream was seen). This fake records a cancelled held send as a
/// graceful close and, as Network processes the reset after the call has returned, leaves the held
/// send pending past the reset (`parkHeldSendOnClose()`) until the exchange's work was cancelled.
@Test(.timeLimit(.minutes(1)))
func anExpiredDeadlineLeavesTheConsumersPendingSendToTheReset() async throws {
    let time = ManualSessionTime()
    let target = try LivenessTarget(maximumBurstLength: 1_048_576)
    await target.closeGracefullyWhenAHeldSendIsCancelled()
    await target.parkHeldSendOnClose()
    let session = try await openMarkedSession(target, time: time)
    let length = 524_288
    let write = Task {
        try await session.execute(
            .write10(lba: 0, blocks: UInt32(length / 512), blockSize: 512), lun: LogicalUnit(0),
            output: pattern(length))
    }
    try await phase { await target.commands.count == 1 }
    let command = try #require(await target.commands.first)
    await target.holdNextSend(of: 0x05)
    await target.deliver([try await target.r2t(of: command, length: length)])
    try await phase { await target.isHoldingASend }
    try await phase { time.hasSleeper(after: .seconds(30)) }
    #expect(target.endings.all.isEmpty)
    time.advance(by: .seconds(31), wakeTimers: true)
    // `withDeadline` disarms the command's deadline in the turn it cancels the exchange's work.
    try await phase { await session.armedDeadlineCount == 0 }
    #expect(target.endings.all.contains("teardownEnded"), "\(target.endings.all)")
    #expect(!target.endings.all.contains("gracefulClose"), "\(target.endings.all)")
    // Network processes the reset: the pending send ends with the connection's error.
    await target.failSend(POSIXError(.ECANCELED))
    await #expect(throws: ProtocolError.timedOut) { try await write.value }
    #expect(target.endings.all.first == "reset", "\(target.endings.all)")
    #expect(!target.endings.all.contains("gracefulClose"), "\(target.endings.all)")
    #expect(!target.endings.all.contains("close"), "\(target.endings.all)")
    #expect(await session.state == .failed)
    #expect((await session.terminationReason as? ProtocolError) == .timedOut)
    #expect(await target.dataOut.count == 32)
    #expect(await session.hasUnansweredMutation)
    await session.close()
}

/// The control exchange whose request is pending in its send when the target drops the connection.
enum HeldControlRequest: CaseIterable, Sendable {
    /// The Text Request of a renegotiation the target asked for (asynchronous event 4).
    case textRequest
    /// The Logout Request the target asked for (asynchronous event 1).
    case logoutRequest
}

/// The target drops the connection (asynchronous event 2) while the Text Request of a
/// renegotiation it asked for, or the Logout it asked for, is pending in its send and earlier bytes
/// may still be buffered. The failure resets the connection and then ends that exchange's task
/// (`stopNegotiating`, the target logout's task); the cancellation never reaches the send, which
/// only the reset ends. On `TCPTransport` that cancellation would ask for a graceful close just
/// after the reset (see `anExpiredDeadlineLeavesTheConsumersPendingSendToTheReset`); this fake
/// records that, and leaves the held send pending past the reset until the teardown has run to its
/// end.
@Test(.timeLimit(.minutes(1)), arguments: HeldControlRequest.allCases)
func aDroppedConnectionLeavesAPendingControlRequestToTheReset(
    _ held: HeldControlRequest
) async throws {
    let time = ManualSessionTime()
    let target = try LivenessTarget()
    await target.closeGracefullyWhenAHeldSendIsCancelled()
    await target.parkHeldSendOnClose()
    let session = try await openMarkedSession(target, time: time)
    switch held {
    case .textRequest:
        await target.holdNextSend(of: 0x04)
        await target.deliver([try await target.renegotiationRequest(within: 5)])
        try await phase {
            let holding = await target.isHoldingASend
            let negotiating = await session.textNegotiationInProgress
            return holding && negotiating
        }
    case .logoutRequest:
        await target.holdNextSend(of: 0x06)
        await target.deliver([try await target.logoutRequest()])
        try await phase {
            let holding = await target.isHoldingASend
            let closing = await session.state == .closing
            return holding && closing
        }
    }
    #expect(target.endings.all.isEmpty)
    await target.deliver([try await target.dropConnection()])
    try await phase { target.endings.all.contains("teardownEnded") }
    #expect(await target.isHoldingASend, "\(target.endings.all)")
    // Network processes the reset: the pending send ends with the connection's error.
    await target.failSend(POSIXError(.ECANCELED))
    #expect(target.endings.all.first == "reset", "\(target.endings.all)")
    #expect(!target.endings.all.contains("gracefulClose"), "\(target.endings.all)")
    #expect(!target.endings.all.contains("close"), "\(target.endings.all)")
    #expect(await session.state == .failed)
    #expect((await session.terminationReason as? ProtocolError) == .targetEvent(2))
    await session.close()
}

/// Who asks for the logout while a Text Request is pending in its send.
enum LogoutOrigin: CaseIterable, Sendable {
    /// The initiator's own `logout()`.
    case initiator
    /// The target, with asynchronous event 1 (Parameter3 0: at once).
    case target
}

/// A logout, the initiator's own or one the target asks for, while the Text Request of a
/// renegotiation the target asked for is pending in its send. The logout ends the negotiation
/// first (`stopNegotiating` cancels its task), and that cancellation never reaches the send: on a
/// healthy connection the Text Request's send completes, the Logout follows it, and the connection
/// is closed gracefully, with no reset. On `TCPTransport` the cancelled send closed the connection
/// gracefully at once, so the logout failed; a rule that force-closed on every cancelled send would
/// reset a healthy session here instead.
@Test(.timeLimit(.minutes(1)), arguments: LogoutOrigin.allCases)
func aLogoutLetsAPendingTextRequestFinishAndStaysGraceful(_ origin: LogoutOrigin) async throws {
    let target = try LivenessTarget()
    await target.closeGracefullyWhenAHeldSendIsCancelled()
    let session = try await openSession(target)
    await target.holdNextSend(of: 0x04)
    await target.deliver([try await target.renegotiationRequest(within: 5)])
    try await phase {
        let holding = await target.isHoldingASend
        let negotiating = await session.textNegotiationInProgress
        return holding && negotiating
    }
    let logout: Task<Void, any Error>
    switch origin {
    case .initiator:
        logout = Task { try await session.logout() }
    case .target:
        await target.deliver([try await target.logoutRequest()])
        logout = Task {}
    }
    // The Logout waits for the send permit the Text Request holds.
    try await phase {
        let queued = await session.queuedSendCount == 1
        return queued || target.endings.all.contains("gracefulClose")
    }
    try #require(!target.endings.all.contains("gracefulClose"), "\(target.endings.all)")
    #expect(await !session.textNegotiationInProgress)
    await target.releaseSend()
    try await phase { await target.logout != nil }
    try await target.answerLogout()
    try await logout.value
    try await phase { await target.closed }
    // Closed, and only closed: no reset, no cancelled send (a target's logout may close twice).
    #expect(
        !target.endings.all.isEmpty && target.endings.all.allSatisfy { $0 == "close" },
        "\(target.endings.all)")
    #expect(await target.sends.suffix(2) == [[0x04], [0x06]])
    switch origin {
    case .initiator:
        #expect(await session.state == .closed)
        #expect(await session.terminationReason == nil)
    case .target:
        // The session ends as the target asked, once its Logout was answered.
        #expect(await session.state == .failed)
        #expect((await session.terminationReason as? ProtocolError) == .targetEvent(1))
    }
}

// MARK: - The slot

@Test func aTasksSlotHoldsOneEventAndAStatusReplacesAnUntakenR2T() throws {
    var table = SessionTaskTable()
    let write = try SCSICommand.write10(lba: 0, blocks: 2, blockSize: 512)
    table.insert(SessionTaskRecord(tag: 5, command: write, taskClass: .exclusive, context: nil))
    table.activate(5, write: WriteAccounting(length: 1024, requiresExactTransfer: true))
    #expect(table.takeEvent(5) == nil)
    #expect(try table.post(.r2t([]), to: 5) == nil)
    // §10.2 (iv): a second R2T while the first is in the slot; the slot keeps the first.
    #expect(throws: ProtocolError.malformed("outstanding R2T")) { try table.post(.r2t([]), to: 5) }
    #expect(table[5]?.pending?.isR2T == true)
    #expect(table.routable(5) != nil)
    // §10.2 (iii): the status replaces the R2T and ends the task's routing.
    let status = ProtocolError.scsiFailure(status: 2, sense: Data(writeError))
    #expect(try table.post(.failure(status), to: 5) == nil)
    #expect(table.routable(5) == nil && table[5]?.statusFailure == status)
    guard case .failure(let error)? = table.takeEvent(5) else {
        Issue.record("The status did not replace the R2T")
        return
    }
    #expect(error as? ProtocolError == status)
    #expect(table.takeEvent(5) == nil)
    // A failure that is not a status ends the task's routing but describes no status.
    table.insert(SessionTaskRecord(tag: 6, command: write, taskClass: .exclusive, context: nil))
    table.activate(6, write: nil)
    _ = try table.post(.failure(ProtocolError.malformed("SCSI response")), to: 6)
    #expect(table.routable(6) == nil && table[6]?.statusFailure == nil)
    table.finish(6)
    #expect(table[6]?.pending == nil)
}

/// A6: only the task's own status is taken ahead of the session's failure (`takeStatus`). An
/// R2T or a protocol error its own PDU caused stays in the slot for `takeEvent`.
@Test func onlyATasksOwnStatusIsTakenAheadOfTheSessionsFailure() throws {
    var table = SessionTaskTable()
    let write = try SCSICommand.write10(lba: 0, blocks: 2, blockSize: 512)
    table.insert(SessionTaskRecord(tag: 5, command: write, taskClass: .exclusive, context: nil))
    table.activate(5, write: WriteAccounting(length: 1024, requiresExactTransfer: true))
    #expect(table.takeStatus(5) == nil)
    _ = try table.post(.r2t([]), to: 5)
    #expect(table.takeStatus(5) == nil)
    #expect(table[5]?.pending?.isR2T == true)
    let status = ProtocolError.scsiFailure(status: 2, sense: Data(writeError))
    _ = try table.post(.failure(status), to: 5)
    guard case .failure(let error)? = table.takeStatus(5) else {
        Issue.record("The task's own status was not taken")
        return
    }
    #expect(error as? ProtocolError == status)
    #expect(table[5]?.pending == nil)
    table.insert(SessionTaskRecord(tag: 6, command: write, taskClass: .exclusive, context: nil))
    table.activate(6, write: nil)
    _ = try table.post(.failure(ProtocolError.malformed("SCSI response")), to: 6)
    #expect(table.takeStatus(6) == nil)
    guard case .failure(let failure)? = table.takeEvent(6) else {
        Issue.record("The protocol error left the slot")
        return
    }
    #expect(failure as? ProtocolError == .malformed("SCSI response"))
}

// MARK: - Interactions

/// §10.2 (vi), (x) and I14: the status of a stamped SYNCHRONIZE CACHE is routed into its slot
/// while its consumer is still in the Command PDU's send, and its caller is cancelled. Whether
/// the session acts on the cancellation before or after the consumer resumes, the consumer never
/// takes the status: the call ends with the cancellation, the session fails with it (a reconnect,
/// never a protocol error) and the mutation stays unanswered for recovery to order.
@Test(arguments: [false, true])
func aStatusRoutedForACancelledCallerIsNotTaken(_ noticeFirst: Bool) async throws {
    let target = try LivenessTarget()
    let session = try await openSession(target)
    let notice = Gate()
    await session.delayCancellationNotices { await notice.wait() }
    await target.holdNextSend(of: 0x01)
    let sync = Task { try await session.execute(.synchronizeCache10(), lun: LogicalUnit(0)) }
    try await phase { await target.isHoldingASend }
    let command = try #require(await target.commands.first)
    await target.deliver([try await target.status(of: command)])
    try await phase { await session.expectedStatusSequenceNumber == 3 }
    sync.cancel()
    if noticeFirst {
        await notice.open()
        try await phase { await target.closed }
        await target.releaseSend()
        await #expect(throws: CancellationError.self) { try await sync.value }
    } else {
        await target.releaseSend()
        await #expect(throws: CancellationError.self) { try await sync.value }
        await notice.open()
    }
    #expect(await session.state == .failed)
    #expect(await session.terminationReason is CancellationError)
    #expect(await session.hasUnansweredMutation)
}

/// A status and the cancellation of its caller race while the consumer waits in its slot, the
/// cancellation sent with the status or just after it. Whichever the session sees first (both
/// orders occur: the consumer takes the status or not), it never takes the status for a protocol
/// error, and the consumer's wait ends once (a continuation resumed twice would trap).
@Test func aStatusRacingTheCancellationOfAWaitingConsumerIsNeverAProtocolError() async throws {
    for round in 0..<60 {
        let target = try LivenessTarget()
        let session = try await openSession(target)
        let sync = Task { try await session.execute(.synchronizeCache10(), lun: LogicalUnit(0)) }
        try await phase { await target.commands.count == 1 }
        let command = try #require(await target.commands.first)
        let status = try await target.status(of: command)
        if round.isMultiple(of: 2) {
            async let delivered: Void = target.deliver([status])
            sync.cancel()
            await delivered
        } else {
            // The status first: routed, and its consumer woken, before or after the cancellation.
            await target.deliver([status])
            for _ in 0..<round % 7 { await Task.yield() }
            sync.cancel()
        }
        let outcome = await sync.result
        let reason = await session.terminationReason
        switch outcome {
        case .success:
            #expect(reason == nil)
            #expect(await !session.hasUnansweredMutation)
        case .failure(let error):
            #expect(error is CancellationError)
            #expect(reason is CancellationError)
        }
        await session.close()
    }
}

/// A status and the target's request to log out in one receive: the command ends with its own
/// status, the mutation is answered, and the session then ends at the target's request. This pins
/// behaviour the session already had before receiver liveness, when the receiver waited for the
/// consumer to take the status before it routed the request; not a change of receiver liveness.
@Test func aStatusRoutedBeforeALogoutRequestInTheSameReceiveIsTaken() async throws {
    for _ in 0..<20 {
        let target = try LivenessTarget()
        let session = try await openSession(target)
        let sync = Task { try await session.execute(.synchronizeCache10(), lun: LogicalUnit(0)) }
        try await phase { await target.commands.count == 1 }
        let command = try #require(await target.commands.first)
        await target.deliver([
            try await target.status(of: command, code: 2, sense: writeError),
            try await target.logoutRequest(),
        ])
        await #expect(throws: ProtocolError.scsiFailure(status: 2, sense: Data(writeError))) {
            try await sync.value
        }
        #expect(await !session.hasUnansweredMutation)
        try await phase { await target.logout != nil }
        try await target.answerLogout()
        try await phase { await session.state == .failed }
        #expect((await session.terminationReason as? ProtocolError) == .targetEvent(1))
    }
}

// MARK: - A6: a routed status wins over a later failure of the session

/// Where the consumer of a mutation is when its status and a session failure arrive together.
enum StatusConsumer: CaseIterable, Sendable {
    /// A SYNCHRONIZE CACHE(10) whose Command PDU was sent: its consumer waits in its slot.
    case waiting
    /// A SYNCHRONIZE CACHE(10) still inside its Command PDU's send.
    case inCommandSend
    /// A WRITE(10) still inside the send of its R2T's final (F) Data-Out PDU.
    case inFinalDataOutSend
}

/// Starts the mutation `consumer` names and returns its call and Command PDU once its consumer
/// is where `consumer` says.
private func startMutation(
    _ consumer: StatusConsumer, on session: ISCSISession, at target: LivenessTarget
) async throws -> (call: Task<SCSIResult, any Error>, command: PDU) {
    if consumer == .inCommandSend { await target.holdNextSend(of: 0x01) }
    let call = Task {
        if consumer == .inFinalDataOutSend {
            return try await session.execute(
                .write10(lba: 0, blocks: 2, blockSize: 512), lun: LogicalUnit(0),
                output: pattern(1024))
        }
        return try await session.execute(.synchronizeCache10(), lun: LogicalUnit(0))
    }
    try await phase { await target.commands.count == 1 }
    let command = try #require(await target.commands.first)
    switch consumer {
    case .waiting:
        for _ in 0..<10 { await Task.yield() }
    case .inCommandSend:
        try await phase { await target.isHoldingASend }
    case .inFinalDataOutSend:
        await target.holdNextSend(of: 0x05)
        await target.deliver([try await target.r2t(of: command, length: 1024)])
        try await phase { await target.isHoldingASend }
        #expect(await target.dataOut.map { $0.flags & 0x80 } == [0x80])
    }
    return (call, command)
}

/// Expects the call to end with the status `good` names: GOOD returns, CHECK CONDITION throws its
/// `scsiFailure`.
private func expectOwnStatus(_ call: Task<SCSIResult, any Error>, good: Bool) async throws {
    if good {
        #expect(try await call.value.data.isEmpty)
    } else {
        await #expect(throws: ProtocolError.scsiFailure(status: 2, sense: Data(writeError))) {
            try await call.value
        }
    }
}

/// The task's own status, then the target's drop-connection event, in one receive: the status
/// is routed into the task's slot before the event fails the session. Wherever its consumer is
/// (in its slot, or in a send the failed session then ends), the call ends with that status:
/// a CHECK CONDITION throws its `scsiFailure` and GOOD returns, and in both the mutation is
/// answered. The session still fails with the event, a reconnect. Otherwise recovery would take
/// the failure for a lost answer and send the command again, masking a status that called for
/// a stop. Repeated, because the consumer's turn and the receiver's interleave.
@Test(arguments: StatusConsumer.allCases, [false, true])
func aStatusRoutedBeforeASessionFailureInTheSameReceiveIsTheCallsOutcome(
    _ consumer: StatusConsumer, _ good: Bool
) async throws {
    for _ in 0..<10 {
        let target = try LivenessTarget()
        let session = try await openSession(target)
        let (call, command) = try await startMutation(consumer, on: session, at: target)
        await target.deliver([
            try await target.status(of: command, code: good ? 0 : 2, sense: good ? [] : writeError),
            try await target.dropConnection(),
        ])
        try await expectOwnStatus(call, good: good)
        #expect(await !session.hasUnansweredMutation)
        try await phase { await target.closed }
        #expect(await session.state == .failed)
        #expect((await session.terminationReason as? ProtocolError) == .targetEvent(2))
    }
}

/// The consumer's own send (its Command PDU, or its final Data-Out) fails after route() validated
/// the task's status. The call still ends with that status, and the session its send failed is
/// torn down as before: its connection is closed, not left open with its receiver running.
@Test(arguments: [StatusConsumer.inCommandSend, .inFinalDataOutSend], [false, true])
func aStatusRoutedBeforeItsConsumersOwnSendFailsIsTheCallsOutcome(
    _ consumer: StatusConsumer, _ good: Bool
) async throws {
    for _ in 0..<5 {
        let target = try LivenessTarget()
        let session = try await openSession(target)
        let (call, command) = try await startMutation(consumer, on: session, at: target)
        await target.deliver([
            try await target.status(of: command, code: good ? 0 : 2, sense: good ? [] : writeError)
        ])
        try await phase { await session.expectedStatusSequenceNumber == 3 }
        await target.failSend(POSIXError(.EPIPE))
        try await expectOwnStatus(call, good: good)
        #expect(await !session.hasUnansweredMutation)
        try await phase { await target.closed }
        #expect(await session.state == .failed)
        #expect((await session.terminationReason as? POSIXError) == POSIXError(.EPIPE))
        await session.close()
    }
}

// MARK: - §10.2 (xi): a routed status survives the close of its failed session

/// How a failed session's termination handler closes it: `RecoveringSession.recover` calls
/// `closeGracefully()`, which for a failed session is `close()`, from a task of its own.
enum RecoveryClose: CaseIterable, Sendable {
    /// In the task the handler starts.
    case atOnce
    /// After two more actor hops, as `recover` is reached through several.
    case afterTwoHops
}

/// How the consumer's own send ends when its status and the session's failure arrive while it
/// is still in that send.
enum ConsumerSendEnding: CaseIterable, Sendable {
    /// Only the close of the connection ends it, with an error, as Network.framework ends a send
    /// still pending when its connection is cancelled.
    case failsAtTheClose
    /// It returns normally once the status was routed, before or after the session is closed:
    /// the bytes left before the connection went away.
    case returnsOnceAnswered
    /// It is still pending when the session's close returns, and fails afterwards.
    case failsAfterTheClose
}

struct ClosedAfterFailure: Sendable, CustomStringConvertible {
    let consumer: StatusConsumer
    /// Nil for a consumer waiting in its slot.
    let send: ConsumerSendEnding?
    let close: RecoveryClose

    var description: String { "\(consumer) \(send.map { "\($0)" } ?? "-") \(close)" }
}

let closedAfterFailureSettings: [ClosedAfterFailure] = StatusConsumer.allCases.flatMap {
    consumer in
    let sends: [ConsumerSendEnding?] =
        consumer == .waiting ? [nil] : ConsumerSendEnding.allCases.map { $0 }
    return sends.flatMap { send in
        RecoveryClose.allCases.map { ClosedAfterFailure(consumer: consumer, send: send, close: $0) }
    }
}

private actor Hop {
    func touch() {}
}

/// The task's own status, then the target's drop-connection event, in one receive; the session's
/// termination handler then closes the failed session as recovery does. Wherever the consumer is,
/// and however its own send ends, the call ends with its status (GOOD returns, CHECK CONDITION
/// throws its `scsiFailure`) and the mutation is answered: the close of a session that had
/// already failed is not a deliberate close, and the send's error, which the failure itself
/// caused by resetting the transport, does not replace the status either.
@Test(arguments: closedAfterFailureSettings, [false, true])
func aRoutedStatusIsTheCallsOutcomeWhenItsFailedSessionIsClosed(
    _ setting: ClosedAfterFailure, _ good: Bool
) async throws {
    for _ in 0..<20 {
        let target = try LivenessTarget()
        if setting.send == .returnsOnceAnswered || setting.send == .failsAfterTheClose {
            await target.parkHeldSendOnClose()
        }
        let session = try await openSession(target)
        let hop = Hop()
        let hops = setting.close == .afterTwoHops ? 2 : 0
        await session.setTerminationHandler { _ in
            Task {
                for _ in 0..<hops {
                    await hop.touch()
                    _ = await session.state
                }
                _ = await session.closeGracefully()
            }
        }
        let (call, command) = try await startMutation(setting.consumer, on: session, at: target)
        await target.deliver([
            try await target.status(of: command, code: good ? 0 : 2, sense: good ? [] : writeError),
            try await target.dropConnection(),
        ])
        switch setting.send {
        case nil, .failsAtTheClose?: break
        case .returnsOnceAnswered?:
            try await phase { await session.expectedStatusSequenceNumber ?? 0 >= 3 }
            await target.releaseSend()
        case .failsAfterTheClose?:
            try await phase { await session.state == .closed }
            await target.failSend(POSIXError(.ECANCELED))
        }
        try await expectOwnStatus(call, good: good)
        #expect(await !session.hasUnansweredMutation)
        try await phase { await session.state == .closed }
        #expect((await session.terminationReason as? ProtocolError) == .targetEvent(2))
        await session.close()
    }
}

/// A deliberate close of a ready session, such as an ejection, still ends a call that waits for
/// its status with `connectionClosed`, and the mutation stays unanswered.
@Test func aDeliberateCloseEndsACallWaitingForItsStatus() async throws {
    let target = try LivenessTarget()
    let session = try await openSession(target)
    let (call, _) = try await startMutation(.waiting, on: session, at: target)
    await session.close()
    await #expect(throws: ProtocolError.connectionClosed) { try await call.value }
    #expect(await session.hasUnansweredMutation)
    #expect(await session.terminationReason == nil)
}

/// A deliberate close of a ready session wins over a status route() validated but the consumer,
/// still in its own send, has not taken: the call ends with `connectionClosed`, as before.
@Test(arguments: [StatusConsumer.inCommandSend, .inFinalDataOutSend], [false, true])
func aDeliberateCloseWinsOverAStatusItsConsumerHasNotTaken(
    _ consumer: StatusConsumer, _ good: Bool
) async throws {
    let target = try LivenessTarget()
    let session = try await openSession(target)
    let (call, command) = try await startMutation(consumer, on: session, at: target)
    await target.deliver([
        try await target.status(of: command, code: good ? 0 : 2, sense: good ? [] : writeError)
    ])
    try await phase { await session.expectedStatusSequenceNumber == 3 }
    #expect(await session.state == .ready)
    await session.close()
    await #expect(throws: ProtocolError.connectionClosed) { try await call.value }
    #expect(await session.terminationReason == nil)
    // The status was not taken, so it left the slot with the call (`finish`) and the mutation
    // counts as unanswered again: `takeOwnStatus` removes the tag only after its checks pass.
    #expect(await session.hasUnansweredMutation)
}

/// The command's own deadline still wins over its routed status: the status arrives while the
/// consumer is held in its send, and the send outlasts the command deadline (30 s, on a manual
/// clock).
@Test(arguments: [StatusConsumer.inCommandSend, .inFinalDataOutSend])
func anExpiredDeadlineWinsOverAStatusItsConsumerHasNotTaken(_ consumer: StatusConsumer)
    async throws
{
    let time = ManualSessionTime()
    let target = try LivenessTarget()
    let session = try ISCSISession(
        transport: target, configuration: configuration(normal: true), clock: time.source)
    try await session.login()
    let (call, command) = try await startMutation(consumer, on: session, at: target)
    await target.deliver([try await target.status(of: command)])
    try await phase { await session.expectedStatusSequenceNumber == 3 }
    try await phase { time.hasSleeper(after: .seconds(30)) }
    #expect(await session.state == .ready)
    time.advance(by: .seconds(31), wakeTimers: true)
    await #expect(throws: ProtocolError.timedOut) { try await call.value }
    #expect((await session.terminationReason as? ProtocolError) == .timedOut)
    await session.close()
}

/// A deadline of the session other than the command's own, which expires while the consumer is
/// held in its send after route() validated the task's status.
enum OtherDeadline: CaseIterable, Sendable {
    /// The target's request to log out (event 1, Parameter3 0): the Logout, queued behind the
    /// consumer's send, must be issued within 5 s. `targetLogout` keeps it after the session
    /// fails.
    case requestedLogout
    /// The target's request to renegotiate (event 4, Parameter3 3): the Text Request, queued
    /// behind the consumer's send, must be issued within 3 s. The session's failure clears it.
    case textNegotiation
    /// An idle probe sent before the command and still unanswered: its NOP-In is due within 5 s
    /// (`heartbeatTimeout`), an entry in `deadlines` beside the command's. The probe's exchange
    /// removes it when the session's failure ends the probe.
    case idleProbe
}

struct OtherDeadlineExpiry: Sendable, CustomStringConvertible {
    let deadline: OtherDeadline
    let consumer: StatusConsumer
    /// Whether the expiry fails the session (`timedOut`) before the consumer's send ends, the
    /// transport reset that failure performs ending the send with an error. Otherwise the deadline
    /// has passed but nothing has acted on it yet when the send returns, so the consumer's own
    /// check is the first to meet it.
    let failsTheSessionFirst: Bool

    var description: String {
        "\(deadline) \(consumer) \(failsTheSessionFirst ? "failedTheSession" : "notYetActedOn")"
    }
}

let otherDeadlineExpiries: [OtherDeadlineExpiry] = OtherDeadline.allCases.flatMap { deadline in
    [StatusConsumer.inCommandSend, .inFinalDataOutSend].flatMap { consumer in
        [false, true].map {
            OtherDeadlineExpiry(deadline: deadline, consumer: consumer, failsTheSessionFirst: $0)
        }
    }
}

/// §10.2 (xi): only the command's own deadline replaces its routed status; no other deadline of
/// the session does. The task's status is routed while its consumer is held in its send; then a
/// requested logout's, a Text negotiation's or an idle probe's deadline expires, on a manual
/// clock, before the command deadline (30 s from its stamping). The call ends with its own status
/// (GOOD returns, CHECK CONDITION throws its `scsiFailure`) and the mutation is answered, whether
/// the expiry has already failed the session or nothing has acted on it yet; the expiry still
/// fails the session with `timedOut`. A `timedOut` from another deadline would make recovery
/// reconnect and send the command again, masking its status (A6). Once the expiry has failed the
/// session, the requested logout's deadline is still recorded, the negotiation's is cleared with
/// the failure, and the probe's entry stays only until the probe's exchange ends, which races with
/// the consumer. For those two, the cases where nothing has acted on the expiry yet are the ones
/// that meet the deadline; the others pin the precedence over the failure their own expiry caused.
@Test(arguments: otherDeadlineExpiries, [false, true])
func anotherDeadlineThanTheCommandsDoesNotReplaceItsRoutedStatus(
    _ setting: OtherDeadlineExpiry, _ good: Bool
) async throws {
    for _ in 0..<10 {
        let time = ManualSessionTime()
        let target = try LivenessTarget()
        let session = try ISCSISession(
            transport: target, configuration: configuration(normal: true), clock: time.source)
        try await session.login()
        if setting.deadline == .idleProbe {
            // Idle for `heartbeatInterval` (10 s): the probe goes out, due back by 15 s. It holds
            // no task slot, so the command below is admitted beside it.
            try await phase { time.hasSleeper(after: .seconds(10)) }
            time.advance(by: .seconds(10), wakeTimers: true)
            try await phase { await target.probes.count == 1 }
            try await phase { time.hasSleeper(after: .seconds(15)) }
        }
        let (call, command) = try await startMutation(setting.consumer, on: session, at: target)
        await target.deliver([
            try await target.status(of: command, code: good ? 0 : 2, sense: good ? [] : writeError)
        ])
        try await phase { await session.expectedStatusSequenceNumber == 3 }
        let step: Duration
        switch setting.deadline {
        case .requestedLogout:
            await target.deliver([try await target.logoutRequest()])
            try await phase { time.hasSleeper(after: .seconds(5)) }
            try await phase { await session.queuedSendCount == 1 }
            step = .seconds(6)
        case .textNegotiation:
            await target.deliver([try await target.renegotiationRequest(within: 3)])
            try await phase { time.hasSleeper(after: .seconds(3)) }
            try await phase { await session.queuedSendCount == 1 }
            step = .seconds(4)
        case .idleProbe:
            step = .seconds(6)
        }
        // The Logout or the Text Request waits for the send permit the consumer holds, past its
        // own admission check, so only the consumer's check or the deadline's watchdog can meet
        // the expiry below.
        #expect(await target.isHoldingASend)
        time.advance(by: step, wakeTimers: setting.failsTheSessionFirst)
        if setting.failsTheSessionFirst {
            try await phase { await session.state == .failed }
            #expect((await session.terminationReason as? ProtocolError) == .timedOut)
        } else {
            #expect(await session.state != .failed)
            await target.releaseSend()
        }
        try await expectOwnStatus(call, good: good)
        #expect(await !session.hasUnansweredMutation)
        // Whatever has not acted on the expiry yet does now.
        time.advance(by: .zero, wakeTimers: true)
        try await phase { await session.state == .failed }
        #expect((await session.terminationReason as? ProtocolError) == .timedOut)
        await session.close()
    }
}

/// The command's own deadline also wins when the consumer's own check is the first to meet it
/// (`taskDeadlines`): the deadline has passed but its watchdog has not acted when the consumer's
/// send returns. GOOD or CHECK CONDITION alike, the call ends with `timedOut`, its status is not
/// taken, so the mutation stays unanswered, and the session fails with `timedOut`.
@Test(arguments: [StatusConsumer.inCommandSend, .inFinalDataOutSend], [false, true])
func theCommandsOwnDeadlineWinsWhenItsConsumerMeetsItFirst(
    _ consumer: StatusConsumer, _ good: Bool
) async throws {
    let time = ManualSessionTime()
    let target = try LivenessTarget()
    let session = try ISCSISession(
        transport: target, configuration: configuration(normal: true), clock: time.source)
    try await session.login()
    let (call, command) = try await startMutation(consumer, on: session, at: target)
    await target.deliver([
        try await target.status(of: command, code: good ? 0 : 2, sense: good ? [] : writeError)
    ])
    try await phase { await session.expectedStatusSequenceNumber == 3 }
    try await phase { time.hasSleeper(after: .seconds(30)) }
    time.advance(by: .seconds(31))
    #expect(await session.state == .ready)
    await target.releaseSend()
    await #expect(throws: ProtocolError.timedOut) { try await call.value }
    #expect(await session.hasUnansweredMutation)
    #expect((await session.terminationReason as? ProtocolError) == .timedOut)
    await session.close()
}

// MARK: - §10.2 (xi) through RecoveringSession

/// Where the mutation answered just before its connection drops is, and how its last send ends.
struct AnsweredBeforeTheDrop: Sendable, CustomStringConvertible {
    /// A WRITE answered on its final Data-Out PDU, or a SYNCHRONIZE CACHE on its Command PDU.
    let write: Bool
    let hold: RecoveryBacking.SenseThenDropSendHold
    let holdName: String

    var description: String { "\(write ? "WRITE" : "SYNCHRONIZE CACHE") \(holdName)" }
}

let answeredBeforeTheDropSettings: [AnsweredBeforeTheDrop] = [false, true].flatMap { write in
    [
        AnsweredBeforeTheDrop(write: write, hold: .none, holdName: "returnsAtOnce"),
        AnsweredBeforeTheDrop(
            write: write, hold: .untilClose(cap: .seconds(5)), holdName: "heldUntilClose"),
        AnsweredBeforeTheDrop(write: write, hold: .returnsOnceRead, holdName: "returnsOnceRead"),
    ]
}

/// The target answers a WRITE or a SYNCHRONIZE CACHE (GOOD, or MEDIUM ERROR, WRITE ERROR) and at
/// once drops the connection (event 2), in one segment. The send that carried the command, or the
/// WRITE's final Data-Out, returns at once, ends only with the close of the connection, or
/// returns normally once the status was read (even after the close). The caller gets the
/// command's own outcome, not a reconnection and a resend; recovery reconnects for later I/O,
/// and since the mutation was answered, the new connection carries no ordering barrier and the
/// command is not sent again.
@Test(arguments: answeredBeforeTheDropSettings, [false, true])
func aMutationAnsweredJustBeforeItsConnectionDropsEndsWithItsStatus(
    _ setting: AnsweredBeforeTheDrop, _ good: Bool
) async throws {
    let sense: [UInt8] = [0x72, 3, 0x0C, 0, 0, 0, 0, 0]
    let opcode: UInt8 = setting.write ? 0x2A : 0x35
    for round in 0..<30 {
        let f = try await RecoveryFixture()
        f.backing.setSenseThenDropSendHold(setting.hold)
        let fault: RecoveryBacking.Fault = good ? .goodThenDrop : .senseThenDrop(sense: sense)
        let disk = f.disk
        let call: Task<Void, any Error>
        if setting.write {
            f.backing.arm(fault, on: 0x2A, phase: .dataOut)
            call = Task { try await disk.write(offset: 0, data: Data(repeating: 0xA5, count: 512)) }
        } else {
            markUnsynchronizedWrite(disk)
            f.backing.arm(fault, on: 0x35)
            call = Task { try await disk.synchronize() }
        }
        let recovering = f.recovering
        let outcome = Outcome<Void>()
        Task { outcome.finish(await call.result) }
        try await recoveryPhase("the call to end, or to wait for a new session") {
            if outcome.value != nil { return true }
            return await recovering.waitingCount > 0
        }
        guard let result = outcome.value else {
            Issue.record("Round \(round): the command waits to be sent again on a new session")
            try await f.releaseNextAttempt()
            _ = await call.result
            await f.disk.close()
            return
        }
        switch result {
        case .success: #expect(good, "Round \(round): a CHECK CONDITION was lost")
        case .failure(let error):
            #expect(
                !good && (error as? ProtocolError) == .scsiFailure(status: 2, sense: Data(sense)),
                "Round \(round): \(error)")
        }
        let ending = f.backing.senseThenDropSendEndings
        switch setting.hold {
        case .untilClose: #expect(ending == ["closed"], "Round \(round)")
        case .returnsOnceRead: #expect(ending == ["read"], "Round \(round)")
        default: #expect(ending.isEmpty, "Round \(round)")
        }
        // The drop's Time2Wait, then the new session is adopted.
        try await f.releaseNextAttempt()
        try await f.waitForHealth(.ready)
        let sent = f.backing.wire(on: 1).filter { !$0.contains("->") && $0 != "reset" }
        #expect(sent == ["login", "0x12", "0x9E", "0x5A", "0x12", "0x12"], "Round \(round)")
        #expect(f.opcodes.filter { $0 == opcode }.count == 1, "Round \(round)")
        await f.disk.close()
    }
}

private final class Outcome<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var result: Result<Value, any Error>?
    var value: Result<Value, any Error>? { lock.withLock { result } }
    func finish(_ value: Result<Value, any Error>) { lock.withLock { result = value } }
}
