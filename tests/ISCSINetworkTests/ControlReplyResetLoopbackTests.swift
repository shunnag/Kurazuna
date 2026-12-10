import Foundation
import ISCSICore
import Network
import Testing

@testable import ISCSINetwork

// The loopback variants of `aFailureLeavesAPendingReplysSendToTheReset`,
// `aCancelledCallersPendingDataOutIsLeftToTheReset` and
// `anExpiredDeadlineLeavesTheConsumersPendingSendToTheReset` (ReceiverLivenessTests.swift): the
// same teardown checked on the real Network.framework, where it decides whether bytes already
// buffered for the target are discarded. The peer answers the
// login, then reads nothing until the session has failed, and reports how its stream ended: a
// reset (RST) discards what the initiator had buffered, a clean end of stream (FIN) after a
// graceful close delivers it.
//
// It opens a real socket, so it stays out of the deterministic suite (`make test`, a plain
// `swift test`): it runs only with KURAZUNA_LOOPBACK_TESTS=1 (`swift test --filter OverLoopback`).

/// How the peer's stream ended once it read again.
private enum PeerEnding: Equatable {
    /// With an error after `bytes`, as a reset (RST) ends it.
    case reset(bytes: Int, error: String)
    /// Cleanly after `bytes`, as a graceful close (FIN) ends it.
    case end(bytes: Int)
    /// Not at all within the limit, after `bytes`.
    case open(bytes: Int)
}

/// A loopback target that accepts one connection and only reads when asked.
private final class SilentLoopbackPeer: @unchecked Sendable {
    private let listener: NWListener
    private let queue = DispatchQueue(label: "dev.soba.iscsi.test.silent-peer")
    private let lock = NSLock()
    private var accepted: NWConnection?
    /// The error the accepted connection failed with, such as a reset by the initiator.
    private var failure: String?
    private var gaveUp = false
    private var stateLog: [String] = []
    var states: [String] { lock.withLock { stateLog } }

    init() throws {
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        listener = try NWListener(using: parameters)
    }

    func start() async throws -> Portal {
        let port: UInt16 = try await withCheckedThrowingContinuation { continuation in
            let once = Once<UInt16>(continuation)
            listener.stateUpdateHandler = { [listener] state in
                switch state {
                case .ready:
                    if let port = listener.port?.rawValue {
                        once.finish(.success(port))
                    } else {
                        once.finish(.failure(ProtocolError.invalidState))
                    }
                case .failed(let error): once.finish(.failure(error))
                case .cancelled: once.finish(.failure(ProtocolError.connectionClosed))
                default: break
                }
            }
            listener.newConnectionHandler = { [weak self] connection in
                guard let self else { return connection.cancel() }
                self.lock.withLock { self.accepted = connection }
                connection.stateUpdateHandler = { [weak self, weak connection] state in
                    self?.lock.withLock { self?.stateLog.append("\(state)") }
                    guard case .failed(let error) = state else { return }
                    self?.lock.withLock { self?.failure = "\(error)" }
                    // A failed connection completes no receive until it is cancelled.
                    connection?.cancel()
                }
                connection.start(queue: self.queue)
            }
            listener.start(queue: queue)
        }
        return try Portal(host: "127.0.0.1", port: port)
    }

    var hasConnection: Bool { lock.withLock { accepted != nil } }

    private var connection: NWConnection {
        get throws {
            guard let connection = lock.withLock({ accepted }) else {
                throw ProtocolError.invalidState
            }
            return connection
        }
    }

    /// Reads one login-phase frame (no digests): its header, then its AHS and padded data.
    func readFrame() async throws -> Data {
        let header = try await receive(exactly: 48)
        let length = Int(header[5]) << 16 | Int(header[6]) << 8 | Int(header[7])
        let rest = Int(header[4]) * 4 + (length + 3) / 4 * 4
        return rest == 0 ? header : header + (try await receive(exactly: rest))
    }

    func write(_ data: Data) async throws {
        let connection = try self.connection
        try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<Void, any Error>) in
            connection.send(
                content: data,
                completion: .contentProcessed { error in
                    if let error {
                        continuation.resume(throwing: error)
                    } else {
                        continuation.resume()
                    }
                })
        }
    }

    /// Reads everything until the stream ends, or gives up after `limit` by cancelling the
    /// connection.
    func drain(within limit: Duration) async throws -> PeerEnding {
        let connection = try self.connection
        let timer = Task { [weak self] in
            do { try await Task.sleep(for: limit) } catch { return }
            self?.lock.withLock { self?.gaveUp = true }
            connection.cancel()
        }
        defer { timer.cancel() }
        var bytes = 0
        while true {
            let (count, complete, error) = await withCheckedContinuation {
                (continuation: CheckedContinuation<(Int, Bool, String?), Never>) in
                connection.receive(minimumIncompleteLength: 1, maximumLength: 1_048_576) {
                    data, _, isComplete, error in
                    continuation.resume(
                        returning: (data?.count ?? 0, isComplete, error.map { "\($0)" }))
                }
            }
            bytes += count
            let (failure, gaveUp) = lock.withLock { (self.failure, self.gaveUp) }
            if gaveUp { return .open(bytes: bytes) }
            if let error { return .reset(bytes: bytes, error: failure ?? error) }
            if complete { return .end(bytes: bytes) }
        }
    }

    func stop() {
        lock.withLock { accepted }?.cancel()
        listener.cancel()
    }

    private func receive(exactly count: Int) async throws -> Data {
        let connection = try self.connection
        return try await withCheckedThrowingContinuation { continuation in
            connection.receive(minimumIncompleteLength: count, maximumLength: count) {
                data, _, _, error in
                if let error {
                    continuation.resume(throwing: error)
                } else if let data, data.count == count {
                    continuation.resume(returning: data)
                } else {
                    continuation.resume(throwing: ProtocolError.connectionClosed)
                }
            }
        }
    }
}

/// Resumes a continuation once.
private final class Once<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Value, any Error>?

    init(_ continuation: CheckedContinuation<Value, any Error>) { self.continuation = continuation }

    func finish(_ result: Result<Value, any Error>) {
        let continuation = lock.withLock {
            defer { self.continuation = nil }
            return self.continuation
        }
        continuation?.resume(with: result)
    }
}

/// `TCPTransport` with one change: one send of the session, the first reply to a target NOP-In
/// or the first Data-Out unit of a WRITE, goes out with `filler` after it, in the same send. The
/// peer reads nothing, so that send stays pending inside `TCPTransport` with the start of it in
/// the kernel's buffers, as the send of a WRITE's Data-Out stays pending behind a target that
/// stopped reading.
private final class PaddedSendTransport: ByteTransport, @unchecked Sendable {
    /// The send that carries the filler.
    enum Padding {
        /// The first NOP-Out (no data, no digests) with no task tag: a reply to a target NOP-In.
        case pingReply
        /// The first send of Data-Out frames.
        case dataOut
    }

    enum PaddedSend: Equatable {
        case notSent, pending, returned
        /// Ended with an error; `byCancellation` when that is its task's cancellation
        /// (`TCPTransport.operation`'s cancellation handler, which also calls `cancel()`).
        case failed(byCancellation: Bool)
    }

    private let inner: TCPTransport
    private let filler: Data
    private let padding: Padding
    private let lock = NSLock()
    private var padded = PaddedSend.notSent
    var paddedSend: PaddedSend { lock.withLock { padded } }
    private var calls: [String] = []
    /// `reset`, `close` and how the padded send ended, in order, for a failure's message.
    var log: [String] { lock.withLock { calls } }
    private func note(_ call: String) { lock.withLock { calls.append(call) } }

    init(_ inner: TCPTransport, filler: Int, padding: Padding) {
        self.inner = inner
        self.filler = Data(count: filler)
        self.padding = padding
    }

    private func pads(_ data: Data) -> Bool {
        let start = data.startIndex
        switch padding {
        case .pingReply:
            return data.count == 48 && data[start] & 0x3F == 0
                && data[(start + 16)..<(start + 20)].allSatisfy({ $0 == 0xFF })
        case .dataOut:
            return data.count > 48 && data[start] & 0x3F == 0x05
        }
    }

    func send(_ data: Data) async throws {
        guard pads(data), lock.withLock({ padded == .notSent }) else {
            return try await inner.send(data)
        }
        lock.withLock { padded = .pending }
        do {
            try await inner.send(data + filler)
            lock.withLock { padded = .returned }
        } catch {
            note("padded send failed: \(error)")
            lock.withLock { padded = .failed(byCancellation: error is CancellationError) }
            throw error
        }
    }

    func receive(maximumLength: Int) async throws -> Data {
        try await inner.receive(maximumLength: maximumLength)
    }

    func receive(maximumLength: Int, waitingForActivity: Bool) async throws -> Data {
        try await inner.receive(
            maximumLength: maximumLength, waitingForActivity: waitingForActivity)
    }

    func close() async {
        note("close")
        await inner.close()
    }

    func reset() async {
        note("reset")
        await inner.reset()
    }
}

/// A target PDU after login (StatSN 2, ExpCmdSN 1, MaxCmdSN 32, no data).
private func loopbackTargetPDU(_ opcode: UInt8, transferTag: UInt32 = .max, event: UInt8 = 0)
    throws -> Data
{
    var header = [UInt8](repeating: 0, count: 48)
    header[0] = opcode
    header[1] = 0x80
    header.put(UInt32.max, at: 16)
    header.put(transferTag, at: 20)
    header.put(UInt32(2), at: 24)
    header.put(UInt32(1), at: 28)
    header.put(UInt32(32), at: 32)
    header[36] = event
    return try PDU(header: header).encoded()
}

/// The target's R2T for the WRITE `command`, a Command PDU as the peer read it: all `length`
/// bytes from offset 0 (StatSN 2, not consumed; ExpCmdSN 2, after the WRITE's CmdSN 1).
private func loopbackR2T(for command: Data, length: Int) throws -> Data {
    let request = [UInt8](command)
    var header = [UInt8](repeating: 0, count: 48)
    header[0] = 0x31
    header[1] = 0x80
    header.replaceSubrange(8..<20, with: request[8..<20])
    header.put(UInt32(73), at: 20)
    header.put(UInt32(2), at: 24)
    header.put(UInt32(2), at: 28)
    header.put(UInt32(32), at: 32)
    header.put(UInt32(length), at: 44)
    return try PDU(header: header).encoded()
}

private func loopbackPhase(_ condition: @Sendable () async -> Bool) async throws {
    let clock = ContinuousClock()
    let deadline = clock.now.advanced(by: .seconds(10))
    while !(await condition()) {
        guard clock.now < deadline else { throw ProtocolError.timedOut }
        try await clock.sleep(for: .milliseconds(2))
    }
}

/// A SYNCHRONIZE CACHE is unanswered and the reply to a target NOP-In is pending in its send,
/// over loopback TCP to a peer that has stopped reading, when the session fails (its command
/// deadline, or the target's drop-connection event). The failure resets the connection and does
/// not cancel the reply's sender: the reset ends the pending send with the transport's error,
/// and the peer's stream does not end cleanly, so what the initiator had buffered for it is not
/// delivered. Before this was fixed, cancelling the sender before the reset ended that send through
/// `TCPTransport.operation`'s cancellation handler, which closed the connection gracefully: the
/// peer then read every buffered byte and a clean end of stream (15 of 15 rounds on loopback).
/// The 17 of 75 clean ends once recorded for a cancel just after the reset were stalls ended by
/// the peer's own timer (design §10.2 (xii)); sends after login are now shielded from
/// cancellation, and `TCPTransport` issues no graceful close after a reset. After the reset the peer reads the reset, or, as
/// measured after the drop-connection event, nothing more at all: netstat then lists only the
/// peer's end of the connection, still established, and no data and no end of stream arrive in
/// the following 9 s, the session's close and the transport's release included.
@Test(
    .enabled(
        if: ProcessInfo.processInfo.environment["KURAZUNA_LOOPBACK_TESTS"] == "1",
        "a real TCP connection over loopback: KURAZUNA_LOOPBACK_TESTS=1"),
    .timeLimit(.minutes(1)), arguments: ReplySenderFailure.allCases)
func aFailureLeavesAPendingReplysSendToTheResetOverLoopback(
    _ failure: ReplySenderFailure
) async throws {
    let peer = try SilentLoopbackPeer()
    defer { peer.stop() }
    let tcp = try TCPTransport(
        portal: try await peer.start(), timeout: 60, waitForConnectivity: false)
    try await tcp.connect()
    try await loopbackPhase { peer.hasConnection }
    // 16 MiB: far beyond what loopback buffers for a peer that does not read.
    let transport = PaddedSendTransport(tcp, filler: 16 << 20, padding: .pingReply)
    let time = ManualSessionTime()
    let session = try ISCSISession(
        transport: transport, configuration: configuration(normal: true), clock: time.source)
    async let loggedIn: Void = session.login()
    for var response in try loginFixtures(normal: true).map({ Array($0) }) {
        let request = try await peer.readFrame()
        #expect(request[0] & 0x3F == 0x03)
        response.put(UInt32(1), at: 28)
        response.put(UInt32(32), at: 32)
        try await peer.write(Data(response))
    }
    try await loggedIn
    // From here on the peer reads nothing until the session has failed.
    let sync = Task { try await session.execute(.synchronizeCache10(), lun: LogicalUnit(0)) }
    // Stamped and admitted to the transport: its Command PDU waits in the kernel's buffers.
    try await loopbackPhase { await session.hasUnansweredMutation }
    try await loopbackPhase { time.hasSleeper(after: .seconds(30)) }
    try await peer.write(try loopbackTargetPDU(0x20, transferTag: 42))
    try await loopbackPhase { transport.paddedSend == .pending }
    try await ContinuousClock().sleep(for: .milliseconds(200))
    try #require(transport.paddedSend == .pending, "the reply's send did not stay pending")
    let expected: ProtocolError
    switch failure {
    case .commandDeadline:
        expected = .timedOut
        time.advance(by: .seconds(31), wakeTimers: true)
    case .dropConnection:
        expected = .targetEvent(2)
        try await peer.write(try loopbackTargetPDU(0x32, event: 2))
    }
    await #expect(throws: expected) { try await sync.value }
    try await loopbackPhase { transport.paddedSend != .pending }
    #expect(
        transport.paddedSend == .failed(byCancellation: false),
        "The reply's send was not ended by the reset: \(transport.log)")
    #expect(await tcp.cancellationObserved())
    #expect(await session.state == .failed)
    #expect((await session.terminationReason as? ProtocolError) == expected)
    // Before this change the peer read a clean end of stream within about 0.2 s.
    let ending = try await peer.drain(within: .seconds(2))
    if case .end = ending {
        Issue.record(
            "The peer read a clean end of stream: \(ending) \(transport.log) \(peer.states)")
    }
    await session.close()
}

/// How the session gives up a stamped WRITE whose Data-Out is pending in its send.
enum PendingDataOutFailure: CaseIterable, Sendable {
    /// The WRITE's caller is cancelled.
    case callerCancelled
    /// The WRITE's command deadline expires (30 s, on a manual clock).
    case commandDeadline
}

/// A stamped WRITE's first Data-Out unit is pending in its send, over loopback TCP to a peer that
/// asked for the data and then stopped reading, when the session gives the WRITE up: its caller is
/// cancelled, or its command deadline expires. Neither cancellation reaches the send: the session's
/// failure resets the connection, the reset ends the send with the transport's error, and the
/// peer's stream does not end cleanly, so the Data-Out the initiator had buffered for it is not
/// delivered. Before this change the caller's cancellation closed the connection gracefully at
/// once, inside `TCPTransport.send`, and the peer read every buffered byte and a clean end of
/// stream (18 of 18 rounds); after the deadline, `withDeadline`'s `cancelAll()` ended the send by
/// its own cancellation, just after the reset, rather than the reset (15 of 18 rounds, with no
/// clean end of stream seen; the fake variants are
/// `aCancelledCallersPendingDataOutIsLeftToTheReset` and
/// `anExpiredDeadlineLeavesTheConsumersPendingSendToTheReset`, ReceiverLivenessTests.swift).
/// The deadline case here is a proxy (how the send ended), red in only 15 of 18 runs before the
/// fix and never through a clean end of stream; its fake variant is the regression guard.
@Test(
    .enabled(
        if: ProcessInfo.processInfo.environment["KURAZUNA_LOOPBACK_TESTS"] == "1",
        "a real TCP connection over loopback: KURAZUNA_LOOPBACK_TESTS=1"),
    .timeLimit(.minutes(1)), arguments: PendingDataOutFailure.allCases)
func aGivenUpWritesPendingDataOutIsResetOverLoopback(
    _ failure: PendingDataOutFailure
) async throws {
    let peer = try SilentLoopbackPeer()
    defer { peer.stop() }
    let tcp = try TCPTransport(
        portal: try await peer.start(), timeout: 60, waitForConnectivity: false)
    try await tcp.connect()
    try await loopbackPhase { peer.hasConnection }
    // 16 MiB: far beyond what loopback buffers for a peer that does not read.
    let transport = PaddedSendTransport(tcp, filler: 16 << 20, padding: .dataOut)
    let time = ManualSessionTime()
    let session = try ISCSISession(
        transport: transport, configuration: configuration(normal: true), clock: time.source)
    async let loggedIn: Void = session.login()
    for var response in try loginFixtures(normal: true, maximumBurstLength: 1_048_576).map({
        Array($0)
    }) {
        let request = try await peer.readFrame()
        #expect(request[0] & 0x3F == 0x03)
        response.put(UInt32(1), at: 28)
        response.put(UInt32(32), at: 32)
        try await peer.write(Data(response))
    }
    try await loggedIn
    let length = 524_288
    let write = Task {
        try await session.execute(
            .write10(lba: 0, blocks: UInt32(length / 512), blockSize: 512), lun: LogicalUnit(0),
            output: Data(repeating: 0x5A, count: length))
    }
    // The WRITE's Command PDU, stamped: the peer asks for all its data, then reads nothing more.
    let command = try await peer.readFrame()
    #expect(command[0] & 0x3F == 0x01)
    try await peer.write(try loopbackR2T(for: command, length: length))
    try await loopbackPhase { transport.paddedSend == .pending }
    try await ContinuousClock().sleep(for: .milliseconds(200))
    try #require(transport.paddedSend == .pending, "the Data-Out send did not stay pending")
    #expect(await session.hasUnansweredMutation)
    switch failure {
    case .callerCancelled:
        write.cancel()
        await #expect(throws: CancellationError.self) { try await write.value }
    case .commandDeadline:
        try await loopbackPhase { time.hasSleeper(after: .seconds(30)) }
        time.advance(by: .seconds(31), wakeTimers: true)
        await #expect(throws: ProtocolError.timedOut) { try await write.value }
    }
    try await loopbackPhase { transport.paddedSend != .pending }
    #expect(
        transport.paddedSend == .failed(byCancellation: false),
        "The Data-Out send was not ended by the reset: \(transport.log)")
    #expect(await tcp.cancellationObserved())
    #expect(await session.state == .failed)
    #expect(await session.hasUnansweredMutation)
    let ending = try await peer.drain(within: .seconds(2))
    if case .end = ending {
        Issue.record(
            "The peer read a clean end of stream: \(ending) \(transport.log) \(peer.states)")
    }
    await session.close()
}
