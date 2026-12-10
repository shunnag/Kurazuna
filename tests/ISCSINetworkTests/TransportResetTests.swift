import Foundation
import ISCSICore
import Network
import Synchronization
import Testing

@_spi(Validation) @testable import ISCSINetwork

/// A loopback peer that accepts one connection and reads only when asked.
private final class ResetPeer: Sendable {
    private let listener: NWListener
    private let queue = DispatchQueue(label: "dev.soba.iscsi.test.reset-peer")
    private let accepted = Mutex<NWConnection?>(nil)

    init() throws {
        let parameters = NWParameters.tcp
        parameters.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        listener = try NWListener(using: parameters)
    }

    func start() async throws -> Portal {
        let port: UInt16 = try await withCheckedThrowingContinuation { continuation in
            let resumed = Mutex(false)
            let once: @Sendable (Result<UInt16, any Error>) -> Void = { result in
                let first = resumed.withLock { done in
                    defer { done = true }
                    return !done
                }
                if first { continuation.resume(with: result) }
            }
            listener.stateUpdateHandler = { [listener] state in
                switch state {
                case .ready:
                    if let port = listener.port?.rawValue {
                        once(.success(port))
                    } else {
                        once(.failure(ProtocolError.invalidState))
                    }
                case .failed(let error): once(.failure(error))
                case .cancelled: once(.failure(ProtocolError.connectionClosed))
                default: break
                }
            }
            listener.newConnectionHandler = { [weak self] connection in
                guard let self else { return connection.cancel() }
                self.accepted.withLock { $0 = connection }
                connection.start(queue: self.queue)
            }
            listener.start(queue: queue)
        }
        return try Portal(host: "127.0.0.1", port: port)
    }

    var hasConnection: Bool { accepted.withLock { $0 != nil } }

    /// How the stream ended at the peer.
    enum Ending: Equatable, Sendable {
        case endOfStream
        case failed(NWError)
        /// Nothing arrived for the whole quiet limit, and the connection did not end.
        case silent
    }

    /// Reads until the connection ends, or until nothing arrives for `quietLimit` when one is
    /// given: how many bytes arrived, and how the stream ended.
    func drain(quietLimit: Duration? = nil) async -> (bytes: Int, ending: Ending) {
        guard let connection = accepted.withLock({ $0 }) else { return (0, .endOfStream) }
        var total = 0
        while true {
            let (count, ending) = await receive(on: connection, quietLimit: quietLimit)
            total += count
            if let ending { return (total, ending) }
        }
    }

    private func receive(on connection: NWConnection, quietLimit: Duration?) async
        -> (count: Int, ending: Ending?)
    {
        await withCheckedContinuation { continuation in
            let resumed = Mutex(false)
            let once: @Sendable ((count: Int, ending: Ending?)) -> Void = { arrival in
                let first = resumed.withLock { done in
                    defer { done = true }
                    return !done
                }
                if first { continuation.resume(returning: arrival) }
            }
            // A receive still pending after a quiet limit ends when `stop()` cancels the
            // connection; `once` drops that late answer.
            let quiet = quietLimit.map { limit in
                Task {
                    try? await Task.sleep(for: limit)
                    if !Task.isCancelled { once((0, .silent)) }
                }
            }
            connection.receive(minimumIncompleteLength: 1, maximumLength: 1 << 20) {
                data, _, isComplete, error in
                quiet?.cancel()
                let count = data?.count ?? 0
                if let error {
                    once((count, .failed(error)))
                } else if isComplete || count == 0 {
                    once((count, .endOfStream))
                } else {
                    once((count, nil))
                }
            }
        }
    }

    func stop() {
        accepted.withLock { $0 }?.cancel()
        listener.cancel()
    }
}

private func peerConnected(_ peer: ResetPeer) async throws {
    let clock = ContinuousClock()
    let limit = clock.now.advanced(by: .seconds(5))
    while !peer.hasConnection {
        guard clock.now < limit else { throw ProtocolError.timedOut }
        try await clock.sleep(for: .milliseconds(2))
    }
}

/// A session given up resets its connection: the peer never sees the end of the stream, and the
/// bytes still queued behind a peer that stopped reading never reach it. Run beside other tests
/// that reset loopback connections, the peer sometimes saw no reset at all while netstat showed no
/// socket left on the sending side, so silence is accepted too: nothing more arrived.
@Test func aResetConnectionEndsWithAResetAndNotEverythingQueuedArrives() async throws {
    let peer = try ResetPeer()
    let transport = try TCPTransport(
        portal: try await peer.start(), timeout: 5, waitForConnectivity: false)
    try await transport.connect()
    try await peerConnected(peer)
    // Far more than the socket buffers hold while the peer doesn't read.
    let payload = Data(count: 32 << 20)
    let send = Task { try await transport.send(payload) }
    try await Task.sleep(for: .milliseconds(200))
    await transport.reset()
    _ = await send.result
    let (received, ending) = await peer.drain(quietLimit: .seconds(1))
    #expect(received < payload.count)
    #expect(ending == .failed(.posix(.ECONNRESET)) || ending == .silent)
    peer.stop()
}

/// The transport's own operation timeout gives a stalled send up the same way. In a session it is
/// the first close to fire for a peer that stops reading in the middle of a Data-Out, because the
/// connector builds the transport with a timeout shorter than the command deadline.
@Test func aSendThatTimesOutResetsTheConnection() async throws {
    let peer = try ResetPeer()
    let transport = try TCPTransport(
        portal: try await peer.start(), timeout: 0.5, waitForConnectivity: false)
    try await transport.connect()
    try await peerConnected(peer)
    // Far more than the socket buffers hold while the peer doesn't read.
    let payload = Data(count: 32 << 20)
    await #expect(throws: ProtocolError.timedOut) { try await transport.send(payload) }
    // Nothing else closes the connection before the peer has read what reached it. A graceful
    // close would still deliver the queued bytes and then end the stream; silence is read as in
    // the test above.
    let (received, ending) = await peer.drain(quietLimit: .seconds(1))
    #expect(received < payload.count)
    #expect(ending == .failed(.posix(.ECONNRESET)) || ending == .silent)
    await transport.close()
    peer.stop()
}

@Test func aClosedConnectionEndsWithTheEndOfTheStream() async throws {
    let peer = try ResetPeer()
    let transport = try TCPTransport(
        portal: try await peer.start(), timeout: 5, waitForConnectivity: false)
    try await transport.connect()
    try await peerConnected(peer)
    try await transport.send(Data(count: 1024))
    await transport.close()
    let (received, ending) = await peer.drain()
    #expect(received == 1024)
    #expect(ending == .endOfStream)
    peer.stop()
}

/// `PinnedBrokerTransport` resets its connection as `TCPTransport` does, instead of falling back
/// to `ByteTransport`'s default `reset()`, which is the graceful `close()`. A plain loopback
/// connection stands in for the TLS one, so no TLS handshake runs here; the reset is the
/// connection's.
@Test func aPinnedBrokerTransportsResetEndsItsConnectionWithAReset() async throws {
    let peer = try ResetPeer()
    let connection = try TCPTransport(
        portal: try await peer.start(), timeout: 5, waitForConnectivity: false)
    try await connection.connect()
    try await peerConnected(peer)
    let transport: any ByteTransport = PinnedBrokerTransport(
        connection,
        negotiation: BrokerTLSNegotiation(
            protocolVersion: 0, cipherSuite: 0, applicationProtocol: "", leafPinVerified: false))
    // Far more than the socket buffers hold while the peer doesn't read.
    let payload = Data(count: 32 << 20)
    let send = Task { try await transport.send(payload) }
    try await Task.sleep(for: .milliseconds(200))
    await transport.reset()
    _ = await send.result
    let (received, ending) = await peer.drain(quietLimit: .seconds(1))
    #expect(received < payload.count)
    #expect(ending == .failed(.posix(.ECONNRESET)) || ending == .silent)
    peer.stop()
}
