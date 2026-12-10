import Foundation
import ISCSICore
import ISCSINetwork

/// Test-only transport. The Python target never accesses files, devices or external servers.
final class ProcessTransport: ByteTransport, Sendable {
    private let process: Process
    private let input: FileHandle
    private let output: FileHandle
    private let readQueue = DispatchQueue(label: "dev.soba.iscsi.test.read")
    private let writeQueue = DispatchQueue(label: "dev.soba.iscsi.test.write")

    init(scriptPath: String) throws {
        process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        process.arguments = ["python3", scriptPath, "--stdio-target"]
        let outgoing = Pipe()
        let incoming = Pipe()
        process.standardInput = outgoing
        process.standardOutput = incoming
        input = outgoing.fileHandleForWriting
        output = incoming.fileHandleForReading
        try process.run()
    }

    func send(_ data: Data) async throws {
        try await withCheckedThrowingContinuation {
            (continuation: CheckedContinuation<Void, any Error>) in
            writeQueue.async { [input] in
                do {
                    try input.write(contentsOf: data)
                    continuation.resume()
                } catch { continuation.resume(throwing: error) }
            }
        }
    }

    func receive(maximumLength: Int) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            readQueue.async { [output] in
                // A receive returns what has arrived, up to `maximumLength` (1 MiB in the
                // full-feature phase). `FileHandle.read(upToCount:)` would wait for all of it.
                var bytes = [UInt8](repeating: 0, count: maximumLength)
                var count: Int
                repeat {
                    count = bytes.withUnsafeMutableBytes {
                        Darwin.read(output.fileDescriptor, $0.baseAddress, maximumLength)
                    }
                } while count < 0 && errno == EINTR
                guard count > 0 else {
                    continuation.resume(throwing: ProtocolError.connectionClosed)
                    return
                }
                continuation.resume(returning: Data(bytes[0..<count]))
            }
        }
    }

    func close() async {
        try? input.close()
        if process.isRunning { process.terminate() }
    }
}
