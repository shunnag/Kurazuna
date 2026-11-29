import Foundation
import ISCSICore
import ISCSINetwork
import ISCSIPlatform

/// Connect the test filesystem's disk callbacks to a private Linux target.
/// Both the target IQN and an out-of-volume sector must match the fresh case UUID.
enum ExFATBlockProbe {
    private struct Plan: Decodable {
        let nonce: UUID
        let portal: String
        let implementation: String
    }

    private static func receive(_ count: Int) throws -> Data {
        var result = Data()
        while result.count < count {
            guard let part = try FileHandle.standardInput.read(upToCount: count - result.count),
                !part.isEmpty
            else { throw ProtocolError.malformed("truncated filesystem block request") }
            result.append(part)
        }
        return result
    }

    private enum ConditionalResult: UInt8 {
        case applied = 0
        case miscompare = 2
        case unsupported = 3
    }

    private typealias ConditionalWrite = @Sendable (UInt32, Data) async throws -> ConditionalResult

    static func run(planURL: URL) async throws {
        try await withVerifiedTarget(planURL: planURL) { disk, conditionalWrite in
            try await serve(
                disk, directory: planURL.deletingLastPathComponent(), compare: conditionalWrite)
        }
    }

    static func checkMountReservation(planURL: URL) async throws {
        let directory = planURL.deletingLastPathComponent()
        try await withVerifiedTarget(planURL: planURL, permitsEjectedSession: true) { disk, _ in
            let store = try FileReservationIntentStore(
                directory: directory.appending(path: "Intent"))
            try await disk.reserveMountWrites(mountID: UUID(), store: store)
            let epoch = await disk.connectionEpoch()
            let zero = Data(repeating: 0, count: 4096)
            let patch = Data(repeating: 0x37, count: 4096)
            // The second scratch block is beyond both the volume and the nonce.
            let lba: UInt64 = 16386
            guard try await disk.read(offset: Int64(lba * 4096), length: 4096) == zero else {
                throw ProtocolError.invalidState
            }
            try await disk.compareAndWriteBlock(
                lba: lba, expected: zero, replacement: patch, inEpoch: epoch)
            try await disk.synchronizeAtTarget()
            try Data().write(to: directory.appending(path: "Held"), options: .withoutOverwriting)
            guard let action = readLine(), ["release", "withdrawn"].contains(action) else {
                throw ProtocolError.invalidState
            }
            if action == "release" {
                try await disk.compareAndWriteBlock(
                    lba: lba, expected: patch, replacement: zero, inEpoch: epoch)
                try await disk.synchronizeForImageEjection()
                guard try store.load().map(\.phase) == [.released] else {
                    throw ProtocolError.invalidState
                }
            } else {
                for op in 0..<3 {
                    do {
                        switch op {
                        case 0:
                            try await disk.compareAndWriteBlock(
                                lba: lba, expected: patch, replacement: zero, inEpoch: epoch)
                        case 1: try await disk.write(offset: Int64(lba * 4096), data: zero)
                        default: try await disk.synchronizeForImageEjection()
                        }
                    } catch {
                        guard await disk.connectionState() == .interrupted else { throw error }
                        continue
                    }
                    throw ProtocolError.malformed(
                        "admitted mutation after loss of mount reservation")
                }
                guard try store.load().map(\.phase) == [.reserved] else {
                    throw ProtocolError.invalidState
                }
            }
        }
    }

    static func withVerifiedDisk(
        planURL: URL, _ work: @Sendable (RemoteDisk) async throws -> Void
    ) async throws {
        try await withVerifiedTarget(planURL: planURL) { disk, _ in try await work(disk) }
    }

    private static func withVerifiedTarget(
        planURL: URL, permitsEjectedSession: Bool = false,
        _ work: @Sendable (RemoteDisk, ConditionalWrite) async throws -> Void
    ) async throws {
        let plan = try JSONDecoder().decode(Plan.self, from: Data(contentsOf: planURL))
        let portal = try Portal(plan.portal)
        guard portal.host == "127.0.0.1", ["lio", "tgt"].contains(plan.implementation) else {
            throw ProtocolError.invalidState
        }
        let nonce = plan.nonce.uuidString.lowercased()
        let prefix = "iqn.2026-10.dev.soba:" + plan.implementation
        let config = try LoginConfiguration(
            initiatorName: prefix + "-probe-" + nonce, targetName: prefix + "-" + nonce)
        let session = try await SessionConnector.connect(portal: portal, configuration: config)
            .session
        do {
            let lun = try LogicalUnit(plan.implementation == "lio" ? 0 : 1)
            let info = try await DiskProbe.diskInformation(session: session, lun: lun)
            let limits = try await DiskProbe.blockLimits(session: session, lun: lun)
            guard info.capacity.blockSize == 4096, info.capacity.byteCount == 128 * 1_048_576,
                info.isWriteProtected != true
            else { throw ProtocolError.malformed("unexpected disposable exFAT capacity") }
            let disk = RemoteDisk(
                session: session, lun: lun, capacity: info.capacity, readOnly: false,
                maximumTransferBlocks: limits?.maximumTransferBlocks ?? 0,
                maximumCompareAndWriteBlocks: limits?.maximumCompareAndWriteBlocks ?? 0)
            var identity = Data(("Kurazuna exFAT test " + nonce).utf8)
            identity.append(Data(repeating: 0, count: 4096 - identity.count))
            let boot = try await disk.read(offset: 0, length: 4096)
            guard boot[3..<11] == Data("EXFAT   ".utf8), boot[108] == 12,
                try await disk.read(offset: 64 * 1_048_576, length: 4096) == identity
            else { throw ProtocolError.malformed("wrong disposable exFAT medium") }
            let epoch = await disk.connectionEpoch()
            try await work(disk) { lba, payload in
                guard (limits?.maximumCompareAndWriteBlocks ?? 0) >= 1, lba < 16_384,
                    payload.count == 8192
                else { throw ProtocolError.malformed("unsupported conditional fixture write") }
                do {
                    try await disk.compareAndWriteBlock(
                        lba: UInt64(lba), expected: payload.prefix(4096),
                        replacement: payload.suffix(4096), inEpoch: epoch)
                    return .applied
                } catch ProtocolError.scsiFailure(let code, let bytes) {
                    let sense = try SCSISense(data: bytes)
                    if code == 2, !sense.isDeferred, sense.qualifier == 0 {
                        switch (sense.key, sense.additionalSenseCode) {
                        case (0xE, 0x1D): return .miscompare
                        case (0x5, 0x20): return .unsupported
                        default: break
                        }
                    }
                    throw ProtocolError.scsiFailure(status: code, sense: bytes)
                }
            }
            // Final mount ejection already closed this nexus. Its Logout exchange
            // is checked independently on the wire by the mount reservation test.
            let closed = await session.state == .closed
            if !permitsEjectedSession || !closed {
                guard await session.closeGracefully() else { throw ProtocolError.invalidState }
            }
        } catch {
            await session.close()
            throw error
        }
    }

    private static func serve(_ disk: RemoteDisk, directory: URL, compare: ConditionalWrite)
        async throws
    {
        var writes: [[String: UInt64]] = []
        var barriers: [[String: UInt64]] = []
        var stopped = false
        while !stopped, let byte = try FileHandle.standardInput.read(upToCount: 1)?.first {
            let header = try receive(8)
            let lba = header.prefix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            let count = header.suffix(4).reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            var reply = Data([0])
            if byte == 83 {  // S: synchronize
                guard lba == 0, count == 0 else { throw ProtocolError.invalidState }
                let status = try await mutationStatus(disk) {
                    try await disk.synchronizeAtTarget()
                }
                reply = Data([status == 0 ? 0 : 1])
                barriers.append([
                    "status": status, "uptimeNS": DispatchTime.now().uptimeNanoseconds,
                ])
            } else {
                guard lba < 16_384, count > 0, count <= 256, count <= 16_384 - lba else {
                    throw ProtocolError.malformed("exFAT block request outside fixture")
                }
                let offset = Int64(lba) * 4096
                let size = Int(count) * 4096
                switch byte {
                case 82:  // R: read
                    reply.append(try await disk.read(offset: offset, length: size))
                case 67:  // C: replace one fixture block only if its original bytes still match
                    guard count == 1 else { throw ProtocolError.invalidState }
                    let result = try await compare(lba, receive(2 * size))
                    stopped = result != .applied
                    reply = Data([result.rawValue])
                case 87:  // W: write
                    let payload = try receive(size)
                    let status = try await mutationStatus(disk) {
                        try await disk.write(offset: offset, data: payload)
                    }
                    writes.append([
                        "lba": UInt64(lba), "blocks": UInt64(count), "status": status,
                        "uptimeNS": DispatchTime.now().uptimeNanoseconds,
                    ])
                    reply = Data([status == 0 ? 0 : 1])
                default: throw ProtocolError.invalidState
                }
            }
            try FileHandle.standardOutput.write(contentsOf: reply)
        }
        let data = try JSONSerialization.data(withJSONObject: [
            "writes": writes.count, "writeResults": writes, "barriers": barriers,
        ])
        try data.write(to: directory.appending(path: "Block.json"), options: .withoutOverwriting)
    }

    private static func mutationStatus(_ disk: RemoteDisk, _ operation: () async throws -> Void)
        async throws -> UInt64
    {
        do {
            try await operation()
            return 0
        } catch ProtocolError.scsiFailure(let code, _) {
            guard code == 2, await disk.connectionState() == .interrupted else {
                throw ProtocolError.malformed("unexpected exFAT device error")
            }
            return UInt64(code)
        }
    }
}
