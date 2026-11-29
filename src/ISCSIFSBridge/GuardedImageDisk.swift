import Foundation
import ISCSICore
import OSLog
import Synchronization

/// The writable disk of a true-4Kn image that `DiskContentPolicy` admitted. Its partition map
/// stays as classified and each admitted volume keeps its format, so erasing to Mac OS Extended
/// or repartitioning fails before anything reaches the target. A refused write fails with EIO
/// and latches: every later write and flush fails too, reads continue, and the image's normal
/// completion is withheld (fail-stop) until the user force ejects it.
///
/// Every WRITE and SYNCHRONIZE CACHE is pinned to a connection epoch whose guarded areas were
/// read and found as classified. A reconnection before one is sent makes it fail with ESTALE
/// before sending; the new epoch is then verified, latching on a change, and it is sent again.
/// One sent whose answer was lost with the connection is first ordered by the new session's
/// barrier (`RecoveringSession.settle`), then fails with ESTALE the same way before it is sent
/// again. So no mutation, a flush included, reaches a disk that changed while disconnected.
///
/// The volume serializes all of an image's I/O through its gate (`LUNImageVolume.performIO`),
/// so a write's check and its WRITE are never interleaved with another write's.
final class GuardedImageDisk: ImageDisk {
    private struct State {
        var verifiedEpoch: UInt64
        var violation: DiskContentPolicy.Violation?
    }
    private let disk: any ImageDisk
    let snapshot: DiskContentPolicy.Snapshot
    private let state: Mutex<State>
    var capacity: DiskCapacity { disk.capacity }
    var isReadOnly: Bool { disk.isReadOnly }
    var violation: DiskContentPolicy.Violation? { state.withLock { $0.violation } }
    /// How often one operation verifies a new epoch, or sends again after one, before it fails.
    static let attemptLimit = 3

    private static let logger = Logger(subsystem: "dev.soba.iscsi", category: "FSKitLifecycle")

    /// - Parameter epoch: The connection epoch in which `snapshot` was classified.
    init(_ disk: any ImageDisk, snapshot: DiskContentPolicy.Snapshot, epoch: UInt64) {
        self.disk = disk
        self.snapshot = snapshot
        state = Mutex(State(verifiedEpoch: epoch))
    }

    func read(offset: Int64, length: Int) async throws -> Data {
        try await disk.read(offset: offset, length: length)
    }

    func write(offset: Int64, data: Data) async throws {
        try await pinned { epoch in
            try await self.check(offset: offset, data: data)
            try await self.disk.write(offset: offset, data: data, inEpoch: epoch)
        }
    }

    func write(offset: Int64, data: Data, inEpoch epoch: UInt64) async throws {
        guard await disk.connectionEpoch() == epoch else { throw POSIXError(.ESTALE) }
        try await write(offset: offset, data: data)
    }

    /// Checks a write without sending it. The volume checks each whole FSKit write first, so
    /// no part of a refused write is sent; `write` checks every part again.
    func admit(offset: Int64, data: Data) async throws {
        try requireNoViolation()
        _ = try await verifiedEpoch()
        try await check(offset: offset, data: data)
    }

    func synchronize() async throws {
        try await pinned { try await self.disk.synchronize(inEpoch: $0) }
    }

    func synchronize(inEpoch epoch: UInt64) async throws {
        guard await disk.connectionEpoch() == epoch else { throw POSIXError(.ESTALE) }
        try await synchronize()
    }

    /// The image's final barrier, sent as `barrier` in a verified epoch and never after a latch.
    func synchronizeForEjection(_ barrier: (UInt64) async throws -> Void) async throws {
        try await pinned(barrier)
    }

    func close() async { await disk.close() }
    func connectionState() async -> DiskConnectionState { await disk.connectionState() }
    func connectionEpoch() async -> UInt64 { await disk.connectionEpoch() }
    func repeatingWithinOneEpoch<Value: Sendable>(_ pass: @Sendable () async throws -> Value)
        async throws -> Value
    {
        try await disk.repeatingWithinOneEpoch(pass)
    }
    func abandonConnectionRecovery() async { await disk.abandonConnectionRecovery() }

    private func requireNoViolation() throws {
        if state.withLock({ $0.violation }) != nil { throw POSIXError(.EIO) }
    }

    /// Runs `operation` pinned to a verified epoch; after ESTALE it verifies the new epoch and
    /// runs it again. Repeated reconnections fail the operation with EIO without latching this
    /// guard, and nothing is sent in an unverified epoch. That EIO is still a failed write: if
    /// part of the same FSKit write was already sent, RemoteDisk's write redo stops the disk,
    /// and in every case the volume withholds the image's normal completion. Only a write of
    /// which nothing was sent leaves the disk usable for the next operation, which starts over.
    private func pinned(_ operation: (UInt64) async throws -> Void) async throws {
        for _ in 0..<Self.attemptLimit {
            try requireNoViolation()
            let epoch = try await verifiedEpoch()
            do {
                try await operation(epoch)
                return
            } catch let error as POSIXError where error.code == .ESTALE {
                continue
            }
        }
        throw POSIXError(.EIO)
    }

    /// The current connection epoch, once both map areas and every partition's first block were
    /// read in it and found as classified. Another initiator, or a restored target, may have
    /// changed the disk while it was disconnected. A change found latches. A read that fails,
    /// or a connection that keeps changing while it is read, fails this operation with the
    /// read's error or EIO without latching this guard: the epoch stays unverified, so nothing
    /// is sent and the next operation reads it again. As in `pinned`, the failed write still
    /// stops the disk if part of its FSKit write was sent, and always withholds completion.
    private func verifiedEpoch() async throws -> UInt64 {
        for _ in 0..<Self.attemptLimit {
            let epoch = await disk.connectionEpoch()
            if state.withLock({ $0.verifiedEpoch }) == epoch { return epoch }
            try await latching {
                try await snapshot.verify {
                    try await self.disk.read(offset: Int64($0), length: $1)
                }
            }
            if await disk.connectionEpoch() == epoch {
                state.withLock { $0.verifiedEpoch = epoch }
                return epoch
            }
        }
        throw POSIXError(.EIO)
    }

    private func check(offset: Int64, data: Data) async throws {
        guard offset >= 0 else { throw POSIXError(.EINVAL) }
        try await latching {
            try await snapshot.checkWrite(offset: UInt64(offset), data: data) {
                try await self.disk.read(offset: Int64($0), length: $1)
            }
        }
    }

    private func latching(_ check: () async throws -> Void) async throws {
        do { try await check() } catch let violation as DiskContentPolicy.Violation {
            let first = state.withLock { current -> Bool in
                guard current.violation == nil else { return false }
                current.violation = violation
                return true
            }
            if first {
                Self.logger.error(
                    "Refused a partition map or format change on a 4K-sector disk (\(String(describing: violation), privacy: .public)); further writes fail until it is force ejected"
                )
            }
            throw POSIXError(.EIO)
        }
    }
}
