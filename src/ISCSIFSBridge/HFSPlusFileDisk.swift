import Foundation
import ISCSICore
import ISCSINetwork
import Synchronization

/// One fixed-length, preallocated HFS+ data fork. The caller must hold exclusive ownership of
/// the unmounted partition for the lifetime of the file. A failed mutation retires this binding.
final class HFSPlusFileDisk: ImageDisk, Sendable {
    let capacity: DiskCapacity
    let size: UInt64
    let fileName: String
    var isReadOnly: Bool { disk.isReadOnly }
    private let disk: RemoteDisk
    private let path: [String]
    private let file: HFSPlusCatalog.File
    private let start: UInt64
    private let bytes: UInt64
    private let epoch: UInt64
    private let gate = AsyncGate()
    private let retired = Mutex(false)

    static func open(
        disk: RemoteDisk, sectors: Range<UInt64>, path: [String], marker: String
    ) async throws -> HFSPlusFileDisk {
        guard disk.capacity.blockSize == 4096, !sectors.isEmpty,
            sectors.upperBound <= disk.capacity.blockCount,
            sectors.upperBound <= UInt64(Int64.max) / 4096,
            let name = path.last, !name.isEmpty, !marker.isEmpty, marker.utf8.count <= 4096
        else { throw POSIXError(.EINVAL) }
        let start = sectors.lowerBound * 4096
        let length = UInt64(sectors.count) * 4096
        let epoch = await disk.connectionEpoch()
        func read(_ offset: UInt64) async throws -> Data {
            guard offset % 4096 == 0, offset <= length - 4096 else { throw POSIXError(.EINVAL) }
            return try await disk.read(offset: Int64(start + offset), length: 4096)
        }
        let volume = try await read(0)
        let catalog = try await HFSPlusCatalog(
            volumeSector: volume, volumeBytes: length, read: read)
        let witness = try await catalog.file(at: ["FSKit-validation.txt"], read: read)
        guard witness.fork.length == UInt64(marker.utf8.count),
            try await read(witness.fork.sectorOffset(containing: 0)).starts(with: marker.utf8)
        else { throw POSIXError(.ESTALE) }
        let target = try await catalog.file(at: path, read: read)
        guard target.id != witness.id, target.fork.length > 0 else { throw POSIXError(.EINVAL) }
        let allocation = try await geometry(volume: Array(volume), read: read)
        let ranges = (allocation.reserved + target.fork.extents + witness.fork.extents).sorted {
            $0.lowerBound < $1.lowerBound
        }
        guard zip(ranges, ranges.dropFirst()).allSatisfy({ !$0.overlaps($1) }),
            await disk.connectionEpoch() == epoch
        else { throw POSIXError(.ESTALE) }
        return HFSPlusFileDisk(
            disk: disk, file: target, name: name, path: path, start: start,
            length: length, epoch: epoch)
    }

    private struct Geometry {
        let journal: UInt64
        let journalBytes: UInt64
        let reserved: [Range<UInt32>]
    }

    private static func geometry(volume: [UInt8], read: HFSPlusCatalog.Reader) async throws
        -> Geometry
    {
        guard volume.count == 4096, volume.uint32(at: 1024) == 0x482b_0004,
            volume.uint32(at: 1032) == 0x4846_534a, volume.uint32(at: 1064) == 4096,
            volume.uint32(at: 1028) & 0xa980 == 0x2100
        else {
            throw ProtocolError.unsupported(
                "requires a clean, writable, journaled 4Kn HFS+ partition")
        }
        let total = volume.uint32(at: 1068)
        let info = volume.uint32(at: 1036)
        guard total > 1, info > 0, info < total else { throw POSIXError(.EINVAL) }
        let jib = Array(try await read(UInt64(info) * 4096))
        guard jib.count == 4096, jib.uint32(at: 0) == 1 else { throw POSIXError(.ENOTSUP) }
        let offset = jib.uint64(at: 36)
        let length = jib.uint64(at: 44)
        let limit = UInt64(total) * 4096
        guard offset % 4096 == 0, length % 4096 == 0, offset > 0, length > 0,
            offset <= limit, length <= limit - offset
        else { throw POSIXError(.EINVAL) }
        var reserved = [
            UInt32(0)..<1, (total - 1)..<total, info..<(info + 1),
            UInt32(offset / 4096)..<UInt32((offset + length) / 4096),
        ]
        for pos in stride(from: 1136, through: 1456, by: 80) {
            reserved += try HFSPlusCatalog.Fork(
                descriptor: Array(volume[pos..<pos + 80]), volumeBlocks: total
            ).extents
        }
        return Geometry(journal: offset, journalBytes: length, reserved: reserved)
    }

    private init(
        disk: RemoteDisk, file: HFSPlusCatalog.File, name: String, path: [String],
        start: UInt64, length: UInt64, epoch: UInt64
    ) {
        self.disk = disk
        self.file = file
        self.path = path
        self.start = start
        self.bytes = length
        self.epoch = epoch
        self.fileName = name
        self.size = file.fork.length
        self.capacity = disk.capacity
    }

    private func withAccess<T: Sendable>(mutating: Bool, _ work: () async throws -> T) async throws
        -> T
    {
        try await gate.acquire()
        do {
            guard !retired.withLock({ $0 }), await disk.connectionEpoch() == epoch else {
                throw POSIXError(.EIO)
            }
            let value = try await work()
            guard await disk.connectionEpoch() == epoch else { throw POSIXError(.ESTALE) }
            await gate.release()
            return value
        } catch {
            if mutating { retired.withLock { $0 = true } }
            await gate.release()
            throw error
        }
    }

    private func check(offset: Int64, length: Int) throws {
        guard offset >= 0, length >= 0, UInt64(offset) <= size,
            UInt64(length) <= size - UInt64(offset)
        else { throw POSIXError(.EINVAL) }
    }

    private func sector(_ offset: UInt64) async throws -> Data {
        guard offset % 4096 == 0, offset <= bytes - 4096 else { throw POSIXError(.EINVAL) }
        let data = try await disk.read(offset: Int64(start + offset), length: 4096)
        guard data.count == 4096 else { throw POSIXError(.EIO) }
        return data
    }

    func read(offset: Int64, length: Int) async throws -> Data {
        try check(offset: offset, length: length)
        return try await withAccess(mutating: false) {
            var out = Data()
            while out.count < length {
                let pos = UInt64(offset) + UInt64(out.count)
                let within = Int(pos % 4096)
                let count = min(length - out.count, 4096 - within)
                let block = try await sector(file.fork.sectorOffset(containing: pos))
                out.append(block[within..<within + count])
            }
            return out
        }
    }

    func write(offset: Int64, data: Data) async throws {
        try check(offset: offset, length: data.count)
        guard !isReadOnly else { throw POSIXError(.EROFS) }
        guard !data.isEmpty else { return }
        try await withAccess(mutating: true) {
            let volume = try await sector(0)
            let allocation = try await Self.geometry(volume: Array(volume), read: sector)
            let catalog = try await HFSPlusCatalog(
                volumeSector: volume, volumeBytes: bytes, read: sector)
            let current = try await catalog.file(at: path, read: sector)
            guard current.id == file.id, current.parent == file.parent,
                current.fork.length == size, current.fork.extents == file.fork.extents
            else { throw POSIXError(.ESTALE) }
            var homes: [HFSPlusJournalTransaction.Sector] = []
            var cursor = 0
            while cursor < data.count {
                let pos = UInt64(offset) + UInt64(cursor)
                let within = Int(pos % 4096)
                let physical = try current.fork.sectorOffset(containing: pos)
                let old = try await sector(physical)
                var new = old
                let count = min(data.count - cursor, 4096 - within)
                let first = data.startIndex + cursor
                new.replaceSubrange(within..<within + count, with: data[first..<first + count])
                if new != old { homes.append(.init(offset: physical, data: new)) }
                cursor += count
            }
            guard !homes.isEmpty else { return }
            let now = Date().timeIntervalSince1970 + 2_082_844_800
            guard now >= 0, now <= Double(UInt32.max) else { throw POSIXError(.EOVERFLOW) }
            let modified = UInt32(now)
            homes += current.modificationSectors(at: modified)
            let journal = try await HFSPlusJournalTransaction.prepare(
                volumeBytes: bytes, journalOffset: allocation.journal,
                journalBytes: allocation.journalBytes,
                homes: homes, readSector: sector)
            var clean = Array(volume)
            let generation = clean.uint32(at: 1092)
            guard generation < UInt32.max else { throw POSIXError(.EOVERFLOW) }
            clean.put(generation + 1, at: 1092)
            clean.put(modified, at: 1044)
            var dirty = clean
            dirty.put(clean.uint32(at: 1028) & ~0x100, at: 1028)
            for phase in [
                [.init(offset: 0, data: Data(dirty))], journal.bodyWrites, [journal.publication],
                homes, [journal.checkpoint], [.init(offset: 0, data: Data(clean))],
            ] {
                for block in phase {
                    for i in stride(from: 0, to: block.data.count, by: 4096) {
                        try await disk.write(
                            offset: Int64(start + block.offset) + Int64(i),
                            data: block.data.subdata(in: i..<i + 4096))
                    }
                }
                try await disk.synchronizeAtTarget()
            }
        }
    }

    func synchronize() async throws {
        try await withAccess(mutating: true) { try await disk.synchronizeAtTarget() }
    }
    func close() async {
        retired.withLock { $0 = true }
        await disk.close()
    }
    func connectionState() async -> DiskConnectionState {
        if retired.withLock({ $0 }) { return .interrupted }
        return await disk.connectionState()
    }
    func connectionEpoch() async -> UInt64 { await disk.connectionEpoch() }
}
