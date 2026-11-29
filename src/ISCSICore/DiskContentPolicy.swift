import Foundation
import zlib

/// Which contents a writable true-4Kn image may present. Mac OS Extended on 4096-byte sectors
/// reported synchronized data that the target never kept (DRV015), so any HFS+ keeps the whole
/// medium read-only. Only a GUID partition map in 4096-byte units whose copies agree, with at
/// least one APFS or exFAT volume and otherwise only an EFI system or Microsoft reserved
/// partition, is writable; anything not positively recognized stays read-only. The extension
/// and the app decide with this one function over the same bytes of the logical unit.
public enum DiskContentPolicy {
    public static let blockSize: UInt32 = 4096
    /// The largest primary or backup partition map area that is read again after reconnecting.
    static let maximumMapAreaByteCount: UInt64 = 1_048_576
    static let maximumPartitionCount = 128

    public enum Decision: Sendable, Equatable {
        case writable(Snapshot)
        case hfsPlus
        case unsupported
    }

    public enum Kind: Sendable, Equatable {
        case apfs, exFAT, efiSystem, microsoftReserved
    }

    public struct Partition: Sendable, Equatable {
        /// The byte offset of the partition's first block on the logical unit.
        public let start: UInt64
        public let kind: Kind
    }

    /// What a writable mount must keep: both partition map areas exactly as classified, and
    /// each partition's format in its first block.
    public struct Snapshot: Sendable, Equatable {
        /// The primary area (from LBA 0 up to the first usable block) and the backup area
        /// (after the last usable block, through the backup header in the last block).
        public let mapAreas: [Range<UInt64>]
        /// The classified bytes of each area, at most `maximumMapAreaByteCount` each.
        let mapContents: [Data]
        public let partitions: [Partition]
    }

    /// A write, or contents found after reconnecting, that changes the partition map or an
    /// admitted volume's format. Nothing was written.
    public enum Violation: Error, Sendable, Equatable {
        case partitionMap
        case format(Kind)
    }

    /// Classifies a raw logical unit with 4096-byte blocks from its first bytes, `prefix`
    /// (up to `DiskImageGeometry.prefixByteCount`), and a reader for any other range.
    public static func classify(
        prefix: Data, byteCount: UInt64, sourceBlockSize: UInt32?,
        read: (UInt64, Int) async throws -> Data
    ) async throws -> Decision {
        guard sourceBlockSize == blockSize else { return .unsupported }
        let inspection = try await DiskImageGeometry.inspectMap(
            prefix: prefix, byteCount: byteCount, sourceBlockSize: sourceBlockSize, read: read)
        let wholeDiskHFS = hasHFSSignature([UInt8](prefix.prefix(Int(blockSize))))
        guard let map = inspection.agreedMap, map.blockSize == blockSize,
            !inspection.requiresReadOnly
        else {
            // A volume without a partition map still names its format.
            let mapless = inspection.agreedMap == nil && !inspection.requiresReadOnly
            return mapless && wholeDiskHFS ? .hfsPlus : .unsupported
        }
        // A whole-disk Mac OS Extended header in LBA 0 outranks the map.
        if wholeDiskHFS { return .hfsPlus }
        // macOS reads a GUID map only behind a protective MBR: IOGUIDPartitionScheme needs the
        // boot signature and exactly one 0xEE entry; otherwise the MBR scheme publishes its own
        // partitions, which no guard covers. Only the form macOS and Windows write is accepted,
        // one 0xEE entry from LBA 1 and nothing else, so a hybrid MBR is refused as well.
        guard inspection.protectiveMBR else { return .unsupported }
        let block = UInt64(blockSize)
        let lastBlock = byteCount / block - 1
        guard map.backupLBA == lastBlock, map.entrySize == 128, map.lastUsable < lastBlock,
            map.firstUsable * block <= maximumMapAreaByteCount,
            (lastBlock - map.lastUsable) * block <= maximumMapAreaByteCount
        else { return .unsupported }
        let primaryArea = 0..<(map.firstUsable * block)
        let backupArea = ((map.lastUsable + 1) * block)..<byteCount
        let primary = try await read(0, primaryArea.count)
        let backup = try await read(backupArea.lowerBound, backupArea.count)
        guard primary.count == primaryArea.count, backup.count == backupArea.count else {
            throw ProtocolError.malformed("short partition map area")
        }
        // The scan read the same bytes; a change in between is not a map to classify.
        let common = min(primary.count, prefix.count)
        let entryRange = Int(map.entriesOffset)..<Int(map.entriesOffset + map.entryCount * 128)
        guard primary.prefix(common).elementsEqual(prefix.prefix(common)),
            entryRange.upperBound <= primary.count
        else { return .unsupported }
        let entries = [UInt8](
            primary[
                (primary.startIndex + entryRange.lowerBound)..<(primary.startIndex
                    + entryRange.upperBound)])
        guard checksum(entries) == map.entriesChecksum else { return .unsupported }

        var sawHFS = false
        var unrecognized = false
        var partitions: [Partition] = []
        var extents: [Range<UInt64>] = []
        // Every entry is examined: Mac OS Extended anywhere outweighs any other finding.
        for base in stride(from: 0, to: entries.count, by: 128) {
            let type = Array(entries[base..<(base + 16)])
            guard type.contains(where: { $0 != 0 }) else { continue }
            if type == Self.hfsPlusType { sawHFS = true }
            let first = entries.little64(base + 32)
            let last = entries.little64(base + 40)
            guard first >= map.firstUsable, first <= last, last <= map.lastUsable,
                extents.count < maximumPartitionCount
            else {
                unrecognized = true
                continue
            }
            let extent = first..<(last + 1)
            if extents.contains(where: { $0.overlaps(extent) }) { unrecognized = true }
            extents.append(extent)
            let start = first * block
            let head = [UInt8](try await read(start, Int(block)))
            guard head.count == Int(block) else {
                throw ProtocolError.malformed("short partition read")
            }
            if hasHFSSignature(head) { sawHFS = true }
            guard let kind = kind(type: type, head: head) else {
                unrecognized = true
                continue
            }
            partitions.append(Partition(start: start, kind: kind))
        }
        if sawHFS { return .hfsPlus }
        guard !unrecognized, partitions.contains(where: { $0.kind == .apfs || $0.kind == .exFAT })
        else { return .unsupported }
        return .writable(
            Snapshot(
                mapAreas: [primaryArea, backupArea], mapContents: [Data(primary), Data(backup)],
                partitions: partitions))
    }

    // Partition type GUIDs as stored in an entry: the first three fields are little-endian.
    static let apfsType: [UInt8] = [
        0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC,
        0xAC,
    ]
    static let hfsPlusType: [UInt8] = [
        0x00, 0x53, 0x46, 0x48, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC,
        0xAC,
    ]
    static let basicDataType: [UInt8] = [
        0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99,
        0xC7,
    ]
    static let efiSystemType: [UInt8] = [
        0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9,
        0x3B,
    ]
    static let microsoftReservedType: [UInt8] = [
        0x16, 0xE3, 0xC9, 0xE3, 0x5C, 0x0B, 0xB8, 0x4D, 0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15,
        0xAE,
    ]

    /// Both the GUID and the first block must agree on the format. The same test of the first
    /// block guards each write while mounted (`Kind.accepts`).
    private static func kind(type: [UInt8], head: [UInt8]) -> Kind? {
        let kind: Kind
        switch type {
        case apfsType: kind = .apfs
        case basicDataType: kind = .exFAT
        case efiSystemType: kind = .efiSystem
        case microsoftReservedType: kind = .microsoftReserved
        default: return nil
        }
        return kind.accepts(head) ? kind : nil
    }

    /// An HFS+ ("H+"), HFSX ("HX") or HFS wrapper ("BD") volume header at byte 1024.
    static func hasHFSSignature(_ head: [UInt8]) -> Bool {
        guard head.count >= 1026 else { return false }
        return [[0x48, 0x2B], [0x48, 0x58], [0x42, 0x44]].contains([head[1024], head[1025]])
    }

    private static func checksum(_ bytes: [UInt8]) -> UInt32 {
        UInt32(
            bytes.withUnsafeBufferPointer {
                zlib.crc32(0, $0.baseAddress, uInt($0.count))
            })
    }
}

extension DiskContentPolicy.Kind {
    /// Whether a partition's first block carries this format and no HFS volume header.
    func accepts(_ head: [UInt8]) -> Bool {
        guard head.count >= 4096, !DiskContentPolicy.hasHFSSignature(head) else { return false }
        let bootSignature = head[510] == 0x55 && head[511] == 0xAA
        switch self {
        case .apfs: return head[32..<36].elementsEqual("NXSB".utf8)
        // A basic data partition can also hold FAT or NTFS. exFAT keeps zeros (MustBeZero)
        // where FAT keeps its BIOS parameter block, bytes 11 through 63, so a FAT boot sector
        // named "EXFAT" is not exFAT. Only exFAT in the logical unit's own 4096-byte sectors
        // (BytesPerSectorShift 12) is recognized.
        case .exFAT:
            return head[3..<11].elementsEqual("EXFAT   ".utf8)
                && head[11..<64].allSatisfy { $0 == 0 } && head[108] == 12 && bootSignature
        case .efiSystem: return bootSignature
        case .microsoftReserved: return true
        }
    }
}

extension DiskContentPolicy.Snapshot {
    /// Throws `DiskContentPolicy.Violation` when writing `data` at `offset` would change either
    /// partition map area, or would leave a partition's first block without its format. A map
    /// area may only be written again with the classified bytes, and only while the disk still
    /// holds them, so neither this mount's map nor one another initiator changed is replaced.
    /// Only the bytes a write overlaps are read. It never writes.
    public func checkWrite(
        offset: UInt64, data: Data, read: (UInt64, Int) async throws -> Data
    ) async throws {
        guard !data.isEmpty else { return }
        let (end, overflow) = offset.addingReportingOverflow(UInt64(data.count))
        guard !overflow else { throw ProtocolError.malformed("write range") }
        func proposed(_ range: Range<UInt64>) -> Data {
            let start = data.startIndex + Int(range.lowerBound - offset)
            return Data(data[start..<(start + range.count)])
        }
        let written = offset..<end
        for (area, contents) in zip(mapAreas, mapContents) where area.overlaps(written) {
            let common = area.clamped(to: written)
            let start = contents.startIndex + Int(common.lowerBound - area.lowerBound)
            let classified = contents[start..<(start + common.count)]
            guard proposed(common).elementsEqual(classified),
                try await read(common.lowerBound, common.count).elementsEqual(classified)
            else { throw DiskContentPolicy.Violation.partitionMap }
        }
        let size = UInt64(DiskContentPolicy.blockSize)
        for partition in partitions {
            let head = partition.start..<(partition.start + size)
            guard head.overlaps(written) else { continue }
            let common = head.clamped(to: written)
            var block: Data
            if common == head {
                block = proposed(head)
            } else {
                block = try await read(head.lowerBound, Int(size))
                guard block.count == Int(size) else {
                    throw ProtocolError.malformed("short partition read")
                }
                let start = block.startIndex + Int(common.lowerBound - head.lowerBound)
                block.replaceSubrange(start..<(start + common.count), with: proposed(common))
            }
            guard partition.kind.accepts([UInt8](block)) else {
                throw DiskContentPolicy.Violation.format(partition.kind)
            }
        }
    }

    /// After a reconnection: both map areas are byte-identical to the classified ones, and every
    /// partition's first block still carries its format. Those blocks change in normal use, for
    /// example an exFAT volume's dirty flag, so only their format is checked.
    public func verify(read: (UInt64, Int) async throws -> Data) async throws {
        for (area, contents) in zip(mapAreas, mapContents) {
            guard try await read(area.lowerBound, area.count) == contents else {
                throw DiskContentPolicy.Violation.partitionMap
            }
        }
        let size = Int(DiskContentPolicy.blockSize)
        for partition in partitions {
            let head = try await read(partition.start, size)
            guard head.count == size, partition.kind.accepts([UInt8](head)) else {
                throw DiskContentPolicy.Violation.format(partition.kind)
            }
        }
    }
}

extension [UInt8] {
    fileprivate func little64(_ offset: Int) -> UInt64 {
        (0..<8).reduce(0) { $0 | UInt64(self[offset + $1]) << ($1 * 8) }
    }
}
