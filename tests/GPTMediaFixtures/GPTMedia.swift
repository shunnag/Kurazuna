import Foundation
import zlib

/// Whole logical units with a GUID partition map, for the content policy and its gates. The
/// layout follows the UEFI specification independently of the implementation, and system zlib
/// computes every CRC. Type GUIDs are given as stored in an entry (mixed-endian).
public enum GPTMedia {
    public static let apfsType = bytes("EF57347C0000AA11AA1100306543ECAC")
    public static let hfsPlusType = bytes("005346480000AA11AA1100306543ECAC")
    public static let basicDataType = bytes("A2A0D0EBE5B93344 87C068B6B72699C7")
    public static let efiSystemType = bytes("28732AC11FF8D211BA4B00A0C93EC93B")
    public static let microsoftReservedType = bytes("16E3C9E35C0BB84D817DF92DF00215AE")
    public static let appleBootType = bytes("746F6F420000AA11AA1100306543ECAC")
    public static let coreStorageType = bytes("726F74536761AA11AA1100306543ECAC")

    /// The first block a partition's format writes.
    public enum Content: Sendable {
        case apfs, fat32, ntfs, hfsPlus, hfsx, hfsWrapper, zeros
        case exFAT(sectorShift: UInt8)
        /// APFS's superblock magic together with an HFS+ volume header.
        case apfsWithHFSHeader
        /// A FAT32 boot sector in 4096-byte sectors whose OEM name reads "EXFAT".
        case fatNamedExFAT
        /// The EFI system partition's boot sector macOS wrote (`macOSLayout`): its jump, OEM
        /// name and BIOS parameter block in bytes 0 through 63, and the boot signature.
        case macOSEFISystem

        public static let exFAT = Content.exFAT(sectorShift: 12)

        public func block() -> [UInt8] {
            var block = [UInt8](repeating: 0, count: 4096)
            func put(_ text: String, at offset: Int) {
                block.replaceSubrange(offset..<(offset + text.utf8.count), with: Array(text.utf8))
            }
            func bootSignature() {
                block[510] = 0x55
                block[511] = 0xAA
            }
            switch self {
            case .apfs, .apfsWithHFSHeader:
                put("NXSB", at: 32)
                block[36] = 0x00
                block[37] = 0x10  // nx_block_size 4096
                if case .apfsWithHFSHeader = self { put("H+", at: 1024) }
            case .exFAT(let shift):
                block[0...2] = [0xEB, 0x76, 0x90]
                put("EXFAT   ", at: 3)
                block[108] = shift
                block[109] = 3
                bootSignature()
            case .fat32:
                block[0...2] = [0xEB, 0x58, 0x90]
                put("BSD  4.4", at: 3)
                put("FAT32   ", at: 82)
                bootSignature()
            case .macOSEFISystem:
                block.replaceSubrange(
                    0..<64,
                    with: GPTMedia.bytes(
                        "EB5890425344202034 2E3400100120000200000000F000002000100000000000002C01004B"
                            + "000000000000000200000001000600000000000000000000000000"))
                bootSignature()
            case .fatNamedExFAT:
                block[0...2] = [0xEB, 0x58, 0x90]
                put("EXFAT   ", at: 3)
                block[11...17] = [0x00, 0x10, 8, 32, 0, 2, 0]  // 4096 B sectors, 2 FATs
                block[21] = 0xF8
                put("FAT32   ", at: 82)
                block[108] = 12
                bootSignature()
            case .ntfs:
                block[0...2] = [0xEB, 0x52, 0x90]
                put("NTFS    ", at: 3)
                bootSignature()
            case .hfsPlus:
                put("H+", at: 1024)
                block[1027] = 4
            case .hfsx:
                put("HX", at: 1024)
                block[1027] = 5
            case .hfsWrapper:
                put("BD", at: 1024)
            case .zeros: break
            }
            return block
        }
    }

    public struct Entry: Sendable {
        public var type: [UInt8]
        public var first: UInt64
        public var last: UInt64
        public var content: Content
        public init(_ type: [UInt8], _ first: UInt64, _ last: UInt64, _ content: Content) {
            self.type = type
            self.first = first
            self.last = last
            self.content = content
        }
    }

    /// The usable blocks of `disk(blockCount:)` with 128 entries: 6 through blockCount - 6
    /// for 4096-byte blocks.
    public static func usable(blockSize: Int = 4096, blockCount: Int) -> ClosedRange<UInt64> {
        let tableBlocks = UInt64(16_384 / blockSize)
        return (2 + tableBlocks)...UInt64(blockCount - 2) - tableBlocks
    }

    /// A protective MBR, both headers and both entry arrays, and each partition's first block.
    /// - Parameters:
    ///   - backup: Whether the backup header and array are written.
    ///   - alterBackup: Changes one backup entry, with valid checksums, so the copies disagree.
    ///   - firstUsable: A first usable block after a gap behind the primary entry array.
    public static func disk(
        blockSize: Int = 4096, blockCount: Int = 256, entries: [Entry], backup: Bool = true,
        alterBackup: Bool = false, firstUsable: UInt64? = nil
    ) -> Data {
        sparse(
            blockSize: blockSize, blockCount: blockCount, entries: entries, backup: backup,
            alterBackup: alterBackup, firstUsable: firstUsable
        ).materialized()
    }

    /// The same media as `disk`, holding only the bytes written, for logical units too large
    /// to keep in memory.
    public static func sparse(
        blockSize: Int = 4096, blockCount: Int, entries: [Entry], backup: Bool = true,
        alterBackup: Bool = false, firstUsable: UInt64? = nil
    ) -> SparseMedia {
        var disk = SparseMedia(byteCount: UInt64(blockSize * blockCount))
        // Protective MBR: one 0xEE partition from LBA 1.
        var mbr = [UInt8](repeating: 0, count: 512)
        mbr[446 + 4] = 0xEE
        mbr.replaceSubrange(454..<458, with: little(1, 4))
        mbr.replaceSubrange(458..<462, with: little(UInt64(min(blockCount - 1, 0xFFFF_FFFF)), 4))
        mbr[510] = 0x55
        mbr[511] = 0xAA
        disk.put(mbr, at: 0)
        var table = [UInt8](repeating: 0, count: 128 * 128)
        for (index, entry) in entries.enumerated() {
            let base = index * 128
            table.replaceSubrange(base..<(base + 16), with: entry.type)
            table.replaceSubrange(
                (base + 16)..<(base + 32), with: (0..<16).map { UInt8(index + $0 + 1) })
            table.replaceSubrange((base + 32)..<(base + 40), with: little(entry.first, 8))
            table.replaceSubrange((base + 40)..<(base + 48), with: little(entry.last, 8))
            // The first 4096 bytes of the partition, which span several 512-byte blocks.
            let start = entry.first * UInt64(blockSize)
            if start + 4096 <= disk.byteCount { disk.put(entry.content.block(), at: start) }
        }
        let tableBlocks = table.count / blockSize
        let last = UInt64(blockCount - 1)
        let usable = usable(blockSize: blockSize, blockCount: blockCount)
        for isBackup in backup ? [false, true] : [false] {
            var copy = table
            if isBackup && alterBackup { copy[56] ^= 0x01 }  // the first entry's name
            let tableLBA = isBackup ? last - UInt64(tableBlocks) : 2
            var header = [UInt8](repeating: 0, count: 92)
            header.replaceSubrange(0..<8, with: Array("EFI PART".utf8))
            header.replaceSubrange(8..<12, with: little(0x0001_0000, 4))
            header.replaceSubrange(12..<16, with: little(92, 4))
            header.replaceSubrange(24..<32, with: little(isBackup ? last : 1, 8))
            header.replaceSubrange(32..<40, with: little(isBackup ? 1 : last, 8))
            header.replaceSubrange(40..<48, with: little(firstUsable ?? usable.lowerBound, 8))
            header.replaceSubrange(48..<56, with: little(usable.upperBound, 8))
            header.replaceSubrange(56..<72, with: (0..<16).map { UInt8(0xA0 + $0) })
            header.replaceSubrange(72..<80, with: little(tableLBA, 8))
            header.replaceSubrange(80..<84, with: little(128, 4))
            header.replaceSubrange(84..<88, with: little(128, 4))
            header.replaceSubrange(88..<92, with: little(UInt64(crc(copy)), 4))
            header.replaceSubrange(16..<20, with: little(UInt64(crc(header)), 4))
            disk.put(header, at: (isBackup ? last : 1) * UInt64(blockSize))
            disk.put(copy, at: tableLBA * UInt64(blockSize))
        }
        return disk
    }

    /// The layout `diskutil partitionDisk <disk> GPT <format> <name> 100%` wrote on 4 GiB raw
    /// images attached with 4096-byte blocks (macOS 27.3 beta 2): a protective MBR with one 0xEE
    /// entry from LBA 1 over 1,048,575 blocks, 128 entries at LBA 2, first usable block 6, the
    /// backup header in the last block, an EFI system partition over blocks 6 through 76805
    /// and `volume` after it. Only header fields are kept, never volume contents.
    public static func macOSLayout(_ volume: Entry) -> SparseMedia {
        sparse(
            blockCount: 1_048_576,
            entries: [Entry(efiSystemType, 6, 76805, .macOSEFISystem), volume])
    }

    /// A logical unit of zeros except where bytes were put; later bytes replace earlier ones.
    public struct SparseMedia: Sendable {
        public let byteCount: UInt64
        private var extents: [(offset: UInt64, bytes: [UInt8])] = []

        init(byteCount: UInt64) { self.byteCount = byteCount }

        mutating func put(_ bytes: [UInt8], at offset: UInt64) {
            extents.append((offset, bytes))
        }

        public func read(_ offset: UInt64, _ count: Int) -> Data {
            var data = [UInt8](repeating: 0, count: count)
            let end = offset + UInt64(count)
            for extent in extents {
                let lower = max(offset, extent.offset)
                let upper = min(end, extent.offset + UInt64(extent.bytes.count))
                guard lower < upper else { continue }
                let source = Int(lower - extent.offset)
                data.replaceSubrange(
                    Int(lower - offset)..<Int(upper - offset),
                    with: extent.bytes[source..<(source + Int(upper - lower))])
            }
            return Data(data)
        }

        public var prefix: Data { read(0, Int(min(byteCount, 131_072))) }

        public var reader: @Sendable (UInt64, Int) async throws -> Data {
            { [self] offset, count in
                guard offset <= byteCount, UInt64(count) <= byteCount - offset else {
                    throw POSIXError(.EINVAL)
                }
                return read(offset, count)
            }
        }

        func materialized() -> Data { read(0, Int(byteCount)) }
    }

    /// An MBR partition entry: type, first LBA and block count.
    public struct MBREntry: Sendable {
        public let type: UInt8
        public let start: UInt32
        public let count: UInt32
        public init(_ type: UInt8, _ start: UInt32, _ count: UInt32) {
            self.type = type
            self.start = start
            self.count = count
        }
    }

    /// Replaces LBA 0's MBR partition table, and optionally its boot signature.
    public static func replacingMBR(
        _ disk: Data, with entries: [MBREntry], signature: Bool = true
    ) -> Data {
        var bytes = [UInt8](disk)
        bytes.replaceSubrange(446..<510, with: [UInt8](repeating: 0, count: 64))
        for (index, entry) in entries.enumerated() {
            let base = 446 + index * 16
            bytes[base + 4] = entry.type
            bytes.replaceSubrange((base + 8)..<(base + 12), with: little(UInt64(entry.start), 4))
            bytes.replaceSubrange((base + 12)..<(base + 16), with: little(UInt64(entry.count), 4))
        }
        bytes[510] = signature ? 0x55 : 0
        bytes[511] = signature ? 0xAA : 0
        return Data(bytes)
    }

    public static func reader(_ disk: Data) -> @Sendable (UInt64, Int) async throws -> Data {
        { offset, count in
            guard offset <= UInt64(disk.count), count <= disk.count - Int(offset) else {
                throw POSIXError(.EINVAL)
            }
            return disk.subdata(in: Int(offset)..<(Int(offset) + count))
        }
    }

    public static func prefix(_ disk: Data) -> Data { disk.prefix(131_072) }

    static func crc(_ bytes: [UInt8]) -> UInt32 {
        UInt32(bytes.withUnsafeBufferPointer { zlib.crc32(0, $0.baseAddress, uInt($0.count)) })
    }

    static func little(_ value: UInt64, _ width: Int) -> [UInt8] {
        (0..<width).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) }
    }

    static func bytes(_ hex: String) -> [UInt8] {
        let digits = Array(hex.filter { !$0.isWhitespace })
        return stride(from: 0, to: digits.count, by: 2).map {
            UInt8(String(digits[$0...$0 + 1]), radix: 16)!
        }
    }
}
