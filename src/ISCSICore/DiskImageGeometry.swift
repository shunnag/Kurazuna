import CryptoKit
import Foundation
import zlib

/// Choose the sector units of an existing partition map without changing bytes.
/// A legacy 512-byte GPT may live on a target with larger SCSI blocks. Otherwise
/// the target's immutable geometry is the default, including for blank media.
public enum DiskImageGeometry {
    public static let prefixByteCount = 131_072
    public static let ambiguousSectorUnits = ProtocolError.malformed("ambiguous partition geometry")
    public enum PartitionEntryChecksumError: Error {
        case primary, backup
    }

    /// Infer the sector units from a header prefix for diagnostics. Attachment
    /// supplies a disk reader to `resolve` to validate the partition entries.
    public static func blockSize(
        prefix: Data, byteCount: UInt64, sourceBlockSize: UInt32? = nil
    ) throws -> UInt32 {
        try resolve(prefix: prefix, byteCount: byteCount, sourceBlockSize: sourceBlockSize)
            .blockSize
    }

    /// With a disk reader, verify the primary entry array and look for a backup
    /// if the primary is damaged. On a larger-sector target, a protective MBR also
    /// warrants checking the tail for a valid map in competing sector units.
    public static func resolve(
        prefix: Data, byteCount: UInt64, sourceBlockSize: UInt32? = nil,
        read: ((_ offset: UInt64, _ length: Int) throws -> Data)? = nil
    ) throws -> (blockSize: UInt32, usesBackup: Bool) {
        guard let read else {
            let search = try Search(
                prefix: prefix, byteCount: byteCount, sourceBlockSize: sourceBlockSize)
            return (search.primary?.size ?? search.sourceSize, false)
        }
        let result = try inspectImage(
            prefix: prefix, byteCount: byteCount, sourceBlockSize: sourceBlockSize, read: read)
        return (result.blockSize, result.usesBackup)
    }

    public struct Inspection {
        public let blockSize: UInt32
        public let requiresReadOnly: Bool
        fileprivate let usesBackup: Bool
        /// A validated larger-sector primary map whose backup copy was found and agrees.
        let agreedMap: AgreedMap?
        /// LBA 0 holds exactly the protective MBR `hasProtectiveMBR` accepts.
        let protectiveMBR: Bool
    }

    /// The fields of an agreed map that `DiskContentPolicy` classifies and guards.
    struct AgreedMap: Sendable {
        let blockSize: UInt32
        let firstUsable: UInt64
        let lastUsable: UInt64
        let backupLBA: UInt64
        let entriesOffset: UInt64
        let entryCount: UInt64
        let entrySize: UInt64
        let entriesChecksum: UInt32
    }

    /// The same inspection as `inspectImage`, through either reader, including the agreed map.
    static func inspectMap(
        prefix: Data, byteCount: UInt64, sourceBlockSize: UInt32?,
        read: (UInt64, Int) async throws -> Data
    ) async throws -> Inspection {
        var scan = try Scan(
            Search(prefix: prefix, byteCount: byteCount, sourceBlockSize: sourceBlockSize))
        while let range = try scan.nextRead() {
            try scan.consume(await read(range.offset, range.count), range: range)
        }
        return try scan.result()
    }

    /// Fully inspect the mapped image, including access restrictions for a recovered
    /// table or two valid copies with conflicting partition information.
    public static func inspectImage(
        prefix: Data, byteCount: UInt64, sourceBlockSize: UInt32?,
        read: (UInt64, Int) throws -> Data
    ) throws -> Inspection {
        let search = try Search(
            prefix: prefix, byteCount: byteCount, sourceBlockSize: sourceBlockSize)
        var scan = Scan(search)
        while let range = try scan.nextRead() {
            try scan.consume(read(range.offset, range.count), range: range)
        }
        return try scan.result()
    }

    /// Read the same partition metadata through an asynchronous block device.
    public static func inspectDevice(
        prefix: Data, byteCount: UInt64, sourceBlockSize: UInt32,
        requireMapForProtectiveMBR: Bool = true,
        read: (UInt64, Int) async throws -> Data
    ) async throws -> (blockSize: UInt32, requiresReadOnly: Bool) {
        var scan = try Scan(
            Search(prefix: prefix, byteCount: byteCount, sourceBlockSize: sourceBlockSize))
        while let range = try scan.nextRead() {
            try scan.consume(await read(range.offset, range.count), range: range)
        }
        let result = try scan.result()
        let missingMap = scan.search.protectiveMBR && scan.selected == nil
        return (
            result.blockSize, result.requiresReadOnly || (requireMapForProtectiveMBR && missingMap)
        )
    }

    private struct PartitionMap: Equatable {
        let backupLBA: UInt64
        let firstUsable: UInt64
        let lastUsable: UInt64
        let diskGUID: [UInt8]
        let entryCount: UInt64
        let entrySize: UInt64
    }

    private struct Header {
        let size: UInt32
        let entries: EntryArray
        let map: PartitionMap
    }

    private struct Search {
        let byteCount: UInt64
        let prefix: Data
        let sourceSize: UInt32
        let primary: Header?
        let protectiveMBR: Bool

        init(prefix: Data, byteCount: UInt64, sourceBlockSize: UInt32?) throws {
            guard prefix.count <= prefixByteCount, byteCount >= 512,
                byteCount <= UInt64(Int64.max), byteCount % 512 == 0
            else { throw ProtocolError.malformed("image geometry") }
            if let sourceBlockSize {
                try validateBlockSize(sourceBlockSize)
                guard byteCount % UInt64(sourceBlockSize) == 0 else {
                    throw ProtocolError.malformed("source geometry capacity")
                }
            }
            self.byteCount = byteCount
            self.prefix = prefix
            sourceSize = sourceBlockSize ?? 512
            let bytes = [UInt8](prefix)
            let matches = Self.headers(in: bytes, byteCount: byteCount, backup: false)
            guard matches.count <= 1 else {
                throw ambiguousSectorUnits
            }
            primary = matches.first
            protectiveMBR = hasProtectiveMBR(bytes)
        }

        static func headers(in bytes: [UInt8], byteCount: UInt64, backup: Bool) -> [Header] {
            (9...16).compactMap { shift in
                let size = UInt32(1) << shift
                guard bytes.count >= Int(size) else { return nil }
                let offset = backup ? bytes.count - Int(size) : Int(size)
                return header(
                    in: bytes, at: offset, byteCount: byteCount, blockSize: size, backup: backup
                )
            }
        }
    }

    /// Both readers drive one scan. Only the header prefix, tail headers and the
    /// current 64 KiB checksum chunk are needed, even for large entry arrays.
    private struct Scan {
        typealias Range = (offset: UInt64, count: Int)
        let search: Search
        var headers: ArraySlice<Header>
        // The exclusive end of the medium described by the backup under inspection.
        // After an expansion the primary can still name the previous last block.
        var backupEnd: UInt64?
        var tail = Data()
        var selected: Header?
        var usesBackup = false
        var copiesDisagree = false
        var comparedBackup = false
        var badBackup = false
        var processed: UInt64 = 0
        var checksum: uLong = 0
        var digest: SHA256?
        var selectedDigest: SHA256.Digest?

        init(_ search: Search) {
            self.search = search
            headers = search.primary.map { [$0][...] } ?? []
            if search.sourceSize > 512 { digest = SHA256() }
        }

        mutating func nextRead() throws -> Range? {
            while let header = headers.first {
                try Task.checkCancellation()
                let array = header.entries
                guard array.length <= 16 * 1_048_576 else {
                    throw ProtocolError.limitExceeded("GPT partition entry array")
                }
                if processed == array.length {
                    if checksum == array.checksum {
                        if let selected {
                            guard selected.size == header.size else { throw ambiguousSectorUnits }
                            if selected.map != header.map || selectedDigest != digest?.finalize() {
                                copiesDisagree = true
                            }
                            comparedBackup = true
                        } else {
                            selected = header
                            selectedDigest = digest?.finalize()
                            usesBackup = backupEnd != nil
                        }
                        if backupEnd == nil && search.sourceSize == 512 { return nil }
                    } else if backupEnd != nil {
                        badBackup = true
                    }
                    headers.removeFirst()
                    processed = 0
                    checksum = 0
                    if digest != nil { digest = SHA256() }
                    continue
                }
                let range = (
                    offset: array.offset + processed,
                    count: Int(min(65_536, array.length - processed))
                )
                let cached = backupEnd == nil ? search.prefix : tail
                let base = backupEnd.map { $0 - UInt64(cached.count) } ?? 0
                if range.offset >= base
                    && range.offset + UInt64(range.count) <= base + UInt64(cached.count)
                {
                    try consume(
                        cached.dropFirst(Int(range.offset - base)).prefix(range.count), range: range
                    )
                    continue
                }
                return range
            }
            // A verified primary on a larger-sector source is itself evidence
            // to compare the two GPT copies. A backup alone can be left over
            // from reformatting and still requires a protective MBR.
            guard search.protectiveMBR || (search.sourceSize > 512 && selected != nil) else {
                return nil
            }
            let end: UInt64
            if backupEnd == nil {
                end = search.byteCount
            } else if backupEnd == search.byteCount, search.sourceSize > 512, !usesBackup,
                let selected
            {
                // Only follow an AlternateLBA from a validated primary and entry
                // array. Its address was bounded by the source capacity in header().
                end = (selected.map.backupLBA + 1) * UInt64(selected.size)
                guard end < search.byteCount else { return nil }
            } else {
                return nil
            }
            let length = Int(min(end, 65_536))
            return (end - UInt64(length), length)
        }

        mutating func consume(_ data: Data, range: Range) throws {
            if headers.isEmpty {
                guard data.count == range.count else {
                    throw ProtocolError.malformed("short GPT tail")
                }
                let end = range.offset + UInt64(range.count)
                backupEnd = end
                tail = data
                headers =
                    Search.headers(in: Array(data), byteCount: end, backup: true)[...]
            } else {
                guard data.count == range.count else {
                    throw ProtocolError.malformed("short GPT partition entries")
                }
                checksum = data.withUnsafeBytes {
                    zlib.crc32(
                        checksum, $0.bindMemory(to: UInt8.self).baseAddress, uInt(range.count))
                }
                digest?.update(data: data)
                processed += UInt64(range.count)
            }
        }

        func result() throws -> Inspection {
            if let selected {
                var agreed: AgreedMap?
                if !usesBackup, comparedBackup, !copiesDisagree, !badBackup {
                    agreed = AgreedMap(
                        blockSize: selected.size, firstUsable: selected.map.firstUsable,
                        lastUsable: selected.map.lastUsable, backupLBA: selected.map.backupLBA,
                        entriesOffset: selected.entries.offset,
                        entryCount: selected.map.entryCount, entrySize: selected.map.entrySize,
                        entriesChecksum: selected.entries.checksum)
                }
                return Inspection(
                    blockSize: selected.size, requiresReadOnly: usesBackup || copiesDisagree,
                    usesBackup: usesBackup, agreedMap: agreed,
                    protectiveMBR: search.protectiveMBR)
            }
            if badBackup { throw PartitionEntryChecksumError.backup }
            if search.primary != nil { throw PartitionEntryChecksumError.primary }
            return Inspection(
                blockSize: search.sourceSize, requiresReadOnly: false, usesBackup: false,
                agreedMap: nil, protectiveMBR: search.protectiveMBR)
        }
    }

    public static func sourceBlockSize(from attribute: Data) throws -> UInt32 {
        guard attribute.count == 4 else { throw ProtocolError.malformed("source block size") }
        let value = [UInt8](attribute).uint32(at: 0)
        try validateBlockSize(value)
        return value
    }

    private static func validateBlockSize(_ size: UInt32) throws {
        guard (512...65_536).contains(size), size.nonzeroBitCount == 1 else {
            throw ProtocolError.unsupported("source block size")
        }
    }

    private static func hasProtectiveMBR(_ bytes: [UInt8]) -> Bool {
        guard bytes.count >= 512, bytes[510] == 0x55, bytes[511] == 0xaa else { return false }
        let occupied = stride(from: 446, through: 494, by: 16).filter { bytes[$0 + 4] != 0 }
        guard occupied.count == 1, let entry = occupied.first else { return false }
        return bytes[entry + 4] == 0xee && bytes.little32(entry + 8) == 1
            && bytes.little32(entry + 12) != 0
    }

    private struct EntryArray {
        let offset: UInt64
        let length: UInt64
        let checksum: UInt32

    }

    private static func header(
        in bytes: [UInt8], at: Int, byteCount: UInt64, blockSize: UInt32, backup: Bool
    ) -> Header? {
        let block = UInt64(blockSize)
        guard byteCount % block == 0, byteCount / block >= 3, bytes.count >= at + 92,
            Array(bytes[at..<(at + 8)]) == Array("EFI PART".utf8),
            bytes.little32(at + 8) == 0x0001_0000,
            bytes.little32(at + 20) == 0
        else { return nil }
        let size = Int(bytes.little32(at + 12))
        guard (92...Int(blockSize)).contains(size), bytes.count >= at + size else { return nil }
        let current = bytes.little64(at + 24)
        let alternate = bytes.little64(at + 32)
        let first = bytes.little64(at + 40)
        let last = bytes.little64(at + 48)
        let table = bytes.little64(at + 72)
        let entries = UInt64(bytes.little32(at + 80))
        let entrySize = UInt64(bytes.little32(at + 84))
        guard entries > 0, entrySize >= 128, entrySize.nonzeroBitCount == 1,
            table >= 2, last >= first
        else { return nil }
        let length = entries * entrySize
        let tableBlocks = (length - 1) / block + 1
        if backup {
            guard current == byteCount / block - 1, alternate == 1, first >= 2 + tableBlocks,
                table > last, table < current, tableBlocks <= current - table
            else { return nil }
        } else {
            guard current == 1, alternate > last, alternate < byteCount / block,
                first >= table, tableBlocks <= first - table
            else { return nil }
        }
        var header = Array(bytes[at..<(at + size)])
        header.replaceSubrange(16..<20, with: [0, 0, 0, 0])
        guard crc32(header) == bytes.little32(at + 16) else { return nil }
        let array = EntryArray(
            offset: table * block, length: length, checksum: bytes.little32(at + 88))
        let map = PartitionMap(
            backupLBA: backup ? current : alternate, firstUsable: first,
            lastUsable: last, diskGUID: Array(bytes[at + 56..<at + 72]),
            entryCount: entries, entrySize: entrySize)
        return Header(size: blockSize, entries: array, map: map)
    }

    private static func crc32(_ bytes: [UInt8]) -> UInt32 {
        var crc = UInt32.max
        for byte in bytes {
            crc ^= UInt32(byte)
            for _ in 0..<8 {
                crc = (crc >> 1) ^ (crc & 1 == 0 ? 0 : 0xEDB8_8320)
            }
        }
        return ~crc
    }
}

extension [UInt8] {
    fileprivate func little32(_ offset: Int) -> UInt32 {
        (0..<4).reduce(0) { $0 | UInt32(self[offset + $1]) << ($1 * 8) }
    }
    fileprivate func little64(_ offset: Int) -> UInt64 {
        (0..<8).reduce(0) { $0 | UInt64(self[offset + $1]) << ($1 * 8) }
    }
}
