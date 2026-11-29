import Foundation

/// One checksummed transaction in an empty internal 4Kn HFS+ journal.
/// Offsets are in bytes from the start of the HFS+ partition. Preparing the transaction only reads.
/// A writer needs exclusive access across preparation and completion. Flush staged file data,
/// the body, and publication in order. Flush the home sectors before writing the checkpoint.
public struct HFSPlusJournalTransaction: Sendable {
    public struct Sector: Sendable {
        public let offset: UInt64
        public let data: Data

        public init(offset: UInt64, data: Data) {
            self.offset = offset
            self.data = data
        }
    }

    /// Ordered writes to free journal space, including a replay terminator when reusing a slot.
    public let bodyWrites: [Sector]
    public let publication: Sector
    public let checkpoint: Sector

    public static func prepare(
        volumeBytes: UInt64, journalOffset: UInt64, journalBytes: UInt64, homes: [Sector],
        readSector: (UInt64) async throws -> Data
    ) async throws -> Self {
        let block: UInt64 = 4096
        guard volumeBytes % block == 0, journalOffset >= block, journalOffset % block == 0,
            journalBytes >= 3 * block, journalBytes % block == 0,
            journalOffset <= volumeBytes, journalBytes <= volumeBytes - journalOffset,
            !homes.isEmpty
        else { throw ProtocolError.malformed("HFS+ journal geometry") }

        let header = Array(try await readSector(journalOffset))
        guard header.count == Int(block) else {
            throw ProtocolError.malformed("short HFS+ journal header")
        }
        let little: Bool
        switch header.uint64(at: 0) {
        case 0x784c_4e4a_7856_3412: little = true
        case 0x4a4e_4c78_1234_5678: little = false
        default: throw ProtocolError.malformed("HFS+ journal signature")
        }
        func get32(_ offset: Int) -> UInt32 {
            let raw = header.uint32(at: offset)
            return little ? raw.byteSwapped : raw
        }
        func get64(_ offset: Int) -> UInt64 {
            let raw = header.uint64(at: offset)
            return little ? raw.byteSwapped : raw
        }
        func put<T: FixedWidthInteger>(_ value: T, at offset: Int, in bytes: inout [UInt8]) {
            bytes.put(little ? value.byteSwapped : value, at: offset)
        }
        var checksumInput = Array(header.prefix(44))
        checksumInput.put(UInt32(0), at: 36)
        func ringPosition(_ position: UInt64) -> UInt64 {
            position == journalBytes ? block : position
        }
        let cursor = ringPosition(get64(16))
        let listBytes = Int(get32(32))
        let oldSequence = get32(44)
        guard get32(40) == UInt32(block), get64(24) == journalBytes,
            checksum(checksumInput) == get32(36),
            ringPosition(get64(8)) == cursor, cursor >= block, cursor % block == 0,
            cursor < journalBytes,
            oldSequence > 0, oldSequence < UInt32.max, listBytes >= Int(block),
            listBytes % Int(block) == 0
        else { throw ProtocolError.unsupported("requires a valid empty 4Kn HFS+ journal") }
        let slots = (listBytes - 16) / 16
        guard slots <= Int(UInt16.max), homes.count < slots else {
            throw ProtocolError.unsupported("HFS+ transaction exceeds one block list")
        }
        let bodyBytes = UInt64(listBytes) + UInt64(homes.count) * block
        guard bodyBytes < journalBytes - block else {
            throw ProtocolError.unsupported("HFS+ transaction leaves no journal successor")
        }
        var seen = Set<UInt64>()
        for home in homes {
            guard home.offset % block == 0, home.offset < volumeBytes,
                home.data.count == Int(block),
                !(journalOffset..<(journalOffset + journalBytes)).contains(home.offset),
                seen.insert(home.offset).inserted
            else { throw ProtocolError.malformed("invalid HFS+ journal home sector") }
        }
        let tailBytes = journalBytes - cursor
        let end = bodyBytes < tailBytes ? cursor + bodyBytes : block + (bodyBytes - tailBytes)
        let successor = try await readSector(journalOffset + end)
        guard successor.count == Int(block) else {
            throw ProtocolError.malformed("short HFS+ journal successor")
        }
        let sequence = oldSequence + 1
        var list = [UInt8](repeating: 0, count: listBytes)
        put(UInt16(slots), at: 0, in: &list)
        put(UInt16(homes.count + 1), at: 2, in: &list)
        put(UInt32(bodyBytes), at: 4, in: &list)
        put(UInt32(3), at: 12, in: &list)
        put(sequence, at: 28, in: &list)
        for (index, home) in homes.enumerated() {
            let entry = 32 + 16 * index
            put(home.offset / block, at: entry, in: &list)
            put(UInt32(block), at: entry + 8, in: &list)
            put(checksum(home.data), at: entry + 12, in: &list)
        }
        put(checksum(list.prefix(32)), at: 8, in: &list)
        var data = Data(list)
        for home in homes { data.append(home.data) }
        let tailCount = Int(min(bodyBytes, tailBytes))
        var bodyWrites = [Sector(offset: journalOffset + cursor, data: data.prefix(tailCount))]
        if tailCount < data.count {
            bodyWrites.append(
                Sector(offset: journalOffset + block, data: Data(data.dropFirst(tailCount))))
        }
        // Apple can scan past the published end. Invalidate any previous list header there
        // before the body barrier, so replay cannot apply a transaction from an older lap.
        if successor.prefix(32).contains(where: { $0 != 0 }) {
            let terminator = Data(repeating: 0, count: 32) + successor.dropFirst(32)
            bodyWrites.append(Sector(offset: journalOffset + end, data: terminator))
        }

        func updatedHeader(start: UInt64) -> Sector {
            var updated = header
            put(start, at: 8, in: &updated)
            put(end, at: 16, in: &updated)
            put(UInt32(0), at: 36, in: &updated)
            put(sequence, at: 44, in: &updated)
            put(checksum(updated.prefix(44)), at: 36, in: &updated)
            return Sector(offset: journalOffset, data: Data(updated))
        }
        return Self(
            bodyWrites: bodyWrites,
            publication: updatedHeader(start: cursor), checkpoint: updatedHeader(start: end))
    }

    private static func checksum(_ bytes: some Sequence<UInt8>) -> UInt32 {
        ~bytes.reduce(UInt32(0)) { ($0 << 8) ^ ($0 &+ UInt32($1)) }
    }
}
