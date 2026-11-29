import Foundation

/// Read exact stored names from an unmounted HFS+ catalog with 4096-byte allocation blocks.
/// The leaf chain is scanned without making assumptions about HFS+ Unicode collation.
public struct HFSPlusCatalog: Sendable {
    public typealias Reader = (UInt64) async throws -> Data

    public struct Fork: Sendable {
        public let length: UInt64
        /// Partition-relative allocation blocks, in logical file order.
        public let extents: [Range<UInt32>]
        fileprivate let descriptor: [UInt8]

        public init(descriptor: [UInt8], volumeBlocks: UInt32) throws {
            guard descriptor.count == 80 else { throw ProtocolError.malformed("short HFS+ fork") }
            let length = descriptor.uint64(at: 0)
            let total = descriptor.uint32(at: 12)
            var ranges: [Range<UInt32>] = []
            var ended = false
            var sum: UInt64 = 0
            for i in stride(from: 16, to: 80, by: 8) {
                let start = descriptor.uint32(at: i)
                let count = descriptor.uint32(at: i + 4)
                if count == 0 {
                    guard start == 0 else { throw ProtocolError.malformed("empty HFS+ extent") }
                    ended = true
                    continue
                }
                guard !ended, start > 0, start < volumeBlocks, count <= volumeBlocks - start else {
                    throw ProtocolError.malformed("HFS+ extent outside volume")
                }
                let range = start..<(start + count)
                guard ranges.allSatisfy({ !$0.overlaps(range) }) else {
                    throw ProtocolError.malformed("overlapping HFS+ extents")
                }
                ranges.append(range)
                sum += UInt64(count)
            }
            guard sum == UInt64(total), length <= sum * 4096 else {
                throw ProtocolError.unsupported("requires complete inline HFS+ extents")
            }
            self.length = length
            self.descriptor = descriptor
            extents = ranges
        }

        public func sectorOffset(containing byte: UInt64) throws -> UInt64 {
            guard byte < length else { throw ProtocolError.malformed("past end of HFS+ fork") }
            var block = byte / 4096
            for range in extents {
                if block < UInt64(range.count) { return (UInt64(range.lowerBound) + block) * 4096 }
                block -= UInt64(range.count)
            }
            throw ProtocolError.malformed("unmapped HFS+ allocation block")
        }
    }

    public struct File: Sendable {
        public let id: UInt32
        public let parent: UInt32
        public let fork: Fork
        fileprivate let record: Int
        fileprivate let leaf: [UInt8]
        fileprivate let locations: [UInt64]

        /// The HFS+ content and attribute timestamps are consecutive UTC seconds since 1904.
        public func modificationSectors(at time: UInt32) -> [HFSPlusJournalTransaction.Sector] {
            var updated = leaf
            updated.put(time, at: record + 16)
            updated.put(time, at: record + 20)
            return locations.enumerated().compactMap { index, offset in
                let range = index * 4096..<(index + 1) * 4096
                guard updated[range] != leaf[range] else { return nil }
                return .init(offset: offset, data: Data(updated[range]))
            }
        }
    }

    private struct Match {
        let kind: UInt16
        let id: UInt32
        let record: Int
        let bytes: [UInt8]
        let locations: [UInt64]
    }

    public let catalogFork: Fork
    private let volumeBlocks: UInt32
    private let nodeBytes: Int
    private let nodeCount: UInt32
    private let firstLeaf: UInt32
    private let lastLeaf: UInt32
    private let recordCount: UInt32

    public init(volumeSector: Data, volumeBytes: UInt64, read: Reader) async throws {
        let bytes = Array(volumeSector)
        guard bytes.count == 4096, bytes.uint32(at: 1024) == 0x482b_0004,
            bytes.uint32(at: 1064) == 4096
        else { throw ProtocolError.unsupported("requires a 4Kn HFS+ volume") }
        volumeBlocks = bytes.uint32(at: 1068)
        guard volumeBlocks > 1, UInt64(volumeBlocks) * 4096 <= volumeBytes else {
            throw ProtocolError.malformed("invalid HFS+ allocation geometry")
        }
        catalogFork = try Fork(descriptor: Array(bytes[1296..<1376]), volumeBlocks: volumeBlocks)
        let head = Array(try await read(catalogFork.sectorOffset(containing: 0)))
        guard head.count == 4096, head[8] == 1, head[9] == 0, head.uint16(at: 10) == 3 else {
            throw ProtocolError.malformed("invalid HFS+ catalog header")
        }
        nodeBytes = Int(head.uint16(at: 32))
        nodeCount = head.uint32(at: 36)
        firstLeaf = head.uint32(at: 24)
        lastLeaf = head.uint32(at: 28)
        recordCount = head.uint32(at: 20)
        guard [4096, 8192, 16384, 32768].contains(nodeBytes), nodeCount > 1,
            UInt64(nodeCount) * UInt64(nodeBytes) <= catalogFork.length,
            firstLeaf > 0, firstLeaf < nodeCount, lastLeaf > 0, lastLeaf < nodeCount
        else { throw ProtocolError.malformed("invalid HFS+ catalog tree geometry") }
    }

    /// Resolve each parent starting at the HFS+ root CNID. Returns only plain regular files.
    public func file(at components: [String], read: Reader) async throws -> File {
        guard !components.isEmpty, components.count <= 64 else {
            throw ProtocolError.unsupported("HFS+ path depth")
        }
        var parent: UInt32 = 2
        var ancestors: Set<UInt32> = [parent]
        for (index, name) in components.enumerated() {
            let units = name.utf16
            guard !units.isEmpty, units.count <= 255, !units.contains(0) else {
                throw ProtocolError.malformed("invalid HFS+ catalog name")
            }
            let key = units.flatMap { [UInt8($0 >> 8), UInt8(truncatingIfNeeded: $0)] }
            let match = try await lookup(parent: parent, name: key, read: read)
            guard match.id >= 16, ancestors.insert(match.id).inserted else {
                throw ProtocolError.malformed("invalid HFS+ path identity")
            }
            if index < components.count - 1 {
                guard match.kind == 1 else { throw ProtocolError.malformed("expected HFS+ folder") }
                parent = match.id
                continue
            }
            let r = match.record
            let bytes = match.bytes
            guard match.kind == 2, bytes.uint16(at: r + 42) & 0xf000 == 0x8000,
                bytes[r + 41] & 0x20 == 0, bytes.uint32(at: r + 44) <= 1,
                bytes.uint16(at: r + 2) & 0x21 == 0,
                bytes.uint32(at: r + 48) != 0x686c_6e6b,
                bytes[(r + 168)..<(r + 248)].allSatisfy({ $0 == 0 })
            else { throw ProtocolError.unsupported("requires a plain HFS+ data fork") }
            let fork = try Fork(
                descriptor: Array(bytes[(r + 88)..<(r + 168)]), volumeBlocks: volumeBlocks)
            return File(
                id: match.id, parent: parent, fork: fork, record: r, leaf: bytes,
                locations: match.locations)
        }
        throw ProtocolError.invalidState
    }

    private func lookup(parent: UInt32, name: [UInt8], read: Reader) async throws -> Match {
        var found: Match?
        var node = firstLeaf
        var previous: UInt32 = 0
        var count: UInt64 = 0
        var seen = Set<UInt32>()
        while node != 0 {
            guard node < nodeCount, seen.count < 8192, seen.insert(node).inserted else {
                throw ProtocolError.malformed("invalid or oversized HFS+ leaf chain")
            }
            var leaf: [UInt8] = []
            var locations: [UInt64] = []
            for byte in stride(from: 0, to: nodeBytes, by: 4096) {
                let offset = try catalogFork.sectorOffset(
                    containing: UInt64(node) * UInt64(nodeBytes) + UInt64(byte))
                let data = try await read(offset)
                guard data.count == 4096 else { throw ProtocolError.malformed("short HFS+ leaf") }
                leaf += data
                locations.append(offset)
            }
            let entries = Int(leaf.uint16(at: 10))
            guard leaf[8] == 255, leaf[9] == 1, leaf.uint32(at: 4) == previous, entries > 0,
                entries < (nodeBytes - 14) / 2, leaf.uint16(at: nodeBytes - 2) == 14
            else { throw ProtocolError.malformed("invalid HFS+ leaf descriptor") }
            let table = nodeBytes - 2 * (entries + 1)
            for i in 0..<entries {
                let start = Int(leaf.uint16(at: nodeBytes - 2 * (i + 1)))
                let end = Int(leaf.uint16(at: nodeBytes - 2 * (i + 2)))
                guard start + 10 <= end, end <= table else {
                    throw ProtocolError.malformed("invalid HFS+ record offsets")
                }
                let key = Int(leaf.uint16(at: start))
                let units = Int(leaf.uint16(at: start + 6))
                let record = start + 2 + key
                guard units <= 255, key == 6 + 2 * units, record + 2 <= end else {
                    throw ProtocolError.malformed("invalid HFS+ key length")
                }
                guard leaf.uint32(at: start + 2) == parent,
                    leaf[(start + 8)..<record].elementsEqual(name)
                else { continue }
                let kind = leaf.uint16(at: record)
                guard found == nil,
                    (kind == 1 && end - record == 88)
                        || (kind == 2 && end - record == 248)
                else { throw ProtocolError.malformed("ambiguous or invalid HFS+ catalog record") }
                found = Match(
                    kind: kind, id: leaf.uint32(at: record + 8), record: record,
                    bytes: leaf, locations: locations)
            }
            count += UInt64(entries)
            previous = node
            node = leaf.uint32(at: 0)
        }
        guard previous == lastLeaf, count == UInt64(recordCount) else {
            throw ProtocolError.malformed("incomplete HFS+ catalog leaf chain")
        }
        guard let found else { throw ProtocolError.malformed("missing HFS+ catalog name") }
        return found
    }

    /// Patch just the data forks and their two modification dates. Both reads must come from
    /// the same exclusive volume snapshot. Preserve unrelated records, including shared leaves.
    public static func exchangedSectors(_ a: File, _ b: File, modified: UInt32) throws
        -> [HFSPlusJournalTransaction.Sector]
    {
        guard a.id != b.id, a.parent == b.parent else {
            throw ProtocolError.malformed("expected two distinct HFS+ siblings")
        }
        var originals: [UInt64: Data] = [:]
        var changed: [UInt64: Data] = [:]
        for (file, other) in [(a, b), (b, a)] {
            var dates = [UInt8](repeating: 0, count: 8)
            dates.put(modified, at: 0)
            dates.put(modified, at: 4)
            for (offset, bytes) in [(16, dates), (88, other.fork.descriptor)] {
                var consumed = 0
                while consumed < bytes.count {
                    let position = file.record + offset + consumed
                    let index = position / 4096
                    let location = file.locations[index]
                    let within = position % 4096
                    let length = min(4096 - within, bytes.count - consumed)
                    let original = Data(file.leaf[(index * 4096)..<((index + 1) * 4096)])
                    if let prior = originals[location], prior != original {
                        throw ProtocolError.malformed("HFS+ catalog changed during preparation")
                    }
                    originals[location] = original
                    if changed[location] == nil { changed[location] = original }
                    changed[location]?.replaceSubrange(
                        within..<within + length,
                        with: bytes[consumed..<consumed + length])
                    consumed += length
                }
            }
        }
        return changed.keys.sorted().compactMap { offset in
            guard let data = changed[offset], data != originals[offset] else { return nil }
            return .init(offset: offset, data: data)
        }
    }
}
