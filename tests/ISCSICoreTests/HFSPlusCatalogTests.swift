import Foundation
import ISCSICore
import Testing

private struct CatalogFixture {
    var sectors: [UInt64: Data] = [:]
    let block = 4096
    var volume: Data { sectors[0]! }

    init(duplicate: Bool = false) {
        var vol = [UInt8](repeating: 0, count: block)
        vol.put(UInt32(0x482b_0004), at: 1024)
        vol.put(UInt32(block), at: 1064)
        vol.put(UInt32(128), at: 1068)
        // Each 8 KiB node spans two sectors. The first leaf straddles two catalog extents.
        vol.replaceSubrange(1296..<1376, with: Self.fork(49152, [(8, 3), (32, 9)]))
        sectors[0] = Data(vol)
        var head = [UInt8](repeating: 0, count: block)
        head[8] = 1
        head.put(UInt16(3), at: 10)
        head.put(UInt32(duplicate ? 7 : 6), at: 20)
        head.put(UInt32(1), at: 24)
        head.put(UInt32(2), at: 28)
        head.put(UInt16(8192), at: 32)
        head.put(UInt32(6), at: 36)
        sectors[8 * 4096] = Data(head)
        let folder = Self.record("A", 2, id: 18, folder: true)
        let sibling = Self.record("B", 2, id: 19, folder: true)
        let original = Self.record("Source", 18, id: 21)
        let target = Self.record("Destination", 18, id: 22)
        let decoy = Self.record("Source", 19, id: 23)
        let unicode = Self.record("e\u{301}", 18, id: 24)
        let a = Self.leaf([folder, sibling, original], previous: 0, next: 2)
        let b = Self.leaf(
            [target, decoy, unicode] + (duplicate ? [original] : []), previous: 1, next: 0)
        for (i, n) in [10, 32, 33, 34].enumerated() {
            let start = (i % 2) * 4096
            sectors[UInt64(n * 4096)] = Data((i < 2 ? a : b)[start..<start + 4096])
        }
    }

    static func fork(_ length: UInt64, _ spans: [(UInt32, UInt32)]) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: 80)
        bytes.put(length, at: 0)
        bytes.put(spans.reduce(UInt32(0)) { $0 + $1.1 }, at: 12)
        for (i, pair) in spans.enumerated() {
            bytes.put(pair.0, at: 16 + i * 8)
            bytes.put(pair.1, at: 20 + i * 8)
        }
        return bytes
    }

    static func record(_ name: String, _ parent: UInt32, id: UInt32, folder: Bool = false)
        -> [UInt8]
    {
        let key = 6 + name.utf16.count * 2
        let r = key + 2
        var bytes = [UInt8](repeating: 0, count: r + (folder ? 88 : 248))
        bytes.put(UInt16(key), at: 0)
        bytes.put(parent, at: 2)
        bytes.put(UInt16(name.utf16.count), at: 6)
        for (i, unit) in name.utf16.enumerated() { bytes.put(unit, at: 8 + 2 * i) }
        bytes.put(UInt16(folder ? 1 : 2), at: r)
        bytes.put(id, at: r + 8)
        if !folder {
            bytes.put(UInt16(0x81a4), at: r + 42)
            bytes.put(UInt32(1), at: r + 44)
            bytes.replaceSubrange(
                (r + 88)..<(r + 168), with: fork(5000, [(id + 40, 1), (id + 60, 1)]))
        }
        return bytes
    }

    static func leaf(_ records: [[UInt8]], previous: UInt32, next: UInt32) -> [UInt8] {
        var node = [UInt8](repeating: 0, count: 8192)
        node.put(next, at: 0)
        node.put(previous, at: 4)
        node[8] = 255
        node[9] = 1
        node.put(UInt16(records.count), at: 10)
        var pos = 14
        for (i, record) in records.enumerated() {
            node.put(UInt16(pos), at: 8192 - 2 * (i + 1))
            node.replaceSubrange(pos..<pos + record.count, with: record)
            pos += record.count
        }
        node.put(UInt16(pos), at: 8192 - 2 * (records.count + 1))
        return node
    }

    func read(_ offset: UInt64) throws -> Data {
        guard let value = sectors[offset] else { throw ProtocolError.malformed("unexpected read") }
        return value
    }
    func catalog() async throws -> HFSPlusCatalog {
        try await HFSPlusCatalog(volumeSector: volume, volumeBytes: 128 * 4096, read: read)
    }
}

struct HFSPlusCatalogTests {
    @Test func resolvesExactKeysAndFragmentedNodesAndForks() async throws {
        let seed = CatalogFixture()
        let catalog = try await seed.catalog()
        let source = try await catalog.file(at: ["A", "Source"], read: seed.read)
        let destination = try await catalog.file(at: ["A", "Destination"], read: seed.read)
        let decoy = try await catalog.file(at: ["B", "Source"], read: seed.read)
        #expect([source.id, destination.id, decoy.id] == [21, 22, 23])
        #expect(try source.fork.sectorOffset(containing: 4097) == 81 * 4096)
        #expect(throws: ProtocolError.self) { try source.fork.sectorOffset(containing: 5000) }
        let changed = try HFSPlusCatalog.exchangedSectors(source, destination, modified: 42)
        #expect(changed.map(\.offset) == [10 * 4096, 33 * 4096])
        var result = seed
        for sector in changed { result.sectors[sector.offset] = sector.data }
        let reopened = try await result.catalog()
        let new = try await reopened.file(at: ["A", "Destination"], read: result.read)
        #expect(new.id == destination.id && new.fork.extents == source.fork.extents)
        #expect(
            try await reopened.file(at: ["B", "Source"], read: result.read).fork.extents
                == decoy.fork.extents)
        #expect(try await reopened.file(at: ["A", "e\u{301}"], read: result.read).id == 24)
        await #expect(throws: ProtocolError.self) {
            try await reopened.file(at: ["A", "é"], read: result.read)
        }
        #expect(throws: ProtocolError.self) {
            try HFSPlusCatalog.exchangedSectors(source, decoy, modified: 42)
        }
    }

    @Test func changesOnlyTheBoundFileModificationDates() async throws {
        let seed = CatalogFixture()
        let catalog = try await seed.catalog()
        let file = try await catalog.file(at: ["A", "Destination"], read: seed.read)
        let updates = file.modificationSectors(at: 0x1122_3344)
        let changed = try #require(updates.first)
        #expect(updates.count == 1 && changed.offset == 33 * 4096)
        var expected = Array(try seed.read(changed.offset))
        let record = 14 + 8 + 2 * "Destination".utf16.count
        expected.put(UInt32(0x1122_3344), at: record + 16)
        expected.put(UInt32(0x1122_3344), at: record + 20)
        #expect(changed.data == Data(expected))
        var reopened = seed
        reopened.sectors[changed.offset] = changed.data
        let same = try await reopened.catalog().file(at: ["A", "Destination"], read: reopened.read)
        #expect(same.id == file.id && same.fork.extents == file.fork.extents)
        #expect(same.modificationSectors(at: 0x1122_3344).isEmpty)
    }

    @Test func refusesAmbiguousIncompleteOrMalformedTrees() async throws {
        for variant in 0..<5 {
            var seed = CatalogFixture(duplicate: variant == 0)
            switch variant {
            case 1: seed.sectors[33 * 4096]![3] = 1  // back to the first leaf
            case 2: seed.sectors[32 * 4096]![4095] = 32  // invalid first record offset
            case 3: seed.sectors[34 * 4096] = Data([0])
            case 4: seed.sectors[8 * 4096]![23] = 8  // declared count exceeds chain
            default: break
            }
            let catalog = try await seed.catalog()
            await #expect(throws: ProtocolError.self) {
                try await catalog.file(at: ["A", "Source"], read: seed.read)
            }
        }
    }

    @Test func refusesLinkedOrCompressedFiles() async throws {
        for (offset, value) in [(3, UInt8(0x20)), (41, 0x20), (47, 2)] {
            var seed = CatalogFixture()
            let original = Array(seed.sectors[10 * 4096]!)
            let folder = CatalogFixture.record("A", 2, id: 18, folder: true)
            let start = 14 + 2 * folder.count
            let record = start + 2 + Int(original.uint16(at: start))
            seed.sectors[10 * 4096]![record + offset] = value
            let catalog = try await seed.catalog()
            await #expect(throws: ProtocolError.self) {
                try await catalog.file(at: ["A", "Source"], read: seed.read)
            }
        }
    }

    @Test func refusesOverlappingOutsideOrOverflowExtents() throws {
        for spans: [(UInt32, UInt32)] in [[(4, 2), (5, 1)], [(127, 2)], [(6, 1), (0, 0), (9, 1)]] {
            #expect(throws: ProtocolError.self) {
                try HFSPlusCatalog.Fork(
                    descriptor: CatalogFixture.fork(4096, spans), volumeBlocks: 128)
            }
        }
        var missing = CatalogFixture.fork(4096, [(4, 1)])
        missing.put(UInt32(2), at: 12)
        #expect(throws: ProtocolError.self) {
            try HFSPlusCatalog.Fork(descriptor: missing, volumeBlocks: 128)
        }
    }
}
