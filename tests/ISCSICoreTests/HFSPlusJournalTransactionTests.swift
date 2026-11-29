import Foundation
import ISCSICore
import Testing

private struct JournalVector: Sendable {
    let empty: String
    let list: String
    let published: String
    let checkpoint: String
}

private let journalVectors = [
    JournalVector(
        empty:
            "784c4e4a7856341200100000000000000010000000000000000080000000000000200000bf2afd08001000002a000000",
        list:
            "ff010200003000009f519d53030000000000000000000000000000002b000000040000000000000000100000ff1f7ffd",
        published:
            "784c4e4a78563412001000000000000000400000000000000000800000000000002000008f2acd08001000002b000000",
        checkpoint:
            "784c4e4a78563412004000000000000000400000000000000000800000000000002000005f2a1d08001000002b000000"
    ),
    JournalVector(
        empty:
            "4a4e4c78123456780000000000001000000000000000100000000000008000000000200086191ebf000010000000002a",
        list:
            "01ff000200003000ffffcf9f000000030000000000000000000000000000002b000000000000000400001000fd7f1fff",
        published:
            "4a4e4c78123456780000000000001000000000000000400000000000008000000000200086192e8f000010000000002b",
        checkpoint:
            "4a4e4c7812345678000000000000400000000000000040000000000000800000000020008619fe5f000010000000002b"
    ),
]

private func sector(_ hex: String) -> Data {
    var sector = Data(repeating: 0, count: 4096)
    let chars = Array(hex.utf8)
    for i in stride(from: 0, to: chars.count, by: 2) {
        sector[i / 2] = UInt8(String(decoding: chars[i..<i + 2], as: UTF8.self), radix: 16)!
    }
    return sector
}

private let journalBase: UInt64 = 1 << 20
private let home = HFSPlusJournalTransaction.Sector(
    offset: 16384, data: Data(repeating: 0x5a, count: 4096))

private func prepareJournal(
    _ header: Data, _ homes: [HFSPlusJournalTransaction.Sector],
    successor: Data = Data(repeating: 0, count: 4096), end: UInt64 = 16384,
    size: UInt64 = 8 << 20
) async throws -> HFSPlusJournalTransaction {
    try await HFSPlusJournalTransaction.prepare(
        volumeBytes: 16 << 20, journalOffset: journalBase, journalBytes: size, homes: homes
    ) { offset in
        if offset == journalBase { return header }
        guard offset == journalBase + end else { throw ProtocolError.invalidState }
        return successor
    }
}

@Test private func preparesJournalBytesInBothOnDiskByteOrders() async throws {
    for vector in journalVectors {
        let tx = try await prepareJournal(sector(vector.empty), [home])
        #expect(tx.bodyWrites.count == 1)
        let body = try #require(tx.bodyWrites.first)
        #expect(body.offset == journalBase + 4096)
        #expect(body.data == sector(vector.list) + Data(repeating: 0, count: 4096) + home.data)
        #expect(tx.publication.data == sector(vector.published))
        #expect(tx.checkpoint.data == sector(vector.checkpoint))
        #expect(tx.publication.offset == journalBase && tx.checkpoint.offset == journalBase)
    }
}

private func locatedHeader(
    _ base: String, start: UInt64, end: UInt64, size: UInt64 = 8 << 20, sequence: UInt32 = 42
) -> Data {
    var data = sector(base)
    func store<T: FixedWidthInteger>(_ value: T, at index: Int) {
        let encoded = data[0] == 0x78 ? value.littleEndian : value.bigEndian
        withUnsafeBytes(of: encoded) { data.replaceSubrange(index..<index + $0.count, with: $0) }
    }
    store(start, at: 8)
    store(end, at: 16)
    store(size, at: 24)
    store(UInt32(0), at: 36)
    store(sequence, at: 44)
    var sum: UInt32 = 0
    for byte in data.prefix(44) { sum = (sum << 8) ^ (sum &+ UInt32(byte)) }
    store(~sum, at: 36)
    return data
}

@Test private func reusesReleasedJournalSpaceAcrossThePhysicalEnd() async throws {
    let size: UInt64 = 8 << 20
    let block: UInt64 = 4096
    let stale = Data(repeating: 0xa5, count: Int(block))
    for vector in journalVectors {
        let body = sector(vector.list) + Data(repeating: 0, count: Int(block)) + home.data
        for tailBlocks: UInt64 in [0, 1, 2, 3, 4] {
            let pos = size - tailBlocks * block
            let start = pos == size ? block : pos
            let end = block + (start - block + UInt64(body.count)) % (size - block)
            let tx = try await prepareJournal(
                locatedHeader(vector.empty, start: pos, end: pos), [home], successor: stale,
                end: end)
            let writes = tx.bodyWrites.dropLast()
            let length = min(UInt64(body.count), size - start)
            #expect(
                writes.map(\.offset)
                    == (length < body.count
                        ? [journalBase + start, journalBase + block] : [journalBase + start]))
            #expect(writes.first?.data.count == Int(length))
            #expect(writes.reduce(into: Data()) { $0.append($1.data) } == body)
            #expect(tx.bodyWrites.last?.offset == journalBase + end)
            #expect(tx.bodyWrites.last?.data == Data(repeating: 0, count: 32) + stale.dropFirst(32))
            #expect(
                tx.publication.data
                    == locatedHeader(vector.empty, start: start, end: end, sequence: 43))
            #expect(
                tx.checkpoint.data
                    == locatedHeader(vector.empty, start: end, end: end, sequence: 43))
        }
        for (start, end) in [(block, size), (size, block)] {
            _ = try await prepareJournal(
                locatedHeader(vector.empty, start: start, end: end), [home])
        }
        let small = 4 * block
        await #expect(throws: ProtocolError.self) {
            try await prepareJournal(
                locatedHeader(vector.empty, start: block, end: block, size: small), [home],
                size: small)
        }
    }
}

@Test private func refusesNonemptyOrCorruptJournalsAndShortSuccessors() async {
    for vector in journalVectors {
        let header = sector(vector.empty)
        var corrupt = header
        corrupt[36] ^= 1
        for invalid in [corrupt, Data(header.dropLast()), sector(vector.published)] {
            await #expect(throws: ProtocolError.self) { try await prepareJournal(invalid, [home]) }
        }
        await #expect(throws: ProtocolError.self) {
            try await prepareJournal(header, [home], successor: Data(repeating: 0, count: 4095))
        }
    }
}

@Test private func consecutiveCheckpointsReuseTheSameJournalSlots() async throws {
    let block: UInt64 = 4096
    let size = 512 * block
    let header = journalVectors[0].empty
    var cursor = size - block
    var media = [journalBase: locatedHeader(header, start: cursor, end: cursor, size: size)]
    var wraps = 0
    var retiredSlots = 0
    for iteration in 1...350 {
        let payload = Data(repeating: UInt8(truncatingIfNeeded: iteration), count: Int(block))
        let tx = try await HFSPlusJournalTransaction.prepare(
            volumeBytes: 16 << 20, journalOffset: journalBase, journalBytes: size,
            homes: [.init(offset: home.offset, data: payload)]
        ) { address in media[address] ?? Data(repeating: 0, count: Int(block)) }
        let end = block + (cursor - block + 3 * block) % (size - block)
        if end < cursor { wraps += 1 }
        if tx.bodyWrites.last?.offset == journalBase + end { retiredSlots += 1 }
        for write in tx.bodyWrites {
            for pos in stride(from: 0, to: write.data.count, by: Int(block)) {
                let address = write.offset + UInt64(pos)
                try #require((journalBase + block..<journalBase + size).contains(address))
                media[address] = write.data.subdata(in: pos..<pos + Int(block))
            }
        }
        #expect(media[journalBase + end]?.prefix(32).allSatisfy { $0 == 0 } ?? true)
        let dataPos = block + (cursor - block + 2 * block) % (size - block)
        #expect(media[journalBase + dataPos] == payload)
        #expect(
            tx.checkpoint.data
                == locatedHeader(
                    header, start: end, end: end, size: size, sequence: UInt32(42 + iteration)))
        media[journalBase] = tx.checkpoint.data
        cursor = end
    }
    #expect(wraps == 3)
    #expect(retiredSlots > 0)
}

@Test private func refusesOverlappingDuplicateUnalignedOrOutOfRangeJournalHomes() async {
    for offsets: [UInt64] in [
        [], [home.offset, home.offset], [journalBase], [UInt64.max], [123], [16 << 20],
    ] {
        await #expect(throws: ProtocolError.self) {
            try await prepareJournal(
                sector(journalVectors[0].empty), offsets.map { .init(offset: $0, data: home.data) })
        }
    }
}
