import Foundation
import Testing

@testable import ISCSICore

// Known answers: RFC 7143 Appendix A.4 (rfc7143.txt lines 14482-14530) and RFC 3720 Appendix
// B.4, which adds the SCSI Read (10) Command PDU. The values are the bytes as transmitted.
private let rfcVectors: [(name: String, bytes: [UInt8], wire: [UInt8])] = [
    ("32 bytes of zeroes", [UInt8](repeating: 0, count: 32), [0xAA, 0x36, 0x91, 0x8A]),
    ("32 bytes of ones", [UInt8](repeating: 0xFF, count: 32), [0x43, 0xAB, 0xA8, 0x62]),
    ("incrementing 00..1f", (0..<32).map { UInt8($0) }, [0x4E, 0x79, 0xDD, 0x46]),
    ("decrementing 1f..00", (0..<32).map { UInt8(31 - $0) }, [0x5C, 0xDB, 0x3F, 0x11]),
    (
        "SCSI Read (10) Command PDU",
        [
            0x01, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00,
            0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x18, 0x28, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ],
        [0x56, 0x3A, 0x96, 0xD9]
    ),
]

@Test func crc32cMatchesTheRFCExamples() {
    for vector in rfcVectors {
        #expect(CRC32C.wireBytes(vector.bytes) == vector.wire, "\(vector.name)")
        #expect(CRC32C.checksum(Data(vector.bytes)) == UInt32(littleEndian: wire(vector.wire)))
        // The oracle the other tests compare with gives the same answers.
        #expect(LegacyCRC32C.wireBytes(vector.bytes) == vector.wire, "\(vector.name)")
    }
}

private func wire(_ bytes: [UInt8]) -> UInt32 {
    bytes.enumerated().reduce(0) { $0 | UInt32($1.element) << ($1.offset * 8) }
}

/// Every alignment of the start address, 0 to 15, with lengths exhaustive to 256 bytes, every
/// power of two and its neighbours to 65,536, and 24 seeded random lengths up to 65,536.
@Test func crc32cMatchesTheTableAtEveryAlignment() {
    var generator = SeededGenerator(seed: 0x4352_4333_3243)
    let capacity = 65_536 + 16
    let memory = UnsafeMutableRawBufferPointer.allocate(byteCount: capacity, alignment: 64)
    defer { memory.deallocate() }
    for index in 0..<capacity { memory[index] = UInt8.random(in: .min ... .max, using: &generator) }
    var lengths = Array(0...256)
    for shift in 9...16 { lengths += [(1 << shift) - 1, 1 << shift, (1 << shift) + 1] }
    lengths = lengths.filter { $0 <= 65_536 }
    for alignment in 0..<16 {
        let random = (0..<24).map { _ in Int.random(in: 0...65_536, using: &generator) }
        for length in lengths + random {
            let bytes = UnsafeRawBufferPointer(rebasing: memory[alignment..<(alignment + length)])
            let expected = LegacyCRC32C.checksum(bytes)
            guard CRC32C.checksum(bytes) == expected else {
                Issue.record("alignment \(alignment), length \(length)")
                return
            }
        }
    }
}

@Test func incrementalUpdatesEqualOneChecksum() {
    var generator = SeededGenerator(seed: 0x5350_4C49_54)
    for _ in 0..<200 {
        let bytes = generator.bytes(Int.random(in: 0...20_000, using: &generator))
        let whole = LegacyCRC32C.checksum(bytes)
        var cuts = (0..<Int.random(in: 0...6, using: &generator)).map { _ in
            Int.random(in: 0...bytes.count, using: &generator)
        }
        cuts = ([0] + cuts.sorted() + [bytes.count])
        var crc = CRC32C()
        for (start, end) in zip(cuts, cuts.dropFirst()) {
            // Alternate the entry points: raw buffer, Data slice, generic sequence.
            switch start % 3 {
            case 0: bytes[start..<end].withUnsafeBytes { crc.update($0) }
            case 1: crc.update(Data(bytes)[start..<end])
            default: crc.update(bytes[start..<end])
            }
        }
        #expect(crc.value == whole)
        #expect(CRC32C.checksum(Data(bytes)) == whole)
        #expect(CRC32C.checksum(bytes) == whole)
    }
}

@Test func crc32cOfNothingAndOfNonContiguousSequences() {
    #expect(CRC32C().value == 0)
    #expect(CRC32C.checksum(Data()) == 0)
    #expect(CRC32C.checksum(UnsafeRawBufferPointer(start: nil, count: 0)) == 0)
    // A sequence without contiguous storage takes the copying path.
    let lazy = (0..<1000).lazy.map { UInt8(truncatingIfNeeded: $0 &* 7) }
    #expect(CRC32C.checksum(lazy) == LegacyCRC32C.checksum(Array(lazy)))
    var sliced = Data([9, 9, 9])
    sliced.append(contentsOf: (0..<64).map { UInt8($0) })
    #expect(
        CRC32C.checksum(sliced.dropFirst(3)) == LegacyCRC32C.checksum((0..<64).map { UInt8($0) }))
}

/// Not run by `make test`: `ISCSI_S1_BENCHMARK=1 swift test -c release -Xswiftc
/// -enable-testing --filter Throughput` prints MB/s of the table code as Kurazuna 1.0 beta 2
/// ran it (over an `ArraySlice` when decoding, over `Data` when encoding) and of the Armv8 code.
@Test(.enabled(if: ProcessInfo.processInfo.environment["ISCSI_S1_BENCHMARK"] == "1"))
func crc32cThroughput() {
    var generator = SeededGenerator(seed: 0x4245_4E43_48)
    for size in [8_192, 262_144, 1_048_576] {
        let bytes = generator.bytes(size)
        let data = Data(bytes)
        let legacyRounds = max(1, 32 * 1_048_576 / size)
        let rounds = max(1, 1_024 * 1_048_576 / size)
        var sink: UInt32 = 0
        let slice = measure(rounds: legacyRounds) {
            sink ^= LegacyCRC32C.checksum(bytes[0..<bytes.count])
        }
        let legacyData = measure(rounds: legacyRounds) { sink ^= LegacyCRC32C.checksum(data) }
        let armData = measure(rounds: rounds) { sink ^= CRC32C.checksum(data) }
        let armRaw = measure(rounds: rounds) {
            sink ^= bytes.withUnsafeBytes { CRC32C.checksum($0) }
        }
        func rate(_ seconds: Double, _ rounds: Int) -> String {
            String(format: "%.0f", Double(size * rounds) / seconds / 1_000_000)
        }
        print(
            "CRC32C \(size) B: table ArraySlice \(rate(slice, legacyRounds)) MB/s,"
                + " table Data \(rate(legacyData, legacyRounds)) MB/s,"
                + " Armv8 Data \(rate(armData, rounds)) MB/s,"
                + " Armv8 raw \(rate(armRaw, rounds)) MB/s (sink \(sink))")
    }
}

func measure(rounds: Int, _ body: () -> Void) -> Double {
    body()
    let clock = ContinuousClock()
    let start = clock.now
    for _ in 0..<rounds { body() }
    let elapsed = start.duration(to: clock.now).components
    return Double(elapsed.seconds) + Double(elapsed.attoseconds) / 1e18
}
