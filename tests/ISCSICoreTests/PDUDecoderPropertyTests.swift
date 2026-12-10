import Foundation
import Testing

@testable import ISCSICore

private enum Outcome: Equatable {
    case pdus([PDU])
    case failure(ProtocolError)
}

private let digestModes = [
    DigestPolicy(), DigestPolicy(header: true), DigestPolicy(data: true),
    DigestPolicy(header: true, data: true),
]

private let opcodes: [UInt8] = [0x25, 0x21, 0x31, 0x20, 0x24, 0x32, 0x3F, 0x26]

private func randomPDU(dataLength: Int, using generator: inout SeededGenerator) throws -> PDU {
    var header = generator.bytes(48)
    header[0] = opcodes.randomElement(using: &generator)!
    header[4] = 0
    return try PDU(header: header, data: Data(generator.bytes(dataLength)))
}

/// Feeds `stream` in pieces ending at `cuts` to the copy-free decoder and to the legacy one, and
/// requires the same PDUs, errors and framing state after every piece.
private func expectSameDecoding(
    _ stream: Data, cuts: [Int], digests: DigestPolicy, maximumDataLength: Int = 262_144,
    sourceLocation: SourceLocation = #_sourceLocation
) throws {
    var decoder = try PDUDecoder(maximumDataLength: maximumDataLength, digests: digests)
    var oracle = try LegacyPDUDecoder(maximumDataLength: maximumDataLength, digests: digests)
    var start = 0
    for end in cuts + [stream.count] where end >= start {
        let piece = stream[start..<end]
        start = end
        let outcome: Outcome
        do { outcome = .pdus(try decoder.append(piece)) } catch let error as ProtocolError {
            outcome = .failure(error)
        }
        let expected: Outcome
        do { expected = .pdus(try oracle.append(piece)) } catch let error as ProtocolError {
            expected = .failure(error)
        }
        // After a failure every later append throws, so `bytesNeeded` no longer matters.
        let failed: Bool
        if case .failure = expected { failed = true } else { failed = false }
        guard outcome == expected, decoder.isAtFrameBoundary == oracle.isAtFrameBoundary,
            failed || decoder.bytesNeeded == oracle.bytesNeeded
        else {
            Issue.record(
                "pieces ending at \(cuts), digests \(digests): \(outcome) != \(expected)",
                sourceLocation: sourceLocation)
            return
        }
    }
}

/// The boundaries of each frame in a stream, and the bytes on either side of them.
private func boundaryCuts(_ pdus: [PDU], digests: DigestPolicy) -> [Int] {
    var cuts: Set<Int> = []
    var start = 0
    for pdu in pdus {
        let dataStart = start + PDU.headerLength + (digests.header ? 4 : 0)
        let points = [
            start, start + 1, start + 4, start + 8, start + 47, start + 48, start + 49,
            start + 51, start + 52, dataStart + 1, dataStart + pdu.data.count,
            dataStart + ((pdu.data.count + 3) & ~3),
        ]
        start += PDU.frameLength(dataLength: pdu.data.count, digests: digests)
        cuts.formUnion(points + [start - 4, start - 1, start + 1])
    }
    return cuts.filter { $0 >= 0 && $0 <= start }.sorted()
}

@Test func theEncoderWritesTheSameBytesAsTheLegacyEncoder() throws {
    var generator = SeededGenerator(seed: 0x454E_434F_4445)
    for digests in digestModes {
        for length in [0, 1, 2, 3, 4, 5, 511, 4096, 8191, 262_144] {
            let pdu = try randomPDU(dataLength: length, using: &generator)
            #expect(pdu.encoded(digests: digests) == legacyEncoded(pdu, digests: digests))
            var buffer = Data([0xEE])
            pdu.encode(into: &buffer, digests: digests)
            #expect(buffer.dropFirst() == legacyEncoded(pdu, digests: digests))
            #expect(
                PDU.frameLength(dataLength: length, digests: digests)
                    == legacyEncoded(pdu, digests: digests).count)
        }
        // A payload that is itself a slice with a nonzero start index.
        let backing = Data(generator.bytes(100))
        let pdu = try PDU(header: Array(repeating: 0, count: 48), data: backing[7..<50])
        #expect(pdu.encoded(digests: digests) == legacyEncoded(pdu, digests: digests))
    }
}

/// One to six frames with 0, 1, 3, 4,096 or 262,144 bytes of data, in every digest mode: split
/// at every byte (two pieces, and one byte at a time) while short; otherwise one byte at a time
/// within 64 bytes of every header, digest, padding and frame boundary, at each boundary alone,
/// and in seeded random pieces.
@Test(arguments: [0, 1, 2, 3])
func theDecoderMatchesTheLegacyDecoderOnFrameStreams(_ mode: Int) throws {
    let digests = digestModes[mode]
    var generator = SeededGenerator(seed: 0x4652_414D_4553 &+ UInt64(mode))
    let shapes: [[Int]] = [
        [0], [1], [3], [0, 1, 3], [3, 0, 1, 0, 3, 1], [4096], [1, 4096, 0],
        [4096, 3, 4096, 1, 0, 4096], [262_144], [0, 262_144, 3], [262_144, 1, 4096, 0, 3, 1],
    ]
    for shape in shapes {
        let pdus = try shape.map { try randomPDU(dataLength: $0, using: &generator) }
        let stream = pdus.reduce(into: Data()) { $0.append(legacyEncoded($1, digests: digests)) }
        if stream.count <= 1_024 {
            for split in 0...stream.count {
                try expectSameDecoding(stream, cuts: [split], digests: digests)
            }
        }
        let boundaries = boundaryCuts(pdus, digests: digests)
        if stream.count <= 20_000 {
            try expectSameDecoding(stream, cuts: Array(1..<stream.count), digests: digests)
        } else {
            let near = Set(boundaries.flatMap { ($0 - 64)...($0 + 64) })
            try expectSameDecoding(
                stream, cuts: near.filter { $0 > 0 && $0 < stream.count }.sorted(),
                digests: digests)
        }
        for cut in boundaries { try expectSameDecoding(stream, cuts: [cut], digests: digests) }
        try expectSameDecoding(stream, cuts: boundaries, digests: digests)
        for _ in 0..<8 {
            var cuts: [Int] = []
            var position = 0
            while position < stream.count {
                position += Int.random(in: 1...70_000, using: &generator)
                cuts.append(min(position, stream.count))
            }
            try expectSameDecoding(stream, cuts: cuts, digests: digests)
        }
        var decoder = try PDUDecoder(digests: digests)
        #expect(try decoder.append(stream) == pdus)
    }
}

@Test(arguments: [0, 1, 2, 3])
func corruptBytesFailTheSameWayAsInTheLegacyDecoder(_ mode: Int) throws {
    let digests = digestModes[mode]
    var generator = SeededGenerator(seed: 0x434F_5252_5550 &+ UInt64(mode))
    for _ in 0..<40 {
        let pdus = try [3, 0, 4096, 1].map { try randomPDU(dataLength: $0, using: &generator) }
        var stream = pdus.reduce(into: Data()) { $0.append(legacyEncoded($1, digests: digests)) }
        let position = Int.random(in: 0..<stream.count, using: &generator)
        stream[position] ^= UInt8.random(in: 1...255, using: &generator)
        let cuts = boundaryCuts(pdus, digests: digests)
        try expectSameDecoding(stream, cuts: [], digests: digests, maximumDataLength: 8192)
        try expectSameDecoding(stream, cuts: cuts, digests: digests, maximumDataLength: 8192)
        try expectSameDecoding(
            stream, cuts: [Int.random(in: 0...stream.count, using: &generator)],
            digests: digests, maximumDataLength: 8192)
    }
}

/// Frames decoded before a bad one in the same receive are not returned: the whole append
/// fails, and the decoder stays failed.
@Test func aDigestMismatchInTheSecondFrameFailsTheWholeAppend() throws {
    let digests = DigestPolicy(header: true, data: true)
    let first = try PDU(header: Array(repeating: 0, count: 48), data: Data([1, 2, 3]))
    var header = Array(repeating: UInt8(0), count: 48)
    header[0] = 0x25
    let second = try PDU(header: header, data: Data(repeating: 9, count: 4096))
    for target in [52 + 2, 60 + 48 + 1, 60 + 52 + 4096 + 1] {
        var stream = first.encoded(digests: digests) + second.encoded(digests: digests)
        stream[target] ^= 0x40
        var decoder = try PDUDecoder(digests: digests)
        if target < 60 {
            // The first frame itself is corrupt here; it is the control case.
            #expect(throws: ProtocolError.digestMismatch) { try decoder.append(stream) }
            continue
        }
        #expect(throws: ProtocolError.digestMismatch) { try decoder.append(stream) }
        #expect(throws: ProtocolError.invalidState) { try decoder.append(Data()) }
        #expect(!decoder.isAtFrameBoundary)
    }
}

@Test func aDeclaredLengthAboveTheLimitFailsAtItsHeader() throws {
    var header = Data(repeating: 0, count: 48)
    header[5] = 0x00
    header[6] = 0x20
    header[7] = 0x01  // 8,193 bytes
    for trailing in [0, 1, 8_196] {
        var decoder = try PDUDecoder(maximumDataLength: 8192)
        #expect(throws: ProtocolError.limitExceeded("received data segment")) {
            try decoder.append(header + Data(repeating: 0, count: trailing))
        }
        var staged = try PDUDecoder(maximumDataLength: 8192)
        #expect(try staged.append(header.prefix(47)).isEmpty)
        #expect(throws: ProtocolError.limitExceeded("received data segment")) {
            try staged.append(header.suffix(1) + Data(repeating: 0, count: trailing))
        }
    }
    var additional = Data(repeating: 0, count: 48)
    additional[4] = 1
    var decoder = try PDUDecoder()
    #expect(throws: ProtocolError.unsupported("additional headers")) {
        try decoder.append(additional + Data(repeating: 0, count: 4))
    }
}

/// A Data-In payload may be a slice of the received bytes; it must not change when the decoder
/// goes on with the next receive, whether it was decoded in place or staged.
@Test func aDecodedPayloadStaysValidAfterTheNextAppend() throws {
    var header = Array(repeating: UInt8(0), count: 48)
    header[0] = 0x25
    let first = try PDU(header: header, data: Data(repeating: 0x11, count: 1000))
    let second = try PDU(header: header, data: Data(repeating: 0x22, count: 1000))
    let third = try PDU(header: header, data: Data(repeating: 0x33, count: 1000))
    let stream = first.encoded() + second.encoded() + third.encoded()
    var decoder = try PDUDecoder()
    // The first frame lies whole in the first receive; the second is staged across two.
    let one = try decoder.append(stream.prefix(1048 + 500))
    let two = try decoder.append(stream.dropFirst(1048 + 500).prefix(548 + 10))
    let three = try decoder.append(stream.dropFirst(2096 + 10))
    #expect(one == [first] && two == [second] && three == [third])
    #expect(one[0].data.startIndex == 48)
    #expect(one[0].data == Data(repeating: 0x11, count: 1000))
    #expect(two[0].data == Data(repeating: 0x22, count: 1000))
    // Other PDUs carry their own zero-based copy.
    var text = header
    text[0] = 0x24
    var later = try PDUDecoder()
    let framed = Data([0, 0, 0, 0]) + (try PDU(header: text, data: Data([1, 2, 3, 4])).encoded())
    let pdus = try later.append(framed.dropFirst(4))
    #expect(pdus.first?.data.startIndex == 0 && pdus.first?.data == Data([1, 2, 3, 4]))
}

/// Not run by `make test` (see `crc32cThroughput`): MB/s of payload through the legacy
/// decoder and encoder and through the copy-free ones, for Data-In of 8 KiB and 256 KiB per
/// PDU fed in 64 KiB pieces (at most what Kurazuna 1.0 beta 2 read at once) and in 1 MiB pieces.
@Test(.enabled(if: ProcessInfo.processInfo.environment["ISCSI_S1_BENCHMARK"] == "1"))
func pduCodecThroughput() throws {
    var generator = SeededGenerator(seed: 0x434F_4445_43)
    var header = Array(repeating: UInt8(0), count: 48)
    header[0] = 0x25
    for digests in [DigestPolicy(), DigestPolicy(header: true, data: true)] {
        for length in [8192, 262_144] {
            let payload = Data(generator.bytes(length))
            let pdu = try PDU(header: header, data: payload)
            let count = 16_777_216 / length
            let stream = (0..<count).reduce(into: Data()) { result, _ in
                result.append(pdu.encoded(digests: digests))
            }
            for piece in [65_536, 1_048_576] {
                let pieces = stride(from: 0, to: stream.count, by: piece).map {
                    stream[$0..<min($0 + piece, stream.count)]
                }
                var decoded = 0
                let legacy = measure(rounds: 2) {
                    var decoder = try! LegacyPDUDecoder(digests: digests)
                    for part in pieces { decoded += try! decoder.append(part).count }
                }
                let current = measure(rounds: 8) {
                    var decoder = try! PDUDecoder(digests: digests)
                    for part in pieces { decoded += try! decoder.append(part).count }
                }
                print(
                    "decode \(length) B PDUs, digests \(digests.data), \(piece) B pieces:"
                        + " legacy \(rate(stream.count * 2, legacy)) MB/s,"
                        + " now \(rate(stream.count * 8, current)) MB/s (\(decoded))")
            }
            var sink = 0
            let legacy = measure(rounds: 2) {
                for _ in 0..<count { sink &+= legacyEncoded(pdu, digests: digests).count }
            }
            let current = measure(rounds: 8) {
                for _ in 0..<count { sink &+= pdu.encoded(digests: digests).count }
            }
            print(
                "encode \(length) B PDUs, digests \(digests.data): legacy"
                    + " \(rate(16_777_216 * 2, legacy)) MB/s, now \(rate(16_777_216 * 8, current)) MB/s"
                    + " (\(sink))")
        }
    }
}

private func rate(_ bytes: Int, _ seconds: Double) -> String {
    String(format: "%.0f", Double(bytes) / seconds / 1_000_000)
}
