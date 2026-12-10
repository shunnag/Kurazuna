import Foundation

@testable import ISCSICore

// The digest and framing code of Kurazuna 1.0 beta 2, kept verbatim apart from its names as the
// oracle for the Armv8 CRC32C and the copy-free decoder. Test code only.

enum LegacyCRC32C {
    private static let table: [UInt32] = (0..<256).map { value in
        (0..<8).reduce(UInt32(value)) { crc, _ in
            (crc >> 1) ^ ((crc & 1) == 1 ? 0x82F6_3B78 : 0)
        }
    }

    static func checksum(_ bytes: some Sequence<UInt8>) -> UInt32 {
        ~bytes.reduce(UInt32.max) { crc, byte in
            (crc >> 8) ^ table[Int((crc ^ UInt32(byte)) & 0xFF)]
        }
    }

    /// iSCSI transmits the CRC's least significant byte first.
    static func wireBytes(_ bytes: some Sequence<UInt8>) -> [UInt8] {
        let crc = checksum(bytes)
        return (0..<4).map { UInt8(truncatingIfNeeded: crc >> ($0 * 8)) }
    }
}

func legacyEncoded(_ pdu: PDU, digests: DigestPolicy = DigestPolicy()) -> Data {
    let header = pdu.header
    let data = pdu.data
    var result = Data(header)
    if digests.header { result.append(contentsOf: LegacyCRC32C.wireBytes(header)) }
    if !data.isEmpty {
        var padded = data
        padded.append(contentsOf: repeatElement(0, count: (4 - data.count % 4) % 4))
        result.append(padded)
        if digests.data { result.append(contentsOf: LegacyCRC32C.wireBytes(padded)) }
    }
    return result
}

struct LegacyPDUDecoder {
    let maximumDataLength: Int
    let digests: DigestPolicy
    private var buffer = Data()
    private var frameLength = PDU.headerLength
    private var hasHeader = false
    private var failed = false

    init(maximumDataLength: Int = 262_144, digests: DigestPolicy = DigestPolicy()) throws {
        guard (512...PDU.maximumDataLength).contains(maximumDataLength) else {
            throw ProtocolError.limitExceeded("receive segment length")
        }
        self.maximumDataLength = maximumDataLength
        self.digests = digests
    }

    mutating func append(_ incoming: Data) throws -> [PDU] {
        guard !failed else { throw ProtocolError.invalidState }
        do {
            var result: [PDU] = []
            var cursor = incoming.startIndex
            while cursor < incoming.endIndex {
                let count = min(frameLength - buffer.count, incoming.endIndex - cursor)
                buffer.append(incoming[cursor..<(cursor + count)])
                cursor += count
                if buffer.count == PDU.headerLength && !hasHeader {
                    let header = [UInt8](buffer)
                    guard header[4] == 0 else {
                        throw ProtocolError.unsupported("additional headers")
                    }
                    let length = Int(header[5]) << 16 | Int(header[6]) << 8 | Int(header[7])
                    guard length <= maximumDataLength else {
                        throw ProtocolError.limitExceeded("received data segment")
                    }
                    frameLength =
                        PDU.headerLength + (digests.header ? 4 : 0)
                        + ((length + 3) & ~3) + (digests.data && length > 0 ? 4 : 0)
                    hasHeader = true
                }
                if hasHeader && buffer.count == frameLength {
                    result.append(try decode())
                    buffer.removeAll(keepingCapacity: true)
                    frameLength = PDU.headerLength
                    hasHeader = false
                }
            }
            return result
        } catch {
            failed = true
            buffer.removeAll()
            throw error
        }
    }

    var isAtFrameBoundary: Bool { !failed && buffer.isEmpty }

    var bytesNeeded: Int { frameLength - buffer.count }

    private func decode() throws -> PDU {
        let bytes = [UInt8](buffer)
        let length = Int(bytes[5]) << 16 | Int(bytes[6]) << 8 | Int(bytes[7])
        let start = PDU.headerLength + (digests.header ? 4 : 0)
        if digests.header && Array(bytes[48..<52]) != LegacyCRC32C.wireBytes(bytes[0..<48]) {
            throw ProtocolError.digestMismatch
        }
        let paddedEnd = start + ((length + 3) & ~3)
        if digests.data && length > 0
            && Array(bytes[paddedEnd..<(paddedEnd + 4)])
                != LegacyCRC32C.wireBytes(bytes[start..<paddedEnd])
        {
            throw ProtocolError.digestMismatch
        }
        return try PDU(header: Array(bytes[0..<48]), data: Data(bytes[start..<(start + length)]))
    }
}

/// SplitMix64: a small generator whose sequence is fixed by its seed.
struct SeededGenerator: RandomNumberGenerator {
    private var state: UInt64

    init(seed: UInt64) { state = seed }

    mutating func next() -> UInt64 {
        state &+= 0x9E37_79B9_7F4A_7C15
        var value = state
        value = (value ^ (value >> 30)) &* 0xBF58_476D_1CE4_E5B9
        value = (value ^ (value >> 27)) &* 0x94D0_49BB_1331_11EB
        return value ^ (value >> 31)
    }
}

extension SeededGenerator {
    mutating func bytes(_ count: Int) -> [UInt8] {
        (0..<count).map { _ in UInt8.random(in: .min ... .max, using: &self) }
    }
}
