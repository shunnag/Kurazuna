import Foundation

public struct DigestPolicy: Sendable, Equatable {
    public var header: Bool
    public var data: Bool

    public init(header: Bool = false, data: Bool = false) {
        self.header = header
        self.data = data
    }
}

public struct PDU: Sendable, Equatable {
    public static let headerLength = 48
    public static let maximumDataLength = 0xFF_FFFF
    public private(set) var header: [UInt8]
    public let data: Data

    public init(header: [UInt8], data: Data = Data()) throws {
        guard header.count == Self.headerLength else {
            throw ProtocolError.malformed("basic header length")
        }
        guard header[4] == 0 else { throw ProtocolError.unsupported("additional headers") }
        guard data.count <= Self.maximumDataLength else {
            throw ProtocolError.limitExceeded("data segment")
        }
        self.header = header
        self.header[5] = UInt8(truncatingIfNeeded: data.count >> 16)
        self.header[6] = UInt8(truncatingIfNeeded: data.count >> 8)
        self.header[7] = UInt8(truncatingIfNeeded: data.count)
        self.data = data
    }

    public var opcode: UInt8 { header[0] & 0x3F }
    public var flags: UInt8 { header[1] }
    public var taskTag: UInt32 { header.uint32(at: 16) }
    public var statusSequenceNumber: UInt32 { header.uint32(at: 24) }
    public var expectedCommandSequenceNumber: UInt32 { header.uint32(at: 28) }
    public var maximumCommandSequenceNumber: UInt32 { header.uint32(at: 32) }
    public var dataSequenceNumber: UInt32 { header.uint32(at: 36) }
    public var bufferOffset: UInt32 { header.uint32(at: 40) }
    public var residualCount: UInt32 { header.uint32(at: 44) }
    public var transferTag: UInt32 { header.uint32(at: 20) }

    public func encoded(digests: DigestPolicy = DigestPolicy()) -> Data {
        var result = Data(capacity: Self.frameLength(dataLength: data.count, digests: digests))
        encode(into: &result, digests: digests)
        return result
    }

    /// Appends this frame to `buffer`. Both digests are computed over the bytes in place,
    /// the data digest incrementally over the data and its zero padding, without a padded copy.
    public func encode(into buffer: inout Data, digests: DigestPolicy = DigestPolicy()) {
        buffer.append(contentsOf: header)
        if digests.header { Self.appendDigest(CRC32C.checksum(header), to: &buffer) }
        guard !data.isEmpty else { return }
        buffer.append(data)
        let padding = (4 - data.count % 4) % 4
        let zeros: [UInt8] = [0, 0, 0]
        buffer.append(contentsOf: zeros[0..<padding])
        if digests.data {
            var crc = CRC32C()
            crc.update(data)
            crc.update(zeros[0..<padding])
            Self.appendDigest(crc.value, to: &buffer)
        }
    }

    /// The length of a frame on the wire: header, header digest, padded data, data digest.
    public static func frameLength(dataLength: Int, digests: DigestPolicy) -> Int {
        headerLength + (digests.header ? 4 : 0) + ((dataLength + 3) & ~3)
            + (digests.data && dataLength > 0 ? 4 : 0)
    }

    /// iSCSI transmits the CRC's least significant byte first.
    private static func appendDigest(_ value: UInt32, to buffer: inout Data) {
        withUnsafeBytes(of: value.littleEndian) { buffer.append(contentsOf: $0) }
    }
}

/// Incremental framing with a hard allocation bound, including when many frames arrive together.
/// Any framing error poisons the decoder: the connection must be discarded at ERL 0.
///
/// A Data-In payload is a slice of the received bytes (its `startIndex` need not be 0) and keeps
/// them alive until it is released; every other PDU's data is its own zero-based copy.
public struct PDUDecoder: Sendable {
    public let maximumDataLength: Int
    public let digests: DigestPolicy
    /// The bytes of a frame that arrived in more than one piece.
    private var buffer = Data()
    private var frameLength = PDU.headerLength
    private var dataLength = 0
    private var hasHeader = false
    private var failed = false

    public init(maximumDataLength: Int = 262_144, digests: DigestPolicy = DigestPolicy()) throws {
        guard (512...PDU.maximumDataLength).contains(maximumDataLength) else {
            throw ProtocolError.limitExceeded("receive segment length")
        }
        self.maximumDataLength = maximumDataLength
        self.digests = digests
    }

    public mutating func append(_ incoming: Data) throws -> [PDU] {
        guard !failed else { throw ProtocolError.invalidState }
        do {
            var result: [PDU] = []
            var cursor = incoming.startIndex
            while cursor < incoming.endIndex {
                // A frame that lies whole in `incoming` is decoded where it is, not staged.
                if buffer.isEmpty, incoming.endIndex - cursor >= PDU.headerLength {
                    let offset = cursor - incoming.startIndex
                    let length = try incoming.withUnsafeBytes {
                        try validatedDataLength(
                            UnsafeRawBufferPointer(
                                rebasing: $0[offset..<(offset + PDU.headerLength)]))
                    }
                    let total = PDU.frameLength(dataLength: length, digests: digests)
                    if incoming.endIndex - cursor >= total {
                        result.append(try decodeFrame(incoming, at: cursor, dataLength: length))
                        cursor += total
                        continue
                    }
                }
                let count = min(frameLength - buffer.count, incoming.endIndex - cursor)
                buffer.append(incoming[cursor..<(cursor + count)])
                cursor += count
                if buffer.count == PDU.headerLength && !hasHeader {
                    dataLength = try buffer.withUnsafeBytes { try validatedDataLength($0) }
                    frameLength = PDU.frameLength(dataLength: dataLength, digests: digests)
                    hasHeader = true
                    buffer.reserveCapacity(frameLength)
                }
                if hasHeader && buffer.count == frameLength {
                    let pdu = try decodeFrame(buffer, at: buffer.startIndex, dataLength: dataLength)
                    if pdu.opcode == 0x25 && dataLength > 0 {
                        // The payload is a slice of this buffer: hand the storage over.
                        buffer = Data()
                    } else {
                        buffer.removeAll(keepingCapacity: true)
                    }
                    result.append(pdu)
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

    public var isAtFrameBoundary: Bool { !failed && buffer.isEmpty }

    /// Lets a transport avoid reading across the final, undigested login frame.
    public var bytesNeeded: Int { frameLength - buffer.count }

    private func validatedDataLength(_ header: UnsafeRawBufferPointer) throws -> Int {
        guard header[4] == 0 else { throw ProtocolError.unsupported("additional headers") }
        let length = Int(header[5]) << 16 | Int(header[6]) << 8 | Int(header[7])
        guard length <= maximumDataLength else {
            throw ProtocolError.limitExceeded("received data segment")
        }
        return length
    }

    /// Checks the digests of the whole frame at `start` in `source` over the bytes in place.
    private func decodeFrame(_ source: Data, at start: Data.Index, dataLength length: Int) throws
        -> PDU
    {
        let dataStart = start + PDU.headerLength + (digests.header ? 4 : 0)
        let paddedEnd = dataStart + ((length + 3) & ~3)
        let header = try source.withUnsafeBytes { raw -> [UInt8] in
            let base = start - source.startIndex
            let headerBytes = UnsafeRawBufferPointer(
                rebasing: raw[base..<(base + PDU.headerLength)])
            if digests.header
                && CRC32C.checksum(headerBytes)
                    != Self.digest(raw, at: base + PDU.headerLength)
            {
                throw ProtocolError.digestMismatch
            }
            let dataBase = dataStart - source.startIndex
            let paddedBase = paddedEnd - source.startIndex
            if digests.data && length > 0
                && CRC32C.checksum(UnsafeRawBufferPointer(rebasing: raw[dataBase..<paddedBase]))
                    != Self.digest(raw, at: paddedBase)
            {
                throw ProtocolError.digestMismatch
            }
            return Array(headerBytes)
        }
        let payload = source[dataStart..<(dataStart + length)]
        // Only Data-In carries bulk data; it reaches `CommandTransfer` without another copy.
        let data = length == 0 ? Data() : header[0] & 0x3F == 0x25 ? payload : Data(payload)
        return try PDU(header: header, data: data)
    }

    private static func digest(_ raw: UnsafeRawBufferPointer, at offset: Int) -> UInt32 {
        UInt32(littleEndian: raw.loadUnaligned(fromByteOffset: offset, as: UInt32.self))
    }
}
