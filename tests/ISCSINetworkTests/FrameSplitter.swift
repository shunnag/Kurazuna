import Foundation
import ISCSICore

/// Splits one outgoing send into its frames. The session sends one PDU per send, except that
/// consecutive Data-Out frames of one R2T go out together as a send unit
/// (`ISCSISession.sendData`). A fake target takes the frames one at a time, as if each had
/// arrived in its own send; a frame after one that closed the connection fails as a later send
/// would.
enum FrameSplitter {
    /// The bytes of each frame. A send must hold whole frames: one PDU of any kind, or Data-Out
    /// PDUs of one task.
    static func rawFrames(_ bytes: Data, digests: DigestPolicy = DigestPolicy()) throws -> [Data] {
        var frames: [Data] = []
        var start = bytes.startIndex
        while start < bytes.endIndex {
            guard bytes.endIndex - start >= PDU.headerLength else {
                throw ProtocolError.malformed("partial outgoing frame")
            }
            let length =
                Int(bytes[start + 5]) << 16 | Int(bytes[start + 6]) << 8 | Int(bytes[start + 7])
            let end = start + PDU.frameLength(dataLength: length, digests: digests)
            guard bytes[start + 4] == 0, end <= bytes.endIndex else {
                throw ProtocolError.malformed("partial outgoing frame")
            }
            frames.append(Data(bytes[start..<end]))
            start = end
        }
        guard let first = frames.first else { throw ProtocolError.malformed("empty send") }
        let tag = first.uint32(at: 16)
        guard
            frames.count == 1
                || frames.allSatisfy({ $0.first! & 0x3F == 0x05 && $0.uint32(at: 16) == tag })
        else { throw ProtocolError.malformed("interleaved outgoing frames") }
        return frames
    }

    /// The decoded frames of one send, under the same rule as `rawFrames`.
    static func frames(
        _ bytes: Data, maximumDataLength: Int = 1_048_576, digests: DigestPolicy = DigestPolicy()
    ) throws -> [PDU] {
        try rawFrames(bytes, digests: digests).map { frame in
            var decoder = try PDUDecoder(maximumDataLength: maximumDataLength, digests: digests)
            let pdus = try decoder.append(frame)
            guard pdus.count == 1, decoder.isAtFrameBoundary else {
                throw ProtocolError.malformed("outgoing frame")
            }
            return pdus[0]
        }
    }
}

extension Data {
    fileprivate func uint32(at offset: Int) -> UInt32 {
        let base = startIndex + offset
        return (base..<(base + 4)).reduce(0) { $0 << 8 | UInt32(self[$1]) }
    }
}
