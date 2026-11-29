import Foundation

/// Transfer limits reported by the Block Limits VPD page (SBC-4, 6.6.4).
public struct SCSIBlockLimits: Sendable, Equatable {
    /// Zero means there is no reported limit on normal READ/WRITE commands.
    public let maximumTransferBlocks: UInt32

    /// A nonzero count advertises support for COMPARE AND WRITE.
    public let maximumCompareAndWriteBlocks: UInt8

    /// Decode the prefix requested by SCSICommand.blockLimits(). A future longer page
    /// may be truncated to our allocation, while every field we consume must be present.
    public init(data: Data) throws {
        let bytes = [UInt8](data)
        guard bytes.count >= 12, bytes[0] == 0, bytes[1] == 0xB0 else {
            throw ProtocolError.malformed("Block Limits VPD header")
        }
        let reported = 4 + Int(bytes.uint16(at: 2))
        guard reported >= 12, bytes.count >= min(reported, 64) else {
            throw ProtocolError.malformed("truncated Block Limits VPD page")
        }
        maximumCompareAndWriteBlocks = bytes[5]
        maximumTransferBlocks = bytes.uint32(at: 8)
    }
}
