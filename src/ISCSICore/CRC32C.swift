import Foundation
internal import ISCSICRC32C

/// CRC32C (Castagnoli), the iSCSI header and data digest (RFC 7143 §13.1), computed with the
/// Armv8 CRC32C instructions. A value is incremental: `update` it with consecutive pieces of a
/// message, then read `value`, which equals `checksum` over the whole message.
public struct CRC32C: Sendable {
    /// The register before the final complement.
    private var register = UInt32.max

    public init() {}

    public mutating func update(_ buffer: UnsafeRawBufferPointer) {
        guard let base = buffer.baseAddress, !buffer.isEmpty else { return }
        register = ISCSICRC32CUpdate(register, base, buffer.count)
    }

    public mutating func update(_ data: Data) {
        data.withUnsafeBytes { update($0) }
    }

    public mutating func update(_ bytes: some Sequence<UInt8>) {
        let contiguous: Void? = bytes.withContiguousStorageIfAvailable {
            update(UnsafeRawBufferPointer($0))
        }
        if contiguous == nil { Array(bytes).withUnsafeBytes { update($0) } }
    }

    /// The checksum of everything given to `update`.
    public var value: UInt32 { ~register }

    public static func checksum(_ buffer: UnsafeRawBufferPointer) -> UInt32 {
        var crc = CRC32C()
        crc.update(buffer)
        return crc.value
    }

    public static func checksum(_ data: Data) -> UInt32 {
        var crc = CRC32C()
        crc.update(data)
        return crc.value
    }

    public static func checksum(_ bytes: some Sequence<UInt8>) -> UInt32 {
        var crc = CRC32C()
        crc.update(bytes)
        return crc.value
    }

    /// iSCSI transmits the CRC's least significant byte first.
    public static func wireBytes(_ bytes: some Sequence<UInt8>) -> [UInt8] {
        wireBytes(of: checksum(bytes))
    }

    public static func wireBytes(of value: UInt32) -> [UInt8] {
        (0..<4).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) }
    }
}
