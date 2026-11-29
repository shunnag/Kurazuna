import Foundation
import Testing

@testable import ISCSICore

private func blockLimitsPage(limit: UInt32, reportedLength: UInt16 = 60) -> Data {
    var bytes = Array(repeating: UInt8(0), count: 64)
    bytes[1] = 0xB0
    bytes.put(reportedLength, at: 2)
    bytes.put(limit, at: 8)
    return Data(bytes)
}

@Test(arguments: [UInt32(0), 1, 3, .max])
func blockLimitsPreserveUnreportedSmallAndLargeBlockCounts(_ limit: UInt32) throws {
    #expect(try SCSIBlockLimits(data: blockLimitsPage(limit: limit)).maximumTransferBlocks == limit)
    // A longer future page may fill our allocation without transferring its optional tail.
    #expect(
        try SCSIBlockLimits(data: blockLimitsPage(limit: limit, reportedLength: 256))
            .maximumTransferBlocks == limit)
}

@Test func invalidBlockLimitsNeverSupplyAUsableTransferLimit() throws {
    let valid = blockLimitsPage(limit: 3)
    for count in [0, 3, 11, 12, 63] {
        #expect(throws: ProtocolError.self) { try SCSIBlockLimits(data: valid.prefix(count)) }
    }
    for (offset, value): (Int, UInt8) in [(0, 1), (0, 0x20), (1, 0xB1), (3, 7)] {
        var bad = valid
        bad[offset] = value
        #expect(throws: ProtocolError.self) { try SCSIBlockLimits(data: bad) }
    }
}

@Test func conditionalWriteEncodesOneComparisonAndOneReplacementPerBlock() throws {
    let command = try SCSICommand.compareAndWrite(
        lba: 0x0102_0304_0506_0708, blocks: 2, blockSize: 4096)
    #expect(command.cdb == [0x89, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 2, 0, 0])
    #expect(
        command.transferLength == 16_384 && command.direction == .write
            && command.requiresExactTransfer)
    for (lba, blocks, size): (UInt64, UInt8, UInt32) in [
        (0, 0, 4096), (.max, 2, 4096), (0, 1, 0), (0, 129, 4096),
    ] {
        #expect(throws: ProtocolError.self) {
            try SCSICommand.compareAndWrite(lba: lba, blocks: blocks, blockSize: size)
        }
    }
    for maximum: UInt8 in [0, 1, 128, 255] {
        var page = blockLimitsPage(limit: 16)
        page[5] = maximum
        #expect(try SCSIBlockLimits(data: page).maximumCompareAndWriteBlocks == maximum)
    }
}
