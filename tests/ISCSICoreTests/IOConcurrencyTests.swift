import Foundation
import Testing

@testable import ISCSICore

@Test func theSerialConcurrencyIsOneTaskOfOneMebibyte() throws {
    let serial = IOConcurrency.serial
    #expect(serial.readTasks == 1 && serial.writeTasks == 1)
    #expect(serial.splitRead == 1_048_576 && serial.splitWrite == 1_048_576)
    #expect(serial.minimumSplit == 262_144)
    let configuration = try LoginConfiguration(
        initiatorName: "iqn.2026-10.test:initiator", targetName: "iqn.2026-10.test:disk")
    #expect(configuration.concurrency == .serial)
}

@Test func concurrencyOutsideItsBoundsIsRejected() throws {
    let deeper = try IOConcurrency(readTasks: 8, writeTasks: 2, minimumSplit: 4096)
    #expect(deeper.readTasks == 8 && deeper.writeTasks == 2 && deeper.minimumSplit == 4096)
    for (reads, writes, minimum) in [(0, 1, 4096), (1, 0, 4096), (9, 1, 4096), (1, 9, 4096)] {
        #expect(throws: ProtocolError.malformed("I/O concurrency")) {
            try IOConcurrency(readTasks: reads, writeTasks: writes, minimumSplit: minimum)
        }
    }
    #expect(throws: ProtocolError.malformed("I/O concurrency")) {
        try IOConcurrency(readTasks: 1, writeTasks: 1, minimumSplit: 0)
    }
    #expect(throws: ProtocolError.malformed("I/O concurrency")) {
        try IOConcurrency(readTasks: 1, writeTasks: 1, splitRead: 4096, minimumSplit: 8192)
    }
}

@Test func aRequestWithoutImmediateDataIsTheSamePDU() throws {
    let command = try SCSICommand.write10(lba: 3, blocks: 1, blockSize: 512)
    var transfer = try CommandTransfer(
        command: command, lun: LogicalUnit(0), taskTag: 7, output: Data(repeating: 1, count: 512))
    let plain = try transfer.request(commandSequenceNumber: 9, expectedStatusSequenceNumber: 4)
    let stamped = try transfer.request(
        commandSequenceNumber: 9, expectedStatusSequenceNumber: 4, immediateLength: 0)
    #expect(stamped.header == plain.header && stamped.data == plain.data)
    #expect(throws: ProtocolError.malformed("immediate data")) {
        try transfer.request(
            commandSequenceNumber: 9, expectedStatusSequenceNumber: 4, immediateLength: 512)
    }
}
