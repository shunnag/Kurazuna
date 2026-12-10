import Foundation
import ISCSICore
import Testing

@testable import ISCSINetwork

private struct WriteBurstCase: Sendable {
    let digests: Bool
    let sixteen: Bool
    let burstLength: Int
}

private let writeBurstCases = [false, true].flatMap { digests in
    [false, true].flatMap { sixteen in
        [8192, 16384].map {
            WriteBurstCase(digests: digests, sixteen: sixteen, burstLength: $0)
        }
    }
}

/// The target requests one partial burst, then reports a device failure after its F PDU.
/// Transport completion stays pending so response admission is tested independently.
/// `beforeFinal` and `goodBeforeFinal` answer after Data-Out frame `statusFrame` instead,
/// with CHECK CONDITION or with GOOD for the whole write.
private actor WriteBurstTransport: ByteTransport {
    enum Failure: Sendable { case device, beforeFinal, goodBeforeFinal, senseLength, residual }
    private let logins: [Data]
    private let digests: DigestPolicy
    private let burstLength: Int
    private let transferLength: Int
    private let failure: Failure
    private let statusFrame: Int
    private var dataOutFrames = 0
    private var fullFeature = false
    private var input = Data()
    private var reader: CheckedContinuation<Void, Never>?
    private var sender: CheckedContinuation<Void, any Error>?
    private var command: PDU?
    private var status: UInt32 = 2
    private(set) var sent: [PDU] = []
    private(set) var closed = false
    private(set) var failureSent = false
    /// The frame count of each send that carried Data-Out (one send unit each).
    private(set) var dataOutUnits: [Int] = []
    var hasPendingSender: Bool { sender != nil }
    /// The wire trace of the test case that made this transport, if it records one
    /// (GoldenTrace.swift).
    private let tap = WireTap.make()

    static let sense = Data([0x72, 3, 0x0C, 0, 0, 0, 0, 0])

    init(
        digests: Bool, burstLength: Int, failure: Failure = .device, transferLength: Int = 32768,
        statusFrame: Int = 1
    ) throws {
        logins = try loginFixtures(
            normal: true, digests: digests, maximumBurstLength: max(burstLength, 262_144))
        self.digests = DigestPolicy(header: digests, data: digests)
        self.burstLength = burstLength
        self.transferLength = transferLength
        self.failure = failure
        self.statusFrame = statusFrame
    }

    func send(_ bytes: Data) async throws {
        // A send unit carries several Data-Out frames: take them one at a time.
        let frames = try FrameSplitter.rawFrames(
            bytes, digests: fullFeature ? digests : DigestPolicy())
        if frames[0][0] & 0x3F == 0x05 { dataOutUnits.append(frames.count) }
        for (position, frame) in frames.enumerated() {
            tap?.initiator(
                frame, digests: fullFeature ? digests : DigestPolicy(),
                continuingSend: position > 0, refused: closed)
            try await takeFrame(frame)
        }
    }

    private func takeFrame(_ bytes: Data) async throws {
        guard !closed else { throw ProtocolError.connectionClosed }
        var decoder = try PDUDecoder(
            maximumDataLength: 262_144, digests: fullFeature ? digests : DigestPolicy())
        let pdus = try decoder.append(bytes)
        let pdu = try #require(pdus.count == 1 && decoder.isAtFrameBoundary ? pdus.first : nil)
        sent.append(pdu)
        switch pdu.opcode {
        case 0x03:
            let stage = Int((pdu.flags >> 2) & 3)
            enqueue(logins[stage])
            if stage == 1 { fullFeature = true }
        case 0x01:
            #expect(command == nil)
            #expect(pdu.header.uint32(at: 20) == UInt32(transferLength))
            command = pdu
            var header = responseHeader(opcode: 0x31, tag: pdu.taskTag)
            header.replaceSubrange(8..<16, with: pdu.header[8..<16])
            header.put(UInt32(73), at: 20)
            header.put(UInt32(burstLength), at: 44)
            enqueue(try PDU(header: header).encoded(digests: digests))
        case 0x05:
            dataOutFrames += 1
            let early = failure == .beforeFinal || failure == .goodBeforeFinal
            if !failureSent, early ? dataOutFrames == statusFrame : pdu.flags & 0x80 != 0 {
                let command = try #require(command)
                var header = responseHeader(opcode: 0x21, tag: command.taskTag)
                guard failure != .goodBeforeFinal else {
                    // GOOD with no residual: the target claims the whole write.
                    failureSent = true
                    enqueue(try PDU(header: header).encoded(digests: digests))
                    status &+= 1
                    try await withCheckedThrowingContinuation { sender = $0 }
                    return
                }
                // Underflow only when the target asked for less than the whole write.
                header[1] =
                    failure == .residual ? 0x86 : transferLength > burstLength ? 0x82 : 0x80
                header[3] = 2
                header.put(UInt32(transferLength - burstLength), at: 44)
                var payload = [UInt8](repeating: 0, count: 2)
                payload.put(UInt16(failure == .senseLength ? 16 : 8), at: 0)
                payload.append(contentsOf: Self.sense)
                failureSent = true
                enqueue(try PDU(header: header, data: Data(payload)).encoded(digests: digests))
                status &+= 1
                try await withCheckedThrowingContinuation { sender = $0 }
            }
        case 0x06:
            enqueue(
                try PDU(header: responseHeader(opcode: 0x26, tag: pdu.taskTag)).encoded(
                    digests: digests))
            status &+= 1
        default: throw ProtocolError.malformed("unexpected burst-test request")
        }
    }

    func receive(maximumLength: Int) async throws -> Data {
        while input.isEmpty, !closed { await withCheckedContinuation { reader = $0 } }
        guard !closed else { throw ProtocolError.connectionClosed }
        let length = min(maximumLength, input.count)
        let bytes = Data(input.prefix(length))
        input.removeFirst(length)
        return bytes
    }

    func releaseSender() {
        let sender = sender
        self.sender = nil
        sender?.resume()
    }

    func close() {
        if !closed { tap?.mark("close") }
        closed = true
        reader?.resume()
        reader = nil
        sender?.resume(throwing: ProtocolError.connectionClosed)
        sender = nil
    }

    private func responseHeader(opcode: UInt8, tag: UInt32) -> [UInt8] {
        var header = Array(repeating: UInt8(0), count: 48)
        header[0] = opcode
        header[1] = 0x80
        header.put(tag, at: 16)
        header.put(UInt32.max, at: 20)
        header.put(status, at: 24)
        header.put(UInt32(2), at: 28)
        header.put(UInt32(32), at: 32)
        return header
    }

    private func enqueue(_ bytes: Data) {
        tap?.target(bytes, digests: fullFeature ? digests : DigestPolicy())
        input.append(bytes)
        reader?.resume()
        reader = nil
    }
}

private func burstPhase(_ predicate: @Sendable () async -> Bool) async throws {
    let clock = ContinuousClock()
    let end = clock.now.advanced(by: .seconds(2))
    while !(await predicate()) {
        guard clock.now < end else { throw ProtocolError.timedOut }
        await Task.yield()
    }
}

@Test(.goldenTrace, arguments: writeBurstCases)
private func deviceFailureAfterFinalPartialBurstKeepsItsStatus(_ test: WriteBurstCase) async throws
{
    let transport = try WriteBurstTransport(digests: test.digests, burstLength: test.burstLength)
    let session = try ISCSISession(
        transport: transport, configuration: configuration(normal: true),
        commandTimeout: .seconds(5))
    try await session.login()
    let cdb =
        try test.sixteen
        ? SCSICommand.write16(lba: 0, blocks: 64, blockSize: 512)
        : SCSICommand.write10(lba: 0, blocks: 64, blockSize: 512)
    let task = Task {
        try await session.execute(
            cdb, lun: LogicalUnit(0), output: Data(repeating: 0x6D, count: 32768))
    }
    try await burstPhase { await transport.failureSent }
    // A command sent after the target's status is a protocol error in this fixture.
    // Give the receiver a deterministic terminal point before releasing the callback.
    try await burstPhase {
        let state = await session.state
        let sequence = await session.expectedStatusSequenceNumber
        return state == .failed || sequence == 3
    }
    await transport.releaseSender()
    await #expect(throws: ProtocolError.scsiFailure(status: 2, sense: WriteBurstTransport.sense)) {
        try await task.value
    }
    #expect(await session.state == .ready)
    let data = await transport.sent.filter { $0.opcode == 5 }
    #expect(data.count == test.burstLength / 8192)
    #expect(data.reduce(0) { $0 + $1.data.count } == test.burstLength)
    #expect(data.last?.flags == 0x80)
    #expect(await transport.sent.filter { $0.opcode == 1 }.count == 1)
    await session.close()
}

@Test(.goldenTrace, arguments: [false, true])
private func deviceFailureBeforeTheRequestedBurstFinalStillStopsData(_ digests: Bool) async throws {
    let transport = try WriteBurstTransport(
        digests: digests, burstLength: 16384, failure: .beforeFinal)
    let session = try ISCSISession(
        transport: transport, configuration: configuration(normal: true),
        commandTimeout: .seconds(5))
    try await session.login()
    await #expect(throws: ProtocolError.malformed("write status during Data-Out")) {
        try await session.execute(
            .write16(lba: 0, blocks: 64, blockSize: 512), lun: LogicalUnit(0),
            output: Data(repeating: 0x6D, count: 32768))
    }
    #expect(await transport.sent.filter { $0.opcode == 5 }.count == 1)
    #expect(await session.state == .failed)
    #expect(await transport.closed)
}

/// The burst of 512 KiB goes out as a send unit of 32 frames (256 KiB), one of 31, then its F
/// frame alone. A status after a frame of the first unit still ends the session, and no second
/// unit is sent.
@Test(.goldenTrace, arguments: [false, true])
private func deviceFailureInsideTheFirstOfSeveralSendUnitsStillStopsData(_ digests: Bool)
    async throws
{
    let transport = try WriteBurstTransport(
        digests: digests, burstLength: 524_288, failure: .beforeFinal, transferLength: 1_048_576)
    let session = try ISCSISession(
        transport: transport, configuration: configuration(normal: true),
        commandTimeout: .seconds(5))
    try await session.login()
    await #expect(throws: ProtocolError.malformed("write status during Data-Out")) {
        try await session.execute(
            .write16(lba: 0, blocks: 2048, blockSize: 512), lun: LogicalUnit(0),
            output: Data(repeating: 0x6D, count: 1_048_576))
    }
    #expect(await transport.sent.filter { $0.opcode == 5 }.count == 1)
    #expect(await transport.dataOutUnits == [32])
    #expect(await session.state == .failed)
    #expect(await transport.closed)
}

private struct EarlyStatusCase: Sendable, CustomTestStringConvertible {
    let digests: Bool
    let good: Bool
    let burstLength: Int
    /// The Data-Out frame after which the target answers, holding that frame's send.
    let statusFrame: Int
    /// Frames per Data-Out send, up to the held one.
    let units: [Int]
    var testDescription: String {
        "\(burstLength) bytes, \(good ? "GOOD" : "CHECK CONDITION") after frame \(statusFrame)"
            + (digests ? ", digests" : "")
    }
}

private let earlyStatusCases = [false, true].flatMap { digests in
    [false, true].flatMap { good in
        [
            // Frame 1 alone, then the F frame alone.
            EarlyStatusCase(
                digests: digests, good: good, burstLength: 16384, statusFrame: 1, units: [1]),
            // The last unit before F has three frames.
            EarlyStatusCase(
                digests: digests, good: good, burstLength: 32768, statusFrame: 1, units: [3]),
            // 1 MiB at 8 KiB: units of 32, 32, 32 and 31 frames, then F (frame 128) alone.
            EarlyStatusCase(
                digests: digests, good: good, burstLength: 1_048_576, statusFrame: 1, units: [32]
            ),
            EarlyStatusCase(
                digests: digests, good: good, burstLength: 1_048_576, statusFrame: 97,
                units: [32, 32, 32, 31]),
        ]
    }
}

/// The frame carrying F goes out in a send unit of its own. A status the target sends after
/// reading an earlier frame therefore arrives before F is admitted, whatever unit that frame
/// was in: CHECK CONDITION is "write status during Data-Out" and GOOD is "premature write
/// status", as when every frame was its own send. Both stop the session.
@Test(.goldenTrace, arguments: earlyStatusCases)
private func aStatusBeforeTheFinalFrameIsAdmittedStillStopsData(_ test: EarlyStatusCase)
    async throws
{
    let transport = try WriteBurstTransport(
        digests: test.digests, burstLength: test.burstLength,
        failure: test.good ? .goodBeforeFinal : .beforeFinal, transferLength: test.burstLength,
        statusFrame: test.statusFrame)
    let session = try ISCSISession(
        transport: transport, configuration: configuration(normal: true),
        commandTimeout: .seconds(5))
    try await session.login()
    let output = Data(repeating: 0x6D, count: test.burstLength)
    let task = Task {
        try await session.execute(
            .write16(lba: 0, blocks: UInt32(test.burstLength / 512), blockSize: 512),
            lun: LogicalUnit(0), output: output)
    }
    try await burstPhase { await transport.failureSent }
    // Let the receiver route the status while the frame's send is held, then release it. Wait
    // for the transport to close, not only for the failed state, so that the held send fails
    // before a release could let the fake take the rest of its unit.
    try await burstPhase {
        let closed = await transport.closed
        let sequence = await session.expectedStatusSequenceNumber
        return closed || sequence == 3
    }
    await transport.releaseSender()
    let reason = test.good ? "premature write status" : "write status during Data-Out"
    await #expect(throws: ProtocolError.malformed(reason)) { _ = try await task.value }
    #expect(await session.state == .failed)
    #expect(await transport.closed)
    #expect(await transport.sent.filter { $0.opcode == 5 }.count == test.statusFrame)
    #expect(await transport.dataOutUnits == test.units)
}

@Test(
    .goldenTrace, arguments: [false, true], [WriteBurstTransport.Failure.senseLength, .residual])
private func aFinalPartialBurstDoesNotMakeMalformedErrorsRecoverable(
    _ digests: Bool, _ failure: WriteBurstTransport.Failure
) async throws {
    let transport = try WriteBurstTransport(digests: digests, burstLength: 8192, failure: failure)
    let session = try ISCSISession(
        transport: transport, configuration: configuration(normal: true),
        commandTimeout: .seconds(5))
    try await session.login()
    let task = Task {
        try await session.execute(
            .write10(lba: 0, blocks: 64, blockSize: 512), lun: LogicalUnit(0),
            output: Data(repeating: 0x6D, count: 32768))
    }
    try await burstPhase { await session.expectedStatusSequenceNumber == 3 }
    await transport.releaseSender()
    let expected = ProtocolError.malformed(
        failure == .senseLength ? "SCSI sense length" : "SCSI residual count")
    await #expect(throws: expected) { try await task.value }
    #expect(await transport.sent.filter { $0.opcode == 5 }.count == 1)
    #expect(await session.state == .failed)
    #expect(await transport.closed)
}

@Test(.goldenTrace, arguments: [false, true])
private func aPartialBurstDeviceFailureRetiresTheDiskWithoutReplayingIO(_ digests: Bool)
    async throws
{
    let transport = try WriteBurstTransport(digests: digests, burstLength: 8192)
    let session = try ISCSISession(
        transport: transport, configuration: configuration(normal: true),
        commandTimeout: .seconds(5))
    try await session.login()
    var capacityBytes = Array(repeating: UInt8(0), count: 8)
    capacityBytes.put(UInt32(63), at: 0)
    capacityBytes.put(UInt32(512), at: 4)
    let capacity = try DiskCapacity(readCapacity10: Data(capacityBytes))
    let disk = RemoteDisk(
        session: session, lun: try LogicalUnit(0), capacity: capacity, readOnly: false)
    let task = Task { try await disk.write(offset: 0, data: Data(repeating: 0x6D, count: 32768)) }
    try await burstPhase { await session.expectedStatusSequenceNumber == 3 }
    await transport.releaseSender()
    await #expect(throws: ProtocolError.scsiFailure(status: 2, sense: WriteBurstTransport.sense)) {
        try await task.value
    }
    #expect(await session.state == .ready)
    #expect(await disk.connectionState() == .interrupted)
    let count = await transport.sent.count
    await #expect(throws: ProtocolError.invalidState) {
        try await disk.read(offset: 0, length: 512)
    }
    await #expect(throws: ProtocolError.invalidState) { try await disk.synchronize() }
    await #expect(throws: ProtocolError.invalidState) {
        try await disk.write(offset: 0, data: Data(repeating: 0x6E, count: 512))
    }
    #expect(await transport.sent.count == count)
    await disk.close()
    #expect(await session.state == .closed)
    #expect(await transport.closed)
    #expect(await transport.sent.filter { $0.opcode == 6 }.count == 1)
}
