import Foundation
import ISCSICore
import Testing

@testable import ISCSINetwork

/// A target for one logical unit that answers READ with Data-In PDUs of `dataInLength` bytes
/// and WRITE with R2Ts of at most `maximumBurstLength`, recording every send and receive.
private actor ChunkTarget: ByteTransport {
    private struct Write {
        let tag: UInt32
        let lun: [UInt8]
        let offset: Int
        let length: Int
        var next = 0
        var burstEnd = 0
        var r2t: UInt32 = 0
    }
    private let logins: [Data]
    private let digests: DigestPolicy
    private let dataInLength: Int
    private let burstLength: Int
    private let fragmentLength: Int
    private let overdeliver: Bool
    private var fullFeature = false
    private var input = Data()
    private var reader: CheckedContinuation<Void, Never>?
    private var status: UInt32 = 2
    private var expected: UInt32 = 1
    private var write: Write?
    private var stall = false
    private var afterLogin: Data?
    private var afterLogout: Data?
    private var delivered = 0
    private(set) var media = chunkPattern
    /// The bytes of every send, in order.
    private(set) var sends: [Data] = []
    /// `maximumLength` of each receive that began after the final Login Response.
    private(set) var fullFeatureReceives: [Int] = []
    /// A receive delivered bytes on both sides of the end of the final Login Response.
    private(set) var readAcrossLoginEnd = false
    private(set) var closed = false
    var drained: Bool { input.isEmpty && reader != nil }
    /// The wire trace of the test case that made this target, if it records one
    /// (GoldenTrace.swift).
    private let tap = WireTap.make()

    init(
        digests: Bool = false, targetSegmentLength: Int = 8192, maximumBurstLength: Int = 262_144,
        dataInLength: Int = 262_144, fragmentLength: Int = .max, overdeliver: Bool = false
    ) throws {
        logins = try loginFixtures(
            normal: true, digests: digests, maximumBurstLength: maximumBurstLength,
            targetSegmentLength: targetSegmentLength)
        self.digests = DigestPolicy(header: digests, data: digests)
        self.dataInLength = dataInLength
        self.burstLength = maximumBurstLength
        self.fragmentLength = fragmentLength
        self.overdeliver = overdeliver
    }

    func queue(afterLogin bytes: Data) { afterLogin = bytes }
    func queue(afterLogout bytes: Data) { afterLogout = bytes }
    /// The next READ is answered with half of its first Data-In PDU, then nothing.
    func stallNextRead() { stall = true }

    func send(_ bytes: Data) async throws {
        tap?.initiator(bytes, digests: fullFeature ? digests : DigestPolicy(), refused: closed)
        guard !closed else { throw ProtocolError.connectionClosed }
        sends.append(bytes)
        for pdu in try FrameSplitter.frames(bytes, digests: fullFeature ? digests : DigestPolicy())
        {
            try take(pdu)
        }
    }

    private func take(_ pdu: PDU) throws {
        switch pdu.opcode {
        case 0x03:
            let stage = Int((pdu.flags >> 2) & 3)
            enqueue(logins[stage])
            if stage == 1 {
                fullFeature = true
                if let afterLogin { enqueue(afterLogin) }
            }
        case 0x01:
            #expect(pdu.header.uint32(at: 24) == expected)
            expected &+= 1
            let cdb = Array(pdu.header[32..<48])
            let length = Int(pdu.header.uint32(at: 20))
            let lba = cdb[0] < 0x80 ? UInt64(cdb.uint32(at: 2)) : cdb.uint64(at: 2)
            switch cdb[0] {
            case 0x28, 0x88: try answerRead(pdu.taskTag, offset: Int(lba) * 512, length: length)
            case 0x2A, 0x8A:
                write = Write(
                    tag: pdu.taskTag, lun: Array(pdu.header[8..<16]), offset: Int(lba) * 512,
                    length: length)
                try requestBurst()
            default: enqueue(try reply(0x21, tag: pdu.taskTag))
            }
        case 0x05:
            guard var current = write, pdu.taskTag == current.tag,
                Int(pdu.bufferOffset) == current.next,
                current.next + pdu.data.count <= current.burstEnd
            else { throw ProtocolError.malformed("unexpected Data-Out") }
            let start = current.offset + current.next
            media.replaceSubrange(start..<(start + pdu.data.count), with: pdu.data)
            current.next += pdu.data.count
            write = current
            guard pdu.flags & 0x80 != 0 else { return }
            guard current.next == current.burstEnd else {
                throw ProtocolError.malformed("F before the end of the burst")
            }
            if current.next == current.length {
                write = nil
                enqueue(try reply(0x21, tag: current.tag))
            } else {
                try requestBurst()
            }
        case 0x06:
            var bytes = try reply(0x26, tag: pdu.taskTag)
            if let afterLogout { bytes.append(afterLogout) }
            enqueue(bytes)
        case 0x00: break
        default: throw ProtocolError.malformed("unexpected chunk-test request")
        }
    }

    private func requestBurst() throws {
        guard var current = write else { throw ProtocolError.invalidState }
        let length = min(burstLength, current.length - current.next)
        var header = base(0x31, tag: current.tag)
        header.replaceSubrange(8..<16, with: current.lun)
        header.put(UInt32(73), at: 20)
        header.put(current.r2t, at: 36)
        header.put(UInt32(current.next), at: 40)
        header.put(UInt32(length), at: 44)
        current.r2t &+= 1
        current.burstEnd = current.next + length
        write = current
        enqueue(try PDU(header: header).encoded(digests: digests))
    }

    private func answerRead(_ tag: UInt32, offset: Int, length: Int) throws {
        var bytes = Data()
        var sent = 0
        var sequence: UInt32 = 0
        while sent < length {
            let count = min(dataInLength, length - sent)
            var header = base(0x25, tag: tag)
            header[1] = sent + count == length ? 0x81 : 0
            if sent + count == length { status &+= 1 }
            header.put(sequence, at: 36)
            header.put(UInt32(sent), at: 40)
            let start = offset + sent
            let pdu = try PDU(header: header, data: media[start..<(start + count)])
            bytes.append(pdu.encoded(digests: digests))
            sent += count
            sequence &+= 1
        }
        if stall {
            stall = false
            bytes = bytes.prefix(PDU.headerLength + min(dataInLength, length) / 2)
        }
        enqueue(bytes)
    }

    private func reply(_ opcode: UInt8, tag: UInt32) throws -> Data {
        let header = base(opcode, tag: tag)
        status &+= 1
        return try PDU(header: header).encoded(digests: digests)
    }

    private func base(_ opcode: UInt8, tag: UInt32) -> [UInt8] {
        var header = Array(repeating: UInt8(0), count: 48)
        header[0] = opcode
        header[1] = 0x80
        header.put(tag, at: 16)
        header.put(UInt32.max, at: 20)
        header.put(status, at: 24)
        header.put(expected, at: 28)
        header.put(expected &+ 31, at: 32)
        return header
    }

    private func enqueue(_ bytes: Data) {
        tap?.target(bytes, digests: fullFeature ? digests : DigestPolicy())
        input.append(bytes)
        reader?.resume()
        reader = nil
    }

    func receive(maximumLength: Int) async throws -> Data {
        let loginLength = logins.reduce(0) { $0 + $1.count }
        if delivered >= loginLength { fullFeatureReceives.append(maximumLength) }
        while input.isEmpty, !closed { await withCheckedContinuation { reader = $0 } }
        guard !closed else { throw ProtocolError.connectionClosed }
        let count = overdeliver ? input.count : min(input.count, maximumLength, fragmentLength)
        let bytes = Data(input.prefix(count))
        input.removeFirst(count)
        if delivered < loginLength && delivered + count > loginLength { readAcrossLoginEnd = true }
        delivered += count
        return bytes
    }

    func close() {
        if !closed { tap?.mark("close") }
        closed = true
        reader?.resume()
        reader = nil
    }
}

/// 2 MiB of a pattern that differs between neighbouring frames, made once for every test.
private let chunkPattern = Data((0..<2_097_152).map { UInt8(truncatingIfNeeded: $0 &* 31 >> 3) })

private func chunkPhase(_ predicate: @Sendable () async -> Bool) async throws {
    let deadline = ContinuousClock.now.advanced(by: .seconds(5))
    while !(await predicate()) {
        guard ContinuousClock.now < deadline else { throw ProtocolError.timedOut }
        try await Task.sleep(for: .milliseconds(1))
    }
}

private func readySession(_ target: ChunkTarget, clock: SessionClock = .continuous)
    async throws -> ISCSISession
{
    let session = try ISCSISession(
        transport: target, configuration: configuration(normal: true), clock: clock)
    try await session.login()
    return session
}

// MARK: Receive

/// In the full-feature phase a receive asks for up to 1 MiB and may hold many PDUs, whole or
/// in part: here 128 Data-In PDUs of 8 KiB, or four of 256 KiB.
@Test(.goldenTrace, arguments: [false, true], [8192, 262_144])
func aOneMiBReadArrivesInReceivesOfUpToOneMiB(_ digests: Bool, _ dataInLength: Int) async throws {
    let target = try ChunkTarget(digests: digests, dataInLength: dataInLength)
    let session = try await readySession(target)
    let result = try await session.execute(
        .read10(lba: 0, blocks: 2048, blockSize: 512), lun: LogicalUnit(0))
    #expect(result.data == (await target.media).prefix(1_048_576))
    #expect(result.data.startIndex == 0)
    let receives = await target.fullFeatureReceives
    #expect(!receives.isEmpty && receives.allSatisfy { $0 == ISCSISession.receiveLength })
    // 1 MiB of payload plus headers and digests: the first receive is full, one more ends it.
    #expect(receives.count <= 3)
    #expect(await session.closeGracefully())
}

@Test(.goldenTrace) func aOneMiBReadArrivesOneByteAtATime() async throws {
    let target = try ChunkTarget(digests: true, dataInLength: 65_536, fragmentLength: 1)
    let session = try await readySession(target)
    let result = try await session.execute(
        .read10(lba: 8, blocks: 2048, blockSize: 512), lun: LogicalUnit(0))
    #expect(result.data == (await target.media)[4096..<(4096 + 1_048_576)])
    #expect(await session.closeGracefully())
}

/// Frames after the final Logout Response in the same receive are not routed, as they were
/// never read when receives stopped at frame boundaries.
@Test(.goldenTrace, arguments: [false, true], [false, true])
func aLogoutResponseFollowedByAnotherPDUInOneReceiveCompletesTheLogout(
    _ digests: Bool, _ graceful: Bool
) async throws {
    let target = try ChunkTarget(digests: digests)
    let session = try await readySession(target)
    var stray = Array(repeating: UInt8(0), count: 48)
    stray[0] = 0x21
    stray[1] = 0x80
    stray.put(UInt32(0x7777), at: 16)
    stray.put(UInt32(99), at: 24)
    await target.queue(
        afterLogout: try PDU(header: stray).encoded(
            digests: DigestPolicy(header: digests, data: digests)))
    if graceful {
        #expect(await session.closeGracefully())
    } else {
        try await session.logout()
    }
    #expect(await session.state == .closed)
    #expect(await session.terminationReason == nil)
}

/// Login keeps reading only to the end of each frame: the bytes after the final, undigested
/// Login Response are a digested NOP-In, which only the full-feature decoder can frame.
@Test(.goldenTrace)
func bytesAfterTheFinalLoginResponseAreLeftToTheFullFeatureDecoder() async throws {
    let target = try ChunkTarget(digests: true)
    var ping = Array(repeating: UInt8(0), count: 48)
    ping[0] = 0x20
    ping[1] = 0x80
    ping.put(UInt32.max, at: 16)
    ping.put(UInt32(42), at: 20)
    ping.put(UInt32(2), at: 24)
    ping.put(UInt32(1), at: 28)
    ping.put(UInt32(32), at: 32)
    await target.queue(
        afterLogin: try PDU(header: ping).encoded(digests: DigestPolicy(header: true, data: true)))
    let session = try await readySession(target)
    #expect(await !target.readAcrossLoginEnd)
    try await chunkPhase {
        await target.sends.contains {
            $0.first == 0x40 && $0.count >= 48 && $0[20...23] == Data([0, 0, 0, 42])
        }
    }
    #expect(await session.state == .ready)
    #expect(await session.closeGracefully())
}

@Test(.goldenTrace)
func aTransportReturningMoreThanALoginReceiveAskedForIsMalformed() async throws {
    let target = try ChunkTarget(overdeliver: true)
    let session = try ISCSISession(transport: target, configuration: configuration(normal: true))
    await #expect(throws: ProtocolError.malformed("transport receive length")) {
        try await session.login()
    }
    #expect(await session.state == .failed)
}

@Test(.goldenTrace) func aDeadlineExpiresWhileAReceiveWaitsForTheRestOfAFrame() async throws {
    let time = ManualSessionTime()
    let target = try ChunkTarget(dataInLength: 65_536)
    let session = try await readySession(target, clock: time.source)
    await target.stallNextRead()
    let reading = Task {
        try await session.execute(.read10(lba: 0, blocks: 128, blockSize: 512), lun: LogicalUnit(0))
    }
    try await chunkPhase { await target.drained && time.hasSleeper(after: .seconds(30)) }
    time.advance(by: .seconds(31), wakeTimers: true)
    await #expect(throws: ProtocolError.timedOut) { try await reading.value }
    #expect(await session.state == .failed)
    try await chunkPhase { await target.closed }
    await session.close()
}

// MARK: Send units

/// The Data-Out PDUs a session sent before send units, one frame per send, for a WRITE of
/// `output` answered by R2Ts of `burstLength` with target transfer tag 73.
private func frameByFrame(
    _ output: Data, tag: UInt32, segmentLength: Int, burstLength: Int, digests: DigestPolicy
) throws -> Data {
    var bytes = Data()
    var burstStart = 0
    while burstStart < output.count {
        let burstEnd = min(burstStart + burstLength, output.count)
        var offset = burstStart
        var sequence: UInt32 = 0
        while offset < burstEnd {
            let count = min(segmentLength, burstEnd - offset)
            var header = Array(repeating: UInt8(0), count: 48)
            header[0] = 0x05
            header[1] = offset + count == burstEnd ? 0x80 : 0
            header.replaceSubrange(8..<16, with: try LogicalUnit(0).wireBytes)
            header.put(tag, at: 16)
            header.put(UInt32(73), at: 20)
            header.put(UInt32(2), at: 28)
            header.put(sequence, at: 36)
            header.put(UInt32(offset), at: 40)
            let start = output.startIndex + offset
            bytes.append(
                try PDU(header: header, data: output[start..<(start + count)]).encoded(
                    digests: digests))
            offset += count
            sequence &+= 1
        }
        burstStart = burstEnd
    }
    return bytes
}

/// A 1 MiB WRITE at every target limit, with and without digests: the frames are exactly those
/// sent one per send before, grouped into sends of at most 256 KiB of payload (or one frame).
/// The frame carrying F always goes out alone.
@Test(.goldenTrace, arguments: [512, 8192, 65_536, 262_144, 1_048_576], [false, true])
func dataOutGoesOutInSendUnitsOfTheFramesSentOneByOneBefore(_ segmentLength: Int, _ digests: Bool)
    async throws
{
    let target = try ChunkTarget(
        digests: digests, targetSegmentLength: segmentLength, maximumBurstLength: 1_048_576)
    let session = try await readySession(target)
    let output = Data(chunkPattern.suffix(1_048_576))
    let result = try await session.execute(
        .write10(lba: 16, blocks: 2048, blockSize: 512), lun: LogicalUnit(0), output: output)
    #expect(result.residualCount == 0)
    #expect((await target.media)[8192..<(8192 + 1_048_576)] == output)
    let sends = await target.sends
    let command = try #require(sends.last { $0.first == 0x01 })
    let tag = Array(command).uint32(at: 16)
    let policy = DigestPolicy(header: digests, data: digests)
    let units = sends.filter { $0.first == 0x05 }
    // The frames before F fill units of 256 KiB (or one frame when a frame alone is longer);
    // the F frame is a unit of its own: 5 units up to 64 KiB frames, 4 at 256 KiB, 1 at 1 MiB.
    let frameCount = (1_048_576 + segmentLength - 1) / segmentLength
    let framesPerUnit = max(1, ISCSISession.sendUnitLength / segmentLength)
    #expect(units.count == (frameCount - 1 + framesPerUnit - 1) / framesPerUnit + 1)
    for unit in units {
        let frames = try FrameSplitter.frames(unit, digests: policy)
        let payload = frames.reduce(0) { $0 + $1.data.count }
        let withoutFinal = frames.allSatisfy { $0.flags & 0x80 == 0 }
        #expect(frames.count == 1 || (payload <= ISCSISession.sendUnitLength && withoutFinal))
    }
    let last = try FrameSplitter.frames(try #require(units.last), digests: policy)
    #expect(last.count == 1 && last.first?.flags == 0x80)
    let expected = try frameByFrame(
        output, tag: tag, segmentLength: segmentLength, burstLength: 1_048_576, digests: policy)
    #expect(units.reduce(Data(), +) == expected)
    #expect(await session.closeGracefully())
}

/// Each R2T is its own burst: units never join frames of two R2Ts, and DataSN restarts.
@Test(.goldenTrace, arguments: [false, true])
func sendUnitsFollowEachR2T(_ digests: Bool) async throws {
    let target = try ChunkTarget(digests: digests, maximumBurstLength: 196_608)
    let session = try await readySession(target)
    // A slice whose indices start at 1,000, as the session must allow.
    let output = chunkPattern[1000..<(1000 + 524_288)]
    _ = try await session.execute(
        .write16(lba: 0, blocks: 1024, blockSize: 512), lun: LogicalUnit(0), output: output)
    let sends = await target.sends
    let tag = Array(try #require(sends.last { $0.first == 0x01 })).uint32(at: 16)
    let units = sends.filter { $0.first == 0x05 }
    // Bursts of 192, 192 and 128 KiB: each one unit of its frames before F, then F alone.
    let policy = DigestPolicy(header: digests, data: digests)
    let frameCounts = try units.map { try FrameSplitter.frames($0, digests: policy).count }
    #expect(frameCounts == [23, 1, 23, 1, 15, 1])
    let expected = try frameByFrame(
        output, tag: tag, segmentLength: 8192, burstLength: 196_608, digests: policy)
    #expect(units.reduce(Data(), +) == expected)
    #expect(await session.closeGracefully())
}

/// A command whose sends are checked one by one (the native route's `validateBeforeSend`)
/// keeps one frame per send.
@Test(.goldenTrace) func aCommandValidatedBeforeEachSendKeepsOneFramePerSend() async throws {
    let target = try ChunkTarget(maximumBurstLength: 1_048_576)
    let session = try await readySession(target)
    let checks = Checks()
    let output = Data(repeating: 0x5A, count: 65_536)
    _ = try await session.executeCommand(
        .write10(lba: 0, blocks: 128, blockSize: 512), lun: LogicalUnit(0), output: output,
        inspection: nil, validateBeforeSend: { checks.count() })
    let units = await target.sends.filter { $0.first == 0x05 }
    #expect(units.count == 8)
    #expect(try units.allSatisfy { try FrameSplitter.frames($0).count == 1 })
    #expect(checks.value == 9)
    #expect(await session.closeGracefully())
}

private final class Checks: @unchecked Sendable {
    private let lock = NSLock()
    private var calls = 0
    var value: Int { lock.withLock { calls } }
    func count() { lock.withLock { calls += 1 } }
}
