import CryptoKit
import Foundation
import ISCSICore
import Synchronization
import Testing

// Golden wire traces of the fake targets, for checking that a refactor of the session leaves the
// wire unchanged. How they are recorded, normalised and regenerated: GoldenTraces/README.md.

// MARK: - Capture

/// One frame as it crossed a fake transport, kept without its payload.
struct CapturedFrame: Sendable {
    /// True for a frame the initiator sent, false for one the fake target queued.
    let fromInitiator: Bool
    /// The basic header segment.
    let header: [UInt8]
    let dataLength: Int
    /// Decoded parts of the data segment: login and text key names, sense, a rejected opcode.
    let details: [String]
    /// The first eight bytes of the SHA-256 of the data segment of an initiator's SCSI Command
    /// or Data-Out.
    let digest: [UInt8]?
    /// Sent in the same transport.send as the initiator frame before it.
    let joined: Bool
    /// Sent to a connection that was already closed: the target never took it.
    let refused: Bool
    /// The bytes ended inside the frame: how many of how many were there.
    let cut: (present: Int, whole: Int)?
}

enum CapturedEvent: Sendable {
    case frame(CapturedFrame)
    /// A connection made, refused, dropped, closed or reset, or a send that failed.
    case marker(String)
}

/// Collects the wire events of one test case, per fake target and per connection.
final class WireTraceRecorder: Sendable {
    /// The recorder of the running test case, set by `GoldenTraceTrait`.
    @TaskLocal static var current: WireTraceRecorder?

    struct Stream: Hashable, Sendable {
        let target: Int
        let connection: Int
    }
    private struct State {
        var targets = 0
        var streams: [Stream: [CapturedEvent]] = [:]
        var sealed = false
    }
    private let state = Mutex(State())

    func newTarget() -> Int {
        state.withLock { state in
            defer { state.targets += 1 }
            return state.targets
        }
    }

    func append(_ events: [CapturedEvent], to stream: Stream) {
        guard !events.isEmpty else { return }
        state.withLock { state in
            guard !state.sealed else { return }
            state.streams[stream, default: []] += events
        }
    }

    /// Ends the trace: events after the test case returned are not part of it.
    func seal() -> [Stream: [CapturedEvent]] {
        state.withLock { state in
            state.sealed = true
            return state.streams
        }
    }
}

/// One fake target in the trace of the test case that made it. A fixture makes it while the
/// test case runs and keeps it, so connections it makes later, from any task, record there too.
struct WireTraceTarget: Sendable {
    let recorder: WireTraceRecorder
    let ordinal: Int

    /// A new target in the running test case's trace, or nil when the test case records none.
    static func make() -> WireTraceTarget? {
        guard let recorder = WireTraceRecorder.current else { return nil }
        return WireTraceTarget(recorder: recorder, ordinal: recorder.newTarget())
    }

    func connection(_ index: Int) -> WireTap {
        WireTap(recorder: recorder, stream: .init(target: ordinal, connection: index))
    }
}

/// Records what crossed one connection of a fake target.
struct WireTap: Sendable {
    let recorder: WireTraceRecorder
    let stream: WireTraceRecorder.Stream

    /// A tap on a new target of one connection, for fakes that are a connection each.
    static func make() -> WireTap? { WireTraceTarget.make()?.connection(0) }

    /// The frames of one transport.send by the initiator, or of the rest of one when
    /// `continuingSend`. `refused`: the connection was closed, the target took nothing.
    func initiator(
        _ bytes: Data, digests: DigestPolicy = DigestPolicy(), continuingSend: Bool = false,
        refused: Bool = false
    ) {
        let events = WireFrames.capture(
            bytes, fromInitiator: true, digests: digests, joined: continuingSend,
            refused: refused)
        recorder.append(events, to: stream)
    }

    /// The frames the fake target queued for the initiator.
    func target(_ bytes: Data, digests: DigestPolicy = DigestPolicy()) {
        let events = WireFrames.capture(
            bytes, fromInitiator: false, digests: digests, joined: false, refused: false)
        recorder.append(events, to: stream)
    }

    func mark(_ marker: String) { recorder.append([.marker(marker)], to: stream) }
}

private func be16(_ bytes: [UInt8], _ offset: Int) -> UInt16 {
    UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
}

private func be32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
    UInt32(be16(bytes, offset)) << 16 | UInt32(be16(bytes, offset + 2))
}

private func hex(_ bytes: some Sequence<UInt8>) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

private func hex(_ value: UInt8) -> String { String(format: "0x%02X", value) }

private enum WireFrames {
    static let headerLength = 48

    static func capture(
        _ bytes: Data, fromInitiator: Bool, digests: DigestPolicy, joined: Bool, refused: Bool
    ) -> [CapturedEvent] {
        bytes.withUnsafeBytes { buffer in
            var events: [CapturedEvent] = []
            var start = 0
            var joined = joined
            while start < buffer.count {
                let available = buffer.count - start
                guard available >= headerLength else {
                    let side = fromInitiator ? "initiator" : "target"
                    events.append(.marker("\(side) bytes end inside a header: \(available)"))
                    break
                }
                let header = Array(buffer[start..<(start + headerLength)])
                let dataLength = Int(header[5]) << 16 | Int(header[6]) << 8 | Int(header[7])
                let dataStart =
                    start + headerLength + Int(header[4]) * 4 + (digests.header ? 4 : 0)
                let whole =
                    (dataStart - start) + ((dataLength + 3) & ~3)
                    + (digests.data && dataLength > 0 ? 4 : 0)
                let dataEnd = min(dataStart + dataLength, buffer.count)
                let data =
                    dataStart < dataEnd
                    ? [UInt8](buffer[dataStart..<dataEnd]) : []
                let opcode = header[0] & 0x3F
                var digest: [UInt8]?
                if fromInitiator, dataLength > 0, opcode == 0x01 || opcode == 0x05 {
                    digest = Array(SHA256.hash(data: data).prefix(8))
                }
                events.append(
                    .frame(
                        CapturedFrame(
                            fromInitiator: fromInitiator, header: header,
                            dataLength: dataLength, details: details(opcode, data),
                            digest: digest, joined: fromInitiator && joined, refused: refused,
                            cut: available < whole ? (available, whole) : nil)))
                start += whole
                joined = true
            }
            return events
        }
    }

    private static func details(_ opcode: UInt8, _ data: [UInt8]) -> [String] {
        switch opcode {
        case 0x03, 0x04, 0x23, 0x24:
            let keys = data.split(separator: 0).map {
                String(decoding: $0.prefix { $0 != UInt8(ascii: "=") }, as: UTF8.self)
            }
            return keys.isEmpty ? [] : ["keys=" + keys.joined(separator: ",")]
        case 0x21:
            guard data.count >= 2 else { return [] }
            let length = Int(data[0]) << 8 | Int(data[1])
            let sense = Array(data.dropFirst(2).prefix(length))
            return sense.isEmpty ? [] : ["sense=" + describeSense(sense)]
        case 0x3F:
            guard let rejected = data.first else { return [] }
            return ["rejected=" + hex(rejected & 0x3F)]
        default: return []
        }
    }

    /// Response code, sense key, additional sense code and qualifier, in hexadecimal.
    private static func describeSense(_ sense: [UInt8]) -> String {
        let code = sense[0] & 0x7F
        let fixed = code == 0x70 || code == 0x71
        func at(_ index: Int, mask: UInt8 = 0xFF) -> String {
            index < sense.count ? String(format: "%02x", sense[index] & mask) : "?"
        }
        let key = fixed ? at(2, mask: 0x0F) : at(1)
        let asc = at(fixed ? 12 : 2)
        let qualifier = at(fixed ? 13 : 3)
        return [String(format: "%02x", code), key, asc, qualifier].joined(separator: "/")
    }
}

// MARK: - Normalisation

/// Turns one connection's captured events into trace lines (see GoldenTraces/README.md).
private struct WireTraceRendering {
    private var tasks: [UInt32: String] = [:]
    private var transfers: [UInt32: String] = [:]
    private let commandBase: UInt32?
    private let statusBase: UInt32?

    static func lines(_ events: [CapturedEvent]) -> [String] {
        var rendering = WireTraceRendering(events)
        return rendering.render(events)
    }

    private init(_ events: [CapturedEvent]) {
        let sent = events.compactMap { event -> CapturedFrame? in
            guard case .frame(let frame) = event, frame.fromInitiator else { return nil }
            return frame
        }
        // Every initiator PDU but Data-Out and SNACK carries CmdSN; all of them ExpStatSN.
        commandBase = sent.first { ![0x05, 0x10].contains($0.header[0] & 0x3F) }
            .map { be32($0.header, 24) }
        statusBase = sent.first.map { be32($0.header, 28) }
    }

    private mutating func render(_ events: [CapturedEvent]) -> [String] {
        var lines: [String] = []
        var run: [CapturedFrame] = []
        for event in events {
            if case .frame(let frame) = event, let last = run.last,
                Self.continues(run[0], last, frame)
            {
                run.append(frame)
                continue
            }
            if !run.isEmpty { lines.append(line(run)) }
            run = []
            switch event {
            case .marker(let marker): lines.append("# " + marker)
            case .frame(let frame) where Self.isData(frame): run = [frame]
            case .frame(let frame): lines.append(line([frame]))
            }
        }
        if !run.isEmpty { lines.append(line(run)) }
        return lines
    }

    /// Data-Out and Data-In frames may be folded into one line with the next frames of their
    /// sequence.
    private static func isData(_ frame: CapturedFrame) -> Bool {
        frame.cut == nil && !frame.refused && frame.header[4] == 0
            && (frame.fromInitiator
                ? frame.header[0] & 0x3F == 0x05 : frame.header[0] & 0x3F == 0x25)
    }

    /// `next` continues the run from `head` to `last` when everything a line shows about
    /// it follows from them: same direction, task, transfer tag, LUN and ExpStatSN, the next
    /// DataSN and offset, and `last` had no flags and the length of the others.
    private static func continues(
        _ head: CapturedFrame, _ last: CapturedFrame, _ next: CapturedFrame
    ) -> Bool {
        isData(next) && next.fromInitiator == last.fromInitiator
            && next.header[0] & 0x3F == last.header[0] & 0x3F && last.header[1] == 0
            && next.header[8..<24] == last.header[8..<24]
            && (!next.fromInitiator || next.header[28..<32] == last.header[28..<32])
            && be32(next.header, 36) == be32(last.header, 36) &+ 1
            && be32(next.header, 40) == be32(last.header, 40) &+ UInt32(last.dataLength)
            && last.dataLength == head.dataLength
    }

    private mutating func task(_ value: UInt32) -> String {
        Self.name(value, in: &tasks, prefix: "t")
    }

    private mutating func transfer(_ value: UInt32) -> String {
        Self.name(value, in: &transfers, prefix: "x")
    }

    private static func name(
        _ value: UInt32, in names: inout [UInt32: String], prefix: String
    ) -> String {
        guard value != .max else { return "-" }
        if let name = names[value] { return name }
        let name = prefix + String(names.count)
        names[value] = name
        return name
    }

    private static func relative(_ value: UInt32, to base: UInt32?) -> String {
        guard let base else { return String(value) }
        let difference = Int32(bitPattern: value &- base)
        return difference < 0 ? String(difference) : "+" + String(difference)
    }

    private static func lun(_ header: [UInt8]) -> String {
        header[8..<16].allSatisfy { $0 == 0 } ? "0" : hex(header[8..<16])
    }

    private static func flags(_ byte: UInt8, _ names: [(UInt8, String)]) -> [String] {
        names.filter { byte & $0.0 != 0 }.map(\.1)
    }

    private static let initiatorNames: [UInt8: String] = [
        0x00: "NOP-Out", 0x01: "SCSI-Command", 0x02: "Task-Mgmt", 0x03: "Login", 0x04: "Text",
        0x05: "Data-Out", 0x06: "Logout", 0x10: "SNACK",
    ]
    private static let targetNames: [UInt8: String] = [
        0x20: "NOP-In", 0x21: "SCSI-Response", 0x22: "Task-Mgmt-Response",
        0x23: "Login-Response", 0x24: "Text-Response", 0x25: "Data-In",
        0x26: "Logout-Response", 0x31: "R2T", 0x32: "Async", 0x3F: "Reject",
    ]
    private static let attributes = ["UNTAGGED", "SIMPLE", "ORDERED", "HEAD-OF-QUEUE", "ACA"]

    /// One line for a single frame, or for a run of Data-Out or Data-In frames.
    private mutating func line(_ run: [CapturedFrame]) -> String {
        let frame = run[0]
        let last = run[run.count - 1]
        let header = frame.header
        let opcode = header[0] & 0x3F
        let names = frame.fromInitiator ? Self.initiatorNames : Self.targetNames
        var tokens = [
            frame.fromInitiator ? (frame.refused ? ">!" : frame.joined ? ">+" : ">") : "<",
            names[opcode] ?? "op=" + hex(opcode),
        ]
        if run.count > 1 { tokens.append("x" + String(run.count)) }
        let immediate = frame.fromInitiator && header[0] & 0x40 != 0 ? ["I"] : []
        let lun = "lun=" + Self.lun(header)
        let itt = "itt=" + task(be32(header, 16))
        let command = "cmdSN=" + Self.relative(be32(header, 24), to: commandBase)
        let expected = "expStatSN=" + Self.relative(be32(header, 28), to: statusBase)
        let length = "dsl=" + String(frame.dataLength)
        switch (frame.fromInitiator, opcode) {
        case (true, 0x00):
            tokens += immediate + [lun, itt, "ttt=" + transfer(be32(header, 20))]
            tokens += [command, expected, length]
        case (true, 0x01):
            tokens += immediate + Self.flags(header[1], [(0x80, "F"), (0x40, "R"), (0x20, "W")])
            let attribute = Int(header[1] & 7)
            tokens.append(
                "attr="
                    + (attribute < Self.attributes.count
                        ? Self.attributes[attribute] : String(attribute)))
            tokens += [lun, itt, "edtl=" + String(be32(header, 20)), command, expected]
            tokens += ["cdb=" + hex(header[32..<48]), length]
        case (true, 0x02):
            tokens += immediate + ["function=" + String(header[1] & 0x7F), lun, itt]
            tokens += ["rtt=" + task(be32(header, 20)), command, expected]
            tokens += ["refCmdSN=" + Self.relative(be32(header, 32), to: commandBase)]
            tokens += ["expDataSN=" + String(be32(header, 36))]
        case (true, 0x03):
            tokens += immediate + Self.flags(header[1], [(0x80, "T"), (0x40, "C")])
            tokens += ["csg=" + String(header[1] >> 2 & 3), "nsg=" + String(header[1] & 3)]
            tokens += ["tsih=" + String(be16(header, 14)), "cid=" + String(be16(header, 20))]
            tokens += [itt, command, expected, length]
        case (true, 0x04):
            tokens += immediate + Self.flags(header[1], [(0x80, "F"), (0x40, "C")])
            tokens += [lun, itt, "ttt=" + transfer(be32(header, 20)), command, expected, length]
        case (true, 0x05):
            tokens += Self.flags(last.header[1], [(0x80, "F")])
            tokens += [lun, itt, "ttt=" + transfer(be32(header, 20)), expected]
            tokens += sequence(run, length)
        case (true, 0x06):
            tokens += immediate + ["reason=" + String(header[1] & 0x7F)]
            tokens += ["cid=" + String(be16(header, 20)), itt, command, expected]
        case (false, 0x20):
            tokens += [lun, itt, "ttt=" + transfer(be32(header, 20)), length]
        case (false, 0x21):
            tokens += Self.flags(header[1], [(0x10, "o"), (0x08, "u"), (0x04, "O"), (0x02, "U")])
            tokens += ["response=" + hex(header[2]), "status=" + hex(header[3]), itt]
            if header[1] & 0x06 != 0 { tokens.append("residual=" + String(be32(header, 44))) }
            if header[1] & 0x18 != 0 {
                tokens.append("bidiResidual=" + String(be32(header, 40)))
            }
            tokens.append(length)
        case (false, 0x22):
            tokens += ["response=" + hex(header[2]), itt]
        case (false, 0x23):
            tokens += Self.flags(header[1], [(0x80, "T"), (0x40, "C")])
            tokens += ["csg=" + String(header[1] >> 2 & 3), "nsg=" + String(header[1] & 3)]
            tokens += [itt, "status=" + hex(header[36]) + "/" + hex(header[37]), length]
        case (false, 0x24):
            tokens += Self.flags(header[1], [(0x80, "F"), (0x40, "C")])
            tokens += [itt, "ttt=" + transfer(be32(header, 20)), length]
        case (false, 0x25):
            let flags = last.header[1]
            tokens += Self.flags(
                flags, [(0x80, "F"), (0x40, "A"), (0x04, "O"), (0x02, "U"), (0x01, "S")])
            if flags & 0x01 != 0 { tokens.append("status=" + hex(last.header[3])) }
            tokens += [lun, itt] + sequence(run, length)
            if flags & 0x06 != 0 { tokens.append("residual=" + String(be32(last.header, 44))) }
        case (false, 0x26):
            tokens += ["response=" + hex(header[2]), itt]
        case (false, 0x31):
            tokens += [lun, itt, "ttt=" + transfer(be32(header, 20))]
            tokens += ["r2tSN=" + String(be32(header, 36)), "offset=" + String(be32(header, 40))]
            tokens += ["length=" + String(be32(header, 44))]
        case (false, 0x32):
            tokens += ["event=" + String(header[36]), "vcode=" + String(header[37])]
            let parameters = [38, 40, 42].map { String(be16(header, $0)) }
            tokens += ["parameters=" + parameters.joined(separator: ","), lun, length]
        case (false, 0x3F):
            tokens += ["reason=" + hex(header[2])]
        default:
            tokens += ["flags=" + hex(header[1]), length]
        }
        tokens += frame.details
        if let cut = frame.cut { tokens.append("cut=\(cut.present)/\(cut.whole)") }
        if let digest = frame.digest, run.count == 1 { tokens.append("hash=" + hex(digest)) }
        return tokens.joined(separator: " ")
    }

    /// DataSN, offset and length of one Data frame, or of a run: its ranges, the length of the
    /// last frame, and for the initiator how its frames were grouped into sends and a hash over
    /// the frames' hashes.
    private func sequence(_ run: [CapturedFrame], _ length: String) -> [String] {
        let first = run[0]
        let last = run[run.count - 1]
        guard run.count > 1 else {
            return [
                "dataSN=" + String(be32(first.header, 36)),
                "offset=" + String(be32(first.header, 40)), length,
            ]
        }
        var tokens = [
            "dataSN=\(be32(first.header, 36))-\(be32(last.header, 36))",
            "offset=\(be32(first.header, 40))-\(be32(last.header, 40))", length,
            "lastDsl=" + String(last.dataLength),
        ]
        guard first.fromInitiator else { return tokens }
        var sends: [Int] = []
        for frame in run {
            if frame.joined, !sends.isEmpty { sends[sends.count - 1] += 1 } else { sends.append(1) }
        }
        var groups: [String] = []
        var index = 0
        while index < sends.count {
            var end = index
            while end + 1 < sends.count, sends[end + 1] == sends[index] { end += 1 }
            let count = end - index + 1
            groups.append(count == 1 ? String(sends[index]) : "\(sends[index])*\(count)")
            index = end + 1
        }
        tokens.append("sends=" + groups.joined(separator: ","))
        let digests = run.flatMap { $0.digest ?? [] }
        tokens.append("hash=" + hex(SHA256.hash(data: digests).prefix(8)))
        return tokens
    }
}

// MARK: - Golden traces

/// A test case's trace as stored under GoldenTraces/<Suite>/<test>[<arguments>].json.
struct GoldenTrace: Codable, Equatable {
    struct Connection: Codable, Equatable {
        var target: Int
        var connection: Int
        var events: [String]
    }
    var format: Int
    var test: String
    var arguments: [String]
    var connections: [Connection]
}

/// Records the wire trace of each test case and compares it with its golden trace, or records
/// the golden trace when `KURAZUNA_RECORD_GOLDEN` asks for it.
struct GoldenTraceTrait: TestTrait, TestScoping {
    func provideScope(
        for test: Test, testCase: Test.Case?,
        performing function: @Sendable () async throws -> Void
    ) async throws {
        guard let testCase else { return try await function() }
        let recorder = WireTraceRecorder()
        var failure: (any Error)?
        do {
            try await WireTraceRecorder.$current.withValue(recorder) { try await function() }
        } catch {
            failure = error
        }
        GoldenTraceStore.settle(
            test: test, testCase: testCase, streams: recorder.seal(), bodyFailed: failure != nil)
        if let failure { throw failure }
    }
}

extension Trait where Self == GoldenTraceTrait {
    /// Compares each test case's wire trace with its golden trace (GoldenTraces/README.md).
    static var goldenTrace: Self { Self() }
}

/// The name of a test case's golden trace: `<Suite>/<test>[<arguments>]`, the suite being the
/// source file and the arguments as Swift Testing describes them.
struct GoldenTraceIdentity {
    let suite: String
    let test: String
    let arguments: [String]
    let stem: String
    var key: String { suite + "/" + stem }

    init?(test: Test, testCase: Test.Case) {
        guard let arguments = Self.arguments(of: testCase) else { return nil }
        suite = test.sourceLocation.fileName.replacingOccurrences(of: ".swift", with: "")
        self.test = test.name
        self.arguments = arguments
        let base = String(test.name.prefix { $0 != "(" })
        stem =
            testCase.isParameterized
            ? base + "[" + arguments.map(Self.fileSafe).joined(separator: ",") + "]" : base
    }

    /// Swift Testing makes a test case's arguments public only to tools, so they are read by
    /// reflection. When its layout changes this finds nothing and the case fails loudly.
    private static func arguments(of testCase: Test.Case) -> [String]? {
        guard testCase.isParameterized else { return [] }
        let child = { (value: Any, label: String?) in
            Mirror(reflecting: value).children.first { label == nil || $0.label == label }?.value
        }
        guard let kind = child(testCase, "_kind"), let payload = child(kind, nil),
            let list = child(payload, "arguments")
        else { return nil }
        let entries = Mirror(reflecting: list).children.map(\.value)
        let values = entries.compactMap { child($0, "value") }
        guard !values.isEmpty, values.count == entries.count else { return nil }
        return values.map { String(describingForTest: $0) }
    }

    private static func fileSafe(_ argument: String) -> String {
        String(
            argument.unicodeScalars.compactMap { scalar -> Character? in
                switch scalar {
                case " ": nil
                case ":": "="
                case "a"..."z", "A"..."Z", "0"..."9", ".", ",", "_", "-", "+", "=", "(", ")":
                    Character(scalar)
                default: "_"
                }
            })
    }
}

enum GoldenTraceStore {
    enum Mode { case compare, record, recordAll }

    /// `KURAZUNA_RECORD_GOLDEN=1` writes the golden traces of every case not excluded below;
    /// `all` writes those of excluded cases too, for checking them. Otherwise they are compared.
    static let mode: Mode =
        switch ProcessInfo.processInfo.environment["KURAZUNA_RECORD_GOLDEN"] {
        case "1"?: .record
        case "all"?: .recordAll
        default: .compare
        }

    /// GoldenTraces next to this file, or `KURAZUNA_GOLDEN_DIR`.
    static let directory: URL = {
        if let path = ProcessInfo.processInfo.environment["KURAZUNA_GOLDEN_DIR"], !path.isEmpty {
            return URL(filePath: path, directoryHint: .isDirectory)
        }
        return URL(filePath: #filePath).deletingLastPathComponent()
            .appending(path: "GoldenTraces", directoryHint: .isDirectory)
    }()

    /// Cases whose trace is not the same on every run, with the reason. They have no golden
    /// trace and are not compared (GoldenTraces/README.md lists how this was measured).
    static let exclusions: [String: String] = [
        "SessionMutationBarrierTests/aBarrierSentAfterTheWindowEndedWaitsAWholeWindowOfItsOwn":
            refused,
        "SessionMutationBarrierTests/aLoginIsAnsweredOnlyByItsFinalResponse[.silent]":
            silentLogin,
        "SessionMutationBarrierTests/aLoginIsAnsweredOnlyByItsFinalResponse"
            + "[.atFinalStage(ISCSINetworkTests.RecoveryBacking.Login.silent)]": silentLogin,
        "SessionMutationBarrierTests/anOutageWithoutAnUnansweredMutationSendsNoBarrier"
            + "[.idle,4096]":
            "Differed once in 180 comparing runs while a full build of the package ran beside "
            + "them; the difference was not captured.",
        "ReceiveAndSendUnitTests/aDeadlineExpiresWhileAReceiveWaitsForTheRestOfAFrame":
            "The test may advance the clock past the deadline before the READ is sent; then no "
            + "READ goes out at all.",
        "SessionRecoveryTests/aBlockedReadFailsAfterItsWindowAndRecoveryContinues": refused,
        "SessionRecoveryTests/aBlockedWriteOrFlushFailsAfterItsWindowAndLatchesTheDisk[42]":
            refused,
        "SessionRecoveryTests/aBlockedWriteOrFlushFailsAfterItsWindowAndLatchesTheDisk[53]":
            refused,
        "SessionRecoveryTests/aPartialWriteWhoseReadExpiresLatchesTheDisk": refused,
        "SessionRecoveryTests/aWriteAfterTheOutagesWindowExpiredLatchesTheDiskAtOnce": refused,
        "SessionRecoveryTests/cancellingBeforeWriteAdmissionKeepsTheDiskClean": refused,
        "SessionRecoveryTests/queuedReadsShareTheirOutagesWindow": refused,
        "TrueFourKnWriteAdmissionTests/aSessionLostBetweenTheWRITEsOfOnePinnedWriteIsRedoneCleanly":
            "Under load the session may end before it takes the CHECK CONDITION that came in one "
            + "segment with the target's logout request; the WRITE is then unanswered and "
            + "recovery sends the ORDERED barrier first.",
    ]
    private static let silentLogin =
        "The login's 300 ms deadline runs in real time; under load it can end before a Login "
        + "request goes out."
    private static let refused =
        "The recovery task's login attempts against a refusing target race the test: how many "
        + "are refused, or whether a last one was made before the case ended, varies."

    /// The trace of each case settled in this process, by lowercased name (APFS ignores case).
    private static let settled = Mutex([String: GoldenTrace]())

    static func settle(
        test: Test, testCase: Test.Case, streams: [WireTraceRecorder.Stream: [CapturedEvent]],
        bodyFailed: Bool
    ) {
        guard let identity = GoldenTraceIdentity(test: test, testCase: testCase) else {
            fail(
                "Cannot name this test case's golden trace: Swift Testing no longer exposes its "
                    + "arguments where GoldenTraceIdentity reads them.")
            return
        }
        let order = streams.keys.sorted { ($0.target, $0.connection) < ($1.target, $1.connection) }
        let trace = GoldenTrace(
            format: 1, test: identity.suite + "/" + identity.test, arguments: identity.arguments,
            connections: order.map {
                GoldenTrace.Connection(
                    target: $0.target, connection: $0.connection,
                    events: WireTraceRendering.lines(streams[$0] ?? []))
            })
        let url = directory.appending(path: identity.suite, directoryHint: .isDirectory)
            .appending(path: identity.stem + ".json", directoryHint: .notDirectory)
        let excluded = exclusions[identity.key] != nil
        // A repeated case settles again with the same trace; two cases whose names collide don't.
        let earlier = settled.withLock { settled in
            defer { settled[identity.key.lowercased()] = trace }
            return settled[identity.key.lowercased()]
        }
        if let earlier, earlier != trace, !excluded {
            fail("Two test cases share the golden trace name \(identity.key) but not its trace.")
            return
        }
        switch mode {
        case .recordAll:
            if !bodyFailed { write(trace, to: url) }
        case .record:
            if excluded {
                try? FileManager.default.removeItem(at: url)
            } else if !bodyFailed, expectEvents(trace, identity.key) {
                write(trace, to: url)
            }
        case .compare:
            if excluded, FileManager.default.fileExists(atPath: url.path(percentEncoded: false)) {
                fail("\(identity.key) is excluded but still has a golden trace; remove it.")
            }
            guard !excluded, expectEvents(trace, identity.key) else { return }
            guard let data = try? Data(contentsOf: url) else {
                fail(
                    "No golden trace at \(url.path(percentEncoded: false)); record it with "
                        + "KURAZUNA_RECORD_GOLDEN=1 (GoldenTraces/README.md).")
                return
            }
            do {
                let golden = try JSONDecoder().decode(GoldenTrace.self, from: data)
                if golden != trace {
                    fail(
                        "The wire trace differs from \(url.path(percentEncoded: false)) "
                            + "(- golden, + recorded):\n" + difference(golden, trace))
                }
            } catch {
                fail("Unreadable golden trace \(url.path(percentEncoded: false)): \(error)")
            }
        }
    }

    private static func fail(_ message: String) { Issue.record(Comment(rawValue: message)) }

    /// A traced case that records nothing has lost its fixture's tap: never a pass.
    private static func expectEvents(_ trace: GoldenTrace, _ key: String) -> Bool {
        guard trace.connections.isEmpty else { return true }
        fail("No wire events were recorded for \(key).")
        return false
    }

    static func encoded(_ trace: GoldenTrace) throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(trace) + Data("\n".utf8)
    }

    private static func write(_ trace: GoldenTrace, to url: URL) {
        do {
            try FileManager.default.createDirectory(
                at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
            try encoded(trace).write(to: url, options: .atomic)
        } catch {
            fail("Cannot write \(url.path(percentEncoded: false)): \(error)")
        }
    }

    /// The differing connections, each as a line diff with two lines of context.
    static func difference(_ golden: GoldenTrace, _ trace: GoldenTrace) -> String {
        var lines: [String] = []
        if golden.test != trace.test || golden.arguments != trace.arguments
            || golden.format != trace.format
        {
            lines.append(
                "- \(golden.test) \(golden.arguments) format \(golden.format)\n"
                    + "+ \(trace.test) \(trace.arguments) format \(trace.format)")
        }
        let key = { (connection: GoldenTrace.Connection) in
            [connection.target, connection.connection]
        }
        let keys = Set((golden.connections + trace.connections).map(key)).sorted {
            $0.lexicographicallyPrecedes($1)
        }
        for stream in keys {
            let expected = golden.connections.first { key($0) == stream }?.events
            let recorded = trace.connections.first { key($0) == stream }?.events
            guard expected != recorded else { continue }
            lines.append("target \(stream[0]) connection \(stream[1]):")
            if expected == nil { lines.append("  (not in the golden trace)") }
            if recorded == nil { lines.append("  (not recorded)") }
            lines += lineDifference(expected ?? [], recorded ?? [])
        }
        let limit = 120
        return (lines.prefix(limit) + (lines.count > limit ? ["…"] : [])).joined(separator: "\n")
    }

    private static func lineDifference(_ old: [String], _ new: [String]) -> [String] {
        let rows = old.count + 1
        let columns = new.count + 1
        guard rows * columns <= 4_000_000 else {
            let shorter = min(old.count, new.count)
            let index = (0..<shorter).first { old[$0] != new[$0] } ?? shorter
            return [
                "  first difference at event \(index):",
                "- " + (index < old.count ? old[index] : "(end)"),
                "+ " + (index < new.count ? new[index] : "(end)"),
            ]
        }
        // Longest common subsequence, from the end.
        var common = [Int](repeating: 0, count: rows * columns)
        for i in stride(from: old.count - 1, through: 0, by: -1) {
            for j in stride(from: new.count - 1, through: 0, by: -1) {
                common[i * columns + j] =
                    old[i] == new[j]
                    ? common[(i + 1) * columns + j + 1] + 1
                    : max(common[(i + 1) * columns + j], common[i * columns + j + 1])
            }
        }
        var script: [(mark: Character, line: String)] = []
        var i = 0
        var j = 0
        while i < old.count || j < new.count {
            if i < old.count, j < new.count, old[i] == new[j] {
                script.append((" ", old[i]))
                i += 1
                j += 1
            } else if j == new.count
                || (i < old.count && common[(i + 1) * columns + j] >= common[i * columns + j + 1])
            {
                script.append(("-", old[i]))
                i += 1
            } else {
                script.append(("+", new[j]))
                j += 1
            }
        }
        let changed = script.indices.filter { script[$0].mark != " " }
        var shown: [String] = []
        var previous = -1
        for index in script.indices
        where changed.contains(where: { abs($0 - index) <= 2 }) {
            if previous >= 0, index > previous + 1 { shown.append("  …") }
            shown.append("\(script[index].mark) \(script[index].line)")
            previous = index
        }
        return shown
    }
}
