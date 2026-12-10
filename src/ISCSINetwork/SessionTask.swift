import Foundation
import ISCSICore
import Synchronization

// The session's task core: admitting SCSI tasks and routing their PDUs. Stage S3a builds it at an
// admission limit of one task: the session behaves exactly as when it held a single task.

/// The WRITEs of one `RemoteDisk` write call. Its WRITE tasks may share a session with each
/// other, never with any other task (I3). No product path issues one before S6a.
final class BatchToken: Sendable {
    private struct State {
        var stopped = false
        var frontier: UInt32?
    }
    private let state = Mutex(State())

    init() {}

    /// A task of the batch ended without GOOD, or the runner gave up: start no further child.
    var isStopped: Bool { state.withLock { $0.stopped } }
    func stop() { state.withLock { $0.stopped = true } }

    /// The highest CmdSN stamped on the session when the batch's last status was routed (the
    /// read fence of I9 d).
    var frontier: UInt32? { state.withLock { $0.frontier } }
    func recordFrontier(_ commandSequenceNumber: UInt32) {
        state.withLock { $0.frontier = commandSequenceNumber }
    }
}

/// Which tasks a task may share its session with (I3): READs with READs, WRITEs with WRITEs of
/// the same batch, an EXCLUSIVE task with none.
enum TaskClass: Sendable {
    case read
    case write(BatchToken)
    case exclusive

    /// The class a command is admitted in. Only a READ or WRITE (10, 16) with the SIMPLE
    /// attribute that its issuer asked to run as one is not EXCLUSIVE: a command without an
    /// `IssueContext`, with an inspection ticket (the storage-inspection, reserved and
    /// mount-reservation paths), or with another attribute (the barrier) is, whatever it is.
    static func classify(
        command: SCSICommand, attribute: CommandTransfer.TaskAttribute,
        context: IssueContext?, inspection: StorageInspectionTicket?
    ) -> TaskClass {
        guard let context, inspection == nil, attribute == .simple else { return .exclusive }
        switch context.taskClass {
        case .read where [UInt8(0x28), 0x88].contains(command.cdb[0]): return .read
        case .write(let batch) where [UInt8(0x2A), 0x8A].contains(command.cdb[0]):
            return .write(batch)
        default: return .exclusive
        }
    }

    /// Whether a task of this class may join one of `other`, apart from limits and ranges.
    func isCompatible(with other: TaskClass) -> Bool {
        switch (self, other) {
        case (.read, .read): true
        case (.write(let mine), .write(let theirs)): mine === theirs
        default: false
        }
    }
}

/// What the issuer of a command tells the session about it (A1). `RemoteDisk` passes one
/// through `RecoveringSession.execute`; every other caller passes none, so its commands are
/// EXCLUSIVE.
// TODO(S3b, I8-I10): an issue guard evaluated in the stamping turn.
// TODO(S3a (vii)): an `onStamp` hook that marks `WriteProgress` sent in the stamping turn;
// today `RecoveringSession.execute` marks it before the session call.
struct IssueContext: Sendable {
    /// The class the issuer asks for; `TaskClass.classify` decides.
    var taskClass: TaskClass
    /// The batch the command belongs to, if any.
    var batch: BatchToken?

    init(taskClass: TaskClass, batch: BatchToken? = nil) {
        self.taskClass = taskClass
        self.batch = batch
    }

    /// One command of a `RemoteDisk` call that is not part of a batch: a READ may run beside
    /// other READs; anything else is EXCLUSIVE. Writes join a batch only from S6a.
    static func disk(_ command: SCSICommand) -> IssueContext {
        IssueContext(taskClass: [UInt8(0x28), 0x88].contains(command.cdb[0]) ? .read : .exclusive)
    }
}

/// A command withdrawn before its stamping turn (I18): its Command PDU never reached the
/// transport. It used no CmdSN, it is in neither mutation set, `WriteProgress` does not count
/// it as sent, and its session stays usable.
/// `reason` is why it was withdrawn: `CancellationError` when its caller was cancelled.
/// `ISCSISession.executeCommand` throws it to `RecoveringSession`, which passes it to
/// `RemoteDisk`; every other caller of the session, and every caller of `RemoteDisk`, sees
/// `reason` instead, as before.
struct NotIssued: Error {
    let reason: any Error
}

/// What `route()` leaves in a task's slot for its consumer, so the receiver never waits for
/// that consumer (I14). Invariant: a task's slot holds at most one, from the routing turn that
/// leaves it until the consumer takes it in a turn of its own (I16).
enum TaskEvent: Sendable {
    /// The Data-Out PDUs an R2T asked for, built in the routing turn from slices of the
    /// command's output (no copy).
    case r2t([PDU])
    /// The task's GOOD status, with the data its Data-In carried.
    case complete(SCSIResult)
    /// The task's own non-GOOD status (`ProtocolError.scsiFailure`), or the protocol error its
    /// own PDU caused.
    case failure(any Error)

    var isR2T: Bool {
        if case .r2t = self { return true }
        return false
    }
}

/// Where one task is between its admission and the end of its call.
enum TaskPhase: Sendable, Equatable {
    /// Admitted (the session's slot is taken), not yet past the command window.
    case reserved
    /// Past the command window, its Command PDU being built and sent.
    // TODO(S3b, A4): the window check moves into the stamping turn and this phase goes.
    case issuing
    /// Its Command PDU was admitted to the transport with this CmdSN.
    case stamped
    /// Sending the Data-Out the target solicited with this target transfer tag.
    case dataOut(transferTag: UInt32)
    /// Its caller stopped reading responses for it (a status, or a failure). The record keeps
    /// the session's slot until the call has finished its error handling.
    case answered

    /// The task reads PDUs with its tag: from past the window until it is answered.
    var isRoutable: Bool {
        switch self {
        case .issuing, .stamped, .dataOut: true
        case .reserved, .answered: false
        }
    }
}

/// A WRITE task's Data-Out, counted as frames are admitted to the transport.
struct WriteAccounting: Sendable, Equatable {
    /// The command's expected data transfer length.
    let length: Int
    /// A block write: any residual is a short transfer.
    let requiresExactTransfer: Bool
    /// Data-Out payload admitted to the transport so far.
    var submitted = 0
    /// The last frame admitted carried F: the target has the whole burst it asked for.
    var burstComplete = false
}

/// One SCSI task of a session, from its admission to the end of its call.
struct SessionTaskRecord: Sendable {
    /// The initiator task tag; the table's key.
    let tag: UInt32
    let taskClass: TaskClass
    /// The logical blocks a READ or WRITE (10, 16) addresses.
    let blocks: Range<UInt64>?
    /// A WRITE or a SYNCHRONIZE CACHE: the predicate of the unanswered-mutation set (I5).
    let mutates: Bool
    let context: IssueContext?
    var phase = TaskPhase.reserved
    /// The CmdSN its Command PDU was admitted with.
    var commandSequenceNumber: UInt32?
    /// Set for a WRITE once it is past the window.
    var write: WriteAccounting?
    /// Its caller was cancelled before its stamping turn: that turn refuses it (§10.2 (vi)).
    /// Never set on a stamped task.
    var callerCancelled = false
    /// The command's transfer from past the window: `route()` applies the task's PDUs to it in
    /// place (I14). Data-In is buffered here and nowhere else.
    var transfer: CommandTransfer?
    /// The event `route()` left that the consumer has not taken yet: at most one (I14, I16).
    var pending: TaskEvent?
    /// The consumer, waiting for an event. It is resumed without a value and then takes
    /// `pending` itself, so an event stays in the slot, where a later routing turn may still
    /// replace it (§10.2 (iii)), until the consumer's own turn.
    var waiter: CheckedContinuation<Void, any Error>?
    /// `route()` validated the task's own status, or its own PDU failed: nothing more is routed
    /// to it, and a further PDU with its tag is unsolicited.
    var ended = false
    /// The task's own non-GOOD status, as `route()` validated it. Only this error, when its
    /// call throws it, describes the command (not a failure of the session relayed to it).
    var statusFailure: ProtocolError?

    /// Its Command PDU was admitted to the transport (the stamping turn ran), so its call can
    /// no longer be withdrawn. It stays true after the task is answered.
    var isStamped: Bool { commandSequenceNumber != nil }

    init(tag: UInt32, command: SCSICommand, taskClass: TaskClass, context: IssueContext?) {
        self.tag = tag
        self.taskClass = taskClass
        self.context = context
        blocks = Self.blocks(of: command)
        mutates = command.direction == .write || [UInt8(0x35), 0x91].contains(command.cdb[0])
    }

    /// The LBA range of a READ or WRITE (10, 16) from its CDB; nil for anything else.
    static func blocks(of command: SCSICommand) -> Range<UInt64>? {
        let cdb = command.cdb
        let start: UInt64
        let count: UInt64
        switch cdb[0] {
        case 0x28, 0x2A:
            start = UInt64(cdb.uint32(at: 2))
            count = UInt64(cdb.uint16(at: 7))
        case 0x88, 0x8A:
            start = cdb.uint64(at: 2)
            count = UInt64(cdb.uint32(at: 10))
        default: return nil
        }
        guard start <= UInt64.max - count else { return nil }
        return start..<(start + count)
    }
}

enum TaskAdmission: Sendable, Equatable {
    case grant
    /// Not now: another task's class, the limit, or an overlapping range.
    case wait
}

/// The session's SCSI tasks keyed by initiator task tag. Invariant: every record's class is
/// compatible with every other record's (I3), and the WRITEs of a batch address disjoint
/// ranges; `admission(for:blocks:limit:)` is checked in the same actor turn as the insert.
struct SessionTaskTable: Sendable {
    private(set) var records: [UInt32: SessionTaskRecord] = [:]

    var isEmpty: Bool { records.isEmpty }
    var count: Int { records.count }
    var tags: Set<UInt32> { Set(records.keys) }
    /// The tags of tasks that read PDUs now; on a target's logout request they are retired.
    var routableTags: Set<UInt32> { Set(records.values.filter(\.phase.isRoutable).map(\.tag)) }

    subscript(tag: UInt32) -> SessionTaskRecord? { records[tag] }

    func contains(_ tag: UInt32) -> Bool { records[tag] != nil }

    /// The task a PDU with this tag is routed to, if any: one that reads PDUs and whose own
    /// status has not been routed.
    func routable(_ tag: UInt32) -> SessionTaskRecord? {
        guard let record = records[tag], record.phase.isRoutable, !record.ended else { return nil }
        return record
    }

    func count(of taskClass: TaskClass) -> Int {
        records.values.filter {
            switch ($0.taskClass, taskClass) {
            case (.read, .read), (.exclusive, .exclusive): true
            case (.write, .write): true
            default: false
            }
        }.count
    }

    /// Whether a task of `taskClass` addressing `blocks` may join the table now (A2, without
    /// the session's own state checks). An EXCLUSIVE task needs an empty table; a READ joins
    /// READs below `readTasks`; a WRITE joins WRITEs of its batch below `writeTasks` whose
    /// ranges it does not overlap.
    func admission(for taskClass: TaskClass, blocks: Range<UInt64>?, limit: IOConcurrency)
        -> TaskAdmission
    {
        if records.isEmpty { return .grant }
        guard records.values.allSatisfy({ taskClass.isCompatible(with: $0.taskClass) }) else {
            return .wait
        }
        switch taskClass {
        case .read: return records.count < limit.readTasks ? .grant : .wait
        case .write:
            guard records.count < limit.writeTasks, let blocks,
                records.values.allSatisfy({
                    guard let other = $0.blocks else { return false }
                    return !other.overlaps(blocks)
                })
            else { return .wait }
            return .grant
        case .exclusive: return .wait
        }
    }

    mutating func insert(_ record: SessionTaskRecord) {
        precondition(records[record.tag] == nil, "task tag in use")
        records[record.tag] = record
    }

    @discardableResult
    mutating func remove(_ tag: UInt32) -> SessionTaskRecord? {
        records.removeValue(forKey: tag)
    }

    /// The task is past the command window: its PDUs are routed to `transfer` from now on.
    mutating func activate(
        _ tag: UInt32, write: WriteAccounting?, transfer: CommandTransfer? = nil
    ) {
        records[tag]?.phase = .issuing
        records[tag]?.write = write
        records[tag]?.transfer = transfer
    }

    mutating func markStamped(_ tag: UInt32, commandSequenceNumber: UInt32) {
        records[tag]?.phase = .stamped
        records[tag]?.commandSequenceNumber = commandSequenceNumber
    }

    /// The caller of a task not yet stamped was cancelled: its stamping turn withdraws it.
    mutating func noteCallerCancelled(_ tag: UInt32) {
        guard records[tag]?.isStamped == false else { return }
        records[tag]?.callerCancelled = true
    }

    mutating func beginDataOut(_ tag: UInt32, transferTag: UInt32) {
        guard records[tag]?.phase.isRoutable == true else { return }
        records[tag]?.phase = .dataOut(transferTag: transferTag)
        records[tag]?.write?.burstComplete = false
    }

    mutating func endDataOut(_ tag: UInt32) {
        guard case .dataOut = records[tag]?.phase else { return }
        records[tag]?.phase = .stamped
    }

    /// Counts Data-Out payload admitted to the transport; `final` when the frame carried F.
    mutating func noteDataOut(_ tag: UInt32, payload: Int, final: Bool) {
        records[tag]?.write?.submitted += payload
        records[tag]?.write?.burstComplete = final
    }

    /// The caller stopped reading responses for the task. Its PDUs are no longer routed to it,
    /// and its transfer and any event it did not take are released.
    mutating func finish(_ tag: UInt32) {
        records[tag]?.phase = .answered
        records[tag]?.write = nil
        records[tag]?.transfer = nil
        records[tag]?.pending = nil
    }

    /// Applies a routed PDU to the task's transfer in place: Data-In is appended to the buffer
    /// the transfer already holds, never to a copy of it.
    mutating func accept(_ pdu: PDU, for tag: UInt32, expectedStatusSequenceNumber: UInt32)
        throws -> TransferProgress
    {
        guard
            let progress = try records[tag]?.transfer?.accept(
                pdu, expectedStatusSequenceNumber: expectedStatusSequenceNumber)
        else { throw ProtocolError.invalidState }
        return progress
    }

    /// Leaves `event` in the task's slot and returns its waiting consumer to resume. Invariant:
    /// the slot holds at most one event (I16). An R2T while one is still there is a protocol
    /// error (§10.2 (iv): MaxOutstandingR2T is 1), and the slot is left as it was. A status or a
    /// failure replaces an R2T the consumer has not taken (§10.2 (iii)): no Data-Out is sent for
    /// a task the target ended; it also ends the task's routing (`ended`).
    mutating func post(_ event: TaskEvent, to tag: UInt32) throws
        -> CheckedContinuation<Void, any Error>?
    {
        guard let record = records[tag] else { throw ProtocolError.invalidState }
        if event.isR2T {
            guard record.pending == nil else {
                throw ProtocolError.malformed("outstanding R2T")
            }
        } else {
            records[tag]?.ended = true
            if case .failure(let error) = event, let status = error as? ProtocolError,
                case .scsiFailure = status
            {
                records[tag]?.statusFailure = status
            }
        }
        records[tag]?.pending = event
        records[tag]?.waiter = nil
        return record.waiter
    }

    /// The event in the task's slot, which leaves it.
    mutating func takeEvent(_ tag: UInt32) -> TaskEvent? {
        defer { records[tag]?.pending = nil }
        return records[tag]?.pending
    }

    /// Whether the task's slot holds its own status, as `route()` validated it: its GOOD status
    /// (`complete`) or its own non-GOOD status (`statusFailure`). Not an R2T, a protocol error
    /// the task's own PDU caused, or nothing.
    func holdsOwnStatus(_ tag: UInt32) -> Bool {
        guard let record = records[tag] else { return false }
        switch record.pending {
        case .complete: return true
        case .failure(let error):
            guard let status = record.statusFailure else { return false }
            return (error as? ProtocolError) == status
        case .r2t, nil: return false
        }
    }

    /// The task's own status in its slot (`holdsOwnStatus`), which leaves it. Nil, and the slot
    /// is left as it is, when it holds anything else.
    mutating func takeStatus(_ tag: UInt32) -> TaskEvent? {
        guard holdsOwnStatus(tag) else { return nil }
        return takeEvent(tag)
    }

    /// Parks the task's consumer until an event arrives or the session ends. Returns false, and
    /// stores nothing, when the task is gone or a consumer already waits.
    mutating func setWaiter(_ tag: UInt32, _ waiter: CheckedContinuation<Void, any Error>) -> Bool {
        guard let record = records[tag], record.waiter == nil else { return false }
        records[tag]?.waiter = waiter
        return true
    }

    mutating func removeWaiter(_ tag: UInt32) -> CheckedContinuation<Void, any Error>? {
        defer { records[tag]?.waiter = nil }
        return records[tag]?.waiter
    }

    /// Every waiting consumer; none waits afterwards.
    mutating func removeAllWaiters() -> [CheckedContinuation<Void, any Error>] {
        let tags = records.values.filter { $0.waiter != nil }.map(\.tag)
        return tags.compactMap { removeWaiter($0) }
    }
}

/// Callers waiting their turn, resumed in arrival order. The command window keeps one (I4).
struct WaiterQueue<Waiter> {
    private var waiters: [Waiter] = []

    var isEmpty: Bool { waiters.isEmpty }
    var count: Int { waiters.count }

    mutating func enqueue(_ waiter: Waiter) { waiters.append(waiter) }

    /// Removes the longest-waiting waiter that `matches`, if any; the others keep their order.
    mutating func remove(where matches: (Waiter) -> Bool) -> Waiter? {
        guard let index = waiters.firstIndex(where: matches) else { return nil }
        return waiters.remove(at: index)
    }

    /// Every waiter, the longest waiting first; the queue is left empty.
    mutating func removeAll() -> [Waiter] {
        defer { waiters.removeAll() }
        return waiters
    }
}
