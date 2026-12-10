import Foundation
@_spi(StorageRecovery) import ISCSICore

/// Before the command PDU is sent, withdrawal leaves the session and its CmdSN usable.
/// After that point the target may be waiting for Data-Out and the session must close.
struct WithdrawnSCSICommand: Error {
    let reason: any Error
    let afterIssue: Bool
}

public struct DiscoveredTarget: Sendable, Equatable, Identifiable {
    public let name: String
    public let addresses: [String]
    public var id: String { name }

    public init(name: String, addresses: [String] = []) {
        self.name = name
        self.addresses = addresses
    }

    /// No advertised addresses means this target uses the Discovery connection's endpoint.
    public func connectionAddresses(fallback: Portal) throws -> [TargetAddress] {
        guard addresses.count <= 16 else {
            throw ProtocolError.limitExceeded("discovery addresses")
        }
        if addresses.isEmpty { return [TargetAddress(portal: fallback)] }
        var result: [TargetAddress] = []
        for value in addresses {
            let address = try TargetAddress(value)
            guard address.portalGroupTag != nil else {
                throw ProtocolError.malformed("discovery portal group")
            }
            if let previous = result.first(where: { $0.portal.isSameEndpoint(as: address.portal) })
            {
                guard previous.portalGroupTag == address.portalGroupTag else {
                    throw ProtocolError.malformed("conflicting target portal group")
                }
            } else {
                result.append(address)
            }
        }
        return result
    }
}

/// Owns a single connection and serializes tasks across actor suspension points.
/// A protocol/transport failure closes the session. Uncertain writes are never replayed.
public actor ISCSISession {
    static let maximumDiscoveryTargets = 1024
    /// The largest receive in the full-feature phase, the transport's bound. Login reads only
    /// up to the end of each frame: bytes after the final, undigested Login Response belong to
    /// the full-feature decoder.
    static let receiveLength = 1_048_576
    /// The most Data-Out payload one send unit carries, unless one frame alone is longer.
    static let sendUnitLength = 262_144

    public enum State: Sendable, Equatable {
        case disconnected, loggingIn, ready, closing, failed, closed
    }
    private enum LogoutPhase { case inactive, waiting, responseReceived }
    public private(set) var state = State.disconnected
    public var targetPortalGroupTag: UInt16? { parameters?.targetPortalGroupTag }
    private let storageInstanceID = UUID()
    private var storageDisruptionEpoch: UInt64 = 0
    private var storageAdmittedCommands: UInt64 = 0
    private var storageCountersComplete = true
    private var storageDataAccessed = false
    private var storageInspection: StorageInspectionTicket?
    // Set before the first reservation effect; it never returns to ordinary command admission.
    private var ownedReservation: UUID?
    private var mountReservation: StorageInspectionTicket?
    private weak var reservedDisk: ReservedDiskAccess?
    private var reservedCommand: (ReservedDiskAccess, UInt64, UUID?)?
    private var reservedBaselineReady = false
    private var unresolvedCommandFences: [any StorageCommandFencePin] = []
    private var dirtyWriteFence: (any StorageCommandFencePin)?
    private let transport: any ByteTransport
    private let configuration: LoginConfiguration
    private var parameters: SessionParameters?
    private var decoder: PDUDecoder
    private var pending: [PDU] = []
    /// The SCSI tasks admitted to this session, keyed by initiator task tag. A record holds the
    /// session's slot from its admission until its call has finished; PDUs reach it only while
    /// its phase is routable.
    private var tasks = SessionTaskTable()
    /// S3a admits one task at a time, whatever `configuration.concurrency` says.
    // TODO(S3b): admit up to `configuration.concurrency`.
    private static let admissionLimit = IOConcurrency.serial
    /// A login, discovery, logout or graceful close. It excludes every SCSI task and is
    /// excluded by any (A3).
    private enum ControlExchange { case login, discovery, logout, gracefulClose }
    private var control: ControlExchange?
    /// Any exchange or task holds the session: what a single in-flight flag recorded before.
    private var exchangeInProgress: Bool { control != nil || !tasks.isEmpty }
    /// While recovery has a mutation unanswered, this login's responses are awaited without the
    /// transport's operation timeout: the login's own deadline, the recovery window, bounds them.
    private var loginAwaitsWindow = false
    /// The record of the login in progress, while recovery has a mutation unanswered. A close
    /// or reset by the target while a Login request awaits its final response is noted in it.
    private var loginExchange: LoginExchangeRecord?
    private var nextTag: UInt32 = 2
    private let clock: SessionClock
    private let commandTimeout: Duration
    /// The bound of a SCSI task's wait before its stamping turn (the command window, the send
    /// permit, a pending Text negotiation) when its caller gives no timeout of its own (I18).
    /// Invariant: it equals `commandTimeout` (30 s in the product). It is kept apart because it
    /// bounds a different interval, and it is never longer than `commandTimeout`, so the command
    /// deadline a stamping turn starts is never earlier than the bound it replaces.
    private let preIssueTimeout: Duration
    private let heartbeatInterval: Duration
    private let heartbeatTimeout: Duration
    /// The control exchange's responses (discovery, logout) reach its reader one at a time: the
    /// receiver waits until the reader takes each one, at most one is undelivered, and the first
    /// failure ends every read and hand-over for good. A control exchange excludes every SCSI
    /// task (A3), so this wait is never for a SCSI task's consumer (I14). A SCSI task's PDUs go to
    /// its own slot in `tasks` instead (`applyToTask`).
    private var controlResponse: (pdu: PDU, receiver: CheckedContinuation<Void, any Error>)?
    private var controlReader: CheckedContinuation<PDU, any Error>?
    private var controlFailure: (any Error)?
    /// Set once the session stops routing to its SCSI tasks: the first reason given. A task's
    /// own status already in its slot is taken before this is met, and before `failureReason`
    /// (A6, `takeOwnStatus`); an R2T or a protocol error in the slot is not.
    private var taskFailure: (any Error)?
    /// Replies to the target's NOP-Ins waiting for the send permit, in arrival order (§10.2 (ii),
    /// A7). `controlSender` sends them, so the receiver never waits for the permit a SCSI task
    /// may hold between its send units (I14). Invariant: at most `controlOutboxLimit` wait.
    private var controlOutbox: [PDU] = []
    /// The task sending `controlOutbox`; it clears this when it ends. Only a close that discards
    /// nothing cancels it (`stopReceiving`): a failure leaves a pending reply send to the
    /// transport reset, which ends it. A cancellation would not reach that send anyway
    /// (`shielded`).
    private var controlSender: Task<Void, Never>?
    static let controlOutboxLimit = 128
    private let sendGate = AsyncGate()
    private var receiverTask: Task<Void, Never>?
    private var maintenanceTask: Task<Void, Never>?
    /// The task tag of the control exchange (discovery, logout) awaiting responses.
    private var controlTag: UInt32?
    private var lastActivity: ContinuousClock.Instant
    /// A caller waiting its turn, with the task tag of the request it waits to send.
    private struct TagWaiter {
        let tag: UInt32
        let continuation: CheckedContinuation<Void, any Error>
    }
    /// Callers waiting for the command window to open, in arrival order (I4).
    // TODO(S3b, A4): the window check moves into the stamping turn under the send permit.
    private var windowWaiters = WaiterQueue<TagWaiter>()
    private var heartbeatWaiter: CheckedContinuation<Void, any Error>?
    private var heartbeat: (tag: UInt32, data: Data, acknowledged: Bool)?
    private var failureReason: (any Error)?
    // Inserted at transport admission. An ended session retains this evidence for recovery,
    // including when its termination observer runs before the command caller resumes.
    private var unconfirmedMutations: Set<UInt32> = []
    /// The tags of WRITE and SYNCHRONIZE CACHE commands admitted to the transport whose status
    /// has not arrived, whatever the block size. Kept like `unconfirmedMutations`: the target
    /// may still apply them after this session ends. A tag leaves when its own command
    /// takes its status (I5, `takeOwnStatus`); at one task at a time this is the flag it
    /// replaces.
    // TODO(S3a (i)): remove a tag in the route() turn that validates its own status, and
    // never in `executeCommand`'s catch; `hasUnansweredMutation` then reads the set alone.
    private var unansweredMutations: Set<UInt32> = []
    /// Read by recovery once the session has ended (and, for the native route, when it fails).
    /// A tag whose task still holds its own status in its slot, as route() validated it, counts
    /// as answered (§10.2 (xi)): the target answered it, and recovery must not need the call's
    /// own turn to learn that, since that call may still be in a send the failure is ending. A
    /// call that ends without taking that status (its caller cancelled, its deadline expired, or
    /// the session closed before it failed) releases the slot (`finish`), and its tag counts
    /// again, as before.
    var hasUnconfirmedMutation: Bool { unconfirmedMutations.contains { !tasks.holdsOwnStatus($0) } }
    var hasUnansweredMutation: Bool { unansweredMutations.contains { !tasks.holdsOwnStatus($0) } }
    private var deadlines: [UUID: ContinuousClock.Instant] = [:]
    /// The deadline of each SCSI task called without a timeout of its own, by task tag, until
    /// its stamping turn restarts it as the command deadline (I18, `startCommandDeadline`).
    private var deadlinesRestartedAtStamp: [UInt32: UUID] = [:]
    /// The deadline of each SCSI task's exchange in `deadlines`, by task tag, for as long as the
    /// exchange runs: the only deadline that still wins over the task's own routed status
    /// (`checkOwnStatus`, §10.2 (xi)).
    private var taskDeadlines: [UInt32: UUID] = [:]
    private var logoutPhase = LogoutPhase.inactive
    private var logoutSent = false
    private var terminalLogoutSignal: OwnedIOGate.Drain?
    private var closingTask: Task<Bool, Never>?
    private struct TargetLogout {
        let tag: UInt32
        /// The tags whose PDUs were routed when the target asked to log out: their late
        /// responses are acknowledged and dropped.
        let retiredTags: Set<UInt32>
        let heartbeat: (tag: UInt32, data: Data)?
        var deadline: ContinuousClock.Instant
        let overallDeadline: ContinuousClock.Instant
        let reusesLogout: Bool
        var issued: Bool
    }
    private var targetLogout: TargetLogout?
    private let targetLogoutResponses = ResponseMailbox()
    private var targetLogoutTask: Task<Bool, Never>?
    private var targetLogoutResult: Bool?
    private var targetLogoutWatchdog: Task<Void, Never>?
    private struct Negotiation {
        let id: UUID
        let tag: UInt32
        var deadline: ContinuousClock.Instant
        let overallDeadline: ContinuousClock.Instant
        var issued = false
        var awaitingResponse = false
        var lastHeader: [UInt8]?
    }
    private var negotiation: Negotiation?
    private let negotiationResponses = ResponseMailbox()
    private var negotiationTask: Task<Void, Never>?
    private var negotiationWatchdog: Task<Void, Never>?
    private var negotiationWaiters: [TagWaiter] = []
    private var retiredNegotiationTag: UInt32?
    private var retiredNegotiationHeader: [UInt8]?
    private var discoveryTextPending = false
    private var terminationHandler: (@Sendable (any Error) -> Void)?
    /// Internal for tests (§10.2 (x)): awaited before the session acts on a SCSI task's
    /// cancelled caller (`callerCancelled`), so a test can let the task's own reader end first,
    /// as the scheduler sometimes does. Nil in the product.
    private var cancellationNoticeDelay: (@Sendable () async -> Void)?
    private var targetRequestedTime2Wait: Duration?

    /// Internal observation for deterministic transport-backpressure tests; never takes a permit.
    var queuedSendCount: Int { get async { await sendGate.waitingCount } }
    /// Internal observation for tests: callers waiting for the command window to open.
    var commandWindowWaitingCount: Int { windowWaiters.count }
    /// Internal observation for tests: callers waiting for a Text negotiation to finish.
    var negotiationWaitingCount: Int { negotiationWaiters.count }
    /// Internal observation for tests: SCSI tasks whose PDUs are routed to them now.
    var routableTaskCount: Int { tasks.routableTags.count }
    /// Internal observation for tests: exchanges whose deadline is still armed. `withDeadline`
    /// disarms its own in the turn it cancels the exchange's remaining work.
    var armedDeadlineCount: Int { deadlines.count }
    var textNegotiationInProgress: Bool { negotiation != nil }
    /// Observe acknowledgement before releasing a deliberately delayed send callback.
    var expectedStatusSequenceNumber: UInt32? { parameters?.expectedStatusSequenceNumber }
    /// The first failure that ended this session. A deliberate close records none.
    var terminationReason: (any Error)? { failureReason }
    /// The session was closed before it failed: by `close()` while it was ready or retiring at
    /// the target's request (an ejection, the end of a graceful close), or by `logout()`. Only
    /// such a close ends a SCSI task's call in place of the task's own routed status (§10.2
    /// (xi)); a close of a session that had already failed, such as recovery's
    /// `closeGracefully()` of the session it replaces, does not. Invariants: only `close()` and
    /// `logout()` set `.closed`, `close()` before its first suspension, so this reads the
    /// session as it was when `close()` was called; every other end of the session, a peer's
    /// end of stream included, goes through `recordFailure` first; `recordFailure` records
    /// nothing once the state is `.closed`, and nothing clears `failureReason`, so this is
    /// decided when the session is closed and never changes afterwards.
    private var closedBeforeFailing: Bool { state == .closed && failureReason == nil }
    /// The minimum wait before a new login: the target's Time2Wait from a drop-connection
    /// event, otherwise the negotiated DefaultTime2Wait.
    var reconnectionDelay: Duration {
        targetRequestedTime2Wait ?? .seconds(parameters?.defaultTime2Wait ?? 2)
    }

    /// Internal for tests: see `cancellationNoticeDelay`.
    func delayCancellationNotices(_ delay: @escaping @Sendable () async -> Void) {
        cancellationNoticeDelay = delay
    }

    /// Called once, with the recorded reason, when this session fails. It is called at once
    /// if the session has already failed, and never for a deliberate close or logout.
    func setTerminationHandler(_ handler: @escaping @Sendable (any Error) -> Void) {
        if state == .failed, let failureReason {
            handler(failureReason)
        } else if state != .failed, state != .closed {
            terminationHandler = handler
        }
    }

    public init(
        transport: any ByteTransport, configuration: LoginConfiguration,
        commandTimeout: Duration = .seconds(30),
        heartbeatInterval: Duration = .seconds(10), heartbeatTimeout: Duration = .seconds(5)
    ) throws {
        try self.init(
            transport: transport, configuration: configuration, commandTimeout: commandTimeout,
            heartbeatInterval: heartbeatInterval, heartbeatTimeout: heartbeatTimeout,
            clock: .continuous)
    }

    init(
        transport: any ByteTransport, configuration: LoginConfiguration,
        commandTimeout: Duration = .seconds(30),
        heartbeatInterval: Duration = .seconds(10), heartbeatTimeout: Duration = .seconds(5),
        clock: SessionClock
    ) throws {
        guard commandTimeout > .zero, commandTimeout <= .seconds(300) else {
            throw ProtocolError.malformed("command timeout")
        }
        guard heartbeatInterval > .zero, heartbeatInterval <= .seconds(300),
            heartbeatTimeout > .zero, heartbeatTimeout <= .seconds(300)
        else { throw ProtocolError.malformed("heartbeat timing") }
        self.transport = transport
        self.configuration = configuration
        self.decoder = try PDUDecoder(maximumDataLength: 8192)
        self.commandTimeout = commandTimeout
        self.preIssueTimeout = commandTimeout
        self.heartbeatInterval = heartbeatInterval
        self.heartbeatTimeout = heartbeatTimeout
        self.clock = clock
        self.lastActivity = clock.now
    }

    deinit {
        receiverTask?.cancel()
        maintenanceTask?.cancel()
        controlSender?.cancel()
        targetLogoutTask?.cancel()
        targetLogoutWatchdog?.cancel()
        negotiationTask?.cancel()
        negotiationWatchdog?.cancel()
        let transport = transport
        Task { await transport.close() }
    }

    public func login() async throws {
        try await login(timeout: commandTimeout)
    }

    func login(timeout: Duration) async throws {
        guard timeout > .zero, timeout <= .seconds(300) else {
            throw ProtocolError.malformed("login timeout")
        }
        guard state == .disconnected, !exchangeInProgress else { throw ProtocolError.invalidState }
        control = .login
        state = .loggingIn
        let exchange = LoginExchangeRecord.current
        // The target may hold a reinstating login's final response until the old session's
        // tasks end (LIO holds the first one), which can take longer than a TCP operation.
        loginAwaitsWindow = exchange != nil
        loginExchange = exchange
        defer {
            control = nil
            loginAwaitsWindow = false
            loginExchange = nil
            exchange?.noteLoginEnded()
        }
        do {
            try await withDeadline(timeout: timeout) {
                var machine = LoginMachine(configuration: self.configuration)
                var request: PDU? = try machine.start()
                while let current = request {
                    // Counted before sending: the target may receive it even if this fails.
                    exchange?.noteRequest()
                    try await self.send(current, login: true)
                    let response = try await self.receive()
                    do {
                        request = try machine.accept(response)
                    } catch {
                        // A rejection or a redirection is the login's final response.
                        switch error {
                        case ProtocolError.loginRejected, ProtocolError.loginRedirect:
                            exchange?.noteFinalResponse()
                        default: break
                        }
                        throw error
                    }
                }
                exchange?.noteFinalResponse()
                try await self.finishLogin(machine)
            }
            guard state == .ready else { throw ProtocolError.connectionClosed }
            startReceiving()
        } catch {
            await fail(error)
            throw error
        }
    }

    private func finishLogin(_ machine: LoginMachine) throws {
        guard state == .loggingIn, machine.isComplete, decoder.isAtFrameBoundary, pending.isEmpty
        else {
            throw ProtocolError.malformed("bytes following final login response")
        }
        parameters = machine.parameters
        decoder = try PDUDecoder(
            maximumDataLength: configuration.receiveSegmentLength,
            digests: machine.parameters.digests)
        state = .ready
        lastActivity = clock.now
    }

    public func execute(
        _ command: SCSICommand, lun: LogicalUnit, output: Data = Data()
    ) async throws -> SCSIResult {
        try await reportingWithdrawalAsItsReason {
            try await executeCommand(command, lun: lun, output: output, inspection: nil)
        }
    }

    public var storageContinuity: SCSIStorageContinuity? {
        guard let parameters, let targetName = configuration.targetName,
            let group = parameters.targetPortalGroupTag
        else { return nil }
        return SCSIStorageContinuity(
            instanceID: storageInstanceID,
            initiatorName: configuration.initiatorName, targetName: targetName,
            initiatorSessionID: configuration.isid,
            targetSessionHandle: parameters.targetSessionHandle,
            targetPortalGroupTag: group, disruptionEpoch: storageDisruptionEpoch,
            admittedCommands: storageAdmittedCommands, hasAdmittedDataAccess: storageDataAccessed,
            countersComplete: storageCountersComplete, isReady: state == .ready)
    }

    func beginStorageInspection(lun: LogicalUnit) throws -> StorageInspectionTicket {
        guard state == .ready, let initial = storageContinuity, initial.countersComplete,
            !exchangeInProgress, storageInspection == nil, closingTask == nil,
            targetLogoutTask == nil, logoutPhase == .inactive, negotiation == nil
        else { throw ProtocolError.busy }
        let ticket = StorageInspectionTicket(id: UUID(), lun: lun, initial: initial)
        storageInspection = ticket
        return ticket
    }

    func finishStorageInspection(
        _ ticket: StorageInspectionTicket, validating expected: SCSIStorageContinuity? = nil
    ) -> Bool {
        guard storageInspection == ticket, ownedReservation == nil, mountReservation == nil else {
            return false
        }
        defer { storageInspection = nil }
        if let expected {
            guard !Task.isCancelled, let current = storageContinuity, current == expected,
                current.continues(ticket.initial), !exchangeInProgress, closingTask == nil,
                targetLogoutTask == nil, logoutPhase == .inactive
            else { return false }
        }
        return true
    }

    func executeForStorageInspection(_ command: SCSICommand, ticket: StorageInspectionTicket)
        async throws -> SCSIResult
    {
        guard command.direction != .write,
            [UInt8(0x12), 0x9E, 0x25, 0x5E].contains(command.cdb[0])
        else { throw ProtocolError.invalidState }
        return try await reportingWithdrawalAsItsReason {
            try await executeCommand(command, lun: ticket.lun, output: Data(), inspection: ticket)
        }
    }

    func beginMountReservation(lun: LogicalUnit) throws -> StorageInspectionTicket {
        let ticket = try beginStorageInspection(lun: lun)
        mountReservation = ticket
        return ticket
    }

    func executeMountCommand(
        _ command: SCSICommand, output: Data = Data(), ticket: StorageInspectionTicket
    ) async throws -> SCSIResult {
        guard [UInt8(0x28), 0x88, 0x2a, 0x8a, 0x89, 0x35, 0x91, 0x5f].contains(command.cdb[0]),
            mountReservation == ticket, let current = storageContinuity,
            current.continues(ticket.initial)
        else { throw ProtocolError.invalidState }
        let result = try await reportingWithdrawalAsItsReason {
            try await executeCommand(command, lun: ticket.lun, output: output, inspection: ticket)
        }
        guard let final = storageContinuity, final.continues(ticket.initial) else {
            throw ProtocolError.invalidState
        }
        return result
    }

    func ownUnexposedReservation(_ ticket: StorageInspectionTicket) throws {
        guard ownedReservation == nil, storageInspection == ticket, !exchangeInProgress,
            let current = storageContinuity, current.continues(ticket.initial),
            !current.hasAdmittedDataAccess, !Task.isCancelled
        else { throw ProtocolError.invalidState }
        ownedReservation = ticket.id
    }

    func validateUnexposedReservation(_ ticket: StorageInspectionTicket) throws {
        guard reservedDisk == nil, ownedReservation == ticket.id,
            storageInspection == ticket, !exchangeInProgress,
            let current = storageContinuity, current.continues(ticket.initial),
            !current.hasAdmittedDataAccess, !Task.isCancelled,
            closingTask == nil, targetLogoutTask == nil, logoutPhase == .inactive
        else { throw ProtocolError.invalidState }
    }

    func promoteReservation(_ access: ReservedDiskAccess) throws {
        try validateUnexposedReservation(access.inspection)
        try access.lease.whileHeld(for: access.origin.binding) {
            try self.validateUnexposedReservation(access.inspection)
            try access.validate(generation: 0)
            self.reservedDisk = access
        }
    }

    func validateReservedDisk(
        _ access: ReservedDiskAccess, generation: UInt64, recovery: UUID? = nil
    ) throws {
        try checkReservedDisk(access, generation: generation, recovery: recovery, idle: true)
    }

    private func checkReservedDisk(
        _ access: ReservedDiskAccess, generation: UInt64, recovery: UUID?, idle: Bool
    ) throws {
        guard reservedDisk === access, ownedReservation == access.inspection.id,
            storageInspection == access.inspection, !idle || !exchangeInProgress,
            let current = storageContinuity, current.continues(access.inspection.initial),
            current.instanceID == access.origin.binding.sessionID,
            closingTask == nil, targetLogoutTask == nil, logoutPhase == .inactive
        else { throw ProtocolError.invalidState }
        try Task.checkCancellation()
        try access.validate(generation: generation, recovery: recovery)
    }

    func executeReservedDisk(
        _ command: SCSICommand, output: Data = Data(), access: ReservedDiskAccess,
        generation: UInt64, recovery: UUID? = nil
    ) async throws -> SCSIResult {
        // Only the disk's concrete block commands enter this path; PR/control stays separate.
        guard [UInt8(0x28), 0x88, 0x2A, 0x8A, 0x35, 0x91].contains(command.cdb[0]),
            command.transferLength <= 1_048_576, reservedCommand == nil,
            reservedBaselineReady || [UInt8(0x35), 0x91].contains(command.cdb[0]),
            recovery == nil || command.direction != .write,
            unresolvedCommandFences.count < 128
        else { throw ProtocolError.invalidState }
        let fence = try access.lease.pinCommand(for: access.origin.binding)
        var completed = false
        var retainedForDirtyWrites = false
        defer {
            if !retainedForDirtyWrites {
                if completed { fence.complete() } else { unresolvedCommandFences.append(fence) }
            }
            reservedCommand = nil
        }
        try access.lease.whileHeld(for: access.origin.binding) {
            try self.validateReservedDisk(access, generation: generation, recovery: recovery)
            self.reservedCommand = (access, generation, recovery)
        }
        let result: SCSIResult
        do {
            result = try await executeCommand(
                command, lun: access.inspection.lun, output: output,
                inspection: access.inspection)
        } catch let withdrawn as NotIssued {
            // The reserved path keeps what a cancelled command did before §10.2 (vi): the session
            // fails with the cancellation, and the command's fence stays unresolved. A write
            // callback that sent earlier chunks through this path is then never resumed
            // silently; this path tracks no `WriteProgress` that could latch it instead.
            await failOperation(withdrawn.reason)
            throw withdrawn.reason
        }
        // GOOD cached WRITE is terminal but can still destage after administrative revocation.
        // One shared dirty fence covers all such writes until an actual strict GOOD barrier.
        if command.direction == .write, dirtyWriteFence == nil {
            dirtyWriteFence = fence
            retainedForDirtyWrites = true
        }
        if [UInt8(0x35), 0x91].contains(command.cdb[0]),
            result.residualCount == 0, result.data.isEmpty
        {
            dirtyWriteFence?.complete()
            dirtyWriteFence = nil
        }
        // A GOOD status route() validated establishes the individual command completion, not the
        // sends' own completions: since §10.2 (xi) `executeCommand` returns such a GOOD even when
        // this command's own send (its Command PDU, or its final Data-Out) then ended with an
        // error because the session failed or stopped routing. For a WRITE, route() accepts GOOD
        // only once all the Data-Out it accounts for (the transfer length less a reported
        // residual, which block commands do not allow) was admitted to the transport ("premature
        // write status").
        // Unknown/non-GOOD command pins remain independently retained, even after a flush.
        completed = true
        do {
            try access.lease.whileHeld(for: access.origin.binding) {
                try self.validateReservedDisk(access, generation: generation, recovery: recovery)
            }
        } catch {
            access.revoke()
            throw error
        }
        return result
    }

    func establishReservedBaseline(_ access: ReservedDiskAccess) async throws {
        guard !reservedBaselineReady else { throw ProtocolError.invalidState }
        let result: SCSIResult
        do {
            result = try await executeReservedDisk(
                .synchronizeCache10(), access: access, generation: 0)
        } catch let ProtocolError.scsiFailure(status, data) {
            guard status == 2, let sense = try? SCSISense(data: data), !sense.isDeferred,
                sense.key == 5, sense.additionalSenseCode == 0x20, sense.qualifier == 0
            else { throw ProtocolError.scsiFailure(status: status, sense: data) }
            result = try await executeReservedDisk(
                .synchronizeCache16(), access: access, generation: 0)
        }
        guard result.residualCount == 0, result.data.isEmpty else {
            throw ProtocolError.malformed("initial reservation synchronization")
        }
        try access.lease.whileHeld(for: access.origin.binding) {
            try self.validateReservedDisk(access, generation: 0)
            self.reservedBaselineReady = true
        }
    }

    /// Owns readback, barrier and the commit point; no public proof/token can call commit.
    func recoverReservedDisk(
        _ access: ReservedDiskAccess, journal: MutationEvidenceJournal,
        diagnostics: IODiagnostics.Recorder?
    ) async throws {
        let evidence = journal.snapshot
        guard reservedBaselineReady, evidence.reservedOrigin == access.origin,
            evidence.serviceGeneration == access.generation
        else { throw MutationRecoveryIssue.wrongContext }
        let plan = try MutationRecoveryPlan(
            evidence: evidence, diskID: access.origin.diskID, generation: evidence.generation,
            byteCount: evidence.byteCount, blockSize: evidence.blockSize)
        let generation = access.generation
        let attempt = UUID()
        try access.lease.whileHeld(for: access.origin.binding) {
            try self.validateReservedDisk(access, generation: generation)
            try access.beginRecovery(generation: generation, attempt: attempt)
        }
        do {
            try await access.owner.verifyDataOwnership(
                access, generation: generation, recovery: attempt)
            var checked: UInt64 = 0
            for range in plan.ranges {
                var cursor = 0
                while cursor < range.expected.count {
                    let count = min(65_536, range.expected.count - cursor)
                    let command = try SCSICommand.read(
                        lba: (range.offset + UInt64(cursor)) / UInt64(plan.blockSize),
                        blocks: UInt32(count) / plan.blockSize, blockSize: plan.blockSize)
                    let result = try await executeReservedDisk(
                        command, access: access, generation: generation, recovery: attempt)
                    guard result.residualCount == 0, result.data.count == count,
                        result.data == Data(range.expected[cursor..<(cursor + count)])
                    else { throw MutationRecoveryIssue.readMismatch }
                    checked += UInt64(count)
                    cursor += count
                }
            }
            // Do not alter the failed synchronization history and do not retry a failed barrier.
            let barrierOpcode = evidence.synchronizationAttempts.last!.opcode
            let result = try await executeReservedDisk(
                barrierOpcode == 0x35 ? .synchronizeCache10() : .synchronizeCache16(),
                access: access, generation: generation, recovery: attempt)
            guard result.residualCount == 0, result.data.isEmpty else {
                throw ProtocolError.malformed("recovery synchronization completion")
            }
            try await access.owner.verifyDataOwnership(
                access, generation: generation, recovery: attempt)
            // Same session actor, no suspension from this final check through both transitions.
            try access.lease.whileHeld(for: access.origin.binding) {
                try self.validateReservedDisk(access, generation: generation, recovery: attempt)
                try access.commit(generation: generation, attempt: attempt) {
                    try journal.commitRecovery(
                        evidence: evidence, plan: plan, checkedBytes: checked,
                        serviceGeneration: generation, barrierOpcode: barrierOpcode)
                }
                diagnostics?.finishVerifiedMutationRecovery(incidentID: plan.incidentID)
            }
            // Cancellation after commit does not report failure after service reopened.
        } catch {
            access.revoke()
            throw error
        }
    }

    func executeReservationControl(
        _ control: SCSIReservationControl, ticket: StorageInspectionTicket
    )
        async throws -> SCSIResult
    {
        try validateUnexposedReservation(ticket)
        return try await reportingWithdrawalAsItsReason {
            try await executeCommand(
                control.command, lun: ticket.lun, output: control.parameters, inspection: ticket)
        }
    }

    /// Fails this session with `CancellationError`, as a cancelled caller did before §10.2 (vi):
    /// recovery takes it as a lost connection. For a caller whose withdrawn command leaves the
    /// session unfit for further commands: a revalidation that couldn't finish
    /// (`RecoveringSession.revalidate`).
    func failWithCancellation() async {
        guard state == .ready else { return }
        await failOperation(CancellationError())
    }

    /// For callers that know nothing of `NotIssued`: a command withdrawn before its stamping
    /// turn ends with its reason, `CancellationError`, as a cancelled command always did. Only
    /// the session's survival is new (§10.2 (vi)).
    private func reportingWithdrawalAsItsReason<Value: Sendable>(
        _ body: () async throws -> Value
    ) async throws -> Value {
        do { return try await body() } catch let withdrawn as NotIssued { throw withdrawn.reason }
    }

    func executeCommand(
        _ command: SCSICommand, lun: LogicalUnit, output: Data,
        inspection: StorageInspectionTicket?,
        validateBeforeSend: (@Sendable () throws -> Void)? = nil,
        attribute: CommandTransfer.TaskAttribute = .simple, timeout: Duration? = nil,
        context: IssueContext? = nil
    ) async throws -> SCSIResult {
        guard state == .ready, configuration.targetName != nil else {
            throw state == .closing ? ProtocolError.targetEvent(1) : ProtocolError.invalidState
        }
        // `timeout` replaces the command deadline for this one exchange.
        if let timeout, timeout <= .zero { throw ProtocolError.malformed("command timeout") }
        if let active = storageInspection {
            guard inspection == active, lun == active.lun else { throw ProtocolError.busy }
        } else if inspection != nil {
            throw ProtocolError.invalidState
        }
        if command.cdb[0] == 0x5F {
            guard let inspection,
                inspection.id == ownedReservation || inspection == mountReservation
            else {
                throw ProtocolError.invalidState
            }
        }
        // Slot admission (A2): the record is inserted in this turn, so a caller in a later turn
        // finds the slot taken. At one task at a time a grant needs an empty table.
        // TODO(S3b, A2): a class or limit conflict waits, FIFO, instead of failing `busy`.
        let taskClass = TaskClass.classify(
            command: command, attribute: attribute, context: context, inspection: inspection)
        guard control == nil,
            tasks.admission(
                for: taskClass, blocks: SessionTaskRecord.blocks(of: command),
                limit: Self.admissionLimit) == .grant
        else { throw ProtocolError.busy }
        let tag = allocateTag()
        tasks.insert(
            SessionTaskRecord(tag: tag, command: command, taskClass: taskClass, context: context))
        defer { tasks.remove(tag) }
        if storageAdmittedCommands == .max {
            storageCountersComplete = false
        } else {
            storageAdmittedCommands += 1
        }
        // Positive allowlist: unknown/future commands (including SYNC) cannot establish that
        // no filesystem producer was admitted. Owned PR parameters are control data only.
        let metadata =
            [UInt8(0x12), 0x25, 0x5E].contains(command.cdb[0])
            || (command.cdb[0] == 0x9E && command.cdb[1] == 0x10)
            || ((command.cdb[0] == 0x5A || command.cdb[0] == 0x1A)
                && (command == .modeSense10() || command == .modeSense10(headerOnly: true)
                    || command == .modeSense6() || command == .modeSense6(headerOnly: true)))
        let ownedControl =
            command.cdb[0] == 0x5F && inspection?.id == ownedReservation
            && ownedReservation != nil
        if !metadata && !ownedControl { storageDataAccessed = true }
        // I18 (§10.2 (v)). Invariant: without an explicit `timeout`, the task's wait before its
        // stamping turn (command window, send permit, Text negotiation) is bounded by
        // `preIssueTimeout` from here, and its command deadline, `commandTimeout`, starts in its
        // stamping turn (`sendFrames`), so time spent waiting to be issued never shortens it.
        // Either one expiring fails the session with `timedOut`, a reconnect. An explicit
        // `timeout` (the barrier's remaining recovery window) bounds the whole call from here,
        // as before: the stamping turn never restarts it, so no call waits longer in total than
        // its caller allowed.
        do {
            return try await withDeadline(timeout: timeout, task: tag) {
                try await self.executeTask(
                    tag, command: command, lun: lun, output: output,
                    validateBeforeSend: validateBeforeSend, attribute: attribute)
            }
        } catch let withdrawn as WithdrawnSCSICommand {
            if withdrawn.afterIssue { await failOperation(withdrawn.reason) }
            throw withdrawn
        } catch is CancellationError
            where Task.isCancelled && tasks[tag]?.isStamped == false && failureReason == nil
        {
            // Cancelled before its stamping turn (§10.2 (vi), I18): its Command PDU never
            // reached the transport, so it used no CmdSN and is in neither mutation set. It is
            // withdrawn and the session stays usable. A task that is stamped, or that a failed
            // session ended first, takes the paths below, as before.
            throw NotIssued(reason: CancellationError())
        } catch let error as ProtocolError {
            if case .scsiFailure(let status, let data) = error, tasks[tag]?.statusFailure == error {
                // Its own status, as route() validated it for this tag (`statusFailure`).
                unconfirmedMutations.remove(tag)
                unansweredMutations.remove(tag)
                let sense = status == 2 ? try? SCSISense(data: data) : nil
                // Record before a probe can consume Unit Attention or retry the query.
                if status == 0x18 || (status == 2 && (sense == nil || sense?.key == 6)) {
                    noteStorageDisruption()
                }
                // The original failure may belong to a previously acknowledged write.
                // Surface it once and retire this session before admitting further I/O.
                if let sense, sense.isDeferred {
                    await failOperation(error)
                }
            } else {
                // TODO(S4, §4.2): a `scsiFailure` that is not this task's own status is another
                // task's failure relayed as the session's reason. It must arrive as
                // `SessionEnded`, leaving this task's mutation tags in the sets (I5). At one task
                // at a time there is no other task, so it cannot occur yet.
                await failOperation(error)
            }
            throw error
        } catch {
            await failOperation(error)
            throw error
        }
    }

    private func executeTask(
        _ tag: UInt32, command: SCSICommand, lun: LogicalUnit, output: Data,
        validateBeforeSend: (@Sendable () throws -> Void)?, attribute: CommandTransfer.TaskAttribute
    ) async throws -> SCSIResult {
        guard let parameters else { throw ProtocolError.invalidState }
        var transfer = try CommandTransfer(
            command: command, lun: lun, taskTag: tag, output: output,
            maximumSegmentLength: parameters.targetReceiveSegmentLength,
            maximumBurstLength: parameters.maximumBurstLength, attribute: attribute)
        try await waitForCommandWindow(for: tag)
        guard let current = self.parameters else { throw ProtocolError.invalidState }
        // The CmdSN is stamped again when the PDU is admitted to the transport (A4).
        let request = try transfer.request(
            commandSequenceNumber: current.commandSequenceNumber,
            expectedStatusSequenceNumber: current.expectedStatusSequenceNumber,
            immediateLength: 0)
        // From here until this call stops reading, route() applies the task's PDUs to its
        // transfer in the task's record and leaves R2Ts and the status in its slot (I14).
        tasks.activate(
            tag,
            write: command.direction == .write
                ? WriteAccounting(
                    length: Int(command.transferLength),
                    requiresExactTransfer: command.requiresExactTransfer) : nil,
            transfer: transfer)
        defer { tasks.finish(tag) }
        do {
            try await send(request, validateBeforeSend: validateBeforeSend)
            while true {
                // Invariant: an R2T is taken and its Data-Out begun (`beginDataOut`) in one
                // turn, so a status routed in between finds it either still in the slot, which
                // the status replaces (§10.2 (iii)), or in Data-Out, where route()'s write
                // status checks apply.
                switch try await nextEvent(for: tag) {
                case .r2t(let pdus):
                    try await sendData(pdus, for: tag, validateBeforeSend: validateBeforeSend)
                case .complete(let result):
                    unconfirmedMutations.remove(tag)
                    unansweredMutations.remove(tag)
                    return result
                case .failure(let error):
                    throw error
                }
            }
        } catch {
            // A6, §10.2 (xi): the session failed, or stopped routing, while this call was still
            // in a send (its Command PDU, or a Data-Out unit) after route() had validated the
            // task's own status. That status is the call's outcome, as when the consumer takes it
            // from its slot (`nextEvent`), however the send ended: with the error the failure
            // caused by resetting the transport, with the close of the failed session, or with
            // an error of its own. Only what `takeOwnStatus` checks still wins, and a cancelled
            // caller's call ends with the cancellation, (x) below. Invariant: the session's
            // failure is still acted on here (`failOperation`), as `executeCommand` acts on any
            // other error: when this call's own send failed, nothing else tears the session down.
            if !(error is CancellationError), tasks[tag]?.isStamped == true,
                failureReason != nil || taskFailure != nil, let status = try takeOwnStatus(tag)
            {
                switch status {
                case .complete(let result):
                    unconfirmedMutations.remove(tag)
                    unansweredMutations.remove(tag)
                    await failOperation(error)
                    return result
                case .failure(let failure):
                    // `executeCommand` removes the tag from the mutation sets for its own status.
                    await failOperation(error)
                    throw failure
                case .r2t: break  // `takeOwnStatus` never takes an R2T.
                }
            }
            // §10.2 (x). Invariant: a stamped task that ends without its own status because its
            // caller was cancelled records the session's failure in this actor turn, the one in
            // which the deferred `finish` stops routing its tag. A late status for that tag then
            // meets a failed session (a reconnect), never an unknown tag (a protocol error, which
            // would stop the disk instead).
            if error is CancellationError, tasks[tag]?.isStamped == true {
                recordFailure(CancellationError())
            }
            throw error
        }
    }

    private func sendData(
        _ pdus: [PDU], for tag: UInt32, validateBeforeSend: (@Sendable () throws -> Void)?
    ) async throws {
        tasks.beginDataOut(tag, transferTag: pdus.first?.transferTag ?? UInt32.max)
        defer { tasks.endDataOut(tag) }
        // An R2T may already have been expanded using the previous receive limit.
        // Re-slice under the send permit, after any Text exchange has committed.
        // DataSN remains contiguous across the whole R2T, even when a limit shrinks.
        // Frames are cut as one per permit would cut them: at the current limit, within each
        // PDU. Without per-frame checks (no `validateBeforeSend`, no reserved command),
        // consecutive frames go out together as one send unit: at least one frame, more while
        // the unit's payload stays within `sendUnitLength`. F is set only on the R2T's last frame.
        // Invariant: the frame carrying F is always a send unit of its own. The task's submitted
        // count and burst completion then reach their final values only when F itself is
        // admitted, so a status the target sends after reading an earlier frame still meets
        // route()'s "premature write status" and "write status during Data-Out" checks, as when
        // every frame was its own send.
        let grouped = validateBeforeSend == nil && reservedCommand == nil
        let pdus = pdus.filter { !$0.data.isEmpty }
        var sequence: UInt32 = 0
        var index = 0
        var offset = 0
        while index < pdus.count {
            try await acquireSend(for: pdus[index])
            do {
                guard let parameters else { throw ProtocolError.invalidState }
                let segmentLength = parameters.targetReceiveSegmentLength
                var frames: [PDU] = []
                var payload = 0
                repeat {
                    let pdu = pdus[index]
                    let count = min(segmentLength, pdu.data.count - offset)
                    let carriesFinal = offset + count == pdu.data.count && pdu.flags & 0x80 != 0
                    if !frames.isEmpty && (carriesFinal || payload + count > Self.sendUnitLength) {
                        break
                    }
                    var header = pdu.header
                    header[1] = offset + count == pdu.data.count ? pdu.flags : 0
                    header.put(sequence, at: 36)
                    header.put(pdu.bufferOffset + UInt32(offset), at: 40)
                    let start = pdu.data.startIndex + offset
                    frames.append(try PDU(header: header, data: pdu.data[start..<(start + count)]))
                    payload += count
                    sequence &+= 1
                    offset += count
                    if offset == pdu.data.count {
                        index += 1
                        offset = 0
                    }
                    if carriesFinal { break }
                } while grouped && index < pdus.count
                try await sendFrames(frames, login: false, validateBeforeSend: validateBeforeSend)
                await sendGate.release()
            } catch {
                await sendGate.release()
                throw error
            }
        }
    }

    public func discover() async throws -> [DiscoveredTarget] {
        guard state == .ready, configuration.targetName == nil else {
            throw state == .closing ? ProtocolError.targetEvent(1) : ProtocolError.invalidState
        }
        guard !exchangeInProgress else { throw ProtocolError.busy }
        control = .discovery
        defer { control = nil }
        do { return try await withDeadline { try await self.discoverTargets() } } catch {
            await failOperation(error)
            throw error
        }
    }

    private func discoverTargets() async throws -> [DiscoveredTarget] {
        let tag = allocateTag()
        var transferTag = UInt32.max
        var data = Data()
        var first = true
        try await waitForCommandWindow(for: tag)
        controlTag = tag
        defer { controlTag = nil }
        for _ in 0..<256 {
            guard let parameters else { throw ProtocolError.invalidState }
            var header = Array(repeating: UInt8(0), count: 48)
            header[0] = 0x44  // Immediate Text Request: CmdSN does not advance.
            header[1] = 0x80
            header.put(tag, at: 16)
            header.put(transferTag, at: 20)
            header.put(parameters.commandSequenceNumber, at: 24)
            header.put(parameters.expectedStatusSequenceNumber, at: 28)
            let text = first ? try TextParameters([.init("SendTargets", "All")]).encoded() : Data()
            try await send(PDU(header: header, data: text))
            first = false
            let response = try await receive()
            guard response.opcode == 0x24, response.taskTag == tag,
                response.flags & 0xC0 != 0xC0
            else { throw ProtocolError.malformed("discovery response") }
            guard data.count + response.data.count <= 1_048_576 else {
                throw ProtocolError.limitExceeded("discovery data")
            }
            data.append(response.data)
            if response.flags & 0x80 != 0 {
                guard response.transferTag == UInt32.max else {
                    throw ProtocolError.malformed("final discovery transfer tag")
                }
                return try parseDiscovery(data)
            }
            guard response.transferTag != UInt32.max,
                transferTag == UInt32.max || transferTag == response.transferTag
            else { throw ProtocolError.malformed("discovery transfer tag") }
            transferTag = response.transferTag
        }
        throw ProtocolError.limitExceeded("discovery exchanges")
    }

    public func logout() async throws {
        guard state == .ready else {
            throw state == .closing ? ProtocolError.targetEvent(1) : ProtocolError.invalidState
        }
        guard !exchangeInProgress else { throw ProtocolError.busy }
        try reserveLogout()
        control = .logout
        defer { control = nil }
        do {
            await stopNegotiating(ProtocolError.connectionClosed)
            try await withDeadline { try await self.logoutTask() }
            state = .closed
            await stopReceiving(ProtocolError.connectionClosed)
            if targetLogout?.reusesLogout == true { targetLogoutResult = true }
        } catch {
            await fail(error)
            throw error
        }
    }

    private func logoutTask() async throws {
        guard let parameters, logoutPhase == .waiting, let tag = controlTag else {
            throw ProtocolError.invalidState
        }
        defer { controlTag = nil }
        var header = Array(repeating: UInt8(0), count: 48)
        header[0] = 0x46
        header[1] = 0x80
        header.put(tag, at: 16)
        header.put(parameters.commandSequenceNumber, at: 24)
        header.put(parameters.expectedStatusSequenceNumber, at: 28)
        try await send(PDU(header: header))
        while true {
            let response = try await receive()
            guard response.opcode == 0x26, response.taskTag == tag, response.header[2] == 0,
                response.flags & 0x80 != 0, response.data.isEmpty
            else {
                throw ProtocolError.malformed("logout response")
            }
            return
        }
    }

    public func close() async {
        if state != .closed { noteStorageDisruption() }
        terminationHandler = nil
        state = .closed
        await stopReceiving(ProtocolError.connectionClosed)
    }

    /// Best-effort orderly shutdown, bounded to five seconds (or the shorter command limit).
    /// Busy, failed or cancelled sessions are aborted without sending another request.
    /// Concurrent callers share the exchange; close() can still interrupt it immediately.
    @discardableResult
    public func closeGracefully() async -> Bool {
        await closeGracefully(terminalSignal: nil)
    }

    func closeGracefully(terminalSignal: OwnedIOGate.Drain?) async -> Bool {
        if Task.isCancelled {
            await close()
            return false
        }
        if let signal = terminalSignal {
            guard targetLogoutTask == nil, targetLogoutResult == nil,
                transport is any SendAdmissionTransport
            else {
                await close()
                return false
            }
            if let closingTask {
                guard terminalLogoutSignal === signal else {
                    await close()
                    return false
                }
                return await closingTask.value
            }
        } else {
            if let targetLogoutTask { return await targetLogoutTask.value }
            if let closingTask { return await closingTask.value }
            if let targetLogoutResult { return targetLogoutResult }
        }
        guard !Task.isCancelled, state == .ready, !exchangeInProgress else {
            await close()
            return false
        }
        do {
            if let signal = terminalSignal {
                try signal.whileConsumed {
                    try self.reserveLogout()
                    self.terminalLogoutSignal = signal
                }
            } else {
                try reserveLogout()
            }
        } catch {
            await close()
            return false
        }
        // Reserve admission before creating a task that can suspend or run later.
        control = .gracefulClose
        let task = Task { await self.finishClosing() }
        closingTask = task
        return await task.value
    }

    private func finishClosing() async -> Bool {
        defer {
            control = nil
            closingTask = nil
            terminalLogoutSignal = nil
        }
        var completed = false
        if state == .ready || state == .closing {
            do {
                await stopNegotiating(ProtocolError.connectionClosed)
                try await withDeadline(timeout: min(commandTimeout, .seconds(5))) {
                    try await self.logoutTask()
                }
                completed = state == .ready || state == .closing
            } catch {
                // A lost Logout response cannot justify replaying I/O or leaving
                // the transport open. Disk synchronization is the caller's responsibility.
            }
        }
        await close()
        if targetLogout?.reusesLogout == true { targetLogoutResult = completed }
        return completed
    }

    private func reserveLogout() throws {
        guard state == .ready, parameters != nil, logoutPhase == .inactive, controlTag == nil,
            tasks.isEmpty
        else {
            throw ProtocolError.invalidState
        }
        noteStorageDisruption()
        logoutPhase = .waiting
        controlTag = allocateTag()
    }

    private func send(
        _ pdu: PDU, login: Bool = false, validateBeforeSend: (@Sendable () throws -> Void)? = nil
    ) async throws {
        try await acquireSend(for: pdu)
        do {
            try await sendFrame(pdu, login: login, validateBeforeSend: validateBeforeSend)
            await sendGate.release()
        } catch {
            await sendGate.release()
            throw error
        }
    }

    private func waitsForNegotiation(_ pdu: PDU) -> Bool {
        guard let negotiation else { return false }
        return [0x01, 0x05, 0x04].contains(pdu.opcode) && pdu.taskTag != negotiation.tag
    }

    private func acquireSend(for pdu: PDU) async throws {
        while true {
            try checkDeadlines()
            while waitsForNegotiation(pdu) {
                guard negotiationWaiters.count < 128 else { throw ProtocolError.busy }
                try await withCheckedThrowingContinuation {
                    (continuation: CheckedContinuation<Void, any Error>) in
                    // `callerCancelled` ends this wait for a task not yet stamped (§10.2 (vi)).
                    if tasks[pdu.taskTag]?.callerCancelled == true {
                        continuation.resume(throwing: CancellationError())
                    } else {
                        negotiationWaiters.append(
                            TagWaiter(tag: pdu.taskTag, continuation: continuation))
                    }
                }
                try Task.checkCancellation()
                try checkDeadlines()
            }
            try await sendGate.acquire()
            if !waitsForNegotiation(pdu) { return }
            // The Async notification may have arrived while this sender was queued.
            await sendGate.release()
        }
    }

    private func sendFrame(
        _ pdu: PDU, login: Bool, validateBeforeSend: (@Sendable () throws -> Void)? = nil
    ) async throws {
        try await sendFrames([pdu], login: login, validateBeforeSend: validateBeforeSend)
    }

    /// Admits `frames` to the transport as one send. More than one frame is a send unit: Data-Out
    /// PDUs of one task, in wire order, none carrying F (the final frame goes alone). Every check
    /// applies to the unit as to one frame, and its whole payload is accounted at admission.
    private func sendFrames(
        _ frames: [PDU], login: Bool, validateBeforeSend: (@Sendable () throws -> Void)? = nil
    ) async throws {
        let pdu = frames[0]
        guard
            frames.count == 1
                || frames.allSatisfy({
                    $0.opcode == 0x05 && $0.taskTag == pdu.taskTag && $0.flags & 0x80 == 0
                })
        else { throw ProtocolError.invalidState }
        try Task.checkCancellation()
        try checkDeadlines()
        if [UInt8(0x01), 0x05].contains(pdu.opcode),
            let (access, generation, recovery) = reservedCommand
        {
            try access.lease.whileHeld(for: access.origin.binding) {
                try self.checkReservedDisk(
                    access, generation: generation, recovery: recovery, idle: false)
            }
        }
        guard state == .ready || state == .closing || (login && state == .loggingIn) else {
            throw failureReason ?? ProtocolError.invalidState
        }
        if let targetLogout {
            let logout = pdu.opcode == 0x06 && pdu.taskTag == targetLogout.tag
            let pingReply =
                pdu.opcode == 0 && pdu.taskTag == UInt32.max
                && pdu.transferTag != UInt32.max
            guard logout || pingReply else { throw ProtocolError.targetEvent(1) }
        }
        if !login, logoutSent {
            // RFC 7143 §11.14 stops new requests. A reply to a target's existing
            // NOP-In is still required by §11.18 until Logout completes.
            guard pdu.opcode == 0x00 else { throw ProtocolError.invalidState }
            let targetReply = pdu.taskTag == UInt32.max && pdu.transferTag != UInt32.max
            if !targetReply || logoutPhase == .responseReceived { return }
        }
        var frame = pdu
        var bytes: Data
        if login {
            bytes = pdu.encoded()
        } else {
            guard let parameters else { throw ProtocolError.invalidState }
            bytes = Data(
                capacity: frames.reduce(0) {
                    $0 + PDU.frameLength(dataLength: $1.data.count, digests: parameters.digests)
                })
            for (index, each) in frames.enumerated() {
                var header = each.header
                header.put(parameters.expectedStatusSequenceNumber, at: 28)
                switch each.opcode {
                case 0x00, 0x04, 0x06:
                    // Immediate requests use the next CmdSN actually admitted to the transport.
                    header.put(parameters.commandSequenceNumber, at: 24)
                case 0x01:
                    // Stamped here, under the send permit, like immediate requests (A4). The
                    // CmdSN advances below, after every check that can still withdraw it.
                    header.put(parameters.commandSequenceNumber, at: 24)
                case 0x05: break  // Data-Out has no CmdSN; preserve its reserved bytes.
                default: throw ProtocolError.invalidState
                }
                let stamped = try PDU(header: header, data: each.data)
                stamped.encode(into: &bytes, digests: parameters.digests)
                if index == 0 { frame = stamped }
            }
        }
        // Encoding and waiting for the send gate also consume the exchange's budget.
        try Task.checkCancellation()
        // The stamping turn of a Command PDU: a task whose caller was cancelled before it is
        // withdrawn here, with no CmdSN used (§10.2 (vi)). From here on, in this turn, it is
        // stamped, and a cancellation of its caller fails the session (`callerCancelled`).
        if pdu.opcode == 0x01, tasks[pdu.taskTag]?.callerCancelled == true {
            throw CancellationError()
        }
        try checkDeadlines()
        do { try validateBeforeSend?() } catch {
            throw WithdrawnSCSICommand(reason: error, afterIssue: pdu.opcode == 0x05)
        }
        if pdu.opcode == 0x05 {
            let payload = frames.reduce(0) { $0 + $1.data.count }
            guard let write = tasks.routable(pdu.taskTag)?.write,
                payload <= write.length - write.submitted
            else { throw ProtocolError.invalidState }
            // Count frames admitted to the transport, not all Data-Out PDUs built for an R2T.
            // A reply may legitimately arrive before the final send completion callback.
            // Only the R2T's last frame carries F, and it is admitted alone (see `sendData`).
            tasks.noteDataOut(pdu.taskTag, payload: payload, final: pdu.flags & 0x80 != 0)
        }
        if pdu.opcode == 0x01 {
            // A queued command is not yet sent. Advance only after the final admission checks,
            // before awaiting a callback that may follow a legitimate early peer response.
            if let stamped = parameters?.commandSequenceNumber {
                tasks.markStamped(pdu.taskTag, commandSequenceNumber: stamped)
            }
            startCommandDeadline(of: pdu.taskTag)
            parameters?.commandSequenceNumber &+= 1
            if pdu.flags & 0x20 != 0 || [UInt8(0x35), 0x91].contains(pdu.header[32]) {
                unansweredMutations.insert(pdu.taskTag)
            }
            if RecoveringSession.requiresConfirmedMutation
                && (pdu.flags & 0x20 != 0 || [UInt8(0x35), 0x91].contains(pdu.header[32]))
            {
                unconfirmedMutations.insert(pdu.taskTag)
            }
        }
        if pdu.opcode == 0x06 {
            logoutSent = true
            if var requested = targetLogout, requested.tag == pdu.taskTag, !requested.issued {
                requested.issued = true
                requested.deadline = requested.overallDeadline
                targetLogout = requested
                armTargetLogoutWatchdog(requested.deadline)
            }
        }
        if pdu.opcode == 0x04 {
            if var negotiation, pdu.taskTag == negotiation.tag {
                guard !negotiation.awaitingResponse else {
                    throw ProtocolError.malformed("overlapping Text negotiation request")
                }
                negotiation.awaitingResponse = true
                negotiation.lastHeader = frame.header
                negotiation.issued = true
                negotiation.deadline = negotiation.overallDeadline
                self.negotiation = negotiation
                armNegotiationWatchdog(negotiation.deadline)
            } else {
                discoveryTextPending = true
            }
        }
        do {
            let bytes = bytes
            if pdu.opcode == 0x06, let signal = terminalLogoutSignal {
                guard let admitted = transport as? any SendAdmissionTransport else {
                    throw ProtocolError.invalidState
                }
                try await Self.shielded {
                    try await admitted.send(bytes) { submit in
                        try signal.whileConsumed { submit() }
                    }
                }
            } else if login {
                try await transport.send(bytes)
            } else {
                let transport = transport
                try await Self.shielded { try await transport.send(bytes) }
            }
        } catch {
            // Publish the failed send while this frame still owns the send gate.
            // A queued mutation must not be admitted on this failed connection.
            if state == .ready { recordFailure(error) }
            if login { noteLoginClosedByTarget(error, receiving: false) }
            throw failureReason ?? error
        }
    }

    /// Runs a transport send after login in a task of its own, so that no cancellation of the task
    /// that sends reaches it (§10.2 (xii)): neither a caller's (a stamped task's, or an exchange's)
    /// nor the session's own (`withDeadline`'s `cancelAll()`, `stopNegotiating`, and the target
    /// logout's, the probe's and the reply sender's tasks). `TCPTransport` closes its connection
    /// gracefully when an operation's task is cancelled, and a graceful close delivers what the
    /// kernel has buffered, a WRITE's Data-Out included, even when the session's reset follows it.
    /// Invariant: the send ends only when it completes, by the transport's own timeout, or by the
    /// session's `reset()` or `close()`. Each of those cancellations comes with a failure, whose
    /// `stopReceiving` resets the connection, or with a deliberate close, which closes it; or it
    /// ends a negotiation before a logout (deliberate, or asked for by the target), whose Text
    /// Request's send then completes on the healthy connection before the Logout goes out, so the
    /// logout stays graceful. A login's sends are not shielded: a failed login discards nothing,
    /// and it is closed gracefully as before.
    private static func shielded(_ send: @escaping @Sendable () async throws -> Void) async throws {
        try await Task { try await send() }.value
    }

    /// The next response of the login or of the control exchange (discovery, logout).
    private func receive() async throws -> PDU {
        try checkDeadlines()
        if state == .ready || state == .closing {
            let response = try await nextControlResponse()
            try checkDeadlines()
            return response
        }
        while pending.isEmpty {
            try Task.checkCancellation()
            guard state == .loggingIn else { throw ProtocolError.invalidState }
            let maximum = min(65_536, decoder.bytesNeeded)
            let bytes: Data
            do {
                bytes = try await transport.receive(
                    maximumLength: maximum, waitingForActivity: loginAwaitsWindow)
            } catch {
                noteLoginClosedByTarget(error, receiving: true)
                throw error
            }
            try checkDeadlines()
            guard !bytes.isEmpty else {
                noteLoginClosedByTarget(ProtocolError.connectionClosed, receiving: true)
                throw ProtocolError.connectionClosed
            }
            guard bytes.count <= maximum else {
                throw ProtocolError.malformed("transport receive length")
            }
            pending = try decoder.append(bytes)
        }
        return pending.removeFirst()
    }

    /// Notes in recovery's login record (see `LoginExchangeRecord`) that the target closed or
    /// reset the connection of a Login request awaiting its final response. `error` is what
    /// this login's own send or receive got from the transport, the end of the stream included.
    /// It counts only while this session is still logging in, with no failure, cancellation or
    /// expired deadline of its own. Every way this side gives a login up leaves one of those
    /// before the transport is closed or reset: `close()` (the connector's abort and deadline
    /// included) marks the session closed, `fail` (this login's deadline, a cancellation)
    /// marks it failed, and the transport's own timeout and cancellation end the operation with
    /// `timedOut` or `CancellationError` before they cancel the connection.
    private func noteLoginClosedByTarget(_ error: any Error, receiving: Bool) {
        guard let loginExchange, state == .loggingIn, failureReason == nil, !Task.isCancelled,
            LoginExchangeRecord.isClosedByTarget(error, receiving: receiving)
        else { return }
        let now = clock.now
        guard !deadlines.values.contains(where: { now >= $0 }) else { return }
        loginExchange.noteClosedByTarget()
    }

    private func startReceiving() {
        let transport = transport
        receiverTask = Task.detached { [weak self] in
            do {
                while let context = await self?.readContext() {
                    let bytes = try await transport.receive(
                        maximumLength: context.maximum, waitingForActivity: context.idle)
                    guard try await self?.routeReceived(bytes, maximum: context.maximum) == true
                    else { return }
                }
            } catch { await self?.fail(error) }
        }
        let clock = clock
        maintenanceTask = Task.detached { [weak self] in
            do {
                while let deadline = await self?.maintenanceDeadline() {
                    try await clock.sleep(until: deadline)
                    try await self?.probeIfIdle()
                }
            } catch { await self?.failOperation(error) }
        }
    }

    private func readContext() -> (maximum: Int, idle: Bool)? {
        guard state == .ready || state == .closing, logoutPhase != .responseReceived else {
            return nil
        }
        // A receive returns what has arrived, up to this bound: several PDUs, or part of one.
        return (Self.receiveLength, decoder.isAtFrameBoundary)
    }

    /// Decodes one receive and routes its PDUs in wire order (I14). Invariant: routing a SCSI
    /// task's PDU never suspends, so the task PDUs of one receive are routed in one actor turn,
    /// before any task's consumer can take an event; only the bounded control exceptions
    /// (a Text negotiation response, the target-requested Logout and its response, and a
    /// response for the control exchange's reader) can let other turns run in between. Returns
    /// false once the session reads no further PDU.
    private func routeReceived(_ bytes: Data, maximum: Int) async throws -> Bool {
        let pdus = try decode(bytes, maximum: maximum)
        for (index, pdu) in pdus.enumerated() {
            // Route a later PDU of the same receive only while the session would still read
            // one: never past the final Logout Response.
            if index > 0, readContext() == nil { return false }
            if try await route(pdu) { try await deliverToControl(pdu) }
        }
        return true
    }

    private func decode(_ bytes: Data, maximum: Int) throws -> [PDU] {
        do {
            try checkDeadlines()
            guard state == .ready || state == .closing else {
                throw failureReason ?? ProtocolError.connectionClosed
            }
            guard !bytes.isEmpty else { throw ProtocolError.connectionClosed }
            guard bytes.count <= maximum else {
                throw ProtocolError.malformed("transport receive length")
            }
            return try decoder.append(bytes)
        } catch {
            recordFailure(error)
            throw error
        }
    }

    /// Acknowledge all PDUs in wire order. A SCSI task's PDU is applied to the task in this turn
    /// (`applyToTask`); target pings and our ping replies are handled here even when no command
    /// is running. Returns true when the PDU is for the control exchange's reader, which the
    /// receiver then hands it to.
    private func route(_ pdu: PDU) async throws -> Bool {
        do {
            try checkDeadlines()
            guard state == .ready || state == .closing else { throw ProtocolError.connectionClosed }
            if try await handleControl(pdu) {
                try checkDeadlines()
                lastActivity = clock.now
                return false
            }
            if let current = negotiation,
                (pdu.opcode == 0x24 && pdu.taskTag == current.tag) || pdu.opcode == 0x3F
            {
                guard current.awaitingResponse else {
                    throw ProtocolError.malformed("premature Text negotiation response")
                }
                if pdu.opcode == 0x3F {
                    guard pdu.flags & 0x80 != 0, pdu.taskTag == UInt32.max,
                        let header = current.lastHeader,
                        pdu.data.count >= 48, Array(pdu.data.prefix(48)) == header,
                        [0x04, 0x0A].contains(pdu.header[2])
                    else { throw ProtocolError.malformed("Text negotiation Reject") }
                }
                try acknowledge(pdu)
                negotiation?.awaitingResponse = false
                try await negotiationResponses.put(pdu)
                return false
            }
            if pdu.opcode == 0x3F, let retiredNegotiationHeader,
                pdu.data.count >= 48, Array(pdu.data.prefix(48)) == retiredNegotiationHeader,
                logoutPhase != .inactive || state == .closing
            {
                guard pdu.flags & 0x80 != 0, pdu.taskTag == UInt32.max else {
                    throw ProtocolError.malformed("retired Text Reject")
                }
                try acknowledge(pdu)
                return false
            }
            if pdu.opcode == 0x24, pdu.taskTag == retiredNegotiationTag,
                logoutPhase != .inactive || state == .closing
            {
                try acknowledge(pdu)
                return false
            }
            guard pdu.opcode != 0x26 || logoutSent else {
                throw ProtocolError.malformed("premature logout response")
            }
            if let targetLogout, !targetLogout.reusesLogout {
                if pdu.opcode == 0x26, pdu.taskTag == targetLogout.tag {
                    try acknowledge(pdu)
                    logoutPhase = .responseReceived
                    try await targetLogoutResponses.put(pdu)
                    return false
                }
                guard targetLogout.retiredTags.contains(pdu.taskTag),
                    [0x21, 0x25, 0x31, 0x24].contains(pdu.opcode)
                else {
                    throw ProtocolError.malformed("response during requested logout")
                }
                try acknowledge(pdu)
                return false
            }
            // Invariant: no copy of the task's record outlives this block. A copy holds its
            // transfer, so `applyToTask` would then copy the received data on every Data-In.
            let routesToTask: Bool
            if let task = tasks.routable(pdu.taskTag) {
                routesToTask = true
                if pdu.opcode == 0x21, let write = task.write {
                    if pdu.header[3] == 0 {
                        let residual = pdu.flags & 0x02 == 0 ? 0 : Int(pdu.residualCount)
                        // Reject a short block write here, before handing it to a consumer that
                        // may still be suspended in Data-Out. No remaining frames may be admitted.
                        guard !write.requiresExactTransfer || residual == 0 else {
                            throw ProtocolError.malformed("short block transfer")
                        }
                        guard residual <= write.length, write.submitted == write.length - residual
                        else {
                            throw ProtocolError.malformed("premature write status")
                        }
                    } else if case .dataOut = task.phase, !write.burstComplete {
                        // An error may end a command after the last requested R2T burst,
                        // even when the target never solicited the rest of the command.
                        // Its F PDU can reach the target before our send callback returns.
                        throw ProtocolError.malformed("write status during Data-Out")
                    }
                }
            } else if pdu.taskTag == controlTag {
                routesToTask = false
            } else {
                // Neither a task that reads PDUs nor the control exchange: an unknown tag, or
                // one whose status was already routed.
                // TODO(S3a (ix)): a Reject for Data-Digest-Error fails the session as
                // `digestMismatch` (A6) instead of arriving here.
                throw ProtocolError.malformed("unsolicited task response")
            }
            try acknowledge(pdu)
            if pdu.opcode == 0x24, pdu.flags & 0x80 != 0 { discoveryTextPending = false }
            if logoutPhase == .waiting, pdu.opcode == 0x26 {
                // This is the final response on this connection. A following TCP FIN must
                // not race the consumer's validation and deadline-watchdog cleanup.
                logoutPhase = .responseReceived
            }
            lastActivity = clock.now
            guard routesToTask else { return true }
            try applyToTask(pdu)
            return false
        } catch {
            // Fail admission in this actor turn. Cleanup may suspend, but a resumed sender
            // must already see a failed state before attempting another Data-Out frame.
            recordFailure(error)
            throw error
        }
    }

    private func maintenanceDeadline() -> ContinuousClock.Instant? {
        guard state == .ready else { return nil }
        // probeIfIdle() declines while a command or a Text negotiation is pending, so check
        // again later instead of polling an idle deadline that has already passed. The
        // negotiation's own watchdog bounds it; completion restarts from lastActivity.
        let busy = exchangeInProgress || negotiation != nil
        return (busy ? clock.now : lastActivity).advanced(by: heartbeatInterval)
    }

    private func probeIfIdle() async throws {
        guard state == .ready, !exchangeInProgress, negotiation == nil,
            clock.now >= lastActivity.advanced(by: heartbeatInterval)
        else { return }
        guard let parameters, heartbeat == nil else { throw ProtocolError.invalidState }
        let tag = allocateTag()
        let data = Data((0..<16).map { _ in UInt8.random(in: .min ... .max) })
        heartbeat = (tag, data, false)
        defer { heartbeat = nil }
        var header = Array(repeating: UInt8(0), count: 48)
        header[0] = 0x40  // Immediate; a ping never consumes CmdSN or a SCSI task slot.
        header[1] = 0x80
        header.put(tag, at: 16)
        header.put(UInt32.max, at: 20)
        header.put(parameters.commandSequenceNumber, at: 24)
        header.put(parameters.expectedStatusSequenceNumber, at: 28)
        let request = try PDU(header: header, data: data)
        try await withDeadline(timeout: heartbeatTimeout) {
            try await self.send(request)
            try await self.waitForHeartbeat()
        }
    }

    private func waitForHeartbeat() async throws {
        guard state == .ready, let heartbeat else { throw ProtocolError.connectionClosed }
        if heartbeat.acknowledged { return }
        try await withCheckedThrowingContinuation { heartbeatWaiter = $0 }
    }

    private func acknowledge(_ pdu: PDU) throws {
        guard var parameters else { throw ProtocolError.invalidState }
        // R2T and Data-In without S carry StatSN without consuming it.
        let carriesStatus = pdu.opcode != 0x25 || pdu.flags & 1 != 0
        if carriesStatus {
            guard pdu.statusSequenceNumber == parameters.expectedStatusSequenceNumber else {
                throw ProtocolError.malformed("StatSN")
            }
            if pdu.opcode != 0x31 && !(pdu.opcode == 0x20 && pdu.taskTag == UInt32.max) {
                parameters.expectedStatusSequenceNumber &+= 1
            }
        }
        try parameters.updateCommandWindow(
            expected: pdu.expectedCommandSequenceNumber,
            maximum: pdu.maximumCommandSequenceNumber)
        self.parameters = parameters
        resumeCommandWindowIfOpen()
    }

    /// Waits until the window admits the next CmdSN, for the request with task tag `tag`.
    private func waitForCommandWindow(for tag: UInt32) async throws {
        while let parameters,
            !SerialNumber.isWithin(
                parameters.commandSequenceNumber, first: parameters.expectedCommandSequenceNumber,
                last: parameters.maximumCommandSequenceNumber)
        {
            try await withCheckedThrowingContinuation {
                (continuation: CheckedContinuation<Void, any Error>) in
                // `callerCancelled` ends this wait for a task not yet stamped (§10.2 (vi)).
                if tasks[tag]?.callerCancelled == true {
                    continuation.resume(throwing: CancellationError())
                } else {
                    windowWaiters.enqueue(TagWaiter(tag: tag, continuation: continuation))
                }
            }
        }
        guard state == .ready else { throw ProtocolError.connectionClosed }
    }

    private func resumeCommandWindowIfOpen() {
        guard let parameters,
            SerialNumber.isWithin(
                parameters.commandSequenceNumber, first: parameters.expectedCommandSequenceNumber,
                last: parameters.maximumCommandSequenceNumber)
        else { return }
        // Each waiter checks the window again when it runs, in arrival order.
        for waiter in windowWaiters.removeAll() { waiter.continuation.resume() }
    }

    /// Applies a routed PDU of a SCSI task in this routing turn (I14): Data-In goes into the
    /// task's transfer; an R2T, the task's status, or a protocol error its own PDU caused goes
    /// into the task's slot (`SessionTaskTable.post`), and its waiting consumer is resumed to
    /// take it. Nothing here waits for the consumer. A protocol error is rethrown and fails the
    /// session; a non-GOOD status is the task's own outcome and leaves the session as it is.
    private func applyToTask(_ pdu: PDU) throws {
        let tag = pdu.taskTag
        do {
            guard let parameters else { throw ProtocolError.invalidState }
            let event: TaskEvent
            do {
                switch try tasks.accept(
                    pdu, for: tag,
                    expectedStatusSequenceNumber: parameters.expectedStatusSequenceNumber)
                {
                case .waiting: return
                case .send(let pdus): event = .r2t(pdus)
                case .complete(let result): event = .complete(result)
                }
            } catch let error as ProtocolError {
                guard case .scsiFailure = error else { throw error }
                event = .failure(error)
            }
            try tasks.post(event, to: tag)?.resume()
        } catch {
            // The task's own PDU caused it: the task gets the error itself, in place of
            // anything it has not taken.
            try? tasks.post(.failure(error), to: tag)?.resume()
            throw error
        }
    }

    /// The next event `route()` left in task `tag`'s slot. A routed status wins over a later
    /// failure of the session and over the close of the failed session (A6, §10.2 (xi)): the
    /// task's own status there is taken before `failureReason` or `taskFailure` is met
    /// (`takeOwnStatus`). An R2T or a protocol error its own PDU caused is not, nor is a
    /// cancelled caller's status: for them `checkDeadlines` still applies on both sides of the
    /// wait, as it did around a response read. Cancellation ends the wait; a session that stops
    /// routing (`endTaskEvents`) wakes it.
    private func nextEvent(for tag: UInt32) async throws -> TaskEvent {
        if let status = try takeOwnStatus(tag) { return status }
        try checkDeadlines()
        try Task.checkCancellation()
        while true {
            if let status = try takeOwnStatus(tag) { return status }
            if let event = tasks.takeEvent(tag) {
                try checkDeadlines()
                return event
            }
            if let taskFailure { throw taskFailure }
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation {
                    (continuation: CheckedContinuation<Void, any Error>) in
                    if Task.isCancelled {
                        continuation.resume(throwing: CancellationError())
                    } else if !tasks.setWaiter(tag, continuation) {
                        continuation.resume(throwing: ProtocolError.invalidState)
                    }
                }
            } onCancel: {
                Task { await self.cancelEventWait(tag) }
            }
        }
    }

    /// Task `tag`'s own status from its slot (`SessionTaskTable.takeStatus`), for a caller that
    /// is not cancelled (A6, §10.2 (xi)). Invariant: route() routes nothing once the session has
    /// failed (its `checkDeadlines`), so a status in a slot was validated before any failure
    /// recorded beside it, and neither that failure nor the close of the failed session replaces
    /// it; only `checkOwnStatus` does. A cancelled caller's call ends as before (§10.2 (x)): its
    /// status is not taken ahead of the session's failure. Invariant: the status leaves the slot
    /// only after every check that can throw has passed, so a check never drops a status it does
    /// not replace; when one throws, the status stays for `finish` to release.
    private func takeOwnStatus(_ tag: UInt32) throws -> TaskEvent? {
        guard !Task.isCancelled, tasks.holdsOwnStatus(tag) else { return nil }
        try checkDeadlines(ownStatusOf: tag)
        guard let status = tasks.takeStatus(tag) else { return nil }
        // The mutation is answered from the turn its call takes its status (I5): a CHECK
        // CONDITION no longer waits for the hops that carry it to `executeCommand`, which
        // removes the tag again, so recovery reading the sets meanwhile sends no barrier for it.
        unconfirmedMutations.remove(tag)
        unansweredMutations.remove(tag)
        return status
    }

    /// Whether `error`, ending SCSI task `tag`'s call, is the task's own non-GOOD status as
    /// route() validated it (`statusFailure`), not a failure of the session relayed to it.
    private func isOwnStatus(_ error: any Error, of tag: UInt32?) -> Bool {
        guard let tag, let status = tasks[tag]?.statusFailure else { return false }
        return (error as? ProtocolError) == status
    }

    private func cancelEventWait(_ tag: UInt32) {
        tasks.removeWaiter(tag)?.resume(throwing: CancellationError())
    }

    /// The session stops routing to its SCSI tasks: every waiting consumer is woken, takes an
    /// event already in its slot (A6), or else ends with the first error given, now and later.
    private func endTaskEvents(_ error: any Error) {
        if taskFailure == nil { taskFailure = error }
        for waiter in tasks.removeAllWaiters() { waiter.resume() }
    }

    /// Hands a routed response to the control exchange's reader and returns once the reader
    /// has taken it.
    private func deliverToControl(_ pdu: PDU) async throws {
        try Task.checkCancellation()
        if let controlFailure { throw controlFailure }
        guard controlResponse == nil else { throw ProtocolError.busy }
        if let reader = controlReader {
            controlReader = nil
            reader.resume(returning: pdu)
            return
        }
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                controlResponse = (pdu, continuation)
            }
        } onCancel: {
            Task { await self.closeControlResponses(CancellationError()) }
        }
    }

    /// The next response routed to the control exchange, or one left for an earlier one.
    private func nextControlResponse() async throws -> PDU {
        try Task.checkCancellation()
        if let controlFailure { throw controlFailure }
        guard controlReader == nil else { throw ProtocolError.busy }
        if let response = controlResponse {
            controlResponse = nil
            response.receiver.resume()
            return response.pdu
        }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { controlReader = $0 }
        } onCancel: {
            Task { await self.closeControlResponses(CancellationError()) }
        }
    }

    /// Ends every control read and hand-over, now and later, with the first error given.
    private func closeControlResponses(_ error: any Error) {
        guard controlFailure == nil else { return }
        controlFailure = error
        let response = controlResponse
        let reader = controlReader
        controlResponse = nil
        controlReader = nil
        reader?.resume(throwing: error)
        response?.receiver.resume(throwing: error)
    }

    /// Queues the reply to a target's NOP-In (§10.2 (ii), A7). The reply waits for the send
    /// permit in `controlSender`'s task, as its own waiter at the permit, never in a routing
    /// turn; replies keep their order. A target that leaves more than `controlOutboxLimit`
    /// replies waiting fails the session.
    private func queueControlReply(_ reply: PDU) throws {
        guard controlOutbox.count < Self.controlOutboxLimit else {
            throw ProtocolError.limitExceeded("NOP-Out replies")
        }
        controlOutbox.append(reply)
        guard controlSender == nil else { return }
        controlSender = Task { [weak self] in await self?.sendControlReplies() }
    }

    /// Sends the queued replies one by one through the send permit. A failed send fails the
    /// session, as it did when the routing turn sent the reply itself.
    private func sendControlReplies() async {
        while !controlOutbox.isEmpty {
            let reply = controlOutbox.removeFirst()
            do {
                try await send(reply)
            } catch {
                controlOutbox.removeAll()
                controlSender = nil
                // A send ended after this task was cancelled (`stopReceiving` of a closing
                // session cancels it, and that close ends the send, which the cancellation itself
                // does not reach: `shielded`) leaves the teardown to that close. A send that
                // failed on its own, or that a failure's reset ended (`stopReceiving` does not
                // cancel this task then), fails the session: the first failure stays recorded, a
                // closed session is left as it is (`fail`), and a repeated teardown only repeats
                // the reset and the wake-ups, as the receiver's ended read does.
                if !Task.isCancelled { await fail(error) }
                return
            }
        }
        controlSender = nil
    }

    private func handleControl(_ pdu: PDU) async throws -> Bool {
        if pdu.opcode == 0x32 {
            let message = try AsynchronousMessage(pdu)
            try acknowledge(pdu)
            switch message.event {
            case 1:
                try await requestTargetLogout(after: .seconds(message.parameter3))
            case 2 where message.parameter1 != 0: break
            case 2, 3:
                // Parameter2 is the Time2Wait before reconnecting (RFC 7143 §11.9.1).
                targetRequestedTime2Wait = .seconds(message.parameter2)
                throw ProtocolError.targetEvent(message.event)
            case 0: throw ProtocolError.targetEvent(message.event)
            case 248...255: break
            case 4:
                if !logoutSent, targetLogout != nil || logoutPhase == .waiting {
                    // A queued Logout satisfies the request only once admitted. Honor
                    // Parameter3 even when its send is behind an earlier callback.
                    try await requestTargetLogout(after: .seconds(message.parameter3))
                } else {
                    try requestNegotiation(after: .seconds(message.parameter3))
                }
            default: throw ProtocolError.unsupported("asynchronous event")
            }
            return true
        }
        guard pdu.opcode == 0x20 else { return false }
        guard pdu.flags & 0x80 != 0 else {
            throw ProtocolError.malformed("NOP-In flags")
        }
        if pdu.taskTag != UInt32.max {
            if let retired = targetLogout?.heartbeat,
                pdu.taskTag == retired.tag, pdu.transferTag == UInt32.max,
                pdu.data == retired.data
            {
                try acknowledge(pdu)
                if heartbeat?.tag == retired.tag {
                    heartbeat?.acknowledged = true
                    let waiter = heartbeatWaiter
                    heartbeatWaiter = nil
                    waiter?.resume()
                }
                return true
            }
            guard let heartbeat, !heartbeat.acknowledged, pdu.taskTag == heartbeat.tag,
                pdu.transferTag == UInt32.max, pdu.data == heartbeat.data
            else { throw ProtocolError.malformed("NOP-In echo") }
            try acknowledge(pdu)
            self.heartbeat?.acknowledged = true
            let waiter = heartbeatWaiter
            heartbeatWaiter = nil
            waiter?.resume()
            return true
        }
        guard pdu.data.isEmpty else { throw ProtocolError.malformed("unsolicited NOP-In data") }
        try acknowledge(pdu)
        guard let parameters else { throw ProtocolError.invalidState }
        if pdu.transferTag != UInt32.max {
            var header = Array(repeating: UInt8(0), count: 48)
            header[0] = 0x40
            header[1] = 0x80
            header.replaceSubrange(8..<16, with: pdu.header[8..<16])
            header.put(UInt32.max, at: 16)
            header.put(pdu.transferTag, at: 20)
            header.put(parameters.commandSequenceNumber, at: 24)
            header.put(parameters.expectedStatusSequenceNumber, at: 28)
            // §10.2 (ii): the reply waits for the send permit in the control outbox, not in this
            // turn; CmdSN and ExpStatSN are stamped again when it is admitted.
            try queueControlReply(PDU(header: header, data: pdu.data))
        }
        return true
    }

    private func allocateTag() -> UInt32 {
        while true {
            let tag = nextTag
            nextTag &+= 1
            if nextTag == UInt32.max { nextTag = 2 }
            if tag != controlTag, !tasks.contains(tag),
                targetLogout?.retiredTags.contains(tag) != true, tag != heartbeat?.tag,
                tag != negotiation?.tag
            {
                return tag
            }
        }
    }

    private func recordFailure(_ error: any Error) {
        if state != .closed {
            noteStorageDisruption()
            state = .failed
            if failureReason == nil { failureReason = error }
            if let handler = terminationHandler, let failureReason {
                terminationHandler = nil
                handler(failureReason)
            }
        }
    }

    private func noteStorageDisruption() {
        if storageDisruptionEpoch == .max {
            storageCountersComplete = false
        } else {
            storageDisruptionEpoch += 1
        }
    }

    private func failOperation(_ error: any Error) async {
        // The target's Logout owns shutdown now. Failing the retiring command must not
        // cancel that independent exchange before its Logout Response arrives.
        guard state != .closing else { return }
        await fail(error)
    }

    private func fail(_ error: any Error = ProtocolError.connectionClosed) async {
        // close() and logout() mark the session closed and then stop receiving themselves.
        // The background tasks that stop ends (the cancelled heartbeat wait, a receive the
        // close interrupted) must not repeat that teardown once the session reported closed.
        guard state != .closed else { return }
        recordFailure(error)
        await stopReceiving(failureReason ?? error)
    }

    private func stopReceiving(_ error: any Error) async {
        // A session that failed after logging in is given up, not closed: reset its connection
        // so bytes still queued for the target, such as a WRITE's Data-Out, are discarded
        // rather than delivered after a later session's commands. This comes first, before
        // the reader's cancellation can close the connection gracefully. A failure recorded
        // after a completed Logout closes it as before.
        // TODO(S3a (viii)): also when `unansweredMutations` is non-empty, `close()` included (I19).
        let discards = failureReason != nil && parameters != nil && logoutPhase != .responseReceived
        // Queued NOP-Out replies are dropped first, so nothing new is sent.
        controlOutbox.removeAll()
        if discards {
            // Invariant: on a failure the reply sender is never cancelled, before or after the
            // reset. No cancellation reaches a send after login (`shielded`, §10.2 (xii)), since
            // cancelling a task suspended in `TCPTransport.send` closed the connection gracefully
            // (`operation`'s cancellation handler calls `cancel()`), and once reset
            // `TCPTransport` issues no graceful `cancel()` (`ConnectionEnd`). The reset ends a reply
            // send still pending, with an error that fails the session again
            // (`sendControlReplies`), which records nothing new; a sender still waiting for the
            // permit meets the failure once it holds it. Either way the sender ends by itself and
            // clears `controlSender`.
            await transport.reset()
        } else {
            // A deliberate close, or the end after a completed Logout, closes gracefully anyway.
            controlSender?.cancel()
            controlSender = nil
        }
        let windows = windowWaiters.removeAll()
        let heartbeat = heartbeatWaiter
        heartbeatWaiter = nil
        for window in windows { window.continuation.resume(throwing: error) }
        heartbeat?.resume(throwing: error)
        closeControlResponses(error)
        endTaskEvents(error)
        await targetLogoutResponses.close(error)
        await stopNegotiating(error)
        targetLogoutWatchdog?.cancel()
        targetLogoutTask?.cancel()
        receiverTask?.cancel()
        maintenanceTask?.cancel()
        if !discards { await transport.close() }
        // Exchanges still draining cancel their own deadline waits; then the timer stops.
        clock.releaseWhenIdle()
    }

    /// Admission must not depend on a watchdog being scheduled before a transport callback.
    /// Commands and an outstanding idle probe have independent, overlapping deadlines.
    /// `ownStatusOf`: the caller holds, or is about to take, SCSI task `tag`'s own status, which
    /// route() validated before any failure recorded since; only `checkOwnStatus` applies then.
    private func checkDeadlines(
        including deadline: ContinuousClock.Instant? = nil, ownStatusOf tag: UInt32? = nil
    ) throws {
        if let tag { return try checkOwnStatus(of: tag, including: deadline) }
        if let failureReason { throw failureReason }
        guard state != .closed else { throw ProtocolError.connectionClosed }
        let now = clock.now
        if deadline.map({ now >= $0 }) == true || deadlines.values.contains(where: { now >= $0 })
            || targetLogout.map({ now >= $0.deadline }) == true
            || negotiation.map({ now >= $0.deadline }) == true
        {
            recordFailure(ProtocolError.timedOut)
            throw ProtocolError.timedOut
        }
    }

    /// What still replaces SCSI task `tag`'s own status, which route() validated before any
    /// failure recorded since (§10.2 (xi)): a close of the session before it failed
    /// (`closedBeforeFailing`), and the expiry of the command's own deadline (`deadline`, the one
    /// in force when its exchange ended, or its exchange's entry in `deadlines`). The caller's
    /// cancellation, which also does, is checked by the callers (`takeOwnStatus`,
    /// `withDeadline`). A failure of the session recorded after the status does not, nor does
    /// the close of the failed session (recovery's teardown, or `fail` itself), nor does any
    /// other deadline: a Text negotiation's, a requested logout's or another exchange's in
    /// `deadlines` (at limit 1, an idle probe's), whose expiry only fails the session.
    private func checkOwnStatus(of tag: UInt32, including deadline: ContinuousClock.Instant? = nil)
        throws
    {
        guard !closedBeforeFailing else { throw ProtocolError.connectionClosed }
        let now = clock.now
        let own = taskDeadlines[tag].flatMap { deadlines[$0] }
        if deadline.map({ now >= $0 }) == true || own.map({ now >= $0 }) == true {
            recordFailure(ProtocolError.timedOut)
            throw ProtocolError.timedOut
        }
    }

    private func requestNegotiation(after grace: Duration) throws {
        // An existing Text Request or Logout already satisfies RFC 7143 §11.9.1.
        guard state == .ready, logoutPhase == .inactive, !discoveryTextPending else { return }
        let now = clock.now
        let overall = now.advanced(by: commandTimeout)
        let issueBy = now.advanced(by: grace == .zero ? commandTimeout : min(grace, commandTimeout))
        if var current = negotiation {
            if !current.issued, issueBy < current.deadline {
                current.deadline = issueBy
                negotiation = current
                armNegotiationWatchdog(issueBy)
            }
            return
        }
        let current = Negotiation(
            id: UUID(), tag: allocateTag(), deadline: issueBy, overallDeadline: overall)
        negotiation = current
        armNegotiationWatchdog(issueBy)
        negotiationTask = Task { await self.finishNegotiation(current) }
    }

    private func armNegotiationWatchdog(_ deadline: ContinuousClock.Instant) {
        negotiationWatchdog?.cancel()
        let clock = clock
        negotiationWatchdog = Task { [weak self] in
            do {
                try await clock.sleep(until: deadline)
                try Task.checkCancellation()
                await self?.negotiationExpired(deadline)
            } catch {
                if !Task.isCancelled { await self?.fail(error) }
            }
        }
    }

    private func negotiationExpired(_ deadline: ContinuousClock.Instant) async {
        guard negotiation?.deadline == deadline else { return }
        if clock.now < deadline {
            armNegotiationWatchdog(deadline)
        } else {
            await fail(ProtocolError.timedOut)
        }
    }

    private func finishNegotiation(_ context: Negotiation) async {
        do {
            guard let parameters else { throw ProtocolError.invalidState }
            var machine = try FullFeatureNegotiation(
                taskTag: context.tag, maximumSegmentLength: parameters.targetReceiveSegmentLength)
            var request: PDU? = try machine.start()
            while let frame = request {
                try await send(frame)
                let response = try await negotiationResponses.next()
                try Task.checkCancellation()
                try checkDeadlines()
                guard negotiation?.id == context.id, state == .ready else {
                    throw ProtocolError.connectionClosed
                }
                request = try response.opcode == 0x3F ? machine.reset() : machine.accept(response)
            }
            guard machine.isComplete, negotiation?.id == context.id, state == .ready else {
                throw ProtocolError.invalidState
            }
            // Preserve StatSN, CmdSN, the command window and digests updated by the reader.
            if let length = machine.changes.targetReceiveSegmentLength {
                self.parameters?.targetReceiveSegmentLength = length
            }
            if let alias = machine.changes.targetAlias { self.parameters?.targetAlias = alias }
            negotiation = nil
            negotiationTask = nil
            negotiationWatchdog?.cancel()
            negotiationWatchdog = nil
            lastActivity = clock.now
            let waiters = negotiationWaiters
            negotiationWaiters.removeAll()
            for waiter in waiters { waiter.continuation.resume() }
        } catch {
            // A user/target Logout may supersede Text. Its own deadline and response
            // processing now own the connection; this cancelled worker must not abort it.
            if negotiation?.id == context.id { await failOperation(error) }
        }
    }

    private func stopNegotiating(_ error: any Error) async {
        if let negotiation {
            retiredNegotiationTag = negotiation.tag
            retiredNegotiationHeader = negotiation.lastHeader
        }
        negotiation = nil
        negotiationTask?.cancel()
        negotiationTask = nil
        negotiationWatchdog?.cancel()
        negotiationWatchdog = nil
        let waiters = negotiationWaiters
        negotiationWaiters.removeAll()
        for waiter in waiters { waiter.continuation.resume(throwing: error) }
        await negotiationResponses.close(error)
    }

    private func requestTargetLogout(after grace: Duration) async throws {
        // Parameter3 limits issuing the request, not receiving its response. Zero asks
        // for immediate issuance; no work is drained before attempting the Logout.
        let limit = min(commandTimeout, .seconds(5))
        let received = clock.now
        let overallDeadline = received.advanced(by: limit)
        let deadline = received.advanced(
            by: grace == .zero || logoutSent ? limit : min(grace, limit))
        if var existing = targetLogout {
            if !existing.issued, deadline < existing.deadline {
                existing.deadline = deadline
                targetLogout = existing
                armTargetLogoutWatchdog(deadline)
            }
            return
        }
        let reuse = logoutPhase == .waiting
        let tag: UInt32
        if reuse {
            guard let controlTag else { throw ProtocolError.invalidState }
            tag = controlTag
        } else {
            tag = allocateTag()
        }
        // The exchange that was reading responses: a SCSI task past the window, or discovery.
        var retired = tasks.routableTags
        if let controlTag { retired.insert(controlTag) }
        targetLogout = TargetLogout(
            tag: tag, retiredTags: retired,
            heartbeat: heartbeat.map { ($0.tag, $0.data) },
            deadline: min(deadline, overallDeadline),
            overallDeadline: overallDeadline, reusesLogout: reuse,
            issued: logoutSent)
        state = .closing
        armTargetLogoutWatchdog(min(deadline, overallDeadline))
        if reuse {
            await stopNegotiating(ProtocolError.targetEvent(1))
            return
        }
        targetLogoutTask = Task { await self.finishTargetLogout(tag: tag) }
        let windows = windowWaiters.removeAll()
        let ping = heartbeatWaiter
        heartbeatWaiter = nil
        for window in windows { window.continuation.resume(throwing: ProtocolError.targetEvent(1)) }
        ping?.resume(throwing: ProtocolError.targetEvent(1))
        await stopNegotiating(ProtocolError.targetEvent(1))
        closeControlResponses(ProtocolError.targetEvent(1))
        endTaskEvents(ProtocolError.targetEvent(1))
    }

    private func armTargetLogoutWatchdog(_ deadline: ContinuousClock.Instant) {
        targetLogoutWatchdog?.cancel()
        let clock = clock
        targetLogoutWatchdog = Task { [weak self] in
            do {
                try await clock.sleep(until: deadline)
                try Task.checkCancellation()
                await self?.targetLogoutExpired(deadline)
            } catch {
                if !Task.isCancelled { await self?.fail(error) }
            }
        }
    }

    private func targetLogoutExpired(_ deadline: ContinuousClock.Instant) async {
        guard targetLogout?.deadline == deadline, state == .closing else { return }
        if clock.now < deadline {
            armTargetLogoutWatchdog(deadline)
        } else {
            await fail(ProtocolError.timedOut)
        }
    }

    private func finishTargetLogout(tag: UInt32) async -> Bool {
        var completed = false
        defer {
            targetLogoutResult = completed
            targetLogoutTask = nil
        }
        do {
            var header = [UInt8](repeating: 0, count: 48)
            header[0] = 0x46
            header[1] = 0x80
            header.put(tag, at: 16)
            try await send(PDU(header: header))
            let reply = try await targetLogoutResponses.next()
            try checkDeadlines()
            guard reply.opcode == 0x26, reply.taskTag == tag, reply.header[2] == 0,
                reply.flags & 0x80 != 0, reply.data.isEmpty
            else {
                throw ProtocolError.malformed("logout response")
            }
            await fail(ProtocolError.targetEvent(1))
            completed = true
            return true
        } catch {
            await fail(error)
            return false
        }
    }

    /// The caller of SCSI task `tag` was cancelled (§10.2 (vi), I18). Invariant: this turn and
    /// the task's stamping turn (`sendFrames`) decide, whichever runs first. A task not yet
    /// stamped is marked, its wait for the command window or a Text negotiation ends at once,
    /// and its stamping turn refuses it: it is withdrawn (`NotIssued`) with no CmdSN used, and
    /// the session stays usable. A stamped task can't be withdrawn: the session fails, as
    /// before. Once the task has left the table, its call decides alone.
    private func callerCancelled(_ tag: UInt32) async {
        if let cancellationNoticeDelay { await cancellationNoticeDelay() }
        guard let task = tasks[tag] else { return }
        guard !task.isStamped else {
            await fail(CancellationError())
            return
        }
        tasks.noteCallerCancelled(tag)
        windowWaiters.remove { $0.tag == tag }?.continuation.resume(throwing: CancellationError())
        if let index = negotiationWaiters.firstIndex(where: { $0.tag == tag }) {
            negotiationWaiters.remove(at: index).continuation.resume(throwing: CancellationError())
        }
    }

    /// The stamping turn of SCSI task `tag` (I18): when its caller gave no timeout of its own,
    /// its deadline, until now the pre-issue bound checked earlier in this turn, becomes the
    /// command deadline, `commandTimeout` from now. Never earlier than the bound it replaces
    /// (see `preIssueTimeout`), so the exchange's watchdog, asleep until that bound, only has to
    /// sleep again when it wakes (`expireDeadline`).
    private func startCommandDeadline(of tag: UInt32) {
        guard let id = deadlinesRestartedAtStamp.removeValue(forKey: tag), deadlines[id] != nil
        else { return }
        deadlines[id] = clock.now.advanced(by: commandTimeout)
    }

    /// Fails the session and returns nil once deadline `id` has passed. Otherwise returns the
    /// deadline to wait for, which a stamping turn may have moved later (I18).
    private func expireDeadline(_ id: UUID) async throws -> ContinuousClock.Instant? {
        try Task.checkCancellation()
        // A completed exchange removes its token before cancelling/draining its watchdog.
        guard let deadline = deadlines[id] else { throw CancellationError() }
        guard clock.now >= deadline else { return deadline }
        await fail(ProtocolError.timedOut)
        return nil
    }

    /// Deadline covers the entire exchange, including a peer sending endless NOPs or fragments.
    /// A cancelled caller fails the session, unless `task` names the SCSI task the exchange
    /// runs: then `callerCancelled` decides. For a SCSI task without a `timeout` of its own the
    /// deadline is first the pre-issue bound, and its stamping turn restarts it as the command
    /// deadline (I18, `startCommandDeadline`); any other deadline is fixed from the call.
    private func withDeadline<Value: Sendable>(
        timeout: Duration? = nil, task: UInt32? = nil,
        _ work: @escaping @Sendable () async throws -> Value
    ) async throws -> Value {
        let restartsAtStamp = timeout == nil && task != nil
        let initial = clock.now.advanced(
            by: timeout ?? (restartsAtStamp ? preIssueTimeout : commandTimeout))
        let id = UUID()
        deadlines[id] = initial
        if restartsAtStamp, let task { deadlinesRestartedAtStamp[task] = id }
        if let task { taskDeadlines[task] = id }
        defer {
            deadlines.removeValue(forKey: id)
            if let task, deadlinesRestartedAtStamp[task] == id {
                deadlinesRestartedAtStamp.removeValue(forKey: task)
            }
            if let task, taskDeadlines[task] == id { taskDeadlines.removeValue(forKey: task) }
        }
        // The deadline in force when the exchange ended, for the last check below.
        var deadline = initial
        let result = try await withTaskCancellationHandler {
            try await withThrowingTaskGroup(of: Value.self) { group in
                group.addTask { try await work() }
                group.addTask { [clock] in
                    var wake = initial
                    while true {
                        try await clock.sleep(until: wake)
                        guard let later = try await self.expireDeadline(id) else {
                            throw ProtocolError.timedOut
                        }
                        wake = later
                    }
                }
                defer {
                    deadline = deadlines.removeValue(forKey: id) ?? deadline
                    group.cancelAll()
                }
                do {
                    guard let result = try await group.next() else {
                        throw ProtocolError.connectionClosed
                    }
                    // A SCSI task's exchange (`executeTask`) returns only its own GOOD status,
                    // which neither a failure recorded after route() validated it nor the close
                    // of the failed session replaces (A6, §10.2 (xi)).
                    try checkDeadlines(ownStatusOf: task)
                    try Task.checkCancellation()
                    return result
                } catch {
                    // Even a device error cannot keep an already expired session usable. The
                    // task's own non-GOOD status is kept over a failure recorded after it, and
                    // over the close of the failed session (A6, §10.2 (xi)).
                    try checkDeadlines(ownStatusOf: isOwnStatus(error, of: task) ? task : nil)
                    throw error
                }
            }
        } onCancel: {
            if let task {
                Task { await self.callerCancelled(task) }
            } else {
                Task { await self.fail(CancellationError()) }
            }
        }
        // Draining cancelled children can suspend; check again before publishing success.
        try checkDeadlines(including: deadline, ownStatusOf: task)
        try Task.checkCancellation()
        return result
    }

    private func parseDiscovery(_ data: Data) throws -> [DiscoveredTarget] {
        var targets: [DiscoveredTarget] = []
        var targetCount = 0
        var name: String?
        var addresses: [String] = []
        var groups: [TargetAddress] = []
        for entry in try TextParameters(data: data).entries {
            switch entry.key {
            case "TargetName":
                guard targetCount < Self.maximumDiscoveryTargets else {
                    throw ProtocolError.limitExceeded("discovery targets")
                }
                targetCount += 1
                if let name { targets.append(DiscoveredTarget(name: name, addresses: addresses)) }
                _ = try LoginConfiguration(
                    initiatorName: configuration.initiatorName, targetName: entry.value)
                name = entry.value
                addresses = []
                groups = []
            case "TargetAddress":
                guard name != nil else { throw ProtocolError.malformed("orphan target address") }
                let address = try TargetAddress(entry.value)
                guard let group = address.portalGroupTag else {
                    throw ProtocolError.malformed("discovery portal group")
                }
                if let previous = groups.first(where: {
                    $0.portal.isSameEndpoint(as: address.portal)
                }),
                    previous.portalGroupTag != group
                {
                    throw ProtocolError.malformed("conflicting target portal group")
                }
                groups.append(address)
                guard addresses.count < 16 else {
                    throw ProtocolError.limitExceeded("discovery addresses")
                }
                addresses.append(entry.value)
            default: throw ProtocolError.unsupported("discovery key \(entry.key)")
            }
        }
        if let name { targets.append(DiscoveredTarget(name: name, addresses: addresses)) }
        return targets
    }
}
