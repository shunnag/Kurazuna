import Foundation
import ISCSICore
import Synchronization

/// Persist intent before each external side effect. Recover by inspecting current resources;
/// persisted device names are intentionally absent from the journal.
public actor AttachmentCoordinator {
    private let backend: any AttachmentBackend
    private let nativeController: (any NativePublicationObserving)?
    private var nativeSessions: [UUID: any NativeAttachmentSession] = [:]
    private let journal: any AttachmentJournal
    private var records: [UUID: AttachedDisk]
    private var busyKeys: Set<String> = []
    private var preparingConnections: Set<UUID> = []
    private var restored: Bool
    private var restoring = false
    private var journalUnavailable = false
    private var inventoryVerified = false
    private var refreshing = false
    private var generation = UUID()
    private var forceEjectionCandidates: Set<UUID> = []
    private var forceEjectionRequests: [UUID: ForceEjectionRequest] = [:]
    /// When a reconnecting disk's forced release is offered; see `AttachedDisk`.
    private let now: @Sendable () -> ContinuousClock.Instant
    public private(set) var untrackedBridgeURLs: [URL] = []

    public init(
        backend: any AttachmentBackend, journal: any AttachmentJournal = MemoryAttachmentJournal(),
        nativeController: (any NativePublicationObserving)? = NativeSCSIController(),
        now: @escaping @Sendable () -> ContinuousClock.Instant = { ContinuousClock.now }
    ) throws {
        self.backend = backend
        self.journal = journal
        self.nativeController = nativeController
        self.now = now
        let entries: [AttachmentJournalEntry]
        do { entries = try journal.load() } catch { throw AttachmentError.journalUnreadable }
        guard entries.count <= 128, Set(entries.map(\.id)).count == entries.count else {
            throw ProtocolError.malformed("connection journal entries")
        }
        records = Dictionary(uniqueKeysWithValues: entries.map { ($0.id, AttachedDisk(entry: $0)) })
        restored = false
    }

    public var disks: [AttachedDisk] {
        let instant = now()
        return records.values.sorted { $0.id.uuidString < $1.id.uuidString }.map {
            var disk = $0
            disk.evaluateReconnecting(at: instant)
            return disk
        }
    }

    /// Records an observed connection state. A disk first seen reconnecting is stamped then;
    /// any other state ends that episode (see `AttachedDisk.connectionState`).
    private func observe(_ state: DiskConnectionState, on record: inout AttachedDisk) {
        record.connectionState = state
        record.evaluateReconnecting(at: now())
    }
    private var operationReady: Bool { restored && !restoring && !journalUnavailable }
    /// False while the journal must be read again, or is being restored: every operation is
    /// refused (`recoveryRequired`) until an explicit recovery.
    public var isOperationReady: Bool { operationReady }
    public var recoveryReady: Bool {
        recoveryState == .ready
    }
    public var recoveryState: AttachmentRecoveryState {
        guard operationReady, inventoryVerified, untrackedBridgeURLs.isEmpty else {
            return .needsInspection
        }
        let pending = records.values.filter(\.verificationFailed)
        guard !pending.isEmpty else { return .ready }
        guard
            pending.allSatisfy({
                $0.resourceCleanupError != nil && $0.phase == .unmountingBridge
                    && $0.attachment == nil
            }), conflictingConnections.isEmpty
        else {
            return .needsInspection
        }
        return pending.allSatisfy(\.isDetachedReservedImageWriter)
            ? .retainedImageWriteReservation : .resourceCleanupPending
    }

    /// An absent writer's reservation can outlive its mount. A verified read-only attachment
    /// may share that target/LUN while using its own mount and initiator session.
    private var conflictingConnections: [[AttachedDisk]] {
        Dictionary(grouping: records.values, by: { identity($0.descriptor) }).values.filter {
            group in
            guard group.count > 1 else { return false }
            guard group.count == 2,
                let writer = group.first(where: \.isDetachedReservedImageWriter),
                let reader = group.first(where: { $0.descriptor.readOnly }),
                !reader.verificationFailed, reader.phase == .connected, reader.attachment != nil,
                reader.retainedWriterID == writer.id,
                reader.descriptor.isid != writer.descriptor.isid
            else { return true }
            return false
        }
    }

    public func restore() async throws {
        guard !restoring, busyKeys.isEmpty else { throw ProtocolError.busy }
        restoring = true
        forceEjectionCandidates.removeAll()
        forceEjectionRequests.removeAll()
        generation = UUID()
        restored = false
        inventoryVerified = false
        for id in records.keys {
            records[id]?.resourceCleanupError = nil
            records[id]?.forcedReleaseRefused = false
        }
        defer { restoring = false }
        let entries: [AttachmentJournalEntry]
        do { entries = try journal.load() } catch {
            journalUnavailable = true
            throw AttachmentError.journalUnreadable
        }
        guard entries.count <= 128, Set(entries.map(\.id)).count == entries.count else {
            throw ProtocolError.malformed("connection journal entries")
        }
        for entry in entries {
            if var known = records[entry.id] {
                guard known.descriptor == entry.descriptor, known.bridgeURL == entry.bridgeURL,
                    known.nativeControllerIdentifier == entry.nativeControllerIdentifier,
                    known.retainedWriterID == entry.retainedWriterID
                else {
                    throw AttachmentError.ownershipUnverified
                }
                known.phase = entry.phase
                records[entry.id] = known
            } else {
                records[entry.id] = AttachedDisk(entry: entry)
            }
        }
        var firstError: (any Error)?
        for id in records.keys.sorted(by: { $0.uuidString < $1.uuidString }) {
            guard var record = records[id] else { continue }
            do {
                if record.nativeControllerIdentifier != nil {
                    if let session = nativeSessions[id],
                        try nativeController?.publicationIsAbsent(for: id) == false
                    {
                        let observed = try await inspectNative(session, record: record)
                        try checkpoint(observed)
                    } else {
                        try forgetReleasedNative(record)
                    }
                    continue
                }
                let inspection = try await backend.inspectBridge(
                    record.descriptor, at: record.bridgeURL)
                switch inspection.ownership {
                case .absent:
                    guard inspection.attachment == nil else {
                        throw AttachmentError.ownershipUnverified
                    }
                    // rmdir refuses a late mount. Recovery never forcibly unmounts a resource.
                    try await backend.discardEmptyBridge(record.descriptor, at: record.bridgeURL)
                    try remove(id)
                case .verified:
                    record.attachment = inspection.attachment
                    observe(inspection.connectionState, on: &record)
                    record.connectionRoute = verifiedRoute(
                        inspection, descriptor: record.descriptor)
                    record.verificationFailed = false
                    record.resourceCleanupError = nil
                    if inspection.attachment == nil {
                        record.phase = .unmountingBridge
                    } else if record.phase == .mountingBridge || record.phase == .attachingImage {
                        record.phase = .connected
                    }
                    try checkpoint(record)
                case .conflicting: throw AttachmentError.ownershipUnverified
                }
            } catch {
                recordFailure(id, error)
                if firstError == nil { firstError = error }
            }
        }
        // Older records may contain the same logical disk under different portal addresses.
        // Keep every mount for explicit ejection; do not silently pick one or reconnect it.
        let duplicates = conflictingConnections
        for group in duplicates {
            for record in group {
                records[record.id]?.verificationFailed = true
                records[record.id]?.resourceCleanupError = nil
            }
        }
        if !duplicates.isEmpty, firstError == nil {
            firstError = AttachmentError.duplicateConnections
        }
        do {
            untrackedBridgeURLs = try await backend.untrackedBridges(
                excluding: records.values.compactMap {
                    $0.nativeControllerIdentifier == nil ? $0.bridgeURL : nil
                })
            inventoryVerified = true
            if !untrackedBridgeURLs.isEmpty, firstError == nil {
                firstError = AttachmentError.ownershipUnverified
            }
        } catch {
            if firstError == nil { firstError = error }
        }
        restored = true
        if let firstError { throw firstError }
        journalUnavailable = false
    }

    private func isRecoveryRead(_ descriptor: ConnectionDescriptor) throws -> Bool {
        switch recoveryState {
        case .ready: return false
        case .retainedImageWriteReservation where descriptor.readOnly && descriptor.mountID == nil:
            return true
        default: throw AttachmentError.recoveryRequired
        }
    }

    private func reserve(_ descriptor: ConnectionDescriptor, id: UUID) throws -> String {
        let recoveryRead = try isRecoveryRead(descriptor)
        guard records.count + preparingConnections.count < 128 else {
            throw ProtocolError.limitExceeded("connected disks")
        }
        let key = identity(descriptor)
        guard records[id] == nil, !preparingConnections.contains(id), !busyKeys.contains(key),
            !records.values.contains(where: {
                identity($0.descriptor) == key
                    && !(recoveryRead && $0.isDetachedReservedImageWriter)
            })
        else { throw AttachmentError.alreadyConnected }
        busyKeys.insert(key)
        preparingConnections.insert(id)
        return key
    }

    private func recordIntent(
        _ request: ConnectionDescriptor, id: UUID, nativeControllerIdentifier: String? = nil,
        allowRecoveryRead: Bool = true
    ) async throws -> AttachedDisk {
        // Reserve the namespace even when this connection never mounts an FSKit bridge there.
        let bridge = try await backend.bridgeURL(for: id)
        try Task.checkCancellation()
        let recoveryRead = try isRecoveryRead(request)
        guard !recoveryRead || allowRecoveryRead else { throw AttachmentError.recoveryRequired }
        let descriptor = try request.assigningMountID(
            id, independentSession: nativeControllerIdentifier != nil || recoveryRead)
        if recoveryRead {
            // Serving even a different LUN can reinstate a session at this target. Compare
            // the actual login identifier before persisting intent or calling the backend.
            guard
                !records.values.contains(where: {
                    $0.descriptor.initiatorName == descriptor.initiatorName
                        && $0.descriptor.targetName == descriptor.targetName
                        && $0.descriptor.isid == descriptor.isid
                })
            else { throw AttachmentError.alreadyConnected }
        }
        let retainedWriter =
            recoveryRead
            ? records.values.first {
                $0.isDetachedReservedImageWriter && identity($0.descriptor) == identity(descriptor)
            }
            : nil
        let entry = try AttachmentJournalEntry(
            id: id, descriptor: descriptor, bridgeURL: bridge,
            phase: nativeControllerIdentifier == nil ? .mountingBridge : .nativePublication,
            nativeControllerIdentifier: nativeControllerIdentifier,
            retainedWriterID: retainedWriter?.id)
        var record = AttachedDisk(entry: entry)
        record.verificationFailed = false
        try checkpoint(record)
        preparingConnections.remove(id)
        return record
    }

    /// The owning operation must close its UserClient before returning. Recovery
    /// in another process can observe this UUID but cannot stop its former owner.
    public func withNativePublication<Value: Sendable>(
        for descriptor: ConnectionDescriptor,
        operation: @Sendable (ConnectionDescriptor) async throws -> Value
    ) async throws -> Value {
        guard let nativeController else { throw AttachmentError.ownershipUnverified }
        guard recoveryReady else { throw AttachmentError.recoveryRequired }
        let id = descriptor.mountID ?? UUID()
        let key = try reserve(descriptor, id: id)
        defer {
            busyKeys.remove(key)
            preparingConnections.remove(id)
        }
        guard try nativeController.publicationIsAbsent(for: id) else {
            throw AttachmentError.alreadyConnected
        }
        let record = try await recordIntent(
            descriptor, id: id, nativeControllerIdentifier: nativeController.identifier,
            allowRecoveryRead: false)
        let value: Value
        do {
            try Task.checkCancellation()
            value = try await operation(record.descriptor)
        } catch {
            // Preserve the operation's error even if the driver also needs recovery.
            try? await finishNativePublication(record)
            throw error
        }
        try await finishNativePublication(record)
        return value
    }

    private func forgetReleasedNative(_ record: AttachedDisk) throws {
        guard let nativeController, nativeController.identifier == record.nativeControllerIdentifier
        else { throw AttachmentError.ownershipUnverified }
        guard try nativeController.publicationIsAbsent(for: record.id) else {
            throw AttachmentError.recoveryRequired
        }
        try remove(record.id)
        nativeSessions[record.id] = nil
    }

    /// Retain the owner while the UI is idle. Only a verified release removes its intent.
    public func connectNative(
        _ descriptor: ConnectionDescriptor,
        open: @Sendable (ConnectionDescriptor) async throws -> any NativeAttachmentSession
    ) async throws -> AttachedDisk {
        guard let nativeController else { throw AttachmentError.ownershipUnverified }
        let id = descriptor.mountID ?? UUID()
        let key = try reserve(descriptor, id: id)
        defer {
            busyKeys.remove(key)
            preparingConnections.remove(id)
        }
        guard try nativeController.publicationIsAbsent(for: id) else {
            throw AttachmentError.alreadyConnected
        }
        var record = try await recordIntent(
            descriptor, id: id, nativeControllerIdentifier: nativeController.identifier)
        let observed: AttachedDisk
        do {
            try Task.checkCancellation()
            let session = try await open(record.descriptor)
            nativeSessions[id] = session
            record.ownsNativePublication = true
            records[id] = record
            try requireAvailableJournal()
            try Task.checkCancellation()
            observed = try await inspectNative(session, record: record)
            try requireAvailableJournal()
            try checkpoint(observed)
        } catch {
            if !journalUnavailable {
                try? await Task.detached { try await self.disconnectRecord(id) }.value
            }
            throw error
        }
        // A disk can fail I/O as soon as macOS sees it. It is already published and
        // verified, so leave its release to the user even though Connect reports failure.
        guard observed.connectionState != .interrupted, observed.connectionState != .closed
        else { throw AttachmentError.connectionInterrupted }
        return observed
    }

    private func inspectNative(_ session: any NativeAttachmentSession, record: AttachedDisk)
        async throws -> AttachedDisk
    {
        let inspection = try await session.inspection()
        guard session.readOnly == record.descriptor.readOnly, inspection.ownership == .verified,
            let attachment = inspection.attachment,
            let route = inspection.connectionRoute
        else { throw AttachmentError.ownershipUnverified }
        try route.validate(for: record.descriptor)
        if let old = record.attachment, old.device != attachment.device {
            throw AttachmentError.imageIdentityChanged
        }
        var observed = record
        observed.attachment = attachment
        observe(inspection.connectionState, on: &observed)
        observed.connectionRoute = verifiedRoute(inspection, descriptor: record.descriptor)
        observed.phase = .connected
        observed.verificationFailed = false
        return observed
    }

    private func finishNativePublication(_ record: AttachedDisk) async throws {
        let deadline = ContinuousClock.now.advanced(by: .seconds(5))
        do {
            while true {
                try requireAvailableJournal()
                do {
                    try forgetReleasedNative(record)
                    return
                } catch AttachmentError.recoveryRequired where ContinuousClock.now < deadline {
                    try await Task.sleep(for: .milliseconds(100))
                }
            }
        } catch {
            recordFailure(record.id, error)
            throw error
        }
    }

    public func connect(_ descriptor: ConnectionDescriptor) async throws -> AttachedDisk {
        let id = UUID()
        let key = try reserve(descriptor, id: id)
        defer {
            busyKeys.remove(key)
            preparingConnections.remove(id)
        }
        var record = try await recordIntent(descriptor, id: id)
        let descriptor = record.descriptor
        let bridge = record.bridgeURL
        do {
            try await backend.mountBridge(descriptor, at: bridge)
            try requireAvailableJournal()
            try Task.checkCancellation()
            record.phase = .attachingImage
            try checkpoint(record)
            #if KURAZUNA_EXFAT_FILE_TEST || KURAZUNA_HFS_FILE_TEST
                if PilotGPT.presentsDirectFile(descriptor) {
                    guard let system = backend as? SystemAttachmentBackend else {
                        throw AttachmentError.ownershipUnverified
                    }
                    try await system.verifyDirectFileVolume(descriptor, at: bridge)
                    record.directFileVolumeURL = bridge
                }
            #endif
            if record.directFileVolumeURL == nil {
                record.attachment = try await backend.attachImage(descriptor, at: bridge)
            }
            try requireAvailableJournal()
            try Task.checkCancellation()
            let inspection = try await backend.inspectBridge(descriptor, at: bridge)
            try requireAvailableJournal()
            try Task.checkCancellation()
            guard inspection.ownership == .verified,
                inspection.attachment?.device == record.attachment?.device
            else { throw AttachmentError.ownershipUnverified }
            observe(inspection.connectionState, on: &record)
            record.connectionRoute = verifiedRoute(inspection, descriptor: descriptor)
            guard record.connectionState != .interrupted, record.connectionState != .closed else {
                throw AttachmentError.connectionInterrupted
            }
            record.phase = .connected
            try checkpoint(record)
            return record
        } catch {
            // If a save may have partially committed, retain the durable intent and stop I/O.
            if !journalUnavailable {
                do { try await Task.detached { try await self.disconnectRecord(id) }.value } catch {
                    // The durable record remains available for retry.
                }
            }
            throw error
        }
    }

    public func eject(_ id: UUID) async throws {
        guard operationReady else { throw AttachmentError.recoveryRequired }
        guard let record = records[id] else { throw ProtocolError.invalidState }
        let key = identity(record.descriptor)
        guard busyKeys.insert(key).inserted else { throw ProtocolError.busy }
        defer { busyKeys.remove(key) }
        forceEjectionCandidates.remove(id)
        forceEjectionRequests[id] = nil
        do {
            try await disconnectRecord(id)
        } catch {
            offerForcedRelease(id, after: error)
            throw error
        }
    }

    /// Any failed or timed-out ejection of a disk may be followed by a forced release, which
    /// still needs its own observation and the user's explicit confirmation. Cancellation
    /// isn't a failure, and once only connection information remains there's nothing to
    /// force.
    private func offerForcedRelease(_ id: UUID, after error: any Error) {
        guard records[id] != nil, !(error is CancellationError),
            !(error is MountResourceCleanupError)
        else { return }
        forceEjectionCandidates.insert(id)
    }

    public func canPrepareForceEjection(_ id: UUID) -> Bool {
        guard operationReady, var record = records[id],
            record.nativeControllerIdentifier == nil
                || nativeSessions[id] is any NativeForceEjectingSession,
            record.resourceCleanupError == nil,
            !record.forcedReleaseRefused
        else { return false }
        record.evaluateReconnecting(at: now())
        return forceEjectionCandidates.contains(id) || record.offersForcedRelease
    }

    /// A forced release that no longer applies: the disk was observed connected again. Its
    /// refusal leaves the disk as observed, connected and usable, never unverified.
    private struct ConnectedAgain: Error {}

    public func cancelForceEjection(_ request: ForceEjectionRequest) {
        if forceEjectionRequests[request.diskID] == request {
            forceEjectionRequests[request.diskID] = nil
        }
    }

    /// Observe the exact resources for a user confirmation. This never ejects anything.
    public func prepareForceEjection(_ id: UUID) async throws -> ForceEjectionRequest {
        guard canPrepareForceEjection(id), let record = records[id] else {
            throw AttachmentError.recoveryRequired
        }
        let key = identity(record.descriptor)
        guard busyKeys.insert(key).inserted else { throw ProtocolError.busy }
        defer { busyKeys.remove(key) }
        do {
            let inspection = try await forcedReleaseInspection(record)
            // Without a failed normal eject, only a disk observed not to be connected qualifies,
            // including one still reconnecting; a stale or failed earlier observation never
            // makes a healthy disk eligible. A disk that reconnects before the release is
            // refused it (see `forceEject`).
            guard forceEjectionCandidates.contains(id) || inspection.connectionState != .connected
            else {
                // Connected again since the offer, for example a server back before the click.
                throw ConnectedAgain()
            }
            let release: ForcedReleaseIdentity
            if let identifier = record.nativeControllerIdentifier {
                guard let session = nativeSessions[id] as? any NativeForceEjectingSession else {
                    throw AttachmentError.ownershipUnverified
                }
                let binding = try await session.releaseIdentity()
                guard binding.controller == identifier, binding.connection == id,
                    binding.medium.device == inspection.attachment?.device
                else { throw AttachmentError.imageIdentityChanged }
                release = ForcedReleaseIdentity(native: binding)
            } else {
                release = try await backend.forcedReleaseIdentity(
                    inspection.attachment, descriptor: record.descriptor,
                    bridgeURL: record.bridgeURL)
                guard release.native == nil, release.image?.device == inspection.attachment?.device,
                    release.image.map({
                        $0.imageURL == record.bridgeURL.appendingPathComponent("Disk.img")
                    }) ?? true
                else { throw AttachmentError.imageIdentityChanged }
            }
            try requireAvailableJournal()
            let confirmed = try await forcedReleaseInspection(record)
            guard confirmed.ownership == inspection.ownership,
                confirmed.attachment?.device == inspection.attachment?.device
            else { throw AttachmentError.imageIdentityChanged }
            guard
                (confirmed.connectionState == .connected)
                    == (inspection.connectionState == .connected)
            else {
                if confirmed.connectionState == .connected, !forceEjectionCandidates.contains(id) {
                    throw ConnectedAgain()
                }
                throw AttachmentError.imageIdentityChanged
            }
            let request = ForceEjectionRequest(
                id: UUID(), diskID: id,
                displayName: (inspection.attachment ?? record.attachment)?.volumeURLs.first?
                    .lastPathComponent ?? record.descriptor.targetName,
                reportsLostConnection: inspection.connectionState != .connected,
                descriptor: record.descriptor, bridgeURL: record.bridgeURL, release: release)
            forceEjectionRequests[id] = request
            return request
        } catch is ConnectedAgain {
            // Withdraw the offer that the earlier, reconnecting observation made. The forced
            // observation proved ownership from local facts only, so it doesn't replace the
            // ordinary inspection's route; the next health refresh observes the disk again.
            forceEjectionRequests[id] = nil
            if var current = records[id] {
                observe(.connected, on: &current)
                records[id] = current
            }
            throw AttachmentError.recoveryRequired
        } catch {
            // A pending earlier ejection or a transient failure can be observed again later;
            // only a resource proven not to belong to this record withdraws the offer.
            if (error as? AttachmentError) == .ownershipUnverified {
                records[id]?.forcedReleaseRefused = true
            }
            forceEjectionRequests[id] = nil
            records[id]?.verificationFailed = true
            throw error
        }
    }

    /// Consume only this confirmation. Each step re-observes its resource: an unchanged one
    /// is released, an absent one is skipped, and a changed one stops the release. The phase
    /// is saved before each step, so a later confirmed attempt continues where this one
    /// stopped, after a failure or a restart.
    public func forceEject(_ request: ForceEjectionRequest) async throws {
        let id = request.diskID
        guard operationReady, forceEjectionRequests[id] == request,
            canPrepareForceEjection(id), var record = records[id],
            record.descriptor == request.descriptor, record.bridgeURL == request.bridgeURL
        else { throw AttachmentError.recoveryRequired }
        let key = identity(record.descriptor)
        guard busyKeys.insert(key).inserted else { throw ProtocolError.busy }
        defer { busyKeys.remove(key) }
        forceEjectionRequests[id] = nil
        forceEjectionCandidates.remove(id)
        do {
            let inspection = try await forcedReleaseInspection(record)
            guard (inspection.connectionState != .connected) == request.reportsLostConnection
            else { throw AttachmentError.imageIdentityChanged }
            if record.nativeControllerIdentifier != nil {
                guard let binding = request.release.native,
                    let session = nativeSessions[id] as? any NativeForceEjectingSession,
                    binding.connection == id,
                    binding.controller == record.nativeControllerIdentifier,
                    binding.medium.device == inspection.attachment?.device
                else { throw AttachmentError.imageIdentityChanged }
                try await session.forceEject(
                    binding, reportsLostConnection: request.reportsLostConnection,
                    beforeReleasing: { try await self.requireAvailableJournal() })
                try await finishNativePublication(record)
                return
            }
            observe(inspection.connectionState, on: &record)
            record.connectionRoute = nil
            // A reconnecting extension would otherwise hold the release while its I/O waits
            // for the server. Ask it to stop, but only once every check on what is released
            // has passed, just before the first step that can't be undone: stopping is
            // irreversible, and a release refused before that leaves the disk able to recover.
            // The release doesn't depend on an answer.
            let stopReconnecting = StopReconnectingOnce(
                backend: backend, descriptor: record.descriptor, bridgeURL: record.bridgeURL,
                enabled: inspection.ownership == .verified)
            if let attachment = inspection.attachment {
                guard attachment.device == request.release.image?.device else {
                    throw AttachmentError.imageIdentityChanged
                }
                record.attachment = attachment
                record.phase = .detachingImage
                try checkpoint(record)
                try await backend.forceReleaseImage(
                    request.release, descriptor: record.descriptor, bridgeURL: record.bridgeURL,
                    beforeReleasing: stopReconnecting.send)
                try requireAvailableJournal()
            }
            record.attachment = nil
            record.phase = .unmountingBridge
            try checkpoint(record)
            try await backend.forceReleaseBridge(
                request.release, descriptor: record.descriptor, bridgeURL: record.bridgeURL,
                beforeReleasing: stopReconnecting.send)
            try requireAvailableJournal()
            try remove(id)
        } catch {
            recordFailure(id, error, preservingBusyVerification: true)
            if (error as? AttachmentError) == .ownershipUnverified {
                records[id]?.forcedReleaseRefused = true
            } else {
                offerForcedRelease(id, after: error)
            }
            throw error
        }
    }

    /// A disk image without its bridge mount, or a bridge that answers with another identity,
    /// doesn't belong to this record and must never be released by force.
    private func forcedReleaseInspection(_ record: AttachedDisk) async throws
        -> AttachmentInspection
    {
        let inspection: AttachmentInspection
        if record.nativeControllerIdentifier != nil {
            guard let session = nativeSessions[record.id] else {
                throw AttachmentError.ownershipUnverified
            }
            inspection = try await session.inspection()
            guard inspection.ownership == .verified, inspection.attachment != nil else {
                throw AttachmentError.ownershipUnverified
            }
        } else {
            inspection = try await backend.forcedReleaseInspection(
                record.descriptor, at: record.bridgeURL)
        }
        try requireAvailableJournal()
        guard inspection.ownership != .conflicting,
            inspection.ownership == .verified || inspection.attachment == nil
        else { throw AttachmentError.ownershipUnverified }
        if let known = record.attachment?.device, let observed = inspection.attachment?.device,
            known != observed
        {
            throw AttachmentError.imageIdentityChanged
        }
        return inspection
    }

    /// Between health refreshes, a cheap check of each disk `isCheckedBetweenHealthRefreshes`
    /// selects: true when one answers a connection state other than the one last observed, so
    /// `refreshHealth` should observe the disks now; false when every answer matches; nil when
    /// no disk could be checked this way, so there's nothing to check before the next regular
    /// refresh. A guard that refused a write, for example, leaves the session connected while
    /// the disk's writes have stopped. Nothing is recorded here. A disk being connected or
    /// ejected is skipped, as in `refreshHealth`. An extension that doesn't answer reads as
    /// unknown and is observed in full; it is then no longer selected, so it adds at most one
    /// waiting read.
    public func healthRefreshSuggested() async -> Bool? {
        guard operationReady else { return nil }
        // A refresh in progress observes the disks anyway; check again at the next wake.
        guard !refreshing else { return false }
        let candidates = disks.filter {
            $0.isCheckedBetweenHealthRefreshes && !busyKeys.contains(identity($0.descriptor))
        }
        var checked = false
        for record in candidates {
            guard !Task.isCancelled else { return nil }
            // No cheaper check than a full inspection: left to the regular refreshes.
            guard
                let state = await backend.connectionStateHint(
                    record.descriptor, at: record.bridgeURL)
            else { continue }
            if state != records[record.id]?.connectionState { return true }
            checked = true
        }
        return checked ? false : nil
    }

    /// Read-only observation. Health is never persisted, and stale observations cannot replace
    /// records changed by a connect, eject, or explicit recovery while the backend was suspended.
    public func refreshHealth() async {
        guard operationReady, !refreshing else { return }
        refreshing = true
        defer { refreshing = false }
        let epoch = generation
        let candidates = disks.filter {
            $0.phase == .connected && !$0.verificationFailed
                && !busyKeys.contains(identity($0.descriptor))
        }
        guard !candidates.isEmpty else { return }
        let bridges = candidates.filter { $0.nativeControllerIdentifier == nil }
        var results: [UUID: Result<AttachmentInspection, any Error>] = [:]
        if !bridges.isEmpty {
            do {
                results = try await backend.inspectBridges(bridges.map { try $0.journalEntry() })
            } catch {
                for record in bridges { results[record.id] = .failure(error) }
            }
        }
        for record in candidates where record.nativeControllerIdentifier != nil {
            guard let session = nativeSessions[record.id], !Task.isCancelled else { continue }
            do { results[record.id] = .success(try await session.inspection()) } catch {
                results[record.id] = .failure(error)
            }
        }
        guard operationReady, generation == epoch, !Task.isCancelled else { return }
        for snapshot in candidates {
            guard var current = records[snapshot.id], current.phase == .connected,
                !busyKeys.contains(identity(current.descriptor))
            else { continue }
            current.resourceCleanupError = nil
            if case .success(let observation) = results[snapshot.id],
                observation.ownership == .verified,
                observation.attachment?.device == current.attachment?.device,
                observation.attachment != nil || current.directFileVolumeURL != nil
            {
                current.attachment = observation.attachment
                observe(observation.connectionState, on: &current)
                current.connectionRoute = verifiedRoute(observation, descriptor: current.descriptor)
            } else {
                current.verificationFailed = true
                current.connectionState = .unknown
                current.connectionRoute = nil
            }
            records[current.id] = current
        }
    }

    private func verifiedRoute(_ inspection: AttachmentInspection, descriptor: ConnectionDescriptor)
        -> ConnectionRouteReport?
    {
        guard inspection.ownership == .verified, inspection.connectionState == .connected,
            let report = inspection.connectionRoute
        else { return nil }
        do {
            try report.validate(for: descriptor)
            return report
        } catch { return nil }
    }

    private func disconnectRecord(_ id: UUID) async throws {
        do { try await disconnectCurrentRecord(id) } catch {
            // A failed native drain can leave the very same disk owned and stopped.
            // Recheck the session before replacing its health with an unknown state.
            if (error as? POSIXError)?.code == .EIO, let session = nativeSessions[id],
                let record = records[id],
                let observed = try? await inspectNative(session, record: record),
                !journalUnavailable
            {
                records[id] = observed
            } else {
                recordFailure(id, error, preservingBusyVerification: true)
            }
            // A refresh begun before the eject must not restore an older health observation.
            generation = UUID()
            throw error
        }
    }

    private func recordFailure(
        _ id: UUID, _ error: any Error, preservingBusyVerification: Bool = false
    ) {
        guard var record = records[id] else { return }
        record.resourceCleanupError =
            record.nativeControllerIdentifier == nil ? error as? MountResourceCleanupError : nil
        if record.resourceCleanupError != nil {
            // This error is produced only after mount, image, and directory absence checks.
            // Keep it in memory; a reopened journal must inspect the resources again.
            record.attachment = nil
            record.phase = .unmountingBridge
            record.connectionState = .closed
        }
        if !preservingBusyVerification || (error as? POSIXError)?.code != .EBUSY {
            record.verificationFailed = true
            record.connectionRoute = nil
            // An earlier observation no longer describes this disk, as in a failed refresh.
            if record.resourceCleanupError == nil { record.connectionState = .unknown }
        }
        records[id] = record
    }

    private func disconnectCurrentRecord(_ id: UUID) async throws {
        try requireAvailableJournal()
        guard var record = records[id] else { throw ProtocolError.invalidState }
        if record.nativeControllerIdentifier != nil {
            if let session = nativeSessions[id] {
                try await session.eject()
                try await finishNativePublication(record)
            } else {
                try forgetReleasedNative(record)
            }
            return
        }
        let inspection = try await backend.inspectBridge(record.descriptor, at: record.bridgeURL)
        try requireAvailableJournal()
        guard inspection.ownership != .conflicting,
            inspection.ownership == .verified || inspection.attachment == nil
        else {
            records[id]?.verificationFailed = true
            throw AttachmentError.ownershipUnverified
        }
        record.verificationFailed = false
        record.resourceCleanupError = nil
        observe(inspection.connectionState, on: &record)
        record.connectionRoute = verifiedRoute(inspection, descriptor: record.descriptor)
        if let attachment = inspection.attachment {
            record.attachment = attachment
            record.phase = .detachingImage
            try checkpoint(record)
            try await backend.detachImage(
                attachment, descriptor: record.descriptor, bridgeURL: record.bridgeURL)
            try requireAvailableJournal()
        }
        record.attachment = nil
        record.phase = .unmountingBridge
        try checkpoint(record)
        try await backend.unmountBridge(record.descriptor, at: record.bridgeURL)
        try requireAvailableJournal()
        try remove(id)
    }

    /// A different disk's failed save must stop suspended operations too. Ordinary checkpoints
    /// cannot clear that uncertainty; only explicit recovery may reconcile it and resume work.
    private func requireAvailableJournal() throws {
        guard !journalUnavailable else { throw AttachmentError.journalUnavailable }
    }

    private func checkpoint(_ record: AttachedDisk) throws {
        var next = records
        next[record.id] = record
        try persist(next)
        records = next
        generation = UUID()
    }

    private func remove(_ id: UUID) throws {
        var next = records
        next[id] = nil
        try persist(next)
        records = next
        generation = UUID()
    }

    private func persist(_ records: [UUID: AttachedDisk]) throws {
        do {
            try journal.save(
                records.values.sorted { $0.id.uuidString < $1.id.uuidString }.map {
                    try $0.journalEntry()
                })
            journalUnavailable = false
        } catch {
            journalUnavailable = true
            throw AttachmentError.journalUnavailable
        }
    }

    private func identity(_ descriptor: ConnectionDescriptor) -> String {
        [
            descriptor.targetName, descriptor.lun.stableIdentifier,
        ].joined(separator: "\0")
    }
}

/// Asks a confirmed bridge's extension to stop reconnecting, at most once per forced release.
private final class StopReconnectingOnce: Sendable {
    private let backend: any AttachmentBackend
    private let descriptor: ConnectionDescriptor
    private let bridgeURL: URL
    private let pending: Mutex<Bool>

    init(
        backend: any AttachmentBackend, descriptor: ConnectionDescriptor, bridgeURL: URL,
        enabled: Bool
    ) {
        self.backend = backend
        self.descriptor = descriptor
        self.bridgeURL = bridgeURL
        pending = Mutex(enabled)
    }

    @Sendable func send() async {
        let first = pending.withLock { pending in
            defer { pending = false }
            return pending
        }
        guard first else { return }
        await backend.abandonConnectionRecovery(descriptor, at: bridgeURL)
    }
}
