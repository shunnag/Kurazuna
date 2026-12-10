import Dispatch
import Foundation
import ISCSICore
import ISCSINetwork
import ISCSIPlatform

/// The production login, probe and volume factory, shared by the FSKit resource
/// controller and process-isolated protocol tests. Credential ownership stays explicit.
public enum LUNVolumeFactory {
    /// - Parameter recoveryWindow: How long a blocked command waits, in awake time, for a
    ///   lost connection to be reestablished before it fails. See `SessionRecovery`.
    public static func open(
        _ descriptor: ConnectionDescriptor, readOnly: Bool, credentials: any CredentialStore,
        recoveryWindow: Duration = SessionRecovery.defaultRecoveryWindow,
        writeOffer: MountImageWriteOffer? = nil
    ) async throws -> LUNImageVolume {
        try await withInitializationDeadline(timeout: .seconds(45)) {
            try await openImageVolume(descriptor, readOnly: readOnly, offer: writeOffer) {
                effectiveReadOnly in
                try await openDisk(
                    descriptor, readOnly: effectiveReadOnly, credentials: credentials,
                    recoveryWindow: recoveryWindow, nativePresentation: nil)
            }
        }
    }

    /// - Parameter checkWriter: The extension performs no native-writer check of its own, so
    ///   a writable image depends on no machine-wide file. A build with the native SCSI route
    ///   relies on the app's machine-wide reservation instead. Only tests pass a check.
    static func openImageVolume(
        _ descriptor: ConnectionDescriptor, readOnly: Bool,
        checkWriter: () throws -> Void = {},
        offer: MountImageWriteOffer? = nil,
        open: (Bool) async throws -> (RemoteDisk, ConnectionRouteReport)
    ) async throws -> LUNImageVolume {
        let readOnly = readOnly || descriptor.readOnly
        if !readOnly { try checkWriter() }
        let (disk, route) = try await open(readOnly)
        do {
            let image: any ImageDisk
            switch descriptor.imagePresentation {
            case .raw: image = disk
            case .udsp: image = try SparseImageDisk(disk)
            }
            // Login and geometry probing can suspend while another process acquires a claim.
            // Check again before FSKit can return a writable outer Disk.img.
            var completion: LUNImageVolume.ImageWriteCompletion?
            var guarded: GuardedImageDisk?
            #if KURAZUNA_EXFAT_FILE_TEST || KURAZUNA_HFS_FILE_TEST
                var file: (disk: any ImageDisk, name: String, size: UInt64)?
                var source: LUNImageVolume.ReplacementSource?
                let directFile = PilotGPT.presentsDirectFile(descriptor) && !readOnly
                if directFile, offer == nil { throw POSIXError(.EACCES) }
                let initialEpoch = await disk.connectionEpoch()
            #endif
            if !image.isReadOnly {
                try checkWriter()
                try Task.checkCancellation()
                if let offer {
                    switch try await imageWriteAdmission(disk, descriptor: descriptor, route: route)
                    {
                    case .refused(let refusal):
                        try await offer.refuse(refusal)
                        throw refusal.error
                    case .guarded(let snapshot, let epoch):
                        guarded = GuardedImageDisk(disk, snapshot: snapshot, epoch: epoch)
                    case .admitted: break
                    }
                    #if KURAZUNA_EXFAT_FILE_TEST || KURAZUNA_HFS_FILE_TEST
                        if directFile {
                            guard descriptor.imagePresentation == .raw,
                                disk.capacity.blockSize == 4096,
                                disk.capacity.byteCount == PilotGPT.byteCount,
                                route.connectedPortal.host == "127.0.0.1",
                                route.contactedPortals.allSatisfy({ $0.host == "127.0.0.1" })
                            else { throw POSIXError(.ESTALE) }
                            guard let mountID = descriptor.mountID else {
                                throw POSIXError(.EINVAL)
                            }
                            let support = try FileManager.default.url(
                                for: .applicationSupportDirectory, in: .userDomainMask,
                                appropriateFor: nil, create: true)
                            let state = support.appendingPathComponent(
                                "MountReservations", isDirectory: true)
                            try FileManager.default.createDirectory(
                                at: state, withIntermediateDirectories: true,
                                attributes: [.posixPermissions: 0o700])
                            let store = try FileReservationIntentStore(
                                directory: state.appendingPathComponent(
                                    "Intents", isDirectory: true))
                            try await disk.reserveMountWrites(mountID: mountID, store: store)
                            if case .refused(let refusal) = try await imageWriteAdmission(
                                disk, descriptor: descriptor, route: route)
                            {
                                throw refusal.error
                            }
                            #if KURAZUNA_EXFAT_FILE_TEST
                                let destination = try await ExFATFileDisk.open(
                                    disk, sectors: PilotGPT.exFATPartition, fileName: "Destination"
                                ) { try await disk.synchronizeAtTarget() }
                                file = (destination, destination.fileName, destination.size)
                                source = try await destination.replacementSourceIfPresent()
                            #else
                                let fixture = try PilotGPT.FileFixture.load()
                                let destination = try await HFSPlusFileDisk.open(
                                    disk: disk,
                                    sectors: fixture.sectors,
                                    path: ["nested", "rename-lookup", "Destination"],
                                    marker:
                                        "FSKit validation \(fixture.marker.uuidString.lowercased())\n"
                                )
                                file = (destination, destination.fileName, destination.size)
                            #endif
                            guard await disk.connectionEpoch() == initialEpoch
                            else { throw POSIXError(.ESTALE) }
                        }
                    #endif
                    try checkWriter()
                    try Task.checkCancellation()
                    let receipt = try await offer.accept()
                    // A guarded image's final barrier, like every other mutation, is sent only
                    // in a verified connection epoch, and never after a refused write.
                    let barrier: @Sendable () async throws -> Void
                    if let guarded {
                        barrier = {
                            try await guarded.synchronizeForEjection {
                                try await disk.synchronizeForImageEjection(inEpoch: $0)
                            }
                        }
                    } else {
                        barrier = { try await disk.synchronizeForImageEjection() }
                    }
                    completion = .init(id: offer.id, synchronize: barrier, record: receipt)
                }
            }
            #if KURAZUNA_EXFAT_FILE_TEST || KURAZUNA_HFS_FILE_TEST
                if let file, let completion {
                    return LUNImageVolume(
                        disk: file.disk, identifier: ISCSIFileSystem.identifier(for: descriptor),
                        resourceIdentity: route.resourceIdentity, sourceCapacity: disk.capacity,
                        connectionRoute: route, imageWriteCompletion: completion,
                        fileName: file.name, fileByteCount: file.size, replacementSource: source
                    )
                }
            #endif
            return LUNImageVolume(
                disk: guarded ?? image, identifier: ISCSIFileSystem.identifier(for: descriptor),
                resourceIdentity: route.resourceIdentity, sourceCapacity: disk.capacity,
                connectionRoute: route, imageWriteCompletion: completion)
        } catch {
            await disk.close()
            throw error
        }
    }

    enum ImageWriteAdmission: Sendable {
        case admitted
        /// True 4Kn media that `DiskContentPolicy` admitted in this connection epoch.
        case guarded(DiskContentPolicy.Snapshot, epoch: UInt64)
        case refused(MountWriteRefusal)
    }

    /// Read only partition metadata on the underlying LUN, including when presenting UDSP.
    /// The host independently rechecks the geometry and contents before creating the inner
    /// device; both use the same `DiskContentPolicy`.
    static func imageWriteAdmission(
        _ disk: RemoteDisk, descriptor: ConnectionDescriptor, route: ConnectionRouteReport
    ) async throws -> ImageWriteAdmission {
        try await disk.repeatingWithinOneEpoch {
            () async throws -> ImageWriteAdmission in
            // The whole pass runs within one epoch, so this is the epoch of what it read.
            let epoch = await disk.connectionEpoch()
            let size = disk.capacity.byteCount
            let length = Int(min(size, UInt64(DiskImageGeometry.prefixByteCount)))
            let prefix = try await disk.read(offset: 0, length: length)
            let read: (UInt64, Int) async throws -> Data = { offset, count in
                try await disk.read(offset: Int64(offset), length: count)
            }
            let geometry = try await DiskImageGeometry.inspectDevice(
                prefix: prefix, byteCount: size,
                sourceBlockSize: disk.capacity.blockSize,
                requireMapForProtectiveMBR: false, read: read)
            if geometry.requiresReadOnly { return .refused(.damagedMap) }
            if geometry.blockSize == 512 {
                #if KURAZUNA_EXFAT_FILE_TEST || KURAZUNA_HFS_FILE_TEST
                    if PilotGPT.presentsDirectFile(descriptor) { return .refused(.geometry) }
                #endif
                return .admitted
            }
            // Only a raw presentation of a 4096-byte LUN can be true 4Kn. Other geometry
            // keeps its earlier refusal.
            var refusal = MountWriteRefusal.geometry
            if descriptor.imagePresentation == .raw,
                disk.capacity.blockSize == DiskContentPolicy.blockSize
            {
                switch try await DiskContentPolicy.classify(
                    prefix: prefix, byteCount: size, sourceBlockSize: disk.capacity.blockSize,
                    read: read)
                {
                case .writable(let snapshot): return .guarded(snapshot, epoch: epoch)
                case .hfsPlus: refusal = .hfsPlus
                case .unsupported: refusal = .unsupportedContent
                }
            }
            #if KURAZUNA_FSKIT_WRITE_TEST
                // The fixture exception applies only where the product rule refused, and its
                // disks are not guarded.
                if geometry.blockSize == 4096, disk.capacity.blockSize == 4096,
                    size == PilotGPT.byteCount, descriptor.imagePresentation == .raw,
                    route.connectedPortal.host == "127.0.0.1",
                    route.contactedPortals.allSatisfy({ $0.host == "127.0.0.1" }),
                    let id = PilotGPT.listedWriteDisk(for: descriptor)
                {
                    let tail = try await disk.read(
                        offset: Int64(size) - Int64(PilotGPT.window),
                        length: PilotGPT.window)
                    try PilotGPT.verify(first: prefix, last: tail, identity: id)
                    return .admitted
                }
            #endif
            return .refused(refusal)
        }
    }

    public enum NativePresentation: Sendable {
        case raw
        case partitionedReadOnly
        case partitionedReadWrite
    }

    /// Opens the selected LUN for a native 4Kn controller. The caller owns the returned
    /// disk and must close it after unpublishing the target.
    public static func openNative4Kn(
        _ descriptor: ConnectionDescriptor, credentials: any CredentialStore,
        presentation: NativePresentation = .raw,
        recoveryWindow: Duration = SessionRecovery.defaultRecoveryWindow
    ) async throws -> (disk: RemoteDisk, route: ConnectionRouteReport) {
        try await withInitializationDeadline(
            deadline: .now.advanced(by: .seconds(45)), close: { await $0.disk.close() },
            operation: {
                try await openDisk(
                    descriptor, readOnly: descriptor.readOnly, credentials: credentials,
                    recoveryWindow: recoveryWindow,
                    nativePresentation: presentation)
            })
    }

    /// Explicitly selected raw writable route. The trusted source supplies the real continuous
    /// fence and transport; absence or failure never falls back to an ordinary connection.
    public static func openReserved(
        _ descriptor: ConnectionDescriptor, readOnly: Bool, credentials: any CredentialStore,
        source: any ReservedLUNSource, unmountBehavior: ReservedUnmountBehavior = .abandon
    ) async throws -> LUNImageVolume {
        guard !readOnly, !descriptor.readOnly else { throw POSIXError(.EROFS) }
        guard descriptor.imagePresentation == .raw else { throw POSIXError(.ENOTSUP) }
        let deadline = ContinuousClock.now.advanced(by: .seconds(45))
        return try await withInitializationDeadline(deadline: deadline, close: closeVolume) {
            let configuration = try await loginConfiguration(descriptor, credentials: credentials)
            let identity = try descriptor.resourceIdentity
            let preparation = try await source.prepare(for: descriptor, deadline: deadline)
            // Own a late return before checking cancellation. A rejected second claimant must
            // never close the first claimant's still-live transport.
            try preparation.claim()
            var session: ISCSISession?
            var reserved: ReservedRemoteDisk?
            do {
                try Task.checkCancellation()
                guard ContinuousClock.now < deadline else { throw ProtocolError.timedOut }
                guard preparation.descriptor == descriptor else { throw ProtocolError.invalidState }
                let liveOwner = UUID()
                let recoveryControl = try preparation.makeRecoveryControl?(liveOwner)
                if let recoveryControl {
                    guard recoveryControl.liveVolumeID == liveOwner,
                        recoveryControl.resourceIdentity == identity
                    else { throw ProtocolError.invalidState }
                }
                try Task.checkCancellation()
                guard ContinuousClock.now < deadline else { throw ProtocolError.timedOut }
                // Existing ownership is not permission to reacquire or clean up an orphan.
                guard try preparation.store.load().isEmpty else { throw ProtocolError.invalidState }
                try Task.checkCancellation()
                guard ContinuousClock.now < deadline else { throw ProtocolError.timedOut }
                let opened = try ISCSISession(
                    transport: preparation.transport, configuration: configuration)
                session = opened
                try await opened.login()
                if let group = descriptor.portalGroupTag,
                    await opened.targetPortalGroupTag != group
                {
                    throw ProtocolError.malformed("target portal group")
                }
                let information = try await DiskProbe.diskInformation(
                    session: opened, lun: descriptor.lun)
                guard information.isWriteProtected != true else { throw POSIXError(.EROFS) }
                let limits = try await DiskProbe.blockLimits(session: opened, lun: descriptor.lun)
                try Task.checkCancellation()
                guard ContinuousClock.now < deadline else { throw ProtocolError.timedOut }
                let acquired = try await ReservedRemoteDisk.acquire(
                    session: opened, lun: descriptor.lun, lease: preparation.lease,
                    store: preparation.store, expectedCapacity: information.capacity,
                    maximumTransferBlocks: limits?.maximumTransferBlocks ?? 0)
                reserved = acquired
                guard acquired.disk.capacity == information.capacity else {
                    throw ProtocolError.invalidState
                }
                try Task.checkCancellation()
                guard ContinuousClock.now < deadline else { throw ProtocolError.timedOut }
                // This is the source's descriptor-bound logical portal, including when its
                // trusted transport is a tunnel. It is not independent endpoint observation.
                let route = try ConnectionRouteReport(
                    resourceIdentity: identity, connectedPortal: descriptor.portal,
                    contactedPortals: [descriptor.portal], permanentRedirects: [],
                    creationOrder: DispatchTime.now().uptimeNanoseconds)
                return LUNImageVolume(
                    reservedDisk: acquired, identifier: ISCSIFileSystem.identifier(for: descriptor),
                    resourceIdentity: identity, connectionRoute: route,
                    owner: liveOwner, recoveryControl: recoveryControl,
                    unmountBehavior: unmountBehavior)
            } catch {
                if let reserved {
                    await reserved.close()
                } else if let session {
                    await session.close()
                } else {
                    await preparation.transport.close()
                }
                throw error
            }
        }
    }

    static func withInitializationDeadline(
        timeout: Duration,
        now: @escaping @Sendable () -> ContinuousClock.Instant = { ContinuousClock.now },
        sleepUntil: @escaping @Sendable (ContinuousClock.Instant) async throws -> Void = {
            try await Task.sleep(until: $0, clock: .continuous)
        }, operation: @escaping @Sendable () async throws -> LUNImageVolume
    ) async throws -> LUNImageVolume {
        guard timeout > .zero, timeout <= .seconds(300) else { throw ProtocolError.invalidState }
        let deadline = now().advanced(by: timeout)
        return try await withInitializationDeadline(
            deadline: deadline, now: now, sleepUntil: sleepUntil, close: closeVolume,
            operation: operation)
    }

    private static func closeVolume(_ volume: LUNImageVolume) async {
        await volume.shutdown()
    }

    private static func withInitializationDeadline<Value: Sendable>(
        deadline: ContinuousClock.Instant,
        now: @escaping @Sendable () -> ContinuousClock.Instant = { ContinuousClock.now },
        sleepUntil: @escaping @Sendable (ContinuousClock.Instant) async throws -> Void = {
            try await Task.sleep(until: $0, clock: .continuous)
        }, close: @escaping @Sendable (Value) async -> Void,
        operation: @escaping @Sendable () async throws -> Value
    ) async throws -> Value {
        try Task.checkCancellation()
        let value = try await withThrowingTaskGroup(of: Value.self) { group in
            group.addTask {
                let value = try await operation()
                if Task.isCancelled {
                    await close(value)
                    throw CancellationError()
                }
                guard now() < deadline else {
                    await close(value)
                    throw ProtocolError.timedOut
                }
                return value
            }
            group.addTask {
                try await sleepUntil(deadline)
                throw ProtocolError.timedOut
            }
            defer { group.cancelAll() }
            guard let value = try await group.next() else { throw ProtocolError.invalidState }
            return value
        }
        // Draining the cancelled timer can suspend after the opener completed.
        if Task.isCancelled {
            await close(value)
            throw CancellationError()
        }
        guard now() < deadline else {
            await close(value)
            throw ProtocolError.timedOut
        }
        return value
    }

    private static func loginConfiguration(
        _ descriptor: ConnectionDescriptor, credentials: any CredentialStore
    ) async throws -> LoginConfiguration {
        var chap: CHAPCredentials?
        if let username = descriptor.chapUsername {
            chap = try await credentials.credentials(
                context: CredentialContext(
                    profileID: descriptor.profileID, portal: descriptor.portal,
                    username: username, credentialID: descriptor.credentialID,
                    targetUsername: descriptor.targetCHAPUsername))
        }
        try Task.checkCancellation()
        return try LoginConfiguration(
            initiatorName: descriptor.initiatorName,
            targetName: descriptor.targetName, credentials: chap, isid: descriptor.isid)
    }

    private static func openDisk(
        _ descriptor: ConnectionDescriptor, readOnly: Bool, credentials: any CredentialStore,
        recoveryWindow: Duration, nativePresentation: NativePresentation?
    ) async throws -> (disk: RemoteDisk, route: ConnectionRouteReport) {
        // The configuration, including any CHAP secrets, stays in memory for logging in again.
        // The Keychain item may be unavailable later, for example while the screen is locked.
        let configuration = try await loginConfiguration(descriptor, credentials: credentials)
        let addresses = [
            TargetAddress(portal: descriptor.portal, portalGroupTag: descriptor.portalGroupTag)
        ]
        let connection = try await SessionConnector.connect(
            addresses: addresses, configuration: configuration)
        let session = connection.session
        var recovering: RecoveringSession?
        do {
            let information = try await DiskProbe.diskInformation(
                session: session, lun: descriptor.lun)
            if nativePresentation != nil, information.capacity.blockSize != 4096 {
                throw POSIXError(.EINVAL)
            }
            let checksPartitions =
                nativePresentation == .partitionedReadOnly
                || nativePresentation == .partitionedReadWrite
            if !readOnly
                && (information.isWriteProtected == true
                    || (nativePresentation == .raw && information.isWriteProtected != false))
            {
                if checksPartitions { throw AttachmentError.targetWriteProtected }
                throw POSIXError(.EROFS)
            }
            let limits = try await DiskProbe.blockLimits(session: session, lun: descriptor.lun)
            // Compared after every reconnection. A device without usable names must keep
            // reporting none. A probe error leaves the names unknown. Native writable
            // access requires a name the reconnecting session can verify.
            let designator: LogicalUnitFingerprint.Designator
            do {
                designator =
                    try await DiskProbe.logicalUnitDesignator(
                        session: session, lun: descriptor.lun
                    ).map { .present($0) } ?? .absent
            } catch is DiskProbeIssue {
                designator = .notCaptured
            }
            let hasStableIdentity: Bool
            if case .present = designator {
                hasStableIdentity = true
            } else {
                hasStableIdentity = false
            }
            if nativePresentation == .raw && !readOnly && !hasStableIdentity {
                throw ProtocolError.unsupported(
                    "writable native disk requires a stable LUN identity")
            }
            try Task.checkCancellation()
            let route = try ConnectionRouteReport(
                resourceIdentity: descriptor.resourceIdentity,
                connectedPortal: connection.portal,
                contactedPortals: connection.contactedPortals,
                permanentRedirects: connection.permanentRedirects,
                creationOrder: DispatchTime.now().uptimeNanoseconds)
            #if KURAZUNA_EXFAT_FILE_TEST || KURAZUNA_HFS_FILE_TEST
                if nativePresentation == nil, !readOnly, PilotGPT.presentsDirectFile(descriptor) {
                    return (
                        RemoteDisk(
                            session: session, lun: descriptor.lun, capacity: information.capacity,
                            readOnly: false,
                            maximumTransferBlocks: limits?.maximumTransferBlocks ?? 0,
                            maximumCompareAndWriteBlocks: limits?.maximumCompareAndWriteBlocks ?? 0,
                            writeProtection: information.isWriteProtected), route
                    )
                }
            #endif
            // Reconnect to the same address with the same ISID (session reinstatement), using
            // the permanent redirects learned now. The first login's portal group must answer.
            let redirects = connection.permanentRedirects
            let opened = try await RecoveringSession.recovering(
                session: session, lun: descriptor.lun,
                fingerprint: LogicalUnitFingerprint(
                    information: information, designator: designator),
                recoveryWindow: recoveryWindow,
                connect: { timeout in
                    try await SessionConnector.connect(
                        addresses: addresses, configuration: configuration, timeout: timeout,
                        cachedRedirects: redirects
                    ).session
                })
            recovering = opened
            // A managed connection can discover a legacy GPT using a read-only disk even
            // when the target cannot establish writable native recovery. It never publishes
            // a disk in that state. The image path applies its own geometry and access checks.
            // A mounted HFS+ file reported successful F_FULLFSYNC without a GOOD target barrier,
            // so the native route stays read-only; 4Kn APFS and exFAT are writable via Disk.img.
            let requiresReadOnly =
                nativePresentation == .partitionedReadOnly
                || (checksPartitions
                    && (information.isWriteProtected != false || !hasStableIdentity))
            let disk = RemoteDisk(
                connection: opened, readOnly: readOnly || requiresReadOnly,
                maximumTransferBlocks: limits?.maximumTransferBlocks ?? 0,
                maximumCompareAndWriteBlocks: limits?.maximumCompareAndWriteBlocks ?? 0)
            if checksPartitions {
                try await verifyPartitionGeometry(of: disk, requestingWrite: !readOnly)
                if requiresReadOnly && !readOnly { throw AttachmentError.readOnlyGeometryRequired }
            }
            return (disk, route)
        } catch {
            // Closing the recovering session also stops it from reconnecting.
            if let recovering { await recovering.close() } else { await session.closeGracefully() }
            throw error
        }
    }

    private static func verifyPartitionGeometry(of disk: RemoteDisk, requestingWrite: Bool)
        async throws
    {
        try await disk.repeatingWithinOneEpoch {
            let size = disk.capacity.byteCount
            let length = Int(min(size, UInt64(DiskImageGeometry.prefixByteCount)))
            let prefix = try await disk.read(offset: 0, length: length)
            let geometry = try await DiskImageGeometry.inspectDevice(
                prefix: prefix, byteCount: size, sourceBlockSize: disk.capacity.blockSize
            ) { offset, count in
                try await disk.read(offset: Int64(offset), length: count)
            }
            if geometry.requiresReadOnly && requestingWrite {
                throw AttachmentError.damagedPartitionMap
            }
            guard geometry.blockSize == disk.capacity.blockSize else {
                throw AttachmentError.diskImagePresentationRequired
            }
        }
    }
}
