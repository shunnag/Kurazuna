import Foundation
import ISCSICore
import Security
import Testing

@testable import ISCSIPlatform

// The ordinary product has no native SCSI route. Whatever ends a writable disk image
// connection, the app must end without a retained write reservation, at the latest at the next
// launch or Check Connections, and connect read-write again.

private let group = "FQTM2788K5." + ApplicationIdentity.development.keychainGroupSuffix

private func writableDisk(lun: UInt16 = 0, mountID: UUID? = nil) throws -> ConnectionDescriptor {
    try ConnectionDescriptor(
        profileID: UUID(), portal: Portal("storage.invalid"),
        initiatorName: "iqn.2026-11.test:initiator", targetName: "iqn.2026-11.test:disk",
        lun: LogicalUnit(lun), readOnly: false, isid: [0x80, 1, 2, 3, 4, 5], mountID: mountID)
}

/// A temporary directory standing in for /Users/Shared, as the validation location does.
private func withMachineDirectory(_ body: (URL) async throws -> Void) async throws {
    let url = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
        .resolvingSymlinksInPath()
    try FileManager.default.createDirectory(
        at: url, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: url) }
    try await body(url)
}

/// The app side of each connection as `SystemAttachmentBackend` performs it, including its
/// ejection evidence, and the FSKit extension's handling of the write offer. The mounts and
/// the inner disk exist only here.
private actor StoreBackedBackend: AttachmentBackend {
    private(set) var store: KeychainMountResourceStore
    let producer: KeychainMountResourceStore
    private var bridges: [UUID: AttachmentInspection] = [:]
    private var receipts: [UUID: @Sendable () async throws -> Void] = [:]
    private var volumes = [URL(fileURLWithPath: "/Volumes/Work")]
    private var attachFailure: (any Error)?
    private var detachFailure: (any Error)?
    private var volumesChanged = false
    private var writeFailed = false

    init(store: KeychainMountResourceStore, producer: KeychainMountResourceStore) {
        self.store = store
        self.producer = producer
    }

    func presentNoVolumes() { volumes = [] }
    /// The next connections start healthy again.
    func recover() {
        attachFailure = nil
        detachFailure = nil
        volumesChanged = false
        writeFailed = false
    }
    func failAttach(_ error: (any Error)?) { attachFailure = error }
    func changeVolumes() { volumesChanged = true }
    /// A write fails: the inner volume can't unmount, and the extension withholds its receipt.
    func failWrite() {
        writeFailed = true
        detachFailure = POSIXError(.EIO)
        for (id, bridge) in bridges {
            bridges[id] = AttachmentInspection(
                ownership: .verified, attachment: bridge.attachment, connectionState: .interrupted)
        }
    }
    /// Finder or Disk Utility ejected the volume: the inner disk is gone, the bridge remains.
    func ejectOutsideKurazuna() {
        for id in bridges.keys {
            bridges[id] = AttachmentInspection(
                ownership: .verified, attachment: nil, connectionState: .connected)
        }
    }
    /// A new app process. FSKit mounts outlive the app, but not a logout or a restart.
    func relaunch(with store: KeychainMountResourceStore, mountsSurvive: Bool) {
        self.store = store
        if !mountsSurvive {
            bridges.removeAll()
            receipts.removeAll()
        }
    }

    func bridgeURL(for id: UUID) -> URL {
        URL(fileURLWithPath: "/private/tmp/OrdinaryWriter/\(id.uuidString)", isDirectory: true)
    }
    func untrackedBridges(excluding trackedURLs: [URL]) -> [URL] { [] }
    func mountBridge(_ descriptor: ConnectionDescriptor, at bridgeURL: URL) async throws {
        let id = try #require(descriptor.mountID)
        let reference = try await store.save(descriptor)
        // The extension takes the offer before it returns a writable outer image.
        let mount = try await producer.resolveMount(reference, readOnly: descriptor.readOnly)
        #expect((mount.1 != nil) == !descriptor.readOnly)
        if let offer = mount.1 { receipts[id] = try await offer.accept() }
        bridges[id] = AttachmentInspection(
            ownership: .verified, attachment: nil, connectionState: .connected)
    }
    func attachImage(_ descriptor: ConnectionDescriptor, at bridgeURL: URL) async throws
        -> DiskAttachment
    {
        let id = try #require(descriptor.mountID)
        if let attachFailure { throw attachFailure }
        let attachment = DiskAttachment(
            device: "/dev/disk\(bridges.count + 40)", volumeURLs: volumes)
        bridges[id] = AttachmentInspection(
            ownership: .verified, attachment: attachment, connectionState: .connected)
        return attachment
    }
    func inspectBridge(_ descriptor: ConnectionDescriptor, at bridgeURL: URL) throws
        -> AttachmentInspection
    {
        bridges[try #require(descriptor.mountID)]
            ?? AttachmentInspection(ownership: .absent, attachment: nil)
    }
    func detachImage(_ attachment: DiskAttachment, descriptor: ConnectionDescriptor, bridgeURL: URL)
        async throws
    {
        let id = try #require(descriptor.mountID)
        if let detachFailure { throw detachFailure }
        // As the system backend: only volumes pinned at attach and unmounted unchanged prove
        // the inner ejection, and only a store holding a machine reservation collects it.
        if let ejection = await store.ejection(for: descriptor), !attachment.volumeURLs.isEmpty,
            !volumesChanged
        {
            await store.didEjectImage(ejection)
        }
        bridges[id] = AttachmentInspection(
            ownership: .verified, attachment: nil, connectionState: .connected)
    }
    func unmountBridge(_ descriptor: ConnectionDescriptor, at bridgeURL: URL) async throws {
        let id = try #require(descriptor.mountID)
        guard bridges[id]?.attachment == nil else { throw POSIXError(.EBUSY) }
        if bridges.removeValue(forKey: id) != nil {
            // FSKit's unmount callback drains and records its receipt unless a write failed.
            if let receipt = receipts.removeValue(forKey: id), !writeFailed { try await receipt() }
            if let ejection = await store.ejection(for: descriptor) {
                await store.didUnmountBridge(ejection)
            }
        }
        try await discardEmptyBridge(descriptor, at: bridgeURL)
    }
    func discardEmptyBridge(_ descriptor: ConnectionDescriptor, at bridgeURL: URL) async throws {
        guard bridges[try #require(descriptor.mountID)] == nil else { throw POSIXError(.EBUSY) }
        do { try await store.remove(ConnectionResourceReference(descriptor: descriptor)) } catch {
            throw MountResourceCleanupError(underlying: error)
        }
    }
    func forceEjectionIdentity(
        _ attachment: DiskAttachment, descriptor: ConnectionDescriptor, bridgeURL: URL
    ) async throws -> DiskAttachmentIdentity {
        DiskAttachmentIdentity(
            imageURL: bridgeURL.appendingPathComponent("Disk.img"), device: attachment.device,
            unmountDevices: [attachment.device], mediaIdentifiers: [attachment.device: 7])
    }
    func forceDetachImage(
        _ identity: DiskAttachmentIdentity, descriptor: ConnectionDescriptor, bridgeURL: URL
    ) async throws {
        let id = try #require(descriptor.mountID)
        bridges[id] = AttachmentInspection(
            ownership: .verified, attachment: nil, connectionState: .interrupted)
    }
    /// A forced unmount never runs the extension's drain, so no receipt exists.
    func forceUnmountBridge(
        _ identity: DiskAttachmentIdentity, descriptor: ConnectionDescriptor, bridgeURL: URL
    ) async throws {
        let id = try #require(descriptor.mountID)
        bridges[id] = nil
        receipts[id] = nil
        try await discardEmptyBridge(descriptor, at: bridgeURL)
    }
}

/// How a writable connection ended, for each case the ordinary product must recover from.
private enum WriterEnd: String, CaseIterable, CustomTestStringConvertible {
    /// The control: Eject in Kurazuna with every ejection proof.
    case ejectedNormally
    /// The app crashed or was force quit while connected; its FSKit mounts survive.
    case appEndedWhileConnected
    /// A logout, restart or power loss while connected: the mounts are gone too.
    case macRestartedWhileConnected
    /// Finder or Disk Utility ejected the volume, then Eject in Kurazuna.
    case ejectedInFinderFirst
    /// A blank or unmountable LUN connected read-write to initialize it, then ejected.
    case blankDisk
    /// The mounted volume set changed after attaching, then Eject in Kurazuna.
    case volumesChangedAfterAttaching
    /// Attaching the inner image failed, was interrupted or cancelled after the extension
    /// had accepted the write offer.
    case attachFailedAfterAcceptance
    /// A write failed, normal ejection failed, and the user confirmed Force Eject.
    case forceEjectedAfterFailedWrite

    var testDescription: String { rawValue }
}

private struct WriterFixture {
    let items = TestMountItems()
    let journal = MemoryAttachmentJournal()
    let location: NativeMachineWriteClaim.Location?
    let backend: StoreBackedBackend

    init(machineDirectory: URL?) {
        location = machineDirectory.map { .validationDirectory($0) }
        let items = self.items
        backend = StoreBackedBackend(
            store: Self.store(items, location), producer: Self.store(items, nil))
    }

    static func store(_ items: TestMountItems, _ location: NativeMachineWriteClaim.Location?)
        -> KeychainMountResourceStore
    {
        KeychainMountResourceStore(
            accessGroup: group, identity: .development, items: items.operations,
            location: location)
    }

    func coordinator() async throws -> AttachmentCoordinator {
        let coordinator = try AttachmentCoordinator(
            backend: backend, journal: journal, nativeController: nil)
        do { try await coordinator.restore() } catch is MountResourceCleanupError {
            // A native build's reservation is reported here; the state is checked by the caller.
        }
        return coordinator
    }

    /// Drives the connection to its end and returns the coordinator that observes the result.
    func end(_ end: WriterEnd) async throws -> AttachmentCoordinator {
        var current = try await coordinator()
        if end == .blankDisk { await backend.presentNoVolumes() }
        if end == .attachFailedAfterAcceptance {
            await backend.failAttach(SystemCommandError.timedOut(program: "hdiutil"))
            await #expect(throws: SystemCommandError.self) {
                try await current.connect(writableDisk())
            }
            return current
        }
        let disk = try await current.connect(writableDisk())
        #expect(disk.connectionState == .connected)
        switch end {
        case .ejectedNormally, .blankDisk:
            try? await current.eject(disk.id)
        case .volumesChangedAfterAttaching:
            await backend.changeVolumes()
            try? await current.eject(disk.id)
        case .ejectedInFinderFirst:
            await backend.ejectOutsideKurazuna()
            try? await current.eject(disk.id)
        case .appEndedWhileConnected, .macRestartedWhileConnected:
            await backend.relaunch(
                with: Self.store(items, location), mountsSurvive: end == .appEndedWhileConnected)
            current = try await coordinator()
            if end == .appEndedWhileConnected {
                #expect(await current.disks.map(\.phase) == [.connected])
                try? await current.eject(disk.id)
            }
        case .forceEjectedAfterFailedWrite:
            await backend.failWrite()
            await #expect(throws: POSIXError(.EIO)) { try await current.eject(disk.id) }
            let request = try await current.prepareForceEjection(disk.id)
            try? await current.forceEject(request)
        case .attachFailedAfterAcceptance: break
        }
        return current
    }
}

@Test(arguments: WriterEnd.allCases)
private func anOrdinaryWriterLeavesNoReservationHoweverItsConnectionEnded(_ end: WriterEnd)
    async throws
{
    let fixture = WriterFixture(machineDirectory: nil)
    let coordinator = try await fixture.end(end)
    #expect(await coordinator.recoveryState == .ready)
    #expect(await coordinator.disks.isEmpty && fixture.journal.load().isEmpty)
    // Neither the metadata nor any write offer remains.
    #expect(fixture.items.count == 0)
    // The same disk and another disk connect for writing, with fresh offers taken.
    await fixture.backend.recover()
    let again = try await coordinator.connect(writableDisk())
    let other = try await coordinator.connect(writableDisk(lun: 1))
    #expect(again.connectionState == .connected && other.connectionState == .connected)
    try await coordinator.eject(again.id)
    try await coordinator.eject(other.id)
    #expect(fixture.items.count == 0 && fixture.journal.load().isEmpty)
}

/// The native route's own expectation, kept where it is genuinely native: only proven ejection
/// retires its machine reservation, and every other end keeps it.
@Test(arguments: WriterEnd.allCases)
private func aNativeBuildsReservationOutlivesEveryEndButProvenEjection(_ end: WriterEnd)
    async throws
{
    try await withMachineDirectory { url in
        let fixture = WriterFixture(machineDirectory: url)
        let location = try #require(fixture.location)
        let coordinator = try await fixture.end(end)
        if end == .ejectedNormally {
            #expect(await coordinator.recoveryState == .ready)
            #expect(try !NativeMachineWriteClaim.imageWriterPending(at: location))
        } else {
            #expect(await coordinator.recoveryState == .retainedImageWriteReservation)
            #expect(try NativeMachineWriteClaim.imageWriterPending(at: location))
            await #expect(throws: AttachmentError.recoveryRequired) {
                try await coordinator.connect(writableDisk(lun: 1))
            }
        }
    }
}

@Test func onlyAnExplicitNativeBuildReservesThisMac() async throws {
    #expect(await KeychainMountResourceStore(accessGroup: group).location == nil)
    #expect(await KeychainMountResourceStore.sharedForCurrentBundle().location == nil)
    let native = await KeychainMountResourceStore(accessGroup: group, excludesNativeWriters: true)
        .location
    guard case .shared = native else {
        Issue.record("A native build must reserve /Users/Shared")
        return
    }
    // The backend forwards the same policy, unfenced unless asked.
    let root = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    #expect(!SystemAttachmentBackend(root: root).excludesNativeWriters)
    #expect(SystemAttachmentBackend(root: root, excludesNativeWriters: true).excludesNativeWriters)
    #expect(
        !SystemAttachmentBackend(root: root, mountCommand: { _, _, _ in Data() })
            .excludesNativeWriters)
    #expect(try SystemAttachmentBackend.pendingNativeWrite(excludingNativeWriters: false)() == nil)
    #expect(!FileManager.default.fileExists(atPath: root.path))
}

/// What earlier development builds can leave in the machine directory: a native writer's
/// marker and image writer slots, including ones of other users or of crashed processes.
private func leaveMachineFiles(in url: URL) throws -> [String] {
    let names = [
        ".dev.soba.iscsi.kurazuna.pending-write", ".dev.soba.iscsi.kurazuna.image-write.0",
        ".dev.soba.iscsi.kurazuna.image-write.4095",
    ]
    for name in names {
        #expect(
            FileManager.default.createFile(atPath: url.appending(path: name).path, contents: nil))
    }
    return names.sorted()
}

/// Both policies are given the seeded directory in place of /Users/Shared through the same
/// mappings the public initializers use; only the native one may consult it.
@Test(arguments: [false, true])
func ordinaryWritersNeitherDependOnNorChangeTheMachineDirectory(nativeRoute: Bool) async throws {
    try await withMachineDirectory { url in
        let names = try leaveMachineFiles(in: url)
        let items = TestMountItems()
        let disk = try writableDisk(mountID: UUID())
        let store = WriterFixture.store(
            items,
            KeychainMountResourceStore.machineLocation(
                excludingNativeWriters: nativeRoute, at: .validationDirectory(url)))
        let root = url.appending(path: "Mounts")
        let backend = SystemAttachmentBackend(
            root: root, resources: store, excludesNativeWriters: nativeRoute,
            pendingNativeWrite: SystemAttachmentBackend.pendingNativeWrite(
                excludingNativeWriters: nativeRoute, in: url),
            mountCommand: { _, _, _ in throw POSIXError(.ENODEV) })
        let bridge = try await backend.bridgeURL(for: #require(disk.mountID))
        if nativeRoute {
            // A native build refuses a writer beside the native marker, before and at save.
            await #expect(throws: NativeWriteAdmissionError.outstandingPublication) {
                try await backend.mountBridge(disk, at: bridge)
            }
            await #expect(throws: POSIXError(.EBUSY)) { try await store.save(disk) }
        } else {
            // The ordinary backend admits the writable bridge launch, as build 205 did.
            await #expect(throws: POSIXError(.ENODEV)) {
                try await backend.mountBridge(disk, at: bridge)
            }
            let reference = try ConnectionResourceReference(descriptor: disk)
            let producer = WriterFixture.store(items, nil)
            let offer = try #require(try await producer.resolveMount(reference, readOnly: false).1)
            _ = try await offer.accept()
            try await backend.discardEmptyBridge(disk, at: bridge)
            try FileManager.default.removeItem(at: root)
        }
        #expect(items.count == 0)
        #expect(try FileManager.default.contentsOfDirectory(atPath: url.path).sorted() == names)
    }
}

/// The extension's refusal still reaches the app with its reason, and its unused offer is
/// withdrawn with the connection information.
@Test(arguments: MountWriteRefusal.allCases)
func anOrdinaryWriteRefusalStillExplainsItselfAndLeavesNothing(_ reason: MountWriteRefusal)
    async throws
{
    try await withMachineDirectory { url in
        let items = TestMountItems()
        let store = WriterFixture.store(items, nil)
        let producer = WriterFixture.store(items, nil)
        let disk = try writableDisk(mountID: UUID())
        let reference = try ConnectionResourceReference(descriptor: disk)
        let backend = SystemAttachmentBackend(
            root: url.appending(path: "Mounts"), resources: store,
            mountCommand: { _, _, _ in
                let offer = try #require(
                    try await producer.resolveMount(reference, readOnly: false).1)
                try await offer.refuse(reason)
                throw SystemCommandError.failed(program: "mount", status: 1, detail: "refused\n")
            })
        let bridge = try await backend.bridgeURL(for: #require(disk.mountID))
        await #expect(throws: reason.error) { try await backend.mountBridge(disk, at: bridge) }
        try await backend.discardEmptyBridge(disk, at: bridge)
        #expect(items.count == 0)
    }
}

/// Existing refusal values keep their meaning; a reason this build doesn't know, from another
/// build of the extension, still asks for a read-only connection instead of failing obscurely.
@Test(arguments: ["futureReason", "", nil])
func anUnknownWriteRefusalStillRequiresAReadOnlyConnection(_ value: String?) async throws {
    #expect(
        MountWriteRefusal.allCases.map(\.rawValue) == [
            "geometry", "damagedMap", "hfsPlus", "unsupportedContent",
        ])
    #expect(MountWriteRefusal.hfsPlus.error == .readOnlyHFSPlusRequired)
    #expect(MountWriteRefusal.unsupportedContent.error == .readOnlyContentRequired)
    try await withMachineDirectory { url in
        let items = TestMountItems()
        let store = WriterFixture.store(items, nil)
        let disk = try writableDisk(mountID: UUID())
        let reference = try ConnectionResourceReference(descriptor: disk)
        let backend = SystemAttachmentBackend(
            root: url.appending(path: "Mounts"), resources: store,
            mountCommand: { _, _, _ in
                let producer = WriterFixture.store(items, nil)
                let offer = try #require(
                    try await producer.resolveMount(reference, readOnly: false).1)
                var available = try KeychainMountResourceStore.query(
                    reference, accessGroup: group, identity: .development)
                available[kSecAttrService as String] =
                    ApplicationIdentity.development.bundleIdentifier + ".mount-write-offer"
                available[kSecAttrAccount as String] =
                    reference.account + "/" + offer.id.uuidString
                available[kSecAttrComment as String] = "available"
                var changes: [String: Any] = [kSecAttrComment as String: "refused"]
                changes[kSecValueData as String] =
                    value.map { Data($0.utf8) } ?? Data([0xFF, 0xFE])
                try items.operations.update(available, changes)
                throw SystemCommandError.failed(program: "mount", status: 1, detail: "refused\n")
            })
        let bridge = try await backend.bridgeURL(for: #require(disk.mountID))
        await #expect(throws: AttachmentError.readOnlyGeometryRequired) {
            try await backend.mountBridge(disk, at: bridge)
        }
        try await backend.discardEmptyBridge(disk, at: bridge)
        #expect(items.count == 0)
    }
}

/// Keychain items an earlier development build can leave for a connection whose journal
/// entry it kept because it refused to remove them.
private enum LeftoverRecord: String, CaseIterable, CustomTestStringConvertible {
    case unusedOffer, refusedOffer, consumedOffer, drainedReceipt, firstEnvelope
    var testDescription: String { rawValue }
}

@Test(arguments: LeftoverRecord.allCases)
private func recordsThatInternalBuildsLeftAreRemovedAtTheNextLaunch(_ leftover: LeftoverRecord)
    async throws
{
    let fixture = WriterFixture(machineDirectory: nil)
    let id = UUID()
    let disk = try writableDisk(mountID: id)
    let reference = try ConnectionResourceReference(descriptor: disk)
    let generation = UUID()
    var metadata = try KeychainMountResourceStore.query(
        reference, accessGroup: group, identity: .development)
    metadata[kSecAttrGeneric as String] = Data(generation.uuidString.utf8)
    if leftover == .drainedReceipt { metadata[kSecAttrComment as String] = "drained" }
    let version = leftover == .firstEnvelope ? "KurazunaWrite/1\n" : "KurazunaWrite/2\n"
    let envelope =
        Data((version + generation.uuidString + "\n").utf8)
        + (try KeychainMountResourceStore.encode(disk))
    try fixture.items.operations.add(metadata, envelope)
    if leftover == .unusedOffer || leftover == .refusedOffer {
        var offer = metadata
        offer[kSecAttrService as String] =
            ApplicationIdentity.development.bundleIdentifier + ".mount-write-offer"
        offer[kSecAttrAccount as String] = reference.account + "/" + generation.uuidString
        offer[kSecAttrComment as String] = leftover == .unusedOffer ? "available" : "refused"
        try fixture.items.operations.add(offer, Data())
    }
    let bridge = await fixture.backend.bridgeURL(for: id)
    fixture.journal.save([
        try AttachmentJournalEntry(id: id, descriptor: disk, bridgeURL: bridge, phase: .connected)
    ])
    // The earlier build's mounts are gone; the next launch checks its connections.
    let coordinator = try await fixture.coordinator()
    #expect(await coordinator.recoveryState == .ready)
    #expect(fixture.journal.load().isEmpty && fixture.items.count == 0)
    let next = try await coordinator.connect(writableDisk())
    try await coordinator.eject(next.id)
    #expect(fixture.items.count == 0)
}
