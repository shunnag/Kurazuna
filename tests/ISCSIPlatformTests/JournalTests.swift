import Foundation
import ISCSICore
import Testing

@testable import ISCSIPlatform

private func journalEntry(
    phase: AttachmentPhase = .connected,
    root: URL = URL(fileURLWithPath: "/private/tmp", isDirectory: true), mutual: Bool = false,
    readOnly: Bool = false
) throws -> AttachmentJournalEntry {
    let id = UUID()
    let descriptor = try ConnectionDescriptor(
        profileID: UUID(), portal: Portal("nas.local"),
        initiatorName: "iqn.2026-10.test:initiator", targetName: "iqn.2026-10.test:disk",
        lun: LogicalUnit(addressKey: "4001000000000000"), readOnly: readOnly,
        chapUsername: mutual ? "Mac" : nil,
        isid: [0x80, 1, 2, 3, 4, 5], mountID: id,
        targetCHAPUsername: mutual ? "Server" : nil)
    return try AttachmentJournalEntry(
        id: id, descriptor: descriptor,
        bridgeURL: root.appendingPathComponent(id.uuidString, isDirectory: true), phase: phase)
}

private final class FaultJournal: AttachmentJournal, @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [AttachmentJournalEntry] = []
    private var calls = 0
    private var failureCall: Int?
    private let commitBeforeFailure: Bool
    init(failureCall: Int, commitBeforeFailure: Bool = false) {
        self.failureCall = failureCall
        self.commitBeforeFailure = commitBeforeFailure
    }
    func load() -> [AttachmentJournalEntry] { lock.withLock { entries } }
    func save(_ entries: [AttachmentJournalEntry]) throws {
        try lock.withLock {
            calls += 1
            if calls == failureCall {
                if commitBeforeFailure { self.entries = entries }
                throw POSIXError(.ENOSPC)
            }
            self.entries = entries
        }
    }
    func allowWrites() { lock.withLock { failureCall = nil } }
}

@Test(arguments: [false, true])
func journalFailureBeforeMountPreventsSideEffects(commitBeforeFailure: Bool) async throws {
    let backend = FakeBackend()
    let journal = FaultJournal(failureCall: 1, commitBeforeFailure: commitBeforeFailure)
    let coordinator = try AttachmentCoordinator(backend: backend, journal: journal)
    try await coordinator.restore()
    let entry = try journalEntry()
    await #expect(throws: AttachmentError.self) { try await coordinator.connect(entry.descriptor) }
    #expect(await backend.events.isEmpty)
    #expect(await coordinator.recoveryReady == false)
    journal.allowWrites()
    try await coordinator.restore()
    #expect(await coordinator.disks.isEmpty)
    #expect(await coordinator.recoveryReady)
    #expect(await backend.events == (commitBeforeFailure ? ["discard"] : []))
}

@Test func journalFailureBetweenMountAndAttachStopsBeforeCreatingADevice() async throws {
    let backend = FakeBackend()
    let journal = FaultJournal(failureCall: 2)
    let coordinator = try AttachmentCoordinator(backend: backend, journal: journal)
    try await coordinator.restore()
    await #expect(throws: AttachmentError.self) {
        try await coordinator.connect(journalEntry().descriptor)
    }
    #expect(await backend.events == ["mount"])
    #expect(journal.load().first?.phase == .mountingBridge)
    journal.allowWrites()
    let restored = try AttachmentCoordinator(backend: backend, journal: journal)
    try await restored.restore()
    let records = await restored.disks
    let record = try #require(records.first)
    #expect(record.attachment == nil)
    #expect(record.needsCleanup)
    try await restored.eject(record.id)
    #expect(await backend.events == ["mount", "unmount"])
}

@Test func anImageCreatedBeforeTheFinalSaveIsRecoveredByCurrentIdentity() async throws {
    let backend = FakeBackend()
    let journal = FaultJournal(failureCall: 3)
    let coordinator = try AttachmentCoordinator(backend: backend, journal: journal)
    try await coordinator.restore()
    await #expect(throws: AttachmentError.self) {
        try await coordinator.connect(journalEntry().descriptor)
    }
    #expect(await backend.events == ["mount", "attach"])
    #expect(journal.load().first?.phase == .attachingImage)
    #expect(
        !String(decoding: try JSONEncoder().encode(journal.load()), as: UTF8.self).contains(
            "/dev/disk"))
    journal.allowWrites()
    await backend.present(
        mounted: true,
        image: DiskAttachment(
            device: "/dev/disk7", volumeURLs: [URL(fileURLWithPath: "/Volumes/Archive")]))
    let restored = try AttachmentCoordinator(backend: backend, journal: journal)
    try await restored.restore()
    let records = await restored.disks
    let record = try #require(records.first)
    #expect(record.attachment?.device == "/dev/disk7")
    #expect(!record.needsCleanup)
    try await restored.eject(record.id)
    #expect(await backend.events == ["mount", "attach", "detach", "unmount"])
}

@Test func saveFailureAfterDetachDoesNotProceedToUnmount() async throws {
    let backend = FakeBackend()
    let journal = FaultJournal(failureCall: 5)
    let coordinator = try AttachmentCoordinator(backend: backend, journal: journal)
    try await coordinator.restore()
    let record = try await coordinator.connect(journalEntry().descriptor)
    await #expect(throws: AttachmentError.self) { try await coordinator.eject(record.id) }
    #expect(await backend.events == ["mount", "attach", "detach"])
    #expect(journal.load().first?.phase == .detachingImage)
    journal.allowWrites()
    try await coordinator.restore()
    try await coordinator.eject(record.id)
    #expect(await backend.events == ["mount", "attach", "detach", "unmount"])
}

@Test(arguments: [4, 6], [false, true])
func journalFailureAtEjectionBoundariesPreservesRecoverableIntent(
    failureCall: Int, commitBeforeFailure: Bool
) async throws {
    let backend = FakeBackend()
    let journal = FaultJournal(failureCall: failureCall, commitBeforeFailure: commitBeforeFailure)
    let coordinator = try AttachmentCoordinator(backend: backend, journal: journal)
    try await coordinator.restore()
    let record = try await coordinator.connect(journalEntry().descriptor)
    await #expect(throws: AttachmentError.self) { try await coordinator.eject(record.id) }
    #expect(await coordinator.recoveryReady == false)
    let beforeRecovery = await backend.events
    #expect(
        beforeRecovery
            == (failureCall == 4 ? ["mount", "attach"] : ["mount", "attach", "detach", "unmount"]))
    journal.allowWrites()
    try await coordinator.restore()
    if failureCall == 4 {
        try await coordinator.eject(record.id)
        #expect(await backend.events == ["mount", "attach", "detach", "unmount"])
    } else {
        #expect(await backend.events == beforeRecovery + ["discard"])
    }
    #expect(await coordinator.disks.isEmpty)
    #expect(journal.load().isEmpty)
    #expect(await coordinator.recoveryReady)
}

@Test(arguments: [
    AttachmentPhase.mountingBridge, .attachingImage, .connected, .detachingImage, .unmountingBridge,
])
func disconnectedEntriesAreRemovedWithoutUnmountingAnyVolume(phase: AttachmentPhase) async throws {
    let entry = try journalEntry(phase: phase)
    let journal = MemoryAttachmentJournal(entries: [entry])
    let backend = FakeBackend()
    let coordinator = try AttachmentCoordinator(backend: backend, journal: journal)
    await #expect(throws: AttachmentError.self) {
        try await coordinator.connect(journalEntry().descriptor)
    }
    try await coordinator.restore()
    #expect(await coordinator.disks.isEmpty)
    #expect(journal.load().isEmpty)
    #expect(await backend.events == ["discard"])
}

@Test func conflictingOwnershipIsNeverDetachedOrForgotten() async throws {
    let entry = try journalEntry()
    let journal = MemoryAttachmentJournal(entries: [entry])
    let backend = FakeBackend()
    await backend.present(
        mounted: true, image: DiskAttachment(device: "/dev/disk99", volumeURLs: []),
        ownershipMatches: false)
    let coordinator = try AttachmentCoordinator(backend: backend, journal: journal)
    await #expect(throws: AttachmentError.self) { try await coordinator.restore() }
    await #expect(throws: AttachmentError.self) { try await coordinator.eject(entry.id) }
    #expect(await backend.events.isEmpty)
    #expect(journal.load() == [entry])
    #expect(await coordinator.disks.first?.verificationFailed == true)
    await backend.present(mounted: false)
    try await coordinator.restore()
    #expect(journal.load().isEmpty)
}

@Test func fileJournalRoundTripLeaseAndCorruptionHandling() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(
        UUID().uuidString, isDirectory: true
    ).resolvingSymlinksInPath()
    let root = directory.appendingPathComponent("Mounts", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: directory) }
    var journal: FileAttachmentJournal? = try FileAttachmentJournal(
        directory: directory, bridgeRoot: root)
    #expect(try journal?.load().isEmpty == true)
    let entry = try journalEntry(root: root)
    try journal?.save([entry])
    #expect(try journal?.load() == [entry])
    #expect(throws: POSIXError.self) {
        try FileAttachmentJournal(directory: directory, bridgeRoot: root)
    }
    journal = nil
    let reopened = try FileAttachmentJournal(directory: directory, bridgeRoot: root)
    #expect(try reopened.load() == [entry])
    let attributes = try FileManager.default.attributesOfItem(
        atPath: directory.appendingPathComponent("Connections.json").path)
    #expect((attributes[.posixPermissions] as? NSNumber)?.intValue == 0o600)
    #expect(throws: ProtocolError.self) { try reopened.save([entry, entry]) }
    #expect(throws: ProtocolError.self) { try reopened.save([journalEntry()]) }
    let url = directory.appendingPathComponent("Connections.json")
    try Data("broken journal".utf8).write(to: url)
    #expect(throws: DecodingError.self) { try reopened.load() }
    #expect(try Data(contentsOf: url) == Data("broken journal".utf8))
}

@Test func mutualJournalUsesAVersionThatOlderAppsMustRejectAndRestoresTheIdentity() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        .resolvingSymlinksInPath()
    defer { try? FileManager.default.removeItem(at: directory) }
    let root = directory.appendingPathComponent("Mounts", isDirectory: true)
    var journal: FileAttachmentJournal? = try FileAttachmentJournal(
        directory: directory, bridgeRoot: root)
    let entry = try journalEntry(root: root, mutual: true)
    try journal?.save([entry])
    let bytes = try Data(contentsOf: directory.appendingPathComponent("Connections.json"))
    let json = try #require(JSONSerialization.jsonObject(with: bytes) as? [String: Any])
    #expect(json["version"] as? Int == 2)
    journal = nil
    let reopened = try FileAttachmentJournal(directory: directory, bridgeRoot: root)
    #expect(try reopened.load() == [entry])
    #expect(try reopened.load().first?.descriptor.targetCHAPUsername == "Server")
    try reopened.save([])
    let empty = try Data(contentsOf: directory.appendingPathComponent("Connections.json"))
    #expect(
        try (JSONSerialization.jsonObject(with: empty) as? [String: Any])?["version"] as? Int == 1)
}

@Test(arguments: ["symlink", "permissions", "size"])
func fileJournalRejectsUnsafeInputWithoutChangingIt(_ fault: String) throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(
        UUID().uuidString, isDirectory: true
    ).resolvingSymlinksInPath()
    defer { try? FileManager.default.removeItem(at: directory) }
    let journal = try FileAttachmentJournal(
        directory: directory, bridgeRoot: directory.appendingPathComponent("Mounts"))
    let url = directory.appendingPathComponent("Connections.json")
    let target = directory.appendingPathComponent("untouched")
    let original = Data("preserve this file".utf8)
    try original.write(to: target)
    if fault == "symlink" {
        try FileManager.default.createSymbolicLink(at: url, withDestinationURL: target)
        #expect(throws: POSIXError.self) { try journal.load() }
        #expect(try FileManager.default.destinationOfSymbolicLink(atPath: url.path) == target.path)
    } else {
        try original.write(to: url)
        try FileManager.default.setAttributes(
            [.posixPermissions: fault == "permissions" ? 0o644 : 0o600], ofItemAtPath: url.path)
        if fault == "permissions" {
            #expect(throws: POSIXError(.EACCES)) { try journal.load() }
            #expect(try Data(contentsOf: url) == original)
        } else {
            let file = try FileHandle(forWritingTo: url)
            try file.truncate(atOffset: 1_048_577)
            try file.close()
            #expect(throws: ProtocolError.self) { try journal.load() }
            #expect(
                (try FileManager.default.attributesOfItem(atPath: url.path)[.size] as? NSNumber)?
                    .intValue == 1_048_577)
        }
    }
    #expect(try Data(contentsOf: target) == original)
}

@Test func replacingTheJournalDirectoryInvalidatesItsLease() throws {
    let parent = FileManager.default.temporaryDirectory.appendingPathComponent(
        UUID().uuidString, isDirectory: true
    ).resolvingSymlinksInPath()
    let directory = parent.appendingPathComponent("Journal", isDirectory: true)
    defer { try? FileManager.default.removeItem(at: parent) }
    let journal = try FileAttachmentJournal(
        directory: directory, bridgeRoot: parent.appendingPathComponent("Mounts"))
    try FileManager.default.moveItem(
        at: directory, to: parent.appendingPathComponent("OldJournal", isDirectory: true))
    try FileManager.default.createDirectory(
        at: directory, withIntermediateDirectories: false,
        attributes: [.posixPermissions: 0o700])
    #expect(throws: POSIXError(.ESTALE)) { try journal.load() }
    #expect(throws: POSIXError(.ESTALE)) { try journal.save([]) }
    #expect(
        !FileManager.default.fileExists(
            atPath: directory.appendingPathComponent("Connections.json").path))
}

@Test func aSerializedConnectionIsRecoveredWithoutAStoredDeviceNumber() async throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(
        UUID().uuidString, isDirectory: true
    ).resolvingSymlinksInPath()
    defer { try? FileManager.default.removeItem(at: directory) }
    let journal = try FileAttachmentJournal(
        directory: directory, bridgeRoot: URL(fileURLWithPath: "/private/tmp", isDirectory: true))
    let entry = try journalEntry(phase: .attachingImage)
    try journal.save([entry])
    let serialized = try String(
        contentsOf: directory.appendingPathComponent("Connections.json"), encoding: .utf8)
    #expect(!serialized.contains("/dev/disk"))
    let backend = FakeBackend()
    await backend.present(
        mounted: true, image: DiskAttachment(device: "/dev/disk7", volumeURLs: []))
    let coordinator = try AttachmentCoordinator(backend: backend, journal: journal)
    try await coordinator.restore()
    #expect(await coordinator.disks.first?.descriptor.lun.addressKey == "4001000000000000")
    #expect(await coordinator.disks.first?.attachment?.device == "/dev/disk7")
    #expect(try journal.load().first?.phase == .connected)
    try await coordinator.eject(entry.id)
    #expect(try journal.load().isEmpty)
}

private final class PublicationObserver: NativePublicationObserving, @unchecked Sendable {
    let identifier: String
    private let lock = NSLock()
    private var held: Set<UUID> = []
    private var available = true
    init(identifier: String = "dev.test.controller") { self.identifier = identifier }
    func hold(_ id: UUID) { _ = lock.withLock { held.insert(id) } }
    func release(_ id: UUID) { _ = lock.withLock { held.remove(id) } }
    func disconnect() { lock.withLock { available = false } }
    func publicationIsAbsent(for id: UUID) throws -> Bool {
        try lock.withLock {
            guard available else { throw POSIXError(.ENXIO) }
            return !held.contains(id)
        }
    }
}

private actor FixtureNativeSession: NativeForceEjectingSession {
    let descriptor: ConnectionDescriptor
    let controller: PublicationObserver
    nonisolated let readOnly: Bool
    var busy = true
    var ejectError: POSIXErrorCode?
    var inspectionError: AttachmentError?
    var nextInspectionPause: HealthInspectionPause?
    private(set) var ejectionAttempts = 0
    var connectionState = DiskConnectionState.connected
    init(
        _ descriptor: ConnectionDescriptor, _ controller: PublicationObserver, readOnly: Bool? = nil
    ) {
        self.readOnly = readOnly ?? descriptor.readOnly
        self.descriptor = descriptor
        self.controller = controller
    }
    func inspection() async throws -> AttachmentInspection {
        if let inspectionError { throw inspectionError }
        let observation = try AttachmentInspection(
            ownership: .verified, attachment: DiskAttachment(device: "/dev/disk9", volumeURLs: []),
            connectionState: connectionState,
            connectionRoute: ConnectionRouteReport(
                resourceIdentity: descriptor.resourceIdentity, connectedPortal: descriptor.portal,
                contactedPortals: [descriptor.portal], permanentRedirects: [], creationOrder: 1))
        if let pause = nextInspectionPause {
            nextInspectionPause = nil
            await pause.started.signal()
            await pause.release.wait()
        }
        return observation
    }
    func eject() throws {
        ejectionAttempts += 1
        if let ejectError { throw POSIXError(ejectError) }
        guard !busy else { throw POSIXError(.EBUSY) }
        controller.release(try #require(descriptor.mountID))
    }
    func allowUnmount() { busy = false }
    func interrupt(_ state: DiskConnectionState = .interrupted) { connectionState = state }
    func rejectEjection(_ error: POSIXErrorCode) { ejectError = error }
    func replaceMedium() { inspectionError = .imageIdentityChanged }
    func pauseNextInspection(_ pause: HealthInspectionPause) { nextInspectionPause = pause }
    func releaseIdentity() throws -> NativeSCSIReleaseIdentity {
        let medium = try NativeSCSIMedia(
            registryID: 101,
            properties: [
                "BSD Name": "disk9", "Whole": true, "Writable": !readOnly, "Size": 512 * 1_048_576,
                "Preferred Block Size": 4096,
            ])
        return NativeSCSIReleaseIdentity(
            controller: controller.identifier, connection: try #require(descriptor.mountID),
            medium: medium,
            topology: NativeUnmountTopology(physical: "disk9", stores: [:], containers: [:]),
            members: ["/dev/disk9": 101, "/dev/disk10s1": 102])
    }
    func forceEject(
        _ confirmation: NativeSCSIReleaseIdentity, reportsLostConnection: Bool,
        beforeReleasing: @Sendable () async throws -> Void
    ) async throws {
        guard try confirmation == releaseIdentity(),
            reportsLostConnection == (connectionState != .connected)
        else { throw AttachmentError.imageIdentityChanged }
        try await beforeReleasing()
        controller.release(confirmation.connection)
    }
}

@Test func independentNativeConnectionsKeepTheirOwnSessionInTheJournal() async throws {
    let server = try ServerProfile(name: "Archive", portal: Portal("nas.local"))
    let identity = try InitiatorIdentity.makeNew()
    func request(readOnly: Bool) throws -> ConnectionDescriptor {
        try server.connectionDescriptor(
            initiator: identity, address: TargetAddress(portal: server.portal),
            targetName: "iqn.2026-10.test:archive", lun: LogicalUnit(4), readOnly: readOnly,
            authentication: nil, bindSettings: true)
    }
    let journal = MemoryAttachmentJournal()
    let observer = PublicationObserver()
    let coordinator = try AttachmentCoordinator(
        backend: FakeBackend(), journal: journal, nativeController: observer)
    try await coordinator.restore()
    let legacy = try request(readOnly: false)
    var sessions = Set<Data>()
    for readOnly in [false, true, true, false] {
        let base = try request(readOnly: readOnly)
        let selected = try await coordinator.withNativePublication(for: base) { selected in
            let stored = try #require(journal.load().first)
            #expect(stored.descriptor == selected)
            #expect(try ConnectionDescriptor(resourceURL: selected.resourceURL) == selected)
            return selected
        }
        #expect(selected.isid != legacy.isid)
        #expect(selected.initiatorName == legacy.initiatorName && selected.lun == legacy.lun)
        #expect(sessions.insert(Data(selected.isid)).inserted)
        let resumed = try await coordinator.withNativePublication(for: selected) { $0 }
        #expect(resumed == selected)
    }
    let id = UUID()
    let fsKit = try legacy.assigningMountID(id)
    #expect(fsKit.isid == legacy.isid)
    #expect(try fsKit.assigningMountID(id, nativeSession: true) == fsKit)
    let reader = try request(readOnly: true)
    #expect(
        try reader.assigningMountID(id, nativeSession: true).isid
            != legacy.assigningMountID(id, nativeSession: true).isid)
    let disk = try await coordinator.connectNative(reader) { selected in
        observer.hold(try #require(selected.mountID))
        let session = FixtureNativeSession(selected, observer)
        await session.allowUnmount()
        return session
    }
    #expect(disk.descriptor.isid != reader.isid)
    #expect(journal.load().first?.descriptor == disk.descriptor)
    try await coordinator.eject(disk.id)
}

@Test(arguments: [false, true])
func nativeForcedReleaseRequiresFreshConsentForTheObservedDiskAndHealth(connectionFails: Bool)
    async throws
{
    let entry = try journalEntry(readOnly: true)
    let backend = FakeBackend()
    let journal = MemoryAttachmentJournal()
    let observer = PublicationObserver()
    let coordinator = try AttachmentCoordinator(
        backend: backend, journal: journal, nativeController: observer)
    try await coordinator.restore()
    let session = FixtureNativeSession(entry.descriptor, observer)
    let disk = try await coordinator.connectNative(entry.descriptor) { _ in
        observer.hold(entry.id)
        return session
    }
    #expect(await !coordinator.canPrepareForceEjection(disk.id))
    await #expect(throws: POSIXError(.EBUSY)) { try await coordinator.eject(disk.id) }
    let first = try await coordinator.prepareForceEjection(disk.id)
    #expect(!first.reportsLostConnection)
    let binding = try #require(first.release.native)
    try binding.validateMembers(binding.members, beforeFirstUnmount: true)
    try binding.validateMembers(["/dev/disk9": 101], beforeFirstUnmount: false)
    #expect(throws: AttachmentError.imageIdentityChanged) {
        try binding.validateMembers(["/dev/disk9": 101], beforeFirstUnmount: true)
    }
    #expect(throws: AttachmentError.imageIdentityChanged) {
        try binding.validateMembers(
            ["/dev/disk9": 101, "/dev/disk10s1": 501], beforeFirstUnmount: false)
    }
    await coordinator.cancelForceEjection(first)
    await #expect(throws: AttachmentError.recoveryRequired) {
        try await coordinator.forceEject(first)
    }
    var current = try await coordinator.prepareForceEjection(disk.id)
    if connectionFails {
        let stale = current
        await session.interrupt()
        await #expect(throws: AttachmentError.imageIdentityChanged) {
            try await coordinator.forceEject(stale)
        }
        #expect(journal.load().count == 1)
        current = try await coordinator.prepareForceEjection(disk.id)
    }
    let confirmed = current
    #expect(confirmed.reportsLostConnection == connectionFails)
    try await coordinator.forceEject(confirmed)
    await #expect(throws: AttachmentError.recoveryRequired) {
        try await coordinator.forceEject(confirmed)
    }
    #expect(journal.load().isEmpty)
    #expect(await backend.events.isEmpty)
}

@Test(arguments: [DiskConnectionState.interrupted, .closed])
func nativeFailureAtFirstInspectionKeepsTheVerifiedDisk(_ state: DiskConnectionState) async throws {
    let entry = try journalEntry(readOnly: false)
    let journal = MemoryAttachmentJournal()
    let observer = PublicationObserver()
    let coordinator = try AttachmentCoordinator(
        backend: FakeBackend(), journal: journal, nativeController: observer)
    try await coordinator.restore()
    let session = FixtureNativeSession(entry.descriptor, observer)
    await session.interrupt(state)
    await session.allowUnmount()
    await #expect(throws: AttachmentError.connectionInterrupted) {
        try await coordinator.connectNative(entry.descriptor) { _ in
            observer.hold(entry.id)
            return session
        }
    }
    #expect(await session.ejectionAttempts == 0)
    #expect(try !observer.publicationIsAbsent(for: entry.id))
    #expect(journal.load().first?.id == entry.id)
    let disk = try #require(await coordinator.disks.first)
    #expect(disk.connectionState == state && disk.ownsNativePublication && !disk.needsCleanup)
    #expect(disk.offersForcedRelease)
    let request = try await coordinator.prepareForceEjection(entry.id)
    try await coordinator.forceEject(request)
    #expect(journal.load().isEmpty)
}

@Test func checkingNativeOwnershipAfterAnIOErrorPreservesHealthAndInvalidatesOldConsent()
    async throws
{
    let entry = try journalEntry(readOnly: false)
    // Connect saves intent and ownership. Observing an I/O failure does not change either.
    let journal = FaultJournal(failureCall: 3)
    let observer = PublicationObserver()
    let coordinator = try AttachmentCoordinator(
        backend: FakeBackend(), journal: journal, nativeController: observer)
    try await coordinator.restore()
    let session = FixtureNativeSession(entry.descriptor, observer)
    let disk = try await coordinator.connectNative(entry.descriptor) { _ in
        observer.hold(entry.id)
        return session
    }
    let pause = HealthInspectionPause()
    await session.pauseNextInspection(pause)
    let refresh = Task { await coordinator.refreshHealth() }
    await pause.started.wait()
    await session.interrupt()
    await session.rejectEjection(.EIO)
    await #expect(throws: POSIXError(.EIO)) { try await coordinator.eject(disk.id) }
    await pause.release.signal()
    await refresh.value
    let failed = try #require(await coordinator.disks.first)
    #expect(!failed.needsCleanup && failed.connectionState == .interrupted)
    #expect(await coordinator.recoveryReady)
    journal.allowWrites()
    let old = try await coordinator.prepareForceEjection(disk.id)
    try await coordinator.restore()
    #expect(await coordinator.recoveryReady)
    let checked = try #require(await coordinator.disks.first)
    #expect(checked.ownsNativePublication && !checked.needsCleanup)
    #expect(checked.connectionState == .interrupted && checked.offersForcedRelease)
    #expect(checked.attachment?.device == disk.attachment?.device)
    await #expect(throws: AttachmentError.recoveryRequired) {
        try await coordinator.forceEject(old)
    }
    #expect(try !observer.publicationIsAbsent(for: disk.id))
    #expect(journal.load().first?.phase == .nativePublication)
    let fresh = try await coordinator.prepareForceEjection(disk.id)
    try await coordinator.forceEject(fresh)
    #expect(await session.ejectionAttempts == 1)
    #expect(journal.load().isEmpty)
}

@Test func failedNativeEjectionRequiresFreshProofWhenTheMediumChanges() async throws {
    let entry = try journalEntry(readOnly: false)
    let journal = MemoryAttachmentJournal()
    let observer = PublicationObserver()
    let coordinator = try AttachmentCoordinator(
        backend: FakeBackend(), journal: journal, nativeController: observer)
    try await coordinator.restore()
    let session = FixtureNativeSession(entry.descriptor, observer)
    let disk = try await coordinator.connectNative(entry.descriptor) { _ in
        observer.hold(entry.id)
        return session
    }
    await session.interrupt()
    await coordinator.refreshHealth()
    let old = try await coordinator.prepareForceEjection(disk.id)
    await session.replaceMedium()
    await session.rejectEjection(.EIO)
    await #expect(throws: POSIXError(.EIO)) { try await coordinator.eject(disk.id) }
    let current = try #require(await coordinator.disks.first)
    #expect(current.verificationFailed && current.connectionState == .unknown)
    #expect(await coordinator.recoveryState == .needsInspection)
    await #expect(throws: AttachmentError.recoveryRequired) {
        try await coordinator.forceEject(old)
    }
    await #expect(throws: AttachmentError.imageIdentityChanged) {
        try await coordinator.prepareForceEjection(disk.id)
    }
    #expect(try !observer.publicationIsAbsent(for: entry.id))
    #expect(journal.load().first?.id == entry.id)
}

@Test func nativeFailureBeforeNormalEjectionKeepsTheDiskUntilFreshConfirmation() async throws {
    let entry = try journalEntry(readOnly: false)
    let journal = MemoryAttachmentJournal()
    let observer = PublicationObserver()
    let coordinator = try AttachmentCoordinator(
        backend: FakeBackend(), journal: journal, nativeController: observer)
    try await coordinator.restore()
    let session = FixtureNativeSession(entry.descriptor, observer)
    let disk = try await coordinator.connectNative(entry.descriptor) { _ in
        observer.hold(entry.id)
        return session
    }
    await session.interrupt()
    await coordinator.refreshHealth()
    #expect(await coordinator.disks.first?.connectionState == .interrupted)
    #expect(await coordinator.canPrepareForceEjection(disk.id))
    let first = try await coordinator.prepareForceEjection(disk.id)
    await coordinator.cancelForceEjection(first)
    await #expect(throws: AttachmentError.recoveryRequired) {
        try await coordinator.forceEject(first)
    }
    #expect(try !observer.publicationIsAbsent(for: disk.id))
    #expect(journal.load().first?.phase == .nativePublication)
    let confirmed = try await coordinator.prepareForceEjection(disk.id)
    #expect(confirmed.id != first.id && confirmed.reportsLostConnection)
    try await coordinator.forceEject(confirmed)
    #expect(try observer.publicationIsAbsent(for: disk.id))
    #expect(journal.load().isEmpty)
}

@Test(arguments: [false, true])
func nativeSessionSurvivesHealthRecoveryAndBusyEjection(readOnly: Bool) async throws {
    let entry = try journalEntry(readOnly: readOnly)
    let backend = FakeBackend()
    let journal = MemoryAttachmentJournal()
    let observer = PublicationObserver()
    let coordinator = try AttachmentCoordinator(
        backend: backend, journal: journal, nativeController: observer)
    try await coordinator.restore()
    let session = FixtureNativeSession(entry.descriptor, observer)
    let disk = try await coordinator.connectNative(entry.descriptor) { descriptor in
        #expect(descriptor == entry.descriptor)
        #expect(journal.load().first?.phase == .nativePublication)
        observer.hold(entry.id)
        return session
    }
    #expect(disk.phase == .connected && disk.connectionState == .connected)
    #expect(disk.ownsNativePublication)
    #expect(journal.load().first?.phase == .nativePublication)
    await coordinator.refreshHealth()
    try await coordinator.restore()
    await #expect(throws: AttachmentError.alreadyConnected) {
        try await coordinator.connect(entry.descriptor)
    }
    await #expect(throws: POSIXError(.EBUSY)) { try await coordinator.eject(disk.id) }
    #expect(await coordinator.disks.first?.needsCleanup == false)
    #expect(await coordinator.disks.first?.ownsNativePublication == true)
    #expect(await coordinator.recoveryReady)
    await session.allowUnmount()
    try await coordinator.eject(disk.id)
    #expect(journal.load().isEmpty)
    #expect(await backend.events.isEmpty)
}

@Test(arguments: [false, true])
func nativeSessionRejectsDifferentPublishedAccess(readOnly: Bool) async throws {
    let entry = try journalEntry(readOnly: readOnly)
    let journal = MemoryAttachmentJournal()
    let observer = PublicationObserver()
    let coordinator = try AttachmentCoordinator(
        backend: FakeBackend(), journal: journal, nativeController: observer)
    try await coordinator.restore()
    let session = FixtureNativeSession(entry.descriptor, observer, readOnly: !readOnly)
    await session.allowUnmount()
    await #expect(throws: AttachmentError.ownershipUnverified) {
        try await coordinator.connectNative(entry.descriptor) { _ in
            observer.hold(entry.id)
            return session
        }
    }
    #expect(journal.load().isEmpty)
    #expect(try observer.publicationIsAbsent(for: entry.id))
}

private func nativeRecord(
    _ entry: AttachmentJournalEntry, identifier: String? = "dev.test.controller"
) throws -> AttachmentJournalEntry {
    try AttachmentJournalEntry(
        id: entry.id, descriptor: entry.descriptor, bridgeURL: entry.bridgeURL,
        phase: .nativePublication, nativeControllerIdentifier: identifier)
}

@Test func recoveryReaderJournalPreservesItsWriterBindingAcrossRelaunch() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(
        UUID().uuidString, isDirectory: true
    ).resolvingSymlinksInPath()
    defer { try? FileManager.default.removeItem(at: directory) }
    let root = directory.appendingPathComponent("Mounts", isDirectory: true)
    let reader = try journalEntry(root: root, readOnly: true)
    let writer = try journalEntry(root: root)
    let linked = try AttachmentJournalEntry(
        id: reader.id, descriptor: reader.descriptor, bridgeURL: reader.bridgeURL,
        phase: .connected, retainedWriterID: writer.id)
    #expect(throws: ProtocolError.self) {
        try AttachmentJournalEntry(
            id: writer.id, descriptor: writer.descriptor, bridgeURL: writer.bridgeURL,
            phase: .connected, retainedWriterID: reader.id)
    }
    #expect(throws: ProtocolError.self) {
        try AttachmentJournalEntry(
            id: reader.id, descriptor: reader.descriptor, bridgeURL: reader.bridgeURL,
            phase: .connected, retainedWriterID: reader.id)
    }
    do {
        let journal = try FileAttachmentJournal(directory: directory, bridgeRoot: root)
        try journal.save([writer, linked])
    }
    let journal = try FileAttachmentJournal(directory: directory, bridgeRoot: root)
    #expect(try journal.load() == [writer, linked])
    let file = directory.appendingPathComponent("Connections.json")
    var encoded = try #require(
        JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
    #expect(encoded["version"] as? Int == 4)
    encoded["version"] = 3
    try JSONSerialization.data(withJSONObject: encoded).write(to: file)
    #expect(throws: ProtocolError.self) { try journal.load() }
    try journal.save([writer])
    #expect(try journal.load() == [writer])
}

@Test func nativeJournalPreservesBackendAcrossRelaunchAndRejectsInconsistentVersions() throws {
    let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        .resolvingSymlinksInPath()
    defer { try? FileManager.default.removeItem(at: directory) }
    let root = directory.appendingPathComponent("Mounts", isDirectory: true)
    let file = directory.appendingPathComponent("Connections.json")
    let native = try nativeRecord(journalEntry(root: root))
    let fs = try journalEntry(root: root, mutual: true)
    var lease: FileAttachmentJournal? = try FileAttachmentJournal(
        directory: directory, bridgeRoot: root)
    try lease?.save([fs, native])
    lease = nil
    let journal = try FileAttachmentJournal(directory: directory, bridgeRoot: root)
    #expect(try journal.load() == [fs, native])
    var json = try #require(
        JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])
    #expect(json["version"] as? Int == 3)
    for version in [1, 2] {
        json["version"] = version
        try JSONSerialization.data(withJSONObject: json).write(to: file)
        #expect(throws: ProtocolError.self) { try journal.load() }
    }
    for invalid in [nil, "", ".controller", "dev..controller", "dev/test.controller", "dev.test"]
        as [String?]
    {
        #expect(throws: ProtocolError.self) { try nativeRecord(fs, identifier: invalid) }
    }
    #expect(throws: ProtocolError.self) {
        try AttachmentJournalEntry(
            id: fs.id, descriptor: fs.descriptor, bridgeURL: fs.bridgeURL,
            phase: .connected, nativeControllerIdentifier: "dev.test.controller")
    }
    try journal.save([fs])
    #expect(
        try (JSONSerialization.jsonObject(with: Data(contentsOf: file)) as? [String: Any])?[
            "version"] as? Int == 2)
}

@Test func liveNativeRecordSurvivesRelaunchAndCanOnlyBeForgottenAfterRelease() async throws {
    let record = try nativeRecord(journalEntry())
    let journal = MemoryAttachmentJournal(entries: [record])
    let backend = FakeBackend()
    let observer = PublicationObserver()
    observer.hold(record.id)
    for controller in [nil, PublicationObserver(identifier: "dev.other.controller"), observer]
        as [PublicationObserver?]
    {
        let recovery = try AttachmentCoordinator(
            backend: backend, journal: journal, nativeController: controller)
        await #expect(throws: AttachmentError.self) { try await recovery.restore() }
        await #expect(throws: AttachmentError.self) { try await recovery.eject(record.id) }
        await #expect(throws: AttachmentError.self) {
            try await recovery.prepareForceEjection(record.id)
        }
        #expect(journal.load() == [record])
        #expect(await recovery.disks.first?.verificationFailed == true)
        #expect(await backend.events.isEmpty)
    }
    observer.release(record.id)
    observer.hold(UUID())
    let recovery = try AttachmentCoordinator(
        backend: backend, journal: journal, nativeController: observer)
    try await recovery.restore()
    #expect(await recovery.recoveryReady)
    #expect(journal.load().isEmpty)
    #expect(await backend.events.isEmpty)
}

@Test func nativePublicationReservesLUNAndPersistsIntentBeforeOpening() async throws {
    let entry = try journalEntry()
    let backend = FakeBackend()
    let journal = MemoryAttachmentJournal()
    let observer = PublicationObserver()
    let coordinator = try AttachmentCoordinator(
        backend: backend, journal: journal, nativeController: observer)
    try await coordinator.restore()
    let actual = try await coordinator.withNativePublication(for: entry.descriptor) { connection in
        #expect(connection.mountID == entry.id)
        let record = try #require(journal.load().first)
        #expect(
            record.phase == .nativePublication
                && record.nativeControllerIdentifier == observer.identifier)
        observer.hold(record.id)
        await #expect(throws: AttachmentError.alreadyConnected) {
            try await coordinator.connect(connection)
        }
        await #expect(throws: AttachmentError.alreadyConnected) {
            try await coordinator.withNativePublication(for: connection) { _ in
                Issue.record("duplicate publisher")
            }
        }
        await #expect(throws: ProtocolError.busy) { try await coordinator.restore() }
        observer.release(record.id)
        return connection.mountID
    }
    #expect(actual == entry.id && journal.load().isEmpty)
    #expect(await backend.events.isEmpty)
}

@Test func uncertainNativeReleaseKeepsIntentAndPreservesOperationError() async throws {
    let entry = try journalEntry()
    let backend = FakeBackend()
    let journal = MemoryAttachmentJournal()
    let observer = PublicationObserver()
    let coordinator = try AttachmentCoordinator(
        backend: backend, journal: journal, nativeController: observer)
    try await coordinator.restore()
    await #expect(throws: POSIXError(.ERANGE)) {
        try await coordinator.withNativePublication(for: entry.descriptor) { _ in
            observer.disconnect()
            throw POSIXError(.ERANGE)
        }
    }
    #expect(journal.load().first?.id == entry.id)
    #expect(await coordinator.disks.first?.verificationFailed == true)
    #expect(await backend.events.isEmpty)
}

@Test func failedNativeIntentSavePreventsPublication() async throws {
    let journal = FaultJournal(failureCall: 1, commitBeforeFailure: true)
    let backend = FakeBackend()
    let coordinator = try AttachmentCoordinator(
        backend: backend, journal: journal, nativeController: PublicationObserver())
    try await coordinator.restore()
    await #expect(throws: AttachmentError.self) {
        try await coordinator.withNativePublication(for: journalEntry().descriptor) { _ in
            Issue.record("publisher ran after a failed save")
        }
    }
    #expect(journal.load().first?.phase == .nativePublication)
    journal.allowWrites()
    try await coordinator.restore()
    #expect(journal.load().isEmpty)
    #expect(await backend.events.isEmpty)
}
