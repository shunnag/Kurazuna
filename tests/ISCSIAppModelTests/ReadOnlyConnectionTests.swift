import Foundation
import ISCSICore
import ISCSINetwork
import ISCSIPlatform
import Testing

@testable import ISCSIAppModel

private final class RecoverySettings: ProfileStorage, @unchecked Sendable {
    private let lock = NSLock()
    private var value: ProfileDocument
    init(_ value: ProfileDocument) { self.value = value }
    func loadOrCreate() -> ProfileDocument { load() }
    func load() -> ProfileDocument { lock.withLock { value } }
    func save(_ value: ProfileDocument) { lock.withLock { self.value = value } }
}

private actor RecoveryCredentials: CredentialStore {
    func save(password: String, context: CredentialContext) throws { throw POSIXError(.EACCES) }
    func credentials(context: CredentialContext) throws -> CHAPCredentials {
        throw POSIXError(.ENOENT)
    }
    func remove(context: CredentialContext) throws { throw POSIXError(.EACCES) }
}

private enum RecoveryFailure: Equatable, Sendable {
    case earlierWrite(NativeWriteOrigin)
    case activeWrite(NativeWriteOrigin)
    case completion, outstandingWrite, unavailableMachineClaim, mountedImage, reservedImage,
        unreadableWriteStatus,
        geometry, damagedPartitionMap, hfsPlusOn4Kn, unsupportedContentOn4Kn,
        targetWriteProtected, invalidEntries, ambiguousGeometry, io, localReadOnly, ownership
    var error: any Error {
        switch self {
        case .completion: AttachmentError.writeCompletionUnavailable
        case .earlierWrite(let origin): NativeWriteAdmissionError.previousPublication(origin)
        case .activeWrite(let origin): NativeWriteAdmissionError.activePublication(origin)
        case .unavailableMachineClaim: NativeWriteAdmissionError.machineClaimUnavailable
        case .mountedImage: NativeWriteAdmissionError.imageWriterMounted
        case .reservedImage: NativeWriteAdmissionError.imageWriterReserved
        case .unreadableWriteStatus: NativeWriteAdmissionError.statusUnavailable
        case .outstandingWrite: NativeWriteAdmissionError.outstandingPublication
        case .geometry: AttachmentError.readOnlyGeometryRequired
        case .damagedPartitionMap: AttachmentError.damagedPartitionMap
        case .hfsPlusOn4Kn: AttachmentError.readOnlyHFSPlusRequired
        case .unsupportedContentOn4Kn: AttachmentError.readOnlyContentRequired
        case .targetWriteProtected: AttachmentError.targetWriteProtected
        case .invalidEntries: DiskImageGeometry.PartitionEntryChecksumError.backup
        case .ambiguousGeometry: DiskImageGeometry.ambiguousSectorUnits
        case .io: POSIXError(.EIO)
        case .localReadOnly: POSIXError(.EROFS)
        case .ownership: AttachmentError.ownershipUnverified
        }
    }
}

private actor RecoveryBackend: AttachmentBackend {
    let failure: RecoveryFailure
    let failReadOnly: Bool
    private(set) var attempts: [ConnectionDescriptor] = []
    private var observations: [UUID: AttachmentInspection] = [:]
    private var retainedWriter: UUID?
    func retainWriter(_ id: UUID) { retainedWriter = id }
    init(_ failure: RecoveryFailure, failReadOnly: Bool) {
        self.failure = failure
        self.failReadOnly = failReadOnly
    }
    func bridgeURL(for id: UUID) -> URL {
        URL(fileURLWithPath: "/unused/ReadOnlyRecovery/\(id)")
    }
    func untrackedBridges(excluding trackedURLs: [URL]) -> [URL] { [] }
    func mountBridge(_ descriptor: ConnectionDescriptor, at bridgeURL: URL) throws {
        attempts.append(descriptor)
        if !descriptor.readOnly || failReadOnly { throw failure.error }
        let id = try #require(descriptor.mountID)
        observations[id] = AttachmentInspection(
            ownership: .verified, attachment: nil, connectionState: .connected)
    }
    func attachImage(_ descriptor: ConnectionDescriptor, at bridgeURL: URL) throws -> DiskAttachment
    {
        let id = try #require(descriptor.mountID)
        let attachment = DiskAttachment(
            device: "/dev/disk900021", volumeURLs: [URL(fileURLWithPath: "/Volumes/Archive")])
        observations[id] = AttachmentInspection(
            ownership: .verified, attachment: attachment, connectionState: .connected)
        return attachment
    }
    func inspectBridge(_ descriptor: ConnectionDescriptor, at bridgeURL: URL) throws
        -> AttachmentInspection
    {
        let id = try #require(descriptor.mountID)
        return observations[id] ?? AttachmentInspection(ownership: .absent, attachment: nil)
    }
    func detachImage(_ attachment: DiskAttachment, descriptor: ConnectionDescriptor, bridgeURL: URL)
        throws
    {
        let id = try #require(descriptor.mountID)
        observations[id] = AttachmentInspection(
            ownership: .verified, attachment: nil, connectionState: .connected)
    }
    func unmountBridge(_ descriptor: ConnectionDescriptor, at bridgeURL: URL) throws {
        observations.removeValue(forKey: try #require(descriptor.mountID))
    }
    func discardEmptyBridge(_ descriptor: ConnectionDescriptor, at bridgeURL: URL) throws {
        if let retainedWriter, descriptor.mountID == retainedWriter {
            throw MountResourceCleanupError(
                underlying: NativeWriteAdmissionError.imageWriterReserved)
        }
    }
}

@MainActor private final class RecoveryExtensionCheck {
    var pause = false
    private(set) var waiting = false
    private var continuation: CheckedContinuation<Void, Never>?
    func check() async -> AppModel.ExtensionState {
        if pause {
            await withCheckedContinuation { continuation in
                self.continuation = continuation
                waiting = true
            }
        }
        return .ready
    }
    func resume() {
        continuation?.resume()
        continuation = nil
        waiting = false
        pause = false
    }
}

@MainActor private func recoveryFixture(
    _ failure: RecoveryFailure = .completion, failReadOnly: Bool = false
) async throws -> (
    AppModel, RecoveryBackend, RecoverySettings, RecoveryExtensionCheck, ServerProfile, FoundDisk
) {
    let identity = try InitiatorIdentity.makeNew()
    let server = try ServerProfile(name: "Storage", portal: Portal("storage.invalid"))
    let document = try ProfileDocument(identity: identity, servers: [server])
    let settings = RecoverySettings(document)
    let credentials = RecoveryCredentials()
    let configuration = try ServerConfiguration(storage: settings, credentials: credentials)
    let backend = RecoveryBackend(failure, failReadOnly: failReadOnly)
    let coordinator = try AttachmentCoordinator(
        backend: backend, journal: MemoryAttachmentJournal())
    try await coordinator.restore()
    let check = RecoveryExtensionCheck()
    let model = AppModel(
        coordinator: coordinator, configuration: configuration, credentials: credentials,
        extensionCheck: { await check.check() })
    model.document = document
    model.selectedServerID = server.id
    model.extensionState = .ready
    model.recoveryComplete = true
    let disk = FoundDisk(
        targetName: "iqn.2026-10.example:recovery",
        inspection: LogicalUnitInspection(
            lun: try LogicalUnit(0),
            result: .success(
                DiskInformation(
                    device: try SCSIInquiry(data: Data([0, 0, 6, 2, 0])),
                    capacity: try DiskCapacity(readCapacity10: Data([0, 0, 7, 255, 0, 0, 2, 0])),
                    isWriteProtected: false))))
    model.choices[model.choiceKey(server, disk.targetName)] = [disk]
    return (model, backend, settings, check, server, disk)
}

@MainActor private func recoveryWait(_ condition: () -> Bool) async throws {
    let deadline = ContinuousClock.now.advanced(by: .seconds(5))
    while !condition(), ContinuousClock.now < deadline {
        try await Task.sleep(for: .milliseconds(2))
    }
    try #require(condition())
}

@MainActor private func failedWritableAttempt(
    _ model: AppModel, server: ServerProfile, disk: FoundDisk
)
    async throws -> ReadOnlyConnectionRequest
{
    model.connect(disk, server: server)
    try await recoveryWait { !model.busy }
    return try #require(model.issue?.readOnlyConnectionRequest)
}

@Test(arguments: [
    RecoveryFailure.completion, .geometry, .damagedPartitionMap, .hfsPlusOn4Kn,
    .unsupportedContentOn4Kn, .outstandingWrite, .unavailableMachineClaim, .mountedImage,
    .reservedImage, .unreadableWriteStatus, .targetWriteProtected,
])
@MainActor
private func explicitReadOnlyRecoveryConnectsOnlyTheRequestedDisk(_ failure: RecoveryFailure)
    async throws
{
    let (model, backend, settings, _, server, disk) = try await recoveryFixture(failure)
    let before = settings.load()
    let request = try await failedWritableAttempt(model, server: server, disk: disk)
    #expect(await backend.attempts.count == 1)
    #expect(model.attached.isEmpty)
    #expect(request.server == server && request.disk == disk && request.identity == before.identity)
    if failure == .targetWriteProtected {
        #expect(
            model.issue?.message
                == String(
                    localized:
                        "The server reports that this disk is write-protected. Connect read-only to view and copy files."
                ))
    }
    // A true-4Kn disk names why it stays read-only, under the same title.
    if failure == .hfsPlusOn4Kn || failure == .unsupportedContentOn4Kn {
        #expect(model.issue?.title == String(localized: "Read-Only Connection Required"))
        #expect(
            model.issue?.message
                == (failure == .hfsPlusOn4Kn
                    ? "This disk uses 4K sectors and contains a Mac OS Extended volume. Kurazuna can write to 4K-sector disks only when every volume other than an EFI system partition is APFS or ExFAT. You can connect read-only to view and copy files."
                    : "Kurazuna can write to 4K-sector disks only when they use a GUID partition map and every volume other than an EFI system partition is APFS or ExFAT. You can connect read-only to view and copy files.")
        )
    }
    model.confirmReadOnlyConnection(request)
    model.confirmReadOnlyConnection(request)
    try await recoveryWait { !model.busy }
    let attempts = await backend.attempts
    #expect(attempts.count == 2 && attempts.map(\.readOnly) == [false, true])
    #expect(attempts[0].targetName == attempts[1].targetName && attempts[0].lun == attempts[1].lun)
    #expect(attempts[0].mountID != attempts[1].mountID)
    #expect(model.issue == nil && model.attached.count == 1)
    #expect(model.attached.first?.descriptor.readOnly == true)
    #expect(
        settings.load().identity == before.identity && settings.load().servers == before.servers)
    model.confirmReadOnlyConnection(request)
    #expect(await backend.attempts.count == 2)
}

/// Without a read-only request to offer, the true-4Kn reasons point to the Connect menu, as the
/// geometry refusal does.
@Test(arguments: [
    (
        AttachmentError.readOnlyHFSPlusRequired,
        "This disk uses 4K sectors and contains a Mac OS Extended volume. Kurazuna can write to 4K-sector disks only when every volume other than an EFI system partition is APFS or ExFAT. To view and copy files, choose Connect Read-Only from the Connect menu."
    ),
    (
        AttachmentError.readOnlyContentRequired,
        "Kurazuna can write to 4K-sector disks only when they use a GUID partition map and every volume other than an EFI system partition is APFS or ExFAT. To view and copy files, choose Connect Read-Only from the Connect menu."
    ),
])
@MainActor
private func trueFourKnReasonsWithoutARequestNameTheConnectMenu(
    _ error: AttachmentError, _ message: String
) {
    let issue = AppIssue(error)
    #expect(issue.readOnlyConnectionRequest == nil)
    #expect(issue.title == String(localized: "Read-Only Connection Required"))
    #expect(issue.message == message)
}

@Test @MainActor private func cancellingReadOnlyRecoveryDoesNotChangeSettingsOrConnect()
    async throws
{
    let (model, backend, settings, _, server, disk) = try await recoveryFixture()
    let request = try await failedWritableAttempt(model, server: server, disk: disk)
    let before = settings.load()
    model.cancelReadOnlyConnection(request)
    model.confirmReadOnlyConnection(request)
    #expect(model.issue == nil && !model.busy && model.attached.isEmpty)
    #expect(await backend.attempts.count == 1)
    #expect(
        settings.load().identity == before.identity && settings.load().servers == before.servers)
}

private enum ChangedRecoveryContext: CaseIterable {
    case server, identity, selection, information, route, recovery, untracked, editor,
        extensionState, busy
}

@Test(arguments: ChangedRecoveryContext.allCases) @MainActor
private func changedReadOnlyRecoveryContextCannotStartAConnection(_ change: ChangedRecoveryContext)
    async throws
{
    let (model, backend, _, _, server, disk) = try await recoveryFixture()
    let request = try await failedWritableAttempt(model, server: server, disk: disk)
    switch change {
    case .server:
        model.document = try ProfileDocument(
            identity: request.identity,
            servers: [ServerProfile(id: server.id, name: "Changed", portal: server.portal)])
    case .identity:
        model.document = try ProfileDocument(identity: .makeNew(), servers: [server])
    case .selection: model.selectedServerID = nil
    case .information:
        model.choices[model.choiceKey(server, disk.targetName)] = [
            FoundDisk(
                targetName: disk.targetName,
                inspection: LogicalUnitInspection(
                    lun: disk.lun, result: .failure(.invalidInformation)))
        ]
    case .route:
        var changed = disk
        changed.connectionAddress = TargetAddress(portal: try Portal("other.invalid"))
        model.choices[model.choiceKey(server, disk.targetName)] = [changed]
    case .recovery: model.recoveryComplete = false
    case .untracked: model.untrackedBridgeURLs = [URL(fileURLWithPath: "/unused/Untracked")]
    case .editor: model.showingServerEditor = true
    case .extensionState: model.extensionState = .disabled
    case .busy: model.busy = true
    }
    model.confirmReadOnlyConnection(request)
    #expect(await backend.attempts.count == 1)
    #expect(model.issue?.readOnlyConnectionRequest == nil)
    #expect(model.issue?.title == String(localized: "The Connection Has Changed"))
    #expect(model.attached.isEmpty)
}

@Test @MainActor private func storedServerChangesAreCheckedAgainBeforeReadOnlyRecovery()
    async throws
{
    let (model, backend, settings, _, server, disk) = try await recoveryFixture()
    let request = try await failedWritableAttempt(model, server: server, disk: disk)
    settings.save(try ProfileDocument(identity: .makeNew(), servers: [server]))
    model.confirmReadOnlyConnection(request)
    try await recoveryWait { !model.busy }
    #expect(await backend.attempts.count == 1)
    #expect(model.issue?.readOnlyConnectionRequest == nil && model.attached.isEmpty)
    #expect(model.issue?.title == String(localized: "The Connection Has Changed"))
}

@Test @MainActor private func readOnlyRecoveryRevalidatesAfterAnExtensionCheck() async throws {
    let (model, backend, _, check, server, disk) = try await recoveryFixture()
    let request = try await failedWritableAttempt(model, server: server, disk: disk)
    check.pause = true
    model.confirmReadOnlyConnection(request)
    try await recoveryWait { check.waiting }
    model.choices.removeAll()
    check.resume()
    try await recoveryWait { !model.busy }
    #expect(await backend.attempts.count == 1)
    #expect(model.issue?.title == String(localized: "The Connection Has Changed"))
    #expect(model.issue?.readOnlyConnectionRequest == nil)
}

@Test(arguments: [
    RecoveryFailure.io, .localReadOnly, .ownership, .invalidEntries, .ambiguousGeometry,
]) @MainActor
private func otherConnectionErrorsNeverOfferReadOnlyRecovery(_ failure: RecoveryFailure)
    async throws
{
    let (model, backend, _, _, server, disk) = try await recoveryFixture(failure)
    model.connect(disk, server: server)
    try await recoveryWait { !model.busy }
    #expect(model.issue != nil && model.issue?.readOnlyConnectionRequest == nil)
    if failure == .invalidEntries || failure == .ambiguousGeometry {
        #expect(model.issue?.title == String(localized: "The Partition Map Couldn’t Be Verified"))
    }
    #expect(await backend.attempts.count == 1)
}

@Test(arguments: [RecoveryFailure.completion, .targetWriteProtected]) @MainActor
private func failedReadOnlyRecoveryDoesNotOfferAnotherRetry(_ failure: RecoveryFailure) async throws
{
    let (model, backend, _, _, server, disk) = try await recoveryFixture(
        failure, failReadOnly: true)
    let request = try await failedWritableAttempt(model, server: server, disk: disk)
    model.confirmReadOnlyConnection(request)
    try await recoveryWait { !model.busy }
    #expect(await backend.attempts.map(\.readOnly) == [false, true])
    #expect(model.issue != nil && model.issue?.readOnlyConnectionRequest == nil)
}

@Test @MainActor private func anotherOperationInvalidatesAPendingReadOnlyRecovery() async throws {
    let (model, backend, _, _, server, disk) = try await recoveryFixture()
    let request = try await failedWritableAttempt(model, server: server, disk: disk)
    model.checkConnections()
    model.confirmReadOnlyConnection(request)
    try await recoveryWait { !model.busy }
    #expect(model.issue?.readOnlyConnectionRequest == nil)
    #expect(await backend.attempts.count == 1)
}

@Test @MainActor private func anotherDiskKeepsTheWritableConnectionChoice() async throws {
    let (model, backend, _, _, server, disk) = try await recoveryFixture()
    let request = try await failedWritableAttempt(model, server: server, disk: disk)
    model.confirmReadOnlyConnection(request)
    try await recoveryWait { !model.busy }
    let other = FoundDisk(
        targetName: "iqn.2026-10.example:other", inspection: disk.inspection)
    model.choices[model.choiceKey(server, other.targetName)] = [other]
    model.connect(other, server: server)
    try await recoveryWait { !model.busy }
    let attempts = await backend.attempts
    #expect(attempts.map(\.readOnly) == [false, true, false])
    #expect(attempts.last?.targetName == other.targetName)
    #expect(model.issue?.readOnlyConnectionRequest?.disk == other)
    #expect(model.attached.count == 1 && model.attached.first?.descriptor.readOnly == true)
}

@Test @MainActor private func connectReadOnlyAppliesOnlyToTheRequestedConnection() async throws {
    let (model, backend, settings, _, server, disk) = try await recoveryFixture()
    let before = settings.load()
    model.connect(disk, server: server, readOnly: true)
    try await recoveryWait { !model.busy }
    // An explicit read-only request never offers a read-only retry of itself.
    #expect(model.issue == nil && model.attached.count == 1)
    #expect(model.attached.first?.descriptor.readOnly == true)
    let other = FoundDisk(
        targetName: "iqn.2026-10.example:writable", inspection: disk.inspection)
    model.choices[model.choiceKey(server, other.targetName)] = [other]
    model.connect(other, server: server)
    try await recoveryWait { !model.busy }
    let attempts = await backend.attempts
    #expect(attempts.map(\.readOnly) == [true, false])
    #expect(attempts.map(\.targetName) == [disk.targetName, other.targetName])
    #expect(model.issue?.readOnlyConnectionRequest?.disk == other)
    #expect(
        settings.load().identity == before.identity && settings.load().servers == before.servers)
}

@Test @MainActor private func aWriteProtectedDiskConnectsReadOnlyWithoutARequest() async throws {
    let (model, backend, _, _, server, disk) = try await recoveryFixture()
    let protected = FoundDisk(
        targetName: "iqn.2026-10.example:protected",
        inspection: LogicalUnitInspection(
            lun: disk.lun,
            result: .success(
                DiskInformation(
                    device: try #require(disk.information).device,
                    capacity: try #require(disk.information).capacity,
                    isWriteProtected: true))))
    model.choices[model.choiceKey(server, protected.targetName)] = [protected]
    model.connect(protected, server: server)
    try await recoveryWait { !model.busy }
    #expect(await backend.attempts.map(\.readOnly) == [true])
    #expect(model.issue == nil && model.attached.first?.descriptor.readOnly == true)
}

@Test(arguments: [false, true]) @MainActor
private func recoveryMessageIdentifiesTheWritableConnection(
    active: Bool
) async throws {
    let origin = try NativeWriteOrigin(
        portal: Portal("[::1]:5511"), targetName: "iqn.2026-10.example:earlier",
        lun: LogicalUnit(addressKey: "c101000000000001"))
    let failure: RecoveryFailure = active ? .activeWrite(origin) : .earlierWrite(origin)
    let (model, backend, _, _, server, disk) = try await recoveryFixture(failure)
    let request = try await failedWritableAttempt(model, server: server, disk: disk)
    let issue = try #require(model.issue)
    #expect(issue.title == String(localized: "Read-Only Connection Required"))
    #expect(issue.message.contains(origin.portal.description))
    #expect(issue.message.contains(origin.targetName))
    #expect(issue.message.contains(origin.lun.displayIdentifier))
    let reason: NativeWriteAdmissionError =
        active ? .activePublication(origin) : .previousPublication(origin)
    #expect(issue.message.contains(reason.guidance))
    #expect(disk.targetName != origin.targetName && disk.lun != origin.lun)
    model.confirmReadOnlyConnection(request)
    try await recoveryWait { !model.busy }
    let attempts = await backend.attempts
    #expect(attempts.map(\.readOnly) == [false, true])
    #expect(attempts.allSatisfy { $0.targetName == disk.targetName && $0.lun == disk.lun })
    #expect(model.attached.count == 1)
}

@Test @MainActor private func recoverReadOnlyWithAnAbsentWriterOnTheSameLUN() async throws {
    let (_, backend, settings, _, server, disk) = try await recoveryFixture()
    let identity = settings.load().identity
    let original = try server.connectionDescriptor(
        initiator: identity, address: TargetAddress(portal: server.portal),
        targetName: disk.targetName, lun: disk.lun, readOnly: false,
        authentication: nil, bindSettings: true)
    let id = UUID()
    let writer = try AttachmentJournalEntry(
        id: id, descriptor: original.assigningMountID(id),
        bridgeURL: await backend.bridgeURL(for: id), phase: .unmountingBridge)
    await backend.retainWriter(id)
    let journal = MemoryAttachmentJournal(entries: [writer])
    let coordinator = try AttachmentCoordinator(backend: backend, journal: journal)
    let credentials = RecoveryCredentials()
    let model = AppModel(
        coordinator: coordinator,
        configuration: try ServerConfiguration(storage: settings, credentials: credentials),
        credentials: credentials, extensionCheck: { .ready })
    await model.load()
    model.issue = nil
    model.choices[model.choiceKey(server, disk.targetName)] = [disk]
    #expect(model.connectionStatusNeedsAttention && !model.canConnect)
    model.connect(disk, server: server)
    try await recoveryWait { !model.busy }
    #expect(await backend.attempts.isEmpty)
    model.connect(disk, server: server, readOnly: true)
    try await recoveryWait { !model.busy }
    let read = try #require(await backend.attempts.first)
    #expect(read.readOnly && read.isid != writer.descriptor.isid && read.mountID != id)
    guard let reader = model.existingConnection(for: disk) else {
        Issue.record("The recovered disk must appear in the normal disk row")
        return
    }
    #expect(reader.id == read.mountID && reader.descriptor.readOnly && !reader.verificationFailed)
    #expect(model.connectionStatusNeedsAttention && !model.canConnect)
    #expect(model.quitWarning.title == String(localized: "Quit Without Ejecting?"))
    #expect(
        model.quitWarning.message
            == String(
                localized:
                    "Read-only disks stay connected when you quit. To disconnect them first, click Cancel and eject them. Write access remains blocked."
            ))
    let snapshot = model.attached
    let readerIndex = try #require(snapshot.firstIndex { $0.id == reader.id })
    let unknown = String(localized: "Connection Status Is Unavailable")
    model.attached[readerIndex].connectionState = .interrupted
    #expect(model.quitWarning.title == unknown)
    model.attached = snapshot
    model.untrackedBridgeURLs = [URL(fileURLWithPath: "/untracked")]
    #expect(model.quitWarning.title == unknown)
    model.untrackedBridgeURLs = []
    let savedReader = try #require(journal.load().first { $0.id == reader.id })
    #expect(savedReader.retainedWriterID == writer.id)
    // A different writer, or a legacy duplicate with no recovery binding, still needs inspection.
    for unrelatedID in [nil, UUID()] {
        let unrelated = try AttachmentJournalEntry(
            id: reader.id, descriptor: read, bridgeURL: reader.bridgeURL, phase: .connected,
            retainedWriterID: unrelatedID)
        let oldJournal = MemoryAttachmentJournal(entries: [writer, unrelated])
        let ambiguous = try AttachmentCoordinator(backend: backend, journal: oldJournal)
        await #expect(throws: MountResourceCleanupError.self) { try await ambiguous.restore() }
        #expect(await ambiguous.recoveryState == .needsInspection)
        #expect(await ambiguous.disks.allSatisfy(\.verificationFailed))
    }
    let reopened = try AttachmentCoordinator(backend: backend, journal: journal)
    await #expect(throws: MountResourceCleanupError.self) { try await reopened.restore() }
    let restored = await reopened.disks
    #expect(restored.count == 2 && restored.first { $0.id == id }?.resourceCleanupError != nil)
    #expect(restored.first { $0.id == reader.id }?.verificationFailed == false)
    await #expect(throws: AttachmentError.recoveryRequired) { try await reopened.connect(original) }
    let retry = try server.connectionDescriptor(
        initiator: identity, address: TargetAddress(portal: server.portal),
        targetName: disk.targetName,
        lun: disk.lun, readOnly: true, authentication: nil, bindSettings: true)
    await #expect(throws: AttachmentError.alreadyConnected) { try await reopened.connect(retry) }
    try await reopened.eject(reader.id)
    #expect(journal.load() == [writer])
    #expect(await backend.attempts.count == 1)
}
