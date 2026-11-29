import Foundation
import ISCSICore
import Testing

@testable import ISCSIPlatform

actor HealthSignal {
    private var signalled = false
    private var waiters: [CheckedContinuation<Void, Never>] = []
    func wait() async {
        if signalled { return }
        await withCheckedContinuation { waiters.append($0) }
    }
    func signal() {
        signalled = true
        for waiter in waiters { waiter.resume() }
        waiters.removeAll()
    }
}

struct HealthInspectionPause: Sendable {
    let started = HealthSignal()
    let release = HealthSignal()
}

private final class HealthJournal: AttachmentJournal, @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [AttachmentJournalEntry] = []
    private var saves = 0
    var saveCount: Int { lock.withLock { saves } }
    func load() -> [AttachmentJournalEntry] { lock.withLock { entries } }
    func save(_ entries: [AttachmentJournalEntry]) {
        lock.withLock {
            self.entries = entries
            saves += 1
        }
    }
}

private func healthDescriptor(readOnly: Bool = false) throws -> ConnectionDescriptor {
    try ConnectionDescriptor(
        profileID: UUID(), portal: Portal("nas.local"),
        initiatorName: "iqn.2026-10.test:initiator", targetName: "iqn.2026-10.test:disk",
        lun: LogicalUnit(0), readOnly: readOnly, isid: [0x80, 1, 2, 3, 4, 5])
}

private func healthConnection() async throws
    -> (FakeBackend, HealthJournal, AttachmentCoordinator, AttachedDisk)
{
    let backend = FakeBackend()
    let journal = HealthJournal()
    let coordinator = try AttachmentCoordinator(backend: backend, journal: journal)
    try await coordinator.restore()
    let record = try await coordinator.connect(healthDescriptor())
    return (backend, journal, coordinator, record)
}

@Test(arguments: [DiskConnectionState.interrupted, .closed, .unknown, .connected])
func healthRefreshDoesNotWriteOrForgetTheMountedDisk(state: DiskConnectionState) async throws {
    let (backend, journal, coordinator, record) = try await healthConnection()
    let entries = journal.load()
    let saves = journal.saveCount
    await backend.setConnectionState(state)
    await coordinator.refreshHealth()
    let disks = await coordinator.disks
    let updated = try #require(disks.first)
    #expect(updated.connectionState == state)
    #expect(updated.phase == .connected && !updated.verificationFailed)
    #expect(updated.attachment == record.attachment)
    #expect(journal.load() == entries && journal.saveCount == saves)
    #expect(await backend.events == ["mount", "attach"])
    try await coordinator.eject(record.id)
    #expect(await coordinator.disks.isEmpty)
}

@Test(arguments: [false, true])
func aFailedHealthInspectionRetainsTheRecordAndRequiresVerification(transportError: Bool)
    async throws
{
    let (backend, journal, coordinator, record) = try await healthConnection()
    let saved = journal.load()
    if transportError {
        await backend.setInspectionFailure(true)
    } else {
        await backend.present(mounted: true, image: record.attachment, ownershipMatches: false)
    }
    await coordinator.refreshHealth()
    #expect(await coordinator.disks.first?.verificationFailed == true)
    #expect(journal.load() == saved)
    #expect(await backend.events == ["mount", "attach"])
    await #expect(throws: AttachmentError.recoveryRequired) {
        try await coordinator.connect(record.descriptor)
    }
}

@Test func aHealthRefreshCannotResurrectAnEjectedConnection() async throws {
    let (backend, journal, coordinator, record) = try await healthConnection()
    let pause = HealthInspectionPause()
    await backend.pauseNextInspection(pause)
    let refresh = Task { await coordinator.refreshHealth() }
    await pause.started.wait()
    try await coordinator.eject(record.id)
    await pause.release.signal()
    await refresh.value
    #expect(await coordinator.disks.isEmpty)
    #expect(journal.load().isEmpty)
    #expect(await backend.events == ["mount", "attach", "detach", "unmount"])
}

@Test func aHealthRefreshCannotOverwriteNewerRecoveryInformation() async throws {
    let (backend, _, coordinator, _) = try await healthConnection()
    let pause = HealthInspectionPause()
    await backend.pauseNextInspection(pause)
    let refresh = Task { await coordinator.refreshHealth() }
    await pause.started.wait()
    await backend.present(
        mounted: true, image: DiskAttachment(device: "/dev/disk7", volumeURLs: []))
    await backend.setConnectionState(.interrupted)
    try await coordinator.restore()
    await pause.release.signal()
    await refresh.value
    let disks = await coordinator.disks
    let record = try #require(disks.first)
    #expect(record.attachment?.device == "/dev/disk7")
    #expect(record.connectionState == .interrupted && !record.verificationFailed)
}

@Test func aDeviceChangeDuringHealthRefreshDoesNotEjectEitherDevice() async throws {
    let (backend, journal, coordinator, _) = try await healthConnection()
    let saved = journal.load()
    await backend.present(
        mounted: true, image: DiskAttachment(device: "/dev/disk7", volumeURLs: []))
    await coordinator.refreshHealth()
    #expect(await coordinator.disks.first?.verificationFailed == true)
    #expect(journal.load() == saved)
    #expect(await backend.events == ["mount", "attach"])
}

@Test func cancelledHealthInspectionDoesNotPublishItsResult() async throws {
    let (backend, journal, coordinator, _) = try await healthConnection()
    let saves = journal.saveCount
    let pause = HealthInspectionPause()
    await backend.pauseNextInspection(pause)
    let refresh = Task { await coordinator.refreshHealth() }
    await pause.started.wait()
    refresh.cancel()
    await pause.release.signal()
    await refresh.value
    #expect(await coordinator.disks.first?.connectionState == .connected)
    #expect(journal.saveCount == saves)
    await backend.setConnectionState(.interrupted)
    await coordinator.refreshHealth()
    #expect(await coordinator.disks.first?.connectionState == .interrupted)
}

@Test func interruptedConnectionDuringAttachIsNotReportedAsReady() async throws {
    let backend = FakeBackend()
    let journal = HealthJournal()
    let coordinator = try AttachmentCoordinator(backend: backend, journal: journal)
    try await coordinator.restore()
    await backend.setConnectionState(.interrupted)
    await #expect(throws: AttachmentError.connectionInterrupted) {
        try await coordinator.connect(healthDescriptor())
    }
    #expect(await coordinator.disks.isEmpty)
    #expect(journal.load().isEmpty)
    #expect(await backend.events == ["mount", "attach", "detach", "unmount"])
}

/// Between full refreshes only a writable disk the extension serves, last observed connected
/// or reconnecting, is checked, and only through the backend's cheap check: without one there
/// is nothing to check before the next refresh (nil), never a refresh every few seconds. A
/// disk already shown stopped, unknown or unverified, and a read-only one, wait for the full
/// refreshes. The check itself records nothing.
@Test func onlyConnectedWritableBridgeDisksAreCheckedBetweenRefreshes() async throws {
    let backend = FakeBackend()
    let coordinator = try AttachmentCoordinator(backend: backend, journal: HealthJournal())
    try await coordinator.restore()
    #expect(await coordinator.healthRefreshSuggested() == nil)
    _ = try await coordinator.connect(healthDescriptor())
    #expect(await coordinator.healthRefreshSuggested() == nil)
    await backend.answerHints(true)
    #expect(await coordinator.healthRefreshSuggested() == false)
    await backend.setConnectionState(.interrupted)
    #expect(await coordinator.healthRefreshSuggested() == true)
    #expect(await coordinator.disks.first?.connectionState == .connected)
    for state in [DiskConnectionState.interrupted, .closed, .unknown] {
        await backend.setConnectionState(state)
        await coordinator.refreshHealth()
        #expect(await coordinator.disks.first?.connectionState == state)
        #expect(await coordinator.healthRefreshSuggested() == nil)
    }
    await backend.setConnectionState(.reconnecting)
    await coordinator.refreshHealth()
    #expect(await coordinator.healthRefreshSuggested() == false)
    await backend.setInspectionFailure(true)
    await coordinator.refreshHealth()
    #expect(await coordinator.disks.first?.verificationFailed == true)
    #expect(await coordinator.healthRefreshSuggested() == nil)

    let reader = FakeBackend()
    await reader.answerHints(true)
    let readOnly = try AttachmentCoordinator(backend: reader, journal: HealthJournal())
    try await readOnly.restore()
    _ = try await readOnly.connect(healthDescriptor(readOnly: true))
    #expect(await readOnly.disks.first?.connectionState == .connected)
    #expect(await readOnly.healthRefreshSuggested() == nil)
}

/// A writable disk the extension serves whose writes stopped (interrupted) is offered a
/// forced release at once, whatever its ejection would fail with; a reconnecting one keeps the
/// 10 s rule, and a read-only, connected, closed or unknown one isn't offered one.
@Test func aWritableImageDiskWhoseWritesStoppedIsOfferedAForcedRelease() throws {
    func disk(readOnly: Bool, _ state: DiskConnectionState) throws -> AttachedDisk {
        var descriptor = try healthDescriptor(readOnly: readOnly)
        let id = UUID()
        descriptor = try ConnectionDescriptor(
            profileID: descriptor.profileID, portal: descriptor.portal,
            initiatorName: descriptor.initiatorName, targetName: descriptor.targetName,
            lun: descriptor.lun, readOnly: readOnly, isid: descriptor.isid, mountID: id)
        var disk = AttachedDisk(
            entry: try AttachmentJournalEntry(
                id: id, descriptor: descriptor,
                bridgeURL: URL(fileURLWithPath: "/private/tmp/\(id.uuidString)"),
                phase: .connected))
        disk.verificationFailed = false
        disk.connectionState = state
        return disk
    }
    for readOnly in [false, true] {
        for state in DiskConnectionState.allCases {
            let offered = try disk(readOnly: readOnly, state).offersForcedRelease
            #expect(offered == (!readOnly && state == .interrupted))
        }
        var reconnecting = try disk(readOnly: readOnly, .reconnecting)
        let start = ContinuousClock.now
        reconnecting.evaluateReconnecting(at: start)
        #expect(!reconnecting.offersForcedRelease)
        reconnecting.evaluateReconnecting(
            at: start.advanced(by: AttachedDisk.forcedReleaseReconnectingDelay))
        #expect(reconnecting.offersForcedRelease)
    }
}
