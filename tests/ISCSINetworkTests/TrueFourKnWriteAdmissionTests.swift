import FSKit
import Foundation
import GPTMediaFixtures
import ISCSICore
import Synchronization
import Testing

@testable import ISCSIFSBridge
@testable import ISCSINetwork
@testable import ISCSIPlatform

private typealias Media = GPTMedia

/// A 512 KiB logical unit of 4096-byte blocks: usable blocks 6 through 122.
private enum AdmissionCase: String, CaseIterable, CustomTestStringConvertible {
    case apfs, exFAT, efiAPFS, msrExFAT, hfsPlus, mixed, fat32, blank, unknown, disagreeing,
        legacy512, udsp
    var testDescription: String { rawValue }

    var media: Data {
        switch self {
        case .apfs, .udsp:
            Media.disk(blockCount: 128, entries: [Media.Entry(Media.apfsType, 6, 122, .apfs)])
        case .exFAT:
            Media.disk(
                blockCount: 128, entries: [Media.Entry(Media.basicDataType, 6, 122, .exFAT)])
        case .efiAPFS:
            Media.disk(
                blockCount: 128,
                entries: [
                    Media.Entry(Media.efiSystemType, 6, 20, .fat32),
                    Media.Entry(Media.apfsType, 21, 122, .apfs),
                ])
        case .msrExFAT:
            Media.disk(
                blockCount: 128,
                entries: [
                    Media.Entry(Media.microsoftReservedType, 6, 9, .zeros),
                    Media.Entry(Media.basicDataType, 10, 122, .exFAT),
                ])
        case .fat32:
            Media.disk(
                blockCount: 128, entries: [Media.Entry(Media.basicDataType, 6, 122, .fat32)])
        case .hfsPlus:
            Media.disk(
                blockCount: 128, entries: [Media.Entry(Media.hfsPlusType, 6, 122, .hfsPlus)])
        case .mixed:
            Media.disk(
                blockCount: 128,
                entries: [
                    Media.Entry(Media.basicDataType, 6, 60, .exFAT),
                    Media.Entry(Media.basicDataType, 61, 122, .hfsPlus),
                ])
        case .blank: Data(count: 128 * 4096)
        case .unknown:
            Media.disk(
                blockCount: 128, entries: [Media.Entry(Media.coreStorageType, 6, 122, .zeros)])
        case .disagreeing:
            Media.disk(
                blockCount: 128, entries: [Media.Entry(Media.apfsType, 6, 122, .apfs)],
                alterBackup: true)
        case .legacy512:
            Media.disk(
                blockSize: 512, blockCount: 1024,
                entries: [Media.Entry(Media.hfsPlusType, 34, 990, .hfsPlus)])
        }
    }

    /// nil: admitted. The writable 4Kn cases are also guarded.
    var refusal: MountWriteRefusal? {
        switch self {
        case .apfs, .exFAT, .efiAPFS, .msrExFAT, .legacy512: nil
        case .hfsPlus, .mixed: .hfsPlus
        case .fat32, .blank, .unknown: .unsupportedContent
        case .disagreeing: .damagedMap
        case .udsp: .geometry
        }
    }
    var guarded: Bool { refusal == nil && self != .legacy512 }
    /// The first block of the writable volume, which the guard keeps.
    var formattedBlock: UInt64 {
        switch self {
        case .efiAPFS: 21
        case .msrExFAT: 10
        default: 6
        }
    }
}

/// A target serving `media` from a 512 KiB logical unit of 4096-byte blocks.
private func fourKnTarget(_ media: Data, maximumTransferBlocks: UInt32 = 32) async throws
    -> (RecoveryBacking, RecoveryFixture)
{
    let backing = RecoveryBacking(fill: 0)
    backing.change {
        $0.blockSize = 4096
        $0.lastBlock = 127
    }
    backing.write(media, at: 0)
    backing.synchronize()
    return (
        backing,
        try await RecoveryFixture(backing: backing, maximumTransferBlocks: maximumTransferBlocks)
    )
}

private func fourKnDescriptor(_ presentation: LUNImagePresentation = .raw) throws
    -> (ConnectionDescriptor, ConnectionRouteReport)
{
    let descriptor = try ConnectionDescriptor(
        profileID: UUID(), portal: Portal("recovery.local"),
        initiatorName: "iqn.2026-11.test:bridge", targetName: "iqn.2026-11.test:4kn",
        lun: LogicalUnit(0), readOnly: false, isid: [0x80, 1, 2, 3, 4, 5],
        imagePresentation: presentation)
    let route = try ConnectionRouteReport(
        resourceIdentity: descriptor.resourceIdentity, connectedPortal: descriptor.portal,
        contactedPortals: [descriptor.portal], permanentRedirects: [], creationOrder: 1)
    return (descriptor, route)
}

private func writeOpcodes(_ opcodes: some Sequence<UInt8>) -> [UInt8] {
    opcodes.filter { [0x2A, 0x8A].contains($0) }
}

private final class OfferEvents: Sendable {
    let accepted = Mutex(0)
    let refused = Mutex<[MountWriteRefusal]>([])
    let drained = Mutex(0)
}

private struct ReachedAttach: Error {
    let arguments: [String]
}

/// The extension reads the logical unit over iSCSI before accepting the write offer; the app
/// reads the same bytes from the image file and asks the volume the extension published
/// whether it guards it. Both reach the same decision.
@Test(.goldenTrace, arguments: AdmissionCase.allCases)
private func theExtensionAndTheAppAdmitTheSameTrueFourKnMedia(_ fixture: AdmissionCase)
    async throws
{
    let media = fixture.media
    let (backing, target) = try await fourKnTarget(media)
    let (descriptor, route) = try fourKnDescriptor(fixture == .udsp ? .udsp : .raw)
    let events = OfferEvents()
    let offer = MountImageWriteOffer(
        id: UUID(), take: { events.accepted.withLock { $0 += 1 } },
        refuse: { reason in events.refused.withLock { $0.append(reason) } },
        recordDrain: {})
    let before = target.opcodes
    let marker = FSFileName(string: ConnectionDescriptor.sectorWriteGuardAttributeName)
    var answersGuard = false
    if let refusal = fixture.refusal {
        await #expect(throws: refusal.error) {
            try await LUNVolumeFactory.openImageVolume(
                descriptor, readOnly: false, offer: offer, open: { _ in (target.disk, route) })
        }
        #expect(events.refused.withLock { $0 } == [refusal])
        #expect(events.accepted.withLock { $0 } == 0)
        #expect(writeOpcodes(target.opcodes.dropFirst(before.count)).isEmpty)
        #expect(backing.stableMedia.prefix(media.count) == media)
    } else {
        let volume = try await LUNVolumeFactory.openImageVolume(
            descriptor, readOnly: false, offer: offer, open: { _ in (target.disk, route) })
        #expect(events.accepted.withLock { $0 } == 1)
        #expect(events.refused.withLock { $0 }.isEmpty)
        answersGuard =
            (try? await volume.xattr(named: marker, of: volume.rootItem)) == Data("1".utf8)
        #expect(answersGuard == fixture.guarded)
        // Ordinary data inside the volume is written and flushed through the production path.
        let data = 30 * 4096
        let pattern = Data(repeating: 0x5A, count: 4096)
        let written = target.opcodes.count
        #expect(
            try await volume.write(contents: pattern, to: volume.imageItem, at: off_t(data))
                == 4096)
        let sent = target.opcodes.dropFirst(written)
        #expect(!writeOpcodes(sent).isEmpty)
        #expect(sent.contains { [0x35, 0x91].contains($0) })
        #expect(backing.stableMedia.subdata(in: data..<(data + 4096)) == pattern)
        let afterData = target.opcodes.count
        let stable = backing.stableMedia
        let header = Data(Media.Content.hfsPlus.block())
        if fixture.guarded {
            // Erasing the volume to Mac OS Extended fails before any WRITE is sent.
            let start = off_t(fixture.formattedBlock * 4096)
            await #expect(throws: POSIXError(.EIO)) {
                try await volume.write(contents: header, to: volume.imageItem, at: start)
            }
            #expect(writeOpcodes(target.opcodes.dropFirst(afterData)).isEmpty)
            #expect(backing.stableMedia == stable)
        } else {
            // A 512-unit map keeps its unguarded writable geometry, whatever it holds.
            #expect(
                try await volume.write(contents: header, to: volume.imageItem, at: 40 * 4096)
                    == 4096)
            #expect(!writeOpcodes(target.opcodes.dropFirst(afterData)).isEmpty)
        }
        await volume.shutdown()
    }
    await target.disk.close()

    // The app's own check of the image file, stopped at its first device-creating command.
    let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: directory) }
    let image = directory.appending(path: "Disk.img")
    let layout = try SparseImageLayout(capacity: UInt64(media.count))
    var contents = fixture == .udsp ? try layout.header(at: 0) + media : media
    if fixture == .udsp {
        contents.append(Data(count: Int(layout.imageByteCount) - contents.count))
    }
    try contents.write(to: image)
    let size = UInt64(contents.count)
    let images = DiskImages(
        run: { _, arguments, _ in throw ReachedAttach(arguments: arguments) },
        fileSize: { _ in size }, sourceBlockSize: { _ in 4096 },
        writeGuard: { [answersGuard] _ in answersGuard })
    do {
        _ = try await images.attachImage(
            at: image, readOnly: false, presentation: descriptor.imagePresentation)
        Issue.record("The attachment did not reach its first command")
    } catch let reached as ReachedAttach {
        #expect(fixture.refusal == nil)
        #expect(reached.arguments.contains("-readwrite"))
    } catch {
        #expect(fixture.refusal?.error == error as? AttachmentError, "\(error)")
    }
}

/// A read pass that a reconnection interrupts is classified again in the new epoch; the guard
/// starts from that epoch.
@Test(.goldenTrace) func theAdmissionEpochIsTheEpochOfTheBytesItClassified() async throws {
    let (backing, target) = try await fourKnTarget(AdmissionCase.apfs.media)
    let (descriptor, route) = try fourKnDescriptor()
    let initial = await target.disk.connectionEpoch()
    // The prefix is the first READ; the connection drops at the second, the GPT tail.
    backing.arm(.drop, on: 0x28, skipping: 1)
    let admitting = Task {
        try await LUNVolumeFactory.imageWriteAdmission(
            target.disk, descriptor: descriptor, route: route)
    }
    try await target.waitForBlockedCommands()
    try await target.releaseNextAttempt()
    guard case .guarded(let snapshot, let epoch) = try await admitting.value else {
        Issue.record("APFS on true 4Kn was not admitted with a guard")
        return
    }
    #expect(epoch > initial)
    #expect(epoch == (await target.disk.connectionEpoch()))
    #expect(snapshot.partitions.map(\.kind) == [.apfs])
    // The whole pass ran again in the new epoch, prefix first.
    #expect(backing.transferRanges(for: 0x28).filter { $0.lowerBound == 0 }.count >= 2)
    await target.disk.close()
}

/// Loses the connection with a READ in flight; it waits for the next login.
private func dropWhileReading(_ backing: RecoveryBacking, _ target: RecoveryFixture) async throws
    -> Task<Data, any Error>
{
    backing.arm(.drop, on: 0x28)
    let disk = target.disk
    let reading = Task { try await disk.read(offset: 50 * 4096, length: 4096) }
    try await target.waitForBlockedCommands()
    return reading
}

/// A write checked before a reconnection is never sent in the new epoch unchecked: another
/// initiator formatted the APFS volume as Mac OS Extended while this one was disconnected.
@Test(.goldenTrace, arguments: [false, true])
private func aWriteCheckedBeforeAReconnectionIsSentOnlyAfterTheNewEpochIsVerified(
    _ changedMeanwhile: Bool
) async throws {
    let (backing, target) = try await fourKnTarget(AdmissionCase.apfs.media)
    let (descriptor, route) = try fourKnDescriptor()
    guard
        case .guarded(let snapshot, let epoch) = try await LUNVolumeFactory.imageWriteAdmission(
            target.disk, descriptor: descriptor, route: route)
    else {
        Issue.record("APFS on true 4Kn was not admitted with a guard")
        return
    }
    let guarded = GuardedImageDisk(target.disk, snapshot: snapshot, epoch: epoch)
    let reading = try await dropWhileReading(backing, target)
    if changedMeanwhile {
        backing.write(Data(Media.Content.hfsPlus.block()), at: 6 * 4096)
        backing.synchronize()
    }
    let before = target.opcodes.count
    let pattern = Data(repeating: 0x5A, count: 4096)
    // Checked now, in the old epoch; the write then waits behind the READ for a session.
    let writing = Task { try await guarded.write(offset: 40 * 4096, data: pattern) }
    let disk = target.disk
    try await recoveryPhase("the write waiting for the disk") { await disk.queuedIOCount == 1 }
    try await target.releaseNextAttempt()
    _ = try await reading.value
    #expect(await target.disk.connectionEpoch() == epoch + 1)
    if changedMeanwhile {
        await #expect(throws: POSIXError(.EIO)) { try await writing.value }
        #expect(guarded.violation == .format(.apfs))
        #expect(writeOpcodes(target.opcodes.dropFirst(before)).isEmpty)
        await #expect(throws: POSIXError(.EIO)) { try await guarded.synchronize() }
        #expect(backing.stableMedia.subdata(in: (40 * 4096)..<(41 * 4096)) == Data(count: 4096))
    } else {
        try await writing.value
        try await guarded.synchronize()
        #expect(writeOpcodes(target.opcodes.dropFirst(before)).count == 1)
        #expect(backing.stableMedia.subdata(in: (40 * 4096)..<(41 * 4096)) == pattern)
        #expect(guarded.violation == nil)
    }
    #expect(await target.disk.connectionState() == .connected)
    await target.disk.close()
}

/// A pinned WRITE or flush fails before it is sent in a later epoch, without an incident: the
/// disk stays usable, and the same mutation in the current epoch goes out once.
@Test(.goldenTrace) func aPinnedMutationIsNeverSentInALaterEpoch() async throws {
    let (backing, target) = try await fourKnTarget(Data(count: 128 * 4096))
    let epoch = await target.disk.connectionEpoch()
    let reading = try await dropWhileReading(backing, target)
    try await target.releaseNextAttempt()
    _ = try await reading.value
    #expect(await target.disk.connectionEpoch() == epoch + 1)
    let before = target.opcodes.count
    let ones = Data(repeating: 1, count: 4096)
    await #expect(throws: POSIXError(.ESTALE)) {
        try await target.disk.write(offset: 4096, data: ones, inEpoch: epoch)
    }
    #expect(writeOpcodes(target.opcodes.dropFirst(before)).isEmpty)
    expectCertainEvidence(target.disk)
    try await target.disk.write(offset: 4096, data: ones, inEpoch: epoch + 1)
    expectCertainEvidence(target.disk)
    await #expect(throws: POSIXError(.ESTALE)) { try await target.disk.synchronize(inEpoch: epoch) }
    try await target.disk.synchronize(inEpoch: epoch + 1)
    let sent = Array(target.opcodes.dropFirst(before))
    #expect(writeOpcodes(sent).count == 1)
    #expect(sent.filter { [0x35, 0x91].contains($0) }.count == 1)
    #expect(backing.stableMedia.subdata(in: 4096..<8192) == ones)
    #expect(await target.disk.connectionState() == .connected)
    await target.disk.close()
}

/// The production volume: a WRITE checked in the old epoch hits ESTALE, is sent again in the
/// verified new epoch, and leaves nothing unconfirmed. FSKit's flush, the image's final barrier
/// and its drain receipt then complete normally, so no Force Eject is needed. The ESTALE'd
/// command never reached a session: it added no synchronization coverage, set no write as
/// sent, and created no incident.
@Test(.goldenTrace) func aWriteResentInAVerifiedEpochStillCompletesTheImageNormally() async throws {
    let (backing, target) = try await fourKnTarget(AdmissionCase.apfs.media)
    let (descriptor, route) = try fourKnDescriptor()
    let events = OfferEvents()
    let offer = MountImageWriteOffer(
        id: UUID(), take: { events.accepted.withLock { $0 += 1 } },
        refuse: { reason in events.refused.withLock { $0.append(reason) } },
        recordDrain: { events.drained.withLock { $0 += 1 } })
    let volume = try await LUNVolumeFactory.openImageVolume(
        descriptor, readOnly: false, offer: offer, open: { _ in (target.disk, route) })
    try await volume.completeMount()
    let epoch = await target.disk.connectionEpoch()
    func firstBlockReads() -> Int { backing.transferRanges(for: 0x28).filter { $0 == 6..<7 }.count }
    let classified = firstBlockReads()
    let reading = try await dropWhileReading(backing, target)
    let before = target.opcodes.count
    let pattern = Data(repeating: 0x5A, count: 4096)
    // Checked by the guard now, in the old epoch; it then waits behind the READ.
    let writing = Task {
        try await volume.write(contents: pattern, to: volume.imageItem, at: 40 * 4096)
    }
    let disk = target.disk
    try await recoveryPhase("the write waiting for the disk") { await disk.queuedIOCount == 1 }
    try await target.releaseNextAttempt()
    _ = try await reading.value
    #expect(try await writing.value == 4096)
    #expect(await target.disk.connectionEpoch() == epoch + 1)
    // The ESTALE'd WRITE made the guard read both map areas and the APFS volume's first block
    // in the new epoch before any WRITE: three READs besides the one that was resent.
    let resumed = Array(target.opcodes.dropFirst(before))
    let firstWrite = try #require(resumed.firstIndex { [0x2A, 0x8A].contains($0) })
    #expect(resumed[..<firstWrite].filter { $0 == 0x28 }.count == 4)
    #expect(firstBlockReads() == classified + 1)
    #expect(!writeOpcodes(target.opcodes.dropFirst(before)).isEmpty)
    #expect(backing.stableMedia.subdata(in: (40 * 4096)..<(41 * 4096)) == pattern)
    #expect(await target.disk.connectionState() == .connected)
    #expect(try await reportedState(volume) == .connected)
    #expect(target.disk.coverage.isClean)
    expectCertainEvidence(target.disk)
    try await volume.synchronize(flags: .wait)
    let beforeEjection = target.opcodes.count
    await volume.unmount()
    let ejection = Array(target.opcodes.dropFirst(beforeEjection))
    #expect(ejection.filter { [0x35, 0x91].contains($0) }.count == 1)
    #expect(writeOpcodes(ejection).isEmpty)
    #expect(events.drained.withLock { $0 } == 1)
    #expect(events.accepted.withLock { $0 } == 1 && events.refused.withLock { $0 }.isEmpty)
}

/// What the volume tells the app in its connection-state attribute.
private func reportedState(_ volume: LUNImageVolume) async throws -> DiskConnectionState {
    try DiskConnectionState(
        encoded: try await volume.xattr(
            named: FSFileName(string: ConnectionDescriptor.connectionStateAttributeName),
            of: volume.rootItem))
}

/// The production volume: a refused write (an HFS+ header over the APFS volume, as erasing it
/// to Mac OS Extended would write) is reported to the app as an interrupted connection, while
/// the session stays connected, opens and reads still succeed, and nothing reaches the target.
@Test(.goldenTrace)
func aRefusedWriteIsReportedAsInterruptedWhileTheSessionStaysConnected() async throws {
    let (backing, target) = try await fourKnTarget(AdmissionCase.apfs.media)
    let (volume, events) = try await openGuardedVolume(target)
    #expect(try await reportedState(volume) == .connected)
    let before = target.opcodes.count
    await #expect(throws: POSIXError(.EIO)) {
        try await volume.write(
            contents: Data(Media.Content.hfsPlus.block()), to: volume.imageItem, at: 6 * 4096)
    }
    #expect(writeOpcodes(target.opcodes.dropFirst(before)).isEmpty)
    #expect(try await reportedState(volume) == .interrupted)
    #expect(await target.disk.connectionState() == .connected)
    try await volume.openItem(volume.imageItem, modes: .read)
    let buffer = Mutex(Data())
    let read = try await volume.readChunks(
        from: volume.imageItem, at: 6 * 4096 + 32, length: 4, bufferLength: 4,
        consume: { data, _ in buffer.withLock { $0 = data } })
    #expect(read == 4 && buffer.withLock { $0 } == Data("NXSB".utf8))
    #expect(
        backing.stableMedia.subdata(in: (6 * 4096)..<(7 * 4096))
            == AdmissionCase.apfs.media
            .subdata(in: (6 * 4096)..<(7 * 4096)))
    await volume.unmount()
    // Its normal completion is withheld, as before.
    #expect(events.drained.withLock { $0 } == 0)
}

/// A withdrawn pinned write leaves the evidence as certain as before: no write pending, no
/// incident, every outcome known.
private func expectCertainEvidence(
    _ disk: RemoteDisk, sourceLocation: SourceLocation = #_sourceLocation
) {
    let evidence = disk.mutationEvidence
    #expect(evidence.outcomesCertain, sourceLocation: sourceLocation)
    #expect(evidence.pendingWrite == nil, sourceLocation: sourceLocation)
    #expect(evidence.incident == nil, sourceLocation: sourceLocation)
}

/// The production volume over `target`, with its write offer's receipts counted.
private func openGuardedVolume(_ target: RecoveryFixture) async throws
    -> (LUNImageVolume, OfferEvents)
{
    let (descriptor, route) = try fourKnDescriptor()
    let events = OfferEvents()
    let offer = MountImageWriteOffer(
        id: UUID(), take: { events.accepted.withLock { $0 += 1 } },
        refuse: { reason in events.refused.withLock { $0.append(reason) } },
        recordDrain: { events.drained.withLock { $0 += 1 } })
    let volume = try await LUNVolumeFactory.openImageVolume(
        descriptor, readOnly: false, offer: offer, open: { _ in (target.disk, route) })
    try await volume.completeMount()
    return (volume, events)
}

/// One pinned write split into two WRITE commands: the target answers the second with a
/// unit attention and ends the session. That WRITE was never executed; after the new login it
/// is withdrawn (ESTALE), the new epoch is verified, and the whole write is sent again. The
/// redo leaves the coverage clean, the evidence certain and the medium correct, and the image
/// still completes normally.
@Test(.goldenTrace)
func aSessionLostBetweenTheWRITEsOfOnePinnedWriteIsRedoneCleanly() async throws {
    let (backing, target) = try await fourKnTarget(
        AdmissionCase.apfs.media, maximumTransferBlocks: 2)
    let (volume, events) = try await openGuardedVolume(target)
    let epoch = await target.disk.connectionEpoch()
    let firstBlockReads = backing.transferRanges(for: 0x28).filter { $0 == 6..<7 }.count
    backing.arm(
        .statusThenLogoutRequest(sense: [0x72, 6, 0x29, 0, 0, 0, 0, 0]), on: 0x2A, skipping: 1)
    let pattern = Data((0..<16_384).map { UInt8(truncatingIfNeeded: $0 / 7) })
    let writing = Task {
        try await volume.write(contents: pattern, to: volume.imageItem, at: 40 * 4096)
    }
    try await target.waitForBlockedCommands()
    try await target.releaseNextAttempt()
    #expect(try await writing.value == 16_384)
    #expect(await target.disk.connectionEpoch() == epoch + 1)
    #expect(backing.acceptedLogins == 2)
    #expect(backing.transferRanges(for: 0x28).filter { $0 == 6..<7 }.count == firstBlockReads + 1)
    #expect(backing.stableMedia.subdata(in: (40 * 4096)..<(44 * 4096)) == pattern)
    #expect(target.disk.coverage.isClean)
    expectCertainEvidence(target.disk)
    #expect(await target.disk.connectionState() == .connected)
    let beforeEjection = target.opcodes.count
    await volume.unmount()
    #expect(
        target.opcodes.dropFirst(beforeEjection).filter { [0x35, 0x91].contains($0) }.count == 1)
    #expect(events.drained.withLock { $0 } == 1)
}

/// A reset reported on the pinned WRITE itself (29h) begins an epoch without a new login. The
/// WRITE wasn't executed; it is withdrawn, the guarded areas are read in the new epoch, and only
/// then is the data written.
@Test(.goldenTrace)
func aResetReportedOnAPinnedWriteIsReverifiedBeforeTheWriteIsSentAgain() async throws {
    let (backing, target) = try await fourKnTarget(AdmissionCase.apfs.media)
    let (volume, events) = try await openGuardedVolume(target)
    let epoch = await target.disk.connectionEpoch()
    backing.arm(.reset, on: 0x2A)
    let before = target.opcodes.count
    let pattern = Data(repeating: 0xA5, count: 4096)
    #expect(try await volume.write(contents: pattern, to: volume.imageItem, at: 40 * 4096) == 4096)
    #expect(await target.disk.connectionEpoch() == epoch + 1)
    #expect(backing.acceptedLogins == 1)
    let sent = Array(target.opcodes.dropFirst(before))
    let writes = sent.indices.filter { [0x2A, 0x8A].contains(sent[$0]) }
    try #require(writes.count >= 2)
    // The unit attention's WRITE, then both map areas and the APFS first block, then the data.
    #expect(sent[writes[0]..<writes[1]].filter { $0 == 0x28 }.count == 3)
    #expect(backing.stableMedia.subdata(in: (40 * 4096)..<(41 * 4096)) == pattern)
    #expect(target.disk.coverage.isClean)
    expectCertainEvidence(target.disk)
    await volume.unmount()
    #expect(events.drained.withLock { $0 } == 1)
}

/// A WRITE of a guarded true-4Kn image loses its answer with the connection. The new
/// session sends the ordering barrier before anything else, and the logical unit answers it
/// only once the old WRITE has finished. The pinned WRITE then fails with ESTALE before it is
/// sent, the guard reads both map areas and the APFS volume's first block in the new epoch,
/// and only then is the same WRITE sent again, followed by the redo of the whole callback and
/// its flush. A newer write to the same block is what remains, and the image completes normally.
@Test(.goldenTrace) func aLostWriteOfAGuardedImageIsSentAgainOnlyAfterTheBarrierAndTheGuardsReads()
    async throws
{
    let (backing, target) = try await fourKnTarget(AdmissionCase.apfs.media)
    let (volume, events) = try await openGuardedVolume(target)
    let epoch = await target.disk.connectionEpoch()
    let first = Data(repeating: 0x0D, count: 4096)
    let newer = Data(repeating: 0x4E, count: 4096)
    let block = (40 * 4096)..<(41 * 4096)
    backing.arm(.queue(dropping: true), on: 0x2A, phase: .dataOut)
    let writing = Task {
        try await volume.write(contents: first, to: volume.imageItem, at: 40 * 4096)
    }
    try await target.waitForBlockedCommands()
    #expect(backing.queuedWriteCount == 1)
    try await target.releaseNextAttempt()
    try await recoveryPhase("the barrier to wait") { backing.parkedCount == 1 }
    // Nothing follows the barrier until its status: no guard read, no WRITE.
    let waiting = backing.wire(on: 1)
    #expect(
        waiting.filter { !$0.contains("->") } == [
            "login", "0x12", "0x9E", "0x5A", "0x12", "0x12", "0x35 ORDERED",
        ])
    #expect(await target.disk.connectionEpoch() == epoch)
    backing.completeQueuedWrites()
    #expect(try await writing.value == 4096)
    #expect(await target.disk.connectionEpoch() == epoch + 1)
    let wire = backing.wire(on: 1)
    let good = try #require(wire.firstIndex(of: "0x35 -> 0x0"))
    let resent = try #require(wire.firstIndex(of: "0x2A"))
    // Between the barrier's GOOD and the WRITE sent again: the guard's three READs only.
    #expect(wire[good..<resent].filter { !$0.contains("->") } == ["0x28", "0x28", "0x28"])
    // Then that WRITE and the flush, and the whole callback once more within the new epoch.
    #expect(
        wire[resent...].filter { !$0.contains("->") } == ["0x2A", "0x35", "0x2A", "0x35"])
    #expect(backing.stableMedia.subdata(in: block) == first)
    #expect(try await volume.write(contents: newer, to: volume.imageItem, at: 40 * 4096) == 4096)
    #expect(backing.queuedWriteCount == 0)
    #expect(backing.stableMedia.subdata(in: block) == newer)
    #expect(target.disk.coverage.isClean)
    expectCertainEvidence(target.disk)
    #expect(try await reportedState(volume) == .connected)
    await volume.unmount()
    #expect(events.drained.withLock { $0 } == 1)
}

/// The same loss, but another initiator formatted the APFS volume as Mac OS Extended while this
/// one was disconnected: the barrier answers, the guard's reads in the new epoch find the
/// change and latch, and the WRITE is never sent again. The disk stops, since part of the
/// callback was sent, and the image's normal completion is withheld.
@Test(.goldenTrace)
func aLostWriteOfAGuardedImageIsNotSentAgainWhenTheLayoutChangedMeanwhile() async throws {
    let (backing, target) = try await fourKnTarget(AdmissionCase.apfs.media)
    let (volume, events) = try await openGuardedVolume(target)
    let pattern = Data(repeating: 0x5A, count: 4096)
    let before = target.opcodes.count
    backing.arm(.drop, on: 0x2A, phase: .dataOut)
    let writing = Task {
        try await volume.write(contents: pattern, to: volume.imageItem, at: 40 * 4096)
    }
    try await target.waitForBlockedCommands()
    backing.write(Data(Media.Content.hfsPlus.block()), at: 6 * 4096)
    backing.synchronize()
    try await target.releaseNextAttempt()
    await #expect(throws: POSIXError(.EIO)) { try await writing.value }
    let wire = backing.wire(on: 1).filter { !$0.contains("->") && $0 != "reset" }
    let barrier = try #require(wire.firstIndex(of: "0x35 ORDERED"))
    #expect(!wire[barrier...].dropFirst().contains("0x2A"))
    #expect(wire[barrier...].dropFirst().contains("0x28"))
    #expect(writeOpcodes(target.opcodes.dropFirst(before)).count == 1)
    #expect(try await reportedState(volume) == .interrupted)
    #expect(await target.disk.connectionState() == .interrupted)
    await volume.unmount()
    #expect(events.drained.withLock { $0 } == 0)
}

/// A lost flush on the guarded route: the image's flush loses its answer with the connection.
/// The new session sends the ordering barrier first; after its GOOD the pinned flush fails with
/// ESTALE before it is sent, the guard reads its areas in the new epoch, and only then are the
/// flush and the redo of the whole callback (its WRITE and its flush) sent, all in one epoch.
@Test(.goldenTrace) func aLostFlushOfAGuardedImageIsSentAgainOnlyAfterTheBarrierAndTheGuardsReads()
    async throws
{
    let (backing, target) = try await fourKnTarget(AdmissionCase.apfs.media)
    let (volume, events) = try await openGuardedVolume(target)
    let epoch = await target.disk.connectionEpoch()
    let pattern = Data(repeating: 0x5A, count: 4096)
    backing.arm(.drop, on: 0x35)
    let writing = Task {
        try await volume.write(contents: pattern, to: volume.imageItem, at: 40 * 4096)
    }
    try await target.waitForBlockedCommands()
    try await target.releaseNextAttempt()
    #expect(try await writing.value == 4096)
    #expect(await target.disk.connectionEpoch() == epoch + 1)
    let wire = backing.wire(on: 1).filter { !$0.contains("->") }
    #expect(
        wire == [
            "login", "0x12", "0x9E", "0x5A", "0x12", "0x12", "0x35 ORDERED",
            "0x28", "0x28", "0x28", "0x35", "0x2A", "0x35",
        ])
    #expect(backing.wire(on: 1).last == "0x35 -> 0x0")
    #expect(backing.stableMedia.subdata(in: (40 * 4096)..<(41 * 4096)) == pattern)
    #expect(target.disk.coverage.isClean)
    expectCertainEvidence(target.disk)
    #expect(try await reportedState(volume) == .connected)
    await volume.unmount()
    #expect(events.drained.withLock { $0 } == 1)
}

/// The shape of 4Kn saves seen on real targets: one pinned write split into several WRITEs, the
/// second of which loses its answer with the connection. After the barrier, that WRITE fails
/// with ESTALE before it is sent, the guard reads its areas, and the whole write is sent again
/// and flushed, then redone once more within the new epoch. Nothing is left uncertain.
@Test(.goldenTrace) func aLostLaterWRITEOfASplitPinnedWriteIsRedoneAfterTheBarrier() async throws {
    let (backing, target) = try await fourKnTarget(
        AdmissionCase.apfs.media, maximumTransferBlocks: 2)
    let (volume, events) = try await openGuardedVolume(target)
    let epoch = await target.disk.connectionEpoch()
    let firstBlockReads = backing.transferRanges(for: 0x28).filter { $0 == 6..<7 }.count
    let pattern = Data((0..<16_384).map { UInt8(truncatingIfNeeded: $0 / 5) })
    backing.arm(.queue(dropping: true), on: 0x2A, phase: .dataOut, skipping: 1)
    let writing = Task {
        try await volume.write(contents: pattern, to: volume.imageItem, at: 40 * 4096)
    }
    try await target.waitForBlockedCommands()
    #expect(backing.queuedWriteCount == 1)
    try await target.releaseNextAttempt()
    try await recoveryPhase("the barrier to wait") { backing.parkedCount == 1 }
    #expect(backing.wire(on: 1).filter { !$0.contains("->") }.last == "0x35 ORDERED")
    backing.completeQueuedWrites()
    #expect(try await writing.value == 16_384)
    #expect(await target.disk.connectionEpoch() == epoch + 1)
    let wire = backing.wire(on: 1).filter { !$0.contains("->") }
    let barrier = try #require(wire.firstIndex(of: "0x35 ORDERED"))
    let resent = try #require(wire.firstIndex(of: "0x2A"))
    // Only the guard's READs (both map areas and the APFS first block, two blocks at a time)
    // come between the barrier and the write sent again.
    #expect(resent > barrier + 3)
    #expect(wire[(barrier + 1)..<resent].allSatisfy { $0 == "0x28" })
    #expect(backing.transferRanges(for: 0x28).filter { $0 == 6..<7 }.count == firstBlockReads + 1)
    #expect(Array(wire[resent...]) == ["0x2A", "0x2A", "0x35", "0x2A", "0x2A", "0x35"])
    #expect(backing.stableMedia.subdata(in: (40 * 4096)..<(44 * 4096)) == pattern)
    #expect(target.disk.coverage.isClean)
    expectCertainEvidence(target.disk)
    #expect(await target.disk.connectionState() == .connected)
    await volume.unmount()
    #expect(events.drained.withLock { $0 } == 1)
}

/// The same loss, and the target closes the first reinstating login at its final stage,
/// as tgt does while its service is configured after a restart. The login is retried after the
/// usual backoff; only the session it opens sends the barrier, and only after its GOOD does the
/// guard read in the new epoch, which begins once, and the pinned WRITE go out again. A newer
/// write to the same block is what remains.
@Test(.goldenTrace)
func aLostWriteOfAGuardedImageIsOrderedAfterALoginTheTargetClosed() async throws {
    let (backing, target) = try await fourKnTarget(AdmissionCase.apfs.media)
    let (volume, events) = try await openGuardedVolume(target)
    let epoch = await target.disk.connectionEpoch()
    let first = Data(repeating: 0x0D, count: 4096)
    let newer = Data(repeating: 0x4E, count: 4096)
    let block = (40 * 4096)..<(41 * 4096)
    backing.scriptLogins([.atFinalStage(.dropAfterRequest)])
    backing.arm(.queue(dropping: true), on: 0x2A, phase: .dataOut)
    let writing = Task {
        try await volume.write(contents: first, to: volume.imageItem, at: 40 * 4096)
    }
    try await target.waitForBlockedCommands()
    #expect(backing.queuedWriteCount == 1)
    try await target.releaseNextAttempt()
    try await target.releaseNextAttempt(after: SessionRecovery.backoff[0])
    try await recoveryPhase("the barrier to wait") { backing.parkedCount == 1 }
    #expect(backing.wire(on: 1).filter { $0 != "reset" } == ["login"])
    #expect(
        backing.wire(on: 2).filter { !$0.contains("->") } == [
            "login", "0x12", "0x9E", "0x5A", "0x12", "0x12", "0x35 ORDERED",
        ])
    #expect(await target.disk.connectionEpoch() == epoch)
    backing.completeQueuedWrites()
    #expect(try await writing.value == 4096)
    #expect(await target.disk.connectionEpoch() == epoch + 1)
    #expect(await target.recovering.loginAttempts == 2)
    let wire = backing.wire(on: 2)
    let good = try #require(wire.firstIndex(of: "0x35 -> 0x0"))
    let resent = try #require(wire.firstIndex(of: "0x2A"))
    #expect(wire[good..<resent].filter { !$0.contains("->") } == ["0x28", "0x28", "0x28"])
    #expect(
        wire[resent...].filter { !$0.contains("->") } == ["0x2A", "0x35", "0x2A", "0x35"])
    #expect(try await volume.write(contents: newer, to: volume.imageItem, at: 40 * 4096) == 4096)
    backing.completeQueuedWrites()
    backing.synchronize()
    #expect(backing.queuedWriteCount == 0)
    #expect(backing.stableMedia.subdata(in: block) == newer)
    #expect(target.disk.coverage.isClean)
    expectCertainEvidence(target.disk)
    #expect(try await reportedState(volume) == .connected)
    await volume.unmount()
    #expect(events.drained.withLock { $0 } == 1)
}
