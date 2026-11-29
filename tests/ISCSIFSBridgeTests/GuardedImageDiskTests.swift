import FSKit
import Foundation
import GPTMediaFixtures
import ISCSICore
import Synchronization
import Testing

@testable import ISCSIFSBridge

private typealias Media = GPTMedia

/// A 4Kn logical unit in memory whose connection can be reestablished with other contents.
private actor GuardTestDisk: ImageDisk {
    let capacity: DiskCapacity
    let isReadOnly = false
    private(set) var bytes: Data
    private(set) var writes: [Range<Int64>] = []
    private(set) var reads = 0
    private(set) var flushes = 0
    private(set) var passes = 0
    private(set) var abandoned = 0
    private var epoch: UInt64 = 0
    /// Applied with a reconnection just before the next pinned WRITE or flush would be sent.
    private var pendingReconnection: (@Sendable (inout Data) -> Void)?
    private var failingReads = 0
    private var reconnectingReads = 0
    private var failingWrites = 0
    private var state = DiskConnectionState.connected

    init(_ bytes: Data) throws {
        var response = [UInt8](repeating: 0, count: 32)
        response.put(UInt64(bytes.count / 4096 - 1), at: 0)
        response.put(UInt32(4096), at: 8)
        capacity = try DiskCapacity(readCapacity16: Data(response))
        self.bytes = bytes
    }

    func read(offset: Int64, length: Int) async throws -> Data {
        reads += 1
        if reconnectingReads > 0 {
            reconnectingReads -= 1
            epoch += 1
        }
        if failingReads > 0 {
            failingReads -= 1
            throw POSIXError(.EIO)
        }
        return bytes.subdata(in: Int(offset)..<(Int(offset) + length))
    }
    /// As RemoteDisk: nothing is sent in another connection epoch.
    func write(offset: Int64, data: Data, inEpoch expected: UInt64) async throws {
        reconnectIfPending()
        guard epoch == expected else { throw POSIXError(.ESTALE) }
        try await write(offset: offset, data: data)
    }
    func synchronize(inEpoch expected: UInt64) async throws {
        reconnectIfPending()
        guard epoch == expected else { throw POSIXError(.ESTALE) }
        flushes += 1
    }
    private func reconnectIfPending() {
        guard let change = pendingReconnection else { return }
        pendingReconnection = nil
        reconnect(changing: change)
    }
    /// The connection is reestablished after a mutation was checked, before it is sent.
    func reconnectBeforeNextMutation(changing change: @escaping @Sendable (inout Data) -> Void) {
        pendingReconnection = change
    }
    func failNextReads(_ count: Int) { failingReads = count }
    func failNextWrites(_ count: Int) { failingWrites = count }
    func setState(_ state: DiskConnectionState) { self.state = state }
    func reconnectOnNextReads(_ count: Int) { reconnectingReads = count }
    func write(offset: Int64, data: Data) async throws {
        if failingWrites > 0 {
            failingWrites -= 1
            throw POSIXError(.EIO)
        }
        writes.append(offset..<(offset + Int64(data.count)))
        bytes.replaceSubrange(Int(offset)..<(Int(offset) + data.count), with: data)
    }
    func synchronize() async throws { flushes += 1 }
    func close() async {}
    func connectionState() async -> DiskConnectionState { state }
    func connectionEpoch() async -> UInt64 { epoch }
    func repeatingWithinOneEpoch<Value: Sendable>(_ pass: @Sendable () async throws -> Value)
        async throws -> Value
    {
        passes += 1
        return try await pass()
    }
    func abandonConnectionRecovery() async { abandoned += 1 }

    /// Another initiator changes the disk while this one is disconnected.
    func reconnect(changing change: @Sendable (inout Data) -> Void = { _ in }) {
        change(&bytes)
        epoch += 1
    }
}

private let entries = [
    Media.Entry(Media.apfsType, 6, 500, .apfs), Media.Entry(Media.basicDataType, 501, 1017, .exFAT),
]
private let backupStart: Int64 = 1019 * 4096

private func guardedDisk() async throws -> (GuardTestDisk, GuardedImageDisk) {
    let media = Media.disk(blockCount: 1024, entries: entries)
    guard
        case .writable(let snapshot) = try await DiskContentPolicy.classify(
            prefix: Media.prefix(media), byteCount: UInt64(media.count), sourceBlockSize: 4096,
            read: Media.reader(media))
    else { throw ProtocolError.invalidState }
    let disk = try GuardTestDisk(media)
    return (disk, GuardedImageDisk(disk, snapshot: snapshot, epoch: 0))
}

@Test func aRefusedWriteNeverReachesTheDiskAndLatchesTheGuard() async throws {
    let (disk, guarded) = try await guardedDisk()
    var header = try await disk.read(offset: 4096, length: 4096)
    header[header.startIndex + 48] ^= 1
    await #expect(throws: POSIXError(.EIO)) { try await guarded.write(offset: 4096, data: header) }
    #expect(await disk.writes.isEmpty)
    #expect(guarded.violation == .partitionMap)
    // Every later write and flush fails without reaching the disk; reads continue.
    await #expect(throws: POSIXError(.EIO)) {
        try await guarded.write(offset: 10 * 4096, data: Data(count: 4096))
    }
    await #expect(throws: POSIXError(.EIO)) { try await guarded.synchronize() }
    #expect(try await guarded.read(offset: 4096, length: 8) == Data("EFI PART".utf8))
    #expect(await disk.writes.isEmpty)
    #expect(await disk.flushes == 0)
}

@Test func identicalMapRewritesAndOrdinaryWritesPassThrough() async throws {
    let (disk, guarded) = try await guardedDisk()
    let primary = try await disk.read(offset: 0, length: 6 * 4096)
    try await guarded.write(offset: 0, data: primary)
    try await guarded.write(offset: 10 * 4096 + 7, data: Data(repeating: 0x5A, count: 9000))
    var flagged = Media.Content.exFAT.block()
    flagged[106] = 2
    try await guarded.write(offset: 501 * 4096, data: Data(flagged))
    try await guarded.synchronize()
    #expect(await disk.writes.count == 3)
    #expect(await disk.flushes == 1)
    #expect(guarded.violation == nil)
}

@Test(arguments: ["erase", "format", "partition"])
private func eraseOrRepartitionIsRefused(_ change: String) async throws {
    let (disk, guarded) = try await guardedDisk()
    switch change {
    case "erase":
        await #expect(throws: POSIXError(.EIO)) {
            try await guarded.write(offset: 6 * 4096, data: Data(Media.Content.hfsPlus.block()))
        }
        #expect(guarded.violation == .format(.apfs))
    case "format":
        await #expect(throws: POSIXError(.EIO)) {
            try await guarded.write(offset: 501 * 4096 + 1024, data: Data("H+".utf8))
        }
        #expect(guarded.violation == .format(.exFAT))
    default:
        var backup = try await disk.read(offset: backupStart, length: 4096)
        backup[backup.startIndex + 200] ^= 0xFF
        await #expect(throws: POSIXError(.EIO)) {
            try await guarded.write(offset: backupStart, data: backup)
        }
        #expect(guarded.violation == .partitionMap)
    }
    #expect(await disk.writes.isEmpty)
}

@Test func aReconnectionWithChangedContentsLatchesBeforeAnyWrite() async throws {
    let (disk, guarded) = try await guardedDisk()
    await disk.reconnect { $0[Int(backupStart) + 4096 + 3] ^= 1 }
    await #expect(throws: POSIXError(.EIO)) {
        try await guarded.write(offset: 10 * 4096, data: Data(count: 4096))
    }
    #expect(await disk.writes.isEmpty)
    #expect(guarded.violation == .partitionMap)
    let (other, reformatted) = try await guardedDisk()
    await other.reconnect { $0.replaceSubrange((6 * 4096)..<(7 * 4096), with: Data(count: 4096)) }
    await #expect(throws: POSIXError(.EIO)) { try await reformatted.admit(offset: 0, data: Data()) }
    #expect(await other.writes.isEmpty)
    #expect(reformatted.violation == .format(.apfs))
}

@Test func aReconnectionWithUnchangedMapsIsVerifiedOncePerEpoch() async throws {
    let (disk, guarded) = try await guardedDisk()
    try await guarded.write(offset: 10 * 4096, data: Data(count: 4096))
    #expect(await disk.reads == 0)
    // The exFAT volume's dirty flag changed during the outage; that is not a format change.
    await disk.reconnect { $0[501 * 4096 + 106] = 2 }
    try await guarded.write(offset: 11 * 4096, data: Data(count: 4096))
    let verified = await disk.reads
    #expect(verified == 4)  // Both map areas and both first blocks.
    try await guarded.write(offset: 12 * 4096, data: Data(count: 4096))
    #expect(await disk.reads == verified)
    #expect(await disk.writes.count == 3)
}

@Test func theVolumeRefusesAWholeFSKitWriteBeforeSendingAnyChunk() async throws {
    let (disk, guarded) = try await guardedDisk()
    let volume = LUNImageVolume(disk: guarded, identifier: UUID())
    // The first 1 MiB chunk is ordinary data; the last block would change the backup map.
    let offset = backupStart - 1_048_576
    var contents = try await disk.read(offset: offset, length: 1_048_576 + 4096)
    contents[contents.endIndex - 4096 + 9] ^= 0xFF
    await #expect(throws: POSIXError(.EIO)) {
        try await volume.write(contents: contents, to: volume.imageItem, at: offset)
    }
    #expect(await disk.writes.isEmpty)
    await #expect(throws: POSIXError(.EIO)) {
        try await volume.write(contents: Data(count: 4096), to: volume.imageItem, at: 40_960)
    }
    #expect(await disk.writes.isEmpty)
    let buffer = Mutex(Data())
    let read = try await volume.readChunks(
        from: volume.imageItem, at: 4096, length: 8, bufferLength: 8,
        consume: { data, _ in buffer.withLock { $0 = data } })
    #expect(read == 8)
    #expect(buffer.withLock { $0 } == Data("EFI PART".utf8))
    await volume.shutdown()
}

private actor Receipts {
    private(set) var count = 0
    func record() { count += 1 }
}

/// After a refused write neither an FSKit flush nor the image's final barrier reaches the
/// disk, and the image never reports a normal completion. The barrier is wired as
/// `LUNVolumeFactory` wires it for a guarded image.
@Test func aRefusedWriteWithholdsTheImagesNormalCompletion() async throws {
    let (disk, guarded) = try await guardedDisk()
    let receipts = Receipts()
    let volume = LUNImageVolume(
        disk: guarded, identifier: UUID(), lifecycleObserver: { _ in },
        imageWriteCompletion: .init(
            id: UUID(),
            synchronize: {
                try await guarded.synchronizeForEjection { try await disk.synchronize(inEpoch: $0) }
            }, record: { await receipts.record() }))
    try await volume.completeMount()
    await #expect(throws: POSIXError(.EIO)) {
        try await volume.write(contents: Data(count: 4096), to: volume.imageItem, at: 6 * 4096)
    }
    await #expect(throws: POSIXError(.EIO)) { try await volume.synchronize(flags: .wait) }
    await #expect(throws: POSIXError(.EIO)) {
        try await guarded.synchronizeForEjection { try await disk.synchronize(inEpoch: $0) }
    }
    await volume.unmount()
    #expect(await receipts.count == 0)
    #expect(await disk.writes.isEmpty)
    #expect(await disk.flushes == 0)
}

/// Without a refusal the same barrier reaches the disk once and completion is reported.
@Test func anUnrefusedGuardedImageCompletesNormally() async throws {
    let (disk, guarded) = try await guardedDisk()
    let receipts = Receipts()
    let volume = LUNImageVolume(
        disk: guarded, identifier: UUID(), lifecycleObserver: { _ in },
        imageWriteCompletion: .init(
            id: UUID(),
            synchronize: {
                try await guarded.synchronizeForEjection { try await disk.synchronize(inEpoch: $0) }
            }, record: { await receipts.record() }))
    try await volume.completeMount()
    _ = try await volume.write(contents: Data(count: 4096), to: volume.imageItem, at: 40_960)
    let afterWrite = await disk.flushes
    await volume.unmount()
    #expect(await receipts.count == 1)
    #expect(await disk.writes.count == 1)
    #expect(await disk.flushes == afterWrite + 1)
}

@Test func aReconnectionBeforeTheWriteIsSentVerifiesTheNewEpochFirst() async throws {
    let (disk, guarded) = try await guardedDisk()
    // The exFAT dirty flag changed meanwhile, which is not a format change.
    await disk.reconnectBeforeNextMutation { $0[501 * 4096 + 106] = 2 }
    try await guarded.write(offset: 10 * 4096, data: Data(count: 4096))
    #expect(await disk.writes == [40_960..<45_056])
    #expect(await disk.reads == 4)  // Both map areas and both first blocks, in epoch 1.
    #expect(guarded.violation == nil)
    // Changed while disconnected: nothing is written to the changed disk.
    let (other, refusing) = try await guardedDisk()
    await other.reconnectBeforeNextMutation {
        $0.replaceSubrange((501 * 4096)..<(502 * 4096), with: Media.Content.hfsPlus.block())
    }
    await #expect(throws: POSIXError(.EIO)) {
        try await refusing.write(offset: 10 * 4096, data: Data(count: 4096))
    }
    #expect(await other.writes.isEmpty)
    #expect(refusing.violation == .format(.exFAT))
}

@Test func aFlushAfterAReconnectionIsSentOnlyInAVerifiedEpoch() async throws {
    let (disk, guarded) = try await guardedDisk()
    await disk.reconnectBeforeNextMutation { _ in }
    try await guarded.synchronize()
    #expect(await disk.flushes == 1)
    #expect(await disk.reads == 4)
    let (other, refusing) = try await guardedDisk()
    await other.reconnectBeforeNextMutation { $0[Int(backupStart) + 4096 + 9] ^= 1 }
    await #expect(throws: POSIXError(.EIO)) { try await refusing.synchronize() }
    #expect(await other.flushes == 0)
    #expect(refusing.violation == .partitionMap)
}

/// A failed reread, or a connection that keeps changing while the guarded areas are read,
/// fails only that write: nothing is sent, nothing latches, and the next write reads again.
@Test func aFailedOrUnsettledRereadFailsOnlyThatWrite() async throws {
    let (disk, guarded) = try await guardedDisk()
    await disk.reconnect()
    await disk.failNextReads(1)
    await #expect(throws: POSIXError(.EIO)) {
        try await guarded.write(offset: 10 * 4096, data: Data(count: 4096))
    }
    #expect(await disk.writes.isEmpty)
    #expect(guarded.violation == nil)
    // Three attempts of four reads each, every one in a newer epoch.
    await disk.reconnectOnNextReads(12)
    await #expect(throws: POSIXError(.EIO)) {
        try await guarded.write(offset: 10 * 4096, data: Data(count: 4096))
    }
    #expect(await disk.writes.isEmpty)
    #expect(await disk.reads == 1 + 12)
    #expect(guarded.violation == nil)
    try await guarded.write(offset: 10 * 4096, data: Data(count: 4096))
    #expect(await disk.reads == 1 + 12 + 4)
    #expect(await disk.writes.count == 1)
}

/// A header can't be assembled from two writes, in either order.
@Test(arguments: [false, true])
private func anHFSSignatureCannotBeWrittenInTwoParts(_ reversed: Bool) async throws {
    let (disk, guarded) = try await guardedDisk()
    let start: Int64 = 501 * 4096 + 1024
    let parts: [(Int64, Data)] = [(start, Data("H".utf8)), (start + 1, Data("+".utf8))]
    let (first, second) = reversed ? (parts[1], parts[0]) : (parts[0], parts[1])
    try await guarded.write(offset: first.0, data: first.1)
    await #expect(throws: POSIXError(.EIO)) {
        try await guarded.write(offset: second.0, data: second.1)
    }
    #expect(await disk.writes.count == 1)
    #expect(guarded.violation == .format(.exFAT))
}

/// The volume's I/O gate serializes FSKit writes, so two concurrent halves can't both pass
/// against the old block (LUNImageVolume.performIO).
@Test func concurrentFSKitWritesCannotAssembleAnHFSSignature() async throws {
    let (disk, guarded) = try await guardedDisk()
    let volume = LUNImageVolume(disk: guarded, identifier: UUID())
    let start: off_t = 501 * 4096 + 1024
    func succeeds(_ data: Data, at offset: off_t) async -> Bool {
        (try? await volume.write(contents: data, to: volume.imageItem, at: offset)) != nil
    }
    async let first = succeeds(Data("H".utf8), at: start)
    async let second = succeeds(Data("+".utf8), at: start + 1)
    let results = await [first, second]
    #expect(results.filter { $0 }.count == 1)
    #expect(await disk.writes.count == 1)
    let header = await disk.bytes.subdata(in: Int(start)..<Int(start + 2))
    #expect(header != Data("H+".utf8))
    await volume.shutdown()
}

@Test func onlyAGuardedVolumeAnswersTheWriteGuardAttribute() async throws {
    let name = FSFileName(string: ConnectionDescriptor.sectorWriteGuardAttributeName)
    let (_, guarded) = try await guardedDisk()
    let volume = LUNImageVolume(disk: guarded, identifier: UUID())
    #expect(try await volume.xattr(named: name, of: volume.rootItem) == Data("1".utf8))
    #expect(
        try await volume.xattrs(of: volume.rootItem).map(\.string).contains(name.string))
    await #expect(throws: POSIXError(.ENOATTR)) {
        try await volume.xattr(named: name, of: volume.imageItem)
    }
    await #expect(throws: POSIXError(.EPERM)) {
        try await volume.setXattr(
            named: name, to: Data("1".utf8), on: volume.rootItem, policy: .alwaysSet)
    }
    let plain = LUNImageVolume(disk: try MemoryDisk(blockSize: 4096), identifier: UUID())
    await #expect(throws: POSIXError(.ENOATTR)) {
        try await plain.xattr(named: name, of: plain.rootItem)
    }
    #expect(try await !plain.xattrs(of: plain.rootItem).map(\.string).contains(name.string))
    await #expect(throws: POSIXError(.EPERM)) {
        try await plain.setXattr(
            named: name, to: Data("1".utf8), on: plain.rootItem, policy: .alwaysSet)
    }
}

/// The ImageDisk defaults would give epoch 0, no redo and a no-op abandon: Force Eject
/// relies on reaching the real disk's abandon even after the guard latched.
@Test func theGuardForwardsTheConnectionInterface() async throws {
    let (disk, guarded) = try await guardedDisk()
    await disk.reconnect()
    #expect(await guarded.connectionEpoch() == 1)
    #expect(await guarded.connectionState() == .connected)
    #expect(guarded.capacity == disk.capacity && !guarded.isReadOnly)
    #expect(try await guarded.repeatingWithinOneEpoch { 7 } == 7)
    #expect(await disk.passes == 1)
    await #expect(throws: POSIXError(.EIO)) {
        try await guarded.write(offset: 6 * 4096, data: Data(count: 4096))
    }
    await guarded.abandonConnectionRecovery()
    #expect(await disk.abandoned == 1)
}

// MARK: The connection state the app reads

private func reportedState(_ volume: LUNImageVolume) async throws -> DiskConnectionState {
    try DiskConnectionState(
        encoded: try await volume.xattr(
            named: FSFileName(string: ConnectionDescriptor.connectionStateAttributeName),
            of: volume.rootItem))
}

/// A guarded volume with the final barrier and receipt `LUNVolumeFactory` wires for it.
private func completingVolume(_ disk: GuardTestDisk, _ guarded: GuardedImageDisk) async throws
    -> (LUNImageVolume, Receipts)
{
    let receipts = Receipts()
    let volume = LUNImageVolume(
        disk: guarded, identifier: UUID(), lifecycleObserver: { _ in },
        imageWriteCompletion: .init(
            id: UUID(),
            synchronize: {
                try await guarded.synchronizeForEjection { try await disk.synchronize(inEpoch: $0) }
            }, record: { await receipts.record() }))
    try await volume.completeMount()
    return (volume, receipts)
}

/// After a refused write the app is told the disk's writes have stopped, though the session
/// stays connected: the disk's own state, which admits opens and reads, doesn't change.
@Test(arguments: [false, true])
private func aLatchedGuardIsReportedAsInterruptedWhileOpensAndReadsContinue(_ completing: Bool)
    async throws
{
    let (disk, guarded) = try await guardedDisk()
    let volume =
        completing
        ? try await completingVolume(disk, guarded).0
        : LUNImageVolume(disk: guarded, identifier: UUID())
    #expect(try await reportedState(volume) == .connected)
    await #expect(throws: POSIXError(.EIO)) {
        try await volume.write(contents: Data(count: 4096), to: volume.imageItem, at: 6 * 4096)
    }
    #expect(guarded.violation == .format(.apfs))
    #expect(try await reportedState(volume) == .interrupted)
    #expect(await guarded.connectionState() == .connected)
    try await volume.openItem(volume.imageItem, modes: .read)
    let buffer = Mutex(Data())
    let read = try await volume.readChunks(
        from: volume.imageItem, at: 4096, length: 8, bufferLength: 8,
        consume: { data, _ in buffer.withLock { $0 = data } })
    #expect(read == 8)
    #expect(buffer.withLock { $0 } == Data("EFI PART".utf8))
    // It stays so: the latch never clears.
    #expect(try await reportedState(volume) == .interrupted)
    #expect(await disk.writes.isEmpty)
    await volume.shutdown()
    #expect(try await reportedState(volume) == .closed)
}

/// Admitted writes, macOS's identical rewrite of the primary map, and a reconnection healed
/// by verifying the new epoch leave the disk connected, and the image completes normally.
@Test func admittedWritesAndAHealedReconnectionLeaveTheDiskConnected() async throws {
    let (disk, guarded) = try await guardedDisk()
    let (volume, receipts) = try await completingVolume(disk, guarded)
    let primary = try await disk.read(offset: 0, length: 6 * 4096)
    #expect(try await volume.write(contents: primary, to: volume.imageItem, at: 0) == 6 * 4096)
    _ = try await volume.write(
        contents: Data(repeating: 0x5A, count: 9000), to: volume.imageItem, at: 10 * 4096 + 7)
    try await volume.synchronize(flags: .wait)
    #expect(try await reportedState(volume) == .connected)
    // The exFAT dirty flag changed during the outage, which is not a format change.
    await disk.reconnectBeforeNextMutation { $0[501 * 4096 + 106] = 2 }
    _ = try await volume.write(contents: Data(count: 4096), to: volume.imageItem, at: 12 * 4096)
    #expect(guarded.violation == nil)
    #expect(try await reportedState(volume) == .connected)
    await volume.unmount()
    #expect(await receipts.count == 1)
}

/// A disk without a guard, such as a 512-byte one, reports its session's state as before.
@Test func aDiskWithoutAGuardReportsItsSessionStateAsBefore() async throws {
    let disk = try MemoryDisk(blockSize: 512)
    let volume = LUNImageVolume(disk: disk, identifier: UUID())
    _ = try await volume.write(
        contents: Data(repeating: 1, count: 512), to: volume.imageItem, at: 512)
    try await volume.synchronize(flags: .wait)
    #expect(try await reportedState(volume) == .connected)
    await volume.shutdown()
}

/// A guarded write that fails without latching, here because the guarded areas couldn't be
/// read again after a reconnection, also stops the image for good: its normal completion is
/// withheld, so the app is told so too, even though later writes succeed.
@Test func aFailedGuardedWriteThatDoesNotLatchIsReportedAsInterrupted() async throws {
    let (disk, guarded) = try await guardedDisk()
    let (volume, receipts) = try await completingVolume(disk, guarded)
    await disk.reconnect()
    await disk.failNextReads(1)
    await #expect(throws: POSIXError(.EIO)) {
        try await volume.write(contents: Data(count: 4096), to: volume.imageItem, at: 10 * 4096)
    }
    #expect(guarded.violation == nil)
    #expect(try await reportedState(volume) == .interrupted)
    #expect(
        try await volume.write(contents: Data(count: 4096), to: volume.imageItem, at: 11 * 4096)
            == 4096)
    #expect(try await reportedState(volume) == .interrupted)
    await volume.unmount()
    #expect(await receipts.count == 0)
}

/// An image without a guard, such as a 512-byte disk's, keeps reporting its session after a
/// failed write, as before; its normal completion is withheld as before.
@Test func anUnguardedImageWithAFailedWriteReportsItsSessionAsBefore() async throws {
    let media = GPTMedia.disk(blockCount: 1024, entries: entries)
    let disk = try GuardTestDisk(media)
    let receipts = Receipts()
    let volume = LUNImageVolume(
        disk: disk, identifier: UUID(), lifecycleObserver: { _ in },
        imageWriteCompletion: .init(
            id: UUID(), synchronize: { try await disk.synchronize() },
            record: { await receipts.record() }))
    try await volume.completeMount()
    await disk.failNextWrites(1)
    await #expect(throws: POSIXError(.EIO)) {
        try await volume.write(contents: Data(count: 4096), to: volume.imageItem, at: 10 * 4096)
    }
    #expect(try await reportedState(volume) == .connected)
    await disk.setState(.reconnecting)
    #expect(try await reportedState(volume) == .reconnecting)
    await disk.setState(.connected)
    await volume.unmount()
    #expect(await receipts.count == 0)
}

/// A reconnecting session is reported as such until the guard latches; from then on the disk
/// is reported interrupted, reconnecting or not, which the app offers to force eject at once.
@Test func aLatchedGuardIsReportedAsInterruptedWhileItsSessionReconnects() async throws {
    let (disk, guarded) = try await guardedDisk()
    let (volume, _) = try await completingVolume(disk, guarded)
    await disk.setState(.reconnecting)
    #expect(try await reportedState(volume) == .reconnecting)
    await #expect(throws: POSIXError(.EIO)) {
        try await volume.write(contents: Data(count: 4096), to: volume.imageItem, at: 6 * 4096)
    }
    #expect(guarded.violation == .format(.apfs))
    #expect(try await reportedState(volume) == .interrupted)
    await disk.setState(.connected)
    #expect(try await reportedState(volume) == .interrupted)
    await volume.shutdown()
}
