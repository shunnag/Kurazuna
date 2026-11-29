import Foundation
import GPTMediaFixtures
import Testing

@testable import ISCSICore

private typealias Media = GPTMedia

private func classify(_ disk: Data, sourceBlockSize: UInt32? = 4096) async throws
    -> DiskContentPolicy.Decision
{
    try await DiskContentPolicy.classify(
        prefix: Media.prefix(disk), byteCount: UInt64(disk.count),
        sourceBlockSize: sourceBlockSize, read: Media.reader(disk))
}

private func partitions(_ decision: DiskContentPolicy.Decision) -> [DiskContentPolicy.Kind]? {
    guard case .writable(let snapshot) = decision else { return nil }
    return snapshot.partitions.map(\.kind)
}

private let apfs = Media.Entry(Media.apfsType, 6, 120, .apfs)
private let exFAT = Media.Entry(Media.basicDataType, 121, 250, .exFAT)

/// Each writable row of the rule: at least one APFS or exFAT volume, and otherwise only an EFI
/// system or Microsoft reserved partition, each recognized by its GUID and first block.
@Test(arguments: [
    ([apfs], [DiskContentPolicy.Kind.apfs]),
    ([Media.Entry(Media.basicDataType, 6, 250, .exFAT)], [.exFAT]),
    (
        [
            Media.Entry(Media.efiSystemType, 6, 70, .fat32),
            Media.Entry(Media.apfsType, 71, 250, .apfs),
        ],
        [.efiSystem, .apfs]
    ),
    ([apfs, exFAT], [.apfs, .exFAT]),
    (
        [
            Media.Entry(Media.microsoftReservedType, 6, 37, .zeros),
            Media.Entry(Media.basicDataType, 38, 250, .exFAT),
        ], [.microsoftReserved, .exFAT]
    ),
])
private func apfsAndExFATMediaAreWritable(entries: [Media.Entry], kinds: [DiskContentPolicy.Kind])
    async throws
{
    let disk = Media.disk(entries: entries)
    let decision = try await classify(disk)
    #expect(partitions(decision) == kinds)
    guard case .writable(let snapshot) = decision else { return }
    #expect(snapshot.partitions.map(\.start) == entries.map { $0.first * 4096 })
    let areas: [Range<UInt64>] = [0..<24_576, 1_028_096..<1_048_576]
    #expect(snapshot.mapAreas == areas)
}

/// Mac OS Extended anywhere keeps the whole medium read-only, whatever else it carries.
@Test(arguments: [
    [Media.Entry(Media.hfsPlusType, 6, 250, .hfsPlus)],
    [apfs, Media.Entry(Media.hfsPlusType, 121, 250, .hfsPlus)],
    [Media.Entry(Media.apfsType, 6, 250, .apfsWithHFSHeader)],
    [Media.Entry(Media.basicDataType, 6, 250, .hfsx)],
    [apfs, Media.Entry(Media.basicDataType, 121, 250, .hfsWrapper)],
    // The Apple_HFS GUID counts even when its first block doesn't say HFS+.
    [Media.Entry(Media.hfsPlusType, 6, 120, .zeros), exFAT],
    // So does an HFS volume after an entry that is unsupported on its own.
    [
        Media.Entry(Media.appleBootType, 6, 20, .zeros),
        Media.Entry(Media.apfsType, 21, 250, .hfsPlus),
    ],
    // And an Apple_HFS entry whose extent is invalid.
    [apfs, Media.Entry(Media.hfsPlusType, 300, 400, .zeros)],
])
private func macOSExtendedAnywhereKeepsTheMediumReadOnly(entries: [Media.Entry]) async throws {
    #expect(try await classify(Media.disk(entries: entries)) == .hfsPlus)
}

@Test(arguments: [
    // Basic data holding FAT32 or NTFS, and exFAT in 512-byte sectors.
    [Media.Entry(Media.basicDataType, 6, 250, .fat32)],
    // A FAT boot sector named "EXFAT": its parameter block fills exFAT's MustBeZero bytes.
    [Media.Entry(Media.basicDataType, 6, 250, .fatNamedExFAT)],
    [Media.Entry(Media.basicDataType, 6, 250, .ntfs)],
    [Media.Entry(Media.basicDataType, 6, 250, .exFAT(sectorShift: 9))],
    // Unknown GUIDs beside a writable volume.
    [apfs, Media.Entry(Media.appleBootType, 121, 250, .zeros)],
    [Media.Entry(Media.coreStorageType, 6, 250, .zeros)],
    // A GUID that disagrees with its first block.
    [Media.Entry(Media.apfsType, 6, 250, .exFAT)],
    [Media.Entry(Media.basicDataType, 6, 250, .apfs)],
    [Media.Entry(Media.efiSystemType, 6, 250, .zeros)],
    // No writable volume, or no volume at all.
    [Media.Entry(Media.efiSystemType, 6, 250, .fat32)],
    [Media.Entry(Media.microsoftReservedType, 6, 250, .zeros)],
    [],
    // Extents outside the usable blocks, or overlapping.
    [Media.Entry(Media.apfsType, 6, 251, .apfs)],
    [Media.Entry(Media.apfsType, 4, 120, .apfs)],
    [Media.Entry(Media.apfsType, 120, 6, .apfs)],
    [apfs, Media.Entry(Media.basicDataType, 120, 250, .exFAT)],
])
private func otherPartitionContentsAreUnsupported(entries: [Media.Entry]) async throws {
    #expect(try await classify(Media.disk(entries: entries)) == .unsupported)
}

@Test func mediaWithoutAnAgreedMapAreUnsupported() async throws {
    // Blank media, and an MBR-only disk with an exFAT partition.
    let blank = Data(count: 256 * 4096)
    #expect(try await classify(blank) == .unsupported)
    var mbr = [UInt8](repeating: 0, count: 256 * 4096)
    mbr[450] = 0x07
    mbr[454] = 1
    mbr[458] = 200
    mbr[510] = 0x55
    mbr[511] = 0xAA
    mbr.replaceSubrange(4096..<8192, with: Media.Content.exFAT.block())
    #expect(try await classify(Data(mbr)) == .unsupported)
    // A whole-disk exFAT volume is unsupported; a whole-disk Mac OS Extended volume says so.
    var exFAT = Data(count: 256 * 4096)
    exFAT.replaceSubrange(0..<4096, with: Media.Content.exFAT.block())
    #expect(try await classify(exFAT) == .unsupported)
    var hfs = Data(count: 256 * 4096)
    hfs.replaceSubrange(0..<4096, with: Media.Content.hfsPlus.block())
    #expect(try await classify(hfs) == .hfsPlus)
    // Without a backup copy, the primary alone is not an agreed map.
    #expect(try await classify(Media.disk(entries: [apfs], backup: false)) == .unsupported)
}

/// The layout macOS itself writes on a true-4Kn disk (`GPTMedia.macOSLayout`, from real
/// images): an EFI system partition before the APFS or exFAT volume. Mac OS Extended in the
/// same layout stays read-only.
private enum MacOSLayout: String, CaseIterable, CustomTestStringConvertible {
    case apfs, exFAT, hfsPlus
    var testDescription: String { rawValue }
    var media: Media.SparseMedia {
        switch self {
        case .apfs: Media.macOSLayout(Media.Entry(Media.apfsType, 76806, 1_048_570, .apfs))
        case .exFAT:
            Media.macOSLayout(Media.Entry(Media.basicDataType, 77056, 1_048_319, .exFAT))
        case .hfsPlus:
            Media.macOSLayout(Media.Entry(Media.hfsPlusType, 76806, 1_015_802, .hfsPlus))
        }
    }
}

@Test(arguments: MacOSLayout.allCases)
private func theLayoutMacOSWritesIsClassifiedAsOnRealDisks(_ layout: MacOSLayout) async throws {
    let media = layout.media
    let decision = try await DiskContentPolicy.classify(
        prefix: media.prefix, byteCount: media.byteCount, sourceBlockSize: 4096,
        read: media.reader)
    guard layout != .hfsPlus else {
        #expect(decision == .hfsPlus)
        return
    }
    guard case .writable(let snapshot) = decision else {
        Issue.record("macOS's own \(layout) layout was not admitted: \(decision)")
        return
    }
    let volume: DiskContentPolicy.Kind = layout == .apfs ? .apfs : .exFAT
    let start: UInt64 = layout == .apfs ? 76806 : 77056
    #expect(snapshot.partitions.map(\.kind) == [.efiSystem, volume])
    #expect(snapshot.partitions.map(\.start) == [6 * 4096, start * 4096])
    let areas: [Range<UInt64>] = [0..<24_576, 4_294_946_816..<4_294_967_296]
    #expect(snapshot.mapAreas == areas)
    try await snapshot.verify(read: media.reader)
    func check(_ offset: UInt64, _ data: Data) async -> DiskContentPolicy.Violation? {
        do {
            try await snapshot.checkWrite(offset: offset, data: data, read: media.reader)
            return nil
        } catch let violation as DiskContentPolicy.Violation {
            return violation
        } catch {
            Issue.record(error)
            return nil
        }
    }
    let esp = media.read(6 * 4096, 4096)
    var espHeader = esp
    espHeader[1024] = 0x48
    espHeader[1025] = 0x2B
    var entries = media.read(2 * 4096, 4096)
    entries[200] ^= 0xFF
    #expect(await check(6 * 4096, esp) == nil)
    #expect(await check(6 * 4096, espHeader) == .format(.efiSystem))
    #expect(await check((start + 100) * 4096, Data(repeating: 0x5A, count: 8192)) == nil)
    #expect(await check(2 * 4096, entries) == .partitionMap)
    #expect(await check(media.byteCount - 4096, media.read(media.byteCount - 4096, 4096)) == nil)
}

/// macOS reads the GUID map only behind a protective MBR: IOGUIDPartitionScheme needs the boot
/// signature and exactly one 0xEE entry, and otherwise the MBR scheme publishes its own
/// partitions. Only the form macOS and Windows write is admitted, so a hybrid MBR is refused.
private enum MBRCase: String, CaseIterable, CustomTestStringConvertible {
    case zeroed, appleHFSOnly, twoProtective, hybrid, missingSignature, protectiveFromLBA2
    var testDescription: String { rawValue }
}

@Test(arguments: MBRCase.allCases)
private func onlyAProtectiveMBRLetsAMapBeWritten(_ mbr: MBRCase) async throws {
    let disk = Media.disk(entries: [Media.Entry(Media.basicDataType, 6, 250, .exFAT)])
    let altered: Data
    switch mbr {
    case .zeroed: altered = Data(count: 4096) + disk.subdata(in: 4096..<disk.count)
    case .appleHFSOnly: altered = Media.replacingMBR(disk, with: [Media.MBREntry(0xAF, 64, 100)])
    case .twoProtective:
        altered = Media.replacingMBR(
            disk,
            with: [
                Media.MBREntry(0xEE, 1, 255), Media.MBREntry(0xEE, 1, 255),
                Media.MBREntry(0xAF, 64, 100),
            ])
    case .hybrid:
        altered = Media.replacingMBR(
            disk, with: [Media.MBREntry(0xEE, 1, 63), Media.MBREntry(0xAF, 64, 100)])
    case .missingSignature:
        altered = Media.replacingMBR(disk, with: [Media.MBREntry(0xEE, 1, 255)], signature: false)
    case .protectiveFromLBA2:
        altered = Media.replacingMBR(disk, with: [Media.MBREntry(0xEE, 2, 254)])
    }
    #expect(try await classify(disk) != .unsupported)
    #expect(try await classify(altered) == .unsupported)
    // The geometry existing callers see is unchanged: the same agreed 4096-unit map.
    let inspection = try DiskImageGeometry.inspectImage(
        prefix: Media.prefix(altered), byteCount: UInt64(altered.count), sourceBlockSize: 4096
    ) { offset, count in altered.subdata(in: Int(offset)..<(Int(offset) + count)) }
    #expect(inspection.blockSize == 4096 && !inspection.requiresReadOnly)
}

@Test func aWholeDiskMacOSExtendedHeaderOutranksTheMap() async throws {
    var disk = Media.disk(entries: [apfs])
    disk[1024] = 0x48
    disk[1025] = 0x2B
    #expect(try await classify(disk) == .hfsPlus)
    // Without a boot signature as well, with the GUID header still at LBA 1.
    let unsigned = Media.replacingMBR(disk, with: [], signature: false)
    #expect(try await classify(unsigned) == .hfsPlus)
}

@Test func mapAreasBeyondThePrefixAreReadAndBoundedAtOneMebibyte() async throws {
    // A first usable block at 256 KiB: the primary area extends past the 128 KiB prefix.
    let wide = Media.disk(
        blockCount: 1024, entries: [Media.Entry(Media.apfsType, 64, 1000, .apfs)],
        firstUsable: 64)
    guard case .writable(let snapshot) = try await classify(wide) else {
        Issue.record("A map with a wider primary area was not admitted")
        return
    }
    #expect(snapshot.mapAreas.first == 0..<262_144)
    // Past 1 MiB every reconnection would read too much again: unsupported.
    let huge = Media.disk(
        blockCount: 1024, entries: [Media.Entry(Media.apfsType, 300, 1000, .apfs)],
        firstUsable: 300)
    #expect(try await classify(huge) == .unsupported)
}

@Test func disagreeingCopiesStayDamagedAndAreNeverClassifiedWritable() async throws {
    let disk = Media.disk(entries: [apfs], alterBackup: true)
    let inspection = try DiskImageGeometry.inspectImage(
        prefix: Media.prefix(disk), byteCount: UInt64(disk.count), sourceBlockSize: 4096
    ) { offset, count in disk.subdata(in: Int(offset)..<(Int(offset) + count)) }
    #expect(inspection.blockSize == 4096 && inspection.requiresReadOnly)
    #expect(try await classify(disk) == .unsupported)
}

@Test func legacy512UnitMapsAndOtherSourceSectorsAreNotTrue4Kn() async throws {
    // A 512-byte GPT on a 4096-byte LUN keeps its earlier writable geometry; only true 4Kn
    // is classified, so this policy never applies to it.
    let legacy = Media.disk(
        blockSize: 512, blockCount: 2048,
        entries: [Media.Entry(Media.hfsPlusType, 40, 2000, .hfsPlus)])
    let inspection = try DiskImageGeometry.inspectImage(
        prefix: Media.prefix(legacy), byteCount: UInt64(legacy.count), sourceBlockSize: 4096
    ) { offset, count in legacy.subdata(in: Int(offset)..<(Int(offset) + count)) }
    #expect(inspection.blockSize == 512 && !inspection.requiresReadOnly)
    #expect(try await classify(legacy) == .unsupported)
    // The same writable 4096-unit media reported with other source sectors.
    let disk = Media.disk(entries: [apfs])
    for source: UInt32? in [nil, 512, 8192] {
        #expect(try await classify(disk, sourceBlockSize: source) == .unsupported)
    }
}

/// Both gates inspect the map, and the classifier reads the same bytes, through either reader.
@Test func syncAndAsyncReadersReachTheSameInspection() async throws {
    let fixtures: [Data] = [
        Media.disk(entries: [apfs, exFAT]), Media.disk(entries: [apfs], backup: false),
        Media.disk(entries: [apfs], alterBackup: true), Data(count: 256 * 4096),
        Media.disk(entries: [Media.Entry(Media.hfsPlusType, 6, 250, .hfsPlus)]),
        Media.disk(blockSize: 512, blockCount: 2048, entries: []),
    ]
    for disk in fixtures {
        let image = try DiskImageGeometry.inspectImage(
            prefix: Media.prefix(disk), byteCount: UInt64(disk.count), sourceBlockSize: 4096
        ) { offset, count in disk.subdata(in: Int(offset)..<(Int(offset) + count)) }
        let device = try await DiskImageGeometry.inspectDevice(
            prefix: Media.prefix(disk), byteCount: UInt64(disk.count), sourceBlockSize: 4096,
            requireMapForProtectiveMBR: false, read: Media.reader(disk))
        #expect(image.blockSize == device.blockSize)
        #expect(image.requiresReadOnly == device.requiresReadOnly)
    }
}

// MARK: Write checks

private final class CountingReader: @unchecked Sendable {
    private let lock = NSLock()
    private let disk: Data
    private(set) var reads: [Range<UInt64>] = []
    init(_ disk: Data) { self.disk = disk }
    func read(_ offset: UInt64, _ count: Int) throws -> Data {
        lock.withLock { reads.append(offset..<(offset + UInt64(count))) }
        return disk.subdata(in: Int(offset)..<(Int(offset) + count))
    }
}

private func writableSnapshot(_ disk: Data) async throws -> DiskContentPolicy.Snapshot {
    guard case .writable(let snapshot) = try await classify(disk) else {
        throw ProtocolError.invalidState
    }
    return snapshot
}

private func check(
    _ snapshot: DiskContentPolicy.Snapshot, _ disk: Data, at offset: Int, _ data: Data
) async -> (DiskContentPolicy.Violation?, [Range<UInt64>]) {
    let reader = CountingReader(disk)
    do {
        try await snapshot.checkWrite(offset: UInt64(offset), data: data) {
            try reader.read($0, $1)
        }
        return (nil, reader.reads)
    } catch let violation as DiskContentPolicy.Violation {
        return (violation, reader.reads)
    } catch {
        Issue.record(error)
        return (nil, reader.reads)
    }
}

@Test func partitionMapAreasAcceptOnlyIdenticalRewrites() async throws {
    let disk = Media.disk(entries: [apfs, exFAT])
    let snapshot = try await writableSnapshot(disk)
    let primaryEnd = 6 * 4096
    let backupStart = 251 * 4096
    // The same bytes again, in full or in part, are accepted.
    for range in [
        0..<primaryEnd, 4096..<4188, backupStart..<disk.count, (disk.count - 1)..<disk.count,
    ] {
        #expect(await check(snapshot, disk, at: range.lowerBound, disk.subdata(in: range)).0 == nil)
    }
    // Any change is refused, including a single byte straddling either end of either area.
    func changed(_ range: Range<Int>, at index: Int) -> Data {
        var data = disk.subdata(in: range)
        data[data.startIndex + index - range.lowerBound] ^= 0xFF
        return data
    }
    for (range, index) in [
        (0..<primaryEnd, 4096 + 16), (0..<1, 0),
        ((primaryEnd - 1)..<(primaryEnd + 1), primaryEnd - 1),
        ((backupStart - 1)..<(backupStart + 1), backupStart),
        ((disk.count - 1)..<disk.count, disk.count - 1),
        ((disk.count - 4096)..<disk.count, disk.count - 4096 + 8),
    ] {
        #expect(
            await check(snapshot, disk, at: range.lowerBound, changed(range, at: index)).0
                == .partitionMap)
    }
    // The byte beside an area belongs to a partition or to unused space.
    #expect(await check(snapshot, disk, at: backupStart - 1, Data([0x5A])).0 == nil)
}

@Test func partitionFirstBlocksKeepTheirFormat() async throws {
    let disk = Media.disk(entries: [apfs, exFAT])
    let snapshot = try await writableSnapshot(disk)
    let apfsStart = 6 * 4096
    let exFATStart = 121 * 4096
    var flagged = Media.Content.exFAT.block()
    flagged[106] = 0x02  // VolumeFlags: the dirty flag changes in normal use.
    var checkpoint = Media.Content.apfs.block()
    checkpoint[0..<8] = [1, 2, 3, 4, 5, 6, 7, 8]
    #expect(await check(snapshot, disk, at: exFATStart, Data(flagged)).0 == nil)
    #expect(await check(snapshot, disk, at: apfsStart, Data(checkpoint)).0 == nil)
    // Zeroing it, or writing an HFS+ volume header into it, is refused.
    for content in [Media.Content.zeros, .hfsPlus, .apfsWithHFSHeader] {
        #expect(
            await check(snapshot, disk, at: apfsStart, Data(content.block())).0 == .format(.apfs))
    }
    #expect(
        await check(snapshot, disk, at: exFATStart, Data(Media.Content.hfsx.block())).0
            == .format(.exFAT))
    // A write starting earlier and covering the whole first block is checked too.
    let span = disk.subdata(in: (apfsStart - 4096)..<apfsStart) + Data(count: 8192)
    #expect(await check(snapshot, disk, at: apfsStart - 4096, span).0 == .format(.apfs))
}

/// While mounted, a first block must keep everything the classifier read: a write that keeps
/// the exFAT name but not its sector size, MustBeZero bytes or boot signature is refused.
@Test func firstBlocksKeepEveryFieldTheClassifierRead() async throws {
    let disk = Media.disk(entries: [apfs, exFAT])
    let snapshot = try await writableSnapshot(disk)
    let exFATStart = 121 * 4096
    for (offset, value) in [(108, UInt8(9)), (20, 1), (11, 0x10), (510, 0), (511, 0)] {
        var block = Media.Content.exFAT.block()
        block[offset] = value
        #expect(
            await check(snapshot, disk, at: exFATStart, Data(block)).0 == .format(.exFAT),
            "byte \(offset)")
    }
    let esp = Media.disk(entries: [
        Media.Entry(Media.efiSystemType, 6, 70, .fat32),
        Media.Entry(Media.apfsType, 71, 250, .apfs),
    ])
    let espSnapshot = try await writableSnapshot(esp)
    var fat = Media.Content.fat32.block()
    fat[40] = 7
    #expect(await check(espSnapshot, esp, at: 6 * 4096, Data(fat)).0 == nil)
    #expect(
        await check(espSnapshot, esp, at: 6 * 4096, Data(count: 4096)).0 == .format(.efiSystem))
}

/// Another initiator can change a map without this session reconnecting. Neither what is
/// on the disk then nor the classified bytes may be written over it.
@Test func aMapChangedByAnotherInitiatorIsNeverWrittenAgain() async throws {
    let disk = Media.disk(entries: [apfs, exFAT])
    let snapshot = try await writableSnapshot(disk)
    var foreign = disk
    foreign[2 * 4096 + 200] ^= 0xFF
    let range = (2 * 4096)..<(3 * 4096)
    #expect(
        await check(snapshot, foreign, at: range.lowerBound, foreign.subdata(in: range)).0
            == .partitionMap)
    #expect(
        await check(snapshot, foreign, at: range.lowerBound, disk.subdata(in: range)).0
            == .partitionMap)
    // Bytes that differ from the classification are refused before anything is read.
    let (violation, reads) = await check(
        snapshot, disk, at: range.lowerBound, foreign.subdata(in: range))
    #expect(violation == .partitionMap && reads.isEmpty)
}

@Test func partialWritesAreMergedWithTheCurrentBlock() async throws {
    let disk = Media.disk(entries: [apfs, exFAT])
    let snapshot = try await writableSnapshot(disk)
    let apfsStart = 6 * 4096
    let exFATStart = 121 * 4096
    // Elsewhere in the first block is ordinary data, read and merged before it is judged.
    let (accepted, reads) = await check(snapshot, disk, at: apfsStart + 100, Data(count: 100))
    #expect(accepted == nil && reads == [UInt64(apfsStart)..<UInt64(apfsStart + 4096)])
    #expect(await check(snapshot, disk, at: apfsStart + 34, Data([0])).0 == .format(.apfs))
    #expect(
        await check(snapshot, disk, at: exFATStart + 3, Data("FAT32".utf8)).0 == .format(.exFAT))
    #expect(await check(snapshot, disk, at: apfsStart + 1024, Data("H+".utf8)).0 == .format(.apfs))
    #expect(await check(snapshot, disk, at: exFATStart + 1025, Data("D".utf8)).0 == nil)
    // A write ending inside the first block, from the end of the previous partition.
    let tail = Data(count: 4096 + 32)
    #expect(await check(snapshot, disk, at: exFATStart - 4096, tail).0 == .format(.exFAT))
    #expect(await check(snapshot, disk, at: exFATStart - 4096, Data(count: 4096 + 3)).0 == nil)
}

@Test func ordinaryDataWritesNeedNoReads() async throws {
    let disk = Media.disk(entries: [apfs, exFAT])
    let snapshot = try await writableSnapshot(disk)
    for (offset, length) in [(7 * 4096, 4096), (8 * 4096 + 17, 9000), (122 * 4096, 128 * 4096)] {
        let (violation, reads) = await check(snapshot, disk, at: offset, Data(count: length))
        #expect(violation == nil && reads.isEmpty)
    }
}

@Test func reconnectionComparesMapAreasExactlyAndFirstBlocksByFormat() async throws {
    let disk = Media.disk(entries: [apfs, exFAT])
    let snapshot = try await writableSnapshot(disk)
    func verify(_ disk: Data) async -> DiskContentPolicy.Violation? {
        do {
            try await snapshot.verify(read: Media.reader(disk))
            return nil
        } catch let violation as DiskContentPolicy.Violation {
            return violation
        } catch {
            Issue.record(error)
            return nil
        }
    }
    #expect(await verify(disk) == nil)
    var dirty = disk
    dirty[121 * 4096 + 106] = 0x02
    #expect(await verify(dirty) == nil)
    for offset in [0, 4096 + 16, 3 * 4096, 251 * 4096 + 7, disk.count - 4096 + 40] {
        var changed = disk
        changed[offset] ^= 0x01
        #expect(await verify(changed) == .partitionMap)
    }
    var erased = disk
    erased.replaceSubrange((6 * 4096)..<(7 * 4096), with: Media.Content.hfsPlus.block())
    #expect(await verify(erased) == .format(.apfs))
}
