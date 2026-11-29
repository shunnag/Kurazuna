import Foundation
import Testing
import zlib

@testable import ISCSICore

// Primary headers from hdiutil/diskutil-generated private images, before any test mutation.
private func nativeHeader(_ block: Int) throws -> Data {
    let hex =
        block == 512
        ? "4546492050415254000001005c000000cc83534a000000000100000000000000ffff0300000000002200000000000000deff030000000000887c56edab608f4397423bfc8465abf802000000000000008000000080000000bcec5d1c"
        : "4546492050415254000001005c000000daa5c213000000000100000000000000ffff0100000000000600000000000000faff010000000000cfdb1dadb1b6294ebb9e8535580ea40f02000000000000008000000080000000df8018d0"
    return Data(try CHAP.decodeBinary("0x" + hex))
}

private func nativePrefix(_ block: Int) throws -> Data {
    var prefix = Data(repeating: 0, count: DiskImageGeometry.prefixByteCount)
    let header = try nativeHeader(block)
    prefix.replaceSubrange(block..<(block + header.count), with: header)
    return prefix
}

private func little(_ value: UInt64, width: Int) -> Data {
    Data((0..<width).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) })
}

// Independent system zlib, not the implementation's CRC, produces valid checksums
// for semantically invalid headers so each field check is exercised separately.
private func rechecksum(_ prefix: inout Data, block: Int) {
    prefix.replaceSubrange((block + 16)..<(block + 20), with: Data(repeating: 0, count: 4))
    let header = prefix.subdata(in: block..<(block + 92))
    let crc = header.withUnsafeBytes {
        crc32(0, $0.bindMemory(to: UInt8.self).baseAddress, uInt(header.count))
    }
    prefix.replaceSubrange((block + 16)..<(block + 20), with: little(UInt64(crc), width: 4))
}

@Test func validatedGPTUnitsTakePrecedenceOverDifferentTargetSectors() throws {
    #expect(
        try DiskImageGeometry.blockSize(
            prefix: nativePrefix(512), byteCount: 128 * 1_048_576, sourceBlockSize: 4096) == 512)
    #expect(
        try DiskImageGeometry.blockSize(
            prefix: nativePrefix(4096), byteCount: 512 * 1_048_576, sourceBlockSize: 512) == 4096)
    // Enlarging the LUN does not invalidate the old header's sector units.
    #expect(
        try DiskImageGeometry.blockSize(
            prefix: nativePrefix(512), byteCount: 3 * 1_099_511_627_776, sourceBlockSize: 4096)
            == 512)
}

@Test func blankOrUnknownContentsUseTheActualTargetGeometry() throws {
    for prefix in [Data(), Data(repeating: 0, count: 8192), Data(repeating: 0xA7, count: 8192)] {
        #expect(try DiskImageGeometry.blockSize(prefix: prefix, byteCount: 512 * 1_048_576) == 512)
        #expect(
            try DiskImageGeometry.blockSize(
                prefix: prefix, byteCount: 512 * 1_048_576, sourceBlockSize: 4096) == 4096)
    }
}

@Test func checksummedButInvalidGPTFieldsCannotOverrideTargetGeometry() throws {
    let mutations: [(Int, UInt64, Int)] = [
        (20, 1, 4), (24, 2, 8), (32, .max, 8), (40, 0, 8), (48, 5, 8),
        (72, 100_000, 8), (80, 0, 4), (84, 127, 4), (80, UInt64(UInt32.max), 4),
    ]
    for (offset, value, width) in mutations {
        var prefix = try nativePrefix(4096)
        prefix.replaceSubrange(
            (4096 + offset)..<(4096 + offset + width), with: little(value, width: width))
        rechecksum(&prefix, block: 4096)
        #expect(
            try DiskImageGeometry.blockSize(
                prefix: prefix, byteCount: 512 * 1_048_576, sourceBlockSize: 512) == 512)
    }
    var corrupt = try nativePrefix(4096)
    corrupt[4096 + 16] ^= 1
    #expect(
        try DiskImageGeometry.blockSize(
            prefix: corrupt, byteCount: 512 * 1_048_576, sourceBlockSize: 512) == 512)
}

@Test func ambiguousPartitionUnitsAreRejectedInsteadOfGuessing() throws {
    var prefix = try nativePrefix(4096)
    let other = try nativeHeader(512)
    prefix.replaceSubrange(512..<(512 + other.count), with: other)
    #expect(throws: ProtocolError.malformed("ambiguous partition geometry")) {
        try DiskImageGeometry.blockSize(
            prefix: prefix, byteCount: 512 * 1_048_576, sourceBlockSize: 4096)
    }
}

@Test func sourceGeometryAttributeAndInputBoundsAreValidated() throws {
    for block: UInt32 in [512, 1024, 2048, 4096, 8192, 16_384, 32_768, 65_536] {
        var bytes = [UInt8](repeating: 0, count: 4)
        bytes.put(block, at: 0)
        #expect(try DiskImageGeometry.sourceBlockSize(from: Data(bytes)) == block)
    }
    for bytes in [
        Data(), Data([0, 0, 16]), Data([0, 0, 16, 0, 0]), Data([0, 0, 2, 1]), Data([0, 0, 0, 0]),
    ] {
        #expect(throws: ProtocolError.self) { try DiskImageGeometry.sourceBlockSize(from: bytes) }
    }
    for size: UInt64 in [0, 511, 513, .max] {
        #expect(throws: ProtocolError.self) {
            try DiskImageGeometry.blockSize(prefix: Data(), byteCount: size)
        }
    }
    #expect(throws: ProtocolError.self) {
        try DiskImageGeometry.blockSize(
            prefix: Data(repeating: 0, count: DiskImageGeometry.prefixByteCount + 1),
            byteCount: 1_048_576)
    }
    #expect(throws: ProtocolError.self) {
        try DiskImageGeometry.blockSize(prefix: Data(), byteCount: 512, sourceBlockSize: 4096)
    }
}

@Test func backupGeometryReadsOnlyForProtectiveMBRWithoutPrimary() throws {
    let capacity: UInt64 = 512 * 1_048_576
    var mbr = Data(repeating: 0, count: 512)
    mbr[450] = 0xee
    mbr[454] = 1
    mbr.replaceSubrange(458..<462, with: little(capacity / 4096 - 1, width: 4))
    mbr[510] = 0x55
    mbr[511] = 0xaa
    var primary = try nativePrefix(4096)
    primary.replaceSubrange(0..<512, with: mbr)
    let entries = primary[(2 * 4096)..<(6 * 4096)]
    let crc = entries.withUnsafeBytes {
        crc32(0, $0.bindMemory(to: UInt8.self).baseAddress, uInt(entries.count))
    }
    primary[(4096 + 88)..<(4096 + 92)] = little(UInt64(crc), width: 4)
    rechecksum(&primary, block: 4096)
    let unavailable: (UInt64, Int) throws -> Data = { _, _ in throw POSIXError(.EIO) }
    #expect(
        try DiskImageGeometry.resolve(prefix: primary, byteCount: capacity, read: unavailable)
            .blockSize
            == 4096)
    #expect(
        try DiskImageGeometry.resolve(prefix: Data(), byteCount: capacity, read: unavailable)
            .blockSize
            == 512)
    #expect(throws: POSIXError(.EIO)) {
        try DiskImageGeometry.resolve(prefix: mbr, byteCount: capacity, read: unavailable).blockSize
    }
    #expect(throws: ProtocolError.malformed("short GPT tail")) {
        try DiskImageGeometry.resolve(prefix: mbr, byteCount: capacity) { _, _ in Data() }
    }
    mbr[466] = 0x07  // A hybrid MBR is not evidence that a surviving GPT is authoritative.
    #expect(
        try DiskImageGeometry.resolve(prefix: mbr, byteCount: capacity, read: unavailable).blockSize
            == 512)
}

private func gptMedia(primary: Int, alternate: Int, table: Data) throws -> Data {
    let byteCount = 8 * 1_048_576
    let crc = table.withUnsafeBytes {
        crc32(0, $0.bindMemory(to: UInt8.self).baseAddress, uInt(table.count))
    }
    var disk = Data(repeating: 0, count: byteCount)
    disk[450] = 0xee
    disk[454] = 1
    disk[458] = 255
    disk[510] = 0x55
    disk[511] = 0xaa
    for backup in [false, true] {
        let block = backup ? alternate : primary
        let lastBlock = byteCount / block - 1
        let tableBlocks = table.count / block
        let tableBlock = backup ? lastBlock - tableBlocks : 2
        var header = try nativeHeader(block)
        for (offset, value) in [
            (24, backup ? lastBlock : 1), (32, backup ? 1 : lastBlock),
            (40, 2 + tableBlocks), (48, lastBlock - tableBlocks - 1), (72, tableBlock),
        ] {
            header.replaceSubrange(offset..<offset + 8, with: little(UInt64(value), width: 8))
        }
        header.replaceSubrange(80..<84, with: little(UInt64(table.count / 128), width: 4))
        header.replaceSubrange(88..<92, with: little(UInt64(crc), width: 4))
        rechecksum(&header, block: 0)
        let start = (backup ? lastBlock : 1) * block
        disk.replaceSubrange(start..<start + header.count, with: header)
        let entries = tableBlock * block
        disk.replaceSubrange(entries..<entries + table.count, with: table)
    }
    return disk
}

@Test(arguments: [512, 4096])
func nativeDeviceInspectsLargeGPTTablesAndKeepsLegacySectorUnits(block: Int) async throws {
    var disk = try gptMedia(
        primary: block, alternate: block, table: Data(repeating: 0x5a, count: 192 * 1024))
    let byteCount = disk.count
    for damagePrimary in [false, true] {
        if damagePrimary { disk[2 * block] ^= 1 }
        let result = try await DiskImageGeometry.inspectDevice(
            prefix: disk.prefix(DiskImageGeometry.prefixByteCount), byteCount: UInt64(byteCount),
            sourceBlockSize: 4096
        ) { offset, count in
            #expect(count <= 65536)
            return disk.subdata(in: Int(offset)..<Int(offset) + count)
        }
        #expect(result.blockSize == UInt32(block))
        #expect(result.requiresReadOnly == damagePrimary)
    }
}

@Test(arguments: [false, true])
func nativeDeviceProtectsUnreadableGPTButAllowsBlankMedia(protective: Bool) async throws {
    var prefix = Data(repeating: 0, count: 4096)
    if protective {
        prefix[450] = 0xee
        prefix[454] = 1
        prefix[458] = 255
        prefix[510] = 0x55
        prefix[511] = 0xaa
    }
    let geometry = try await DiskImageGeometry.inspectDevice(
        prefix: prefix, byteCount: 1 << 20, sourceBlockSize: 4096
    ) {
        _, count in Data(repeating: 0, count: count)
    }
    #expect(geometry.blockSize == 4096 && geometry.requiresReadOnly == protective)
}

@Test(arguments: [512, 4096])
func conflictingPrimaryAndBackupSectorUnitsOn4Kn(primary: Int) async throws {
    let alternate = primary == 512 ? 4096 : 512
    let table = Data(repeating: 0, count: 16 * 1024)
    var disk = try gptMedia(primary: primary, alternate: alternate, table: table)
    let prefix = disk.prefix(DiskImageGeometry.prefixByteCount)
    let size = UInt64(disk.count)
    func read(_ offset: UInt64, _ length: Int) -> Data {
        disk.subdata(in: Int(offset)..<(Int(offset) + length))
    }
    let conflict = ProtocolError.malformed("ambiguous partition geometry")
    #expect(throws: conflict) {
        try DiskImageGeometry.resolve(
            prefix: prefix, byteCount: size, sourceBlockSize: 4096, read: read)
    }
    await #expect(throws: conflict) {
        try await DiskImageGeometry.inspectDevice(
            prefix: prefix, byteCount: size, sourceBlockSize: 4096
        ) {
            read($0, $1)
        }
    }
    // Only a second independently verified table can contradict the primary's units.
    disk[disk.count - alternate - table.count] ^= 1
    let result = try DiskImageGeometry.resolve(
        prefix: prefix, byteCount: size, sourceBlockSize: 4096, read: read)
    #expect(result.blockSize == UInt32(primary) && !result.usesBackup)
}

private enum MapDifference: CaseIterable {
    case diskGUID, firstUsable, lastUsable, alternateLBA, entryShape, entries, equalCRC
}

@Test(arguments: [512, 4096], [false, true])
private func verifiedPrimaryChecksItsBackupWithoutProtectiveMBR(block: Int, hybrid: Bool)
    async throws
{
    let table = Data(repeating: 0, count: 16 * 1024)
    for otherBlock in [block, block == 512 ? 4096 : 512] {
        var disk = try gptMedia(primary: block, alternate: otherBlock, table: table)
        if hybrid { disk[466] = 0x07 } else { disk[510] = 0 }
        let backup = disk.count - otherBlock
        disk[backup + 56] ^= 1
        rechecksum(&disk, block: backup)
        let prefix = disk.prefix(DiskImageGeometry.prefixByteCount)
        let size = UInt64(disk.count)
        func read(_ offset: UInt64, _ count: Int) -> Data {
            disk.subdata(in: Int(offset)..<(Int(offset) + count))
        }
        func image() throws -> DiskImageGeometry.Inspection {
            try DiskImageGeometry.inspectImage(
                prefix: prefix, byteCount: size, sourceBlockSize: 4096, read: read)
        }
        func device() async throws -> (blockSize: UInt32, requiresReadOnly: Bool) {
            try await DiskImageGeometry.inspectDevice(
                prefix: prefix, byteCount: size, sourceBlockSize: 4096
            ) { read($0, $1) }
        }
        if otherBlock == block {
            #expect(try image().requiresReadOnly)
            #expect(try await device().requiresReadOnly)
        } else {
            #expect(throws: DiskImageGeometry.ambiguousSectorUnits) { try image() }
            await #expect(throws: DiskImageGeometry.ambiguousSectorUnits) { try await device() }
        }
    }
}

@Test(arguments: [512, 4096])
private func enlargedLUNChecksTheBackupNamedByItsPrimary(block: Int) async throws {
    let table = Data(repeating: 0x42, count: 192 * 1024)
    var disk = try gptMedia(primary: block, alternate: block, table: table)
    let oldEnd = disk.count
    let header = oldEnd - block
    disk.append(Data(repeating: 0, count: 2 * 1_048_576))
    for diverges in [false, true] {
        if diverges {
            disk[header - table.count] ^= 1
            let checksum = disk[(header - table.count)..<header].withUnsafeBytes {
                crc32(0, $0.bindMemory(to: UInt8.self).baseAddress, uInt(table.count))
            }
            disk[(header + 88)..<(header + 92)] = little(UInt64(checksum), width: 4)
            rechecksum(&disk, block: header)
        }
        let prefix = disk.prefix(DiskImageGeometry.prefixByteCount)
        func read(_ offset: UInt64, _ length: Int) -> Data {
            #expect(length <= 65_536)
            return disk.subdata(in: Int(offset)..<(Int(offset) + length))
        }
        let image = try DiskImageGeometry.inspectImage(
            prefix: prefix, byteCount: UInt64(disk.count), sourceBlockSize: 4096, read: read)
        let native = try await DiskImageGeometry.inspectDevice(
            prefix: prefix, byteCount: UInt64(disk.count), sourceBlockSize: 4096
        ) { read($0, $1) }
        #expect(image.blockSize == UInt32(block) && native.blockSize == UInt32(block))
        #expect(image.requiresReadOnly == diverges)
        #expect(native.requiresReadOnly == diverges)
    }
}

@Test(arguments: [512, 4096])
private func oldMatchingBackupCannotClearAConflictAtTheNewEnd(block: Int) throws {
    let table = Data(repeating: 0, count: 16 * 1024)
    var disk = try gptMedia(primary: block, alternate: block, table: table)
    let oldEnd = disk.count
    let newEnd = oldEnd + 4096
    // A small expansion can leave the old header in the new tail read, with a
    // separate valid new header pointing to a copy of the entries.
    var header = disk.subdata(in: oldEnd - block..<oldEnd)
    disk.append(Data(repeating: 0, count: newEnd - oldEnd))
    header[24..<32] = little(UInt64(newEnd / block - 1), width: 8)
    rechecksum(&header, block: 0)
    disk[(newEnd - block)..<newEnd] = header
    let result = try DiskImageGeometry.inspectImage(
        prefix: disk.prefix(DiskImageGeometry.prefixByteCount), byteCount: UInt64(disk.count),
        sourceBlockSize: 4096
    ) { offset, count in disk.subdata(in: Int(offset)..<(Int(offset) + count)) }
    #expect(result.blockSize == UInt32(block) && result.requiresReadOnly)
}

@Test func enlargedLUNOnlyFollowsACheckedPrimaryAndPropagatesAReadFailure() throws {
    let block = 4096
    var disk = try gptMedia(
        primary: block, alternate: block, table: Data(repeating: 0, count: 16 * 1024))
    let previousSize = disk.count
    disk.append(Data(repeating: 0, count: 2 * 1_048_576))
    var reads: [UInt64] = []
    func inspect() throws -> DiskImageGeometry.Inspection {
        try DiskImageGeometry.inspectImage(
            prefix: disk.prefix(DiskImageGeometry.prefixByteCount), byteCount: UInt64(disk.count),
            sourceBlockSize: 4096
        ) { offset, length in
            reads.append(offset)
            if offset < previousSize { throw POSIXError(.EIO) }
            return disk.subdata(in: Int(offset)..<(Int(offset) + length))
        }
    }
    let end = UInt64(disk.count - 65_536)
    #expect(throws: POSIXError(.EIO)) { try inspect() }
    #expect(reads == [end, UInt64(previousSize - 65_536)])
    disk[2 * block] ^= 1
    reads.removeAll()
    #expect(throws: DiskImageGeometry.PartitionEntryChecksumError.primary) { try inspect() }
    #expect(reads == [end])
}

@Test(arguments: [512, 4096], MapDifference.allCases)
private func inconsistentSameUnitCopiesRequireReadOnly(block: Int, difference: MapDifference)
    async throws
{
    var table = Data(repeating: 0, count: 192 * 1024)
    table.replaceSubrange(0..<8, with: "plumless".utf8)
    var disk = try gptMedia(primary: block, alternate: block, table: table)
    let backup = disk.count - block
    let entries = backup - table.count
    switch difference {
    case .diskGUID: disk[backup + 56] ^= 1
    case .firstUsable: disk[backup + 40] += 1
    case .lastUsable: disk[backup + 48] -= 1
    case .alternateLBA:
        disk[block + 32] -= 1
        rechecksum(&disk, block: block)
    case .entryShape:
        disk[(backup + 80)..<(backup + 84)] = little(UInt64(table.count / 256), width: 4)
        disk[(backup + 84)..<(backup + 88)] = little(256, width: 4)
    case .entries, .equalCRC:
        // The tail is in a different checksum chunk from the start of the table.
        if difference == .entries {
            disk[backup - 1] ^= 1
        } else {
            disk.replaceSubrange(entries..<entries + 8, with: "buckeroo".utf8)
        }
        let checksum = disk[entries..<backup].withUnsafeBytes {
            crc32(0, $0.bindMemory(to: UInt8.self).baseAddress, uInt(table.count))
        }
        disk[(backup + 88)..<(backup + 92)] = little(UInt64(checksum), width: 4)
        #expect(
            (disk[(block + 88)..<(block + 92)] == disk[(backup + 88)..<(backup + 92)])
                == (difference == .equalCRC))
    }
    rechecksum(&disk, block: backup)
    let geometry = try await DiskImageGeometry.inspectDevice(
        prefix: disk.prefix(DiskImageGeometry.prefixByteCount), byteCount: UInt64(disk.count),
        sourceBlockSize: 4096
    ) { offset, count in
        #expect(count <= 65_536)
        return disk.subdata(in: Int(offset)..<(Int(offset) + count))
    }
    #expect(geometry.blockSize == UInt32(block))
    #expect(geometry.requiresReadOnly)
}
