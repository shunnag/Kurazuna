import Darwin
import Foundation
import Testing

@_spi(NativeWriter) @_spi(Validation) @testable import ISCSIPlatform

@Test(
    arguments: [UInt32(0), UInt32(MNT_SYNCHRONOUS), UInt32(MNT_RDONLY), UInt32(MNT_ASYNC)],
    [false, true])
func anOwnedBlockMountRequiresCompatibleKernelWriteFlags(_ flags: UInt32, _ readOnly: Bool) throws {
    if flags & UInt32(MNT_ASYNC) != 0 || (!readOnly && flags & UInt32(MNT_RDONLY) != 0) {
        #expect(throws: AttachmentError.writeCompletionUnavailable) {
            try SystemAttachmentBackend.validateBlockMountPolicy(flags: flags, readOnly: readOnly)
        }
    } else {
        try SystemAttachmentBackend.validateBlockMountPolicy(flags: flags, readOnly: readOnly)
    }
}

@Test(arguments: [
    UInt32(0), UInt32(MNT_NODEV), 270_532_608,
    UInt32(MNT_SYNCHRONOUS | MNT_RDONLY),
    UInt32(MNT_SYNCHRONOUS | MNT_ASYNC),
])
private func writableMountRequiresEffectiveSynchronousWrites(_ flags: UInt32) {
    #expect(throws: AttachmentError.writeCompletionUnavailable) {
        try SystemAttachmentBackend.validateWritableMountPolicy(flags: flags, readOnly: false)
    }
}

@Test(arguments: [UInt32(MNT_SYNCHRONOUS), 271_581_214])
private func synchronousWritableMountCanProceed(_ flags: UInt32) throws {
    try SystemAttachmentBackend.validateWritableMountPolicy(flags: flags, readOnly: false)
}

@Test(arguments: [UInt32(0), UInt32(MNT_RDONLY), 270_532_608, 271_581_213])
private func readOnlyBridgeDoesNotRequireWriteSynchronization(_ flags: UInt32) throws {
    try SystemAttachmentBackend.validateWritableMountPolicy(flags: flags, readOnly: true)
}

@Test(arguments: [ApplicationIdentity.release, .development], [false, true])
private func nativeAdmissionExaminesMountedImagesOfBothEditionsAndOtherUsers(
    _ edition: ApplicationIdentity, _ readOnly: Bool
) throws {
    let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    try FileManager.default.createDirectory(
        at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: directory) }
    let mounts = { () throws -> [CachedMountTable.Entry] in
        #expect(try NativeWriteClaim.pending(in: directory) == .outstandingPublication)
        return [
            CachedMountTable.Entry(
                type: "apfs", source: "/dev/disk1s1", path: "/", owner: 0, flags: 0),
            CachedMountTable.Entry(
                type: edition.fileSystemType, source: "/dev/disk123", path: "/unrelated",
                owner: geteuid() + 1, flags: readOnly ? UInt32(MNT_RDONLY) : 0),
        ]
    }
    func reserve() throws -> NativeWriteClaim {
        try NativeWriteClaim(
            directory: directory, machineLocation: .validationDirectory(directory),
            publicationID: UUID(), logicalUnitNames: Data([1]), origin: nil, mounts: mounts)
    }
    if readOnly {
        let claim = try reserve()
        #expect(try NativeWriteClaim.pending(in: directory) == .outstandingPublication)
        try claim.releaseAfterCleanEnd()
    } else {
        #expect(throws: NativeWriteAdmissionError.imageWriterMounted) {
            try reserve()
        }
    }
    #expect(try NativeWriteClaim.pending(in: directory) == nil)
}

@Test private func anUnreadableMountTableRefusesNativePublicationAndRollsBackItsUnusedClaim() throws
{
    let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    try FileManager.default.createDirectory(
        at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: directory) }
    #expect(throws: NativeWriteAdmissionError.statusUnavailable) {
        try NativeWriteClaim(
            directory: directory, machineLocation: .validationDirectory(directory),
            publicationID: UUID(), logicalUnitNames: Data([1]), origin: nil,
            mounts: { throw POSIXError(.EIO) })
    }
    #expect(try NativeWriteClaim.pending(in: directory) == nil)
}

@Test private func competingWritersCanOnlyReleaseTheirOwnUnissuedReservation() throws {
    let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    try FileManager.default.createDirectory(
        at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: directory) }
    let location = NativeMachineWriteClaim.Location.validationDirectory(directory)
    func reserveNative() throws -> NativeWriteClaim {
        try NativeWriteClaim(
            directory: directory, machineLocation: location, publicationID: UUID(),
            logicalUnitNames: Data([1]), origin: nil, mounts: { [] })
    }
    let last = NativeMachineWriteClaim.imageSlotCount - 1
    let firstImage = try NativeMachineWriteClaim.reserveImageWriter(at: location, startingAt: last)
    let secondImage = try NativeMachineWriteClaim.reserveImageWriter(at: location, startingAt: last)
    #expect(throws: NativeWriteAdmissionError.imageWriterReserved) { try reserveNative() }
    #expect(try NativeWriteClaim.pending(in: directory) == nil)
    try secondImage.release()
    #expect(throws: NativeWriteAdmissionError.imageWriterReserved) { try reserveNative() }
    try firstImage.release()
    let native = try reserveNative()
    #expect(throws: POSIXError(.EBUSY)) {
        try NativeMachineWriteClaim.reserveImageWriter(at: location, startingAt: last)
    }
    #expect(try !NativeMachineWriteClaim.imageWriterPending(at: location))
    try native.releaseAfterCleanEnd()
    #expect(try NativeWriteClaim.pending(in: directory) == nil)
}

@Test private func allImageSlotsOccupiedRefusesNewWriterAndPreservesForeignEntries() throws {
    let directory = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    try FileManager.default.createDirectory(
        at: directory, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: directory) }
    let location = NativeMachineWriteClaim.Location.validationDirectory(directory)
    let last = NativeMachineWriteClaim.imageSlotCount - 1
    let prefix = ".dev.soba.iscsi.kurazuna.image-write."
    let symlink = directory.appending(path: prefix + String(last))
    try FileManager.default.createSymbolicLink(atPath: symlink.path, withDestinationPath: "missing")
    #expect(try NativeMachineWriteClaim.imageWriterPending(at: location))
    for slot in 0..<last {
        let name = directory.appending(path: prefix + String(slot))
        try Data().write(to: name, options: .withoutOverwriting)
    }
    #expect(throws: POSIXError(.ENOSPC)) {
        try NativeMachineWriteClaim.reserveImageWriter(at: location, startingAt: last)
    }
    #expect(try FileManager.default.contentsOfDirectory(atPath: directory.path).count == last + 1)
    #expect(try FileManager.default.destinationOfSymbolicLink(atPath: symlink.path) == "missing")
}
