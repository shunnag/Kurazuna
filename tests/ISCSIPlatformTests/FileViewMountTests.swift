import Darwin
import Foundation
import Testing

@testable import ISCSIPlatform

private struct ViewFixture {
    let temporary: URL
    let manager: FileViewMounts
    let id = UUID()
    let folder: URL
    let leaseURL: URL
    let lease: FileHandle
    let binding: FileViewBinding
    let mount: URL

    init() throws {
        temporary = FileManager.default.temporaryDirectory.resolvingSymlinksInPath()
            .appendingPathComponent("kurazuna-view-" + UUID().uuidString, isDirectory: true)
        let base = temporary.appendingPathComponent("File Views", isDirectory: true)
        folder = base.appendingPathComponent(id.uuidString, isDirectory: true)
        try FileManager.default.createDirectory(
            at: folder, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
        leaseURL = folder.appendingPathComponent("Binding.json")
        let fd = open(leaseURL.path, O_EXCL | O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        guard fd >= 0 else { throw POSIXError(.EIO) }
        lease = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        let node = try FileViewBinding.Node(fd)
        binding = FileViewBinding(
            connection: id, generation: UUID(), sourcePath: "/Volumes/Fixture",
            source: node, image: node, lease: node)
        try lease.write(contentsOf: JSONEncoder().encode(binding))
        mount = folder.appendingPathComponent(binding.generation.uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: mount, withIntermediateDirectories: false)
        manager = FileViewMounts(
            bridgeRoot: temporary.appendingPathComponent("Mounts"), table: { [] })
    }

    func clean() throws {
        try lease.close()
        try FileManager.default.removeItem(at: temporary)
    }
}

@Test private func absentFileViewStillRequiresTheExtensionToReleaseTheSameLease() async throws {
    let f = try ViewFixture()
    defer { try? f.clean() }
    let confirmed = try #require(try await f.manager.capture(f.id))
    #expect(confirmed.mount == nil)
    #expect(flock(f.lease.fileDescriptor, LOCK_EX | LOCK_NB) == 0)
    await #expect(throws: POSIXError(.EBUSY)) {
        try await f.manager.release(f.id, force: true, confirmed: confirmed)
    }
    #expect(FileManager.default.fileExists(atPath: f.leaseURL.path))
    #expect(flock(f.lease.fileDescriptor, LOCK_UN) == 0)
    try await f.manager.release(f.id, force: true, confirmed: confirmed)
    #expect(!FileManager.default.fileExists(atPath: f.folder.path))
    try await f.manager.release(f.id, force: true, confirmed: confirmed)
}

@Test private func replacingLeaseWithIdenticalBytesCannotAuthorizeLowerRelease() async throws {
    let f = try ViewFixture()
    defer { try? f.clean() }
    let proof = try #require(try await f.manager.capture(f.id))
    let old = f.temporary.appendingPathComponent("original")
    try FileManager.default.moveItem(at: f.leaseURL, to: old)
    try FileManager.default.copyItem(at: old, to: f.leaseURL)
    await #expect(throws: POSIXError(.ESTALE)) {
        try await f.manager.release(f.id, force: true, confirmed: proof)
    }
    #expect(FileManager.default.fileExists(atPath: f.mount.path))
}

@Test private func earlierConfirmationCannotRemoveANewUnmountedFileViewIntent() async throws {
    let f = try ViewFixture()
    defer { try? f.clean() }
    let proof = try #require(try await f.manager.capture(f.id))
    let replacement = FileViewBinding(
        connection: f.id, generation: UUID(), sourcePath: f.binding.sourcePath,
        source: f.binding.source, image: f.binding.image, lease: f.binding.lease)
    try f.lease.truncate(atOffset: 0)
    try f.lease.write(contentsOf: JSONEncoder().encode(replacement))
    await #expect(throws: POSIXError(.ESTALE)) {
        try await f.manager.release(f.id, force: true, confirmed: proof)
    }
    #expect(FileManager.default.fileExists(atPath: f.leaseURL.path))
}

@Test private func aDifferentMountAtThePrivateViewPathIsLeftInPlace() async throws {
    let f = try ViewFixture()
    defer { try? f.clean() }
    let foreign = CachedMountTable.Entry(
        type: "hfs", source: "/dev/disk900022s1",
        path: f.mount.path, owner: geteuid(), flags: 0)
    let manager = FileViewMounts(
        bridgeRoot: f.temporary.appendingPathComponent("Mounts"), table: { [foreign] })
    await #expect(throws: POSIXError(.ESTALE)) { try await manager.release(f.id) }
    #expect(FileManager.default.fileExists(atPath: f.leaseURL.path))
}

@Test private func absentOrForeignManagedViewCannotOpenItsLowerVolumeInFinder() async throws {
    let f = try ViewFixture()
    defer { try? f.clean() }
    let volume = URL(fileURLWithPath: "/Volumes/Fixture", isDirectory: true)
    await #expect(throws: AttachmentError.ownershipUnverified) {
        try await f.manager.finderDirectory(f.id, for: volume)
    }
    let foreign = CachedMountTable.Entry(
        type: "hfs", source: "/dev/disk900022s1", path: f.mount.path, owner: geteuid(), flags: 0)
    let manager = FileViewMounts(
        bridgeRoot: f.temporary.appendingPathComponent("Mounts"), table: { [foreign] })
    await #expect(throws: POSIXError(.ESTALE)) {
        try await manager.finderDirectory(f.id, for: volume)
    }
}

@Test private func restartCanRetireAnEmptyFileViewRecordDirectory() async throws {
    let f = try ViewFixture()
    defer { try? f.clean() }
    try FileManager.default.removeItem(at: f.mount)
    try FileManager.default.removeItem(at: f.leaseURL)
    try await f.manager.release(f.id)
    #expect(!FileManager.default.fileExists(atPath: f.folder.path))
}
