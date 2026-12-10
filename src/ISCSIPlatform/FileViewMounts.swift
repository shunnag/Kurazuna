import Darwin
import Foundation
import ISCSICore
import Synchronization

/// A private directory per connection holds the mount intent and the activation
/// that answered it. Neither a mount point nor a BSD name grants force authority.
final class FileViewMounts: Sendable {
    struct Mounted: Sendable, Equatable {
        let activation: FileViewBinding.Activation
        let root: ImageMountRoot

        static func == (lhs: Self, rhs: Self) -> Bool {
            lhs.activation == rhs.activation && lhs.root.fileSystemID == rhs.root.fileSystemID
                && lhs.root.path == rhs.root.path && lhs.root.source == rhs.root.source
        }
    }

    private let base: URL
    struct Observation: Sendable, Equatable {
        let binding: FileViewBinding
        let mount: Mounted?
    }

    /// Both the waiting caller and a bounded kernel call retain their operation.
    /// If a call times out, no new operation can run until the kernel call returns.
    private final class Operation: Sendable {
        let finish: @Sendable () -> Void
        init(finish: @escaping @Sendable () -> Void) { self.finish = finish }
        deinit { finish() }
    }
    private let operations = Mutex<Set<UUID>>([])

    private func begin(_ id: UUID) throws -> Operation {
        guard operations.withLock({ $0.insert(id).inserted }) else { throw POSIXError(.EBUSY) }
        return Operation { [self] in _ = operations.withLock { $0.remove(id) } }
    }
    private let table: @Sendable () throws -> [CachedMountTable.Entry]

    init(bridgeRoot: URL, table: @escaping @Sendable () throws -> [CachedMountTable.Entry]) {
        base = bridgeRoot.deletingLastPathComponent().appendingPathComponent(
            "File Views", isDirectory: true)
        self.table = table
    }

    private func folder(_ id: UUID) -> URL {
        base.appendingPathComponent(id.uuidString, isDirectory: true)
    }

    private func view(_ b: FileViewBinding) -> URL {
        folder(b.connection).appendingPathComponent(b.generation.uuidString, isDirectory: true)
    }

    private func directory(_ path: URL, create: Bool = false) throws {
        if create && mkdir(path.path, 0o700) != 0 && errno != EEXIST {
            throw ImageMountRoot.failure()
        }
        var info = stat()
        guard lstat(path.path, &info) == 0 else { throw ImageMountRoot.failure() }
        guard info.st_mode & S_IFMT == S_IFDIR, info.st_uid == geteuid(),
            info.st_mode & 0o777 == 0o700
        else { throw POSIXError(.ESTALE) }
    }

    private func createBinding(
        connection: UUID, source: URL, directoryFD: Int32, imageFD: Int32,
        lease: URL
    ) throws -> FileViewBinding {
        let generation = UUID()
        let temp = base.appendingPathComponent("." + generation.uuidString + ".pending")
        let fd = open(temp.path, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw ImageMountRoot.failure() }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { unlink(temp.path) }
        let value = try FileViewBinding(
            connection: connection, generation: generation,
            sourcePath: source.path, source: .init(directoryFD), image: .init(imageFD),
            lease: .init(fd))
        try handle.write(contentsOf: JSONEncoder().encode(value))
        try handle.synchronize()
        guard renamex_np(temp.path, lease.path, UInt32(RENAME_EXCL)) == 0 else {
            throw ImageMountRoot.failure()
        }
        return value
    }

    private func binding(_ id: UUID) throws -> FileViewBinding? {
        do {
            try directory(base)
            try directory(folder(id))
        } catch let e as POSIXError where e.code == .ENOENT { return nil }
        let path = folder(id).appendingPathComponent("Binding.json")
        do {
            let (lease, data) = try FileViewBinding.readFile(path)
            let value = try JSONDecoder().decode(FileViewBinding.self, from: data)
            guard value.connection == id, value.sourcePath.hasPrefix("/"),
                try FileViewBinding.Node(lease.fileDescriptor) == value.lease
            else { throw POSIXError(.ESTALE) }
            return value
        } catch let error as POSIXError where error.code == .ENOENT {
            // mkdir precedes intent creation. Cleanup removes the intent last.
            guard try FileManager.default.contentsOfDirectory(atPath: folder(id).path).isEmpty,
                try !table().contains(where: {
                    $0.path == folder(id).path || $0.path.hasPrefix(folder(id).path + "/")
                })
            else { throw POSIXError(.ESTALE) }
            return nil
        }
    }

    private func entry(_ b: FileViewBinding) throws -> CachedMountTable.Entry? {
        let matches = try table().filter { $0.path == view(b).path }
        guard let entry = matches.first else { return nil }
        guard matches.count == 1, entry.isFSKit, entry.type == "passthroughfs",
            entry.owner == geteuid(), entry.fileSystemID?.isValid == true,
            let url = URL(string: entry.source), url.isFileURL, url.host?.isEmpty != false,
            url.path == b.sourcePath || url.path == b.sourcePath + "/"
        else { throw POSIXError(.ESTALE) }
        return entry
    }

    private func pin(_ b: FileViewBinding, entry: CachedMountTable.Entry) async throws -> Mounted {
        let result: Result<Mounted, any Error> = await BoundedCall.run(
            deadline: BoundedCall.deadline, timedOut: .failure(POSIXError(.ETIMEDOUT))
        ) {
            Result {
                let root = try ImageMountRoot(path: entry.path, source: entry.source)
                let receipt = try root.fileViewActivation()
                guard root.fileSystemID == entry.fileSystemID, receipt.connection == b.connection,
                    receipt.generation == b.generation
                else { throw POSIXError(.ESTALE) }
                return Mounted(activation: receipt, root: root)
            }
        }
        return try result.get()
    }

    /// Only tested source layouts may call this while writes to 4Kn HFS+ remain disabled.
    func publish(
        connection: UUID, member: ImageMountRoot, child: String, image: URL, imageIdentity: Data,
        module: String, runner: SystemAttachmentBackend.MountRunner,
        validate: @Sendable () async throws -> Void
    ) async throws {
        let op = try begin(connection)
        defer { withExtendedLifetime(op) {} }
        guard image.deletingLastPathComponent().lastPathComponent == connection.uuidString
        else { throw POSIXError(.ESTALE) }
        let source = URL(fileURLWithPath: member.path, isDirectory: true).appendingPathComponent(
            child, isDirectory: true)
        let root = try member.openChildDirectory(child)
        let fd = open(image.path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw ImageMountRoot.failure() }
        defer { close(fd) }
        var bytes = [UInt8](repeating: 0, count: imageIdentity.count + 1)
        let count = bytes.withUnsafeMutableBytes {
            fgetxattr(
                fd, ConnectionDescriptor.identityAttributeName, $0.baseAddress, $0.count, 0, 0)
        }
        guard count == imageIdentity.count, bytes.prefix(count).elementsEqual(imageIdentity) else {
            throw POSIXError(.ESTALE)
        }
        try await validate()
        try directory(base, create: true)
        let dir = folder(connection)
        guard try binding(connection) == nil else { throw POSIXError(.EEXIST) }
        try directory(dir, create: true)
        let lease = dir.appendingPathComponent("Binding.json")
        let b = try createBinding(
            connection: connection, source: source, directoryFD: root.fileDescriptor, imageFD: fd,
            lease: lease)
        guard mkdir(view(b).path, 0o700) == 0 else { throw ImageMountRoot.failure() }
        guard !image.path.contains(","), !lease.path.contains(",") else {
            throw POSIXError(.EINVAL)
        }
        _ = try await runner(
            "/sbin/mount",
            [
                "-F", "-t", module, "-o", "-B=" + image.path + ",-P=" + lease.path,
                source.path, view(b).path,
            ], 60)
        guard let observed = try await capture(connection), observed.binding == b,
            observed.mount != nil
        else { throw POSIXError(.ESTALE) }
        try await validate()
    }

    func hasRecord(_ id: UUID) throws -> Bool { try binding(id) != nil }

    func capture(_ id: UUID) async throws -> Observation? {
        guard let b = try binding(id) else { return nil }
        guard let e = try entry(b) else { return Observation(binding: b, mount: nil) }
        let (lease, _) = try FileViewBinding.readFile(
            folder(id).appendingPathComponent("Binding.json"))
        guard try FileViewBinding.Node(lease.fileDescriptor) == b.lease else {
            throw POSIXError(.ESTALE)
        }
        let expected = try FileViewBinding.activation(on: lease.fileDescriptor)
        let held = try await pin(b, entry: e)
        guard held.activation == expected, try entry(b) == e else { throw POSIXError(.ESTALE) }
        return Observation(binding: b, mount: held)
    }

    func finderDirectory(_ id: UUID, for volume: URL) async throws -> URL {
        guard let observation = try await capture(id), let mount = observation.mount,
            URL(fileURLWithPath: observation.binding.sourcePath).deletingLastPathComponent().path
                == volume.path
        else { throw AttachmentError.ownershipUnverified }
        return URL(fileURLWithPath: mount.root.path, isDirectory: true)
    }

    func release(_ id: UUID, force: Bool = false, confirmed: Observation? = nil) async throws {
        let op = try begin(id)
        defer { withExtendedLifetime(op) {} }
        guard let observed = try await capture(id) else {
            if let confirmed, try entry(confirmed.binding) != nil { throw POSIXError(.ESTALE) }
            try remove(folder(id), directory: true)
            return
        }
        let b = observed.binding
        if force, confirmed?.binding != b { throw POSIXError(.ESTALE) }
        if let active = observed.mount {
            if force, active != confirmed?.mount { throw POSIXError(.ESTALE) }
            let root = force ? confirmed?.mount?.root : active.root
            let timeout = BridgeUnmount.deadline
            let until = ContinuousClock.now + timeout
            let result: Result<Void, any Error> = await BoundedCall.run(
                deadline: timeout, timedOut: .failure(POSIXError(.ETIMEDOUT))
            ) { [self, op] in
                defer { withExtendedLifetime(op) {} }
                return Result {
                    guard let root, try entry(b)?.fileSystemID == root.fileSystemID
                    else { throw POSIXError(.ESTALE) }
                    try root.unmount(force: force, deadline: until)
                }
            }
            try result.get()
        }
        // No lower unmount until the name is vacant AND the extension has
        // closed the contracted backing resources, including after a restart.
        let dir = folder(id)
        let lease = dir.appendingPathComponent("Binding.json")
        let (handle, bytes) = try FileViewBinding.readFile(lease, lock: LOCK_EX)
        defer { try? handle.close() }
        guard try JSONDecoder().decode(FileViewBinding.self, from: bytes) == b,
            try FileViewBinding.Node(handle.fileDescriptor) == b.lease, try entry(b) == nil
        else { throw POSIXError(.EBUSY) }
        try remove(view(b), directory: true)
        try FileViewBinding.verifyName(lease, fd: handle.fileDescriptor)
        try remove(lease)
        try remove(dir, directory: true)
    }

    private func remove(_ url: URL, directory: Bool = false) throws {
        let result = directory ? rmdir(url.path) : unlink(url.path)
        guard result == 0 || errno == ENOENT else { throw ImageMountRoot.failure() }
    }
}
