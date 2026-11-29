import Darwin
import Foundation
import ISCSICore

/// O_EVTONLY pins this mount's vnode without keeping the mounted filesystem busy.
/// An ejection can never select a replacement mounted at the old path.
final class ImageMountRoot: @unchecked Sendable {
    private let descriptor: Int32
    let path: String
    let source: String
    let fileSystemID: CachedMountTable.FileSystemID
    private let lock = NSLock()
    private var finished = false

    init(path: String, source: String, grant: UUID? = nil) throws {
        let fd = open(path, O_DIRECTORY | O_EVTONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw Self.failure() }
        do {
            var info = statfs()
            guard fstatfs(fd, &info) == 0 else { throw Self.failure() }
            guard Self.text(&info.f_mntonname) == path, Self.text(&info.f_mntfromname) == source,
                info.f_flags & UInt32(MNT_ROOTFS) == 0
            else { throw POSIXError(.ESTALE) }
            if let grant {
                guard info.f_owner == geteuid(),
                    Self.text(&info.f_fstypename) == ApplicationIdentity.current.fileSystemType
                else { throw POSIXError(.ESTALE) }
                var bytes = [UInt8](repeating: 0, count: 37)
                let n = bytes.withUnsafeMutableBytes {
                    fgetxattr(
                        fd, ConnectionDescriptor.imageWriteIDAttributeName, $0.baseAddress,
                        $0.count, 0, 0)
                }
                guard n == 36, bytes.prefix(36).elementsEqual(grant.uuidString.utf8)
                else { throw POSIXError(.ESTALE) }
            }
            fileSystemID = .init(first: info.f_fsid.val.0, second: info.f_fsid.val.1)
            guard fileSystemID.isValid else { throw POSIXError(.ESTALE) }
        } catch {
            close(fd)
            throw error
        }
        descriptor = fd
        self.path = path
        self.source = source
    }

    deinit { close(descriptor) }

    var hasUnmounted: Bool { lock.withLock { finished } }

    func openChildDirectory(_ name: String) throws -> FileHandle {
        guard !name.isEmpty, name != ".", name != "..", !name.contains("/"), !name.contains("\0")
        else { throw POSIXError(.EINVAL) }
        let fd = openat(descriptor, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw Self.failure() }
        let child = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        let node = try FileViewBinding.Node(fd)
        guard node.fsid0 == fileSystemID.first, node.fsid1 == fileSystemID.second else {
            throw POSIXError(.ESTALE)
        }
        return child
    }

    func fileViewActivation() throws -> FileViewBinding.Activation {
        try FileViewBinding.activation(on: descriptor)
    }

    func unmount(force: Bool = false, deadline: ContinuousClock.Instant? = nil) throws {
        try lock.withLock {
            if finished { return }
            var info = statfs()
            guard fstatfs(descriptor, &info) == 0, info.f_fsid.val.0 == fileSystemID.first,
                info.f_fsid.val.1 == fileSystemID.second,
                Self.text(&info.f_mntonname) == path, Self.text(&info.f_mntfromname) == source
            else { throw POSIXError(.ESTALE) }
            if let deadline, ContinuousClock.now >= deadline { throw POSIXError(.ETIMEDOUT) }
            guard funmount(descriptor, force ? MNT_FORCE : 0) == 0 else { throw Self.failure() }
            finished = true
        }
    }

    private static func text<T>(_ tuple: inout T) -> String {
        withUnsafeBytes(of: &tuple) { String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self) }
    }

    static func failure() -> POSIXError { POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
}

extension BridgeUnmount {
    static func bounded(path: String, source: String, grant: UUID) async -> Self {
        await BoundedCall.run(deadline: deadline, timedOut: .timedOut) {
            do {
                try ImageMountRoot(path: path, source: source, grant: grant).unmount()
                return .unmounted
            } catch let e as POSIXError { return .failed(e.code.rawValue) } catch {
                return .failed(EIO)
            }
        }
    }
}

extension DiskImages {
    static func unmountMembers(
        _ roots: [ImageMountRoot], matching members: [String: String],
        beforeUnmount: @escaping @Sendable () throws -> Void = {}
    ) async throws -> Bool {
        guard !roots.isEmpty else { return false }
        let result: Result<Bool, POSIXError> = await BoundedCall.run(
            deadline: BridgeUnmount.deadline, timedOut: .failure(POSIXError(.ETIMEDOUT))
        ) {
            do {
                // A previous attempt can cleanly unmount one member before another is busy.
                // A volume reappearing at a completed member's path invalidates the proof.
                let pending = roots.filter { !$0.hasUnmounted }
                guard pending.count == members.count,
                    pending.allSatisfy({ members[$0.path] == $0.source })
                else { return .success(false) }
                for root in pending {
                    try beforeUnmount()
                    try root.unmount()
                }
                return .success(true)
            } catch let error as POSIXError { return .failure(error) } catch {
                return .failure(POSIXError(.EIO))
            }
        }
        switch result {
        case .success(let complete): return complete
        case .failure(let error)
        where [.EPERM, .EACCES, .ESTALE, .ENOENT, .EINVAL].contains(error.code):
            // Disk Arbitration may still finish the requested ejection. These observations
            // cannot authorize reusing the writable backing.
            return false
        case .failure(let error): throw error
        }
    }
}
