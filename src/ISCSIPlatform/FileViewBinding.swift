import Darwin
import Foundation

/// The app records both resources before it asks FSKit to publish the view. The
/// extension verifies them using the descriptors it actually received from FSKit.
struct FileViewBinding: Codable, Sendable, Equatable {
    struct Node: Codable, Sendable, Equatable {
        let device: dev_t
        let inode: ino_t
        let fsid0: Int32
        let fsid1: Int32

        init(_ fd: Int32) throws {
            var node = stat()
            var fs = statfs()
            guard fstat(fd, &node) == 0, fstatfs(fd, &fs) == 0 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
            device = node.st_dev
            inode = node.st_ino
            (fsid0, fsid1) = fs.f_fsid.val
        }
    }

    let connection: UUID
    let generation: UUID
    let sourcePath: String
    let source: Node
    let image: Node
    let lease: Node

    struct Activation: Codable, Equatable, Sendable {
        let connection: UUID
        let generation: UUID
        /// A second activation of the same two resources still creates a different mount.
        let instance: UUID
        static let attribute = "dev.soba.iscsi.file-view-activation"
    }

    static func verifyName(_ url: URL, fd: Int32) throws {
        var named = stat()
        var held = stat()
        guard lstat(url.path, &named) == 0, fstat(fd, &held) == 0,
            named.st_dev == held.st_dev, named.st_ino == held.st_ino,
            held.st_nlink == 1
        else { throw POSIXError(.ESTALE) }
    }

    static func activation(on fd: Int32) throws -> Activation {
        var bytes = [UInt8](repeating: 0, count: 4096)
        let count = bytes.withUnsafeMutableBytes {
            fgetxattr(fd, Activation.attribute, $0.baseAddress, $0.count, 0, 0)
        }
        guard count > 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        return try JSONDecoder().decode(Activation.self, from: Data(bytes.prefix(count)))
    }

    static func readFile(_ url: URL, lock: Int32 = 0) throws -> (FileHandle, Data) {
        let fd = open(url.path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW)
        guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        var info = stat()
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
            info.st_uid == geteuid(), info.st_nlink == 1, info.st_mode & 0o077 == 0,
            (1...4096).contains(info.st_size)
        else { throw POSIXError(.ESTALE) }
        if lock != 0, flock(fd, lock | LOCK_NB) != 0 {
            // This inode guards the mounted view's backing resources. The app
            // uses EWOULDBLOCK separately for its single-instance store lock.
            let code = errno
            throw POSIXError(code == EWOULDBLOCK ? .EBUSY : POSIXErrorCode(rawValue: code) ?? .EIO)
        }
        try verifyName(url, fd: fd)
        let data = try handle.read(upToCount: 4097) ?? Data()
        guard data.count == info.st_size else { throw POSIXError(.ESTALE) }
        return (handle, data)
    }
}
