import Darwin
import Foundation

/// An empty, exclusive claim shared by all installations and users on this startup volume.
/// Dropping the descriptor, including on process death, deliberately leaves the claim on disk.
final class NativeMachineWriteClaim {
    enum Location {
        case shared
        case validationDirectory(URL)

        var url: URL {
            switch self {
            case .shared: URL(fileURLWithPath: "/Users/Shared", isDirectory: true)
            case .validationDirectory(let url): url
            }
        }
    }

    private static func name(for validationID: UUID?) -> String {
        let name = ".dev.soba.iscsi.kurazuna.pending-write"
        return validationID.map { name + ".test." + $0.uuidString } ?? name
    }

    // Only these names participate. A native claimant must be able to check every possible
    // image reservation, including ones outside the current user's mount table.
    static let imageSlotCount = 4096

    private static func imagePrefix(for validationID: UUID?) -> String {
        let base = ".dev.soba.iscsi.kurazuna.image-write"
        return (validationID.map { base + ".test." + $0.uuidString } ?? base) + "."
    }

    private let name: String
    private let location: Location
    private let directory: Int32
    private let file: Int32
    private let owner = getpid()

    convenience init(at location: Location, validationID: UUID? = nil) throws {
        try self.init(at: location, name: Self.name(for: validationID))
    }

    private init(at location: Location, name: String) throws {
        self.name = name
        self.location = location
        let directory = try Self.openDirectory(at: location)
        do {
            let file = openat(
                directory, name, O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard file >= 0 else { throw Self.posix() }
            self.file = file
            self.directory = directory
        } catch {
            close(directory)
            throw error
        }
        // Persist the claim before admitting any producer. Leave a conservative claim if
        // persistence or verification fails. Another user must never infer a clean end.
        try Self.fullSync(file)
        try Self.fullSync(directory)
        try verify()
    }

    deinit {
        close(file)
        close(directory)
    }

    static func pending(at location: Location, validationID: UUID? = nil) throws -> Bool {
        // Metadata inspection in the sandbox needs only directory search permission.
        // Writers keep a readable descriptor for F_FULLFSYNC after create/unlink.
        let directory = try openDirectory(at: location, searchOnly: true)
        defer { close(directory) }
        var info = stat()
        if fstatat(directory, name(for: validationID), &info, AT_SYMLINK_NOFOLLOW) == 0 {
            return true
        }
        if errno == ENOENT { return false }
        throw posix()
    }

    /// Announce first, then inspect the native marker. The native owner checks the slots
    /// only after announcing itself. Never move an admitted writer to a different slot.
    static func reserveImageWriter(
        at location: Location, validationID: UUID? = nil,
        startingAt first: Int = Int.random(in: 0..<imageSlotCount),
        didAnnounce: () throws -> Void = {}
    ) throws -> NativeMachineWriteClaim {
        guard (0..<imageSlotCount).contains(first) else { throw POSIXError(.EINVAL) }
        let prefix = imagePrefix(for: validationID)
        for offset in 0..<imageSlotCount {
            let slot = (first + offset) % imageSlotCount
            let claim: NativeMachineWriteClaim
            do {
                claim = try NativeMachineWriteClaim(
                    at: location, name: prefix + String(slot))
            } catch let error as POSIXError where error.code == .EEXIST { continue }
            do {
                try didAnnounce()
                if try pending(at: location, validationID: validationID) {
                    throw POSIXError(.EBUSY)
                }
            } catch {
                // The grant has not left this process; only roll back our own reservation.
                try claim.release()
                throw error
            }
            return claim
        }
        throw POSIXError(.ENOSPC)
    }

    static func imageWriterPending(at location: Location, validationID: UUID? = nil) throws -> Bool
    {
        let directory = try openDirectory(at: location, searchOnly: true)
        defer { close(directory) }
        // No directory listing or count snapshot can prove absence while other clients create
        // and retire reservations. Inspect each fixed name under the pinned parent instead.
        let prefix = imagePrefix(for: validationID)
        var info = stat()
        for slot in 0..<imageSlotCount {
            if fstatat(
                directory, prefix + String(slot), &info, AT_SYMLINK_NOFOLLOW)
                == 0
            {
                return true
            }
            if errno != ENOENT { throw posix() }
        }
        return false
    }

    func verify() throws {
        guard owner == getpid() else { throw POSIXError(.ESTALE) }
        let current = try Self.openDirectory(at: location)
        defer { close(current) }
        var namedDirectory = stat()
        var heldDirectory = stat()
        var held = stat()
        var named = stat()
        guard fstat(current, &namedDirectory) == 0, fstat(directory, &heldDirectory) == 0,
            namedDirectory.st_dev == heldDirectory.st_dev,
            namedDirectory.st_ino == heldDirectory.st_ino,
            fstat(file, &held) == 0,
            fstatat(directory, name, &named, AT_SYMLINK_NOFOLLOW) == 0,
            held.st_dev == named.st_dev, held.st_ino == named.st_ino, held.st_uid == geteuid(),
            held.st_mode & S_IFMT == S_IFREG, held.st_mode & 0o077 == 0, held.st_nlink == 1,
            held.st_size == 0
        else { throw POSIXError(.ESTALE) }
    }

    func release() throws {
        try verify()
        guard unlinkat(directory, name, 0) == 0 else { throw Self.posix() }
        try Self.fullSync(directory)
    }

    private static func openDirectory(at location: Location, searchOnly: Bool = false) throws
        -> Int32
    {
        let access = searchOnly ? O_SEARCH : O_DIRECTORY | O_RDONLY
        let directory = open(location.url.path, access | O_NOFOLLOW | O_CLOEXEC)
        guard directory >= 0 else { throw posix() }
        do {
            var info = stat()
            guard fstat(directory, &info) == 0 else { throw posix() }
            switch location {
            case .shared:
                let users = open("/Users", O_SEARCH | O_NOFOLLOW | O_CLOEXEC)
                guard users >= 0 else { throw posix() }
                defer { close(users) }
                var parent = stat()
                var startupData = stat()
                guard fstat(users, &parent) == 0, stat("/System/Volumes/Data", &startupData) == 0
                else { throw posix() }
                guard parent.st_uid == 0, parent.st_mode & 0o022 == 0,
                    parent.st_dev == info.st_dev, info.st_dev == startupData.st_dev
                else { throw POSIXError(.EACCES) }
                try requireNoExtendedACL(users)
                var volume = statfs()
                guard fstatfs(directory, &volume) == 0 else { throw posix() }
                guard
                    volume.f_flags & UInt32(MNT_LOCAL | MNT_IGNORE_OWNERSHIP) == UInt32(MNT_LOCAL),
                    info.st_uid == 0, info.st_mode & S_ISVTX != 0
                else { throw POSIXError(.EACCES) }
                // A custom ACL can give other users deletion rights despite the sticky bit.
                try requireNoExtendedACL(directory)
            case .validationDirectory:
                guard info.st_uid == geteuid(), info.st_mode & 0o022 == 0 else {
                    throw POSIXError(.EACCES)
                }
            }
            return directory
        } catch {
            close(directory)
            throw error
        }
    }

    private static func requireNoExtendedACL(_ fd: Int32) throws {
        if let acl = acl_get_fd_np(fd, ACL_TYPE_EXTENDED) {
            acl_free(UnsafeMutableRawPointer(acl))
            throw POSIXError(.EACCES)
        }
        guard errno == ENOENT else { throw posix() }
    }

    static func fullSync(_ fd: Int32) throws {
        var rc: Int32
        repeat { rc = fcntl(fd, F_FULLFSYNC) } while rc < 0 && errno == EINTR
        guard rc == 0 else { throw posix() }
    }

    private static func posix() -> POSIXError {
        POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
}
