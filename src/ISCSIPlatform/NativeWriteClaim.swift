import Darwin
import Foundation

/// The controller accepts one writable owner at a time. Hold the same durable claim across
/// app launches and alternate target names. The kernel releases the descriptor on process
/// exit; the file survives until the live owner has proved a clean end.
public final class NativeWriteClaim {
    private struct Record: Codable {
        let version: Int
        let publicationID: UUID
        let logicalUnitNames: Data
        let origin: NativeWriteOrigin?
    }

    private static let name = "dev.soba.iscsi.kurazuna.pending-write"
    private let directory: Int32
    private let path: String
    private let file: Int32
    private let machine: NativeMachineWriteClaim
    private let owner = getpid()
    private var released = false

    static var standardDirectory: URL {
        get throws {
            try FileManager.default.url(
                for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil,
                create: false)
        }
    }

    @_spi(NativeWriter)
    public convenience init(publicationID: UUID, logicalUnitNames: Data, origin: NativeWriteOrigin?)
        throws
    {
        try self.init(
            directory: Self.standardDirectory, machineLocation: .shared,
            publicationID: publicationID, logicalUnitNames: logicalUnitNames, origin: origin,
            mounts: CachedMountTable.read)
    }

    @_spi(Validation)
    public convenience init(
        directory: URL, machineDirectory: URL? = nil, publicationID: UUID,
        logicalUnitNames: Data,
        origin: NativeWriteOrigin? = nil
    ) throws {
        try self.init(
            directory: directory,
            machineLocation: .validationDirectory(machineDirectory ?? directory),
            publicationID: publicationID, logicalUnitNames: logicalUnitNames, origin: origin,
            mounts: { [] })
    }

    init(
        directory url: URL, machineLocation: NativeMachineWriteClaim.Location,
        publicationID: UUID, logicalUnitNames: Data, origin: NativeWriteOrigin?,
        mounts: () throws -> [CachedMountTable.Entry]
    ) throws {
        guard !logicalUnitNames.isEmpty, logicalUnitNames.count <= 131_072 else {
            throw POSIXError(.EINVAL)
        }
        let directory = try Self.openDirectory(url)
        do {
            do {
                machine = try NativeMachineWriteClaim(at: machineLocation)
            } catch let error as POSIXError where error.code == .EEXIST {
                throw (try? Self.pending(in: directory))
                    ?? NativeWriteAdmissionError.outstandingPublication
            } catch {
                throw NativeWriteAdmissionError.machineClaimUnavailable
            }
            let file = openat(
                directory, Self.name, O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
            guard file >= 0 else {
                // Preserve the machine claim for an unfinished publication from an older build.
                if errno == EEXIST {
                    throw (try? Self.pending(in: directory))
                        ?? NativeWriteAdmissionError.outstandingPublication
                }
                let error = Self.posix()
                // Only release the machine reservation when this user definitely has no
                // older record. A directory can be readable but deny lookup of its entries.
                if let earlier = try Self.pending(in: directory) { throw earlier }
                try machine.release()
                throw error
            }
            do {
                guard flock(file, LOCK_EX | LOCK_NB) == 0 else { throw Self.posix() }
                let encoder = JSONEncoder()
                encoder.outputFormatting = [.withoutEscapingSlashes]
                let record = try encoder.encode(
                    Record(
                        version: 1, publicationID: publicationID,
                        logicalUnitNames: logicalUnitNames,
                        origin: origin))
                try record.withUnsafeBytes { bytes in
                    var written = 0
                    while written < bytes.count {
                        let n = Darwin.write(
                            file, bytes.baseAddress!.advanced(by: written), bytes.count - written)
                        if n < 0 && errno == EINTR { continue }
                        guard n > 0 else { throw n == 0 ? POSIXError(.EIO) : Self.posix() }
                        written += n
                    }
                }
                try NativeMachineWriteClaim.fullSync(file)
                try NativeMachineWriteClaim.fullSync(directory)
                try Self.verifyDirectory(directory, path: url.path)
                try machine.verify()
                // Older FSKit volumes can remain mounted after their app exits. Take the
                // snapshot while this claim is visible and the new disk is still unpublished.
                let entries: [CachedMountTable.Entry]
                let imageWriterReserved: Bool
                do {
                    imageWriterReserved = try NativeMachineWriteClaim.imageWriterPending(
                        at: machineLocation)
                    entries = imageWriterReserved ? [] : try mounts()
                } catch {
                    throw NativeWriteAdmissionError.statusUnavailable
                }
                if imageWriterReserved { throw NativeWriteAdmissionError.imageWriterReserved }
                if entries.contains(where: { entry in
                    entry.flags & UInt32(MNT_RDONLY) == 0
                        && ApplicationIdentity.allCases.contains { $0.fileSystemType == entry.type }
                }) {
                    throw NativeWriteAdmissionError.imageWriterMounted
                }
            } catch {
                // No producer has been admitted. A process crash before rollback leaves a
                // conservative claim, even if the record itself is partial.
                if (try? Self.verifyFile(file, directory: directory)) != nil,
                    unlinkat(directory, Self.name, 0) == 0,
                    (try? NativeMachineWriteClaim.fullSync(directory)) != nil
                {
                    try? machine.release()
                }
                close(file)
                throw error
            }
            self.file = file
            self.directory = directory
            self.path = url.path
        } catch {
            close(directory)
            throw error
        }
    }

    deinit {
        close(file)
        close(directory)
    }

    /// Only the original owner can release this particular file. Call after a proven drain,
    /// or when publication failed before the host could process any command.
    @_spi(NativeWriter) public func releaseAfterCleanEnd() throws {
        try verifyOwnership()
        guard unlinkat(directory, Self.name, 0) == 0 else { throw Self.posix() }
        released = true
        try NativeMachineWriteClaim.fullSync(directory)
        try machine.release()
    }

    /// The extension can inspect this empty machine-wide marker without access to user records.
    public static func requireImageWriterAvailable() throws {
        if try NativeMachineWriteClaim.pending(at: .shared) { throw POSIXError(.EBUSY) }
    }

    /// Only the originating user can see connection details. The machine claim has no payload.
    public static func pending() throws -> NativeWriteAdmissionError? {
        try pending(in: standardDirectory, machineLocation: .shared)
    }

    @_spi(Validation)
    public static func pending(in url: URL, machineDirectory: URL? = nil) throws
        -> NativeWriteAdmissionError?
    {
        try pending(in: url, machineLocation: .validationDirectory(machineDirectory ?? url))
    }

    private static func pending(in url: URL, machineLocation: NativeMachineWriteClaim.Location)
        throws -> NativeWriteAdmissionError?
    {
        if let issue = try pendingUserRecord(in: url) { return issue }
        return try NativeMachineWriteClaim.pending(at: machineLocation)
            ? .outstandingPublication : nil
    }

    private static func pendingUserRecord(in url: URL) throws -> NativeWriteAdmissionError? {
        let directory: Int32
        do { directory = try openDirectory(url) } catch let error as POSIXError
            where error.code == .ENOENT
        { return nil }
        defer { close(directory) }
        let issue = try pending(in: directory)
        try verifyDirectory(directory, path: url.path)
        return issue
    }

    private static func pending(in directory: Int32) throws -> NativeWriteAdmissionError? {
        var named = stat()
        guard fstatat(directory, name, &named, AT_SYMLINK_NOFOLLOW) == 0 else {
            if errno == ENOENT { return nil }
            throw posix()
        }
        guard named.st_mode & S_IFMT == S_IFREG, named.st_uid == geteuid(),
            named.st_mode & 0o077 == 0, named.st_nlink == 1,
            (1...196_608).contains(named.st_size)
        else { return .outstandingPublication }
        let file = openat(directory, name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK)
        guard file >= 0 else { return .outstandingPublication }
        // Writers finish the immutable record before publishing the disk. A partial or old
        // record still blocks admission. Only check the owner's lock after decoding the record.
        let handle = FileHandle(fileDescriptor: file, closeOnDealloc: false)
        defer { close(file) }
        var held = stat()
        guard fstat(file, &held) == 0, held.st_dev == named.st_dev, held.st_ino == named.st_ino,
            let data = try? handle.read(upToCount: Int(named.st_size) + 1),
            data.count == named.st_size,
            let record = try? JSONDecoder().decode(Record.self, from: data),
            record.version == 1, (1...131_072).contains(record.logicalUnitNames.count),
            let origin = record.origin
        else { return .outstandingPublication }
        // Ask which lock conflicts with a whole-file read lock on this independently opened
        // descriptor. The writer holds an exclusive lock before it publishes the record.
        var lock = flock()
        lock.l_type = Int16(F_RDLCK)
        lock.l_whence = Int16(SEEK_SET)
        guard fcntl(file, F_OFD_GETLK, &lock) == 0,
            (try? verifyFile(file, directory: directory)) != nil
        else {
            return .outstandingPublication
        }
        switch Int32(lock.l_type) {
        case F_WRLCK: return .activePublication(origin)
        case F_UNLCK: return .previousPublication(origin)
        default: return .outstandingPublication
        }
    }

    private static func openDirectory(_ url: URL) throws -> Int32 {
        guard url.isFileURL, url.host?.isEmpty != false, url.query == nil, url.fragment == nil
        else { throw POSIXError(.EINVAL) }
        let directory = open(url.path, O_DIRECTORY | O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard directory >= 0 else { throw posix() }
        do {
            var info = stat()
            guard fstat(directory, &info) == 0 else { throw posix() }
            guard info.st_uid == geteuid(), info.st_mode & 0o022 == 0 else {
                throw POSIXError(.EACCES)
            }
            return directory
        } catch {
            close(directory)
            throw error
        }
    }

    @_spi(NativeWriter) public func verifyOwnership() throws {
        guard owner == getpid(), !released else { throw POSIXError(.ESTALE) }
        try machine.verify()
        try Self.verifyDirectory(directory, path: path)
        try Self.verifyFile(file, directory: directory)
    }

    private static func verifyDirectory(_ directory: Int32, path: String) throws {
        var held = stat()
        var named = stat()
        guard fstat(directory, &held) == 0, lstat(path, &named) == 0,
            held.st_dev == named.st_dev, held.st_ino == named.st_ino,
            named.st_uid == geteuid(), named.st_mode & 0o022 == 0
        else { throw POSIXError(.ESTALE) }
    }

    private static func verifyFile(_ file: Int32, directory: Int32) throws {
        var held = stat()
        var named = stat()
        guard fstat(file, &held) == 0,
            fstatat(directory, Self.name, &named, AT_SYMLINK_NOFOLLOW) == 0,
            held.st_dev == named.st_dev, held.st_ino == named.st_ino, held.st_nlink == 1
        else { throw POSIXError(.ESTALE) }
    }

    private static func posix() -> POSIXError {
        POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }
}
