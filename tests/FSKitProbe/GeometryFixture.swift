import Darwin
import FSKitNativeDiagnostics
import Foundation
import ISCSICore
import ISCSIPlatform

/// OS-generated 4Kn GPT fixtures. Only reachable after the entry point validates
/// the private, nonce-named root; it never accepts a caller-supplied device.
enum GeometryFixture {
    static let byteCount = 512 * 1_048_576

    /// Holds only the outer FSKit mount. The caller checks the complete seed before
    /// attaching Disk.img and detaches that image before acknowledging the checkpoint.
    static func holdFaultBridge(_ source: String, root: URL, nonce: UUID) async throws {
        guard let url = URL(string: source) else { throw ProtocolError.invalidState }
        let descriptor = try ConnectionDescriptor(resourceURL: url)
        let prefix = "iqn.2026-10.dev.soba:lio-"
        let suffix = String(descriptor.targetName.dropFirst(prefix.count))
        guard descriptor.portal.host == "127.0.0.1", descriptor.mountID == nonce,
            descriptor.targetName == prefix + suffix, UUID(uuidString: suffix) != nil,
            descriptor.initiatorName == prefix + "probe-" + suffix,
            descriptor.lun == (try LogicalUnit(0)), descriptor.imagePresentation == .raw,
            !descriptor.readOnly, descriptor.chapUsername == nil,
            Bundle.main.object(forInfoDictionaryKey: "ISCSIUsesBlockResources") as? Bool == true
        else { throw ProtocolError.malformed("expected disposable LIO block-resource fixture") }

        let backend = SystemAttachmentBackend(root: root.appendingPathComponent("Mounts"))
        let bridge = try await backend.bridgeURL(for: nonce)
        do {
            try await backend.mountBridge(descriptor, at: bridge)
            try validateImage(bridge.appendingPathComponent("Disk.img"))
            try FSKitProbe.checkpoint("fault-bridge-mounted")
        } catch {
            try await backend.unmountBridge(descriptor, at: bridge)
            throw error
        }
        do {
            try await backend.unmountBridge(descriptor, at: bridge)
        } catch {
            let identity = try await backend.forcedReleaseIdentity(
                nil, descriptor: descriptor, bridgeURL: bridge)
            try await backend.forceReleaseBridge(
                identity, descriptor: descriptor, bridgeURL: bridge)
        }
    }

    static func validateImage(_ image: URL, requireGPT: Bool = true) throws {
        guard image.resolvingSymlinksInPath().path == image.path,
            try image.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]).isRegularFile
                == true,
            try image.resourceValues(forKeys: [.fileSizeKey]).fileSize == byteCount
        else { throw ProtocolError.malformed("private 4Kn image") }
        if requireGPT {
            let file = try FileHandle(forReadingFrom: image)
            defer { try? file.close() }
            let prefix = try file.read(upToCount: 8192) ?? Data()
            guard prefix.count == 8192,
                prefix.subdata(in: 512..<520) != Data("EFI PART".utf8),
                prefix.subdata(in: 4096..<4104) == Data("EFI PART".utf8),
                prefix.subdata(in: 4120..<4128) == Data([1, 0, 0, 0, 0, 0, 0, 0])
            else { throw ProtocolError.malformed("native 4Kn GPT header") }
        }
    }

    static func attachLocal(
        _ image: URL, readOnly: Bool, preparing: Bool = false, uncached: Bool = false,
        innerSync: Bool = false
    ) async throws -> DiskAttachment {
        guard ProcessInfo.processInfo.environment["ISCSI_TEST_ATTACH_METHOD"] == "legacy-4k" else {
            throw ProtocolError.invalidState
        }
        try validateImage(image, requireGPT: !preparing)
        let images = DiskImages()
        guard try await images.inventory().attachment(at: image) == nil else {
            throw AttachmentError.imageIdentityChanged
        }
        var cacheFD: Int32 = -1
        defer { if cacheFD >= 0 { close(cacheFD) } }
        if uncached {
            guard !preparing, !readOnly else { throw ProtocolError.invalidState }
            cacheFD = open(image.path, O_RDWR | O_CLOEXEC | O_NOFOLLOW)
            guard cacheFD >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            // F_GLOBAL_NOCACHE affects this newly created private file's vnode,
            // including the helper's open. It is not a system-wide setting and
            // is not persisted in the image. Its lifetime ends with this vnode.
            let previous = fcntl(cacheFD, F_GLOBAL_NOCACHE, 1)
            guard previous >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            print("IMAGE_CACHE_CONTROL perFileNoCache=true previous=\(previous)")
        }
        do {
            _ = try await SystemCommand.run(
                "/usr/bin/hdiutil",
                arguments: [
                    "attach", "-nokernel", "-nomount", "-plist", "-blocksize", "4096",
                    "-imagekey", "diskimage-class=CRawDiskImage",
                    readOnly ? "-readonly" : "-readwrite", image.path,
                ])
            guard let attached = try await images.inventory().attachment(at: image) else {
                throw AttachmentError.invalidImageResponse
            }
            let data = try await SystemCommand.run(
                "/usr/sbin/diskutil", arguments: ["info", "-plist", attached.device])
            guard
                let info = try PropertyListSerialization.propertyList(from: data, format: nil)
                    as? [String: Any], info["TotalSize"] as? Int == byteCount,
                info["DeviceBlockSize"] as? Int == 4096,
                info["WritableMedia"] as? Bool == !readOnly
            else { throw AttachmentError.invalidImageResponse }
            guard !preparing || !innerSync else { throw ProtocolError.invalidState }
            if !preparing {
                if innerSync {
                    try await mountSynchronizedHFS(
                        image: image, attachment: attached, readOnly: readOnly)
                } else {
                    _ = try await SystemCommand.run(
                        "/usr/sbin/diskutil", arguments: ["mountDisk", attached.device])
                }
            }
            guard let current = try await images.inventory().attachment(at: image),
                current.device == attached.device
            else { throw AttachmentError.imageIdentityChanged }
            if !preparing, !readOnly,
                ProcessInfo.processInfo.environment["ISCSI_TEST_NATIVE_INNER_SYNC"] == "1"
            {
                guard !innerSync else { throw ProtocolError.invalidState }
                try await updateSynchronousHFS(image: image, attachment: current)
            }
            return current
        } catch {
            if let current = try? await images.inventory().attachment(at: image) {
                try? await images.detach(current, at: image)
            }
            throw error
        }
    }

    private static func updateSynchronousHFS(image: URL, attachment: DiskAttachment) async throws {
        let images = DiskImages()
        guard try await images.inventory().attachment(at: image)?.device == attachment.device,
            attachment.volumeURLs.count == 1, let volume = attachment.volumeURLs.first
        else { throw AttachmentError.imageIdentityChanged }
        let data = try await SystemCommand.run(
            "/usr/sbin/diskutil", arguments: ["info", "-plist", volume.path])
        guard
            let info = try PropertyListSerialization.propertyList(from: data, format: nil)
                as? [String: Any], let device = info["DeviceNode"] as? String,
            device.range(of: "^/dev/disk[0-9]+s[0-9]+$", options: .regularExpression) != nil
        else { throw AttachmentError.imageIdentityChanged }
        let inventory = try await SystemCommand.run(
            "/usr/bin/hdiutil", arguments: ["info", "-plist"])
        guard
            let plist = try PropertyListSerialization.propertyList(from: inventory, format: nil)
                as? [String: Any], let allImages = plist["images"] as? [[String: Any]],
            let own = allImages.first(where: { $0["image-path"] as? String == image.path }),
            own["owner-uid"] as? UInt32 == geteuid(),
            let entities = own["system-entities"] as? [[String: Any]],
            entities.contains(where: {
                $0["dev-entry"] as? String == device && $0["mount-point"] as? String == volume.path
            })
        else { throw AttachmentError.imageIdentityChanged }
        try FixtureFileSystem.hfsPlus.verifyVolume(volume, readOnly: false)
        let result = iscsi_test_hfs_sync_mount(volume.path, device)
        let report: [String: Any] = [
            "image": image.path, "device": device, "volume": volume.path,
            "errno": result.error, "syscallAttempted": result.syscallAttempted != 0,
            "beforeFlags": result.beforeFlags, "afterFlags": result.afterFlags,
            "synchronousBefore": result.beforeFlags & UInt32(MNT_SYNCHRONOUS) != 0,
            "synchronousAfter": result.afterFlags & UInt32(MNT_SYNCHRONOUS) != 0,
            "sameOwnedImageVerified": true, "readOnly": false,
        ]
        let root =
            image.path.contains("/Mounts/")
            ? image.deletingLastPathComponent().deletingLastPathComponent()
                .deletingLastPathComponent()
            : image.deletingLastPathComponent()
        try JSONSerialization.data(withJSONObject: report, options: [.prettyPrinted, .sortedKeys])
            .write(
                to: root.appendingPathComponent("NativeSyncMount.json"),
                options: .withoutOverwriting)
        guard result.error == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: result.error) ?? .EIO)
        }
        try FixtureFileSystem.hfsPlus.verifyVolume(volume, readOnly: false)
        print("PASS: native mount update established synchronous HFS+ on the owned private image")
    }

    /// Mount only the HFS+ partition of this validated, owned disposable 4Kn image.
    /// Recovery copies keep the normal mount path; this changes the test source only.
    private static func mountSynchronizedHFS(
        image: URL, attachment: DiskAttachment, readOnly: Bool
    ) async throws {
        let images = DiskImages()
        guard try await images.inventory().attachment(at: image)?.device == attachment.device else {
            throw AttachmentError.imageIdentityChanged
        }
        let data = try await SystemCommand.run(
            "/usr/sbin/diskutil", arguments: ["list", "-plist", attachment.device])
        guard data.count <= 1_048_576,
            let tree = try PropertyListSerialization.propertyList(from: data, format: nil)
                as? [String: Any],
            let disks = tree["AllDisksAndPartitions"] as? [[String: Any]], disks.count == 1,
            disks[0]["DeviceIdentifier"] as? String == String(attachment.device.dropFirst(5)),
            let partitions = disks[0]["Partitions"] as? [[String: Any]], partitions.count <= 32
        else { throw ProtocolError.malformed("private 4Kn HFS+ partition inventory") }
        let hfs = partitions.filter { $0["Content"] as? String == "Apple_HFS" }
        let prefix = String(attachment.device.dropFirst(5)) + "s"
        guard hfs.count == 1, let partition = hfs[0]["DeviceIdentifier"] as? String,
            partition.hasPrefix(prefix)
        else { throw ProtocolError.malformed("private 4Kn HFS+ partition") }
        let suffix = partition.dropFirst(prefix.count)
        guard !suffix.isEmpty, suffix.utf8.allSatisfy({ (48...57).contains($0) })
        else { throw ProtocolError.malformed("private 4Kn HFS+ partition") }
        _ = try await SystemCommand.run(
            "/usr/sbin/diskutil",
            arguments: ["mount", "-mountOptions", readOnly ? "sync,ro" : "sync", partition])
        guard let current = try await images.inventory().attachment(at: image),
            current.device == attachment.device, current.volumeURLs.count == 1,
            let volume = current.volumeURLs.first
        else { throw AttachmentError.imageIdentityChanged }
        var status = statfs()
        guard statfs(volume.path, &status) == 0,
            status.f_flags & UInt32(MNT_SYNCHRONOUS) != 0,
            (status.f_flags & UInt32(MNT_RDONLY) != 0) == readOnly
        else { throw ProtocolError.malformed("4Kn HFS+ inner sync mount flags") }
        let kind = withUnsafePointer(to: &status.f_fstypename) {
            $0.withMemoryRebound(to: CChar.self, capacity: 16) { String(cString: $0) }
        }
        guard kind == "hfs" else { throw ProtocolError.malformed("4Kn inner mount filesystem") }
        let report: [String: Any] = [
            "image": image.path, "device": current.device, "partition": partition,
            "filesystem": kind, "synchronous": true, "readOnly": readOnly,
            "nativeDeviceBlockSize": 4096, "mountFlags": status.f_flags,
        ]
        print(
            "INNER_GEOMETRY_MOUNT "
                + String(
                    decoding: try JSONSerialization.data(
                        withJSONObject: report, options: [.sortedKeys]), as: UTF8.self))
    }

    static func prepare(root: URL, nonce: UUID, marker: Data) async throws {
        let format = try FixtureFileSystem.at(root)
        let paired = try FixtureFileSystem.manifest(at: root).companionExFAT == true
        let image = root.appendingPathComponent(format.imageName)
        guard !FileManager.default.fileExists(atPath: image.path),
            FileManager.default.createFile(
                atPath: image.path, contents: nil, attributes: [.posixPermissions: 0o600])
        else { throw ProtocolError.invalidState }
        let file = try FileHandle(forWritingTo: image)
        do {
            try file.truncate(atOffset: UInt64(byteCount))
            try file.close()
        } catch {
            try? file.close()
            throw error
        }
        let images = DiskImages()
        let attachment = try await attachLocal(image, readOnly: false, preparing: true)
        do {
            let nativeFormat =
                format == .hfsPlus
                ? (FixtureFileSystem.usesPlainHFSGeometryControl ? "HFS+" : "JHFS+")
                : format.displayName
            let labels = partitionLabels(nonce)
            var layout = [nativeFormat, labels[0], paired ? "128MiB" : "100%"]
            if paired { layout += ["ExFAT", labels[1], "0b"] }
            _ = try await SystemCommand.run(
                "/usr/sbin/diskutil",
                arguments: ["partitionDisk", attachment.device, "GPT"] + layout, timeout: 120)
            guard let current = try await images.inventory().attachment(at: image),
                current.device == attachment.device
            else { throw AttachmentError.invalidImageResponse }
            let volume: URL
            if paired {
                volume = try await checkPartitionPair(
                    current, root: root, nonce: nonce, readOnly: false)
            } else {
                guard current.volumeURLs.count == 1, let only = current.volumeURLs.first else {
                    throw AttachmentError.invalidImageResponse
                }
                volume = only
            }
            try format.verifyVolume(volume, readOnly: false)
            let markerURL = volume.appendingPathComponent("FSKit-validation.txt")
            try marker.write(to: markerURL)
            try SynchronizationBoundaryProbe.prepareIfRequested(at: volume)
            let output = try FileHandle(forWritingTo: markerURL)
            do {
                guard fcntl(output.fileDescriptor, F_FULLFSYNC) == 0 else { throw POSIXError(.EIO) }
                try output.close()
            } catch {
                try? output.close()
                throw error
            }
            try FixtureFileSystem.recordSpace(of: volume, at: root)
            try await images.detach(current, at: image)
            try validateImage(image)
            print("PASS: OS-generated 512 MiB \(format.displayName) fixture, GPT at byte 4096")
        } catch {
            if let current = try? await images.inventory().attachment(at: image) {
                try? await images.detach(current, at: image)
            }
            throw error
        }
    }

    static func partitionLabels(_ nonce: UUID) -> [String] {
        ["G4K", "X4K"].map { $0 + nonce.uuidString.prefix(8) }
    }

    /// Both direct partitions must keep their GPT identities when the disk is exported and mounted again.
    static func checkPartitionPair(_ disk: DiskAttachment, root: URL, nonce: UUID, readOnly: Bool)
        async throws -> URL
    {
        let labels = partitionLabels(nonce)
        guard disk.volumeURLs.count == 2,
            let first = disk.volumeURLs.first(where: { $0.lastPathComponent == labels[0] }),
            let second = disk.volumeURLs.first(where: { $0.lastPathComponent == labels[1] })
        else {
            throw ProtocolError.malformed(
                "expected both named 4Kn data volumes: \(disk.volumeURLs)")
        }

        struct Partition: Codable, Equatable {
            let label: String
            let guid: UUID
            let offset: UInt64
        }
        var partitions: [Partition] = []
        for (url, format) in [(first, FixtureFileSystem.hfsPlus), (second, .exfat)] {
            try format.verifyVolume(url, readOnly: readOnly)
            let data = try await SystemCommand.run(
                "/usr/sbin/diskutil", arguments: ["info", "-plist", url.path])
            guard
                let info = try PropertyListSerialization.propertyList(from: data, format: nil)
                    as? [String: Any],
                info["MountPoint"] as? String == url.path,
                info["ParentWholeDisk"] as? String == String(disk.device.dropFirst(5)),
                info["DeviceBlockSize"] as? Int == 4096, let id = info["DiskUUID"] as? String,
                let guid = UUID(uuidString: id),
                let offset = info["PartitionMapPartitionOffset"] as? UInt64, offset > 0,
                offset.isMultiple(of: 4096)
            else { throw ProtocolError.malformed("4Kn partition device or identity") }
            partitions.append(Partition(label: url.lastPathComponent, guid: guid, offset: offset))
        }
        guard partitions[0].guid != partitions[1].guid, partitions[0].offset < partitions[1].offset
        else {
            throw ProtocolError.malformed("independent 4Kn data partitions")
        }
        let reference = root.appendingPathComponent("PreparedPartitions.json")
        let companionFile = second.appendingPathComponent("FSKit-validation.txt")
        let contents = Data("ExFAT companion \(nonce.uuidString)\n".utf8)
        if readOnly {
            guard
                try JSONDecoder().decode([Partition].self, from: Data(contentsOf: reference))
                    == partitions,
                try Data(contentsOf: companionFile) == contents
            else {
                throw ProtocolError.malformed("4Kn partition identity or companion marker differs")
            }
            try JSONEncoder().encode(partitions).write(
                to: root.appendingPathComponent("MountedPartitions.json"),
                options: .withoutOverwriting)
        } else {
            try contents.write(to: companionFile, options: .withoutOverwriting)
            try JSONEncoder().encode(partitions).write(to: reference, options: .withoutOverwriting)
        }
        return first
    }

    static func writeMounted(root: URL, volume: URL, nonce: UUID, expected: Data, contents: Data)
        throws
    {
        let environment = ProcessInfo.processInfo.environment
        let progress: ((String) -> Void)? =
            environment["ISCSI_TEST_PILOT_FILE_PROGRESS"] == "1"
            ? { RecoveryProbe.emit("FILE_STAGE", ["stage": $0, "fixture": nonce.uuidString]) } : nil
        progress?("verify-mounted-directory")
        let format = try FixtureFileSystem.at(root)
        var opened = stat()
        var current = stat()
        let label = "G4K" + nonce.uuidString.prefix(8)
        let validMountName =
            volume.lastPathComponent.range(
                of: "^" + label + "( [0-9]+)?\\z", options: .regularExpression) != nil
        var mountInfo = statfs()
        guard volume.deletingLastPathComponent().path == "/Volumes", validMountName,
            let fd = environment["ISCSI_TEST_VERIFIED_VOLUME_FD"].flatMap(Int32.init), fd > 2,
            fstat(fd, &opened) == 0, lstat(volume.path, &current) == 0,
            opened.st_mode & S_IFMT == S_IFDIR, opened.st_dev == current.st_dev,
            opened.st_ino == current.st_ino,
            fstatfs(fd, &mountInfo) == 0,
            withUnsafeBytes(
                of: &mountInfo.f_mntonname,
                {
                    String(decoding: $0.prefix { $0 != 0 }, as: UTF8.self)
                }) == volume.path,
            environment["ISCSI_TEST_SYNC_BOUNDARY_SCOPE"] == "full-only",
            let operation = SynchronizationBoundaryProbe.mode,
            ["create", "grow", "overwrite", "shrink"].contains(operation)
        else { throw ProtocolError.malformed("verified fixture mount is required") }
        progress?("open-fixture-marker")
        let markerFD = openat(
            fd, "FSKit-validation.txt", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)
        guard markerFD >= 0 else { throw ProtocolError.malformed("fixture marker is missing") }
        let file = FileHandle(fileDescriptor: markerFD, closeOnDealloc: true)
        defer { try? file.close() }
        var info = stat()
        progress?("read-fixture-marker")
        guard fstat(markerFD, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
            info.st_dev == opened.st_dev, info.st_size == expected.count,
            try file.read(upToCount: expected.count + 1) == expected
        else { throw ProtocolError.malformed("mounted fixture marker differs") }
        progress?("verify-volume")
        try format.verifyVolume(volume, readOnly: false)
        func copyLocalImage() throws {
            let image = root.appendingPathComponent(format.imageName)
            guard clonefile(image.path, root.appendingPathComponent("Stable.img").path, 0) == 0
            else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        }
        var journalRead: (() throws -> Data)?
        var copyImage = environment["ISCSI_TEST_PILOT_LOCAL_CLONE"] == "1" ? copyLocalImage : nil
        let cloneFirst = environment["ISCSI_TEST_LOCAL_JOURNAL_ORDER"] == "clone-first"
        var cloneDirectory: Int32 = -1
        defer { if cloneDirectory >= 0 { close(cloneDirectory) } }
        if let value = environment["ISCSI_TEST_LOCAL_JOURNAL_FD"] {
            let image = root.appendingPathComponent(format.imageName)
            var backing = stat()
            var pathInfo = stat()
            guard environment["ISCSI_TEST_PILOT_LOCAL_CLONE"] == "1",
                let descriptor = Int32(value), descriptor > 2, descriptor != fd,
                let offset = environment["ISCSI_TEST_LOCAL_JOURNAL_OFFSET"].flatMap(Int64.init),
                fstat(descriptor, &backing) == 0, lstat(image.path, &pathInfo) == 0,
                backing.st_mode & S_IFMT == S_IFREG, backing.st_dev == pathInfo.st_dev,
                backing.st_ino == pathInfo.st_ino,
                fcntl(descriptor, F_GETFL) & O_ACCMODE == O_RDONLY,
                offset > 0, offset % 4096 == 0, offset <= backing.st_size - 48
            else { throw ProtocolError.malformed("local journal observation descriptor") }
            if cloneFirst {
                cloneDirectory = open(root.path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_DIRECTORY)
                guard cloneDirectory >= 0 else { throw POSIXError(.EIO) }
                copyImage = {
                    guard fclonefileat(descriptor, cloneDirectory, "Stable.img", 0) == 0 else {
                        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
                    }
                }
            }
            journalRead = {
                var header = Data(count: 48)
                let count = header.withUnsafeMutableBytes {
                    pread(descriptor, $0.baseAddress, $0.count, offset)
                }
                guard count == 48 else { throw POSIXError(.EIO) }
                return header
            }
        }
        try SynchronizationBoundaryProbe.run(
            root: root, volume: volume, contents: contents, verifiedDirectory: fd,
            postFullsyncCopy: copyImage, readLocalJournal: journalRead, cloneFirst: cloneFirst,
            progress: progress,
            checkpoint: {})
    }

    /// Local APFS-backed control. This observes the visible pre-close copy;
    /// it does not simulate host power loss or prove physical media persistence.
    static func writeLocalSynchronizedSnapshot(
        root: URL, contents: Data, applePassthrough: Bool = false
    ) async throws {
        guard try FixtureFileSystem.at(root) == .hfsPlus else { throw ProtocolError.invalidState }
        let image = root.appendingPathComponent(
            applePassthrough ? "PassthroughMount/HFSPlus.cdr" : "HFSPlus.cdr")
        let copySource = root.appendingPathComponent(
            applePassthrough ? "PassthroughSource/HFSPlus.cdr" : "HFSPlus.cdr")
        let snapshot = root.appendingPathComponent("Stable.img")
        let images = DiskImages()
        let attachment = try await attachLocal(
            image, readOnly: false,
            uncached: ProcessInfo.processInfo.environment["ISCSI_TEST_UNCACHED_IMAGE"] == "1",
            innerSync: ProcessInfo.processInfo.environment["ISCSI_TEST_GEOMETRY_INNER_SYNC"] == "1")
        do {
            try await DeviceFeatureProbe.captureIfRequested(
                root: root, image: image, attachment: attachment,
                localRegularFile: !applePassthrough)
            guard attachment.volumeURLs.count == 1, let volume = attachment.volumeURLs.first else {
                throw AttachmentError.invalidImageResponse
            }
            try FixtureFileSystem.hfsPlus.verifyVolume(volume, readOnly: false)
            let path = volume.appendingPathComponent("FSKit-written.txt")
            let descriptor = open(path.path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0o600)
            guard descriptor >= 0 else { throw POSIXError(.EIO) }
            let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
            do {
                try file.write(contentsOf: contents)
                try file.synchronize()
                guard fcntl(descriptor, F_FULLFSYNC) == 0 else { throw POSIXError(.EIO) }
                let synchronized = DispatchTime.now().uptimeNanoseconds
                guard clonefile(copySource.path, snapshot.path, 0) == 0 else {
                    throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
                }
                let copied = DispatchTime.now().uptimeNanoseconds
                let report: [String: Any] = [
                    "nativeDeviceBlockSize": 4096, "localRegularFile": !applePassthrough,
                    "applePassthrough": applePassthrough, "remoteDurabilityTest": false,
                    "writtenHandleOpenAtCopy": true, "physicalPowerLossTest": false,
                    "plainHFSControl": FixtureFileSystem.usesPlainHFSGeometryControl,
                    "fullsyncReturnedUptimeNS": synchronized, "copyFinishedUptimeNS": copied,
                ]
                try JSONSerialization.data(withJSONObject: report, options: [.sortedKeys])
                    .write(
                        to: root.appendingPathComponent(
                            applePassthrough
                                ? "PassthroughSyncControl.json" : "LocalSyncControl.json"))
                try file.close()
            } catch {
                try? file.close()
                throw error
            }
            try await images.detach(attachment, at: image)
        } catch {
            if let current = try? await images.inventory().attachment(at: image) {
                try? await images.detach(current, at: image)
            }
            throw error
        }
    }
}
