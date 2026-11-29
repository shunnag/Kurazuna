#if DEBUG
    import Darwin
    import Foundation
    import ISCSICore
    import ISCSIPlatform

    /// A fixed save/eject/reopen scenario in the ordinary development app.
    /// The fixture creator supplies the volume UUID and plants the marker before exporting the LUN.
    struct MountCycleValidation {
        static let option = "--test-mount-cycle"
        static let connectFixtureOption = "--test-connect-4kn-fixture"
        static let replaceFixtureOption = "--test-replace-remount-4kn-fixture"
        static let connectPairOption = "--test-connect-4kn-pair"
        static let options = [
            option, connectFixtureOption, replaceFixtureOption, connectPairOption,
        ]
        struct ReadOnlyPeer: Sendable {
            let lun: LogicalUnit
            let volumeID: UUID
            let marker: UUID
        }

        let peer: ReadOnlyPeer?
        let operation: String
        var connectFixture: Bool {
            operation == Self.connectFixtureOption || operation == Self.connectPairOption
        }
        var replaceFixture: Bool { operation == Self.replaceFixtureOption }
        let serverID: UUID
        let target: String
        let lun: LogicalUnit
        let blockSize: UInt32
        let volumeID: UUID
        let marker: UUID
        let runID = UUID()

        init(arguments: [String]) throws {
            let pair = arguments.first == Self.connectPairOption
            guard arguments.count == (pair ? 10 : 7),
                Self.options.contains(arguments[0]),
                let serverID = UUID(uuidString: arguments[1]),
                !arguments[2].isEmpty, arguments[2].utf8.count <= 223,
                let number = UInt16(arguments[3]), let size = UInt32(arguments[4]),
                [512, 4096].contains(size),
                let volumeID = UUID(uuidString: arguments[5]),
                let marker = UUID(uuidString: arguments[6])
            else { throw ProtocolError.malformed("mount cycle arguments") }
            self.serverID = serverID
            target = arguments[2]
            lun = try LogicalUnit(number)
            blockSize = size
            self.volumeID = volumeID
            self.marker = marker
            operation = arguments[0]
            if pair {
                guard
                    let other = UInt16(arguments[7]), other != number, other > 0,
                    let peerVolume = UUID(uuidString: arguments[8]), peerVolume != volumeID,
                    let peerMarker = UUID(uuidString: arguments[9]), peerMarker != marker
                else { throw ProtocolError.malformed("expected a distinct read-only fixture LUN") }
                peer = try ReadOnlyPeer(
                    lun: LogicalUnit(other), volumeID: peerVolume, marker: peerMarker)
            } else {
                peer = nil
            }
            if connectFixture || replaceFixture {
                let prefix = number == 0 ? "iqn.2026-10.dev.soba:lio-" : "iqn.2026-10.dev.soba:tgt-"
                let suffix = String(target.dropFirst(prefix.count))
                guard size == 4096, number <= 1, target.hasPrefix(prefix),
                    UUID(uuidString: suffix)?.uuidString.lowercased() == suffix
                else { throw ProtocolError.malformed("expected a disposable 4Kn target and LUN") }
            }
        }

        var filename: String { "Kurazuna-" + runID.uuidString + ".bin" }
        var payload: Data { Data(String(repeating: runID.uuidString + "\n", count: 2048).utf8) }

        @MainActor
        func run(using model: AppModel) async throws -> URL? {
            if peer != nil,
                Bundle.main.object(forInfoDictionaryKey: "KurazunaMountCycleVersion") as? String
                    != "4"
            {
                throw ProtocolError.unsupported("two-LUN test build")
            }
            #if !KURAZUNA_EXFAT_FILE_TEST
                if replaceFixture { throw ProtocolError.unsupported("direct exFAT test build") }
            #endif
            guard model.recoveryComplete, !model.busy, model.attached.isEmpty,
                model.untrackedBridgeURLs.isEmpty, model.issue == nil
            else {
                throw ProtocolError.malformed(
                    "the app has unfinished recovery, active disks or a startup error")
            }
            guard let server = model.document?.servers.first(where: { $0.id == serverID }),
                ["127.0.0.1", "::1"].contains(server.portal.host)
            else { throw ProtocolError.malformed("expected the saved loopback test server") }

            model.search(server)
            await model.waitForCurrentOperation()
            guard model.issue == nil,
                let found = model.targets[server.id]?.first(where: { $0.name == target })
            else { throw ProtocolError.malformed("test target discovery") }

            model.inspect(found, server: server)
            await model.waitForCurrentOperation()
            guard model.issue == nil,
                let disk = model.choices[model.choiceKey(server, target)]?.first(where: {
                    $0.lun == lun
                }),
                disk.information?.capacity.blockSize == blockSize, !disk.isWriteProtected,
                let address = disk.connectionAddress,
                ["127.0.0.1", "::1"].contains(address.portal.host)
            else { throw ProtocolError.malformed("test target, LUN or sector size") }

            let steps: [Step]
            if replaceFixture {
                steps = [.identify, .replace, .reopen]
            } else if connectFixture {
                steps = [.identify, .write]
            } else {
                steps = [.identify, .write, .verify]
            }
            #if KURAZUNA_EXFAT_FILE_TEST
                var previousMount: UUID?
            #endif
            for step in steps {
                let readOnly = step == .identify || step == .verify
                guard model.canConnect(disk, readOnly: readOnly) else {
                    throw ProtocolError.malformed("connection unavailable during \(step)")
                }
                model.connect(disk, server: server, readOnly: readOnly)
                await model.waitForCurrentOperation()
                guard model.issue == nil, model.attached.count == 1,
                    let mounted = model.attached.first,
                    mounted.descriptor.profileID == serverID,
                    mounted.descriptor.targetName == target,
                    mounted.descriptor.lun == lun, mounted.descriptor.readOnly == readOnly,
                    mounted.phase == .connected
                else { throw ProtocolError.malformed("test volume mount during \(step)") }
                do {
                    if step == .replace || step == .reopen {
                        #if KURAZUNA_EXFAT_FILE_TEST
                            guard let direct = mounted.directFileVolumeURL,
                                PilotGPT.presentsDirectFile(mounted.descriptor),
                                direct == mounted.bridgeURL,
                                let mountID = mounted.descriptor.mountID,
                                mountID != previousMount
                            else { throw ProtocolError.malformed("direct exFAT mount identity") }
                            previousMount = mountID
                            try await Task.detached {
                                try self.checkReplacement(at: direct, publish: step == .replace)
                            }.value
                        #else
                            throw ProtocolError.unsupported("direct exFAT test build")
                        #endif
                    } else {
                        #if KURAZUNA_EXFAT_FILE_TEST || KURAZUNA_HFS_FILE_TEST
                            if connectFixture, step == .write,
                                let direct = mounted.directFileVolumeURL,
                                PilotGPT.presentsDirectFile(mounted.descriptor),
                                direct == mounted.bridgeURL
                            {
                                return direct
                            }
                        #endif
                        let volume = try await Self.fixtureVolume(on: mounted) {
                            try await Task.sleep(for: .milliseconds(250))
                            await model.refreshConnectionHealth()
                            guard model.issue == nil, model.attached.count == 1 else { return nil }
                            return model.attached.first
                        }
                        try await Task.detached { try self.checkVolume(volume, step: step) }.value
                        if connectFixture && step == .write { return volume }
                    }
                } catch {
                    if readOnly || connectFixture || replaceFixture {
                        model.eject(mounted)
                        await model.waitForCurrentOperation()
                    }
                    throw error
                }
                model.eject(mounted)
                await model.waitForCurrentOperation()
                guard model.issue == nil, model.attached.isEmpty else {
                    throw ProtocolError.malformed("normal ejection")
                }
            }
            return nil
        }

        /// Keep the verified writable disk mounted throughout a second connection on the same target.
        @MainActor
        func connectPeer(_ peer: ReadOnlyPeer, using model: AppModel) async throws -> URL {
            guard model.attached.count == 1, let first = model.attached.first,
                first.phase == .connected, !first.descriptor.readOnly,
                first.descriptor.profileID == serverID, first.descriptor.targetName == target,
                first.descriptor.lun == lun,
                let server = model.document?.servers.first(where: { $0.id == serverID }),
                let disk = model.choices[model.choiceKey(server, target)]?.first(where: {
                    $0.lun == peer.lun
                }),
                disk.information?.capacity.blockSize == 4096,
                let portal = disk.connectionAddress?.portal,
                ["127.0.0.1", "::1"].contains(portal.host),
                model.canConnect(disk, readOnly: true)
            else {
                throw ProtocolError.malformed("expected the connected primary and its 4Kn peer")
            }
            model.connect(disk, server: server, readOnly: true)
            await model.waitForCurrentOperation()
            guard model.issue == nil, model.attached.count == 2,
                let retained = model.attached.first(where: { $0.id == first.id }),
                retained.phase == .connected, retained.attachment == first.attachment,
                let other = model.attached.first(where: { $0.id != first.id }),
                other.phase == .connected, other.descriptor.readOnly,
                other.descriptor.profileID == serverID, other.descriptor.targetName == target,
                other.descriptor.lun == peer.lun
            else { throw ProtocolError.malformed("read-only peer connection") }
            let volume = try await Self.fixtureVolume(on: other) {
                try await Task.sleep(for: .milliseconds(250))
                await model.refreshConnectionHealth()
                return model.attached.first(where: { $0.id == other.id })
            }
            try await Task.detached { try self.checkVolume(volume, step: .verify, peer: peer) }
                .value
            return volume
        }

        // Disk Arbitration may mount the filesystem after the native disk has been published.
        @MainActor
        static func fixtureVolume(on disk: AttachedDisk, refresh: () async throws -> AttachedDisk?)
            async throws -> URL
        {
            var observed = disk
            let deadline = ContinuousClock.now + .seconds(20)
            while let attachment = observed.attachment, attachment.volumeMountIssue == nil {
                if attachment.volumeURLs.count == 1 { return attachment.volumeURLs[0] }
                guard attachment.volumeURLs.isEmpty, disk.ownsNativePublication,
                    ContinuousClock.now < deadline, let next = try await refresh(),
                    next.id == disk.id, next.ownsNativePublication, next.phase == .connected,
                    !next.verificationFailed, next.connectionState == .connected,
                    next.attachment?.device == attachment.device
                else { break }
                observed = next
            }
            throw ProtocolError.malformed("expected one mounted test volume on the connected disk")
        }

        enum Step { case identify, write, verify, replace, reopen }

        func checkReplacement(at volume: URL, publish: Bool) throws {
            let root = open(volume.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard root >= 0 else { throw Self.posix() }
            defer { close(root) }
            let new = Data(repeating: 0x31, count: 32_768)
            if publish {
                try checkFile(
                    "Destination", in: root, expected: Data(repeating: 0x5c, count: 65_573))
                try checkFile("Source", in: root, expected: new)
                guard renameat(root, "Source", root, "Destination") == 0 else { throw Self.posix() }
            }
            try checkFile("Destination", in: root, expected: new)
            for name in ["Source", ".KZHold", "Disk.img"] {
                var info = stat()
                guard fstatat(root, name, &info, AT_SYMLINK_NOFOLLOW) == -1, errno == ENOENT
                else { throw ProtocolError.malformed("unexpected name on the direct volume") }
            }
        }

        private func checkVolume(_ volume: URL, step: Step, peer: ReadOnlyPeer? = nil) throws {
            let directory = open(volume.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
            guard directory >= 0 else { throw Self.posix() }
            defer { close(directory) }
            var descriptor = stat()
            var path = stat()
            let values = try volume.resourceValues(forKeys: [
                .volumeUUIDStringKey, .volumeIsReadOnlyKey,
            ])
            guard volume.deletingLastPathComponent().standardizedFileURL.path == "/Volumes",
                values.volumeUUIDString.flatMap(UUID.init(uuidString:))
                    == (peer?.volumeID ?? volumeID),
                values.volumeIsReadOnly == (step != .write),
                fstat(directory, &descriptor) == 0, lstat(volume.path, &path) == 0,
                path.st_dev == descriptor.st_dev, path.st_ino == descriptor.st_ino
            else { throw ProtocolError.malformed("test volume identity or access") }

            if connectFixture || replaceFixture {
                try checkFile(
                    "FSKit-validation.txt", in: directory,
                    expected: Data(
                        "FSKit validation \((peer?.marker ?? marker).uuidString.lowercased())\n"
                            .utf8))
                return
            }
            try checkFile(
                ".kurazuna-test-volume", in: directory,
                expected: Data((marker.uuidString + "\n").utf8))
            if step == .write {
                let fd = openat(
                    directory, filename, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0o600
                )
                guard fd >= 0 else { throw Self.posix() }
                let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
                try handle.write(contentsOf: payload)
                guard fcntl(fd, F_FULLFSYNC) == 0 else { throw Self.posix() }
                try handle.close()
                guard fcntl(directory, F_FULLFSYNC) == 0 else { throw Self.posix() }
            } else if step == .verify {
                try checkFile(filename, in: directory, expected: payload)
            }
        }

        func checkFile(_ name: String, in directory: Int32, expected: Data) throws {
            let fd = openat(directory, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC)
            guard fd >= 0 else { throw Self.posix() }
            let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            defer { try? handle.close() }
            var info = stat()
            var root = stat()
            guard fstat(directory, &root) == 0, fstat(fd, &info) == 0,
                info.st_dev == root.st_dev, info.st_mode & S_IFMT == S_IFREG,
                info.st_size == expected.count,
                try handle.read(upToCount: expected.count + 1) == expected
            else { throw ProtocolError.malformed("test file contents") }
        }

        private static func posix() -> POSIXError {
            POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
    }
#endif
