#if DEBUG
    import Darwin
    import Foundation
    import ISCSICore
    import Testing

    @testable import ISCSIAppModel
    @testable import ISCSIPlatform

    private func mountCycleArguments() -> [String] {
        [
            MountCycleValidation.option, UUID().uuidString, "iqn.2026-10.test:filesystem",
            "3", "4096", UUID().uuidString, UUID().uuidString,
        ]
    }

    @Test func mountCycleRejectsAmbiguousDiskSelection() throws {
        let arguments = mountCycleArguments()
        let cycle = try MountCycleValidation(arguments: arguments)
        #expect(cycle.blockSize == 4096)
        #expect(cycle.lun.displayIdentifier == "3")
        for (index, value) in [
            (0, "-other"), (1, ""), (2, ""), (3, "16384"), (4, "0"), (5, ""), (6, ""),
        ] {
            var invalid = arguments
            invalid[index] = value
            #expect(throws: (any Error).self) { try MountCycleValidation(arguments: invalid) }
        }
        #expect(throws: (any Error).self) {
            try MountCycleValidation(arguments: arguments + ["extra"])
        }
    }

    @MainActor @Test func mountCycleWaitsForTheSameNativeDiskToAcquireItsMount() async throws {
        let id = UUID()
        let identity = try InitiatorIdentity.makeNew()
        let descriptor = try ConnectionDescriptor(
            profileID: UUID(), portal: Portal("127.0.0.1"), initiatorName: identity.name,
            targetName: "iqn.2026-11.test:fixture", lun: LogicalUnit(0), readOnly: true,
            isid: identity.seed, mountID: id)
        var published = AttachedDisk(
            entry: try AttachmentJournalEntry(
                id: id, descriptor: descriptor, bridgeURL: URL(filePath: "/unused/\(id)"),
                phase: .nativePublication, nativeControllerIdentifier: "dev.soba.test.controller"))
        published.phase = .connected
        published.connectionState = .connected
        published.verificationFailed = false
        published.ownsNativePublication = true
        published.attachment = DiskAttachment(device: "/dev/disk99", volumeURLs: [])
        let volume = URL(filePath: "/Volumes/Fixture")
        var mounted = published
        mounted.attachment = DiskAttachment(device: "/dev/disk99", volumeURLs: [volume])
        var calls = 0
        let found = try await MountCycleValidation.fixtureVolume(on: published) {
            calls += 1
            return calls == 1 ? published : mounted
        }
        #expect(found == volume && calls == 2)
        mounted.attachment = DiskAttachment(device: "/dev/disk100", volumeURLs: [volume])
        await #expect(throws: (any Error).self) {
            try await MountCycleValidation.fixtureVolume(on: published) { mounted }
        }
        mounted = published
        mounted.connectionState = .interrupted
        await #expect(throws: (any Error).self) {
            try await MountCycleValidation.fixtureVolume(on: published) { mounted }
        }
    }

    @Test func mountCycleRequiresExactFixtureContentsAndRefusesSymbolicLinks() throws {
        let cycle = try MountCycleValidation(arguments: mountCycleArguments())
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let directory = open(root.path, O_RDONLY | O_DIRECTORY | O_CLOEXEC)
        try #require(directory >= 0)
        defer { close(directory) }
        let file = root.appendingPathComponent(cycle.filename)
        try cycle.payload.write(to: file)
        try cycle.checkFile(cycle.filename, in: directory, expected: cycle.payload)
        #expect(throws: (any Error).self) {
            try cycle.checkFile(cycle.filename, in: directory, expected: Data())
        }
        var changed = cycle.payload
        changed[changed.count - 1] ^= 1
        #expect(throws: (any Error).self) {
            try cycle.checkFile(cycle.filename, in: directory, expected: changed)
        }
        try FileManager.default.createSymbolicLink(
            at: root.appendingPathComponent("link"), withDestinationURL: file)
        #expect(throws: (any Error).self) {
            try cycle.checkFile("link", in: directory, expected: cycle.payload)
        }
    }

    @Test func externalProbeRequiresAnIdentifiedDisposable4KnTarget() throws {
        let guid = UUID().uuidString.lowercased()
        var args = mountCycleArguments()
        args[0] = MountCycleValidation.connectFixtureOption
        for (kind, lun) in [("lio", "0"), ("tgt", "1")] {
            args[2] = "iqn.2026-10.dev.soba:" + kind + "-" + guid
            args[3] = lun
            #expect(try MountCycleValidation(arguments: args).connectFixture)
            for (index, value) in [
                (2, args[2] + "extra"), (2, "unrelated-" + guid),
                (3, lun == "0" ? "1" : "0"), (3, "2"), (4, "512"),
            ] {
                var wrong = args
                wrong[index] = value
                #expect(throws: (any Error).self) { try MountCycleValidation(arguments: wrong) }
            }
        }
    }

    @Test func readOnlyPeerRequiresDistinctFixtureIdentities() throws {
        var args = mountCycleArguments()
        args[0] = MountCycleValidation.connectPairOption
        args[2] = "iqn.2026-10.dev.soba:tgt-" + UUID().uuidString.lowercased()
        args[3] = "1"
        args += ["2", UUID().uuidString, UUID().uuidString]
        let cycle = try MountCycleValidation(arguments: args)
        let peer = try #require(cycle.peer)
        #expect(cycle.connectFixture && peer.lun.displayIdentifier == "2")
        #expect(peer.volumeID == UUID(uuidString: args[8]))
        #expect(peer.marker == UUID(uuidString: args[9]))
        for (index, value) in [(7, "1"), (7, "0"), (7, "16384"), (8, args[5]), (9, args[6])] {
            var wrong = args
            wrong[index] = value
            #expect(throws: (any Error).self) { try MountCycleValidation(arguments: wrong) }
        }
    }

    @Test func directRemountChecksBothVersionsAndRefusesAnUnrelatedDestination() throws {
        var args = mountCycleArguments()
        args[0] = MountCycleValidation.replaceFixtureOption
        args[2] = "iqn.2026-10.dev.soba:lio-" + UUID().uuidString.lowercased()
        args[3] = "0"
        let cycle = try MountCycleValidation(arguments: args)
        #expect(cycle.replaceFixture)
        args[4] = "512"
        #expect(throws: (any Error).self) { try MountCycleValidation(arguments: args) }
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let source = root.appending(path: "Source")
        let dest = root.appending(path: "Destination")
        let new = Data(repeating: 0x31, count: 32_768)
        try new.write(to: source)
        try Data([1]).write(to: dest)
        #expect(throws: (any Error).self) { try cycle.checkReplacement(at: root, publish: true) }
        #expect(try Data(contentsOf: dest) == Data([1]))
        try Data(repeating: 0x5c, count: 65_573).write(to: dest)
        try cycle.checkReplacement(at: root, publish: true)
        try cycle.checkReplacement(at: root, publish: false)
        #expect(try Data(contentsOf: dest) == new)
    }
#endif
