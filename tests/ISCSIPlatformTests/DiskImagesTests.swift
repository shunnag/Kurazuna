import Foundation
import GPTMediaFixtures
import ISCSICore
import Synchronization
import Testing
import zlib

@testable import ISCSIPlatform

private let imageURL = URL(fileURLWithPath: "/private/tmp/iscsi-diskimages-tests/Disk.img")
private let imageByteCount: UInt64 = 16_777_216
private let imageDevice = "/dev/disk900000"

private final class MediaIdentities: @unchecked Sendable {
    private let lock = NSLock()
    private var identifiers: [String: UInt64] = [imageDevice: 41, "/dev/disk900001": 42]
    func replace(_ device: String) { lock.withLock { identifiers[device] = 43 } }
    func read(_ devices: [String]) -> [String: UInt64] {
        lock.withLock { identifiers.filter { devices.contains($0.key) } }
    }
}

private actor ForceImageEjection: DiskEjectionService {
    private(set) var normalAttempts = 0
    private(set) var forced: [[String: UInt64]] = []
    func pendingImagePaths() -> Set<String> { [] }
    func eject(
        device: String, image: URL, unmountDevices: [String],
        validate: @escaping @Sendable () async throws -> Void
    ) throws {
        normalAttempts += 1
        throw POSIXError(.EBUSY)
    }
    func forceEject(
        device: String, image: URL, unmountDevices: [String],
        mediaIdentifiers: [String: UInt64],
        validate: @escaping @Sendable () async throws -> Void
    ) async throws {
        forced.append(mediaIdentifiers)
        try await validate()
    }
}

@Test private func forceImageObservationIncludesTheAPFSContainerAndPhysicalMedia() async throws {
    let commands = ImageCommands(Array(repeating: .success(try snapshot()), count: 4))
    let identities = MediaIdentities()
    let service = ForceImageEjection()
    let images = DiskImages(
        run: commands.run, fileSize: { _ in imageByteCount }, ejection: service,
        mediaIdentifiers: identities.read)
    let proof = try await images.captureForceEjectionIdentity(
        DiskAttachment(device: imageDevice, volumeURLs: []), at: imageURL)
    #expect(proof.unmountDevices == ["/dev/disk900001", imageDevice])
    #expect(proof.mediaIdentifiers == [imageDevice: 41, "/dev/disk900001": 42])
    #expect(await service.forced.isEmpty)
    try await images.forceDetach(proof, at: imageURL)
    #expect(await service.forced == [[imageDevice: 41, "/dev/disk900001": 42]])
}

@Test(arguments: [imageDevice, "/dev/disk900001"])
private func reusingEitherBSDDeviceNameAfterConfirmationStopsForceEjection(_ device: String)
    async throws
{
    let commands = ImageCommands(Array(repeating: .success(try snapshot()), count: 3))
    let identities = MediaIdentities()
    let service = ForceImageEjection()
    let images = DiskImages(
        run: commands.run, fileSize: { _ in imageByteCount }, ejection: service,
        mediaIdentifiers: identities.read)
    let proof = try await images.captureForceEjectionIdentity(
        DiskAttachment(device: imageDevice, volumeURLs: []), at: imageURL)
    identities.replace(device)
    await #expect(throws: AttachmentError.imageIdentityChanged) {
        try await images.forceDetach(proof, at: imageURL)
    }
    #expect(await service.forced.isEmpty)
}

private func imagePlist(_ value: [String: Any]) throws -> Data {
    try PropertyListSerialization.data(fromPropertyList: value, format: .binary, options: 0)
}
private func entities(device: String = imageDevice, mounted: Bool = false) -> [[String: Any]] {
    var entities: [[String: Any]] = [
        ["dev-entry": device, "content-hint": "GUID_partition_scheme"],
        ["dev-entry": device + "s1", "content-hint": "Apple_APFS"],
        ["dev-entry": "/dev/disk900001", "content-hint": "EF57347C-0000-11AA-AA11-00306543ECAC"],
    ]
    if mounted {
        entities.append(["dev-entry": "/dev/disk900001s1", "mount-point": "/Volumes/iSCSI Fixture"])
    }
    return entities
}
private func snapshot(
    device: String = imageDevice, mounted: Bool = false, path: URL = imageURL, copies: Int = 1
) throws -> Data {
    try imagePlist([
        "images": Array(
            repeating: [
                "image-path": path.path,
                "system-entities": entities(device: device, mounted: mounted),
            ], count: copies)
    ])
}

private final class ImageCommandCancellation: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    var observed: Bool { lock.withLock { value } }
    func record() { lock.withLock { value = true } }
}

private actor ImageCommands {
    struct Call: Sendable, Equatable {
        let program: String
        let arguments: [String]
        let timeout: TimeInterval
    }
    private let replies: [Result<Data, any Error>]
    private let pauseAt: Int?
    private let observesCancellation: Bool
    private let cancellation = ImageCommandCancellation()
    private var paused: CheckedContinuation<Void, Never>?
    private(set) var calls: [Call] = []
    var isPaused: Bool { paused != nil }
    var cancellationObserved: Bool { cancellation.observed }
    init(
        _ replies: [Result<Data, any Error>], pauseAt: Int? = nil,
        observesCancellation: Bool = false
    ) {
        self.replies = replies
        self.pauseAt = pauseAt
        self.observesCancellation = observesCancellation
    }
    func run(_ program: String, _ arguments: [String], _ timeout: TimeInterval) async throws -> Data
    {
        let index = calls.count
        calls.append(Call(program: program, arguments: arguments, timeout: timeout))
        guard index < replies.count else { throw ProtocolError.invalidState }
        if index == pauseAt {
            let cancellation = cancellation
            let observing = observesCancellation
            try await withTaskCancellationHandler {
                await withCheckedContinuation { paused = $0 }
                if observing { try Task.checkCancellation() }
            } onCancel: {
                if observing { cancellation.record() }
            }
        }
        return try replies[index].get()
    }
    func release() {
        paused?.resume()
        paused = nil
    }
}

private func imageClient(_ commands: ImageCommands) -> DiskImages {
    DiskImages(
        run: commands.run, fileSize: { _ in imageByteCount },
        header: { _ in Data(repeating: 0, count: 8192) }, sourceBlockSize: { _ in nil })
}

private func successfulCommands(readOnly: Bool = false, mounted: Bool = false, path: URL = imageURL)
    throws -> [Result<Data, any Error>]
{
    [
        .success(try imagePlist(["system-entities": entities()])),
        .success(try snapshot(path: path)),
        .success(
            try imagePlist([
                "TotalSize": imageByteCount, "WritableMedia": !readOnly, "DeviceBlockSize": 512,
            ])),
        .success(Data()), .success(try snapshot(mounted: mounted, path: path)),
    ]
}

@Test(arguments: [false, true])
private func sparseImageAttachmentChecksLUNCapacityInsteadOfContainerLength(_ readOnly: Bool)
    async throws
{
    let layout = try SparseImageLayout(capacity: imageByteCount)
    let header = try layout.header(at: 0)
    let commands = ImageCommands(try successfulCommands(readOnly: readOnly))
    let client = DiskImages(
        run: commands.run, fileSize: { _ in layout.imageByteCount }, header: { _ in header },
        sourceBlockSize: { _ in nil })
    let result = try await client.attachImage(at: imageURL, readOnly: readOnly, presentation: .udsp)
    #expect(result.device == imageDevice)
    let calls = await commands.calls
    #expect(calls[0].program == "/usr/bin/hdiutil")
    #expect(calls[0].arguments.contains("-nokernel"))
    #expect(calls[0].arguments.contains("diskimage-class=CSparseDiskImage"))
    #expect(calls[0].arguments.contains(readOnly ? "-readonly" : "-readwrite"))
}

@Test private func sparseImageMappingMustBeVerifiedBeforeDeviceCreation() async throws {
    let layout = try SparseImageLayout(capacity: imageByteCount)
    var malformed = try layout.header(at: 0)
    malformed[64] ^= 1
    let header = malformed
    let commands = ImageCommands([])
    let client = DiskImages(
        run: commands.run, fileSize: { _ in layout.imageByteCount }, header: { _ in header })
    await #expect(throws: ProtocolError.self) {
        try await client.attachImage(at: imageURL, readOnly: false, presentation: .udsp)
    }
    #expect(await commands.calls.isEmpty)
}

@Test(arguments: [UInt64(0), 511, 513, UInt64(Int64.max)])
private func invalidLUNByteCountsCannotCreateADevice(_ size: UInt64) async throws {
    let commands = ImageCommands([])
    let client = DiskImages(run: commands.run, fileSize: { _ in size })
    await #expect(throws: AttachmentError.invalidImageResponse) {
        try await client.attachRawImage(at: imageURL, readOnly: false)
    }
    #expect(await commands.calls.isEmpty)
}

@Test(arguments: [false, true])
private func nativeDeviceGeometryAndWritabilityMustMatchTheRequestedLUN(_ readOnly: Bool) throws {
    let valid: [String: Any] = [
        "TotalSize": imageByteCount, "WritableMedia": !readOnly, "DeviceBlockSize": 512,
    ]
    try DiskImages.verifyDeviceInfo(
        imagePlist(valid), byteCount: imageByteCount, readOnly: readOnly)
    let invalidSizes: [Any] = [
        0, -1, imageByteCount + 512, Double(imageByteCount),
        String(imageByteCount), true,
    ]
    for value in invalidSizes {
        var changed = valid
        changed["TotalSize"] = value
        #expect(throws: AttachmentError.invalidImageResponse) {
            try DiskImages.verifyDeviceInfo(
                imagePlist(changed), byteCount: imageByteCount, readOnly: readOnly)
        }
    }
    for key in ["TotalSize", "WritableMedia", "DeviceBlockSize"] {
        var changed = valid
        changed.removeValue(forKey: key)
        #expect(throws: AttachmentError.invalidImageResponse) {
            try DiskImages.verifyDeviceInfo(
                imagePlist(changed), byteCount: imageByteCount, readOnly: readOnly)
        }
    }
    for writable: Any in [readOnly, 1, "true"] {
        var changed = valid
        changed["WritableMedia"] = writable
        #expect(throws: AttachmentError.invalidImageResponse) {
            try DiskImages.verifyDeviceInfo(
                imagePlist(changed), byteCount: imageByteCount, readOnly: readOnly)
        }
    }
    for sector: Any in [0, -1, 4096, 512.0, "512", true] {
        var changed = valid
        changed["DeviceBlockSize"] = sector
        #expect(throws: AttachmentError.invalidImageResponse) {
            try DiskImages.verifyDeviceInfo(
                imagePlist(changed), byteCount: imageByteCount, readOnly: readOnly)
        }
    }
}

@Test private func mountedWholeDeviceGeometryUsesMediaBytes() throws {
    // diskutil info for an actual 4Kn LUN with exFAT directly on the whole disk.
    let media: UInt64 = 134_217_728
    let filesystem: UInt64 = 66_977_792
    let mounted: [String: Any] = [
        "WholeDisk": true, "Size": media, "IOKitSize": media,
        "TotalSize": filesystem, "VolumeSize": filesystem,
        "WritableMedia": false, "DeviceBlockSize": 4096,
    ]
    func check(_ info: [String: Any], bytes: UInt64 = media) throws {
        try DiskImages.verifyDeviceInfo(
            imagePlist(info), byteCount: bytes, readOnly: true, blockSize: 4096)
    }
    try check(mounted)
    #expect(throws: AttachmentError.invalidImageResponse) { try check(mounted, bytes: filesystem) }
    for key in ["Size", "IOKitSize"] {
        var info = mounted
        info.removeValue(forKey: key)
        try check(info)
        for wrong: Any in [filesystem, Double(media), String(media), true] {
            info[key] = wrong
            #expect(throws: AttachmentError.invalidImageResponse) { try check(info) }
        }
    }
}

@Test private func largerSectorsUseAnExplicitReadOnlyHelperAndVerifyItsActualGeometry() async throws
{
    var replies = try successfulCommands(readOnly: true)
    replies[2] = .success(
        try imagePlist([
            "TotalSize": imageByteCount, "WritableMedia": false, "DeviceBlockSize": 4096,
        ]))
    let commands = ImageCommands(replies)
    let client = DiskImages(
        run: commands.run, fileSize: { _ in imageByteCount },
        header: { _ in Data(repeating: 0, count: 8192) }, sourceBlockSize: { _ in 4096 })
    _ = try await client.attachRawImage(at: imageURL, readOnly: true)
    let calls = await commands.calls
    #expect(calls[0].arguments.contains("-nokernel"))
    #expect(calls[0].arguments.contains("-readonly"))
    #expect(calls[0].arguments.suffix(3) == ["-blocksize", "4096", imageURL.path])
    #expect(calls.count == 5)
}

@Test private func writableLargerSectorsAreRefusedBeforeCreatingAnyDevice() async throws {
    let commands = ImageCommands([])
    let client = DiskImages(
        run: commands.run, fileSize: { _ in imageByteCount },
        header: { _ in Data(repeating: 0, count: 8192) }, sourceBlockSize: { _ in 4096 },
        writeGuard: { _ in true })
    // Blank true-4Kn media have no GUID partition map of APFS or exFAT volumes.
    await #expect(throws: AttachmentError.readOnlyContentRequired) {
        try await client.attachRawImage(at: imageURL, readOnly: false)
    }
    #expect(await commands.calls.isEmpty)
}

@Test(arguments: [LUNImagePresentation.raw, .udsp])
private func genuine4KnPartitionGeometryCannotCreateAWritableDeviceThroughEitherPresentation(
    _ presentation: LUNImagePresentation
) async throws {
    let fixture = try partitionedImageFixture(4096, presentation: presentation)
    defer { try? FileManager.default.removeItem(at: fixture.url) }
    let commands = ImageCommands([])
    let client = DiskImages(
        run: commands.run, fileSize: { _ in fixture.size },
        sourceBlockSize: { _ in 4096 }, writeGuard: { _ in true })
    // An empty map without its backup copy holds no writable volume. A sparse presentation
    // of true 4Kn keeps its earlier geometry refusal.
    let refusal: AttachmentError =
        presentation == .raw ? .readOnlyContentRequired : .readOnlyGeometryRequired
    await #expect(throws: refusal) {
        try await client.attachImage(at: fixture.url, readOnly: false, presentation: presentation)
    }
    let calls = await commands.calls
    #expect(calls.isEmpty)
}

private func emptyPartitionTablePrefix(_ blockSize: Int) throws -> Data {
    // Disk Utility header layouts with CRCs for the fixture's 128 empty entries.
    let hex =
        blockSize == 512
        ? "4546492050415254000001005c000000cc83534a000000000100000000000000ffff0300000000002200000000000000deff030000000000887c56edab608f4397423bfc8465abf802000000000000008000000080000000bcec5d1c"
        : "4546492050415254000001005c000000daa5c213000000000100000000000000ffff0100000000000600000000000000faff010000000000cfdb1dadb1b6294ebb9e8535580ea40f02000000000000008000000080000000df8018d0"
    var gpt = Data(try CHAP.decodeBinary("0x" + hex))
    func putChecksum(_ data: Data, at offset: Int) {
        let crc = data.withUnsafeBytes {
            UInt32(crc32(0, $0.bindMemory(to: UInt8.self).baseAddress, uInt(data.count)))
        }
        gpt.replaceSubrange(
            offset..<(offset + 4),
            with: (0..<4).map {
                UInt8(truncatingIfNeeded: crc >> ($0 * 8))
            })
    }
    putChecksum(Data(repeating: 0, count: 16_384), at: 88)
    gpt[16..<20] = Data(repeating: 0, count: 4)
    putChecksum(gpt, at: 16)
    var raw = Data(repeating: 0, count: DiskImageGeometry.prefixByteCount)
    raw.replaceSubrange(blockSize..<(blockSize + gpt.count), with: gpt)
    return raw
}

private func partitionedImageFixture(_ blockSize: Int, presentation: LUNImagePresentation = .udsp)
    throws -> (url: URL, capacity: UInt64, size: UInt64)
{
    let capacity: UInt64 = blockSize == 512 ? 128 * 1_048_576 : 512 * 1_048_576
    let raw = try emptyPartitionTablePrefix(blockSize)
    let layout = try SparseImageLayout(capacity: capacity)
    let url = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    let size = presentation == .raw ? capacity : layout.imageByteCount
    let prefix = presentation == .raw ? raw : try layout.header(at: 0) + raw
    try prefix.write(to: url, options: .withoutOverwriting)
    do {
        let file = try FileHandle(forWritingTo: url)
        defer { try? file.close() }
        try file.truncate(atOffset: size)
        return (url, capacity, size)
    } catch {
        try? FileManager.default.removeItem(at: url)
        throw error
    }
}

@Test(arguments: [false, true])
private func sparseReadOnly4KnUsesThePayloadGeometryAndChecksTheNativeDevice(
    _ hasSourceAttribute: Bool
) async throws {
    let (image, capacity, size) = try partitionedImageFixture(4096)
    defer { try? FileManager.default.removeItem(at: image) }
    var replies = try successfulCommands(readOnly: true, path: image)
    replies[2] = .success(
        try imagePlist([
            "TotalSize": capacity, "WritableMedia": false, "DeviceBlockSize": 4096,
        ]))
    let commands = ImageCommands(replies)
    let client = DiskImages(
        run: commands.run, fileSize: { _ in size },
        sourceBlockSize: { _ in hasSourceAttribute ? 4096 : nil })
    _ = try await client.attachImage(at: image, readOnly: true, presentation: .udsp)
    let calls = await commands.calls
    #expect(calls[0].arguments.contains("-readonly"))
    #expect(calls[0].arguments.suffix(3) == ["-blocksize", "4096", image.path])
    #expect(calls.count == 5)
}

@Test(arguments: [false, true])
private func sparseLegacy512GPTOnLargerTransportBlocksKeepsItsExistingAccessMode(
    _ readOnly: Bool
) async throws {
    let (image, capacity, size) = try partitionedImageFixture(512)
    defer { try? FileManager.default.removeItem(at: image) }
    var replies = try successfulCommands(readOnly: readOnly, path: image)
    replies[2] = .success(
        try imagePlist([
            "TotalSize": capacity, "WritableMedia": !readOnly, "DeviceBlockSize": 512,
        ]))
    let commands = ImageCommands(replies)
    let client = DiskImages(
        run: commands.run, fileSize: { _ in size },
        sourceBlockSize: { _ in 4096 })
    _ = try await client.attachImage(at: image, readOnly: readOnly, presentation: .udsp)
    let calls = await commands.calls
    #expect(!calls[0].arguments.contains("-blocksize"))
    #expect(calls[0].arguments.contains(readOnly ? "-readonly" : "-readwrite"))
    #expect(calls.count == 5)
}

@Test private func sparseIgnored4KnRequestCannotLeadToMountingTheWrongGeometry() async throws {
    let (image, capacity, size) = try partitionedImageFixture(4096)
    defer { try? FileManager.default.removeItem(at: image) }
    var replies = try successfulCommands(readOnly: true, path: image)
    replies[2] = .success(
        try imagePlist([
            "TotalSize": capacity, "WritableMedia": false, "DeviceBlockSize": 512,
        ]))
    let commands = ImageCommands(replies)
    let client = DiskImages(
        run: commands.run, fileSize: { _ in size },
        sourceBlockSize: { _ in 4096 })
    await #expect(throws: AttachmentError.invalidImageResponse) {
        try await client.attachImage(at: image, readOnly: true, presentation: .udsp)
    }
    let calls = await commands.calls
    #expect(calls.count == 3)
    #expect(!calls.contains { $0.arguments.first == "mountDisk" })
}

@Test private func anIgnoredSectorSizeOptionCannotLeadToMountingTheWrongGeometry() async throws {
    let commands = ImageCommands(try successfulCommands(readOnly: true))
    let client = DiskImages(
        run: commands.run, fileSize: { _ in imageByteCount },
        header: { _ in Data(repeating: 0, count: 8192) }, sourceBlockSize: { _ in 4096 })
    await #expect(throws: AttachmentError.invalidImageResponse) {
        try await client.attachRawImage(at: imageURL, readOnly: true)
    }
    #expect(await commands.calls.count == 3)
}

@Test func inventoryIdentityDoesNotDependOnAURLDirectoryHint() throws {
    let inventory = try DiskImageInventory(snapshot())
    let hinted = URL(fileURLWithPath: imageURL.path, isDirectory: true)
    #expect(try inventory.attachment(at: hinted)?.device == imageDevice)
    #expect(!inventory.hasImage(under: imageURL.deletingLastPathComponent(), excluding: hinted))
    #expect(inventory.hasImage(under: imageURL.deletingLastPathComponent()))
}

@Test(arguments: [
    "EFI", "C12A7328-F81F-11D2-BA4B-00A0C93EC93B", "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
])
private func efiSystemPartitionDoesNotPrecedeTheDataVolume(_ hint: String) throws {
    let mounted: [[String: Any]] = [
        ["dev-entry": imageDevice, "content-hint": "GUID_partition_scheme"],
        ["dev-entry": imageDevice + "s1", "content-hint": hint, "mount-point": "/Volumes/EFI"],
        ["dev-entry": "/dev/disk900001", "content-hint": "EF57347C-0000-11AA-AA11-00306543ECAC"],
        ["dev-entry": "/dev/disk900001s1", "mount-point": "/Volumes/Data"],
    ]
    let parsed = try DiskImages.parseAttachment(imagePlist(["system-entities": mounted]))
    #expect(parsed.device == imageDevice)
    #expect(parsed.volumeURLs.map(\.path) == ["/Volumes/Data"])
    let inventory = try DiskImageInventory(
        imagePlist(["images": [["image-path": imageURL.path, "system-entities": mounted]]]))
    #expect(try inventory.attachment(at: imageURL) == parsed)
}

/// `hdiutil attach` doesn't list the entities in a fixed order (seen on macOS 27.3); the
/// inventory lists the image's own whole disk first. Either answer names the same disk.
@Test private func theImageDiskIsChosenWhateverOrderTheEntitiesAreListedIn() throws {
    func orders(_ items: [[String: Any]]) -> [[[String: Any]]] {
        guard items.count > 1 else { return [items] }
        return items.indices.flatMap { index in
            var rest = items
            let first = rest.remove(at: index)
            return orders(rest).map { [first] + $0 }
        }
    }
    let listed = entities(mounted: true)
    for order in orders(listed) {
        let parsed = try DiskImages.parseAttachment(imagePlist(["system-entities": order]))
        #expect(parsed.device == imageDevice)
        #expect(parsed.volumeURLs.map(\.path) == ["/Volumes/iSCSI Fixture"])
    }
    // When no whole disk is told apart by its hint, the lowest-numbered one is the image's,
    // compared as a number rather than as text.
    let unpartitioned: [[String: Any]] = [
        ["dev-entry": "/dev/disk10", "content-hint": "EF57347C-0000-11AA-AA11-00306543ECAC"],
        ["dev-entry": "/dev/disk9", "content-hint": "ef57347c-0000-11aa-aa11-00306543ecac"],
    ]
    for order in orders(unpartitioned) {
        #expect(
            try DiskImages.parseAttachment(imagePlist(["system-entities": order])).device
                == "/dev/disk9")
    }
}

@Test private func anAttachThatListsTheAPFSContainerFirstMatchesTheInventory() async throws {
    var replies = try successfulCommands()
    replies[0] = .success(
        try imagePlist(["system-entities": Array(entities(mounted: true).reversed())]))
    let commands = ImageCommands(replies)
    let attached = try await imageClient(commands).attachRawImage(at: imageURL, readOnly: false)
    #expect(attached.device == imageDevice)
    #expect(await commands.calls.count == 5)
}

/// A container can take a lower number than the image's own disk, for one just freed; its
/// hint, not its number, keeps it from being chosen in any answer.
@Test private func anAPFSContainerNumberedBelowTheImageDiskIsNeverChosen() async throws {
    let device = "/dev/disk900002"
    let listed = entities(device: device, mounted: true)
    for order in [listed, Array(listed.reversed())] {
        #expect(
            try DiskImages.parseAttachment(imagePlist(["system-entities": order])).device
                == device)
    }
    #expect(
        try DiskImageInventory(snapshot(device: device, mounted: true)).attachment(at: imageURL)?
            .device == device)
    let commands = ImageCommands([
        .success(try imagePlist(["system-entities": Array(listed.reversed())])),
        .success(try snapshot(device: device)),
        .success(
            try imagePlist([
                "TotalSize": imageByteCount, "WritableMedia": true, "DeviceBlockSize": 512,
            ])),
        .success(Data()), .success(try snapshot(device: device, mounted: true)),
    ])
    let attached = try await imageClient(commands).attachRawImage(at: imageURL, readOnly: false)
    #expect(attached.device == device)
    #expect(attached.volumeURLs.map(\.path) == ["/Volumes/iSCSI Fixture"])
}

@Test private func dataVolumeNamedEFIRemainsAvailable() throws {
    for hint in ["Microsoft Basic Data", "Apple_HFS", "unknown", ""] {
        let parsed = try DiskImages.parseAttachment(
            imagePlist([
                "system-entities": [
                    ["dev-entry": imageDevice],
                    [
                        "dev-entry": imageDevice + "s1", "content-hint": hint,
                        "mount-point": "/Volumes/EFI",
                    ],
                ]
            ]))
        #expect(parsed.volumeURLs.map(\.path) == ["/Volumes/EFI"])
    }
}

@Test private func efiOnlyImageRetainsItsWholeDeviceForDetachment() throws {
    let mounted: [[String: Any]] = [
        ["dev-entry": imageDevice],
        [
            "dev-entry": imageDevice + "s1", "content-hint": "C12A7328-F81F-11D2-BA4B-00A0C93EC93B",
            "mount-point": "/Volumes/System",
        ],
    ]
    let inventory = try DiskImageInventory(
        imagePlist(["images": [["image-path": imageURL.path, "system-entities": mounted]]]))
    let attachment = try #require(try inventory.attachment(at: imageURL))
    #expect(attachment.device == imageDevice)
    #expect(attachment.volumeURLs.isEmpty)
    #expect(inventory.hasImage(under: imageURL.deletingLastPathComponent()))
}

@Test(arguments: [false, true], [false, true])
private func rawDiskAttachmentSeparatesDiskCreationFromMountingVolumes(
    _ readOnly: Bool, _ mounted: Bool
) async throws {
    let commands = ImageCommands(try successfulCommands(readOnly: readOnly, mounted: mounted))
    let result = try await imageClient(commands).attachRawImage(
        at: imageURL, readOnly: readOnly)
    #expect(result.device == imageDevice)
    #expect(result.volumeURLs.map(\.path) == (mounted ? ["/Volumes/iSCSI Fixture"] : []))
    let calls = await commands.calls
    #expect(calls.count == 5)
    #expect(calls[0].program == "/usr/bin/hdiutil")
    #expect(
        calls[0].arguments == [
            "attach", "-kernel", "-nomount", "-plist", "-imagekey", "diskimage-class=CRawDiskImage",
            readOnly ? "-readonly" : "-readwrite", imageURL.path,
        ])
    #expect(calls[1].arguments == ["info", "-plist"] && calls[4].arguments == ["info", "-plist"])
    #expect(calls[2].program == "/usr/sbin/diskutil")
    #expect(calls[2].arguments == ["info", "-plist", imageDevice])
    #expect(
        calls[3]
            == .init(
                program: "/usr/sbin/diskutil", arguments: ["mountDisk", imageDevice], timeout: 60))

}

private enum ImageChange { case missing, differentDevice, differentPath, duplicatePath }

@Test(arguments: [false, true], [false, true])
private func failedVolumeMountKeepsAVerifiedDiskAndReportsTheIssue(
    _ readOnly: Bool, _ partiallyMounted: Bool
) async throws {
    var replies = try successfulCommands(readOnly: readOnly, mounted: partiallyMounted)
    replies[3] = .failure(
        SystemCommandError.failed(program: "diskutil", status: 1, detail: "Mount failed"))
    replies.append(replies[2])
    let commands = ImageCommands(replies)
    let result = try await imageClient(commands).attachRawImage(at: imageURL, readOnly: readOnly)
    #expect(result.device == imageDevice)
    #expect(result.volumeURLs.count == (partiallyMounted ? 1 : 0))
    #expect(result.volumeMountIssue == VolumeMountIssue(status: 1, detail: "Mount failed"))
    let calls = await commands.calls
    #expect(calls.count == 6)
    #expect(calls.last?.arguments == ["info", "-plist", imageDevice])
    #expect(!calls.contains { $0.program.contains("fsck") || $0.arguments.contains("detach") })
}

@Test(arguments: [ImageChange.missing, .differentDevice, .differentPath, .duplicatePath])
private func aFailedVolumeMountCannotHideAChangedImageBinding(_ change: ImageChange) async throws {
    var replies = try successfulCommands()
    replies[3] = .failure(SystemCommandError.failed(program: "diskutil", status: 1, detail: ""))
    let changed: Data
    switch change {
    case .missing: changed = try imagePlist(["images": []])
    case .differentDevice: changed = try snapshot(device: "/dev/disk900002")
    case .differentPath:
        changed = try snapshot(
            path: imageURL.deletingLastPathComponent().appendingPathComponent("Other.img"))
    case .duplicatePath: changed = try snapshot(copies: 2)
    }
    replies[4] = .success(changed)
    let commands = ImageCommands(replies)
    await #expect(throws: AttachmentError.imageIdentityChanged) {
        try await imageClient(commands).attachRawImage(at: imageURL, readOnly: false)
    }
    #expect(await commands.calls.count == 5)
}

@Test private func aFailedVolumeMountStillRequiresTheSameDeviceGeometry() async throws {
    var replies = try successfulCommands()
    replies[3] = .failure(SystemCommandError.failed(program: "diskutil", status: 1, detail: ""))
    replies.append(
        .success(
            try imagePlist([
                "TotalSize": imageByteCount + 512, "DeviceBlockSize": 512, "WritableMedia": true,
            ])))
    let commands = ImageCommands(replies)
    await #expect(throws: AttachmentError.invalidImageResponse) {
        try await imageClient(commands).attachRawImage(at: imageURL, readOnly: false)
    }
}

private enum MountCommandFailure: CaseIterable {
    case timeout, cancelled, otherStatus, otherProgram, permission
    var error: any Error {
        switch self {
        case .timeout: SystemCommandError.timedOut(program: "diskutil")
        case .cancelled: CancellationError()
        case .otherStatus: SystemCommandError.failed(program: "diskutil", status: 2, detail: "")
        case .otherProgram: SystemCommandError.failed(program: "hdiutil", status: 1, detail: "")
        case .permission: POSIXError(.EACCES)
        }
    }
}

@Test(arguments: MountCommandFailure.allCases)
private func incompleteOrUnexpectedMountCommandsStillFailTheConnection(
    _ failure: MountCommandFailure
)
    async throws
{
    var replies = try successfulCommands()
    replies[3] = .failure(failure.error)
    let commands = ImageCommands(replies)
    await #expect(throws: (any Error).self) {
        try await imageClient(commands).attachRawImage(at: imageURL, readOnly: false)
    }
    #expect(await commands.calls.count == 4)
}

@Test func aWrongDeviceCapacityStopsBeforeAnyVolumeIsMounted() async throws {
    var replies = try successfulCommands()
    replies[2] = .success(
        try imagePlist([
            "TotalSize": imageByteCount + 512, "WritableMedia": true, "DeviceBlockSize": 512,
        ]))
    let commands = ImageCommands(replies)
    await #expect(throws: AttachmentError.invalidImageResponse) {
        try await imageClient(commands).attachRawImage(at: imageURL, readOnly: false)
    }
    #expect(await commands.calls.count == 3)
}

@Test(arguments: [
    "disk123", "/dev/disk123s1", "/dev/disk123", "/dev/disk", "/dev/disk-1", "/dev/disk１２３",
    "/dev/disk1;exit", "/dev/disk1\n",
])
private func kernelImageDeviceNamesCannotSelectPartitionsOrArbitraryPaths(_ device: String) throws {
    let data = try imagePlist(["system-entities": [["dev-entry": device]]])
    if device == "/dev/disk123" {
        let parsed = try DiskImages.parseAttachment(data)
        #expect(parsed.device == "/dev/disk123" && parsed.volumeURLs.isEmpty)
    } else {
        #expect(throws: AttachmentError.invalidImageResponse) {
            try DiskImages.parseAttachment(data)
        }
    }
}

@Test(
    arguments: [ImageChange.missing, .differentDevice, .differentPath, .duplicatePath],
    [false, true])
private func imageIdentityIsRecheckedBeforeAndAfterMounting(
    _ change: ImageChange, _ afterMount: Bool
) async throws {
    let changed: Data
    switch change {
    case .missing: changed = try imagePlist(["images": []])
    case .differentDevice: changed = try snapshot(device: "/dev/disk900002")
    case .differentPath:
        changed = try snapshot(
            path: imageURL.deletingLastPathComponent().appendingPathComponent("Other.img"))
    case .duplicatePath: changed = try snapshot(copies: 2)
    }
    var replies = try successfulCommands()
    replies[afterMount ? 4 : 1] = .success(changed)
    let commands = ImageCommands(replies)
    await #expect(throws: AttachmentError.imageIdentityChanged) {
        try await imageClient(commands).attachRawImage(at: imageURL, readOnly: false)
    }
    #expect(await commands.calls.count == (afterMount ? 5 : 2))
}

@Test(arguments: [0, 1, 2, 3, 4])
private func anImageCommandFailureStopsBeforeAnyFurtherCommand(_ index: Int) async throws {
    let failure = SystemCommandError.failed(program: "fixture", status: 1, detail: "failed")
    var replies = try successfulCommands()
    replies[index] = .failure(failure)
    let commands = ImageCommands(replies)
    await #expect(throws: SystemCommandError.self) {
        try await imageClient(commands).attachRawImage(at: imageURL, readOnly: false)
    }
    #expect(await commands.calls.count == index + 1)
}

@Test(arguments: [0, 1, 2, 3, 4])
private func cancellingAnImageOperationDiscardsLateSuccessAndStopsFurtherCommands(_ index: Int)
    async throws
{
    let commands = ImageCommands(try successfulCommands(readOnly: true), pauseAt: index)
    let operation = Task {
        try await imageClient(commands).attachRawImage(at: imageURL, readOnly: true)
    }
    let clock = ContinuousClock()
    let deadline = clock.now.advanced(by: .seconds(2))
    while !(await commands.isPaused) {
        guard clock.now < deadline else { throw ProtocolError.timedOut }
        try await clock.sleep(for: .milliseconds(2))
    }
    operation.cancel()
    await commands.release()
    await #expect(throws: CancellationError.self) { try await operation.value }
    #expect(await commands.calls.count == index + 1)
}

@Test(arguments: [0, 3], [LUNImagePresentation.raw, .udsp])
private func imageSideEffectCompletesBeforeCancellationIsReported(
    _ index: Int, _ presentation: LUNImagePresentation
) async throws {
    let commands = ImageCommands(
        try successfulCommands(readOnly: true), pauseAt: index, observesCancellation: true)
    let layout = try SparseImageLayout(capacity: imageByteCount)
    let header = try layout.header(at: 0)
    let client = DiskImages(
        run: commands.run,
        fileSize: { _ in presentation == .raw ? imageByteCount : layout.imageByteCount },
        header: { _ in presentation == .raw ? Data(repeating: 0, count: 8192) : header },
        sourceBlockSize: { _ in nil })
    let operation = Task {
        try await client.attachImage(at: imageURL, readOnly: true, presentation: presentation)
    }
    let deadline = ContinuousClock.now.advanced(by: .seconds(2))
    while !(await commands.isPaused) {
        guard ContinuousClock.now < deadline else { throw ProtocolError.timedOut }
        try await Task.sleep(for: .milliseconds(2))
    }
    operation.cancel()
    #expect(!(await commands.cancellationObserved))
    await commands.release()
    await #expect(throws: CancellationError.self) { try await operation.value }
    #expect(!(await commands.cancellationObserved))
    #expect(await commands.calls.count == index + 1)
}

@Test private func cancellationDuringHeaderReadingDoesNotStartAnAttachmentCommand() async throws {
    let commands = ImageCommands(try successfulCommands(readOnly: true))
    let client = DiskImages(
        run: commands.run, fileSize: { _ in imageByteCount },
        header: { _ in
            withUnsafeCurrentTask { $0?.cancel() }
            return Data(repeating: 0, count: 8192)
        }, sourceBlockSize: { _ in nil })
    let operation = Task { try await client.attachRawImage(at: imageURL, readOnly: true) }
    await #expect(throws: CancellationError.self) { try await operation.value }
    #expect(await commands.calls.isEmpty)
}

private enum DetachResult { case success, missing, replaced, busy, failure }

private enum ImageEjectionFailure: Error { case rejected }

private actor ImageEjections: DiskEjectionService {
    let result: DetachResult
    private(set) var devices: [String] = []
    private(set) var validated = false
    private(set) var unmountTargets: [String] = []
    init(_ result: DetachResult) { self.result = result }
    func pendingImagePaths() -> Set<String> { [] }
    func eject(
        device: String, image: URL, unmountDevices: [String],
        validate: @escaping @Sendable () async throws -> Void
    ) async throws {
        devices.append(device)
        unmountTargets = unmountDevices
        if result == .busy { throw POSIXError(.EBUSY) }
        if result == .failure { throw ImageEjectionFailure.rejected }
        try await validate()
        validated = true
    }
}

@Test(arguments: [DetachResult.success, .missing, .replaced, .busy, .failure])
private func imageEjectionVerifiesTheCurrentDeviceAndNeverForcesIt(_ result: DetachResult)
    async throws
{
    let inventory =
        try result == .missing
        ? imagePlist(["images": []])
        : snapshot(device: result == .replaced ? "/dev/disk900002" : imageDevice)
    let commands = ImageCommands([.success(inventory), .success(inventory)])
    let ejection = ImageEjections(result)
    let client = DiskImages(
        run: commands.run, fileSize: { _ in imageByteCount }, ejection: ejection)
    let attachment = DiskAttachment(device: imageDevice, volumeURLs: [])
    switch result {
    case .success, .missing: try await client.detach(attachment, at: imageURL)
    case .replaced:
        await #expect(throws: AttachmentError.imageIdentityChanged) {
            try await client.detach(attachment, at: imageURL)
        }
    case .busy:
        await #expect(throws: POSIXError(.EBUSY)) {
            try await client.detach(attachment, at: imageURL)
        }
    case .failure:
        await #expect(throws: ImageEjectionFailure.rejected) {
            try await client.detach(attachment, at: imageURL)
        }
    }
    let calls = await commands.calls
    #expect(calls.count == (result == .success ? 2 : 1))
    #expect(calls.allSatisfy { $0.arguments == ["info", "-plist"] })
    #expect(
        await ejection.devices == (result == .missing || result == .replaced ? [] : [imageDevice]))
    #expect(await ejection.validated == (result == .success))
    #expect(
        await ejection.unmountTargets
            == (result == .missing || result == .replaced ? [] : ["/dev/disk900001", imageDevice]))
}

@Test private func anImageReplacedAfterUnmountCannotBeEjected() async throws {
    let commands = ImageCommands([
        .success(try snapshot()), .success(try snapshot(device: "/dev/disk900002")),
    ])
    let ejection = ImageEjections(.success)
    let client = DiskImages(
        run: commands.run, fileSize: { _ in imageByteCount }, ejection: ejection)
    await #expect(throws: AttachmentError.imageIdentityChanged) {
        try await client.detach(DiskAttachment(device: imageDevice, volumeURLs: []), at: imageURL)
    }
    #expect(await ejection.devices == [imageDevice])
    #expect(await !ejection.validated)
}

@Test private func pendingEjectionsKeepTheirBridgeTrackedEvenWhenTheImageDisappears() throws {
    let inventory = try DiskImageInventory(
        imagePlist(["images": []]), pendingEjections: [imageURL.path])
    #expect(inventory.imagePaths == [imageURL.path])
    #expect(inventory.hasImage(under: imageURL.deletingLastPathComponent()))
    #expect(throws: AttachmentError.recoveryRequired) { try inventory.attachment(at: imageURL) }
}

@Test private func unmountTargetsIncludeOnlyWholeDevicesFromTheOwnedImage() throws {
    let inventory = try DiskImageInventory(
        imagePlist([
            "images": [
                ["image-path": imageURL.path, "system-entities": entities(mounted: true)],
                [
                    "image-path": imageURL.deletingLastPathComponent().appendingPathComponent(
                        "Other.img"
                    ).path,
                    "system-entities": [["dev-entry": "/dev/disk900002"]],
                ],
            ]
        ]))
    #expect(try inventory.unmountDevices(at: imageURL) == ["/dev/disk900001", imageDevice])
    #expect(
        try inventory.unmountDevices(at: URL(fileURLWithPath: "/private/tmp/missing.img")).isEmpty)
}

@Test(arguments: [LUNImagePresentation.raw, .udsp])
private func extendedGPTHeaderCannotBypassWritableGeometryPolicy(
    _ presentation: LUNImagePresentation
) async throws {
    // A synthetic boundary fixture: the largest supported GPT header fills
    // the second 64 KiB sector. This is not an OS-generated 64K disk.
    let block = 65_536
    let capacity: UInt64 = 512 * 1_048_576
    var gpt = Data(repeating: 0, count: block)
    func put(_ value: UInt64, at offset: Int, count: Int) {
        gpt.replaceSubrange(
            offset..<(offset + count),
            with: (0..<count).map { UInt8(truncatingIfNeeded: value >> ($0 * 8)) })
    }
    gpt.replaceSubrange(0..<8, with: Data("EFI PART".utf8))
    put(0x0001_0000, at: 8, count: 4)
    put(UInt64(block), at: 12, count: 4)
    put(1, at: 24, count: 8)
    put(capacity / UInt64(block) - 1, at: 32, count: 8)
    put(4, at: 40, count: 8)
    put(capacity / UInt64(block) - 2, at: 48, count: 8)
    put(2, at: 72, count: 8)
    put(128, at: 80, count: 4)
    put(128, at: 84, count: 4)
    let entries = Data(repeating: 0, count: 16_384)
    put(
        entries.withUnsafeBytes {
            UInt64(crc32(0, $0.bindMemory(to: UInt8.self).baseAddress, uInt(entries.count)))
        }, at: 88, count: 4)
    let crc = gpt.withUnsafeBytes {
        crc32(0, $0.bindMemory(to: UInt8.self).baseAddress, uInt(gpt.count))
    }
    put(UInt64(crc), at: 16, count: 4)
    let raw = Data(repeating: 0, count: block) + gpt
    #expect(
        try DiskImageGeometry.blockSize(
            prefix: raw, byteCount: capacity, sourceBlockSize: 512) == 65_536)
    let layout = try SparseImageLayout(capacity: capacity)
    let root = URL(
        fileURLWithPath: "/private/tmp/iscsi-prefix-" + UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
    defer { try? FileManager.default.removeItem(at: root) }
    let image = root.appendingPathComponent("Disk.img")
    #expect(FileManager.default.createFile(atPath: image.path, contents: nil))
    let file = try FileHandle(forWritingTo: image)
    do {
        if presentation == .udsp { try file.write(contentsOf: layout.header(at: 0)) }
        try file.write(contentsOf: raw)
        try file.truncate(atOffset: presentation == .raw ? capacity : layout.imageByteCount)
        try file.close()
    } catch {
        try? file.close()
        throw error
    }
    let commands = ImageCommands([])
    // Exercise the actual bounded reader. Injecting the complete prefix would
    // hide the management page consuming part of the logical GPT read.
    let client = DiskImages(
        run: commands.run,
        fileSize: { _ in presentation == .raw ? capacity : layout.imageByteCount },
        sourceBlockSize: { _ in 512 })
    await #expect(throws: AttachmentError.readOnlyGeometryRequired) {
        try await client.attachImage(at: image, readOnly: false, presentation: presentation)
    }
    #expect(await commands.calls.isEmpty)
}

@Test(arguments: [LUNImagePresentation.raw, .udsp], [512, 4096])
private func backupGPTDeterminesImageSectorUnits(_ presentation: LUNImagePresentation, _ block: Int)
    async throws
{
    // The surviving table crosses a UDSP management page. The logical disk
    // also ends halfway through its last band, before the end of the file.
    let band = 8192
    let capacity = 1008 * band + 3 * 4096
    let layout = try SparseImageLayout(capacity: UInt64(capacity), bandSize: UInt64(band))
    let endLBA = capacity / block - 1
    var entries = Data(repeating: 0, count: 16_384)
    let tableLBA = endLBA - entries.count / block
    func put(_ value: Int, into bytes: inout Data, at offset: Int, width: Int) {
        for i in 0..<width { bytes[offset + i] = UInt8(truncatingIfNeeded: value >> (8 * i)) }
    }
    func checksum(_ data: Data) -> Int {
        data.withUnsafeBytes {
            Int(crc32(0, $0.bindMemory(to: UInt8.self).baseAddress, uInt(data.count)))
        }
    }
    entries.replaceSubrange(
        0..<16, with: try CHAP.decodeBinary("0x005346480000aa11aa1100306543ecac"))
    entries.replaceSubrange(16..<32, with: (1...16).map(UInt8.init))
    put(64, into: &entries, at: 32, width: 8)
    put(127, into: &entries, at: 40, width: 8)
    var mbr = Data(repeating: 0, count: 512)
    mbr[450] = 0xee
    put(1, into: &mbr, at: 454, width: 4)
    put(endLBA, into: &mbr, at: 458, width: 4)
    mbr[510] = 0x55
    mbr[511] = 0xaa
    var backup = Data(repeating: 0, count: 92)
    backup.replaceSubrange(0..<8, with: "EFI PART".utf8)
    for (offset, value) in [(8, 0x10000), (12, 92), (80, 128), (84, 128), (88, checksum(entries))] {
        put(value, into: &backup, at: offset, width: 4)
    }
    for (offset, value) in [
        (24, endLBA), (32, 1), (40, 2 + entries.count / block),
        (48, tableLBA - 1), (72, tableLBA),
    ] {
        put(value, into: &backup, at: offset, width: 8)
    }
    let headerCRC = checksum(backup)
    put(headerCRC, into: &backup, at: 16, width: 4)

    let image = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    #expect(FileManager.default.createFile(atPath: image.path, contents: nil))
    defer { try? FileManager.default.removeItem(at: image) }
    let file = try FileHandle(forWritingTo: image)
    defer { try? file.close() }
    let fileSize = presentation == .raw ? UInt64(capacity) : layout.imageByteCount
    try file.truncate(atOffset: fileSize)
    if presentation == .udsp {
        for index in 0..<layout.headerCount {
            try file.seek(toOffset: layout.headerOffset(at: index))
            try file.write(contentsOf: layout.header(at: index))
        }
    }
    func write(_ data: Data, at logical: Int) throws {
        for start in stride(from: 0, to: data.count, by: 512) {
            let offset = UInt64(logical + start)
            try file.seek(
                toOffset: presentation == .raw
                    ? offset : layout.physicalOffset(forLUNOffset: offset))
            try file.write(contentsOf: data[start..<min(data.count, start + 512)])
        }
    }
    try write(mbr, at: 0)
    try write(entries, at: tableLBA * block)
    try write(backup, at: endLBA * block)
    let source: UInt32 = block == 4096 ? 512 : 4096
    let commands = ImageCommands([])
    let client = DiskImages(
        run: commands.run, fileSize: { _ in fileSize }, sourceBlockSize: { _ in source })
    func expectReadOnlyGeometry(_ expected: Int) async throws {
        await #expect(throws: ProtocolError.invalidState) {
            try await client.attachImage(at: image, readOnly: true, presentation: presentation)
        }
        let call = try #require(await commands.calls.last)
        #expect(call.arguments.contains("-blocksize") == (expected != 512))
        if expected != 512 {
            #expect(call.arguments.suffix(3) == ["-blocksize", String(expected), image.path])
        }
    }
    try await expectReadOnlyGeometry(block)
    await #expect(throws: AttachmentError.damagedPartitionMap) {
        try await client.attachImage(at: image, readOnly: false, presentation: presentation)
    }
    #expect(await commands.calls.count == 1)
    // A conventional MBR and a corrupt alternate array must not select stale geometry.
    mbr[450] = 0x07
    try write(mbr, at: 0)
    try await expectReadOnlyGeometry(Int(source))
    mbr[450] = 0xee
    try write(mbr, at: 0)
    try write(Data([0xff]), at: tableLBA * block)
    let calls = await commands.calls.count
    await #expect(throws: DiskImageGeometry.PartitionEntryChecksumError.backup) {
        try await client.attachImage(at: image, readOnly: false, presentation: presentation)
    }
    #expect(await commands.calls.count == calls)

    var primary = backup
    for (offset, value) in [(24, 1), (32, endLBA), (72, 2)] {
        put(value, into: &primary, at: offset, width: 8)
    }
    put(0, into: &primary, at: 16, width: 4)
    let primaryCRC = checksum(primary)
    put(primaryCRC, into: &primary, at: 16, width: 4)
    try write(primary, at: block)
    try write(entries, at: 2 * block)
    // A healthy primary still works with a damaged alternate.
    try await expectReadOnlyGeometry(block)
    try write(entries, at: tableLBA * block)
    try write(Data([entries[0] ^ 1]), at: 2 * block)
    try await expectReadOnlyGeometry(block)
    let beforeRefusal = await commands.calls.count
    await #expect(throws: AttachmentError.damagedPartitionMap) {
        try await client.attachImage(at: image, readOnly: false, presentation: presentation)
    }
    try write(Data([entries[0] ^ 1]), at: tableLBA * block)
    for readOnly in [true, false] {
        await #expect(throws: DiskImageGeometry.PartitionEntryChecksumError.backup) {
            try await client.attachImage(at: image, readOnly: readOnly, presentation: presentation)
        }
    }
    mbr[450] = 0x07
    try write(mbr, at: 0)
    await #expect(throws: DiskImageGeometry.PartitionEntryChecksumError.primary) {
        try await client.attachImage(at: image, readOnly: false, presentation: presentation)
    }
    #expect(await commands.calls.count == beforeRefusal)

    // A healthy alternate in different sector units makes even read-only attachment ambiguous.
    mbr[450] = 0xee
    try write(mbr, at: 0)
    try write(entries, at: 2 * block)
    try write(Data(repeating: 0, count: backup.count), at: endLBA * block)
    let otherBlock = block == 512 ? 4096 : 512
    let otherEnd = capacity / otherBlock - 1
    let otherTable = otherEnd - entries.count / otherBlock
    for (offset, value) in [
        (24, otherEnd), (40, 2 + entries.count / otherBlock),
        (48, otherTable - 1), (72, otherTable),
    ] {
        put(value, into: &backup, at: offset, width: 8)
    }
    put(0, into: &backup, at: 16, width: 4)
    let otherCRC = checksum(backup)
    put(otherCRC, into: &backup, at: 16, width: 4)
    try write(entries, at: otherTable * otherBlock)
    try write(backup, at: otherEnd * otherBlock)
    let fourKn = DiskImages(
        run: commands.run, fileSize: { _ in fileSize }, sourceBlockSize: { _ in 4096 })
    for type: UInt8 in [0xee, 0x07] {
        mbr[450] = type
        try write(mbr, at: 0)
        for readOnly in [false, true] {
            await #expect(throws: DiskImageGeometry.ambiguousSectorUnits) {
                try await fourKn.attachImage(
                    at: image, readOnly: readOnly, presentation: presentation)
            }
        }
    }
    #expect(await commands.calls.count == beforeRefusal)

    // In the same sector units the disk remains readable, even when two valid
    // copies carry different disk GUIDs. No writable image may reach hdiutil.
    mbr[450] = 0xee
    try write(mbr, at: 0)
    try write(Data(repeating: 0, count: backup.count), at: otherEnd * otherBlock)
    // Repeat with both headers still describing the pre-expansion capacity.
    for growth in [0, 2 * 1_048_576] {
        let last = endLBA - growth / block
        let table = last - entries.count / block
        put(last, into: &primary, at: 32, width: 8)
        put(table - 1, into: &primary, at: 48, width: 8)
        put(0, into: &primary, at: 16, width: 4)
        put(checksum(primary), into: &primary, at: 16, width: 4)
        try write(primary, at: block)
        backup = primary
        for (offset, value) in [(24, last), (32, 1), (72, table)] {
            put(value, into: &backup, at: offset, width: 8)
        }
        backup[56] ^= 1
        put(0, into: &backup, at: 16, width: 4)
        put(checksum(backup), into: &backup, at: 16, width: 4)
        try write(entries, at: table * block)
        try write(backup, at: last * block)
        let before = await commands.calls.count
        await #expect(throws: AttachmentError.damagedPartitionMap) {
            try await fourKn.attachImage(at: image, readOnly: false, presentation: presentation)
        }
        #expect(await commands.calls.count == before)
        await #expect(throws: ProtocolError.invalidState) {
            try await fourKn.attachImage(at: image, readOnly: true, presentation: presentation)
        }
        let call = try #require(await commands.calls.last)
        #expect(call.arguments.contains("-readonly"))
        try write(Data(repeating: 0, count: backup.count), at: last * block)
    }
}

/// An earlier, timed-out ejection of the image that the OS hasn't answered yet.
private actor PendingImageEjection: DiskEjectionService {
    private var pending: Set<String> = [imageURL.path]
    private let ends: Bool
    private(set) var events: [String] = []
    private(set) var forced: [[String: UInt64]] = []
    private(set) var waited: [Duration] = []
    init(ends: Bool) { self.ends = ends }
    func pendingImagePaths() -> Set<String> { pending }
    func note(_ event: String) { events.append(event) }
    func waitForPendingEjection(of image: URL, timeout: Duration) -> Bool {
        events.append("wait")
        waited.append(timeout)
        if ends { pending.remove(image.standardizedFileURL.path) }
        return ends
    }
    func eject(
        device: String, image: URL, unmountDevices: [String],
        validate: @escaping @Sendable () async throws -> Void
    ) throws {
        Issue.record("A forced release never asks for an unconfirmed ejection")
        throw ProtocolError.invalidState
    }
    func forceEject(
        device: String, image: URL, unmountDevices: [String],
        mediaIdentifiers: [String: UInt64],
        validate: @escaping @Sendable () async throws -> Void
    ) async throws {
        events.append("force")
        forced.append(mediaIdentifiers)
        try await validate()
    }
}

private enum PendingOutcome: String, CaseIterable { case ends, endsDetached, staysPending }

@Test(arguments: PendingOutcome.allCases)
private func aForcedReleaseStopsReconnectingThenWaitsForAnEarlierEjection(
    _ outcome: PendingOutcome
) async throws {
    let detached = try imagePlist(["images": [[String: Any]]()])
    // Two observations to confirm, one before and one after the wait, one to validate.
    let commands = ImageCommands([
        .success(try snapshot()), .success(try snapshot()), .success(try snapshot()),
        .success(outcome == .endsDetached ? detached : try snapshot()), .success(try snapshot()),
    ])
    let service = PendingImageEjection(ends: outcome != .staysPending)
    let images = DiskImages(
        run: commands.run, fileSize: { _ in imageByteCount }, ejection: service,
        mediaIdentifiers: MediaIdentities().read)
    let proof = try await images.captureForceEjectionIdentity(
        DiskAttachment(device: imageDevice, volumeURLs: []), at: imageURL)
    #expect(proof.mediaIdentifiers == [imageDevice: 41, "/dev/disk900001": 42])
    let release = {
        try await images.forceDetach(proof, at: imageURL) { await service.note("stop") }
    }
    switch outcome {
    case .ends:
        try await release()
        #expect(await service.events == ["stop", "wait", "force"])
        #expect(await service.forced == [[imageDevice: 41, "/dev/disk900001": 42]])
    case .endsDetached:
        // The earlier request detached it after all: nothing is left to release here.
        try await release()
        #expect(await service.events == ["stop", "wait"])
    case .staysPending:
        await #expect(throws: ProtocolError.timedOut) { try await release() }
        #expect(await service.events == ["stop", "wait"])
    }
    #expect(await service.waited == [DiskImages.pendingEjectionWait])
}

@Test private func aChangedImageBehindAPendingEjectionIsNeverStoppedOrWaitedFor() async throws {
    let commands = ImageCommands(Array(repeating: .success(try snapshot()), count: 4))
    let identities = MediaIdentities()
    let service = PendingImageEjection(ends: true)
    let images = DiskImages(
        run: commands.run, fileSize: { _ in imageByteCount }, ejection: service,
        mediaIdentifiers: identities.read)
    let proof = try await images.captureForceEjectionIdentity(
        DiskAttachment(device: imageDevice, volumeURLs: []), at: imageURL)
    identities.replace("/dev/disk900001")
    await #expect(throws: AttachmentError.imageIdentityChanged) {
        try await images.forceDetach(proof, at: imageURL) { await service.note("stop") }
    }
    #expect(await service.events.isEmpty)
    // An ordinary detach still refuses to act beside the pending request.
    await #expect(throws: AttachmentError.recoveryRequired) {
        try await images.detach(DiskAttachment(device: imageDevice, volumeURLs: []), at: imageURL)
    }
}

private func fileViewMount(_ path: String, source: String, fsKit: Bool = false)
    -> CachedMountTable.Entry
{
    .init(
        type: fsKit ? "passthroughfs" : "hfs", source: source, path: path,
        owner: 501, flags: 0, isFSKit: fsKit)
}

@Test(arguments: [
    "/Volumes/iSCSI Fixture",
    "file:///Volumes/iSCSI%20Fixture/",
    "file://localhost/Volumes/iSCSI%20Fixture/rename-lookup/",
    "/Volumes/iSCSI Fixture/other/../rename-lookup",
])
private func mountedFileViewStopsNormalAndConfirmedImageEjection(_ source: String) async throws {
    let commands = ImageCommands(Array(repeating: .success(try snapshot(mounted: true)), count: 5))
    let service = ForceImageEjection()
    let identities = MediaIdentities()
    let before = ImageCommandCancellation()
    let images = DiskImages(
        run: commands.run, fileSize: { _ in imageByteCount }, ejection: service,
        mountTable: {
            [
                fileViewMount("/Volumes/iSCSI Fixture", source: "/dev/disk900001s1"),
                fileViewMount("/private/tmp/view", source: source, fsKit: true),
            ]
        }, mediaIdentifiers: identities.read)
    let disk = DiskAttachment(device: imageDevice, volumeURLs: [])
    await #expect(throws: POSIXError(.EBUSY)) { try await images.detach(disk, at: imageURL) }
    let identity = try await images.captureForceEjectionIdentity(disk, at: imageURL)
    await #expect(throws: POSIXError(.EBUSY)) {
        try await images.forceDetach(identity, at: imageURL, beforeEjecting: { before.record() })
    }
    #expect(!before.observed)
    #expect(await service.normalAttempts == 0)
    #expect(await service.forced.isEmpty)
}

@Test private func fileViewOnAnotherDiskDoesNotBlockTheSelectedImage() throws {
    let lower = fileViewMount("/Volumes/Work", source: "/dev/disk52s1")
    let nested = fileViewMount("/Volumes/Work/Other", source: "/dev/disk520s1")
    let similar = fileViewMount("/Volumes/Work 2", source: "/dev/disk53")
    for source in [
        "file:///Volumes/Work/Other/items", "file:///Volumes/Work%202", "file://other/Volumes/Work",
        "iscsi-fskit://localhost/Volumes/Work", "/dev/disk52s1",
    ] {
        try CachedMountTable.requireNoFileViews(
            on: ["/dev/disk52"],
            mounts: [
                lower, nested, similar, fileViewMount("/Volumes/View", source: source, fsKit: true),
            ])
    }
    try CachedMountTable.requireNoFileViews(
        on: ["/dev/disk52"],
        mounts: [lower, fileViewMount("/Volumes/Other", source: "/Volumes/Work")])
}

@Test private func fileViewMountedAfterForceConfirmationIsRecheckedBeforeEjecting() async throws {
    let commands = ImageCommands(Array(repeating: .success(try snapshot(mounted: true)), count: 9))
    let service = ForceImageEjection()
    let mounted = Mutex(false)
    let stopped = ImageCommandCancellation()
    let images = DiskImages(
        run: commands.run, fileSize: { _ in imageByteCount }, ejection: service,
        mountTable: {
            let lower = fileViewMount("/Volumes/iSCSI Fixture", source: "/dev/disk900001s1")
            if mounted.withLock({ $0 }) {
                return [lower, fileViewMount("/Volumes/View", source: lower.path, fsKit: true)]
            }
            return [lower]
        }, mediaIdentifiers: MediaIdentities().read)
    let disk = DiskAttachment(device: imageDevice, volumeURLs: [])
    let proof = try await images.captureForceEjectionIdentity(disk, at: imageURL)
    mounted.withLock { $0 = true }
    await #expect(throws: POSIXError(.EBUSY)) {
        try await images.forceDetach(proof, at: imageURL, beforeEjecting: { stopped.record() })
    }
    #expect(!stopped.observed)
    #expect(await service.forced.isEmpty)
    mounted.withLock { $0 = false }
    let retry = try await images.captureForceEjectionIdentity(disk, at: imageURL)
    try await images.forceDetach(retry, at: imageURL, beforeEjecting: { stopped.record() })
    #expect(stopped.observed)
    #expect(await service.forced.count == 1)
}

// MARK: True 4Kn read-write

private let fourKnAPFS = [GPTMedia.Entry(GPTMedia.apfsType, 6, 250, .apfs)]

/// Writes whole 4Kn media as a bridge's Disk.img, in a directory of their own.
private func fourKnImage(_ media: Data) throws -> URL {
    let root = URL(
        fileURLWithPath: "/private/tmp/iscsi-4kn-" + UUID().uuidString, isDirectory: true)
    try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
    let image = root.appendingPathComponent("Disk.img")
    try media.write(to: image, options: .withoutOverwriting)
    return image
}

private func fourKnReplies(_ media: Data, path: URL) throws -> [Result<Data, any Error>] {
    var replies = try successfulCommands(readOnly: false, path: path)
    replies[2] = .success(
        try imagePlist([
            "TotalSize": media.count, "WritableMedia": true, "DeviceBlockSize": 4096,
        ]))
    return replies
}

@Test private func trueFourKnAPFSAttachesReadWriteOnlyWithTheExtensionsGuard() async throws {
    let media = GPTMedia.disk(entries: fourKnAPFS)
    let image = try fourKnImage(media)
    defer { try? FileManager.default.removeItem(at: image.deletingLastPathComponent()) }
    let commands = ImageCommands(try fourKnReplies(media, path: image))
    let guarded = DiskImages(
        run: commands.run, fileSize: { _ in UInt64(media.count) },
        sourceBlockSize: { _ in 4096 }, writeGuard: { $0 == image })
    _ = try await guarded.attachImage(at: image, readOnly: false, presentation: .raw)
    let calls = await commands.calls
    #expect(calls[0].arguments.contains("-nokernel") && calls[0].arguments.contains("-readwrite"))
    #expect(calls[0].arguments.suffix(3) == ["-blocksize", "4096", image.path])
    #expect(calls.count == 5)
    // An extension without the content check (build 205) serves no guard: stay read-only.
    let unguarded = ImageCommands([])
    let stale = DiskImages(
        run: unguarded.run, fileSize: { _ in UInt64(media.count) },
        sourceBlockSize: { _ in 4096 }, writeGuard: { _ in false })
    await #expect(throws: AttachmentError.readOnlyGeometryRequired) {
        try await stale.attachImage(at: image, readOnly: false, presentation: .raw)
    }
    #expect(await unguarded.calls.isEmpty)
}

private enum HostFourKnCase: String, CaseIterable, CustomTestStringConvertible {
    case apfs, exFAT, hfsPlus, mixed, fat32, blank, disagreeing, legacy512, udsp, smallerSource
    var testDescription: String { rawValue }

    var media: Data {
        switch self {
        case .apfs: GPTMedia.disk(entries: fourKnAPFS)
        case .exFAT:
            GPTMedia.disk(entries: [GPTMedia.Entry(GPTMedia.basicDataType, 6, 250, .exFAT)])
        case .hfsPlus:
            GPTMedia.disk(entries: [GPTMedia.Entry(GPTMedia.hfsPlusType, 6, 250, .hfsPlus)])
        case .mixed:
            GPTMedia.disk(entries: [
                GPTMedia.Entry(GPTMedia.apfsType, 6, 120, .apfs),
                GPTMedia.Entry(GPTMedia.hfsPlusType, 121, 250, .hfsPlus),
            ])
        case .fat32:
            GPTMedia.disk(entries: [GPTMedia.Entry(GPTMedia.basicDataType, 6, 250, .fat32)])
        case .blank: Data(count: 256 * 4096)
        case .disagreeing: GPTMedia.disk(entries: fourKnAPFS, alterBackup: true)
        case .legacy512:
            GPTMedia.disk(
                blockSize: 512, blockCount: 2048,
                entries: [GPTMedia.Entry(GPTMedia.hfsPlusType, 40, 2000, .hfsPlus)])
        case .udsp, .smallerSource: GPTMedia.disk(entries: fourKnAPFS)
        }
    }
}

/// The app's own check of each image file reaches the device-creating command only for
/// writable media, and names every other reason with its own error. The extension's decision
/// on the same bytes over iSCSI is compared in TrueFourKnWriteAdmissionTests.
@Test(arguments: HostFourKnCase.allCases)
private func theAppMapsEachContentDecisionToItsOwnError(_ fixture: HostFourKnCase)
    async throws
{
    let media = fixture.media
    let image = try fourKnImage(media)
    defer { try? FileManager.default.removeItem(at: image.deletingLastPathComponent()) }
    let source: UInt32 = fixture == .smallerSource ? 512 : 4096
    let decision = try await DiskContentPolicy.classify(
        prefix: GPTMedia.prefix(media), byteCount: UInt64(media.count), sourceBlockSize: source,
        read: GPTMedia.reader(media))
    let expected: AttachmentError?
    switch fixture {
    case .apfs, .exFAT: expected = nil
    case .hfsPlus, .mixed: expected = .readOnlyHFSPlusRequired
    case .fat32, .blank: expected = .readOnlyContentRequired
    case .disagreeing: expected = .damagedPartitionMap
    case .legacy512: expected = nil
    case .udsp, .smallerSource: expected = .readOnlyGeometryRequired
    }
    // The policy's own answer for the bytes, exactly (the classifier alone, without geometry).
    let content: String
    switch decision {
    case .writable: content = "writable"
    case .hfsPlus: content = "hfsPlus"
    case .unsupported: content = "unsupported"
    }
    let contents: [HostFourKnCase: String] = [
        .apfs: "writable", .exFAT: "writable", .udsp: "writable", .hfsPlus: "hfsPlus",
        .mixed: "hfsPlus", .fat32: "unsupported", .blank: "unsupported",
        .disagreeing: "unsupported", .legacy512: "unsupported", .smallerSource: "unsupported",
    ]
    #expect(content == contents[fixture])
    if fixture == .udsp {
        // A sparse presentation of the same LUN wraps these bytes; it is refused by geometry.
        let layout = try SparseImageLayout(capacity: UInt64(media.count))
        let sparse = image.deletingLastPathComponent().appendingPathComponent("Sparse.img")
        var file = try layout.header(at: 0) + media
        file.append(Data(count: Int(layout.imageByteCount) - file.count))
        try file.write(to: sparse)
        let commands = ImageCommands([])
        let client = DiskImages(
            run: commands.run, fileSize: { _ in layout.imageByteCount },
            sourceBlockSize: { _ in 4096 }, writeGuard: { _ in true })
        await #expect(throws: AttachmentError.readOnlyGeometryRequired) {
            try await client.attachImage(at: sparse, readOnly: false, presentation: .udsp)
        }
        #expect(await commands.calls.isEmpty)
        return
    }
    var replies = try fourKnReplies(media, path: image)
    if fixture == .legacy512 {
        replies[2] = .success(
            try imagePlist([
                "TotalSize": media.count, "WritableMedia": true, "DeviceBlockSize": 512,
            ]))
    }
    let commands = ImageCommands(expected == nil ? replies : [])
    let client = DiskImages(
        run: commands.run, fileSize: { _ in UInt64(media.count) },
        sourceBlockSize: { _ in source }, writeGuard: { _ in true })
    if let expected {
        await #expect(throws: expected) {
            try await client.attachImage(at: image, readOnly: false, presentation: .raw)
        }
        #expect(await commands.calls.isEmpty)
    } else {
        _ = try await client.attachImage(at: image, readOnly: false, presentation: .raw)
        let arguments = try #require(await commands.calls.first).arguments
        #expect(arguments.contains("-readwrite"))
        #expect(arguments.contains(fixture == .legacy512 ? "-kernel" : "-nokernel"))
    }
}

@Test(arguments: [Data("1".utf8), Data("0".utf8), Data("11".utf8), nil])
private func theDefaultGuardReaderAsksTheBridgeRoot(_ value: Data?) async throws {
    let media = GPTMedia.disk(entries: fourKnAPFS)
    let image = try fourKnImage(media)
    let root = image.deletingLastPathComponent()
    defer { try? FileManager.default.removeItem(at: root) }
    if let value {
        let status = value.withUnsafeBytes {
            setxattr(
                root.path, ConnectionDescriptor.sectorWriteGuardAttributeName, $0.baseAddress,
                $0.count, 0, 0)
        }
        try #require(status == 0)
    }
    let accepted = value == ConnectionDescriptor.sectorWriteGuardValue
    let commands = ImageCommands(accepted ? try fourKnReplies(media, path: image) : [])
    let client = DiskImages(
        run: commands.run, fileSize: { _ in UInt64(media.count) }, sourceBlockSize: { _ in 4096 })
    if accepted {
        _ = try await client.attachImage(at: image, readOnly: false, presentation: .raw)
        #expect(await commands.calls.count == 5)
    } else {
        await #expect(throws: AttachmentError.readOnlyGeometryRequired) {
            try await client.attachImage(at: image, readOnly: false, presentation: .raw)
        }
        #expect(await commands.calls.isEmpty)
    }
    // A read-only attachment never asks.
    let reader = ImageCommands(
        try fourKnReplies(media, path: image).enumerated().map {
            $0.offset == 2
                ? .success(
                    try imagePlist([
                        "TotalSize": media.count, "WritableMedia": false, "DeviceBlockSize": 4096,
                    ])) : $0.element
        })
    let readOnly = DiskImages(
        run: reader.run, fileSize: { _ in UInt64(media.count) }, sourceBlockSize: { _ in 4096 },
        writeGuard: { _ in throw POSIXError(.EIO) })
    _ = try await readOnly.attachImage(at: image, readOnly: true, presentation: .raw)
}

// MARK: EFI system partitions

/// What an attach did, in order, across its commands, its mount approval and its unmounts.
private final class AttachEvents: @unchecked Sendable {
    private let lock = NSLock()
    private var events: [String] = []
    var all: [String] { lock.withLock { events } }
    func record(_ event: String) { lock.withLock { events.append(event) } }
}

private struct RecordedMountApproval: VolumeMountApproval {
    let events: AttachEvents
    let approvals: VolumeMountApprovals
    func finish() -> VolumeMountApprovals {
        events.record("finish")
        return approvals
    }
}

/// The partitions macOS creates on larger disks: an EFI system partition before an APFS
/// physical store, whose container holds the data volume.
private func efiEntities(efiMounted: Bool, dataMounted: Bool) -> [[String: Any]] {
    var listed: [[String: Any]] = [
        ["dev-entry": imageDevice, "content-hint": "GUID_partition_scheme"],
        ["dev-entry": imageDevice + "s1", "content-hint": "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"],
        ["dev-entry": imageDevice + "s2", "content-hint": "7C3457EF-0000-11AA-AA11-00306543ECAC"],
        ["dev-entry": "/dev/disk900001", "content-hint": "EF57347C-0000-11AA-AA11-00306543ECAC"],
        ["dev-entry": "/dev/disk900001s1", "content-hint": "41504653-0000-11AA-AA11-00306543ECAC"],
    ]
    if efiMounted { listed[1]["mount-point"] = "/Volumes/EFI" }
    if dataMounted { listed[4]["mount-point"] = "/Volumes/iSCSI Fixture" }
    return listed
}

private func efiListing(
    efiMounted: Bool = false, dataMounted: Bool = false, path: URL = imageURL
) throws -> Data {
    try imagePlist([
        "images": [
            [
                "image-path": path.path,
                "system-entities": efiEntities(efiMounted: efiMounted, dataMounted: dataMounted),
            ]
        ]
    ])
}

private func efiCommands(
    readOnly: Bool, blockSize: Int = 512, byteCount: Int = Int(imageByteCount),
    path: URL = imageURL, efiMounted: Bool = false, dataMounted: Bool = true,
    mountDisk: Result<Data, any Error> = .success(Data())
) throws -> [Result<Data, any Error>] {
    [
        .success(
            try imagePlist([
                "system-entities": efiEntities(efiMounted: false, dataMounted: false)
            ])),
        .success(try efiListing(path: path)),
        .success(
            try imagePlist([
                "TotalSize": byteCount, "WritableMedia": !readOnly, "DeviceBlockSize": blockSize,
            ])),
        mountDisk,
        .success(try efiListing(efiMounted: efiMounted, dataMounted: dataMounted, path: path)),
    ]
}

private func efiClient(
    _ commands: ImageCommands, events: AttachEvents,
    approvals: VolumeMountApprovals = VolumeMountApprovals(), unmountFails: Bool = false,
    fileSize: UInt64 = imageByteCount, header: Data? = Data(repeating: 0, count: 8192),
    sourceBlockSize: UInt32? = nil, writeGuard: Bool = false
) -> DiskImages {
    DiskImages(
        run: { program, arguments, timeout in
            events.record(
                URL(fileURLWithPath: program).lastPathComponent + " " + (arguments.first ?? ""))
            return try await commands.run(program, arguments, timeout)
        },
        fileSize: { _ in fileSize },
        header: header.map { value -> DiskImages.HeaderReader in { @Sendable _ in value } },
        sourceBlockSize: { _ in sourceBlockSize }, writeGuard: { _ in writeGuard },
        mountApproval: { disks in
            events.record("approve " + disks.joined(separator: ","))
            return RecordedMountApproval(events: events, approvals: approvals)
        },
        unmountVolume: { path, source in
            events.record("unmount \(path) \(source)")
            if unmountFails { throw POSIXError(.EBUSY) }
        })
}

private let efiMountSequence = [
    "hdiutil attach", "hdiutil info", "diskutil info",
    "approve /dev/disk900000,/dev/disk900001", "diskutil mountDisk", "finish", "hdiutil info",
]

/// The approval that refuses the EFI system partition's mount covers exactly the one
/// `diskutil mountDisk` call, for the image's whole disk and its APFS container, on both
/// presentations and both sector sizes.
@Test(arguments: [LUNImagePresentation.raw, .udsp], [false, true])
private func theEFIMountRefusalCoversExactlyTheVolumeMount(
    _ presentation: LUNImagePresentation, _ readOnly: Bool
) async throws {
    let events = AttachEvents()
    let commands = ImageCommands(try efiCommands(readOnly: readOnly))
    let client: DiskImages
    if presentation == .udsp {
        let layout = try SparseImageLayout(capacity: imageByteCount)
        client = efiClient(
            commands, events: events, fileSize: layout.imageByteCount,
            header: try layout.header(at: 0))
    } else {
        client = efiClient(commands, events: events)
    }
    let result = try await client.attachImage(
        at: imageURL, readOnly: readOnly, presentation: presentation)
    #expect(events.all == efiMountSequence)
    #expect(result.volumeURLs.map(\.path) == ["/Volumes/iSCSI Fixture"])
    #expect(result.volumeMountIssue == nil)
    let calls = await commands.calls
    #expect(calls[3].arguments == ["mountDisk", imageDevice])
}

@Test private func aReadOnlyFourKnDiskHasItsEFIMountRefusedToo() async throws {
    let events = AttachEvents()
    let commands = ImageCommands(try efiCommands(readOnly: true, blockSize: 4096))
    let result = try await efiClient(commands, events: events, sourceBlockSize: 4096)
        .attachRawImage(at: imageURL, readOnly: true)
    #expect(events.all == efiMountSequence)
    #expect(result.volumeURLs.map(\.path) == ["/Volumes/iSCSI Fixture"])
    let calls = await commands.calls
    #expect(calls[0].arguments.contains("-nokernel"))
    #expect(calls[0].arguments.suffix(3) == ["-blocksize", "4096", imageURL.path])
}

/// The guarded read-write route of true-4Kn media, with the EFI system partition macOS
/// creates on disks of 3 GiB and more.
@Test private func aWritableFourKnDiskHasItsEFIMountRefused() async throws {
    let media = GPTMedia.disk(entries: [
        GPTMedia.Entry(GPTMedia.efiSystemType, 6, 69, .macOSEFISystem),
        GPTMedia.Entry(GPTMedia.apfsType, 70, 250, .apfs),
    ])
    let image = try fourKnImage(media)
    defer { try? FileManager.default.removeItem(at: image.deletingLastPathComponent()) }
    let events = AttachEvents()
    let commands = ImageCommands(
        try efiCommands(readOnly: false, blockSize: 4096, byteCount: media.count, path: image))
    let client = efiClient(
        commands, events: events, fileSize: UInt64(media.count), header: nil,
        sourceBlockSize: 4096, writeGuard: true)
    let result = try await client.attachImage(at: image, readOnly: false, presentation: .raw)
    #expect(events.all == efiMountSequence)
    #expect(result.volumeURLs.map(\.path) == ["/Volumes/iSCSI Fixture"])
    let calls = await commands.calls
    #expect(calls[0].arguments.contains("-nokernel") && calls[0].arguments.contains("-readwrite"))
}

/// `diskutil mountDisk` reports the refused partition as a failure; with every other volume
/// Disk Arbitration was asked to mount mounted, there is nothing to tell the user.
@Test(arguments: [Int32(1), 2])
private func aRefusedEFIMountIsNotAVolumeMountIssue(_ status: Int32) async throws {
    let events = AttachEvents()
    let commands = ImageCommands(
        try efiCommands(
            readOnly: false,
            mountDisk: .failure(
                SystemCommandError.failed(program: "diskutil", status: status, detail: "Refused"))
        ))
    let approvals = VolumeMountApprovals(
        refused: [imageDevice + "s1"], approved: ["/dev/disk900001s1"])
    let result = try await efiClient(commands, events: events, approvals: approvals)
        .attachRawImage(at: imageURL, readOnly: false)
    #expect(result.volumeMountIssue == nil)
    #expect(result.volumeURLs.map(\.path) == ["/Volumes/iSCSI Fixture"])
    #expect(events.all == efiMountSequence)
}

/// A refused EFI system partition can't hide a data volume that failed to mount.
@Test(arguments: [Int32(1), 2])
private func aDataVolumeThatFailsBesideTheRefusedEFIMountIsStillReported(_ status: Int32)
    async throws
{
    var replies = try efiCommands(
        readOnly: false, dataMounted: false,
        mountDisk: .failure(
            SystemCommandError.failed(program: "diskutil", status: status, detail: "Refused")))
    replies.append(replies[2])
    let commands = ImageCommands(replies)
    let approvals = VolumeMountApprovals(
        refused: [imageDevice + "s1"], approved: ["/dev/disk900001s1"])
    let result = try await efiClient(commands, events: AttachEvents(), approvals: approvals)
        .attachRawImage(at: imageURL, readOnly: false)
    #expect(result.volumeMountIssue == VolumeMountIssue(status: status, detail: "Refused"))
    #expect(result.volumeURLs.isEmpty)
    let calls = await commands.calls
    #expect(calls.count == 6)
    #expect(calls.last?.arguments == ["info", "-plist", imageDevice])
}

/// A refusal can't explain away a disk that shows no volume: mountDisk may have stopped
/// after the refused partition before asking for the data volume.
@Test private func aRefusedEFIMountWithNoVolumeMountedIsStillReported() async throws {
    var replies = try efiCommands(
        readOnly: false, dataMounted: false,
        mountDisk: .failure(
            SystemCommandError.failed(program: "diskutil", status: 1, detail: "Refused")))
    replies.append(replies[2])
    let commands = ImageCommands(replies)
    let approvals = VolumeMountApprovals(refused: [imageDevice + "s1"], approved: [])
    let result = try await efiClient(commands, events: AttachEvents(), approvals: approvals)
        .attachRawImage(at: imageURL, readOnly: false)
    #expect(result.volumeMountIssue == VolumeMountIssue(status: 1, detail: "Refused"))
    #expect(result.volumeURLs.isEmpty)
    #expect(await commands.calls.count == 6)
}

/// Without a refusal, a failure other than status 1 still stops the attach, as before, and
/// the approval still ends.
@Test private func anUnexplainedMountFailureStillStopsTheAttach() async throws {
    let failure = SystemCommandError.failed(program: "diskutil", status: 2, detail: "")
    let events = AttachEvents()
    let commands = ImageCommands(
        try efiCommands(readOnly: false, mountDisk: .failure(failure)))
    await #expect(throws: failure) {
        try await efiClient(commands, events: events).attachRawImage(
            at: imageURL, readOnly: false)
    }
    #expect(events.all == Array(efiMountSequence.dropLast()))
}

/// Should Disk Arbitration mount the EFI system partition anyway, it is unmounted at once by
/// its mount point and device, and the data volume is left alone. A failure to unmount it
/// doesn't fail the attach; the partition then stays among the members ejected later.
@Test(arguments: [false, true])
private func anEFISystemPartitionMountedAnywayIsUnmountedAtOnce(_ unmountFails: Bool)
    async throws
{
    let events = AttachEvents()
    let commands = ImageCommands(try efiCommands(readOnly: false, efiMounted: true))
    let result = try await efiClient(commands, events: events, unmountFails: unmountFails)
        .attachRawImage(at: imageURL, readOnly: false)
    #expect(events.all == efiMountSequence + ["unmount /Volumes/EFI /dev/disk900000s1"])
    #expect(result.volumeURLs.map(\.path) == ["/Volumes/iSCSI Fixture"])
    #expect(result.volumeMountIssue == nil)
}

/// Nothing is mounted unless the refusal is in place.
@Test private func anEFIMountRefusalThatCannotRegisterMountsNothing() async throws {
    let commands = ImageCommands(try efiCommands(readOnly: false))
    let client = DiskImages(
        run: commands.run, fileSize: { _ in imageByteCount },
        header: { _ in Data(repeating: 0, count: 8192) }, sourceBlockSize: { _ in nil },
        mountApproval: { _ in throw AttachmentError.imageIdentityChanged })
    await #expect(throws: AttachmentError.imageIdentityChanged) {
        try await client.attachRawImage(at: imageURL, readOnly: false)
    }
    let calls = await commands.calls
    #expect(calls.count == 3)
    #expect(!calls.contains { $0.arguments.first == "mountDisk" })
}

/// The refusal registers only for whole disks' BSD units; nothing else names one.
@Test private func onlyAWholeDiskNameGivesTheEFIMountRefusalAUnit() {
    #expect(EFIMountRefusal.wholeDiskUnit("/dev/disk8") == 8)
    #expect(EFIMountRefusal.wholeDiskUnit(imageDevice) == 900_000)
    for device in [
        "", "/dev/disk", "disk4", "/dev/rdisk4", "/dev/disk4s1", "/dev/disk+4", "/dev/disk-4",
        "/dev/disk4294967296", "/dev/disk4/", "/private/dev/disk4", "/dev/disk4 ",
    ] {
        #expect(EFIMountRefusal.wholeDiskUnit(device) == nil)
    }
}

@Test private func onlyAnEFISystemPartitionOfTheImagesOwnDisksIsRefused() {
    let image: Set<UInt64> = [41, 42]
    for content in [
        "EFI", "C12A7328-F81F-11D2-BA4B-00A0C93EC93B", "c12a7328-f81f-11d2-ba4b-00a0c93ec93b",
    ] {
        #expect(EFIMountRefusal.refuses(content: content, wholeDisk: 41, of: image) == true)
        #expect(EFIMountRefusal.refuses(content: content, wholeDisk: 42, of: image) == true)
        #expect(EFIMountRefusal.refuses(content: content, wholeDisk: 43, of: image) == nil)
    }
    for content: String? in [
        "41504653-0000-11AA-AA11-00306543ECAC", "7C3457EF-0000-11AA-AA11-00306543ECAC",
        "Apple_APFS", "Apple_HFS", "Microsoft Basic Data", "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
        "", nil,
    ] {
        #expect(EFIMountRefusal.refuses(content: content, wholeDisk: 41, of: image) == false)
        #expect(EFIMountRefusal.refuses(content: content, wholeDisk: 43, of: image) == nil)
    }
}

/// A refusal withdraws a failure only when every other volume asked for is mounted and some
/// volume besides the refused partitions is: a disk showing nothing is always reported.
@Test private func aVolumeMountIssueIsWithdrawnOnlyForARefusalWithEveryOtherVolumeMounted() {
    let failure = VolumeMountIssue(status: 1, detail: "Refused")
    let data: Set<String> = ["/dev/disk900001s1"]
    let refusedOnly = VolumeMountApprovals(refused: [imageDevice + "s1"], approved: [])
    let refused = VolumeMountApprovals(refused: [imageDevice + "s1"], approved: data)
    let unrefused = VolumeMountApprovals(refused: [], approved: data)
    #expect(refused.issue(nil, mounted: []) == nil)
    #expect(refused.issue(failure, mounted: data) == nil)
    #expect(refused.issue(failure, mounted: data.union(["/dev/disk900001s2"])) == nil)
    #expect(refused.issue(failure, mounted: []) == failure)
    #expect(refused.issue(failure, mounted: [imageDevice + "s1"]) == failure)
    // mountDisk stopped after the refusal, or the container's requests weren't seen.
    #expect(refusedOnly.issue(failure, mounted: []) == failure)
    #expect(refusedOnly.issue(failure, mounted: [imageDevice + "s1"]) == failure)
    #expect(refusedOnly.issue(failure, mounted: data) == nil)
    #expect(unrefused.issue(failure, mounted: data) == failure)
    #expect(VolumeMountApprovals().issue(failure, mounted: data) == failure)
}

@Test private func theAPFSContainersOfAnAttachAreItsOtherWholeDisks() throws {
    #expect(
        DiskImages.containerDisks(
            try imagePlist(["system-entities": efiEntities(efiMounted: false, dataMounted: false)]),
            excluding: imageDevice) == ["/dev/disk900001"])
    let listed: [[String: Any]] = [
        ["dev-entry": "/dev/disk9", "content-hint": "ef57347c-0000-11aa-aa11-00306543ecac"],
        ["dev-entry": "/dev/disk9s1", "content-hint": "EF57347C-0000-11AA-AA11-00306543ECAC"],
        ["dev-entry": "/dev/disk10", "content-hint": "EF57347C-0000-11AA-AA11-00306543ECAC"],
        ["dev-entry": "/dev/disk11", "content-hint": "GUID_partition_scheme"],
    ]
    #expect(
        DiskImages.containerDisks(
            try imagePlist(["system-entities": listed]), excluding: "/dev/disk9")
            == ["/dev/disk10"])
    #expect(DiskImages.containerDisks(Data("not a plist".utf8), excluding: imageDevice).isEmpty)
    #expect(
        DiskImages.containerDisks(try imagePlist(["images": []]), excluding: imageDevice).isEmpty)
}

/// The mounted roots recorded at attach and the members matched at detach come from the same
/// listing: an EFI system partition that was never mounted is in neither, so the counts
/// `unmountMembers` compares stay equal. One that is mounted is in both, and is the only
/// member the EFI listing names; a data volume named EFI is not one.
@Test private func anUnmountedEFISystemPartitionStaysOutOfTheEjectionBookkeeping() throws {
    let unmounted = try DiskImageInventory(efiListing(dataMounted: true))
    #expect(
        try unmounted.mountedMembers(at: imageURL, device: imageDevice)
            == ["/Volumes/iSCSI Fixture": "/dev/disk900001s1"])
    #expect(try unmounted.mountedEFIMembers(at: imageURL, device: imageDevice).isEmpty)
    #expect(
        try unmounted.attachment(at: imageURL)?.volumeURLs.map(\.path) == ["/Volumes/iSCSI Fixture"]
    )
    let mounted = try DiskImageInventory(efiListing(efiMounted: true, dataMounted: true))
    #expect(
        try mounted.mountedMembers(at: imageURL, device: imageDevice)
            == ["/Volumes/iSCSI Fixture": "/dev/disk900001s1", "/Volumes/EFI": imageDevice + "s1"])
    #expect(
        try mounted.mountedEFIMembers(at: imageURL, device: imageDevice)
            == ["/Volumes/EFI": imageDevice + "s1"])
    let named = try DiskImageInventory(
        imagePlist([
            "images": [
                [
                    "image-path": imageURL.path,
                    "system-entities": [
                        ["dev-entry": imageDevice, "content-hint": "GUID_partition_scheme"],
                        [
                            "dev-entry": imageDevice + "s1", "content-hint": "Microsoft Basic Data",
                            "mount-point": "/Volumes/EFI",
                        ],
                    ],
                ]
            ]
        ]))
    #expect(try named.mountedEFIMembers(at: imageURL, device: imageDevice).isEmpty)
    #expect(
        try named.mountedMembers(at: imageURL, device: imageDevice)
            == ["/Volumes/EFI": imageDevice + "s1"])
}
