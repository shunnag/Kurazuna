import Foundation
import Testing

@testable import ISCSIPlatform

@Test func nativeUnmountRequiresEveryAPFSStoreToBelongToTheRetainedMedium() throws {
    let partitionUUID = UUID()
    let containerUUID = UUID()
    let physical = NativeUnmountMedia(registryID: 10, size: 40960, uuid: nil, content: "GUID")
    let partition = NativeUnmountMedia(
        registryID: 11, size: 16384, uuid: partitionUUID, content: NativeUnmountMedia.apfsStore)
    let container = NativeUnmountMedia(
        registryID: 12, size: 16384, uuid: containerUUID, content: NativeUnmountMedia.apfsContainer)
    let tree = NativeUnmountTopology(
        physical: "disk4", stores: ["disk4": physical, "disk4s1": partition],
        containers: ["disk2": container])
    func store(_ name: String, _ uuid: UUID, _ size: Int = 16384) -> [String: Any] {
        ["DeviceIdentifier": name, "DiskUUID": uuid.uuidString, "Size": size]
    }
    func list(_ stores: [[String: Any]], name: String = "disk2", id: UUID? = nil) throws -> Data {
        let row: [String: Any] = [
            "ContainerReference": name, "APFSContainerUUID": (id ?? containerUUID).uuidString,
            "PhysicalStores": stores,
        ]
        return try PropertyListSerialization.data(
            fromPropertyList: ["Containers": [row]], format: .binary, options: 0)
    }
    let local = store("disk4s1", partitionUUID)
    let foreign = store("disk40s1", partitionUUID)
    try tree.verifyAPFS(list([local]))
    #expect(tree.devices == ["/dev/disk2", "/dev/disk4"])
    #expect(tree.identifiers == ["/dev/disk2": 12, "/dev/disk4": 10])
    for bad in try [
        list([local, foreign]), list([foreign]), list([local, local]), list([]),
        list([store("disk4s1", UUID())]), list([store("disk4s1", partitionUUID, 8192)]),
        list([local], name: "disk7"), list([local], id: UUID()),
    ] {
        #expect(throws: AttachmentError.ownershipUnverified) { try tree.verifyAPFS(bad) }
    }
    // A secondary physical store can occur in a container published under another disk.
    var secondary = tree
    secondary.containers = [:]
    #expect(throws: AttachmentError.ownershipUnverified) {
        try secondary.verifyAPFS(list([foreign, local], name: "disk7"))
    }
    #expect(throws: AttachmentError.ownershipUnverified) {
        try secondary.verifyAPFS(list([foreign], name: "disk7"))
    }
    var twoOwnedStores = tree
    let secondUUID = UUID()
    twoOwnedStores.stores["disk4s2"] = NativeUnmountMedia(
        registryID: 13, size: 8192, uuid: secondUUID, content: NativeUnmountMedia.apfsStore)
    try twoOwnedStores.verifyAPFS(list([local, store("disk4s2", secondUUID, 8192)]))
    #expect(throws: AttachmentError.ownershipUnverified) {
        try twoOwnedStores.verifyAPFS(list([local]))
    }
    let plain = NativeUnmountTopology(
        physical: "disk4", stores: ["disk4": physical], containers: [:])
    try plain.verifyAPFS(list([foreign], name: "disk7"))
    #expect(plain.devices == ["/dev/disk4"])
}

@Test func nativeUnmountChecksCustomMountPathsAndAPFSSnapshotsBeforeTeardown() {
    let media = NativeUnmountMedia(registryID: 42, size: 4096, uuid: UUID(), content: "APFS")
    let tree = NativeUnmountTopology(
        physical: "disk4", stores: ["disk4": media], containers: ["disk9": media])
    func mounted(_ source: String) -> Bool {
        tree.isMounted(in: [
            .init(type: "apfs", source: source, path: "/private/tmp/test", owner: 501, flags: 0)
        ])
    }
    #expect(mounted("/dev/disk4"))
    #expect(mounted("/dev/disk4s2"))
    #expect(mounted("/dev/disk9s3s2"))
    #expect(mounted("snapshot@/dev/disk9s3"))
    #expect(!mounted("/dev/disk40s2"))
    #expect(!mounted("/dev/disk9x2"))
    #expect(!tree.isMounted(in: []))
}
