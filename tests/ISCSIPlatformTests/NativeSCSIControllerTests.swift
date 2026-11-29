import Foundation
import Testing

@testable import ISCSIPlatform

@Test func nativeControllerUsesTheConfiguredEmbeddedDriver() throws {
    guard #available(macOS 27.3, *) else { return }
    let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: root) }
    let host = "dev.test.host"
    let sibling = "dev.test.pilot.controller"
    func writeInfo(_ values: [String: Any], in folder: URL) throws {
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        try PropertyListSerialization.data(fromPropertyList: values, format: .xml, options: 0)
            .write(to: folder.appendingPathComponent("Info.plist"))
    }
    func controller(configured: String?, embedded: String, declared: String? = nil) throws
        -> NativeSCSIController?
    {
        let app = root.appendingPathComponent(UUID().uuidString + ".app")
        let contents = app.appendingPathComponent("Contents")
        var info = ["CFBundleIdentifier": host, "CFBundlePackageType": "APPL"]
        info["KurazunaSCSIControllerIdentifier"] = configured
        try writeInfo(info, in: contents)
        try writeInfo(
            [
                "CFBundleIdentifier": declared ?? embedded, "CFBundlePackageType": "DEXT",
                "CFBundleVersion": "1",
            ],
            in: contents.appendingPathComponent("Library/SystemExtensions/\(embedded).dext"))
        let bundle = try #require(Bundle(url: app))
        return NativeSCSIController(bundledIn: bundle)
    }
    #expect(
        try controller(configured: nil, embedded: host + ".controller")?.identifier == host
            + ".controller")
    #expect(try controller(configured: sibling, embedded: sibling)?.identifier == sibling)
    #expect(try controller(configured: sibling, embedded: host + ".controller") == nil)
    #expect(
        try controller(configured: sibling, embedded: sibling, declared: host + ".controller")
            == nil)
    #expect(try controller(configured: "../" + sibling, embedded: sibling) == nil)
}

@Test func aClientCanOpenOnlyOneControllerWithTheBundledSignature() {
    func state(_ hashes: [String], _ expected: String? = "new")
        -> NativeSCSIController.SignatureState
    {
        NativeSCSIController.signatureState(hashes: hashes, expected: expected)
    }
    #expect(state(["old"]) == .different)
    #expect(state(["new", "old"]) == .different)
    #expect(state(["new", "new"]) == .unconfirmed)
    #expect(state(["new", ""]) == .unconfirmed)
    #expect(state([]) == .unconfirmed)
    #expect(state([""], "") == .unconfirmed)
    #expect(state(["new"], nil) == .unconfirmed)
    #expect(state(["new"]) == .current)
}

@Test func nativeDiskIdentityRequiresAWhole4KnMedium() throws {
    let whole: [String: Any] = [
        "BSD Name": "disk14", "Whole": true, "Writable": false,
        "Size": UInt64(1) << 42, "Preferred Block Size": 4096,
    ]
    let disk = try NativeSCSIMedia(registryID: 123, properties: whole)
    #expect(disk.device == "/dev/disk14" && disk.readOnly && disk.byteCount == 1 << 42)
    #expect(throws: AttachmentError.ownershipUnverified) {
        try NativeSCSIMedia(registryID: 0, properties: whole)
    }
    for (key, value): (String, Any) in [
        ("BSD Name", "disk14s1"), ("BSD Name", "disk"), ("Whole", false),
        ("Preferred Block Size", 512), ("Writable", 0), ("Size", -4096), ("Size", 4097),
        ("Size", 4096.5), ("Preferred Block Size", 4096.5),
    ] {
        var invalid = whole
        invalid[key] = value
        #expect(throws: AttachmentError.ownershipUnverified) {
            try NativeSCSIMedia(registryID: 123, properties: invalid)
        }
    }
}
