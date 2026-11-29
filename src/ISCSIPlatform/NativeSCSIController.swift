import Foundation
import IOKit
import ISCSIPlatformNative
import Security

/// One host's bundled SCSI controller. Settings and each new connection use the same identity.
public struct NativeSCSIController: Sendable {
    public enum SignatureState: Equatable, Sendable { case current, different, unconfirmed }

    public enum AccessError: Error, Equatable {
        case missingEntitlement, driverNotCurrent
        case ioKit(kern_return_t)
    }

    public let identifier: String
    public let build: String
    public let displayName: String
    private let url: URL

    public init?(bundledIn app: Bundle = .main) {
        guard #available(macOS 27.3, *), let host = app.bundleIdentifier else { return nil }
        let configured = app.infoDictionary?["KurazunaSCSIControllerIdentifier"]
        guard let identifier = (configured ?? (host + ".controller")) as? String,
            Self.isValidIdentifier(identifier)
        else { return nil }
        let url = app.bundleURL.appendingPathComponent(
            "Contents/Library/SystemExtensions/" + identifier + ".dext", isDirectory: true)
        guard let bundle = Bundle(url: url), bundle.bundleIdentifier == identifier,
            bundle.object(forInfoDictionaryKey: "CFBundlePackageType") as? String == "DEXT",
            let build = bundle.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        else { return nil }
        self.identifier = identifier
        self.url = url
        self.build = build
        displayName =
            bundle.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String
            ?? bundle.object(forInfoDictionaryKey: "CFBundleName") as? String ?? identifier
    }

    static func isValidIdentifier(_ name: String) -> Bool {
        name.hasSuffix(".controller") && name.utf8.count <= 255
            && name.split(separator: ".", omittingEmptySubsequences: false).allSatisfy {
                !$0.isEmpty
                    && $0.utf8.allSatisfy {
                        (48...57).contains($0) || (65...90).contains($0)
                            || (97...122).contains($0) || $0 == 45
                    }
            }
    }

    public var signatureState: SignatureState {
        (try? withServices { services in
            Self.signatureState(hashes: services.map(\.hash), expected: bundledHash())
        }) ?? .unconfirmed
    }

    static func signatureState(hashes: [String], expected: String?) -> SignatureState {
        guard let expected, !expected.isEmpty else { return .unconfirmed }
        if hashes == [expected] { return .current }
        if hashes.contains(where: { !$0.isEmpty && $0 != expected }) { return .different }
        return .unconfirmed
    }

    /// The caller owns the returned connection. Opening alone never publishes or retires media.
    public func openUserClient() throws -> io_connect_t {
        guard let task = SecTaskCreateFromSelf(nil),
            let grants = SecTaskCopyValueForEntitlement(
                task, "com.apple.developer.driverkit.userclient-access" as CFString, nil)
                as? [String], grants.contains(identifier)
        else { throw AccessError.missingEntitlement }
        return try withCurrentService { service in
            var connection: io_connect_t = 0
            let result = IOServiceOpen(
                service, mach_task_self_, UInt32(KZPilotClientType), &connection)
            guard result == KERN_SUCCESS else { throw AccessError.ioKit(result) }
            return connection
        }
    }

    func withCurrentService<Value>(_ body: (io_service_t) throws -> Value) throws -> Value {
        try withServices { services in
            guard
                Self.signatureState(hashes: services.map(\.hash), expected: bundledHash())
                    == .current,
                let service = services.first
            else { throw AccessError.driverNotCurrent }
            return try body(service.entry)
        }
    }

    private struct Service {
        let entry: io_service_t
        let hash: String
    }

    private func withServices<Value>(_ body: ([Service]) throws -> Value) throws -> Value {
        var iterator: io_iterator_t = 0
        let result = IOServiceGetMatchingServices(
            kIOMainPortDefault, IOServiceMatching("IOUserSCSIParallelInterfaceController"),
            &iterator)
        guard result == KERN_SUCCESS else { throw AccessError.ioKit(result) }
        defer { IOObjectRelease(iterator) }
        var services: [Service] = []
        defer { for service in services { IOObjectRelease(service.entry) } }
        while case let entry = IOIteratorNext(iterator), entry != 0 {
            let personality =
                IORegistryEntryCreateCFProperty(
                    entry, "IOMatchedPersonality" as CFString, nil, 0)?.takeRetainedValue()
                as? [String: Any]
            if personality?["IOUserServerName"] as? String == identifier,
                personality?["IOUserClass"] as? String == "KurazunaSCSIController"
            {
                services.append(
                    Service(entry: entry, hash: personality?["IOUserServerCDHash"] as? String ?? "")
                )
            } else {
                IOObjectRelease(entry)
            }
        }
        guard IOIteratorIsValid(iterator) != 0 else { throw AccessError.driverNotCurrent }
        return try body(services)
    }

    private func bundledHash() -> String? {
        var code: SecStaticCode?
        var information: CFDictionary?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
            SecCodeCopySigningInformation(
                code, SecCSFlags(rawValue: kSecCSSigningInformation), &information)
                == errSecSuccess,
            let digest = (information as? [String: Any])?[kSecCodeInfoUnique as String] as? Data,
            !digest.isEmpty
        else { return nil }
        return digest.map { String(format: "%02x", $0) }.joined()
    }
}
