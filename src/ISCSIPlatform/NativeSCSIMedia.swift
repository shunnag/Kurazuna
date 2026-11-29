import DiskArbitration
import Foundation
import IOKit
import ISCSICore
import ISCSIPlatformNative

/// Identity observed independently by the SCSI controller and Disk Arbitration.
public struct NativeSCSIMedia: Equatable, Sendable {
    public let device: String
    public let registryID: UInt64
    public let byteCount: UInt64
    public let readOnly: Bool

    init(registryID: UInt64, properties: [String: Any]) throws {
        guard registryID != 0, let name = properties["BSD Name"] as? String,
            name.hasPrefix("disk"), name.count > 4,
            name.dropFirst(4).utf8.allSatisfy({ (48...57).contains($0) }),
            let whole = properties["Whole"] as? NSNumber,
            CFGetTypeID(whole) == CFBooleanGetTypeID(), whole.boolValue,
            let writable = properties["Writable"] as? NSNumber,
            CFGetTypeID(writable) == CFBooleanGetTypeID(),
            let bytes = properties["Size"] as? NSNumber,
            let size = BlockResourceMedia.integer(bytes),
            let block = properties["Preferred Block Size"] as? NSNumber,
            BlockResourceMedia.integer(block) == 4096,
            size % 4096 == 0
        else { throw AttachmentError.ownershipUnverified }
        device = "/dev/" + name
        self.registryID = registryID
        byteCount = size
        readOnly = !writable.boolValue
    }
}

public protocol NativePublicationObserving: Sendable {
    var identifier: String { get }
    func publicationIsAbsent(for identity: UUID) throws -> Bool
}

extension NativeSCSIController: NativePublicationObserving {
    /// Look below this signed controller for the target carrying the connection's UUID.
    /// A partition or an APFS synthesized whole disk cannot replace its physical parent.
    public func media(for identity: UUID) throws -> NativeSCSIMedia? {
        var medium: NativeSCSIMedia?
        _ = try visitTarget(for: identity) { target in
            try Self.visitChildren(of: target) { child in
                guard IOObjectConformsTo(child, "IOMedia") != 0 else { return true }
                guard medium == nil else { throw AttachmentError.ownershipUnverified }
                var id: UInt64 = 0
                var properties: Unmanaged<CFMutableDictionary>?
                guard IORegistryEntryGetRegistryEntryID(child, &id) == KERN_SUCCESS,
                    IORegistryEntryCreateCFProperties(child, &properties, nil, 0) == KERN_SUCCESS,
                    let values = properties?.takeRetainedValue() as? [String: Any]
                else { throw AttachmentError.ownershipUnverified }
                medium = try NativeSCSIMedia(registryID: id, properties: values)
                return false
            }
        }
        if let medium {
            let ids = try DiskArbitrationEjectionHandle.mediaIdentifiers(for: [medium.device])
            guard ids[medium.device] == medium.registryID else {
                throw AttachmentError.imageIdentityChanged
            }
        }
        return medium
    }

    /// A journal can forget this attachment only after the driver releases its
    /// UUID and the OS removes its SCSI target. Neither check requires owning it.
    public func publicationIsAbsent(for identity: UUID) throws -> Bool {
        let connection = try openUserClient()
        defer { IOServiceClose(connection) }
        let bytes = withUnsafeBytes(of: identity.uuid) { Array($0) }
        let input = [bytes.uint64(at: 0), bytes.uint64(at: 8)]
        func driverReleased() throws -> Bool {
            var held: UInt64 = 0
            var count: UInt32 = 1
            let status = IOConnectCallScalarMethod(
                connection, UInt32(KZPilotHasPublication), input, 2, &held, &count)
            guard status == KERN_SUCCESS else { throw AccessError.ioKit(status) }
            guard count == 1, held <= 1 else { throw AttachmentError.ownershipUnverified }
            return held == 0
        }
        guard try driverReleased(),
            try !visitTarget(for: identity, requireSerial: true, observe: { _ in })
        else { return false }
        return try driverReleased()
    }

    private func visitTarget(
        for identity: UUID, requireSerial: Bool = false,
        observe: (io_registry_entry_t) throws -> Void
    ) throws -> Bool {
        let serial = identity.uuidString.replacingOccurrences(of: "-", with: "").lowercased()
        return try withCurrentService { controller in
            var found = false
            try Self.visitChildren(of: controller) { entry in
                if IOObjectConformsTo(entry, "IOMedia") != 0 { return false }
                guard IOObjectConformsTo(entry, "IOSCSITargetDevice") != 0 else { return true }
                let value = IORegistryEntryCreateCFProperty(
                    entry, "INQUIRY Unit Serial Number" as CFString, nil, 0)?.takeRetainedValue()
                guard let observed = value as? String, !observed.isEmpty else {
                    if requireSerial { throw AttachmentError.ownershipUnverified }
                    return false
                }
                guard observed == serial else { return false }
                guard !found else { throw AttachmentError.ownershipUnverified }
                found = true
                try observe(entry)
                return false
            }
            return found
        }
    }

    /// Observe Finder-visible mounts under this particular physical disk, including
    /// APFS volumes under a synthesized container. An unmounted disk has no URLs.
    public func attachment(for identity: UUID, matching medium: NativeSCSIMedia) throws
        -> DiskAttachment
    {
        guard try media(for: identity) == medium else { throw AttachmentError.imageIdentityChanged }
        let root = IOServiceGetMatchingService(
            kIOMainPortDefault, IORegistryEntryIDMatching(medium.registryID))
        guard root != 0 else { throw AttachmentError.imageIdentityChanged }
        defer { IOObjectRelease(root) }
        guard let session = DASessionCreate(nil) else { throw POSIXError(.ENOMEM) }
        var urls = Set<URL>()
        func observe(_ entry: io_registry_entry_t) throws {
            guard IOObjectConformsTo(entry, "IOMedia") != 0,
                let disk = DADiskCreateFromIOMedia(nil, session, entry),
                let description = DADiskCopyDescription(disk) as? [CFString: Any],
                !DiskAttachment.isEFIPartition(
                    description[kDADiskDescriptionMediaContentKey] as? String),
                let url = description[kDADiskDescriptionVolumePathKey] as? URL,
                url.isFileURL, url.host?.isEmpty != false,
                url.standardizedFileURL.path.hasPrefix("/Volumes/")
            else { return }
            // A name can be reused while the registry and Disk Arbitration are being read.
            guard let mounted = DADiskCreateFromVolumePath(nil, session, url as CFURL) else {
                throw AttachmentError.imageIdentityChanged
            }
            let mountedMedia = DADiskCopyIOMedia(mounted)
            guard mountedMedia != 0 else { throw AttachmentError.imageIdentityChanged }
            defer { IOObjectRelease(mountedMedia) }
            guard IOObjectIsEqualTo(entry, mountedMedia) != 0 else {
                throw AttachmentError.imageIdentityChanged
            }
            urls.insert(url)
        }
        try observe(root)
        try Self.visitChildren(of: root) { child in
            try observe(child)
            return true
        }
        guard try media(for: identity) == medium else { throw AttachmentError.imageIdentityChanged }
        return DiskAttachment(device: medium.device, volumeURLs: urls.sorted { $0.path < $1.path })
    }

    /// The callback chooses whether to follow this child.
    static func visitChildren(
        of parent: io_registry_entry_t, visit: (io_registry_entry_t) throws -> Bool
    ) throws {
        var iterator: io_iterator_t = 0
        guard IORegistryEntryGetChildIterator(parent, kIOServicePlane, &iterator) == KERN_SUCCESS
        else {
            throw AttachmentError.ownershipUnverified
        }
        defer { IOObjectRelease(iterator) }
        while case let child = IOIteratorNext(iterator), child != 0 {
            defer { IOObjectRelease(child) }
            if try visit(child) { try visitChildren(of: child, visit: visit) }
        }
        guard IOIteratorIsValid(iterator) != 0 else { throw AttachmentError.imageIdentityChanged }
    }
}
