import DiskArbitration
import Foundation
import IOKit

/// A one-use confirmation in the app binds the physical disk, its APFS stores and
/// the IOMedia of its volumes. BSD names alone do not survive device replacement.
public struct NativeSCSIReleaseIdentity: Sendable, Equatable {
    let controller: String
    let connection: UUID
    let medium: NativeSCSIMedia
    let topology: NativeUnmountTopology
    let members: [String: UInt64]

    func validateMembers(_ current: [String: UInt64], beforeFirstUnmount: Bool) throws {
        // Unmount can retire snapshot media. A new medium or a reused BSD name
        // changes what a later forced whole-disk request would affect.
        guard !beforeFirstUnmount || current.count == members.count,
            current.allSatisfy({ members[$0.key] == $0.value })
        else { throw AttachmentError.imageIdentityChanged }
    }
}

/// Only the physical medium, its partitions, and the first synthesized whole disks below
/// them participate. APFS volumes and snapshots inside a container are not physical stores.
struct NativeUnmountMedia: Sendable, Equatable {
    let registryID: UInt64
    let size: UInt64
    let uuid: UUID?
    let content: String

    static let apfsStore = "7C3457EF-0000-11AA-AA11-00306543ECAC"
    static let apfsContainer = "EF57347C-0000-11AA-AA11-00306543ECAC"
}

struct NativeUnmountTopology: Sendable, Equatable {
    let physical: String
    var stores: [String: NativeUnmountMedia]
    var containers: [String: NativeUnmountMedia]

    /// diskutil lists all stores, including a secondary store of a container whose
    /// synthesized disk is published under a different physical device in IORegistry.
    func verifyAPFS(_ data: Data) throws {
        struct Inventory: Decodable {
            struct Container: Decodable {
                struct Store: Decodable {
                    let name: String
                    let uuid: UUID?
                    let size: UInt64
                    enum CodingKeys: String, CodingKey {
                        case name = "DeviceIdentifier"
                        case uuid = "DiskUUID"
                        case size = "Size"
                    }
                }
                let name: String
                let uuid: UUID
                let stores: [Store]
                enum CodingKeys: String, CodingKey {
                    case name = "ContainerReference"
                    case uuid = "APFSContainerUUID"
                    case stores = "PhysicalStores"
                }
            }
            let containers: [Container]
            enum CodingKeys: String, CodingKey { case containers = "Containers" }
        }
        let inventory = try PropertyListDecoder().decode(Inventory.self, from: data)
        var seenContainers = Set<String>()
        var seenStores = Set<String>()
        for container in inventory.containers {
            let name = container.name
            guard
                containers[name] != nil
                    || container.stores.contains(where: { stores[$0.name] != nil })
            else { continue }
            guard let local = containers[name], local.uuid == container.uuid,
                seenContainers.insert(name).inserted, !container.stores.isEmpty
            else { throw AttachmentError.ownershipUnverified }
            for store in container.stores {
                guard let localStore = stores[store.name],
                    localStore.size == store.size,
                    localStore.uuid == nil || localStore.uuid == store.uuid,
                    seenStores.insert(store.name).inserted
                else { throw AttachmentError.ownershipUnverified }
            }
        }
        let knownStores = stores.filter { $0.value.content == NativeUnmountMedia.apfsStore }.keys
        guard seenContainers == Set(containers.keys), Set(knownStores).isSubset(of: seenStores)
        else { throw AttachmentError.ownershipUnverified }
    }

    var devices: [String] { (containers.keys.sorted() + [physical]).map { "/dev/" + $0 } }

    var identifiers: [String: UInt64] {
        var result = Dictionary(
            uniqueKeysWithValues: containers.map { ("/dev/" + $0.key, $0.value.registryID) })
        result["/dev/" + physical] = stores[physical]?.registryID
        return result
    }

    func isMounted(in entries: [CachedMountTable.Entry]) -> Bool {
        let wholeDisks = Set(devices)
        return entries.contains { entry in
            // APFS can identify a mounted snapshot as snapshot@/dev/diskNsM.
            let path =
                entry.source.split(separator: "@", omittingEmptySubsequences: false).last ?? ""
            guard path.hasPrefix("/dev/disk") else { return false }
            let name = String(path.dropFirst(5))
            guard BlockMountIdentity.isValidBSDName(name) else { return false }
            let unit = name.dropFirst(4).prefix { $0 != "s" }
            return wholeDisks.contains("/dev/disk" + unit)
        }
    }
}

/// One short-lived approval per whole disk. A new partition or APFS volume on
/// that unit is covered. A reused BSD number with another registry ID is allowed.
private final class NativeMountApproval {
    private let session: DASession
    private let queue = DispatchQueue(label: "dev.soba.iscsi.native-unmount")

    init(_ topology: NativeUnmountTopology) throws {
        guard let session = DASessionCreate(nil) else { throw POSIXError(.ENOMEM) }
        self.session = session
        for (device, id) in topology.identifiers {
            guard let unit = UInt32(device.dropFirst("/dev/disk".count)),
                let context = UnsafeMutableRawPointer(bitPattern: UInt(id))
            else { throw AttachmentError.ownershipUnverified }
            DARegisterDiskMountApprovalCallback(
                session, [kDADiskDescriptionMediaBSDUnitKey: NSNumber(value: unit)] as CFDictionary,
                Self.approve, context)
        }
        DASessionSetDispatchQueue(session, queue)
    }

    // Context contains the registry ID itself. No borrowed object can outlive its owner.
    private static let approve: DADiskMountApprovalCallback = { disk, context in
        guard let context, let whole = DADiskCopyWholeDisk(disk) else { return nil }
        let entry = DADiskCopyIOMedia(whole)
        guard entry != 0 else { return nil }
        defer { IOObjectRelease(entry) }
        var id: UInt64 = 0
        guard IORegistryEntryGetRegistryEntryID(entry, &id) == KERN_SUCCESS,
            id == UInt64(UInt(bitPattern: context))
        else { return nil }
        return Unmanaged.passRetained(
            DADissenterCreate(nil, DAReturn(truncatingIfNeeded: kDAReturnBusy), nil))
    }

    deinit {
        DASessionSetDispatchQueue(session, nil)
        queue.sync {}
    }
}

extension NativeSCSIController {
    private func unmountTopology(for id: UUID, matching medium: NativeSCSIMedia) throws
        -> NativeUnmountTopology
    {
        guard try media(for: id) == medium else { throw AttachmentError.imageIdentityChanged }
        let root = IOServiceGetMatchingService(
            kIOMainPortDefault, IORegistryEntryIDMatching(medium.registryID))
        guard root != 0 else { throw AttachmentError.imageIdentityChanged }
        defer { IOObjectRelease(root) }
        let physical = String(medium.device.dropFirst(5))
        var tree = NativeUnmountTopology(physical: physical, stores: [:], containers: [:])
        func collect(_ entry: io_registry_entry_t) throws -> Bool {
            guard IOObjectConformsTo(entry, "IOMedia") != 0 else { return true }
            func property(_ key: String) -> Any? {
                IORegistryEntryCreateCFProperty(entry, key as CFString, nil, 0)?.takeRetainedValue()
            }
            var registryID: UInt64 = 0
            guard IORegistryEntryGetRegistryEntryID(entry, &registryID) == KERN_SUCCESS,
                registryID != 0, let name = property("BSD Name") as? String,
                BlockMountIdentity.isValidBSDName(name), tree.stores[name] == nil,
                tree.containers[name] == nil, let whole = property("Whole") as? NSNumber,
                CFGetTypeID(whole) == CFBooleanGetTypeID(),
                whole.boolValue == DiskImages.isWholeDisk("/dev/" + name),
                let bytes = property("Size") as? NSNumber,
                let size = BlockResourceMedia.integer(bytes),
                let content = property("Content") as? String
            else { throw AttachmentError.ownershipUnverified }
            let uuid = (property("UUID") as? String).flatMap(UUID.init(uuidString:))
            let media = NativeUnmountMedia(
                registryID: registryID, size: size, uuid: uuid, content: content.uppercased())
            if registryID == medium.registryID {
                guard name == physical, size == medium.byteCount else {
                    throw AttachmentError.imageIdentityChanged
                }
            } else if whole.boolValue {
                guard media.content == NativeUnmountMedia.apfsContainer, uuid != nil else {
                    throw AttachmentError.ownershipUnverified
                }
                tree.containers[name] = media
                return false
            }
            tree.stores[name] = media
            return true
        }
        _ = try collect(root)
        try Self.visitChildren(of: root, visit: collect)
        return tree
    }

    private func memberIDs(of medium: NativeSCSIMedia) throws -> [String: UInt64] {
        let root = IOServiceGetMatchingService(
            kIOMainPortDefault, IORegistryEntryIDMatching(medium.registryID))
        guard root != 0 else { throw AttachmentError.imageIdentityChanged }
        defer { IOObjectRelease(root) }
        var ids = [medium.device: medium.registryID]
        try Self.visitChildren(of: root) { child in
            guard IOObjectConformsTo(child, "IOMedia") != 0 else { return true }
            var id: UInt64 = 0
            guard
                let name = IORegistryEntryCreateCFProperty(
                    child, "BSD Name" as CFString, nil, 0)?.takeRetainedValue() as? String,
                BlockMountIdentity.isValidBSDName(name),
                IORegistryEntryGetRegistryEntryID(child, &id) == KERN_SUCCESS, id != 0,
                ids.updateValue(id, forKey: "/dev/" + name) == nil
            else { throw AttachmentError.ownershipUnverified }
            return true
        }
        return ids
    }

    private func validateUnmount(
        _ expected: NativeUnmountTopology, id: UUID, medium: NativeSCSIMedia
    ) async throws {
        let inventory = try await SystemCommand.run(
            "/usr/sbin/diskutil", arguments: ["apfs", "list", "-plist"], timeout: 15)
        try expected.verifyAPFS(inventory)
        guard try unmountTopology(for: id, matching: medium) == expected else {
            throw AttachmentError.imageIdentityChanged
        }
    }

    public func releaseIdentity(for id: UUID, matching medium: NativeSCSIMedia) async throws
        -> NativeSCSIReleaseIdentity
    {
        let topology = try unmountTopology(for: id, matching: medium)
        let members = try memberIDs(of: medium)
        try await validateUnmount(topology, id: id, medium: medium)
        guard try memberIDs(of: medium) == members else {
            throw AttachmentError.imageIdentityChanged
        }
        return NativeSCSIReleaseIdentity(
            controller: identifier, connection: id, medium: medium, topology: topology,
            members: members)
    }

    /// The owner continues serving I/O through normal unmount. The closure can now
    /// drain the user client and wait for disappearance with mount approvals still held.
    public func withUnmountedVolumes(
        for id: UUID, matching medium: NativeSCSIMedia,
        confirmedForce: NativeSCSIReleaseIdentity? = nil,
        beforeForcedUnmount: () async throws -> Void = {}, perform: () async throws -> Void
    ) async throws {
        let expected = try unmountTopology(for: id, matching: medium)
        if let confirmedForce {
            guard confirmedForce.controller == identifier, confirmedForce.connection == id,
                confirmedForce.medium == medium, confirmedForce.topology == expected
            else { throw AttachmentError.imageIdentityChanged }
        }
        func validate(first: Bool = false) async throws {
            try await validateUnmount(expected, id: id, medium: medium)
            guard let confirmedForce else { return }
            try confirmedForce.validateMembers(memberIDs(of: medium), beforeFirstUnmount: first)
        }
        try await validate()
        let approval = try NativeMountApproval(expected)
        defer { withExtendedLifetime(approval) {} }
        for (index, device) in expected.devices.enumerated() {
            try await validate(first: index == 0)
            let request = DiskEjectionRequest(
                device: device, unmountDevices: [device], deadline: .now.advanced(by: .seconds(30)),
                force: confirmedForce != nil, mediaIdentifiers: expected.identifiers)
            let handle = try DiskArbitrationEjectionHandle(request: request)
            if index == 0, let confirmedForce {
                try Task.checkCancellation()
                try await beforeForcedUnmount()
                try confirmedForce.validateMembers(memberIDs(of: medium), beforeFirstUnmount: true)
            }
            try await handle.unmount()
        }
        try await validate()
        guard try !expected.isMounted(in: CachedMountTable.read()) else { throw POSIXError(.EBUSY) }
        try Task.checkCancellation()
        try await perform()
    }
}
