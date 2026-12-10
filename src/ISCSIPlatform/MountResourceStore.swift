import Foundation
import ISCSICore
import Security

public protocol MountResourceStore: Sendable {
    func save(_ descriptor: ConnectionDescriptor) async throws -> ConnectionResourceReference
    func resolve(_ reference: ConnectionResourceReference) async throws -> ConnectionDescriptor
    func remove(_ reference: ConnectionResourceReference) async throws
}

/// The mount, disk image, and bridge directory are already absent. Only removal
/// of the connection metadata failed; keep the journal so recovery can retry it.
public struct MountResourceCleanupError: Error, Sendable {
    public let underlying: any Error

    public init(underlying: any Error) {
        self.underlying = underlying
    }
}

extension MountResourceStore {
    public func descriptor(for url: URL) async throws -> ConnectionDescriptor {
        if let reference = try? ConnectionResourceReference(url: url) {
            let descriptor = try await resolve(reference)
            try reference.validate(descriptor)
            return descriptor
        }
        let supplied = try ConnectionDescriptor(resourceURL: url)
        // Anonymous full URLs remain available to unsigned command-line probes. A URL
        // alone cannot authorize selecting saved CHAP credentials, including legacy
        // accounts without a credential UUID. Never recreate metadata from this input.
        guard supplied.chapUsername != nil else { return supplied }
        let reference = try ConnectionResourceReference(descriptor: supplied)
        let stored = try await resolve(reference)
        try reference.validate(stored)
        guard stored == supplied else { throw ProtocolError.malformed("mount resource binding") }
        return stored
    }
}

/// Public metadata uses its own service, never the CHAP credential service. Records are
/// immutable and remain available until the app proves both mount and image are absent.
///
/// Every writable record carries a one-time write offer for the extension. Only a store that
/// excludes native SCSI writers also holds a machine-wide reservation for it, retired after
/// proven ejection. Without the native route nothing outlives the record: once the caller has
/// proven the resources absent, any process can remove it, as Kurazuna 1.0 beta 1 did.
public actor KeychainMountResourceStore: MountResourceStore {
    private let accessGroup: String?
    private let identity: ApplicationIdentity

    /// Nil unless this build publishes native writers that image writers must exclude.
    let location: NativeMachineWriteClaim.Location?
    private let items: MountKeychainItems
    private struct Held {
        let id: UUID
        let claim: NativeMachineWriteClaim?
        var mayRelease = false
        var mountedRoots: [ImageMountRoot]?
        var innerEjected = false
        var directFileVolume = false
        var bridgeUnmounted = false
    }
    private var held: [String: Held] = [:]

    public init(
        accessGroup: String?, identity: ApplicationIdentity = .current,
        excludesNativeWriters: Bool = false
    ) {
        self.accessGroup = accessGroup
        self.identity = identity
        location = Self.machineLocation(excludingNativeWriters: excludesNativeWriters)
        items = .system
    }

    /// The machine-wide reservation of this policy; `location` replaces /Users/Shared for
    /// validation.
    static func machineLocation(
        excludingNativeWriters: Bool, at location: NativeMachineWriteClaim.Location = .shared
    ) -> NativeMachineWriteClaim.Location? {
        excludingNativeWriters ? location : nil
    }

    init(
        accessGroup: String, identity: ApplicationIdentity, items: MountKeychainItems,
        location: NativeMachineWriteClaim.Location?
    ) {
        self.accessGroup = accessGroup
        self.identity = identity
        self.items = items
        self.location = location
    }

    public static func sharedForCurrentBundle(excludesNativeWriters: Bool = false)
        -> KeychainMountResourceStore
    {
        KeychainMountResourceStore(
            accessGroup: Bundle.main.object(forInfoDictionaryKey: "ISCSISharedKeychainAccessGroup")
                as? String, excludesNativeWriters: excludesNativeWriters)
    }

    public func save(_ descriptor: ConnectionDescriptor) throws -> ConnectionResourceReference {
        let reference = try ConnectionResourceReference(descriptor: descriptor)
        let metadata = try query(reference)
        let data = try Self.encode(descriptor)
        if !descriptor.readOnly {
            if let owner = held[reference.account] {
                let record = try stored(reference)
                guard !owner.mayRelease, record.id == owner.id, record.descriptor == descriptor
                else { throw POSIXError(.ESTALE) }
                try owner.claim?.verify()
                return reference
            }
            let id = UUID()
            let offer = try offerQuery(reference, id: id)
            let claim = try location.map { try NativeMachineWriteClaim.reserveImageWriter(at: $0) }
            // No consumer knows this UUID until immutable metadata has been inserted. A duplicate
            // metadata item belongs to another publication, and can never renew a consumed offer.
            var available = offer
            available[kSecAttrComment as String] = "available"
            do { try items.add(available, Data()) } catch {
                try claim?.release()
                throw error
            }
            var tagged = metadata
            tagged[kSecAttrGeneric as String] = Data(id.uuidString.utf8)
            do { try items.add(tagged, Self.envelope(data, id: id)) } catch {
                if try items.take(offer) { try claim?.release() }
                throw error
            }
            held[reference.account] = Held(id: id, claim: claim)
        } else {
            do { try items.add(metadata, data) } catch let error as NSError
                where error.domain == NSOSStatusErrorDomain
                && error.code == Int(errSecDuplicateItem)
            {
                let record = try stored(reference)
                guard record.id == nil, record.descriptor == descriptor else {
                    throw ProtocolError.malformed("mount resource binding")
                }
            }
        }
        return reference
    }

    private static func envelope(_ data: Data, id: UUID) -> Data {
        Data(("KurazunaWrite/2\n" + id.uuidString + "\n").utf8) + data
    }

    private func stored(_ reference: ConnectionResourceReference) throws
        -> (descriptor: ConnectionDescriptor, id: UUID?)
    {
        let data = try items.read(query(reference))
        // An earlier development build used the first envelope. Its consumed rows remain readable
        // for recovery. They do not carry the new "available" gate for write admission.
        let prefixes = ["KurazunaWrite/2\n", "KurazunaWrite/1\n"].map { Data($0.utf8) }
        guard let prefix = prefixes.first(where: { data.starts(with: $0) }) else {
            return (try Self.decode(data, reference: reference), nil)
        }
        let header = prefix.count + 37
        guard data.count > header, data.count <= 4096 + header,
            data[header - 1] == 10,
            let value = String(data: data[prefix.count..<(header - 1)], encoding: .utf8),
            let id = UUID(uuidString: value), value == id.uuidString
        else { throw ProtocolError.malformed("mount write offer") }
        let descriptor = try Self.decode(Data(data.dropFirst(header)), reference: reference)
        guard !descriptor.readOnly else { throw ProtocolError.malformed("read-only write offer") }
        return (descriptor, id)
    }

    public func resolve(_ reference: ConnectionResourceReference) throws -> ConnectionDescriptor {
        try stored(reference).descriptor
    }

    /// Read the descriptor and grant generation together, before the controller opens a session.
    public func resolveMount(_ reference: ConnectionResourceReference, readOnly: Bool) throws
        -> (ConnectionDescriptor, MountImageWriteOffer?)
    {
        let record = try stored(reference)
        guard !readOnly && !record.descriptor.readOnly else {
            return (record.descriptor, nil)
        }
        guard let id = record.id else { throw POSIXError(.EACCES) }
        return (
            record.descriptor,
            MountImageWriteOffer(
                id: id,
                take: { try await self.consume(reference, id: id) },
                refuse: { reason in try await self.refuse(reference, id: id, reason: reason) },
                recordDrain: { try await self.recordDrain(reference, id: id) })
        )
    }

    private func consume(_ reference: ConnectionResourceReference, id: UUID) throws {
        var available = try offerQuery(reference, id: id)
        available[kSecAttrComment as String] = "available"
        guard try items.take(available) else { throw POSIXError(.EBUSY) }
    }

    private func refuse(
        _ reference: ConnectionResourceReference, id: UUID, reason: MountWriteRefusal
    ) throws {
        var available = try offerQuery(reference, id: id)
        available[kSecAttrComment as String] = "available"
        try items.update(
            available,
            [
                kSecAttrComment as String: "refused",
                kSecValueData as String: Data(reason.rawValue.utf8),
            ])
    }

    func refusal(for descriptor: ConnectionDescriptor, generation: UUID) -> MountWriteRefusal? {
        guard let reference = try? ConnectionResourceReference(descriptor: descriptor),
            held[reference.account]?.id == generation,
            var refused = try? offerQuery(reference, id: generation)
        else { return nil }
        refused[kSecAttrComment as String] = "refused"
        guard let data = try? items.read(refused) else { return nil }
        // A reason from another build that this one doesn't know still means read-only.
        return String(data: data, encoding: .utf8).flatMap(MountWriteRefusal.init(rawValue:))
            ?? .geometry
    }

    private func offerQuery(_ reference: ConnectionResourceReference, id: UUID) throws
        -> [String: Any]
    {
        var item = try query(reference)
        item[kSecAttrService as String] = identity.bundleIdentifier + ".mount-write-offer"
        item[kSecAttrAccount as String] = reference.account + "/" + id.uuidString
        return item
    }

    private func metadataQuery(_ reference: ConnectionResourceReference, id: UUID) throws
        -> [String: Any]
    {
        var item = try query(reference)
        item[kSecAttrGeneric as String] = Data(id.uuidString.utf8)
        return item
    }

    private func recordDrain(_ reference: ConnectionResourceReference, id: UUID) throws {
        // Update the exact publication in place. A late callback after withdrawal can
        // neither recreate a receipt nor complete a subsequent reuse of this reference.
        try items.update(metadataQuery(reference, id: id), [kSecAttrComment as String: "drained"])
    }

    /// The write offer this process published for the descriptor, which names its refusal.
    func writeGeneration(for descriptor: ConnectionDescriptor) -> UUID? {
        guard let reference = try? ConnectionResourceReference(descriptor: descriptor) else {
            return nil
        }
        return held[reference.account]?.id
    }

    struct Ejection: Sendable {
        let account: String
        let id: UUID
    }

    /// Only a machine reservation needs proof of ejection; without one, ejection is ordinary.
    func ejection(for descriptor: ConnectionDescriptor) -> Ejection? {
        guard let reference = try? ConnectionResourceReference(descriptor: descriptor),
            let owner = held[reference.account], owner.claim != nil
        else { return nil }
        return Ejection(account: reference.account, id: owner.id)
    }

    func recordMountedRoots(_ roots: [ImageMountRoot], for ejection: Ejection) {
        guard held[ejection.account]?.id == ejection.id,
            held[ejection.account]?.mountedRoots == nil, !roots.isEmpty
        else { return }
        held[ejection.account]?.mountedRoots = roots
    }

    func mountedRoots(for ejection: Ejection) -> [ImageMountRoot]? {
        guard let owner = held[ejection.account], owner.id == ejection.id else { return nil }
        return owner.mountedRoots
    }

    func didEjectImage(_ ejection: Ejection) {
        guard held[ejection.account]?.id == ejection.id else { return }
        held[ejection.account]?.innerEjected = true
    }

    #if KURAZUNA_EXFAT_FILE_TEST || KURAZUNA_HFS_FILE_TEST
        func recordDirectFileVolume(for ejection: Ejection) throws {
            guard held[ejection.account]?.id == ejection.id,
                held[ejection.account]?.mountedRoots == nil
            else { throw POSIXError(.ESTALE) }
            held[ejection.account]?.directFileVolume = true
        }
    #endif

    func didUnmountBridge(_ ejection: Ejection) {
        guard held[ejection.account]?.id == ejection.id else { return }
        held[ejection.account]?.bridgeUnmounted = true
    }

    public func remove(_ reference: ConnectionResourceReference) throws {
        let metadata = try query(reference)
        let record: (descriptor: ConnectionDescriptor, id: UUID?)
        do { record = try stored(reference) } catch let error as NSError
            where error.domain == NSOSStatusErrorDomain && error.code == Int(errSecItemNotFound)
        {
            if let owner = held[reference.account] {
                guard owner.mayRelease || owner.claim == nil else {
                    throw NativeWriteAdmissionError.imageWriterReserved
                }
                try owner.claim?.release()
                held.removeValue(forKey: reference.account)
            }
            return
        }
        var exact = metadata
        if let id = record.id {
            exact[kSecAttrGeneric as String] = Data(id.uuidString.utf8)
            let offer = try offerQuery(reference, id: id)
            if var owner = held[reference.account] {
                guard owner.id == id else { throw POSIXError(.ESTALE) }
                guard let claim = owner.claim else {
                    // No machine reservation: the caller's absence checks suffice. Withdraw an
                    // unused offer first, so that a late load can never take it.
                    _ = try items.take(offer)
                    _ = try items.take(exact)
                    held.removeValue(forKey: reference.account)
                    return
                }
                if !owner.mayRelease {
                    owner.mayRelease = try items.take(offer)
                    held[reference.account] = owner
                }
                if !owner.mayRelease && (owner.innerEjected || owner.directFileVolume)
                    && owner.bridgeUnmounted
                {
                    var drained = exact
                    drained[kSecAttrComment as String] = "drained"
                    let expected = try Self.envelope(Self.encode(record.descriptor), id: id)
                    guard try items.read(drained) == expected else {
                        throw POSIXError(.EIO)
                    }
                    // All three completions belong to this grant. Preserve that fact if
                    // unlink fails, so a metadata cleanup retry can finish the same work.
                    owner.mayRelease = true
                    held[reference.account] = owner
                }
                guard owner.mayRelease else { throw NativeWriteAdmissionError.imageWriterReserved }
                _ = try items.take(exact)
                try claim.release()
                held.removeValue(forKey: reference.account)
                return
            }
            // After a host restart, or for a record an earlier build left, revoke an unused
            // offer. A store that excludes native writers never adopts another machine slot.
            _ = try items.take(offer)
            guard location == nil else { throw NativeWriteAdmissionError.imageWriterReserved }
        }
        _ = try items.take(exact)
    }

    static func encode(_ descriptor: ConnectionDescriptor) throws -> Data {
        let data = Data(try descriptor.resourceURL.absoluteString.utf8)
        guard data.count <= 4096 else { throw ProtocolError.limitExceeded("mount resource data") }
        // Only metadata that the extension can fully decode may be published.
        _ = try decode(data, reference: ConnectionResourceReference(descriptor: descriptor))
        return data
    }

    static func decode(_ data: Data, reference: ConnectionResourceReference) throws
        -> ConnectionDescriptor
    {
        guard data.count <= 4096, let value = String(data: data, encoding: .utf8),
            let url = URL(string: value), url.absoluteString == value
        else { throw ProtocolError.malformed("mount resource data") }
        let descriptor = try ConnectionDescriptor(resourceURL: url)
        try reference.validate(descriptor)
        return descriptor
    }

    private func query(_ reference: ConnectionResourceReference) throws -> [String: Any] {
        try Self.query(reference, accessGroup: accessGroup, identity: identity)
    }

    static func query(
        _ reference: ConnectionResourceReference, accessGroup: String?,
        identity: ApplicationIdentity
    ) throws -> [String: Any] {
        guard let accessGroup, identity.permitsKeychainGroup(accessGroup) else {
            throw error(errSecMissingEntitlement)
        }
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: identity.bundleIdentifier + ".mount-resource",
            kSecAttrAccount as String: reference.account,
            kSecAttrAccessGroup as String: accessGroup,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
        ]
    }

    fileprivate static func error(_ status: OSStatus) -> NSError {
        NSError(domain: NSOSStatusErrorDomain, code: Int(status))
    }
}

/// Synchronous calls execute on the store actor. The keychain decides between different
/// processes; actor isolation alone only serializes one instance.
struct MountKeychainItems: Sendable {
    let add: @Sendable ([String: Any], Data) throws -> Void
    let read: @Sendable ([String: Any]) throws -> Data
    let update: @Sendable ([String: Any], [String: Any]) throws -> Void
    let take: @Sendable ([String: Any]) throws -> Bool

    static let system = Self(
        add: { query, data in
            var item = query
            item[kSecValueData as String] = data
            item[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            let status = SecItemAdd(item as CFDictionary, nil)
            guard status == errSecSuccess else { throw KeychainMountResourceStore.error(status) }
        },
        read: { query in
            var lookup = query
            lookup[kSecReturnData as String] = true
            lookup[kSecMatchLimit as String] = kSecMatchLimitOne
            var result: CFTypeRef?
            let status = SecItemCopyMatching(lookup as CFDictionary, &result)
            guard status == errSecSuccess else { throw KeychainMountResourceStore.error(status) }
            guard let data = result as? Data else {
                throw ProtocolError.malformed("mount resource data")
            }
            return data
        },
        update: { query, changes in
            let status = SecItemUpdate(query as CFDictionary, changes as CFDictionary)
            guard status == errSecSuccess else { throw KeychainMountResourceStore.error(status) }
        },
        take: { query in
            let status = SecItemDelete(query as CFDictionary)
            if status == errSecItemNotFound { return false }
            guard status == errSecSuccess else { throw KeychainMountResourceStore.error(status) }
            return true
        })
}

/// Stored by raw value; existing values keep their meaning.
public enum MountWriteRefusal: String, Sendable, CaseIterable {
    case geometry, damagedMap
    /// True 4Kn media carrying Mac OS Extended, or contents `DiskContentPolicy` doesn't admit.
    case hfsPlus, unsupportedContent
    public var error: AttachmentError {
        switch self {
        case .geometry: .readOnlyGeometryRequired
        case .damagedMap: .damagedPartitionMap
        case .hfsPlus: .readOnlyHFSPlusRequired
        case .unsupportedContent: .readOnlyContentRequired
        }
    }
}

/// The acknowledgment callback becomes available only to the opener that took this offer.
public struct MountImageWriteOffer: Sendable {
    public let id: UUID
    let take: @Sendable () async throws -> Void
    public let refuse: @Sendable (MountWriteRefusal) async throws -> Void
    let recordDrain: @Sendable () async throws -> Void
    public func accept() async throws -> @Sendable () async throws -> Void {
        try await take()
        return recordDrain
    }
}
