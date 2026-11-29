import Foundation
import ISCSICore
import Security
import Testing

@testable import ISCSIPlatform

private func storedMountDescriptor() throws -> ConnectionDescriptor {
    try ConnectionDescriptor(
        profileID: UUID(), portal: Portal("example.invalid"),
        initiatorName: "iqn.2026-10.test:initiator", targetName: "iqn.2026-10.test:disk",
        lun: LogicalUnit(0), readOnly: false, isid: [0x80, 1, 2, 3, 4, 5], mountID: UUID())
}

@Test func storedMountMetadataRejectsMissingCorruptedAndSubstitutedConnections() throws {
    let descriptor = try storedMountDescriptor()
    let reference = try ConnectionResourceReference(descriptor: descriptor)
    let data = try KeychainMountResourceStore.encode(descriptor)
    #expect(try KeychainMountResourceStore.decode(data, reference: reference) == descriptor)
    let other = try descriptor.assigningMountID(UUID())
    for corrupt in [
        Data(), Data([0xFF]), Data(repeating: 65, count: 4097),
        Data(reference.url.absoluteString.utf8), try KeychainMountResourceStore.encode(other),
    ] {
        #expect(throws: ProtocolError.self) {
            try KeychainMountResourceStore.decode(corrupt, reference: reference)
        }
    }
}

@Test(arguments: ApplicationIdentity.allCases)
func mountMetadataHasAnEditionSpecificServiceAndValidatedSharedGroup(
    _ identity: ApplicationIdentity
) throws {
    let reference = try ConnectionResourceReference(descriptor: storedMountDescriptor())
    let group = "FQTM2788K5." + identity.keychainGroupSuffix
    let query = try KeychainMountResourceStore.query(
        reference, accessGroup: group, identity: identity)
    #expect(
        query[kSecAttrService as String] as? String == identity.bundleIdentifier + ".mount-resource"
    )
    #expect(query[kSecAttrService as String] as? String != identity.credentialService)
    #expect(query[kSecAttrAccessGroup as String] as? String == group)
    #expect(query[kSecUseDataProtectionKeychain as String] as? Bool == true)
    #expect(query[kSecAttrSynchronizable as String] as? Bool == false)
    for invalid in [nil, "", "FQTM2788K5.other.shared", "invalid." + identity.keychainGroupSuffix] {
        #expect(throws: NSError.self) {
            try KeychainMountResourceStore.query(
                reference, accessGroup: invalid, identity: identity)
        }
    }
}

@Test func missingMountMetadataEntitlementFailsBeforeAnyMountCanStart() async throws {
    let store = KeychainMountResourceStore(accessGroup: nil)
    let descriptor = try storedMountDescriptor()
    let reference = try ConnectionResourceReference(descriptor: descriptor)
    for operation in 0..<3 {
        do {
            switch operation {
            case 0: _ = try await store.save(descriptor)
            case 1: _ = try await store.resolve(reference)
            default: try await store.remove(reference)
            }
            Issue.record("Missing access group must reject before SecItem operations")
        } catch let error as NSError {
            #expect(error.domain == NSOSStatusErrorDomain)
            #expect(error.code == Int(errSecMissingEntitlement))
        }
    }
    #expect(try await store.descriptor(for: descriptor.resourceURL) == descriptor)
}

final class TestMountItems: @unchecked Sendable {
    private let lock = NSLock()
    private var rows: [String: (tag: Data?, data: Data, comment: String?)] = [:]
    var count: Int { lock.withLock { rows.count } }

    private func key(_ query: [String: Any]) throws -> String {
        guard let service = query[kSecAttrService as String] as? String,
            let account = query[kSecAttrAccount as String] as? String
        else { throw POSIXError(.EINVAL) }
        return service + ":" + account
    }

    var operations: MountKeychainItems {
        MountKeychainItems(
            add: { [self] query, data in
                let key = try key(query)
                try lock.withLock {
                    guard rows[key] == nil else {
                        throw NSError(domain: NSOSStatusErrorDomain, code: Int(errSecDuplicateItem))
                    }
                    rows[key] = (
                        query[kSecAttrGeneric as String] as? Data, data,
                        query[kSecAttrComment as String] as? String
                    )
                }
            },
            read: { [self] query in
                let key = try key(query)
                return try lock.withLock {
                    guard let row = rows[key],
                        query[kSecAttrGeneric as String].map({ ($0 as? Data) == row.tag }) ?? true,
                        query[kSecAttrComment as String].map({ ($0 as? String) == row.comment })
                            ?? true
                    else {
                        throw NSError(domain: NSOSStatusErrorDomain, code: Int(errSecItemNotFound))
                    }
                    return row.data
                }
            },
            update: { [self] query, changes in
                let key = try key(query)
                try lock.withLock {
                    guard let row = rows[key], row.tag == query[kSecAttrGeneric as String] as? Data,
                        query[kSecAttrComment as String].map({ ($0 as? String) == row.comment })
                            ?? true
                    else {
                        throw NSError(domain: NSOSStatusErrorDomain, code: Int(errSecItemNotFound))
                    }
                    rows[key]?.comment = changes[kSecAttrComment as String] as? String
                    if let data = changes[kSecValueData as String] as? Data {
                        rows[key]?.data = data
                    }
                }
            },
            take: { [self] query in
                let key = try key(query)
                return lock.withLock {
                    if let tag = query[kSecAttrGeneric as String] as? Data, rows[key]?.0 != tag {
                        return false
                    }
                    if let comment = query[kSecAttrComment as String] as? String,
                        rows[key]?.comment != comment
                    {
                        return false
                    }
                    return rows.removeValue(forKey: key) != nil
                }
            })
    }
}

/// `excludingNativeWriters` selects the store of a build with the native SCSI route, which
/// reserves the validation directory for each writer. Without it, the directory stays unused.
private func withMountWriterStores(
    excludingNativeWriters fenced: Bool = true,
    _ operation: (
        KeychainMountResourceStore, KeychainMountResourceStore,
        NativeMachineWriteClaim.Location
    ) async throws -> Void
) async throws {
    let url = FileManager.default.temporaryDirectory.appending(path: UUID().uuidString)
    try FileManager.default.createDirectory(
        at: url, withIntermediateDirectories: false,
        attributes: [.posixPermissions: 0o700])
    defer { try? FileManager.default.removeItem(at: url) }
    let location = NativeMachineWriteClaim.Location.validationDirectory(url)
    let items = TestMountItems().operations
    func store() -> KeychainMountResourceStore {
        .init(
            accessGroup: "FQTM2788K5." + ApplicationIdentity.development.keychainGroupSuffix,
            identity: .development, items: items, location: fenced ? location : nil)
    }
    try await operation(store(), store(), location)
    if !fenced { #expect(try FileManager.default.contentsOfDirectory(atPath: url.path).isEmpty) }
}

@Test(arguments: [true, false])
func aDelayedFSKitLoadCannotTakeAWithdrawnOrReissuedWriteOffer(nativeRoute: Bool) async throws {
    try await withMountWriterStores(excludingNativeWriters: nativeRoute) {
        host, producer, location in
        let disk = try storedMountDescriptor()
        let reference = try await host.save(disk)
        let first = try #require(try await producer.resolveMount(reference, readOnly: false).1)
        #expect(try NativeMachineWriteClaim.imageWriterPending(at: location) == nativeRoute)
        try await host.remove(reference)
        #expect(try !NativeMachineWriteClaim.imageWriterPending(at: location))
        _ = try await host.save(disk)
        await #expect(throws: POSIXError(.EBUSY)) { _ = try await first.accept() }
        let other = try #require(try await producer.resolveMount(reference, readOnly: false).1)
        _ = try await other.accept()
        _ = try await host.save(disk)
        await #expect(throws: POSIXError(.EBUSY)) {
            let replay = try #require(try await producer.resolveMount(reference, readOnly: false).1)
            _ = try await replay.accept()
        }
        if nativeRoute {
            await #expect(throws: NativeWriteAdmissionError.imageWriterReserved) {
                try await host.remove(reference)
            }
            #expect(try await producer.resolve(reference) == disk)
            #expect(try NativeMachineWriteClaim.imageWriterPending(at: location))
        } else {
            // Without the native route, the caller's absence checks retire it, as in build 205.
            try await host.remove(reference)
            await #expect(throws: NSError.self) { try await producer.resolve(reference) }
        }
    }
}

@Test(arguments: 0..<8)
func withTheNativeRouteRetiringAConsumedMountNeedsBothEjectionsAndItsProducerReceipt(_ mask: Int)
    async throws
{
    try await withMountWriterStores { host, producer, location in
        let disk = try storedMountDescriptor()
        let reference = try await host.save(disk)
        let offer = try #require(try await producer.resolveMount(reference, readOnly: false).1)
        let receipt = try await offer.accept()
        let ejection = try #require(await host.ejection(for: disk))
        if mask & 1 != 0 { await host.didEjectImage(ejection) }
        if mask & 2 != 0 { await host.didUnmountBridge(ejection) }
        if mask & 4 != 0 { try await receipt() }
        if mask == 3 {
            await #expect(throws: NSError.self) { try await host.remove(reference) }
        } else if mask == 7 {
            try await host.remove(reference)
        } else {
            await #expect(throws: NativeWriteAdmissionError.imageWriterReserved) {
                try await host.remove(reference)
            }
            #expect(try await host.resolve(reference) == disk)
        }
        #expect(try NativeMachineWriteClaim.imageWriterPending(at: location) == (mask != 7))
        if mask == 3 {
            try await receipt()
            try await host.remove(reference)
            #expect(try !NativeMachineWriteClaim.imageWriterPending(at: location))
        }
    }
}

@Test(arguments: 0..<8)
func withoutTheNativeRouteAConsumedMountIsRetiredWhateverEjectionWasObserved(_ mask: Int)
    async throws
{
    try await withMountWriterStores(excludingNativeWriters: false) { host, producer, _ in
        let disk = try storedMountDescriptor()
        let reference = try await host.save(disk)
        let offer = try #require(try await producer.resolveMount(reference, readOnly: false).1)
        let receipt = try await offer.accept()
        // No proof of ejection is collected at all, so none can be missing.
        #expect(await host.ejection(for: disk) == nil)
        #expect(await host.writeGeneration(for: disk) == offer.id)
        if mask & 4 != 0 { try await receipt() }
        // A later process removes it just as well as the one that published it.
        let remover = mask & 1 != 0 ? host : producer
        try await remover.remove(reference)
        await #expect(throws: NSError.self) { try await host.resolve(reference) }
        if mask & 2 != 0 { try await host.remove(reference) }
        let next = try await host.save(disk.assigningMountID(UUID()))
        let reissued = try #require(try await producer.resolveMount(next, readOnly: false).1)
        _ = try await reissued.accept()
        try await host.remove(next)
    }
}

@Test(arguments: [true, false])
func refusingWriteGeometryLeavesOnlyAnUnusedOfferForTheHostToWithdraw(nativeRoute: Bool)
    async throws
{
    try await withMountWriterStores(excludingNativeWriters: nativeRoute) {
        host, producer, location in
        let disk = try storedMountDescriptor()
        let reference = try await host.save(disk)
        let offer = try #require(try await producer.resolveMount(reference, readOnly: false).1)
        try await offer.refuse(.geometry)
        #expect(await host.refusal(for: disk, generation: offer.id) == .geometry)
        await #expect(throws: POSIXError(.EBUSY)) { _ = try await offer.accept() }
        try await host.remove(reference)
        #expect(try !NativeMachineWriteClaim.imageWriterPending(at: location))
        _ = try await host.save(disk)
        let next = try #require(try await producer.resolveMount(reference, readOnly: false).1)
        _ = try await next.accept()
        await #expect(throws: NSError.self) { try await offer.refuse(.geometry) }
        await #expect(throws: NSError.self) { try await next.refuse(.damagedMap) }
        #expect(await host.refusal(for: disk, generation: next.id) == nil)
        if nativeRoute {
            await #expect(throws: NativeWriteAdmissionError.imageWriterReserved) {
                try await host.remove(reference)
            }
        } else {
            try await host.remove(reference)
        }
    }
}
