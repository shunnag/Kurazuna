import Foundation
import ISCSICore

/// One holder-only SCSI reservation on the original mount nexus. The disk gate
/// serializes this object's use. Nothing in the local intent authorizes reacquisition.
final class MountWriteReservation: Sendable {
    let session: ISCSISession
    let ticket: StorageInspectionTicket
    let store: any OwnedReservationIntentStore
    let held: OwnedReservationIntent

    private init(
        session: ISCSISession, ticket: StorageInspectionTicket,
        store: any OwnedReservationIntentStore, held: OwnedReservationIntent
    ) {
        self.session = session
        self.ticket = ticket
        self.store = store
        self.held = held
    }

    static func acquire(
        on session: ISCSISession, lun: LogicalUnit, capacity: DiskCapacity, mountID: UUID,
        store: any OwnedReservationIntentStore
    ) async throws -> MountWriteReservation {
        let ticket = try await session.beginMountReservation(lun: lun)
        let initial = try await DiskProbe.storageBody(session: session, ticket: ticket)
        guard initial.capacity == capacity, initial.keys.keys.isEmpty,
            initial.reservation.holder == nil,
            initial.capabilities.supportedTypes?.contains(.writeExclusive) == true
        else { throw ProtocolError.unsupported("unoccupied 4Kn write reservation") }
        let page = try await session.executeForStorageInspection(
            .deviceIdentification(), ticket: ticket)
        let port = try relativePort(in: page.data)
        let nexus = ticket.initial
        let binding = try OwnedReservationBinding(
            sessionID: nexus.instanceID, initiatorName: nexus.initiatorName,
            targetName: nexus.targetName, isid: nexus.initiatorSessionID,
            tsih: nexus.targetSessionHandle, portalGroup: nexus.targetPortalGroupTag,
            relativeTargetPort: port, lun: lun, logicalUnitNames: initial.identity.canonicalBytes,
            blockCount: capacity.blockCount, blockSize: capacity.blockSize, mountID: mountID)
        var intent = try OwnedReservationIntent(
            key: UInt64.random(in: 1...UInt64.max), binding: binding)
        try store.insert(intent)
        try await control(.register, key: 0, next: intent.key, session: session, ticket: ticket)
        try await verify(.registered, intent: intent, session: session, ticket: ticket)
        try advance(&intent, to: .registered, store: store)
        try advance(&intent, to: .reserving, store: store)
        try await control(.reserve, key: intent.key, session: session, ticket: ticket)
        try await verify(.reserved, intent: intent, session: session, ticket: ticket)
        try advance(&intent, to: .reserved, store: store)
        return MountWriteReservation(session: session, ticket: ticket, store: store, held: intent)
    }

    private static func advance(
        _ intent: inout OwnedReservationIntent, to phase: OwnedReservationIntent.Phase,
        store: any OwnedReservationIntentStore
    ) throws {
        let next = try intent.advancing(to: phase)
        try store.advance(intent, to: next)
        intent = next
    }

    // Page 83h, target-port-associated relative target port designator. The portal
    // group from iSCSI Login is a different identifier.
    static func relativePort(in data: Data) throws -> UInt16 {
        let bytes = Array(data)
        guard bytes.count >= 4, bytes[1] == 0x83 else { throw ProtocolError.invalidState }
        let end = 4 + Int(bytes.uint16(at: 2))
        guard end <= bytes.count else { throw ProtocolError.invalidState }
        var ports = Set<UInt16>()
        var i = 4
        while i < end {
            guard i + 4 <= end else { throw ProtocolError.invalidState }
            let size = Int(bytes[i + 3])
            guard i + 4 + size <= end else { throw ProtocolError.invalidState }
            if bytes[i + 1] & 0x3f == 0x14 && bytes[i] & 15 == 1 {
                guard size == 4, bytes.uint16(at: i + 4) == 0 else {
                    throw ProtocolError.invalidState
                }
                ports.insert(bytes.uint16(at: i + 6))
            }
            i += 4 + size
        }
        guard ports.count == 1, let port = ports.first, port != 0 else {
            throw ProtocolError.unsupported("relative SCSI target port")
        }
        return port
    }

    private enum State { case registered, reserved, absent }

    private static func verify(
        _ state: State, intent: OwnedReservationIntent,
        session: ISCSISession, ticket: StorageInspectionTicket
    ) async throws {
        let query = try SCSICommand.persistentReservation(.fullStatus)
        let result = try await session.executeForStorageInspection(query, ticket: ticket)
        let status = try SCSIReservationFullStatus(data: result.data)
        let own = status.registrations.filter { $0.key == intent.key }
        if state == .absent {
            guard own.isEmpty else { throw ProtocolError.invalidState }
            return
        }
        guard own.count == 1, let registration = own.first, !registration.allTargetPorts,
            registration.relativeTargetPort == intent.binding.relativeTargetPort,
            registration.isHolder == (state == .reserved),
            registration.type == (state == .reserved ? .writeExclusive : nil)
        else { throw POSIXError(.ESTALE) }
        let port = try ISCSIReservationPort(data: registration.transportID)
        guard port.initiatorName == intent.binding.initiatorName,
            port.isid == intent.binding.isid
        else { throw POSIXError(.ESTALE) }
    }

    private static func control(
        _ action: SCSIReservationAction, key: UInt64, next: UInt64 = 0,
        session: ISCSISession, ticket: StorageInspectionTicket
    ) async throws {
        let op = try SCSIReservationControl(action: action, key: key, newKey: next)
        let r = try await session.executeMountCommand(
            op.command, output: op.parameters, ticket: ticket)
        guard r.residualCount == 0 && r.data.isEmpty else { throw ProtocolError.invalidState }
    }

    func execute(_ command: SCSICommand, output: Data) async throws -> SCSIResult {
        if command.direction != .read {
            try await Self.verify(.reserved, intent: held, session: session, ticket: ticket)
        }
        return try await session.executeMountCommand(command, output: output, ticket: ticket)
    }

    func releaseAfterSynchronization() async throws {
        var intent = held
        try await Self.verify(.reserved, intent: intent, session: session, ticket: ticket)
        try Self.advance(&intent, to: .releasing, store: store)
        try await Self.control(.release, key: intent.key, session: session, ticket: ticket)
        try await Self.verify(.registered, intent: intent, session: session, ticket: ticket)
        try Self.advance(&intent, to: .unregistering, store: store)
        try await Self.control(.register, key: intent.key, session: session, ticket: ticket)
        try await Self.verify(.absent, intent: intent, session: session, ticket: ticket)
        try Self.advance(&intent, to: .released, store: store)
    }
}
