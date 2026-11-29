import Foundation
import ISCSICore

/// The route used at publication time. A different route can name the same physical data.
public struct NativeWriteOrigin: Codable, Equatable, Sendable {
    public let portal: Portal
    public let targetName: String
    public let lun: LogicalUnit

    public init(portal: Portal, targetName: String, lun: LogicalUnit) throws {
        try LoginConfiguration.validateName(targetName)
        self.portal = portal
        self.targetName = targetName
        self.lun = lun
    }

    public init(from decoder: any Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        try self.init(
            portal: fields.decode(Portal.self, forKey: .portal),
            targetName: fields.decode(String.self, forKey: .targetName),
            lun: fields.decode(LogicalUnit.self, forKey: .lun))
    }
}

public enum NativeWriteAdmissionError: Error, Equatable, LocalizedError {
    case imageWriterReserved
    case imageWriterMounted
    case statusUnavailable
    case machineClaimUnavailable
    case outstandingPublication
    case activePublication(NativeWriteOrigin)
    case previousPublication(NativeWriteOrigin)

    public var guidance: String {
        switch self {
        case .imageWriterReserved:
            NativeWriteAdmissionError.outstandingPublication.guidance
        case .imageWriterMounted:
            String(
                localized:
                    "Eject writable disks in Kurazuna before connecting this disk for writing. You can connect read-only in the meantime."
            )
        case .statusUnavailable:
            String(localized: "You can connect read-only to view and copy files.")
        case .machineClaimUnavailable:
            String(
                localized:
                    "You can connect read-only to view and copy files. Ask your Mac administrator to check the Shared folder in /Users."
            )
        case .activePublication:
            String(
                localized:
                    "To use another disk for writing, eject this disk in Kurazuna and wait for ejection to finish. You can connect read-only in the meantime."
            )
        case .previousPublication:
            String(
                localized:
                    "Kurazuna couldn’t confirm that the connection ended cleanly. Before recovering files, ask the storage administrator to block new writes from all computers and confirm that the storage device has finished all earlier writes. You can connect read-only to inspect the disk."
            )
        case .outstandingPublication:
            String(
                localized:
                    "If the disk is still connected, eject it normally. After an interruption, ask the storage administrator to block new writes from all computers and confirm that the storage device has finished all earlier writes before recovering files. You can connect read-only to inspect the disk."
            )
        }
    }

    public var errorDescription: String? {
        switch self {
        case .imageWriterReserved:
            String(
                localized: "Kurazuna has an unfinished writable disk image connection on this Mac.")
        case .imageWriterMounted:
            String(localized: "A writable Kurazuna disk image is mounted on this Mac.")
        case .statusUnavailable:
            String(localized: "Kurazuna couldn’t read the last writable connection.")
        case .machineClaimUnavailable:
            String(localized: "Kurazuna couldn’t reserve write access on this Mac.")
        case .outstandingPublication:
            String(
                localized:
                    "An earlier writable disk is still in use or its last write could not be confirmed."
            )
        case .activePublication(let origin):
            String(
                localized:
                    "Kurazuna is using write access to LUN \(origin.lun.displayIdentifier) of \(origin.targetName) at \(origin.portal.description)."
            )
        case .previousPublication(let origin):
            String(
                localized:
                    "Earlier writable connection: LUN \(origin.lun.displayIdentifier) of \(origin.targetName) at \(origin.portal.description)."
            )
        }
    }
}
