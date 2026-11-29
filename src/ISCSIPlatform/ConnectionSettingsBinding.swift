import CryptoKit
import Foundation
import ISCSICore

extension ServerProfile {
    /// Use the selected portal and its credential reference for both disk presentations.
    public func connectionDescriptor(
        initiator: InitiatorIdentity, address: TargetAddress, targetName: String,
        lun: LogicalUnit, readOnly: Bool, authentication: CHAPIdentity?, bindSettings: Bool
    ) throws -> ConnectionDescriptor {
        try ConnectionDescriptor(
            profileID: id, portal: address.portal, initiatorName: initiator.name,
            targetName: targetName, lun: lun, readOnly: readOnly,
            chapUsername: authentication?.username,
            isid: initiator.isid(targetName: targetName, lun: lun),
            credentialID: authentication?.credentialID,
            targetCHAPUsername: authentication?.targetUsername,
            portalGroupTag: address.portalGroupTag,
            settingsBinding: bindSettings ? try connectionSettingsBinding : nil)
    }

    /// Binds a mount to the exact configured endpoint and credential references that
    /// authorized it. Copied credentials for a selected endpoint keep this original binding.
    public var connectionSettingsBinding: Data {
        get throws {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys]
            return Data(SHA256.hash(data: Data([1]) + (try encoder.encode(self))))
        }
    }
}
