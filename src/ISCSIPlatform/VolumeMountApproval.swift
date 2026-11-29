import DiskArbitration
import Foundation
import IOKit

/// What Disk Arbitration was asked to mount on an image's whole disks while the product
/// mounted its volumes.
struct VolumeMountApprovals: Sendable, Equatable {
    /// EFI system partitions whose mounts were refused.
    var refused: Set<String> = []
    /// Every other volume whose mount was asked for.
    var approved: Set<String> = []

    /// `diskutil mountDisk` reports a failure when a partition's mount was refused. That
    /// alone is not a problem to report, as long as every other volume Disk Arbitration was
    /// asked to mount is mounted and at least one volume besides the refused partitions is:
    /// a refusal never accounts for a disk that shows no volume at all. Any other failure is
    /// reported as before.
    func issue(_ failure: VolumeMountIssue?, mounted sources: Set<String>) -> VolumeMountIssue? {
        guard let failure else { return nil }
        guard !refused.isEmpty, approved.isSubset(of: sources),
            !sources.subtracting(refused).isEmpty
        else { return failure }
        return nil
    }
}

/// Registered while the product mounts an image's volumes.
protocol VolumeMountApproval: Sendable {
    /// Ends the registration and reports what was asked.
    func finish() -> VolumeMountApprovals
}

/// Lets every mount through: an image without partitions of its own to refuse.
struct NoVolumeMountApproval: VolumeMountApproval {
    func finish() -> VolumeMountApprovals { VolumeMountApprovals() }
}

/// The product never mounts an EFI system partition, on any sector size: `diskutil
/// mountDisk` mounts every mountable partition of the whole disk, including the EFI system
/// partition macOS creates on larger disks, read-write, and the FAT file system there is
/// written while mounted. While this lives, Disk Arbitration's mount approval refuses that
/// partition's mount on the image's whole disks (Disk Arbitration asks for each partition of
/// a whole-disk mount separately, so the others still mount), and records what else it was
/// asked to mount. It matches the whole disk's IORegistry entry and the partition type, never
/// a BSD number or volume name alone. A mount the user asks for later is not refused.
final class EFIMountRefusal: VolumeMountApproval, @unchecked Sendable {
    private final class State: @unchecked Sendable {
        let wholeDisks: Set<UInt64>
        private let lock = NSLock()
        private var approvals = VolumeMountApprovals()
        private var open = true

        init(_ wholeDisks: Set<UInt64>) { self.wholeDisks = wholeDisks }

        func record(_ device: String, refused: Bool) {
            lock.withLock {
                guard open else { return }
                if refused {
                    approvals.refused.insert(device)
                } else {
                    approvals.approved.insert(device)
                }
            }
        }

        func close() -> VolumeMountApprovals {
            lock.withLock {
                open = false
                return approvals
            }
        }
    }

    private let session: DASession
    private let queue = DispatchQueue(label: "dev.soba.iscsi.efi-mount-refusal")
    private let state: Unmanaged<State>
    private let finished = NSLock()
    private var result: VolumeMountApprovals?

    /// - Parameters:
    ///   - devices: The image's whole disks: first its own, such as /dev/disk8, which must
    ///     resolve, then its synthesized APFS containers, which only add to what is recorded.
    init(wholeDisks devices: [String]) throws {
        guard let session = DASessionCreate(kCFAllocatorDefault) else { throw POSIXError(.ENOMEM) }
        var identifiers = Set<UInt64>()
        var units: [UInt32] = []
        for (index, device) in devices.enumerated() {
            guard let (unit, identifier) = Self.wholeDisk(device, in: session) else {
                if index == 0 { throw AttachmentError.imageIdentityChanged }
                continue
            }
            identifiers.insert(identifier)
            units.append(unit)
        }
        guard !units.isEmpty else { throw AttachmentError.imageIdentityChanged }
        self.session = session
        state = Unmanaged.passRetained(State(identifiers))
        for unit in units {
            DARegisterDiskMountApprovalCallback(
                session, [kDADiskDescriptionMediaBSDUnitKey: NSNumber(value: unit)] as CFDictionary,
                Self.approve, state.toOpaque())
        }
        DASessionSetDispatchQueue(session, queue)
    }

    func finish() -> VolumeMountApprovals {
        finished.withLock {
            if let result { return result }
            DAUnregisterCallback(
                session, unsafeBitCast(Self.approve, to: UnsafeMutableRawPointer.self),
                state.toOpaque())
            DASessionSetDispatchQueue(session, nil)
            queue.sync {}
            let approvals = state.takeUnretainedValue().close()
            state.release()
            result = approvals
            return approvals
        }
    }

    deinit { _ = finish() }

    /// The BSD unit of a whole disk's device, such as 8 for /dev/disk8; nil for anything else.
    static func wholeDiskUnit(_ device: String) -> UInt32? {
        let name = String(device.dropFirst("/dev/".count))
        guard device.hasPrefix("/dev/disk"), BlockMountIdentity.isValidBSDName(name) else {
            return nil
        }
        return UInt32(name.dropFirst("disk".count))
    }

    private static func wholeDisk(_ device: String, in session: DASession) -> (UInt32, UInt64)? {
        guard let unit = wholeDiskUnit(device),
            let disk = DADiskCreateFromBSDName(
                kCFAllocatorDefault, session, String(device.dropFirst("/dev/".count)))
        else { return nil }
        let media = DADiskCopyIOMedia(disk)
        guard media != 0 else { return nil }
        defer { IOObjectRelease(media) }
        var identifier: UInt64 = 0
        guard IORegistryEntryGetRegistryEntryID(media, &identifier) == KERN_SUCCESS else {
            return nil
        }
        return (unit, identifier)
    }

    /// Whether to refuse a mount: nil for a disk that isn't one of the image's.
    static func refuses(content: String?, wholeDisk: UInt64, of wholeDisks: Set<UInt64>) -> Bool? {
        guard wholeDisks.contains(wholeDisk) else { return nil }
        return DiskAttachment.isEFIPartition(content)
    }

    private static let approve: DADiskMountApprovalCallback = { disk, context in
        guard let context, let name = DADiskGetBSDName(disk),
            let whole = DADiskCopyWholeDisk(disk)
        else { return nil }
        let state = Unmanaged<State>.fromOpaque(context).takeUnretainedValue()
        let media = DADiskCopyIOMedia(whole)
        guard media != 0 else { return nil }
        defer { IOObjectRelease(media) }
        var identifier: UInt64 = 0
        guard IORegistryEntryGetRegistryEntryID(media, &identifier) == KERN_SUCCESS else {
            return nil
        }
        let description = DADiskCopyDescription(disk) as? [CFString: Any]
        guard
            let refused = refuses(
                content: description?[kDADiskDescriptionMediaContentKey] as? String,
                wholeDisk: identifier, of: state.wholeDisks)
        else { return nil }
        state.record("/dev/" + String(cString: name), refused: refused)
        guard refused else { return nil }
        return Unmanaged.passRetained(
            DADissenterCreate(
                kCFAllocatorDefault, DAReturn(truncatingIfNeeded: kDAReturnNotPermitted), nil))
    }
}
