import Darwin
import Foundation
import OSLog

extension CachedMountTable {
    /// A path-based FSKit mount can keep an image partition in use even though
    /// it has no BSD device of its own. Inspect the kernel's cached names only.
    static func requireNoFileViews(on devices: [String], mounts: [Entry]) throws {
        let views = mounts.filter { $0.isFSKit && !$0.source.hasPrefix("/dev/") }
        guard !views.isEmpty else { return }
        let disks = Set(devices)
        let volumes = mounts.filter { entry in
            guard entry.source.hasPrefix("/dev/disk") else { return false }
            let name = String(entry.source.dropFirst(5))
            guard BlockMountIdentity.isValidBSDName(name) else { return false }
            let number = name.dropFirst(4).prefix(while: { $0.isNumber })
            return disks.contains("/dev/disk" + number)
        }
        guard !volumes.isEmpty else { return }

        let memberPaths = Set(volumes.map(\.path))
        let mountPaths = Set(mounts.map(\.path))
        for view in views {
            guard var path = fileResourcePath(view.source) else { continue }
            // An intervening mount can supply the file from a different disk.
            // At a stacked mount point we cannot establish which entry is active.
            while !path.isEmpty && path != "/" {
                if memberPaths.contains(path) {
                    Logger(subsystem: "dev.soba.iscsi", category: "DiskEjection")
                        .info(
                            "Ejection deferred because an FSKit file resource uses the selected disk"
                        )
                    throw POSIXError(.EBUSY)
                }
                if mountPaths.contains(path) { break }
                path = (path as NSString).deletingLastPathComponent
            }
        }
    }

    private static func fileResourcePath(_ source: String) -> String? {
        let path: String
        if source.hasPrefix("/") {
            path = source
        } else {
            guard let url = URLComponents(string: source), url.scheme?.lowercased() == "file",
                url.host?.isEmpty != false || url.host?.lowercased() == "localhost",
                url.path.hasPrefix("/")
            else { return nil }
            path = url.path
        }
        // Use URL syntax alone; resolving symlinks could block on a failed LUN.
        let normalized = URL(fileURLWithPath: path, isDirectory: false).standardized.path(
            percentEncoded: false)
        return normalized.count > 1 && normalized.hasSuffix("/")
            ? String(normalized.dropLast()) : normalized
    }
}
