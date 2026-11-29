import AppKit
import SwiftUI

#if KURAZUNA_NATIVE_SCSI
    import ISCSINativeSCSI
#endif

struct NativeDriverSettings: View {
    let driver: NativeDriverActivation

    #if KURAZUNA_NATIVE_SCSI
        @State private var publicationNotice: String?
    #endif

    var body: some View {
        Section("4Kn Disk Driver") {
            switch driver.status {
            case .available:
                Button("Enable Driver…") { driver.activate() }
            case .checking: Text("Checking driver status…")
            case .activating: Text("Enabling driver…")
            case .needsApproval:
                Text(
                    "In System Settings > General > Login Items & Extensions, click By Category, open Driver Extensions, then turn on \(driver.displayName)."
                )
                if let url = URL(
                    string: "x-apple.systempreferences:com.apple.LoginItems-Settings.extension")
                {
                    Link("Open System Settings", destination: url)
                }
            case .needsRestart: Text("Restart your Mac to finish enabling the driver.")
            case .starting: Text("Waiting for the enabled driver to start…")
            case .previousVersionRunning:
                Text(
                    "An earlier version of the driver is still running. If it stays active, eject your connected disks and restart your Mac."
                )
            case .multipleEarlierVersions:
                Text(
                    "macOS couldn’t enable the driver and still lists multiple earlier versions. Eject your connected disks, restart your Mac, then try enabling the driver again."
                )
                Button("Try Again") { driver.activate() }
            case .running: Text("Driver is running.")
            case .missingConnectionPermission:
                Text(
                    "The driver is running, but this copy of Kurazuna lacks permission to connect to it."
                )
            case .connectionUnavailable:
                Text("The driver is running, but Kurazuna couldn’t connect to it.")
                Button("Check Again") { driver.refresh() }
            case .failed(let message):
                Text(verbatim: message).textSelection(.enabled)
                Button("Try Again") { driver.activate() }
            }
            #if KURAZUNA_NATIVE_SCSI
                if let publicationNotice {
                    Text(verbatim: publicationNotice).textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
            #endif
        }
        .task {
            driver.refresh()
            while !Task.isCancelled {
                #if KURAZUNA_NATIVE_SCSI
                    let notice = await Task.detached(priority: .utility) { () -> String? in
                        do {
                            guard let pending = try NativeWritePublication.pending() else {
                                return nil
                            }
                            return pending.localizedDescription + "\n\n" + pending.guidance
                        } catch {
                            return String(
                                localized: "Kurazuna couldn’t read the last writable connection.")
                        }
                    }.value
                    guard !Task.isCancelled else { return }
                    if publicationNotice != notice { publicationNotice = notice }
                #endif
                do { try await Task.sleep(for: .seconds(2)) } catch { return }
                if [.starting, .needsApproval, .previousVersionRunning].contains(driver.status) {
                    driver.refresh()
                }
            }
        }
        .onReceive(
            NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)
        ) { _ in
            driver.refresh()
        }
    }
}
