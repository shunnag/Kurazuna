import AppKit

@MainActor final class AppDelegate: NSObject, NSApplicationDelegate {
    #if KURAZUNA_UPDATES
        weak var updates: SoftwareUpdates?
    #endif
    // A hidden launch has no SwiftUI window. Both launch paths share the same model and journal.
    lazy var applicationModel = AppModel()

    #if DEBUG
        var requestsMountCycle: Bool {
            Bundle.main.bundleIdentifier == "dev.soba.iscsi.kurazuna.development"
                && CommandLine.arguments.dropFirst().first.map {
                    MountCycleValidation.options.contains($0)
                } == true
        }

        func applicationDidFinishLaunching(_ notification: Notification) {
            guard requestsMountCycle else { return }
            let model = applicationModel
            self.model = model
            Task {
                await model.load()
                await model.refreshConnectionHealth()
                await runMountCycle(using: model)
            }
        }

        private func runMountCycle(using model: AppModel) async {
            let arguments = Array(CommandLine.arguments.dropFirst())
            var result: [String: Any] = ["success": false]
            do {
                let cycle = try MountCycleValidation(arguments: arguments)
                result["runID"] = cycle.runID.uuidString
                if cycle.operation == MountCycleValidation.option {
                    result["file"] = cycle.filename
                }
                if let volume = try await cycle.run(using: model) {
                    result["mountPoint"] = volume.path
                    result["volumeUUID"] = cycle.volumeID.uuidString
                    if let peer = cycle.peer {
                        let peerURL = try await cycle.connectPeer(peer, using: model)
                        result["peerMountPoint"] = peerURL.path
                        result["peerVolumeUUID"] = peer.volumeID.uuidString
                    }
                    #if KURAZUNA_SCOPE_CLIENT
                        if cycle.connectFixture, let disk = model.attached.first {
                            result["scopeTrial"] = try await ScopeMountClient.measure(
                                volume: volume, disk: disk)
                        }
                    #endif
                } else if cycle.replaceFixture {
                    result["reopenedReplacement"] = true
                } else {
                    result["bytes"] = cycle.payload.count
                }
                result["success"] = true
            } catch {
                result["error"] = error.localizedDescription
                result["appIssue"] = model.issue?.title
                result["extensionState"] = String(describing: model.extensionState)
                result["recoveryComplete"] = model.recoveryComplete
            }
            result["attached"] = model.attached.count
            if let data = try? JSONSerialization.data(
                withJSONObject: result, options: [.sortedKeys])
            {
                FileHandle.standardOutput.write(
                    Data("KURAZUNA_MOUNT_CYCLE ".utf8) + data + Data([10]))
            }
            if model.attached.isEmpty && model.recoveryComplete && !model.busy {
                NSApp.terminate(nil)
            }
        }
    #endif
    weak var model: AppModel?
    var showMainWindow: (@MainActor () -> Void)?

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        guard let model else { return false }
        return !model.busy && !model.connectionStatusNeedsAttention && model.attached.isEmpty
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        guard let model else { return .terminateNow }
        if model.busy {
            let alert = NSAlert()
            alert.messageText = String(localized: "An Operation Is in Progress")
            alert.informativeText = String(
                localized:
                    "Wait for the current operation to finish before quitting \(AppName.inSentence)."
            )
            alert.addButton(withTitle: String(localized: "OK"))
            _ = runSafeQuitAlert(alert)
            return .terminateCancel
        }
        #if KURAZUNA_UPDATES
            // A prepared Sparkle update may install on ordinary quit. Keep the app alive
            // if the inventory is uncertain, including a bridge the app cannot eject.
            if updates?.updatePrepared == true, model.softwareUpdateNeedsDiskCheck {
                let alert = NSAlert()
                alert.messageText = String(localized: "Check Connected Disks Before Updating")
                alert.informativeText = String(
                    localized:
                        "Check the disks in Disk Utility, then choose Check Connections in Kurazuna."
                )
                alert.addButton(withTitle: String(localized: "OK"))
                _ = runSafeQuitAlert(alert)
                return .terminateCancel
            }
        #endif
        if model.connectionStatusNeedsAttention,
            !model.attached.contains(where: \.ownsNativePublication)
        {
            let warning = model.quitWarning
            let alert = NSAlert()
            alert.messageText = warning.title
            alert.informativeText = warning.message
            alert.addButton(withTitle: String(localized: "Cancel"))
            alert.addButton(withTitle: String(localized: "Quit"))
            return runSafeQuitAlert(alert) == .alertSecondButtonReturn
                ? .terminateNow : .terminateCancel
        }
        guard !model.attached.isEmpty else { return .terminateNow }
        let alert = NSAlert()
        alert.messageText = String(localized: "Eject all disks and quit \(AppName.inSentence)?")
        alert.informativeText = String(
            localized: "Connected disks must be ejected before quitting.")
        // Ejecting is the requested action and the Return default; Cancel keeps Escape.
        alert.addButton(withTitle: String(localized: "Eject and Quit"))
        alert.addButton(withTitle: String(localized: "Cancel"))
        guard runQuitAlert(alert, cancel: alert.buttons[1]) == .alertFirstButtonReturn else {
            return .terminateCancel
        }
        Task {
            let ejected = await model.ejectAll()
            sender.reply(toApplicationShouldTerminate: ejected)
            if !ejected {
                showMainWindow?()
                sender.activate()
            }
        }
        return .terminateLater
    }

    /// The first button is the safe Return default.
    private func runSafeQuitAlert(_ alert: NSAlert) -> NSApplication.ModalResponse {
        let cancel = alert.buttons[0]
        cancel.keyEquivalent = "\r"
        return runQuitAlert(alert, cancel: cancel)
    }

    private func runQuitAlert(_ alert: NSAlert, cancel: NSButton) -> NSApplication.ModalResponse {
        if cancel !== alert.buttons[0] { cancel.keyEquivalent = "\u{1b}" }
        // A button has one key equivalent. Keep Escape and Command–Period on Cancel,
        // scoped to this app-modal alert and removed when its modal loop ends.
        let monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { event in
            let handled = MainActor.assumeIsolated {
                let modifiers = event.modifierFlags.intersection([
                    .command, .option, .control, .shift,
                ])
                let cancelKey =
                    (event.keyCode == 53 && modifiers.isEmpty)
                    || (event.charactersIgnoringModifiers == "." && modifiers == .command)
                guard cancelKey, event.window === alert.window, NSApp.modalWindow === alert.window
                else { return false }
                cancel.performClick(nil)
                return true
            }
            return handled ? nil : event
        }
        defer { if let monitor { NSEvent.removeMonitor(monitor) } }
        return alert.runModal()
    }
}
