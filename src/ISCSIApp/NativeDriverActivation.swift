import Foundation
import IOKit
import ISCSIPlatform
import Observation
import SystemExtensions

@MainActor @Observable
final class NativeDriverActivation: NSObject, @preconcurrency OSSystemExtensionRequestDelegate {
    enum Status: Equatable {
        case checking, available, activating, needsApproval, needsRestart, starting,
            previousVersionRunning, multipleEarlierVersions, running, missingConnectionPermission,
            connectionUnavailable
        case failed(String)
    }

    struct Registration {
        let build: String
        let enabled: Bool
        let awaitingApproval: Bool
        let uninstalling: Bool
    }

    private(set) var status = Status.checking
    var displayName: String { controller.displayName }
    private let controller: NativeSCSIController
    private var activation: OSSystemExtensionRequest?
    private var lookup: OSSystemExtensionRequest?
    private var activationNotFound: String?

    static func bundled(in app: Bundle = .main) -> NativeDriverActivation? {
        NativeSCSIController(bundledIn: app).map(NativeDriverActivation.init)
    }

    private init(controller: NativeSCSIController) {
        self.controller = controller
    }

    /// Registration can switch to the new build while an older driver still handles I/O.
    static func observed(
        registrations: [Registration], build: String,
        signature: NativeSCSIController.SignatureState,
        activationNotFound: String? = nil,
        checkConnection: () throws -> Void
    ) -> Status {
        let current = registrations.filter { $0.build == build && !$0.uninstalling }
        if current.contains(where: { $0.awaitingApproval }) { return .needsApproval }
        if current.contains(where: { $0.enabled }) {
            switch signature {
            case .different: return .previousVersionRunning
            case .unconfirmed: return .starting
            case .current:
                do {
                    try checkConnection()
                    return .running
                } catch NativeSCSIController.AccessError.missingEntitlement {
                    return .missingConnectionPermission
                } catch NativeSCSIController.AccessError.driverNotCurrent {
                    return .starting
                } catch {
                    return .connectionUnavailable
                }
            }
        }
        guard let activationNotFound else { return .available }
        if registrations.filter(\.enabled).count == 1,
            !registrations.contains(where: \.awaitingApproval),
            Set(registrations.map(\.build)).count > 1,
            registrations.allSatisfy({
                $0.build.compare(build, options: .numeric) == .orderedAscending
            })
        {
            return .multipleEarlierVersions
        }
        return .failed(activationNotFound)
    }

    static func extensionNotFoundMessage(_ error: NSError) -> String? {
        guard error.domain == OSSystemExtensionErrorDomain,
            error.code == OSSystemExtensionError.extensionNotFound.rawValue
        else { return nil }
        return error.localizedDescription
    }

    func refresh() {
        guard activation == nil, lookup == nil, status != .needsRestart else { return }
        let request = OSSystemExtensionRequest.propertiesRequest(
            forExtensionWithIdentifier: controller.identifier, queue: .main)
        lookup = request
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func activate() {
        guard activation == nil else { return }
        // An earlier asynchronous observation cannot supersede this explicit request.
        lookup = nil
        activationNotFound = nil
        let request = OSSystemExtensionRequest.activationRequest(
            forExtensionWithIdentifier: controller.identifier, queue: .main)
        activation = request
        status = .activating
        request.delegate = self
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func request(
        _ request: OSSystemExtensionRequest,
        foundProperties properties: [OSSystemExtensionProperties]
    ) {
        guard request === lookup else { return }
        lookup = nil
        let registrations = properties.filter { $0.bundleIdentifier == controller.identifier }.map {
            Registration(
                build: $0.bundleVersion, enabled: $0.isEnabled,
                awaitingApproval: $0.isAwaitingUserApproval, uninstalling: $0.isUninstalling)
        }
        status = Self.observed(
            registrations: registrations, build: controller.build,
            signature: controller.signatureState, activationNotFound: activationNotFound
        ) {
            let connection = try controller.openUserClient()
            IOServiceClose(connection)
        }
        if status != .multipleEarlierVersions { activationNotFound = nil }
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        if request === activation { status = .needsApproval }
    }

    func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension replacement: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        guard request === activation, existing.bundleIdentifier == controller.identifier,
            replacement.bundleIdentifier == controller.identifier,
            replacement.bundleVersion == controller.build,
            controller.build.compare(existing.bundleVersion, options: .numeric) != .orderedAscending
        else { return .cancel }
        return .replace
    }

    func request(
        _ request: OSSystemExtensionRequest,
        didFinishWithResult result: OSSystemExtensionRequest.Result
    ) {
        guard request === activation else { return }
        activation = nil
        switch result {
        case .completed:
            status = .starting
            refresh()
        case .willCompleteAfterReboot: status = .needsRestart
        @unknown default:
            status = .checking
            refresh()
        }
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        guard request === activation || request === lookup else { return }
        if request === activation {
            activation = nil
            status = .failed(error.localizedDescription)
            if let message = Self.extensionNotFoundMessage(error as NSError) {
                activationNotFound = message
                refresh()
            }
        } else {
            lookup = nil
            status = .failed(activationNotFound ?? error.localizedDescription)
            activationNotFound = nil
        }
    }
}
