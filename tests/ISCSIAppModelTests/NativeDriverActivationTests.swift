import Foundation
import ISCSIPlatform
import SystemExtensions
import Testing

@testable import ISCSIAppModel

@MainActor
@Test func onlyConfirmed4KnDisksUseTheRunningNativeDriverFromAnEligibleCopy() {
    func eligible(
        _ blockSize: UInt32?, _ state: AppModel.ExtensionState,
        _ driver: NativeDriverActivation.Status? = .running
    ) -> Bool {
        AppModel.canUseNativeDriver(
            logicalBlockSize: blockSize, extensionState: state, driverStatus: driver)
    }
    #expect(eligible(4096, .ready))
    #expect(eligible(4096, .disabled))
    #expect(!eligible(512, .ready))
    #expect(!eligible(nil, .ready))
    #expect(!eligible(4096, .ready, nil))
    #expect(!eligible(4096, .ready, .missingConnectionPermission))
    #expect(!eligible(4096, .ready, .previousVersionRunning))
    #expect(!eligible(4096, .differentCopy))
    #expect(!eligible(4096, .readOnlyLocation))
}

@MainActor
@Test func activationNotFoundIsDiagnosedUsingFreshRegistrations() {
    typealias Driver = NativeDriverActivation
    func row(_ build: String, enabled: Bool = false, waiting: Bool = false) -> Driver.Registration {
        .init(build: build, enabled: enabled, awaitingApproval: waiting, uninstalling: false)
    }
    let failure = NSError(
        domain: OSSystemExtensionErrorDomain,
        code: OSSystemExtensionError.extensionNotFound.rawValue)
    func observe(_ rows: [Driver.Registration], after error: NSError? = failure) -> Driver.Status {
        Driver.observed(
            registrations: rows, build: "239", signature: .unconfirmed,
            activationNotFound: error.flatMap(Driver.extensionNotFoundMessage)
        ) { Issue.record("An unconfirmed driver must not be opened") }
    }
    let pair = [row("3"), row("4", enabled: true)]
    #expect(observe(pair) == .multipleEarlierVersions)
    #expect(observe(pair.reversed()) == .multipleEarlierVersions)
    #expect(observe(pair, after: nil) == .available)
    #expect(
        observe(pair, after: NSError(domain: NSPOSIXErrorDomain, code: failure.code)) == .available)
    #expect(observe(pair, after: NSError(domain: failure.domain, code: 2)) == .available)
    for rows in [
        [], [row("4", enabled: true)], [row("4"), row("4", enabled: true)],
        [row("3"), row("4")], [row("240"), row("4", enabled: true)],
        [row("3", enabled: true), row("4", enabled: true)],
        [row("3", enabled: true), row("4", waiting: true)],
    ] {
        #expect(observe(rows) == .failed(failure.localizedDescription))
    }
    #expect(observe(pair + [row("239", enabled: true)]) == .starting)
}

@MainActor
@Test func aDriverRegistrationIsReadyOnlyWhenTheBundledControllerIsRunning() {
    typealias Driver = NativeDriverActivation
    typealias Row = Driver.Registration
    let enabled = Row(build: "26", enabled: true, awaitingApproval: false, uninstalling: false)
    let retiring = Row(build: "25", enabled: true, awaitingApproval: false, uninstalling: true)
    let waiting = Row(build: "26", enabled: false, awaitingApproval: true, uninstalling: false)
    let old = Row(build: "25", enabled: true, awaitingApproval: false, uninstalling: false)
    let disabled = Row(build: "26", enabled: false, awaitingApproval: false, uninstalling: false)
    var opens = 0
    func check(_ rows: [Row], _ signature: NativeSCSIController.SignatureState) -> Driver.Status {
        Driver.observed(registrations: rows, build: "26", signature: signature) { opens += 1 }
    }
    #expect(check([], .unconfirmed) == .available)
    #expect(check([old, retiring], .different) == .available)
    #expect(check([disabled], .current) == .available)
    #expect(check([old, waiting], .different) == .needsApproval)
    #expect(check([retiring, enabled], .different) == .previousVersionRunning)
    #expect(check([enabled], .unconfirmed) == .starting)
    #expect(opens == 0)
    #expect(check([retiring, enabled], .current) == .running)
    #expect(opens == 1)
    for (error, expected): (NativeSCSIController.AccessError, Driver.Status) in [
        (.missingEntitlement, .missingConnectionPermission),
        (.driverNotCurrent, .starting),
        (.ioKit(-1), .connectionUnavailable),
    ] {
        #expect(
            Driver.observed(registrations: [enabled], build: "26", signature: .current) {
                throw error
            } == expected)
    }
}

@Test func unavailableNativeDriverDirectsRecoveryToTheDriverSettings() {
    let issue = AppIssue(NativeSCSIController.AccessError.driverNotCurrent)
    #expect(issue.title == "Check the 4Kn Disk Driver")
    #expect(
        issue.message
            == "Open Kurazuna Settings and check the 4Kn disk driver. When the driver is running, choose Check Connections from the Server menu."
    )
    #expect(issue.readOnlyConnectionRequest == nil)
}
