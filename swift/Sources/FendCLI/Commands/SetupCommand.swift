import ArgumentParser
import Foundation
import FendCommon

struct Setup: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Install the guest runtime (~/.fend/runtime)",
        discussion: "Release builds of fend also do this before the first command that needs it."
    )

    @Flag(name: .long, help: "Reinstall the runtime even if it is up to date.")
    var force: Bool = false

    @Flag(name: .long,
          help: "Build the runtime instead of downloading it. Takes several minutes and needs Docker and a fend checkout.")
    var buildFromSource: Bool = false

    func run() throws {
        let paths = FendPaths()
        let installed = try installGuestRuntime(
            paths: paths, source: buildFromSource ? .fromSource : .prebuilt, force: force
        )
        if !installed {
            TerminalUI.success("guest runtime is up to date", detail: paths.runtimeDir.path)
        }
    }
}

/// Install the guest runtime unless it is ready, reporting progress. Returns
/// whether it was installed. Failures are reported before the exit code is thrown.
@discardableResult
func installGuestRuntime(
    paths: FendPaths,
    source: RuntimeSource = .prebuilt,
    force: Bool = false
) throws -> Bool {
    do {
        let installed = try RuntimeBootstrap.ensureRuntime(
            paths: paths, source: source, force: force, progress: reportBootstrapEvent
        )
        if installed {
            TerminalUI.success("guest runtime ready", detail: paths.runtimeDir.path)
        }
        return installed
    } catch {
        TerminalUI.error("guest runtime is not available", detail: TerminalUI.describe(error))
        throw ExitCode(1)
    }
}

private func reportBootstrapEvent(_ event: BootstrapEvent) {
    switch event {
    case .waitingForOtherInstall:
        TerminalUI.info("waiting for another fend to install the guest runtime")
    case .downloading(let url):
        TerminalUI.step("downloading guest runtime", detail: "\(url.absoluteString) (about 600 MB, once per version)")
    case .verifying:
        TerminalUI.step("verifying checksum")
    case .extracting:
        TerminalUI.step("extracting")
    case .buildingFromSource:
        TerminalUI.step("building guest runtime from source", detail: "takes several minutes")
    case .installing(let directory):
        TerminalUI.step("installing", detail: directory.path)
    }
}
