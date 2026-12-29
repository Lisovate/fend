import XCTest
@testable import FendCLI

final class InstallIntentTests: XCTestCase {

    func testDetectKeepsFlagValuesOutOfPackages() {
        let intent = InstallIntent.detect([
            "npm", "install", "--workspace", "packages/app", "--save-dev", "left-pad",
        ])

        XCTAssertEqual(intent?.extraFlags, ["--workspace", "packages/app", "--save-dev"])
        XCTAssertEqual(intent?.packagesGiven, ["left-pad"])
    }

    func testDetectOnlyGivesValuesToOptionsThatTakeThem() {
        // --install-links and options npm doesn't know are booleans.
        let intent = InstallIntent.detect([
            "npm", "install", "--loglevel", "verbose", "--install-links", "a", "--unknown", "b",
            "--save", "false", "--tag=next", "c", "--", "-d",
        ])

        XCTAssertEqual(intent?.extraFlags, [
            "--loglevel", "verbose", "--install-links", "--unknown", "--save", "false", "--tag=next",
        ])
        XCTAssertEqual(intent?.packagesGiven, ["a", "b", "c", "-d"])
    }

    func testDetectIgnoresNonInstallCommands() {
        XCTAssertNil(InstallIntent.detect([]))
        XCTAssertNil(InstallIntent.detect(["npm", "test"]))
        XCTAssertNil(InstallIntent.detect(["npm"]))
        XCTAssertNil(InstallIntent.detect(["node", "install"]))
        XCTAssertNil(InstallIntent.detect(["yarn", "test"]))
        XCTAssertNil(InstallIntent.detect(["yarn", "--version"]))
    }

    func testDetectRecognizesNpmAliases() {
        let aliases = [
            "i", "in", "add", "ci", "ic", "clean-install", "install-test", "it", "install-ci-test",
            "cit", "update", "up", "u",
        ]
        for alias in aliases {
            XCTAssertEqual(InstallIntent.detect(["npm", alias])?.supportsAudit, true, alias)
        }
    }

    func testDetectRecognizesBareYarn() {
        for command in [["yarn"], ["yarn", "--frozen-lockfile"]] {
            // Not auditable, so the user gets a warning.
            XCTAssertEqual(InstallIntent.detect(command)?.supportsAudit, false, "\(command)")
        }
    }

    func testOnlyNpmSupportsAudit() {
        XCTAssertEqual(InstallIntent.detect(["npm", "ci"])?.supportsAudit, true)
        XCTAssertEqual(InstallIntent.detect(["pnpm", "add", "left-pad"])?.supportsAudit, false)
    }

    // MARK: - Commands

    func testFetchCommandPassesArgumentsWithoutAShell() {
        let intent = InstallIntent(
            packageManager: "npm",
            subcommand: "install",
            arguments: ["@scope/pkg;touch /tmp/pwn", "--registry", "https://registry.npmjs.org/?q=a b"]
        )

        XCTAssertEqual(intent.fetchCommand, [
            "npm", "install", "--ignore-scripts=true",
            "@scope/pkg;touch /tmp/pwn",
            "--registry", "https://registry.npmjs.org/?q=a b",
        ])
    }

    func testFetchCommandKeepsArgumentOrder() throws {
        // Moving "verbose" away from its option would make npm use the next
        // argument, which could be our --ignore-scripts, as the log level.
        let arguments = ["--loglevel", "verbose", "left-pad", "--unknown", "value", "-D", "--", "-x"]
        let intent = try XCTUnwrap(InstallIntent.detect(["npm", "install"] + arguments))

        XCTAssertEqual(intent.fetchCommand, ["npm", "install", "--ignore-scripts=true"] + arguments)
    }

    func testFetchCommandOverridesEveryIgnoreScriptsSetting() throws {
        let settings = [
            ["--ignore-scripts=false"], ["--ignore-scripts", "false"], ["--no-ignore-scripts"],
            ["--ignore-scr=false"], ["-ignore-scripts=false"], ["--NO-ignore-scripts"],
        ]
        for setting in settings {
            // After an option that takes a value, where it is easily missed.
            let intent = try XCTUnwrap(InstallIntent.detect(["npm", "install", "--tag"] + setting + ["a"]))
            XCTAssertEqual(intent.fetchCommand, [
                "npm", "install", "--ignore-scripts=true", "--tag", "--ignore-scripts=true", "a",
            ], "\(setting)")
            XCTAssertTrue(intent.wantsScripts, "\(setting)")
        }
    }

    func testFixCommandKeepsFlagsButNotSaveFlags() throws {
        let intent = try XCTUnwrap(InstallIntent.detect([
            "npm", "install", "--save-dev", "--workspace", "packages/app", "--ignore-scripts=false", "vite",
        ]))
        var plan = FixPlan()
        plan.safeDirect = [FixItem(
            package: LockedPackage(name: "left-pad", version: "1.0.0"),
            targetVersion: "1.0.5",
            advisoryIds: ["GHSA-test"],
            worstSeverity: "high",
            kind: .direct
        )]

        XCTAssertEqual(intent.fixCommand(for: plan), [
            "npm", "install", "--ignore-scripts=true", "left-pad@1.0.5", "--workspace", "packages/app",
        ])
    }

    func testRebuildCommandCoversWholeTree() throws {
        let intent = try XCTUnwrap(InstallIntent.detect(["npm", "install", "left-pad"]))
        XCTAssertEqual(intent.rebuildCommand, ["npm", "rebuild"])
    }

    func testInstallTestFetchesWithoutRunningTests() throws {
        let install = try XCTUnwrap(InstallIntent.detect(["npm", "it", "left-pad", "-w", "app"]))
        XCTAssertEqual(install.fetchCommand, ["npm", "install", "--ignore-scripts=true", "left-pad", "-w", "app"])
        XCTAssertEqual(install.testCommand, ["npm", "test", "-w", "app"])

        let ci = try XCTUnwrap(InstallIntent.detect(["npm", "cit"]))
        XCTAssertEqual(ci.fetchCommand, ["npm", "ci", "--ignore-scripts=true"])
        XCTAssertEqual(ci.testCommand, ["npm", "test"])

        XCTAssertNil(try XCTUnwrap(InstallIntent.detect(["npm", "ci"])).testCommand)
    }

    // MARK: - Flags that change the audited flow

    func testWantsScripts() {
        XCTAssertEqual(InstallIntent.detect(["npm", "ci"])?.wantsScripts, true)
        let optOuts = [
            ["--ignore-scripts"], ["--ignore-scripts=true"], ["--ignore-scripts", "true"],
            ["--ignore-scripts=false", "--ignore-scripts"], // the last one counts
            ["--dry-run"], ["--package-lock-only"],
        ]
        for flags in optOuts {
            XCTAssertEqual(InstallIntent.detect(["npm", "install"] + flags)?.wantsScripts, false, "\(flags)")
        }
    }

    func testTargetsOtherDirectory() {
        XCTAssertEqual(InstallIntent.detect(["npm", "install", "left-pad"])?.targetsOtherDirectory, false)
        let elsewhere = [
            ["--prefix", "/tmp/x"], ["--prefix=/tmp/x"], ["-C", "/tmp/x"], ["-g"], ["--global"], ["--location=global"],
        ]
        for flags in elsewhere {
            XCTAssertEqual(
                InstallIntent.detect(["npm", "install"] + flags)?.targetsOtherDirectory, true, "\(flags)"
            )
        }
    }
}
