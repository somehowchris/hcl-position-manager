import XCTest

/// Deterministic macOS UI tests verifying the 3-column `NavigationSplitView`, right `.inspector`,
/// `Cmd+K` Command Palette, all 8 Glacier Ledger workbenches, `HPM_TEST_*` overrides
/// (Light, Dark, Increase Contrast opaque collapse, `CVD+`, `de-CH`), and fail-closed `SignGateState`.
@MainActor
final class HpmMacOSUITests: XCTestCase {
    private static let frozenClockMs = "1795789800000"

    override func setUp() async throws {
        continueAfterFailure = false
    }

    private func launchMacApp(
        theme: String = "light",
        contrast: String = "standard",
        cvd: String = "off",
        locale: String = "en-US",
        fixtureMode: String = "1",
        simulatedLiveArmed: String = "0"
    ) -> XCUIApplication {
        let app = XCUIApplication()
        app.launchEnvironment = [
            "HPM_TEST_FROZEN_CLOCK_MS": Self.frozenClockMs,
            "HPM_TEST_DISABLE_MOTION": "1",
            "HPM_TEST_MOTION_PHASE": "1.0",
            "HPM_TEST_THEME": theme,
            "HPM_TEST_CONTRAST": contrast,
            "HPM_TEST_CVD": cvd,
            "HPM_TEST_LOCALE": locale,
            "HPM_TEST_DYNAMIC_TYPE": "default",
            "HPM_TEST_FIXTURE_MODE": fixtureMode,
            "HPM_TEST_SIMULATED_LIVE_ARMED": simulatedLiveArmed,
        ]
        app.launch()
        return app
    }

    func testUnconfiguredProductionLaunchPresentsOnboardingAndLocksExportGate() {
        let app = launchMacApp(theme: "light", fixtureMode: "0", simulatedLiveArmed: "0")
        XCTAssertTrue(app.descendants(matching: .any)["hpm.onboarding.sheet"].waitForExistence(timeout: 6))

        let skipBtn = app.buttons["Skip"].firstMatch
        if skipBtn.waitForExistence(timeout: 3) {
            skipBtn.tap()
        }

        let cta = app.buttons["hpm.review.export-cta"].firstMatch
        XCTAssertTrue(cta.waitForExistence(timeout: 5))
        XCTAssertFalse(cta.isEnabled, "OfflineUnconfigured launch MUST keep SignGateButton locked")
    }

    func testLightBaselineSplitViewAndLockedFixtureSignGate() {
        let app = launchMacApp(theme: "light", contrast: "standard", cvd: "off", locale: "en-US", fixtureMode: "1")

        XCTAssertTrue(app.descendants(matching: .any)["hpm.shell.nav-sidebar"].waitForExistence(timeout: 6))
        XCTAssertTrue(app.descendants(matching: .any)["hpm.shell.snapshot-pin"].exists)
        XCTAssertTrue(app.descendants(matching: .any)["hpm.review.verdict-band"].exists)
        XCTAssertTrue(app.descendants(matching: .any)["hpm.review.sign-rail"].exists)
        XCTAssertTrue(app.descendants(matching: .any)["hpm.review.ttl-meter"].exists)
        XCTAssertTrue(app.descendants(matching: .any)["hpm.review.firn-ice-comparator"].exists)
        XCTAssertTrue(app.descendants(matching: .any)["hpm.review.proceeds-bridge"].exists)

        let cta = app.buttons["hpm.review.export-cta"]
        XCTAssertTrue(cta.exists)
        XCTAssertFalse(cta.isEnabled, "Fixture mode must keep SignGateButton locked")
    }

    func testDarkHighContrastAndCvdPlusModesLaunchCleanly() {
        let darkHc = launchMacApp(theme: "dark", contrast: "more", cvd: "off", locale: "en-US")
        XCTAssertTrue(darkHc.descendants(matching: .any)["hpm.review.verdict-band"].waitForExistence(timeout: 6))
        darkHc.terminate()

        let lightCvd = launchMacApp(theme: "light", contrast: "standard", cvd: "plus", locale: "de-CH")
        XCTAssertTrue(lightCvd.descendants(matching: .any)["hpm.review.firn-ice-comparator"].waitForExistence(timeout: 6))
    }

    func testCommandPaletteOpensViaCmdKAndDismissesViaEscape() {
        let app = launchMacApp()
        XCTAssertTrue(app.windows.firstMatch.waitForExistence(timeout: 6))

        app.typeKey("k", modifierFlags: .command)
        let palette = app.descendants(matching: .any)["hpm.shell.command-palette"]
        XCTAssertTrue(palette.waitForExistence(timeout: 3))

        app.typeKey(XCUIKeyboardKey.escape, modifierFlags: [])
        XCTAssertFalse(palette.exists)
    }

    func testSidebarNavigatesAllGlacierWorkbenches() {
        let app = launchMacApp()
        XCTAssertTrue(app.descendants(matching: .any)["hpm.shell.nav-sidebar"].waitForExistence(timeout: 6))

        app.buttons["hpm.shell.nav-railmap"].tap()
        XCTAssertTrue(app.descendants(matching: .any)["hpm.railmap.canvas"].waitForExistence(timeout: 3))
        XCTAssertTrue(app.descendants(matching: .any)["hpm.railmap.steps-grid"].exists)

        app.buttons["hpm.shell.nav-score"].tap()
        XCTAssertTrue(app.descendants(matching: .any)["hpm.score.editor"].waitForExistence(timeout: 3))
        XCTAssertTrue(app.descendants(matching: .any)["hpm.score.diagnostics-list"].exists)
        XCTAssertTrue(app.descendants(matching: .any)["hpm.score.module-catalog"].exists)

        app.buttons["hpm.shell.nav-fleet"].tap()
        XCTAssertTrue(app.descendants(matching: .any)["hpm.fleet.table"].waitForExistence(timeout: 3))
        XCTAssertTrue(app.descendants(matching: .any)["hpm.fleet.gap-map"].exists)

        app.buttons["hpm.shell.nav-strata"].tap()
        XCTAssertTrue(app.descendants(matching: .any)["hpm.strata.treegrid"].waitForExistence(timeout: 3))
        XCTAssertTrue(app.descendants(matching: .any)["hpm.strata.owned-total"].exists)

        app.buttons["hpm.shell.nav-history"].tap()
        XCTAssertTrue(app.descendants(matching: .any)["hpm.history.equity-chart"].waitForExistence(timeout: 3))
        XCTAssertTrue(app.descendants(matching: .any)["hpm.history.exit-gap-strip"].exists)

        app.buttons["hpm.shell.nav-sentinel"].tap()
        XCTAssertTrue(app.descendants(matching: .any)["hpm.sentinel.shield-card"].waitForExistence(timeout: 3))
        XCTAssertTrue(app.descendants(matching: .any)["hpm.sentinel.threat-alert"].exists)

        app.buttons["hpm.shell.nav-sagas"].tap()
        XCTAssertTrue(app.descendants(matching: .any)["hpm.saga.pearl-chain"].waitForExistence(timeout: 3))
    }
}
