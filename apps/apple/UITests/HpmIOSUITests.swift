import XCTest

/// Deterministic iOS & iPadOS UI tests targeting canonical `hpm.<surface>.<element>`
/// `accessibilityIdentifier`s with all 9 `HPM_TEST_*` launch environment variables (SPEC-16 §7).
@MainActor
final class HpmIOSUITests: XCTestCase {
    private static let frozenClockMs = "1795789800000"

    nonisolated override func setUpWithError() throws {
        MainActor.assumeIsolated {
            continueAfterFailure = false
        }
    }

    private func launchApp(
        theme: String = "light",
        contrast: String = "standard",
        cvd: String = "off",
        locale: String = "en-US",
        dynamicType: String = "default",
        fixtureMode: String = "1",
        motionPhase: String = "1.0"
    ) -> XCUIApplication {
        let app = XCUIApplication()
        app.launchEnvironment = [
            "HPM_TEST_FROZEN_CLOCK_MS": Self.frozenClockMs,
            "HPM_TEST_DISABLE_MOTION": "1",
            "HPM_TEST_MOTION_PHASE": motionPhase,
            "HPM_TEST_THEME": theme,
            "HPM_TEST_CONTRAST": contrast,
            "HPM_TEST_CVD": cvd,
            "HPM_TEST_LOCALE": locale,
            "HPM_TEST_DYNAMIC_TYPE": dynamicType,
            "HPM_TEST_FIXTURE_MODE": fixtureMode,
        ]
        app.launch()
        return app
    }

    func testLightBaselineReviewSurfaceAndLockedFixtureGate() {
        let app = launchApp(theme: "light", contrast: "standard", cvd: "off", locale: "en-US", fixtureMode: "1")

        XCTAssertTrue(app.descendants(matching: .any)["hpm.shell.snapshot-pin"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.descendants(matching: .any)["hpm.review.verdict-band"].exists)
        XCTAssertTrue(app.descendants(matching: .any)["hpm.review.ttl-meter"].exists)
        XCTAssertTrue(app.descendants(matching: .any)["hpm.review.firn-ice-comparator"].exists)

        // NAT-002: Fixture mode MUST keep the signing CTA permanently locked (disabled)!
        let exportCta = app.buttons["hpm.review.export-cta"]
        XCTAssertTrue(exportCta.waitForExistence(timeout: 5))
        XCTAssertFalse(exportCta.isEnabled, "SignGateState::LockedDemoMode must disable export CTA")
    }

    func testDarkIncreaseContrastOpaqueCollapseVariant() {
        let app = launchApp(theme: "dark", contrast: "more", cvd: "off", locale: "en-US", fixtureMode: "1")
        XCTAssertTrue(app.descendants(matching: .any)["hpm.review.verdict-band"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.descendants(matching: .any)["hpm.review.sign-rail"].exists)
    }

    func testLightCvdPlusVariantAndSwissLocale() {
        let app = launchApp(theme: "light", contrast: "standard", cvd: "plus", locale: "de-CH", fixtureMode: "1")
        XCTAssertTrue(app.descendants(matching: .any)["hpm.review.verdict-band"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.descendants(matching: .any)["hpm.review.firn-ice-comparator"].exists)
    }

    func testAccessibilityAX3DynamicTypeReflow() {
        let app = launchApp(theme: "light", contrast: "standard", cvd: "off", locale: "en-US", dynamicType: "AX3", fixtureMode: "1")
        XCTAssertTrue(app.descendants(matching: .any)["hpm.review.verdict-band"].waitForExistence(timeout: 5))
    }

    func testHazardSlabReplacesVerdictBandAndBlocksSigning() {
        let app = launchApp(theme: "light", fixtureMode: "0")
        let optionsMenu = app.buttons["Review options"]
        if optionsMenu.waitForExistence(timeout: 5) {
            optionsMenu.tap()
        }
        let hazardItem = app.buttons["Hazard"]
        XCTAssertTrue(hazardItem.waitForExistence(timeout: 5))
        hazardItem.tap()
        XCTAssertTrue(app.descendants(matching: .any)["hpm.review.hazard-slab"].waitForExistence(timeout: 3))
        XCTAssertFalse(app.buttons["hpm.review.export-cta"].isEnabled)
    }

    func testCompactTabNavigationCoversAllSurfaces() {
        let app = launchApp(theme: "light", fixtureMode: "1")
        let tabBar = app.tabBars.firstMatch
        guard tabBar.waitForExistence(timeout: 5) else {
            // Regular-width iPadOS uses NavigationSplitView sidebar (`hpm.shell.nav-sidebar`)
            XCTAssertTrue(app.descendants(matching: .any)["hpm.shell.nav-sidebar"].exists)
            return
        }

        tabBar.buttons["Positions"].tap()
        XCTAssertTrue(app.descendants(matching: .any)["hpm.fleet.kpi-strip"].waitForExistence(timeout: 3))

        tabBar.buttons["Score"].tap()
        XCTAssertTrue(app.descendants(matching: .any)["hpm.score.editor"].waitForExistence(timeout: 3))

        tabBar.buttons["Protection"].tap()
        XCTAssertTrue(app.descendants(matching: .any)["hpm.sentinel.shield-card"].waitForExistence(timeout: 3))
        XCTAssertTrue(app.descendants(matching: .any)["hpm.sentinel.threat-alert"].exists)

        let sagasSegment = app.buttons.matching(NSPredicate(format: "label BEGINSWITH 'Sagas'")).firstMatch
        if sagasSegment.waitForExistence(timeout: 2) {
            sagasSegment.tap()
            XCTAssertTrue(app.descendants(matching: .any)["hpm.saga.pearl-chain"].waitForExistence(timeout: 3))
        }
    }

    func testArmedSigningHandoffSheetExposesAntiPhishingDigest() {
        let app = launchApp(theme: "dark", fixtureMode: "0")
        let exportCta = app.buttons["hpm.review.export-cta"]
        XCTAssertTrue(exportCta.waitForExistence(timeout: 5))
        XCTAssertTrue(exportCta.isEnabled)
        exportCta.tap()

        XCTAssertTrue(app.descendants(matching: .any)["hpm.signing.handoff-sheet"].waitForExistence(timeout: 3))
        XCTAssertTrue(app.descendants(matching: .any)["hpm.signing.digest-fingerprint"].exists)
    }
}
