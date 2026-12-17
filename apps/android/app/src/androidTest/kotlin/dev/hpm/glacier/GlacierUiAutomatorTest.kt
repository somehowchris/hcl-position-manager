package dev.hpm.glacier

import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * UIAutomator end-to-end verification proving `testTagsAsResourceId = true` exposes
 * canonical `hpm.<surface>.<element>` IDs in Android `AccessibilityNodeInfo` XML consumed
 * by `tools/native-harness` (`AndroidEmulatorDriver`, `SPEC-18`).
 */
@RunWith(AndroidJUnit4::class)
class GlacierUiAutomatorTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    @Test
    fun uiautomatorResolvesCanonicalResourceIdsAndReadOnlyDemoAndHazardLocks() {
        val device = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation())
        val timeoutMs = 5_000L

        val demoBtn = device.wait(Until.findObject(By.res("hpm.onboarding.demo-btn")), timeoutMs)
        demoBtn?.click()

        val heading = device.wait(Until.findObject(By.res("hpm.review.verdict-heading")), timeoutMs)
        assertNotNull("Expected hpm.review.verdict-heading in uiautomator XML tree", heading)

        val pin = device.wait(Until.findObject(By.res("hpm.shell.snapshot-pin")), timeoutMs)
        assertNotNull("Expected hpm.shell.snapshot-pin in uiautomator XML tree", pin)

        val handoffBtn = device.wait(Until.findObject(By.res("hpm.review.handoff-wallet-btn")), timeoutMs)
        assertNotNull("Expected hpm.review.handoff-wallet-btn in uiautomator XML tree", handoffBtn)
        assertFalse("Signing CTA MUST stay locked in Read-Only Demo (P0-01)", handoffBtn.isEnabled)

        val inspectHazard = device.wait(Until.findObject(By.res("hpm.review.inspect-hazard-btn")), timeoutMs)
        assertNotNull("Expected hpm.review.inspect-hazard-btn", inspectHazard)
        inspectHazard.click()

        val hazardSlab = device.wait(Until.findObject(By.res("hpm.review.hazard-slab")), timeoutMs)
        assertNotNull("Expected 4-sided Garnet hpm.review.hazard-slab after clicking inspect", hazardSlab)

        val handoffAfter = device.findObject(By.res("hpm.review.handoff-wallet-btn"))
        assertNotNull(handoffAfter)
        assertFalse("Signing CTA MUST be disabled while HazardSlab is active", handoffAfter.isEnabled)
    }
}
