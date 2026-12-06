package dev.hpm.glacier

import androidx.compose.ui.test.assertHeightIsAtLeast
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Instrumented Jetpack Compose UI tests verifying canonical `hpm.<surface>.<element>` IDs,
 * `>= 48.dp` touch targets, fail-closed Garnet Hazard Slab lock, zero 6-hex input on Clean verdict,
 * wallet-visible verification card, and unified **4 primary destinations + Search** navigation.
 */
@RunWith(AndroidJUnit4::class)
class GlacierLedgerComposeUiTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    @Test
    fun reviewDeskShowsCleanVerdictAndLocksSigningWhenHazardActivated() {
        composeRule.onNodeWithTag("hpm.review.verdict-band").assertIsDisplayed()
        composeRule.onNodeWithTag("hpm.review.verdict-heading").assertIsDisplayed()
        composeRule.onNodeWithTag("hpm.review.provenance-strip").assertIsDisplayed()
        composeRule.onNodeWithTag("hpm.review.ttl-meter").assertIsDisplayed()
        composeRule.onNodeWithTag("hpm.review.digest-input").assertDoesNotExist()
        composeRule.onNodeWithTag("hpm.review.handoff-wallet-btn")
            .assertIsDisplayed()
            .assertIsEnabled()
            .assertHeightIsAtLeast(48.dp)

        // Trigger Garnet Hazard Slab (blocks_approval == true)
        composeRule.onNodeWithTag("hpm.review.inspect-hazard-btn")
            .assertHeightIsAtLeast(48.dp)
            .performClick()

        composeRule.onNodeWithTag("hpm.review.hazard-slab").assertIsDisplayed()
        composeRule.onNodeWithTag("hpm.review.handoff-wallet-btn").assertIsNotEnabled()
        composeRule.onNodeWithTag("hpm.review.export-cta").assertIsNotEnabled()
    }

    @Test
    fun signingHandoffSheetDisplaysWalletVisibleFieldsAndPlanId() {
        composeRule.onNodeWithTag("hpm.review.handoff-wallet-btn").performClick()
        composeRule.onNodeWithTag("hpm.signing.handoff-sheet").assertIsDisplayed()
        composeRule.onNodeWithTag("hpm.signing.wallet-preview").assertIsDisplayed()
        composeRule.onNodeWithTag("hpm.signing.digest-fingerprint").assertIsDisplayed()
        composeRule.onNodeWithTag("hpm.signing.digest-confirm-input").assertDoesNotExist()
        composeRule.onNodeWithTag("hpm.signing.launch-wallet-btn")
            .assertIsDisplayed()
            .assertHeightIsAtLeast(48.dp)
    }

    @Test
    fun fourPrimaryDestinationsAndSearchExposeCanonicalIds() {
        // 1. Positions -> Fleet / Strata / History
        composeRule.onNodeWithTag("hpm.shell.tab.positions").performClick()
        composeRule.onNodeWithTag("hpm.fleet.table").assertIsDisplayed()
        composeRule.onNodeWithTag("hpm.fleet.kpi-strip").assertIsDisplayed()

        composeRule.onNodeWithTag("hpm.shell.subtab.strata").performClick()
        composeRule.onNodeWithTag("hpm.strata.treegrid").assertIsDisplayed()

        composeRule.onNodeWithTag("hpm.shell.subtab.history").performClick()
        composeRule.onNodeWithTag("hpm.history.equity-chart").assertIsDisplayed()

        // 2. Score -> HCL / Rail Map
        composeRule.onNodeWithTag("hpm.shell.tab.score").performClick()
        composeRule.onNodeWithTag("hpm.score.editor").assertIsDisplayed()

        composeRule.onNodeWithTag("hpm.shell.subtab.railmap").performClick()
        composeRule.onNodeWithTag("hpm.railmap.canvas").assertIsDisplayed()

        // 3. Protection -> Sentinel / Sagas
        composeRule.onNodeWithTag("hpm.shell.tab.protection").performClick()
        composeRule.onNodeWithTag("hpm.sentinel.threat-alert").assertIsDisplayed()
        composeRule.onNodeWithTag("hpm.sentinel.shield-card").assertIsDisplayed()

        composeRule.onNodeWithTag("hpm.shell.subtab.saga").performClick()
        composeRule.onNodeWithTag("hpm.saga.pearl-chain").assertIsDisplayed()

        // 4. Global Search & Settings sheet (no buried More dumping ground)
        composeRule.onNodeWithTag("hpm.shell.tab.search").performClick()
        composeRule.onNodeWithTag("hpm.search.sheet").assertIsDisplayed()
    }
}
