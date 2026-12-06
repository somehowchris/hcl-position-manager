package dev.hpm.glacier

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Density
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import dev.hpm.glacier.bridge.AppCommand
import dev.hpm.glacier.bridge.AppEffect
import dev.hpm.glacier.bridge.AppRoute
import dev.hpm.glacier.bridge.AtomicFileSigningIntentStore
import dev.hpm.glacier.bridge.ContrastPreference
import dev.hpm.glacier.bridge.CvdPreference
import dev.hpm.glacier.bridge.HpmCoreRepository
import dev.hpm.glacier.bridge.PrivacyMode
import dev.hpm.glacier.bridge.TestHarnessConfig
import dev.hpm.glacier.bridge.ThemePreference
import dev.hpm.glacier.design.GlacierAppearanceMode
import dev.hpm.glacier.design.GlacierContrastMode
import dev.hpm.glacier.design.GlacierCvdMode
import dev.hpm.glacier.design.GlacierGlowClaimant
import dev.hpm.glacier.design.GlacierHaptic
import dev.hpm.glacier.design.GlacierTheme
import dev.hpm.glacier.design.rememberGlacierHaptics
import dev.hpm.glacier.notifications.LiveProgressNotifier
import dev.hpm.glacier.signing.SigningHandoffViewModel
import dev.hpm.glacier.ui.GlacierAppShell
import dev.hpm.glacier.widgets.GlacierWidgetSnapshot
import dev.hpm.glacier.widgets.WidgetRefreshWorker
import dev.hpm.glacier.widgets.WidgetSnapshotStore
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.io.File

/**
 * Single-activity Jetpack Compose entrypoint for Glacier Ledger (`ADR-031`).
 *
 * - Parses all 9 `HPM_TEST_*` flags via [TestHarnessConfig.fromIntentAndSystem].
 * - Handles `hpm://` deep links & `hpm://sign-return` wallet callbacks strictly on read/verify surfaces.
 * - Triggers durable `NAT-004` signing reconciliation automatically on `ON_RESUME`.
 */
class MainActivity : ComponentActivity() {

    private lateinit var harnessConfig: TestHarnessConfig
    private lateinit var repository: HpmCoreRepository

    private val signingViewModel: SigningHandoffViewModel by viewModels {
        SigningHandoffViewModel.factory(repository)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        harnessConfig = TestHarnessConfig.fromIntentAndSystem(intent)
        val journalFile = File(filesDir, "glacier/signing_intent_journal.json")
        val journalStore = AtomicFileSigningIntentStore(journalFile)
        repository = HpmCoreRepository.create(
            config = harnessConfig,
            journalStore = journalStore,
            allowInteractiveDemoSigning = true,
        )

        handleIncomingIntent(intent)
        syncWidgetsFromSnapshot()

        setContent {
            val shell by repository.shell.collectAsStateWithLifecycle()
            val review by repository.review.collectAsStateWithLifecycle()
            val isSigningSheetOpen by signingViewModel.isSheetOpen.collectAsStateWithLifecycle()

            val appearance = when (shell.themeMode) {
                ThemePreference.SYSTEM -> GlacierAppearanceMode.SYSTEM
                ThemePreference.LIGHT -> GlacierAppearanceMode.LIGHT
                ThemePreference.DARK -> GlacierAppearanceMode.DARK
            }
            val contrast = when (shell.contrastMode) {
                ContrastPreference.STANDARD -> GlacierContrastMode.STANDARD
                ContrastPreference.MORE -> GlacierContrastMode.MORE
            }
            val cvd = when (shell.cvdMode) {
                CvdPreference.OFF -> GlacierCvdMode.OFF
                CvdPreference.PLUS -> GlacierCvdMode.PLUS
            }
            val claimant = when {
                shell.activeRoute == AppRoute.REVIEW && review.signGate.isArmed -> GlacierGlowClaimant.ARMED_SIGN
                shell.activeRoute == AppRoute.RAIL_MAP -> GlacierGlowClaimant.LIVE_NODE
                else -> GlacierGlowClaimant.NONE
            }

            // Live 1s certificate TTL clock tick (frozen automatically when HPM_TEST_FROZEN_CLOCK_MS is set)
            LaunchedEffect(harnessConfig.frozenClockMs) {
                if (harnessConfig.frozenClockMs == null) {
                    while (true) {
                        delay(1_000L)
                        repository.dispatch(AppCommand.Tick(System.currentTimeMillis()))
                    }
                }
            }

            val baseDensity = LocalDensity.current
            val fontScaleOverride = harnessConfig.dynamicTypeFontScaleOverride
            val effectiveDensity = if (fontScaleOverride != null) {
                Density(density = baseDensity.density, fontScale = fontScaleOverride)
            } else {
                baseDensity
            }

            CompositionLocalProvider(LocalDensity provides effectiveDensity) {
                GlacierTheme(
                    appearance = appearance,
                    contrast = contrast,
                    cvd = cvd,
                    disableMotion = shell.disableMotion,
                    frozenMotionPhase = shell.frozenMotionPhase,
                    glowClaimant = claimant,
                ) {
                    val haptics = rememberGlacierHaptics()

                    LaunchedEffect(repository) {
                        repository.effects.collect { effect ->
                            when (effect) {
                                is AppEffect.PersistSigningIntent -> {
                                    repository.journalStore.saveIntent(effect.intent)
                                }
                                is AppEffect.LaunchExternalWallet -> {
                                    signingViewModel.launchExternalWalletIntent(
                                        context = this@MainActivity,
                                        wallet = effect.intent.wallet,
                                        uriString = effect.deepLinkUri,
                                    )
                                }
                                is AppEffect.ReconcileNonceOnChain -> {
                                    signingViewModel.openSheet()
                                }
                                is AppEffect.CancelRequest,
                                is AppEffect.SimulateStrategy,
                                is AppEffect.FetchHistoryAnalytics,
                                is AppEffect.ResyncSseStream,
                                is AppEffect.RequestWave1Resimulation,
                                is AppEffect.PausePolicyRemote,
                                is AppEffect.EmitCompanionHandoff,
                                is AppEffect.DisplayLinkPairingQr,
                                is AppEffect.SendLinkHandoff,
                                -> Unit
                                is AppEffect.UpdateLiveSigningChip -> {
                                    LiveProgressNotifier.postSigningHandoffChip(
                                        context = this@MainActivity,
                                        intent = effect.intent,
                                        remainingSeconds = effect.remainingSeconds,
                                        ttlBand = effect.ttlBand,
                                    )
                                }
                                is AppEffect.DismissLiveSigningChip -> {
                                    LiveProgressNotifier.dismissSigningHandoffChip(
                                        context = this@MainActivity,
                                        intentId = effect.intentId,
                                    )
                                }
                                is AppEffect.UpdateLiveSagaChip -> {
                                    LiveProgressNotifier.postBridgeSagaChip(
                                        context = this@MainActivity,
                                        saga = effect.saga,
                                    )
                                }
                                is AppEffect.UpdateLiveSentinelChip -> {
                                    LiveProgressNotifier.postSentinelThreatChip(
                                        context = this@MainActivity,
                                        alert = effect.alert,
                                        privacyRedacted = repository.shell.value.privacyMode == PrivacyMode.REDACTED,
                                    )
                                }
                                AppEffect.PushWidgetSnapshot -> syncWidgetsFromSnapshot()
                                is AppEffect.TriggerHaptic -> {
                                    val mapped = when (effect.hapticName) {
                                        "tick" -> GlacierHaptic.TICK
                                        "confirm" -> GlacierHaptic.CONFIRM
                                        "approval_sealed" -> GlacierHaptic.APPROVAL_SEALED
                                        "sentinel_warning" -> GlacierHaptic.SENTINEL_WARNING
                                        "urgent_threat" -> GlacierHaptic.URGENT_THREAT
                                        "settlement_complete" -> GlacierHaptic.SETTLEMENT_COMPLETE
                                        else -> null
                                    }
                                    if (mapped != null) haptics.trigger(mapped)
                                }
                                is AppEffect.ToastNotice -> Unit
                            }
                        }
                    }

                    GlacierAppShell(
                        repository = repository,
                        signingViewModel = signingViewModel,
                        isSigningSheetOpen = isSigningSheetOpen,
                    )
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIncomingIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        // NAT-004: Always reconcile pending external signing intent on foreground resume
        signingViewModel.onActivityResumed()
    }

    private fun handleIncomingIntent(intent: Intent?) {
        val data: Uri = intent?.data ?: return
        if (data.scheme.equals("hpm", ignoreCase = true)) {
            when (data.host?.lowercase()) {
                "sign-return", "wallet-callback" -> {
                    repository.dispatchImmediate(AppCommand.Navigate(AppRoute.REVIEW))
                    signingViewModel.handleWalletReturnUri(data)
                }
                else -> {
                    AppRoute.fromDeepLinkHost(data.host)?.let { route ->
                        repository.dispatchImmediate(AppCommand.Navigate(route))
                    }
                }
            }
        }
    }

    private fun syncWidgetsFromSnapshot() {
        lifecycleScope.launch {
            val snap = repository.snapshot.value
            val nowMs = snap.shell.nowUnixMs
            val nextSaga = snap.sagas.activeSagas.firstOrNull()
            val parkedSaga = snap.sagas.activeSagas.firstOrNull {
                repository.classifySagaHorizon(it.startedAtUnixMs, nowMs, it.etaSeconds).isParked
            }
            val hbStatus = repository.evaluatePipelineHeartbeat(snap.sentinel.pipelineHeartbeat, nowMs)
            val widgetSnap = GlacierWidgetSnapshot(
                schemaVersion = 2,
                updatedAtUnixMs = nowMs,
                staleAfterUnixMs = nowMs + GlacierWidgetSnapshot.DEFAULT_STALE_WINDOW_MS,
                asOfLabel = "as of ${snap.shell.snapshotPin.ageSeconds}s ago",
                baseCurrency = snap.shell.baseCurrency,
                netRealizableDisplay = snap.fleet.netRealizableDisplay,
                inTransitUsdcDisplay = snap.fleet.inTransitUsdcDisplay.takeIf { it != "0.00 USDC" },
                delta24hDisplay = snap.fleet.delta24hDisplay,
                exitGapBps = snap.fleet.weightedExitGapBps,
                minHealthFactorBps = snap.fleet.minHealthFactorBps,
                policyFloorBps = 15_000,
                liqDistanceLabel = snap.fleet.minHealthLiqDistanceText,
                sentinelSeverityLevel = snap.sentinel.overallSeverity.level,
                sentinelLabel = snap.sentinel.overallSeverity.label,
                pipelineHeartbeatHealthy = !hbStatus.isUnwatched,
                activeSagaCount = snap.sagas.activeSagas.size,
                nextSagaRouteLabel = nextSaga?.routeLabel ?: "None",
                nextSagaEtaLabel = nextSaga?.let {
                    "${it.confirmationsCurrent}/${it.confirmationsTarget} ${it.confirmationsChain}"
                } ?: "",
                parkedSagaDayLabel = parkedSaga?.challengeWindowLabel ?: parkedSaga?.routeLabel,
                blockPinLabel = "${snap.shell.snapshotPin.chainLabel} \u00b7 ${snap.shell.snapshotPin.ageSeconds}s",
                privacyRedacted = snap.shell.privacyMode == PrivacyMode.REDACTED,
            )
            val shouldUpdate = WidgetSnapshotStore.write(
                context = applicationContext,
                snapshot = widgetSnap,
                nowUnixMs = nowMs,
            )
            if (shouldUpdate) {
                WidgetRefreshWorker.updateAllWidgets(applicationContext)
            }
        }
    }
}
