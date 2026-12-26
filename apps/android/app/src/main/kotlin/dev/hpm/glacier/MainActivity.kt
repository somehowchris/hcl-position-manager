package dev.hpm.glacier

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.Density
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.hpm.glacier.bridge.AppCommand
import dev.hpm.glacier.bridge.AppEffect
import dev.hpm.glacier.bridge.AppRoute
import dev.hpm.glacier.bridge.ContrastPreference
import dev.hpm.glacier.bridge.CvdPreference
import dev.hpm.glacier.bridge.HpmCoreRepository
import dev.hpm.glacier.bridge.PrivacyMode
import dev.hpm.glacier.bridge.SigningTransportKind
import dev.hpm.glacier.bridge.TestHarnessConfig
import dev.hpm.glacier.bridge.ThemePreference
import dev.hpm.glacier.design.GlacierAppearanceMode
import dev.hpm.glacier.design.GlacierContrastMode
import dev.hpm.glacier.design.GlacierCvdMode
import dev.hpm.glacier.design.GlacierGlowClaimant
import dev.hpm.glacier.design.GlacierHaptic
import dev.hpm.glacier.design.GlacierTheme
import dev.hpm.glacier.design.rememberGlacierHaptics
import dev.hpm.glacier.signing.SigningHandoffViewModel
import dev.hpm.glacier.signing.WalletLaunchResult
import dev.hpm.glacier.ui.GlacierAppShell

/**
 * Single-activity Jetpack Compose entrypoint for Glacier Ledger (`ADR-031`).
 *
 * - Obtains the Application-scoped [HpmCoreRepository] & [dev.hpm.glacier.runtime.HpmEffectCoordinator]
 *   so configuration changes never drop durable journal commits or in-flight RPC/SSE requests (`P0-03`).
 * - Dynamically enforces [WindowManager.LayoutParams.FLAG_SECURE] whenever Privacy Redaction is
 *   active or the external-wallet Signing Handoff Sheet is open (`P2-13`).
 * - Handles Android 13+ `POST_NOTIFICATIONS` runtime permission cleanly (`P2-04`).
 * - Fails closed on wallet launch errors by dispatching [AppCommand.WalletLaunchFailed] (`P0-10`).
 */
class MainActivity : ComponentActivity() {

    private lateinit var harnessConfig: TestHarnessConfig
    private lateinit var repository: HpmCoreRepository

    private var notificationsPermissionGranted by mutableStateOf(true)
    private var openLinkSheetFromDeepLink by mutableStateOf(false)

    private val signingViewModel: SigningHandoffViewModel by viewModels {
        SigningHandoffViewModel.factory(repository)
    }

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            notificationsPermissionGranted = granted
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)

        harnessConfig = TestHarnessConfig.fromIntentAndSystem(intent)
        repository = (application as GlacierApplication).obtainRepository(harnessConfig)
        notificationsPermissionGranted = checkNotificationsPermission()

        handleIncomingIntent(intent)

        setContent {
            val shell by repository.shell.collectAsStateWithLifecycle()
            val review by repository.review.collectAsStateWithLifecycle()
            val isSigningSheetOpen by signingViewModel.isSheetOpen.collectAsStateWithLifecycle()

            // P2-13: Block screenshots / recents thumbnails when Privacy Redaction or Signing Sheet is active
            val shouldSecureWindow = shell.privacyMode == PrivacyMode.REDACTED || isSigningSheetOpen
            DisposableEffect(shouldSecureWindow) {
                if (shouldSecureWindow) {
                    window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                } else {
                    window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
                onDispose { }
            }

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
            val reduceTransparency = shell.contrastMode == ContrastPreference.MORE ||
                shell.cvdMode == CvdPreference.PLUS
            val claimant = when {
                shell.activeRoute == AppRoute.REVIEW && review.exportAuthorization.canLaunchWallet -> GlacierGlowClaimant.ARMED_SIGN
                shell.activeRoute == AppRoute.RAIL_MAP -> GlacierGlowClaimant.LIVE_NODE
                else -> GlacierGlowClaimant.NONE
            }
            // P2-04: Single-glow ID arbitration ensures at most ONE control glows per viewport
            val activeGlowTarget = shell.activeGlowTarget
                ?: if (claimant == GlacierGlowClaimant.ARMED_SIGN) "hpm.review.handoff-wallet-btn" else null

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
                    reduceTransparency = reduceTransparency,
                    disableMotion = shell.disableMotion,
                    frozenMotionPhase = shell.frozenMotionPhase,
                    glowClaimant = claimant,
                    activeGlowTarget = activeGlowTarget,
                ) {
                    val haptics = rememberGlacierHaptics()

                    // Activity UI-only side effects (network/journal/widget/notification effects run in HpmEffectCoordinator)
                    LaunchedEffect(repository) {
                        repository.effects.collect { effect ->
                            when (effect) {
                                is AppEffect.LaunchExternalWallet -> {
                                    if (effect.intent.transport == SigningTransportKind.PASSKEY_SAFE_COSIGNER) {
                                        // StrongBox Passkey Safe co-signing requires verified Safe challenge & Credential Manager
                                        repository.dispatch(
                                            AppCommand.WalletLaunchFailed(
                                                intentId = effect.intent.intentId,
                                                reason = "Android StrongBox Passkey Safe co-signing requires an enrolled Safe passkey signer.",
                                            ),
                                        )
                                    } else {
                                        when (
                                            val launchRes = signingViewModel.launchExternalWalletIntent(
                                                context = this@MainActivity,
                                                wallet = effect.intent.wallet,
                                                uriString = effect.deepLinkUri,
                                            )
                                        ) {
                                            WalletLaunchResult.Launched -> Unit
                                            is WalletLaunchResult.Failed -> {
                                                repository.dispatch(
                                                    AppCommand.WalletLaunchFailed(
                                                        intentId = effect.intent.intentId,
                                                        reason = launchRes.reason,
                                                    ),
                                                )
                                                Toast.makeText(
                                                    this@MainActivity,
                                                    launchRes.reason,
                                                    Toast.LENGTH_LONG,
                                                ).show()
                                            }
                                        }
                                    }
                                }

                                is AppEffect.ReconcileNonceOnChain -> {
                                    signingViewModel.openSheet()
                                }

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

                                is AppEffect.ToastNotice -> {
                                    Toast.makeText(this@MainActivity, effect.message, Toast.LENGTH_SHORT).show()
                                }

                                else -> Unit
                            }
                        }
                    }

                    GlacierAppShell(
                        repository = repository,
                        signingViewModel = signingViewModel,
                        isSigningSheetOpen = isSigningSheetOpen,
                        externalOpenLinkSheet = openLinkSheetFromDeepLink,
                        onExternalLinkSheetHandled = { openLinkSheetFromDeepLink = false },
                        notificationsPermissionGranted = notificationsPermissionGranted,
                        onRequestNotificationPermission = ::requestNotificationsPermission,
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
        notificationsPermissionGranted = checkNotificationsPermission()
        // NAT-004: Always reconcile any unresolved pending signing intent on foreground resume
        signingViewModel.onActivityResumed()
    }

    private fun checkNotificationsPermission(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) return true
        return ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.POST_NOTIFICATIONS,
        ) == PackageManager.PERMISSION_GRANTED
    }

    private fun requestNotificationsPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && !checkNotificationsPermission()) {
            notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
    }

    private fun handleIncomingIntent(intent: Intent?) {
        val data: Uri = intent?.data ?: return
        if (data.scheme.equals("hpm", ignoreCase = true)) {
            when (data.host?.lowercase()) {
                "sign-return", "wallet-callback" -> {
                    repository.dispatchImmediate(AppCommand.Navigate(AppRoute.REVIEW))
                    signingViewModel.handleWalletReturnUri(data)
                }
                "link" -> {
                    openLinkSheetFromDeepLink = true
                }
                "saga", "sagas" -> {
                    repository.dispatchImmediate(AppCommand.Navigate(AppRoute.SAGAS))
                    data.getQueryParameter("id")?.takeIf { it.isNotBlank() }?.let { sagaId ->
                        repository.dispatchImmediate(AppCommand.SelectSaga(sagaId))
                    }
                }
                else -> {
                    AppRoute.fromDeepLinkHost(data.host)?.let { route ->
                        repository.dispatchImmediate(AppCommand.Navigate(route))
                    }
                }
            }
        }
    }
}
