package dev.hpm.glacier.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import dev.hpm.glacier.bridge.EvmFormatValidator
import dev.hpm.glacier.bridge.OnboardingStage
import dev.hpm.glacier.design.GlacierBrandMark
import dev.hpm.glacier.design.GlacierStatusGlyph
import dev.hpm.glacier.design.GlacierStatusGlyphView
import dev.hpm.glacier.design.LocalGlacierColors
import dev.hpm.glacier.design.LocalGlacierSpacing
import dev.hpm.glacier.design.LocalGlacierType
import dev.hpm.glacier.design.TerrainAtDuskBanner
import dev.hpm.glacier.design.glacierMinTouchTarget
import dev.hpm.glacier.design.glacierTestTag
import dev.hpm.glacier.link.HpmLinkNsdDiscovery

/**
 * First-Run & Offline Recovery Screen (`P0-01`, `SPEC-17 §5.1`).
 *
 * Default production startup when no backend is configured lands cleanly here in
 * `OperatingMode.OFFLINE_UNCONFIGURED` (zero silent fallback into signing-enabled fixtures!):
 * 1. **Connect local `hpm serve`** (`http://127.0.0.1:8787` or self-hosted LAN URL -> Live mode)
 * 2. **Explore Read-Only Demo** (`OperatingMode.DEMO_LOCKED` — signing permanently locked)
 * 3. **Watch-only public EVM address** (strict `0x` + 40-hex validation, `ADR-010`, read-only)
 * 4. **Local LAN NSD discovery & `HPM-LINK/1` QR pairing**
 */
@Composable
fun OnboardingScreen(
    stage: OnboardingStage,
    statusBanner: String? = null,
    onConnectLiveBackend: (apiBaseUrl: String) -> Unit,
    onEnterDemoPortfolio: () -> Unit,
    onWatchOnlyAddress: (String) -> Unit,
    onStageChange: (OnboardingStage) -> Unit,
    onOpenQrPairing: () -> Unit,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val spacing = LocalGlacierSpacing.current
    val context = LocalContext.current

    var backendUrlInput by remember { mutableStateOf("http://127.0.0.1:8787") }
    var backendUrlError by remember { mutableStateOf<String?>(null) }
    var addressInput by remember { mutableStateOf("") }
    var addressError by remember { mutableStateOf<String?>(null) }
    var nsdStatus by remember { mutableStateOf<String?>(null) }

    val discovery = remember(context) {
        HpmLinkNsdDiscovery(
            context = context,
            onPeerLocated = { name, host, port ->
                nsdStatus = "Located LAN workstation $name ($host:$port). Open QR pairing to derive BLAKE3 SAS."
            },
            onError = { err ->
                nsdStatus = err
            },
        )
    }

    DisposableEffect(discovery) {
        onDispose { discovery.stopDiscovery() }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(colors.canvas)
            .verticalScroll(rememberScrollState())
            .navigationBarsPadding()
            .imePadding()
            .glacierTestTag("hpm.onboarding.screen", "Glacier Ledger setup and connection"),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        if (colors.isDark) {
            HorizontalDivider(thickness = 1.dp, color = colors.glacier)
        }

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(colors.glacierField)
                .statusBarsPadding()
                .padding(horizontal = spacing.lg, vertical = spacing.xl),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(spacing.sm),
        ) {
            GlacierBrandMark(size = 34.dp, onDarkField = true)
            Text(
                text = "Glacier Ledger.",
                style = type.verdict,
                color = colors.onGlacierField,
                textAlign = TextAlign.Center,
            )
            Text(
                text = "Verify exact realizable exits locally before anything reaches your wallet. Zero keys held.",
                style = type.bodyLg,
                color = colors.onGlacierField.copy(alpha = 0.84f),
                textAlign = TextAlign.Center,
                modifier = Modifier.widthIn(max = 460.dp),
            )
        }

        TerrainAtDuskBanner(height = 148.dp)

        Column(
            modifier = Modifier
                .widthIn(max = 560.dp)
                .fillMaxWidth()
                .padding(horizontal = spacing.md, vertical = spacing.lg),
            verticalArrangement = Arrangement.spacedBy(spacing.md),
        ) {
            if (!statusBanner.isNullOrBlank()) {
                Text(
                    text = statusBanner,
                    style = type.label,
                    color = colors.saffronInk,
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(colors.saffronWash, RoundedCornerShape(8.dp))
                        .border(1.dp, colors.saffronInk, RoundedCornerShape(8.dp))
                        .padding(12.dp),
                )
            }

            // Path 1: Connect self-hosted live hpm serve backend (P0-01)
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Connect local hpm serve", style = type.title, color = colors.ink)
                Text(
                    text = "Point Glacier at your own self-hosted hpm serve / eRPC instance to run local REVM simulations and export unsigned payloads.",
                    style = type.body,
                    color = colors.ink2,
                )
                OutlinedTextField(
                    value = backendUrlInput,
                    onValueChange = {
                        backendUrlInput = it
                        backendUrlError = null
                    },
                    label = { Text("Self-hosted hpm serve URL") },
                    textStyle = type.code,
                    singleLine = true,
                    isError = backendUrlError != null,
                    supportingText = backendUrlError?.let { err -> { Text(err, color = colors.emberInk) } },
                    modifier = Modifier
                        .fillMaxWidth()
                        .glacierTestTag("hpm.onboarding.backend-url-input", "Self-hosted hpm serve URL"),
                )
                Button(
                    onClick = {
                        val trimmed = backendUrlInput.trim()
                        if (!trimmed.startsWith("http://") && !trimmed.startsWith("https://")) {
                            backendUrlError = "Enter a valid http:// or https:// URL (e.g. http://127.0.0.1:8787)."
                        } else {
                            backendUrlError = null
                            onConnectLiveBackend(trimmed)
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colors.action,
                        contentColor = colors.onAction,
                    ),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .glacierMinTouchTarget(minHeight = 52.dp)
                        .glacierTestTag("hpm.onboarding.connect-live-btn", "Connect local hpm serve"),
                ) {
                    Text("Connect local hpm serve", style = type.bodyMediumWeight)
                }
            }

            HorizontalDivider(color = colors.lineHair)

            // Path 2: Explicit Read-Only Demo (P0-01 — signing permanently locked!)
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedButton(
                    onClick = onEnterDemoPortfolio,
                    border = BorderStroke(1.dp, colors.lineControl),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .glacierMinTouchTarget(minHeight = 50.dp)
                        .glacierTestTag("hpm.onboarding.demo-btn", "Explore Read-Only Demo"),
                ) {
                    Text("Explore Read-Only Demo", style = type.bodyMediumWeight, color = colors.ink)
                }
                Text(
                    text = "Browse simulated positions, exit-gap ruler, and bridge tracker offline. Signing and export stay permanently locked.",
                    style = type.axisTick,
                    color = colors.ink3,
                )
            }

            HorizontalDivider(color = colors.lineHair)

            // Path 3: Watch-only public EVM address (ADR-010, strict 0x + 40-hex validation)
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Watch a public address", style = type.title, color = colors.ink)
                OutlinedTextField(
                    value = addressInput,
                    onValueChange = {
                        addressInput = it
                        addressError = null
                    },
                    label = { Text("Public EVM address (0x + 40 hex, read-only)") },
                    textStyle = type.hash,
                    singleLine = true,
                    isError = addressError != null,
                    supportingText = addressError?.let { err -> { Text(err, color = colors.emberInk) } },
                    modifier = Modifier
                        .fillMaxWidth()
                        .glacierTestTag("hpm.onboarding.watch-input", "Watch-only public address"),
                )
                OutlinedButton(
                    onClick = {
                        val candidate = addressInput.trim()
                        if (!EvmFormatValidator.isValidAddress(candidate)) {
                            addressError = "Enter a valid 42-character 0x EVM address."
                        } else {
                            addressError = null
                            onWatchOnlyAddress(candidate)
                        }
                    },
                    border = BorderStroke(1.dp, colors.lineControl),
                    modifier = Modifier
                        .fillMaxWidth()
                        .glacierMinTouchTarget()
                        .glacierTestTag("hpm.onboarding.watch-btn", "Open watch-only portfolio"),
                ) {
                    Text("Open watch-only view", style = type.label, color = colors.ink)
                }
            }

            HorizontalDivider(color = colors.lineHair)

            // Path 4: Local LAN NSD discovery & HPM-LINK/1 QR pairing
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                val scanning = stage == OnboardingStage.DISCOVERING_LOCAL_NODE
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Pair with Glacier Desktop", style = type.title, color = colors.ink)
                    if (scanning) {
                        GlacierStatusGlyphView(glyph = GlacierStatusGlyph.LIVE, size = 16.dp)
                    }
                }
                Text(
                    text = "Scan local LAN (_hpm-link._tcp.) or scan a canonical HPM-LINK/1 pairing QR with 6-character BLAKE3 SAS verification.",
                    style = type.body,
                    color = colors.ink2,
                )
                OutlinedButton(
                    onClick = {
                        if (scanning) {
                            discovery.stopDiscovery()
                            onStageChange(OnboardingStage.WELCOME)
                            nsdStatus = "Local discovery paused."
                        } else {
                            onStageChange(OnboardingStage.DISCOVERING_LOCAL_NODE)
                            nsdStatus = "Listening for local _hpm-link._tcp. nodes\u2026"
                            discovery.startDiscovery()
                        }
                    },
                    border = BorderStroke(1.dp, if (scanning) colors.signalInk else colors.lineControl),
                    modifier = Modifier
                        .fillMaxWidth()
                        .glacierMinTouchTarget()
                        .glacierTestTag("hpm.onboarding.nsd-btn", "Discover local node on LAN"),
                ) {
                    Text(
                        text = if (scanning) "Stop LAN discovery" else "Find local workstation (NSD)",
                        style = type.label,
                        color = if (scanning) colors.signalInk else colors.ink,
                    )
                }
                OutlinedButton(
                    onClick = onOpenQrPairing,
                    border = BorderStroke(1.dp, colors.lineControl),
                    modifier = Modifier
                        .fillMaxWidth()
                        .glacierMinTouchTarget()
                        .glacierTestTag("hpm.onboarding.qr-btn", "Pair with single QR code"),
                ) {
                    Text("Pair with HPM-LINK/1 QR", style = type.label, color = colors.ink)
                }
                nsdStatus?.let { msg ->
                    Text(
                        text = msg,
                        style = type.axisTick,
                        color = colors.signalInk,
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(colors.signalWash, RoundedCornerShape(6.dp))
                            .border(1.dp, colors.signalInk, RoundedCornerShape(6.dp))
                            .padding(10.dp),
                    )
                }
            }

            Spacer(modifier = Modifier.height(spacing.md))
            Text(
                text = "RPC-only data plane \u00b7 zero cloud indexers \u00b7 zero private key custody.",
                style = type.axisTick,
                color = colors.ink3,
                textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth(),
            )
            Spacer(modifier = Modifier.height(spacing.lg))
        }
    }
}
