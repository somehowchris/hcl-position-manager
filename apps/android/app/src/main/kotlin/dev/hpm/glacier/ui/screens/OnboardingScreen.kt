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
import androidx.compose.foundation.layout.padding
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
 * First-Run `<60s` Onboarding Screen (`Fable 5.2 Sample 5 P0`, `SPEC-17 §5.1`).
 *
 * Replaces any cold `HPM-API-OFFLINE` dead-end wall with four calm, zero-custody entry paths:
 * 1. **Demo portfolio** (instant offline fixture exploration, zero setup)
 * 2. **Watch-only address** (arbitrary public EVM address via RPC-only analytics, `ADR-010`)
 * 3. **Local LAN NSD discovery** (`_hpm-link._tcp.` self-hosted `hpm-api` / desktop auto-check)
 * 4. **Single-QR pairing** (opens `HPM-LINK/1` authenticated QR handoff sheet)
 */
@Composable
fun OnboardingScreen(
    stage: OnboardingStage,
    onEnterDemoPortfolio: () -> Unit,
    onWatchOnlyAddress: (String) -> Unit,
    onStageChange: (OnboardingStage) -> Unit,
    onOpenQrPairing: () -> Unit,
    onPeerDiscovered: (name: String, host: String, port: Int, sas6: String) -> Unit,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val spacing = LocalGlacierSpacing.current
    val context = LocalContext.current

    var addressInput by remember { mutableStateOf("") }
    var nsdStatus by remember { mutableStateOf<String?>(null) }

    val discovery = remember(context) {
        HpmLinkNsdDiscovery(
            context = context,
            onPeerResolved = { name, host, port, sas ->
                onPeerDiscovered(name, host, port, sas)
                nsdStatus = "Found $name ($host:$port). Confirm 6-char SAS $sas to pair."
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
            .glacierTestTag("hpm.onboarding.screen", "Glacier Ledger first-run onboarding"),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        if (colors.isDark) {
            HorizontalDivider(thickness = 1.dp, color = colors.glacier)
        }

        // Calm dark glacierField welcome header + terrain_at_dusk.webp horizon (auto-omitted under HC/CVD+)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .background(colors.glacierField)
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
            // Path 1: Instant Demo Portfolio (< 2 seconds)
            Button(
                onClick = onEnterDemoPortfolio,
                colors = ButtonDefaults.buttonColors(
                    containerColor = colors.action,
                    contentColor = colors.onAction,
                ),
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .glacierMinTouchTarget(minHeight = 52.dp)
                    .glacierTestTag("hpm.onboarding.demo-btn", "Explore demo portfolio"),
            ) {
                Text("Explore demo portfolio", style = type.bodyMediumWeight)
            }
            Text(
                text = "Starts immediately offline with simulated positions, exit-gap ruler, and bridge tracker.",
                style = type.axisTick,
                color = colors.ink3,
            )

            HorizontalDivider(color = colors.lineHair)

            // Path 2: Watch-only public EVM address (ADR-010, zero keys)
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Watch a public address", style = type.title, color = colors.ink)
                OutlinedTextField(
                    value = addressInput,
                    onValueChange = { addressInput = it },
                    label = { Text("Public EVM address or ENS label (read-only)") },
                    textStyle = type.hash,
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .glacierTestTag("hpm.onboarding.watch-input", "Watch-only public address"),
                )
                OutlinedButton(
                    onClick = {
                        val candidate = addressInput.trim().ifEmpty { "0x7c4e\u2026b4f2" }
                        onWatchOnlyAddress(candidate)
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

            // Path 3: Local LAN NSD discovery (_hpm-link._tcp.)
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                val scanning = stage == OnboardingStage.DISCOVERING_LOCAL_NODE
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Connect self-hosted node", style = type.title, color = colors.ink)
                    if (scanning) {
                        GlacierStatusGlyphView(glyph = GlacierStatusGlyph.LIVE, size = 16.dp)
                    }
                }
                Text(
                    text = "Scan your local network for hpm serve or a running Glacier Desktop workstation (_hpm-link._tcp.).",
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
                        text = if (scanning) "Stop LAN discovery" else "Find local node (NSD)",
                        style = type.label,
                        color = if (scanning) colors.signalInk else colors.ink,
                    )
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

            HorizontalDivider(color = colors.lineHair)

            // Path 4: Single-QR phone pairing (HPM-LINK/1)
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Pair with Desktop QR", style = type.title, color = colors.ink)
                Text(
                    text = "Scan or paste one HPM-LINK/1 QR code with 6-character SAS verification.",
                    style = type.body,
                    color = colors.ink2,
                )
                OutlinedButton(
                    onClick = onOpenQrPairing,
                    border = BorderStroke(1.dp, colors.lineControl),
                    modifier = Modifier
                        .fillMaxWidth()
                        .glacierMinTouchTarget()
                        .glacierTestTag("hpm.onboarding.qr-btn", "Pair with single QR code"),
                ) {
                    Text("Pair with single QR", style = type.label, color = colors.ink)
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
