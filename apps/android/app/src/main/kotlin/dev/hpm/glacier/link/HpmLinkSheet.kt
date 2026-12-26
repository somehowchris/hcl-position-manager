package dev.hpm.glacier.link

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import dev.hpm.glacier.bridge.Blake3
import dev.hpm.glacier.bridge.HpmLinkSession
import dev.hpm.glacier.bridge.HpmLinkStatus
import dev.hpm.glacier.design.GlacierPillTone
import dev.hpm.glacier.design.GlacierStatusGlyph
import dev.hpm.glacier.design.LocalGlacierColors
import dev.hpm.glacier.design.LocalGlacierSpacing
import dev.hpm.glacier.design.LocalGlacierType
import dev.hpm.glacier.design.StatusPill
import dev.hpm.glacier.design.glacierMinTouchTarget
import dev.hpm.glacier.design.glacierTestTag
import java.security.SecureRandom

private val LINK_RNG: SecureRandom = SecureRandom()

/**
 * `HPM-LINK/1` Cross-Ecosystem Continuity Sheet (`SPEC-17 §4.2`, `NAT-009`, `P0-08`).
 *
 * Bridges Linux/Windows GPUI Desktop <-> Android over local mDNS/NSD LAN (`_hpm-link._tcp.`)
 * or an operator self-hosted relay:
 * - Strictly parses canonical `PairingQrPayload` JSON (`proto`, `device_id`, `device_label`,
 *   `ephemeral_pk_hex`, `sas_salt_hex`, `lan_mdns_service`, optional `self_hosted_relay_url` / `expires_at_unix_ms`).
 * - Derives the authentic 6-char BLAKE3 Short Authentication String (SAS) via `derive_hpm_link_sas`
 *   using a freshly generated 32-byte `SecureRandom` responder ephemeral public key.
 * - Zero hardcoded demo keys, zero sample fallback payloads, zero self-sealed verification bypasses.
 */
@Composable
fun HpmLinkSheet(
    sessions: List<HpmLinkSession>,
    nowUnixMs: Long,
    onDeriveVisualSas: (initiatorPk: ByteArray, responderPk: ByteArray, sasSalt: ByteArray) -> String,
    onPairFromQr: (
        peerName: String,
        platform: String,
        host: String,
        port: Int,
        sas6: String,
        qrJson: String,
        responderPkHex: String,
    ) -> Unit,
    onConfirmSas: (sessionId: String) -> Unit,
    onRevokeSession: (sessionId: String, reasonCode: String) -> Unit,
    onDismiss: () -> Unit,
) {
    val nowUnixMsState = rememberUpdatedState(nowUnixMs)
    val nowUnixMsProvider = remember(nowUnixMsState) { { nowUnixMsState.value } }
    HpmLinkSheet(
        sessions = sessions,
        nowUnixMsProvider = nowUnixMsProvider,
        onDeriveVisualSas = onDeriveVisualSas,
        onPairFromQr = onPairFromQr,
        onConfirmSas = onConfirmSas,
        onRevokeSession = onRevokeSession,
        onDismiss = onDismiss,
    )
}

/**
 * Provider-isolated overload of [HpmLinkSheet] that defers reading [nowUnixMsProvider] until
 * the QR pair action runs, preventing 1Hz clock ticks from recomposing the sheet tree.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun HpmLinkSheet(
    sessions: List<HpmLinkSession>,
    nowUnixMsProvider: () -> Long,
    onDeriveVisualSas: (initiatorPk: ByteArray, responderPk: ByteArray, sasSalt: ByteArray) -> String,
    onPairFromQr: (
        peerName: String,
        platform: String,
        host: String,
        port: Int,
        sas6: String,
        qrJson: String,
        responderPkHex: String,
    ) -> Unit,
    onConfirmSas: (sessionId: String) -> Unit,
    onRevokeSession: (sessionId: String, reasonCode: String) -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val spacing = LocalGlacierSpacing.current
    val context = LocalContext.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    var scanning by remember { mutableStateOf(false) }
    var qrInput by remember { mutableStateOf("") }
    var discoveredPeers by remember { mutableStateOf<List<Triple<String, String, Int>>>(emptyList()) }
    var statusMessage by remember { mutableStateOf<String?>(null) }
    var lastVerifyError by remember { mutableStateOf<String?>(null) }

    val discovery = remember(context) {
        HpmLinkNsdDiscovery(
            context = context,
            onPeerLocated = { name, host, port ->
                val entry = Triple(name, host, port)
                if (entry !in discoveredPeers) {
                    discoveredPeers = discoveredPeers + entry
                }
                statusMessage = "Found LAN workstation $name ($host:$port). Scan its pairing QR to derive SAS."
            },
            onError = { err ->
                statusMessage = err
                scanning = false
            },
        )
    }

    DisposableEffect(discovery) {
        onDispose { discovery.stopDiscovery() }
    }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = colors.surface,
        contentColor = colors.ink,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .glacierTestTag("hpm.link.continuity-sheet", "HPM-LINK/1 desktop continuity sheet")
                .padding(horizontal = spacing.md, vertical = spacing.xs),
            verticalArrangement = Arrangement.spacedBy(spacing.md),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(text = "Desktop continuity", style = type.pageTitle, color = colors.ink)
                StatusPill(
                    glyph = GlacierStatusGlyph.LIVE,
                    label = "HPM-LINK/1",
                    tone = GlacierPillTone.ACTIVE,
                )
            }

            Text(
                text = "End-to-end encrypted handoff over local LAN (_hpm-link._tcp.) or your self-hosted relay with visual 6-char BLAKE3 SAS and independent approval_digest verification.",
                style = type.body,
                color = colors.ink2,
            )

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        if (scanning) {
                            discovery.stopDiscovery()
                            scanning = false
                            statusMessage = "LAN scan stopped."
                        } else {
                            scanning = true
                            statusMessage = "Scanning local LAN for _hpm-link._tcp. workstations\u2026"
                            discovery.startDiscovery()
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colors.action,
                        contentColor = colors.onAction,
                    ),
                    modifier = Modifier
                        .glacierMinTouchTarget()
                        .glacierTestTag("hpm.link.nsd-scan-btn", "Scan local LAN for desktop peer"),
                ) {
                    Text(if (scanning) "Stop LAN scan" else "Scan LAN peers", style = type.label)
                }
            }

            if (discoveredPeers.isNotEmpty()) {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Discovered LAN peers (unauthenticated until QR scanned)", style = type.axisTick, color = colors.ink3)
                    discoveredPeers.forEach { (name, host, port) ->
                        Text(
                            text = "$name \u00b7 $host:$port",
                            style = type.code,
                            color = colors.ink2,
                        )
                    }
                }
            }

            OutlinedTextField(
                value = qrInput,
                onValueChange = { qrInput = it },
                label = { Text("Paste HPM-LINK/1 pairing QR JSON from Desktop") },
                textStyle = type.code,
                maxLines = 4,
                modifier = Modifier
                    .fillMaxWidth()
                    .glacierTestTag("hpm.link.qr-input", "HPM-LINK/1 pairing QR payload"),
            )

            OutlinedButton(
                onClick = {
                    val trimmed = qrInput.trim()
                    HpmLinkNsdDiscovery.parsePairingQr(trimmed, nowUnixMs = nowUnixMsProvider()).fold(
                        onSuccess = { qr ->
                            val initPk = qr.initiatorPkBytes()!!
                            val salt = qr.sasSaltBytes()!!
                            val responderPk = ByteArray(32).also { LINK_RNG.nextBytes(it) }
                            val responderPkHex = Blake3.toLowerHex(responderPk)
                            val sas = onDeriveVisualSas(initPk, responderPk, salt)
                            val matchedLan = discoveredPeers.firstOrNull {
                                it.first.equals(qr.deviceLabel, ignoreCase = true)
                            } ?: discoveredPeers.firstOrNull()
                            onPairFromQr(
                                qr.deviceLabel,
                                qr.platform,
                                matchedLan?.second ?: "lan-mdns",
                                matchedLan?.third ?: 0,
                                sas,
                                trimmed,
                                responderPkHex,
                            )
                            statusMessage = "Derived BLAKE3 SAS ${sas.uppercase()} for ${qr.deviceLabel}. Confirm both devices match before approving."
                            lastVerifyError = null
                        },
                        onFailure = { err ->
                            lastVerifyError = err.message ?: "Invalid HPM-LINK/1 pairing QR payload."
                        },
                    )
                },
                enabled = qrInput.isNotBlank(),
                border = BorderStroke(1.dp, colors.lineControl),
                modifier = Modifier
                    .glacierMinTouchTarget()
                    .glacierTestTag("hpm.link.pair-qr-btn", "Pair desktop from QR"),
            ) {
                Text("Derive SAS & pair from QR", style = type.label, color = if (qrInput.isNotBlank()) colors.ink else colors.ink3)
            }

            statusMessage?.let {
                Text(text = it, style = type.label, color = colors.lagoonInk)
            }
            lastVerifyError?.let {
                Text(
                    text = it,
                    style = type.label,
                    color = colors.garnetInk,
                    modifier = Modifier.glacierTestTag("hpm.link.error-banner", it),
                )
            }

            HorizontalDivider(color = colors.lineHair)
            Text(text = "Workstation sessions", style = type.title, color = colors.ink)

            if (sessions.isEmpty()) {
                Text(
                    text = "No paired desktop workstations yet. Generate a pairing QR in Glacier Desktop and paste/scan it above.",
                    style = type.body,
                    color = colors.ink2,
                )
            }

            sessions.forEach { session ->
                val isTampered = session.status == HpmLinkStatus.TAMPER_REJECTED
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(if (isTampered) colors.garnetWash else colors.well, RoundedCornerShape(8.dp))
                        .border(
                            width = if (isTampered) 2.dp else 1.dp,
                            color = if (isTampered) colors.garnetInk else colors.lineHair,
                            shape = RoundedCornerShape(8.dp),
                        )
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column {
                            Text(text = session.peerDeviceName, style = type.bodyMediumWeight, color = colors.ink)
                            Text(
                                text = "${session.peerPlatform} \u00b7 ${session.transportLabel}",
                                style = type.axisTick,
                                color = colors.ink3,
                            )
                        }
                        StatusPill(
                            glyph = when (session.status) {
                                HpmLinkStatus.PAIRED_LAN, HpmLinkStatus.PAIRED_RELAY -> GlacierStatusGlyph.SUCCEEDED
                                HpmLinkStatus.TAMPER_REJECTED -> GlacierStatusGlyph.CRITICAL
                                else -> GlacierStatusGlyph.AWAITING_APPROVAL
                            },
                            label = session.status.label,
                            tone = when (session.status) {
                                HpmLinkStatus.PAIRED_LAN, HpmLinkStatus.PAIRED_RELAY -> GlacierPillTone.SEALED
                                HpmLinkStatus.TAMPER_REJECTED -> GlacierPillTone.CRITICAL
                                else -> GlacierPillTone.CAUTION
                            },
                        )
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text("Visual BLAKE3 SAS", style = type.label, color = colors.ink2)
                        Text(
                            text = session.sasCode6.uppercase().ifBlank { "\u2014" },
                            style = type.code,
                            color = colors.ink,
                            modifier = Modifier.glacierTestTag("hpm.link.sas.${session.sessionId}", "SAS ${session.sasCode6}"),
                        )
                    }

                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        if (!session.sasVerified && session.sasCode6.length == 6 && !isTampered) {
                            Button(
                                onClick = { onConfirmSas(session.sessionId) },
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = colors.action,
                                    contentColor = colors.onAction,
                                ),
                                modifier = Modifier
                                    .glacierMinTouchTarget()
                                    .glacierTestTag("hpm.link.confirm-sas-btn", "Confirm SAS ${session.sasCode6}"),
                            ) {
                                Text("Confirm SAS matches", style = type.label)
                            }
                        }
                        OutlinedButton(
                            onClick = { onRevokeSession(session.sessionId, "REVOKED") },
                            border = BorderStroke(1.dp, colors.garnetInk),
                            modifier = Modifier
                                .glacierMinTouchTarget()
                                .glacierTestTag("hpm.link.revoke-btn", "Revoke pairing session"),
                        ) {
                            Text("Revoke session", style = type.label, color = colors.garnetInk)
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(spacing.lg))
        }
    }
}
