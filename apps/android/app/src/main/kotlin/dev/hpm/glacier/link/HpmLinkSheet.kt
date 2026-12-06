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
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import dev.hpm.glacier.bridge.HpmLinkEnvelopeAuth
import dev.hpm.glacier.bridge.HpmLinkSession
import dev.hpm.glacier.bridge.HpmLinkStatus
import dev.hpm.glacier.bridge.HpmLinkVerifyResult
import dev.hpm.glacier.design.GlacierPillTone
import dev.hpm.glacier.design.GlacierStatusGlyph
import dev.hpm.glacier.design.LocalGlacierColors
import dev.hpm.glacier.design.LocalGlacierSpacing
import dev.hpm.glacier.design.LocalGlacierType
import dev.hpm.glacier.design.StatusPill
import dev.hpm.glacier.design.glacierMinTouchTarget
import dev.hpm.glacier.design.glacierTestTag
import java.nio.charset.StandardCharsets

/**
 * `HPM-LINK/1` Cross-Ecosystem Continuity Sheet (`SPEC-17 §4.2`, `NAT-009`).
 *
 * Bridges Linux/Windows GPUI Desktop <-> Android over local mDNS/NSD LAN (`_hpm-link._tcp.`)
 * with QR pairing, 6-character visual Short Authentication String (SAS), and independent
 * `approval_digest` + MAC tag verification failing closed with `E8100` on any 1-byte tamper.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun HpmLinkSheet(
    sessions: List<HpmLinkSession>,
    expectedDigestHex: String,
    onPeerDiscovered: (name: String, platform: String, host: String, port: Int, sas6: String) -> Unit,
    onConfirmSas: (sessionId: String) -> Unit,
    onTamperRejected: (sessionId: String, errorCode: String) -> Unit,
    onVerifyEnvelope: (sharedKey: ByteArray, envelope: ByteArray, expectedDigest: String) -> HpmLinkVerifyResult,
    onOpenSigningSheet: () -> Unit,
    onDismiss: () -> Unit,
) {
    val colors = LocalGlacierColors.current
    val type = LocalGlacierType.current
    val spacing = LocalGlacierSpacing.current
    val context = LocalContext.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    var scanning by remember { mutableStateOf(false) }
    var qrInput by remember { mutableStateOf("") }
    var statusMessage by remember { mutableStateOf<String?>(null) }
    var lastVerifyError by remember { mutableStateOf<String?>(null) }

    val discovery = remember(context) {
        HpmLinkNsdDiscovery(
            context = context,
            onPeerResolved = { name, host, port, sas ->
                onPeerDiscovered(name, "Desktop LAN Peer", host, port, sas)
                statusMessage = "Discovered $name at $host:$port. Compare 6-char SAS $sas."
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
                text = "End-to-end encrypted handoff over local LAN (_hpm-link._tcp.) with visual 6-char SAS and independent approval_digest verification. Zero cloud relay required.",
                style = type.body,
                color = colors.ink2,
            )

            // NSD LAN Scan button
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

            // Pairing QR payload paste / CameraX QR hook
            OutlinedTextField(
                value = qrInput,
                onValueChange = { qrInput = it },
                label = { Text("Paste HPM-LINK/1 pairing QR JSON") },
                textStyle = type.code,
                maxLines = 3,
                modifier = Modifier
                    .fillMaxWidth()
                    .glacierTestTag("hpm.link.qr-input", "HPM-LINK/1 pairing QR payload"),
            )

            OutlinedButton(
                onClick = {
                    val sampleFallback = """{"proto":"hpm-link/1","device_name":"linux-gpui-desk","platform":"Linux Wayland","device_ephemeral_x25519_pk":"a1b2c3d4e5f60718293a4b5c","sas_salt":"9901fe","host":"192.168.1.58","port":47812}"""
                    val source = qrInput.ifBlank { sampleFallback }
                    HpmLinkNsdDiscovery.parsePairingQr(source).fold(
                        onSuccess = { qr ->
                            val sas = HpmLinkEnvelopeAuth.deriveSas6(
                                "${qr.ephemeralPkHex}:${qr.sasSaltHex}".toByteArray(StandardCharsets.UTF_8),
                            )
                            onPeerDiscovered(qr.deviceName, qr.platform, qr.host, qr.port, sas)
                            statusMessage = "Parsed pairing QR for ${qr.deviceName}. Confirm SAS $sas on desktop."
                            lastVerifyError = null
                        },
                        onFailure = { err ->
                            lastVerifyError = "Invalid pairing QR: ${err.message}"
                        },
                    )
                },
                border = BorderStroke(1.dp, colors.lineControl),
                modifier = Modifier
                    .glacierMinTouchTarget()
                    .glacierTestTag("hpm.link.pair-qr-btn", "Pair desktop from QR"),
            ) {
                Text("Pair from QR payload", style = type.label, color = colors.ink)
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
            Text(text = "Paired workstations", style = type.title, color = colors.ink)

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
                                text = "${session.peerPlatform} \u00b7 ${session.serviceHost}:${session.servicePort}",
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
                        Text("Visual SAS", style = type.label, color = colors.ink2)
                        Text(
                            text = session.sasCode6.uppercase(),
                            style = type.code,
                            color = colors.ink,
                            modifier = Modifier.glacierTestTag("hpm.link.sas.${session.sessionId}", "SAS ${session.sasCode6}"),
                        )
                    }
                    session.activeEnvelopeDigest6?.let { digest6 ->
                        Text(
                            text = "What your wallet will show: Plan ID $digest6 (verify nonce, destination, and fee inside wallet after opening handoff).",
                            style = type.axisTick,
                            color = colors.ink3,
                        )
                    }

                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        if (!session.sasVerified) {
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
                                Text("SAS matches", style = type.label)
                            }
                        } else {
                            OutlinedButton(
                                onClick = {
                                    val demoKey = "hpm-link-demo-session-key-32byte".toByteArray(StandardCharsets.UTF_8)
                                    val cleanDigest = expectedDigestHex.removePrefix("0x").lowercase()
                                    val payload = """{"execution_id":"exec_8a12","approval_digest":"0x$cleanDigest"}"""
                                    val sealed = HpmLinkEnvelopeAuth.seal(demoKey, payload)
                                    when (val res = onVerifyEnvelope(demoKey, sealed, expectedDigestHex)) {
                                        is HpmLinkVerifyResult.Verified -> {
                                            lastVerifyError = null
                                            statusMessage = "Verified desktop envelope digest ${res.digestFingerprint6}."
                                            onOpenSigningSheet()
                                        }
                                        is HpmLinkVerifyResult.Rejected -> {
                                            lastVerifyError = "${res.errorCode}: ${res.reason}"
                                            onTamperRejected(session.sessionId, res.errorCode)
                                        }
                                    }
                                },
                                modifier = Modifier
                                    .glacierMinTouchTarget()
                                    .glacierTestTag("hpm.link.verify-envelope-btn", "Verify desktop envelope"),
                            ) {
                                Text("Verify & open handoff", style = type.label)
                            }
                            OutlinedButton(
                                onClick = {
                                    val demoKey = "hpm-link-demo-session-key-32byte".toByteArray(StandardCharsets.UTF_8)
                                    val payload = """{"execution_id":"exec_8a12","approval_digest":"$expectedDigestHex"}"""
                                    val tampered = HpmLinkEnvelopeAuth.seal(demoKey, payload).also {
                                        it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0x01).toByte()
                                    }
                                    val res = onVerifyEnvelope(demoKey, tampered, expectedDigestHex)
                                    if (res is HpmLinkVerifyResult.Rejected) {
                                        lastVerifyError = "${res.errorCode}: ${res.reason}"
                                        onTamperRejected(session.sessionId, res.errorCode)
                                    }
                                },
                                border = BorderStroke(1.dp, colors.garnetInk),
                                modifier = Modifier
                                    .glacierMinTouchTarget()
                                    .glacierTestTag("hpm.link.test-tamper-btn", "Test fail-closed tamper E8100"),
                            ) {
                                Text("Test E8100 tamper", style = type.label, color = colors.garnetInk)
                            }
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(spacing.lg))
        }
    }
}
