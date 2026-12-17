package dev.hpm.glacier.link

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import dev.hpm.glacier.bridge.Blake3
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/**
 * Canonical `HPM-LINK/1` Pairing QR payload aligned 1:1 with `crates/hpm-app-core/src/link.rs::PairingQrPayload`
 * (`SPEC-17 §4.2`, `NAT-009`, `P0-08`).
 *
 * Strictly carries ephemeral transport-auth public keys — NEVER EVM private keys (`INV-CLI-06`).
 */
@Serializable
data class HpmLinkPairingQr(
    @SerialName("proto") val proto: String,
    @SerialName("session_id") val sessionId: String? = null,
    @SerialName("device_id") val deviceId: String,
    @SerialName("device_label") val deviceLabel: String,
    @SerialName("platform") val platform: String = "linux",
    @SerialName("ephemeral_pk_hex") val ephemeralPkHex: String,
    @SerialName("sas_salt_hex") val sasSaltHex: String,
    @SerialName("lan_mdns_service") val lanMdnsService: String = HpmLinkNsdDiscovery.SERVICE_TYPE,
    @SerialName("self_hosted_relay_url") val selfHostedRelayUrl: String? = null,
    @SerialName("expires_at_unix_ms") val expiresAtUnixMs: Long? = null,
) {
    fun initiatorPkBytes(): ByteArray? = Blake3.decodeHexExact(ephemeralPkHex, 32)
    fun sasSaltBytes(): ByteArray? = Blake3.decodeHexExact(sasSaltHex, 16)
}

/**
 * Local zero-cloud mDNS/NSD discovery controller for `_hpm-link._tcp.` (`ADR-001`, `NAT-009`).
 *
 * Discovery locates unauthenticated LAN endpoints only; SAS derivation happens exclusively
 * after scanning the initiator's signed/ephemeral `PairingQrPayload` and exchanging 32-byte
 * ephemeral transport public keys (`P0-08`).
 */
class HpmLinkNsdDiscovery(
    context: Context,
    private val onPeerLocated: (peerName: String, host: String, port: Int) -> Unit,
    private val onError: (String) -> Unit,
) {
    private val nsdManager: NsdManager? = context.getSystemService(NsdManager::class.java)
    private var activeListener: NsdManager.DiscoveryListener? = null

    fun startDiscovery() {
        val manager = nsdManager ?: run {
            onError("NsdManager unavailable on this device.")
            return
        }
        if (activeListener != null) return

        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(regType: String) = Unit
            override fun onServiceLost(serviceInfo: NsdServiceInfo) = Unit
            override fun onDiscoveryStopped(serviceType: String) = Unit

            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                onError("mDNS discovery start failed (code $errorCode).")
                stopDiscovery()
            }

            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {
                activeListener = null
            }

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                if (!serviceInfo.serviceType.contains("_hpm-link")) return
                resolveService(manager, serviceInfo)
            }
        }
        activeListener = listener
        runCatching {
            manager.discoverServices(SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener)
        }.onFailure { err ->
            activeListener = null
            onError("Could not scan local LAN: ${err.message}")
        }
    }

    fun stopDiscovery() {
        val manager = nsdManager ?: return
        val listener = activeListener ?: return
        activeListener = null
        runCatching { manager.stopServiceDiscovery(listener) }
    }

    private fun resolveService(manager: NsdManager, info: NsdServiceInfo) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            runCatching {
                manager.registerServiceInfoCallback(
                    info,
                    { runnable -> runnable.run() },
                    object : NsdManager.ServiceInfoCallback {
                        override fun onServiceInfoCallbackRegistrationFailed(errorCode: Int) = Unit
                        override fun onServiceLost() = Unit
                        override fun onServiceInfoCallbackUnregistered() = Unit
                        override fun onServiceUpdated(updated: NsdServiceInfo) {
                            val host = updated.hostAddresses.firstOrNull()?.hostAddress ?: return
                            onPeerLocated(updated.serviceName, host, updated.port)
                            runCatching { manager.unregisterServiceInfoCallback(this) }
                        }
                    },
                )
            }
        } else {
            @Suppress("DEPRECATION")
            manager.resolveService(
                info,
                object : NsdManager.ResolveListener {
                    override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) = Unit
                    override fun onServiceResolved(resolved: NsdServiceInfo) {
                        val host = resolved.host?.hostAddress ?: return
                        onPeerLocated(resolved.serviceName, host, resolved.port)
                    }
                },
            )
        }
    }

    companion object {
        const val SERVICE_TYPE = "_hpm-link._tcp."
        private val qrJson = Json { ignoreUnknownKeys = true }

        /**
         * Strictly parses and validates a canonical `HPM-LINK/1` `PairingQrPayload` JSON string.
         */
        fun parsePairingQr(rawQr: String, nowUnixMs: Long? = null): Result<HpmLinkPairingQr> = runCatching {
            val trimmed = rawQr.trim()
            require(trimmed.isNotEmpty()) { "Paste or scan an HPM-LINK/1 pairing QR payload from Desktop." }
            val parsed = qrJson.decodeFromString<HpmLinkPairingQr>(trimmed)
            require(parsed.proto == "hpm-link/1") { "Unsupported protocol '${parsed.proto}' (expected hpm-link/1)." }
            require(parsed.deviceId.isNotBlank()) { "Missing required device_id." }
            require(parsed.deviceLabel.isNotBlank()) { "Missing required device_label." }
            require(parsed.initiatorPkBytes() != null) { "Invalid ephemeral_pk_hex (expected 32-byte / 64-hex key)." }
            require(parsed.sasSaltBytes() != null) { "Invalid sas_salt_hex (expected 16-byte / 32-hex salt)." }
            if (nowUnixMs != null && parsed.expiresAtUnixMs != null && nowUnixMs >= parsed.expiresAtUnixMs) {
                throw IllegalArgumentException("Pairing QR expired (E8101) \u2014 generate a fresh QR on Desktop.")
            }
            parsed
        }
    }
}
