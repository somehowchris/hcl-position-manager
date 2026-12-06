package dev.hpm.glacier.link

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.Build
import dev.hpm.glacier.bridge.HpmLinkEnvelopeAuth
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.nio.charset.StandardCharsets

/**
 * Pairing QR payload emitted by Linux/Windows GPUI Desktop (`SPEC-17 §4.2`, `NAT-009`).
 * Strictly carries transport-auth public keys — NEVER EVM private keys (`INV-CLI-06`).
 */
@Serializable
data class HpmLinkPairingQr(
    @SerialName("proto") val proto: String,
    @SerialName("device_name") val deviceName: String = "desktop-workstation",
    @SerialName("platform") val platform: String = "Linux Desktop",
    @SerialName("device_ephemeral_x25519_pk") val ephemeralPkHex: String,
    @SerialName("sas_salt") val sasSaltHex: String,
    @SerialName("lan_mdns_service") val lanMdnsService: String = HpmLinkNsdDiscovery.SERVICE_TYPE,
    @SerialName("host") val host: String = "192.168.1.42",
    @SerialName("port") val port: Int = 47812,
    @SerialName("self_hosted_relay_url") val selfHostedRelayUrl: String? = null,
)

/**
 * Local zero-cloud mDNS/NSD discovery controller for `_hpm-link._tcp.` (`ADR-001`, `NAT-009`).
 */
class HpmLinkNsdDiscovery(
    context: Context,
    private val onPeerResolved: (peerName: String, host: String, port: Int, sasCode6: String) -> Unit,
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
                            val sas = HpmLinkEnvelopeAuth.deriveSas6(
                                "${updated.serviceName}:$host:${updated.port}".toByteArray(StandardCharsets.UTF_8),
                            )
                            onPeerResolved(updated.serviceName, host, updated.port, sas)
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
                        val sas = HpmLinkEnvelopeAuth.deriveSas6(
                            "${resolved.serviceName}:$host:${resolved.port}".toByteArray(StandardCharsets.UTF_8),
                        )
                        onPeerResolved(resolved.serviceName, host, resolved.port, sas)
                    }
                },
            )
        }
    }

    companion object {
        const val SERVICE_TYPE = "_hpm-link._tcp."
        private val qrJson = Json { ignoreUnknownKeys = true }

        fun parsePairingQr(rawQr: String): Result<HpmLinkPairingQr> = runCatching {
            val parsed = qrJson.decodeFromString<HpmLinkPairingQr>(rawQr.trim())
            require(parsed.proto == "hpm-link/1") { "Unsupported protocol '${parsed.proto}' (expected hpm-link/1)" }
            require(parsed.ephemeralPkHex.length >= 16) { "Invalid ephemeral X25519 public key" }
            parsed
        }
    }
}
