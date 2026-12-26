package dev.hpm.glacier.push

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import dev.hpm.glacier.BuildConfig
import dev.hpm.glacier.design.GlacierAmountFormatter
import dev.hpm.glacier.notifications.LiveProgressNotifier
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.nio.charset.StandardCharsets
import java.security.InvalidKeyException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Zero-PII encrypted remote push envelope (`SPEC-17 §2.4`, `NAT-008`).
 *
 * Remote relays (operator self-hosted push relay / UnifiedPush / FCM) observe ONLY
 * opaque metadata + `ciphertext_b64` — NEVER cleartext wallet addresses, token balances,
 * protocol names, or transaction hashes.
 */
@Serializable
data class ZeroPiiPushEnvelope(
    @SerialName("notification_id") val notificationId: String,
    @SerialName("topic_kind") val topicKind: String, // "silent_sync" | "saga" | "signing" | "sentinel"
    @SerialName("tier") val tier: Int,               // 0..=4
    @SerialName("collapse_id") val collapseId: String,
    @SerialName("iv_b64") val ivB64: String,
    @SerialName("ciphertext_b64") val ciphertextB64: String,
)

@Serializable
data class DecryptedPushPayload(
    val title: String,
    val body: String,
    @SerialName("deep_link_host") val deepLinkHost: String = "review",
    @SerialName("contains_monetary_value") val containsMonetaryValue: Boolean = false,
)

sealed interface ZeroPiiValidationResult {
    data class Valid(val envelope: ZeroPiiPushEnvelope) : ZeroPiiValidationResult
    data class Rejected(val code: String, val reason: String) : ZeroPiiValidationResult
}

/**
 * Fail-closed wire validator enforcing `NAT-008` zero-PII push invariants.
 * Rejects any remote envelope containing cleartext 40-hex EVM addresses, 64-hex tx hashes,
 * currency symbols/amounts, or custody/key field names outside `ciphertext_b64`.
 */
object ZeroPiiPushGuard {
    const val ERR_EVM_ADDRESS_LEAK = "E8201"
    const val ERR_AMOUNT_LEAK = "E8202"
    const val ERR_CUSTODY_FIELD_LEAK = "E8203"
    const val ERR_INVALID_ENVELOPE = "E8204"
    const val ERR_INVALID_TIER = "E8205"

    private val ALLOWED_TOPICS = setOf("silent_sync", "saga", "signing", "sentinel")
    private val HEX_40_REGEX = Regex("0x[0-9a-fA-F]{40}")
    private val AMOUNT_REGEX = Regex(
        """(?i)(\$\s*\d|(?<![a-z0-9])\d[\d,.'’]*(?:\.\d+)?[\s_]*(?:usdc|usdt|eth|weth|wsteth|btc|cbbtc|dai|usd|eur|chf)(?![a-z0-9]))""",
    )
    private val BANNED_KEYS = listOf("private_key", "mnemonic", "seed_phrase", "wallet_address", "balance_usd")

    private val json = Json { ignoreUnknownKeys = false; isLenient = false }

    fun validateEnvelopeJson(rawEnvelopeJson: String): ZeroPiiValidationResult {
        val envelope = try {
            json.decodeFromString<ZeroPiiPushEnvelope>(rawEnvelopeJson)
        } catch (err: Exception) {
            return ZeroPiiValidationResult.Rejected(
                code = ERR_INVALID_ENVELOPE,
                reason = "Envelope failed strict schema check (unexpected cleartext fields rejected): ${err.message}",
            )
        }

        if (envelope.tier !in 0..4) {
            return ZeroPiiValidationResult.Rejected(
                code = ERR_INVALID_TIER,
                reason = "Notification tier ${envelope.tier} outside permitted range 0..4.",
            )
        }
        if (envelope.topicKind !in ALLOWED_TOPICS) {
            return ZeroPiiValidationResult.Rejected(
                code = ERR_INVALID_ENVELOPE,
                reason = "Unsupported topic_kind '${envelope.topicKind}'.",
            )
        }

        val cleartextFields = listOf(
            envelope.notificationId,
            envelope.topicKind,
            envelope.collapseId,
        )
        for (field in cleartextFields) {
            if (HEX_40_REGEX.containsMatchIn(field)) {
                return ZeroPiiValidationResult.Rejected(
                    code = ERR_EVM_ADDRESS_LEAK,
                    reason = "Cleartext 40-hex EVM address detected in push envelope metadata (NAT-008).",
                )
            }
            if (AMOUNT_REGEX.containsMatchIn(field)) {
                return ZeroPiiValidationResult.Rejected(
                    code = ERR_AMOUNT_LEAK,
                    reason = "Cleartext currency amount detected in push envelope metadata (NAT-008).",
                )
            }
        }
        val lowerRaw = rawEnvelopeJson.lowercase()
        for (banned in BANNED_KEYS) {
            if (lowerRaw.contains("\"$banned\"")) {
                return ZeroPiiValidationResult.Rejected(
                    code = ERR_CUSTODY_FIELD_LEAK,
                    reason = "Forbidden cleartext field '$banned' found in push envelope.",
                )
            }
        }
        if (envelope.ciphertextB64.isBlank() || envelope.ivB64.isBlank()) {
            return ZeroPiiValidationResult.Rejected(
                code = ERR_INVALID_ENVELOPE,
                reason = "Missing AEAD ciphertext or IV.",
            )
        }
        return ZeroPiiValidationResult.Valid(envelope)
    }

    /** Returns true if a plaintext string contains no 40-hex EVM address or raw currency figure. */
    fun containsNoCleartextPii(text: String): Boolean =
        !HEX_40_REGEX.containsMatchIn(text) && !AMOUNT_REGEX.containsMatchIn(text)
}

/**
 * Non-bothering notification fatigue limiter enforcing `NAT-010`:
 * - Maximum `2` Tier-2 Active pushes per rolling `3600 s` hour (excess coalesced via `collapse_id`).
 * - `90 s` multi-position correlation coalescing window.
 * - Tier-4 `Critical-Shield` bypasses cap strictly when explicitly opted in.
 */
class PushFatigueLimiter(
    private val maxTier2PerHour: Int = 2,
    private val coalesceWindowMs: Long = 90_000L,
    private val hourWindowMs: Long = 3_600_000L,
    private val maxTrackedCollapseIds: Int = DEFAULT_MAX_TRACKED_COLLAPSE_IDS,
) {
    init {
        require(maxTrackedCollapseIds > 0) { "maxTrackedCollapseIds must be positive" }
    }

    private val tier2Timestamps = ArrayDeque<Long>()
    // Insertion-ordered map; keys are re-inserted on accepted emission so monotonic clocks keep oldest at head.
    private val lastByCollapseId = LinkedHashMap<String, Long>(32, 0.75f, false)
    private var maxSeenNowUnixMs: Long = Long.MIN_VALUE
    private var insertionOrderMonotonic: Boolean = true

    @Synchronized
    fun trackedCollapseIdCount(): Int = lastByCollapseId.size

    private fun pruneExpiredLocked(nowUnixMs: Long) {
        if (lastByCollapseId.isEmpty()) {
            insertionOrderMonotonic = true
            return
        }
        if (nowUnixMs < maxSeenNowUnixMs) {
            insertionOrderMonotonic = false
        } else {
            maxSeenNowUnixMs = nowUnixMs
        }
        val it = lastByCollapseId.entries.iterator()
        while (it.hasNext()) {
            val entry = it.next()
            if ((nowUnixMs - entry.value) >= coalesceWindowMs) {
                it.remove()
            } else if (insertionOrderMonotonic) {
                break
            }
        }
        if (lastByCollapseId.isEmpty()) {
            insertionOrderMonotonic = true
        }
    }

    private fun recordCollapseLocked(collapseId: String, nowUnixMs: Long) {
        if (nowUnixMs < maxSeenNowUnixMs) {
            insertionOrderMonotonic = false
        } else {
            maxSeenNowUnixMs = nowUnixMs
        }
        lastByCollapseId.remove(collapseId)
        while (lastByCollapseId.size >= maxTrackedCollapseIds) {
            val oldest = lastByCollapseId.entries.iterator()
            if (!oldest.hasNext()) break
            oldest.next()
            oldest.remove()
        }
        lastByCollapseId[collapseId] = nowUnixMs
    }

    @Synchronized
    fun shouldEmit(
        tier: Int,
        collapseId: String,
        nowUnixMs: Long,
        criticalShieldOptIn: Boolean = false,
        quietHoursActive: Boolean = false,
    ): Boolean {
        if (tier == 0) return false // Silent background sync only
        if (tier == 4) return criticalShieldOptIn
        if (quietHoursActive && tier <= 2) return false

        pruneExpiredLocked(nowUnixMs)

        val prevCollapse = lastByCollapseId[collapseId]
        if (prevCollapse != null && (nowUnixMs - prevCollapse) < coalesceWindowMs) {
            return false
        }

        if (tier == 2) {
            while (tier2Timestamps.isNotEmpty() && (nowUnixMs - tier2Timestamps.first()) >= hourWindowMs) {
                tier2Timestamps.removeFirst()
            }
            if (tier2Timestamps.size >= maxTier2PerHour) {
                return false
            }
            tier2Timestamps.addLast(nowUnixMs)
        }

        recordCollapseLocked(collapseId, nowUnixMs)
        return true
    }

    companion object {
        const val DEFAULT_MAX_TRACKED_COLLAPSE_IDS: Int = 2_048
    }
}

/** Pluggable on-device AEAD decryption boundary backed by `AndroidKeyStore`. */
fun interface PushAeadDecryptor {
    fun decrypt(iv: ByteArray, ciphertextWithTag: ByteArray, aad: ByteArray): ByteArray
}

/**
 * Hardware-backed Android Keystore AES-256-GCM decryptor (`NAT-008`).
 * Key is generated inside `AndroidKeyStore` strictly for push payload decryption — NEVER an EVM key!
 */
object AndroidKeystorePushDecryptor : PushAeadDecryptor {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "dev.hpm.glacier.push.aead.v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val TAG_LENGTH_BITS = 128

    @Volatile
    private var cachedKey: SecretKey? = null
    private val keyLock = Any()

    private fun loadOrCreateKeyLocked(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    private fun getOrCreateKey(): SecretKey {
        cachedKey?.let { return it }
        return synchronized(keyLock) {
            cachedKey ?: loadOrCreateKeyLocked().also { cachedKey = it }
        }
    }

    private fun invalidateAndReloadKey(failedKey: SecretKey): SecretKey = synchronized(keyLock) {
        if (cachedKey === failedKey) {
            cachedKey = null
        }
        loadOrCreateKeyLocked().also { cachedKey = it }
    }

    override fun decrypt(iv: ByteArray, ciphertextWithTag: ByteArray, aad: ByteArray): ByteArray {
        val spec = GCMParameterSpec(TAG_LENGTH_BITS, iv)
        val key = getOrCreateKey()
        val cipher = Cipher.getInstance(TRANSFORMATION)
        try {
            cipher.init(Cipher.DECRYPT_MODE, key, spec)
        } catch (_: InvalidKeyException) {
            // Handle AndroidKeyStore key invalidation/rotation cleanly by reloading once.
            val reloaded = invalidateAndReloadKey(key)
            cipher.init(Cipher.DECRYPT_MODE, reloaded, spec)
        }
        cipher.updateAAD(aad)
        return cipher.doFinal(ciphertextWithTag)
    }
}

/**
 * BroadcastReceiver validating zero-PII remote push envelopes and decrypting strictly on-device.
 *
 * Security hardening (`P2-13`):
 * - Authenticates & AEAD-decrypts payloads **BEFORE** consuming [PushFatigueLimiter] quota so
 *   unauthenticated broadcasts can never exhaust legitimate Tier-2 notification slots.
 * - Defaults `criticalShieldOptIn` to `false` unless explicitly enabled in local preferences.
 * - Redacts BOTH title and body when monetary content is flagged or detected.
 */
class ZeroPiiPushReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        when (intent.action) {
            ACTION_E2EE_PUSH -> {
                val raw = intent.getStringExtra(EXTRA_ENVELOPE_JSON) ?: return
                val valid = ZeroPiiPushGuard.validateEnvelopeJson(raw) as? ZeroPiiValidationResult.Valid ?: return
                val env = valid.envelope

                // 1. Authenticate & AEAD-decrypt BEFORE mutating fatigue quota!
                val decrypted = runCatching {
                    val iv = Base64.decode(env.ivB64, Base64.DEFAULT)
                    val ct = Base64.decode(env.ciphertextB64, Base64.DEFAULT)
                    val aad = "${env.notificationId}:${env.topicKind}:${env.tier}".toByteArray(StandardCharsets.UTF_8)
                    val plaintext = AndroidKeystorePushDecryptor.decrypt(iv, ct, aad)
                    payloadJson.decodeFromString<DecryptedPushPayload>(String(plaintext, StandardCharsets.UTF_8))
                }.getOrNull() ?: return

                // 2. Enforce Tier-2 fatigue cap and explicit opt-in for Tier-4 Critical-Shield
                val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                val criticalOptIn = prefs.getBoolean(KEY_CRITICAL_SHIELD_OPT_IN, false)
                val appPrivacyRedacted = prefs.getBoolean(KEY_PRIVACY_REDACTED, false)
                if (!sharedLimiter.shouldEmit(env.tier, env.collapseId, System.currentTimeMillis(), criticalShieldOptIn = criticalOptIn)) {
                    return
                }

                val channel = when (env.topicKind) {
                    "sentinel" -> LiveProgressNotifier.CHANNEL_SENTINEL
                    "signing" -> LiveProgressNotifier.CHANNEL_SIGNING
                    "saga" -> LiveProgressNotifier.CHANNEL_SAGA
                    else -> LiveProgressNotifier.CHANNEL_PASSIVE
                }
                val mustRedact = appPrivacyRedacted ||
                    decrypted.containsMonetaryValue ||
                    !ZeroPiiPushGuard.containsNoCleartextPii(decrypted.title) ||
                    !ZeroPiiPushGuard.containsNoCleartextPii(decrypted.body)

                val safeTitle = if (mustRedact) {
                    GlacierAmountFormatter.redactMonetaryProse(decrypted.title, redacted = true)
                        .takeIf { ZeroPiiPushGuard.containsNoCleartextPii(it) }
                        ?: "Glacier Ledger alert"
                } else {
                    decrypted.title
                }
                val safeBody = if (mustRedact) {
                    "Open Glacier Ledger to review certified details."
                } else {
                    decrypted.body
                }

                LiveProgressNotifier.postDecryptedNotification(
                    context = context,
                    channelId = channel,
                    collapseId = env.collapseId,
                    title = safeTitle,
                    body = safeBody,
                    deepLinkHost = decrypted.deepLinkHost,
                    tier = env.tier,
                    privacyRedacted = mustRedact,
                )
            }

            // Deterministic harness hook invoked by AndroidEmulatorDriver in debug builds only.
            ACTION_TEST_NOTIFICATION -> {
                if (!BuildConfig.DEBUG) return
                val title = intent.getStringExtra("title") ?: return
                val body = intent.getStringExtra("body") ?: return
                if (!ZeroPiiPushGuard.containsNoCleartextPii("$title $body")) return
                LiveProgressNotifier.postDecryptedNotification(
                    context = context,
                    channelId = LiveProgressNotifier.CHANNEL_PASSIVE,
                    collapseId = "harness_test",
                    title = title,
                    body = body,
                    deepLinkHost = "review",
                    tier = 2,
                    privacyRedacted = false,
                )
            }
        }
    }

    companion object {
        const val ACTION_E2EE_PUSH = "dev.hpm.glacier.action.E2EE_PUSH"
        const val ACTION_TEST_NOTIFICATION = "io.hpm.TEST_NOTIFICATION"
        const val EXTRA_ENVELOPE_JSON = "envelope_json"
        const val PREFS_NAME = "glacier_push_prefs"
        const val KEY_CRITICAL_SHIELD_OPT_IN = "critical_shield_opt_in"
        const val KEY_PRIVACY_REDACTED = "privacy_redacted"
        private val payloadJson = Json { ignoreUnknownKeys = true }
        private val sharedLimiter = PushFatigueLimiter()
    }
}
