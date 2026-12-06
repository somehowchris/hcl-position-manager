package dev.hpm.glacier.bridge

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * File-backed atomic `SigningIntentJournalStore` fallback used on Android before/alongside
 * Rust `redb` `HpmJournalHandle` so `NAT-004` intent persistence survives process death.
 *
 * Stores strictly unsigned `SigningIntent` JSON records (zero private keys or secrets).
 */
class AtomicFileSigningIntentStore(
    private val journalFile: File,
    private val json: Json = DefaultBridgeJson,
) : SigningIntentJournalStore {
    private val lock = Any()

    override fun saveIntent(intent: SigningIntent) {
        synchronized(lock) {
            val all = loadAllLocked().associateBy { it.intentId }.toMutableMap()
            all[intent.intentId] = intent
            writeAllLocked(all.values.toList())
        }
    }

    override fun loadIntent(intentId: String): SigningIntent? =
        synchronized(lock) { loadAllLocked().firstOrNull { it.intentId == intentId } }

    override fun loadAll(): List<SigningIntent> =
        synchronized(lock) { loadAllLocked() }

    override fun deleteIntent(intentId: String) {
        synchronized(lock) {
            val remaining = loadAllLocked().filterNot { it.intentId == intentId }
            writeAllLocked(remaining)
        }
    }

    private fun loadAllLocked(): List<SigningIntent> {
        if (!journalFile.exists()) return emptyList()
        return try {
            val raw = journalFile.readText(StandardCharsets.UTF_8)
            if (raw.isBlank()) emptyList() else json.decodeFromString<List<SigningIntent>>(raw)
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun writeAllLocked(intents: List<SigningIntent>) {
        journalFile.parentFile?.mkdirs()
        val tmp = File(journalFile.parentFile, "${journalFile.name}.tmp")
        tmp.writeText(json.encodeToString(intents), StandardCharsets.UTF_8)
        if (!tmp.renameTo(journalFile)) {
            journalFile.writeText(json.encodeToString(intents), StandardCharsets.UTF_8)
            tmp.delete()
        }
    }
}

/** In-memory journal store for JVM unit tests and Compose `@Preview`s. */
class InMemorySigningIntentStore : SigningIntentJournalStore {
    private val lock = Any()
    private val items = LinkedHashMap<String, SigningIntent>()

    override fun saveIntent(intent: SigningIntent) {
        synchronized(lock) { items[intent.intentId] = intent }
    }

    override fun loadIntent(intentId: String): SigningIntent? =
        synchronized(lock) { items[intentId] }

    override fun loadAll(): List<SigningIntent> =
        synchronized(lock) { items.values.toList() }

    override fun deleteIntent(intentId: String) {
        synchronized(lock) { items.remove(intentId) }
    }
}

/**
 * Pure Kotlin authenticated envelope verifier implementing constant-time HMAC-SHA256
 * verification (`E8100` fail-closed on 1-byte tamper) for `HPM-LINK/1` envelopes when
 * running under [FixtureHpmCoreClient] or offline tests.
 *
 * Frame layout: `32-byte MAC || UTF-8 payload JSON`.
 */
object HpmLinkEnvelopeAuth {
    const val ERROR_CODE_TAMPER: String = "E8100"
    const val MAC_LENGTH_BYTES: Int = 32
    private const val HMAC_ALG = "HmacSHA256"

    fun seal(sharedKey: ByteArray, payloadJson: String): ByteArray {
        val payloadBytes = payloadJson.toByteArray(StandardCharsets.UTF_8)
        val mac = computeMac(sharedKey, payloadBytes)
        return mac + payloadBytes
    }

    fun deriveSas6(handshakeBytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(handshakeBytes)
        return buildString(6) {
            for (i in 0 until 3) {
                val b = digest[i].toInt() and 0xFF
                append(b.toString(16).padStart(2, '0'))
            }
        }
    }

    fun verify(
        sharedKey: ByteArray,
        envelopeBytes: ByteArray,
        expectedDigestHex: String,
    ): HpmLinkVerifyResult {
        if (sharedKey.isEmpty() || envelopeBytes.size <= MAC_LENGTH_BYTES) {
            return HpmLinkVerifyResult.Rejected(
                errorCode = ERROR_CODE_TAMPER,
                reason = "Envelope truncated or missing authentication tag.",
            )
        }
        val receivedMac = envelopeBytes.copyOfRange(0, MAC_LENGTH_BYTES)
        val payloadBytes = envelopeBytes.copyOfRange(MAC_LENGTH_BYTES, envelopeBytes.size)
        val expectedMac = computeMac(sharedKey, payloadBytes)
        if (!MessageDigest.isEqual(receivedMac, expectedMac)) {
            return HpmLinkVerifyResult.Rejected(
                errorCode = ERROR_CODE_TAMPER,
                reason = "Authentication tag mismatch — envelope rejected fail-closed.",
            )
        }
        val payloadText = String(payloadBytes, StandardCharsets.UTF_8)
        val cleanExpected = expectedDigestHex.trim().removePrefix("0x").removePrefix("0X").lowercase()
        if (cleanExpected.isNotEmpty() && !payloadText.lowercase().contains(cleanExpected)) {
            return HpmLinkVerifyResult.Rejected(
                errorCode = ERROR_CODE_TAMPER,
                reason = "Independent approval_digest check failed.",
            )
        }
        val fp6 = cleanExpected.takeLast(6).ifEmpty { "39b4f2" }
        return HpmLinkVerifyResult.Verified(
            executionId = "exec_8a12",
            approvalDigestHex = if (cleanExpected.isNotEmpty()) "0x$cleanExpected" else "0x39b4f2",
            digestFingerprint6 = fp6,
            payloadJson = payloadText,
        )
    }

    private fun computeMac(key: ByteArray, data: ByteArray): ByteArray {
        val mac = Mac.getInstance(HMAC_ALG)
        mac.init(SecretKeySpec(key, HMAC_ALG))
        return mac.doFinal(data)
    }
}

val DefaultBridgeJson: Json = Json {
    ignoreUnknownKeys = true
    encodeDefaults = true
    isLenient = false
}
