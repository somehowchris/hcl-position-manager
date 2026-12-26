package dev.hpm.glacier.bridge

import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileTime
import java.security.MessageDigest
import java.util.Collections
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Fail-closed exception thrown when durable signing-intent journal I/O fails (`P0-05`, `NAT-004`). */
open class SigningJournalException(message: String, cause: Throwable? = null) : IOException(message, cause)

/** Thrown when the durable signing-intent journal on disk cannot be parsed cleanly (never silently wiped!). */
class SigningJournalCorruptionException(message: String, cause: Throwable? = null) :
    SigningJournalException(message, cause)

/**
 * File-backed fail-closed atomic [SigningIntentJournalStore] (`NAT-004`, `P0-05`).
 *
 * Writes strictly unsigned [SigningIntent] JSON records (zero private keys or secrets) using
 * write-temp -> `fsync` (`FileDescriptor.sync()`) -> `ATOMIC_MOVE` rename. Never silently
 * swallows write errors or journal corruption!
 *
 * Maintains a synchronized write-through in-memory cache validated against on-disk
 * [BasicFileAttributes] (`lastModifiedTime`, `size`, `fileKey`) so repeated reads avoid redundant
 * disk I/O and JSON decoding while any external modification, replacement, deletion, or corruption
 * immediately invalidates and reloads from disk.
 */
class AtomicFileSigningIntentStore(
    private val journalFile: File,
    private val json: Json = DefaultBridgeJson,
) : SigningIntentJournalStore {
    private val lock = Any()
    private var cacheValid: Boolean = false
    private var cachedFileExists: Boolean = false
    private var cachedLastModified: FileTime? = null
    private var cachedFileSize: Long = -1L
    private var cachedFileKey: Any? = null
    private var cachedById: LinkedHashMap<String, SigningIntent> = LinkedHashMap()
    private var cachedList: List<SigningIntent> = emptyList()

    override fun saveIntent(intent: SigningIntent) {
        synchronized(lock) {
            ensureCacheLocked()
            val nextById = LinkedHashMap<String, SigningIntent>(cachedList.size + 1)
            for (existing in cachedList) {
                nextById[existing.intentId] = existing
            }
            nextById[intent.intentId] = intent
            val nextList = ArrayList<SigningIntent>(nextById.values)
            try {
                writeAllLocked(nextList)
            } catch (err: Throwable) {
                invalidateCacheLocked()
                throw err
            }
            updateCacheAfterWriteLocked(nextById, nextList)
        }
    }

    override fun loadIntent(intentId: String): SigningIntent? =
        synchronized(lock) {
            ensureCacheLocked()
            cachedById[intentId]
        }

    override fun loadAll(): List<SigningIntent> =
        synchronized(lock) {
            ensureCacheLocked()
            cachedList
        }

    override fun deleteIntent(intentId: String) {
        synchronized(lock) {
            ensureCacheLocked()
            val nextList = cachedList.filterNot { it.intentId == intentId }
            try {
                writeAllLocked(nextList)
            } catch (err: Throwable) {
                invalidateCacheLocked()
                throw err
            }
            val nextById = LinkedHashMap<String, SigningIntent>(nextList.size * 2)
            for (item in nextList) {
                if (!nextById.containsKey(item.intentId)) {
                    nextById[item.intentId] = item
                }
            }
            updateCacheAfterWriteLocked(nextById, nextList)
        }
    }

    private fun invalidateCacheLocked() {
        cacheValid = false
        cachedFileExists = false
        cachedLastModified = null
        cachedFileSize = -1L
        cachedFileKey = null
        cachedById = LinkedHashMap()
        cachedList = emptyList()
    }

    private fun readFileAttrsOrNull(): BasicFileAttributes? = try {
        Files.readAttributes(journalFile.toPath(), BasicFileAttributes::class.java)
    } catch (_: NoSuchFileException) {
        null
    } catch (err: IOException) {
        throw SigningJournalException("Failed to read signing journal ${journalFile.name}: ${err.message}", err)
    }

    private fun ensureCacheLocked() {
        val attrs = readFileAttrsOrNull()
        if (attrs == null) {
            if (!cacheValid || cachedFileExists) {
                cachedById = LinkedHashMap()
                cachedList = emptyList()
                cachedFileExists = false
                cachedLastModified = null
                cachedFileSize = -1L
                cachedFileKey = null
                cacheValid = true
            }
            return
        }
        if (
            cacheValid &&
            cachedFileExists &&
            attrs.size() == cachedFileSize &&
            attrs.lastModifiedTime() == cachedLastModified &&
            attrs.fileKey() == cachedFileKey
        ) {
            return
        }

        // Invalidate before reading so corrupt or unreadable journals are never cached.
        invalidateCacheLocked()
        val loaded = readAndParseJournalLocked()
        val byId = LinkedHashMap<String, SigningIntent>(loaded.size * 2)
        for (item in loaded) {
            if (!byId.containsKey(item.intentId)) {
                byId[item.intentId] = item
            }
        }
        val immutableList = if (loaded.isEmpty()) emptyList() else Collections.unmodifiableList(ArrayList(loaded))
        cachedById = byId
        cachedList = immutableList

        val postAttrs = runCatching {
            Files.readAttributes(journalFile.toPath(), BasicFileAttributes::class.java)
        }.getOrNull()
        if (
            postAttrs != null &&
            postAttrs.size() == attrs.size() &&
            postAttrs.lastModifiedTime() == attrs.lastModifiedTime() &&
            postAttrs.fileKey() == attrs.fileKey()
        ) {
            cachedFileExists = true
            cachedLastModified = postAttrs.lastModifiedTime()
            cachedFileSize = postAttrs.size()
            cachedFileKey = postAttrs.fileKey()
            cacheValid = true
        }
    }

    private fun updateCacheAfterWriteLocked(
        byId: LinkedHashMap<String, SigningIntent>,
        list: List<SigningIntent>,
    ) {
        val attrs = runCatching {
            Files.readAttributes(journalFile.toPath(), BasicFileAttributes::class.java)
        }.getOrNull()
        if (attrs != null) {
            cachedById = byId
            cachedList = if (list.isEmpty()) emptyList() else Collections.unmodifiableList(list)
            cachedFileExists = true
            cachedLastModified = attrs.lastModifiedTime()
            cachedFileSize = attrs.size()
            cachedFileKey = attrs.fileKey()
            cacheValid = true
        } else {
            invalidateCacheLocked()
        }
    }

    private fun readAndParseJournalLocked(): List<SigningIntent> {
        if (!journalFile.exists()) return emptyList()
        val raw = try {
            journalFile.readText(StandardCharsets.UTF_8)
        } catch (err: IOException) {
            throw SigningJournalException("Failed to read signing journal ${journalFile.name}: ${err.message}", err)
        }
        if (raw.isBlank()) return emptyList()
        return try {
            json.decodeFromString<List<SigningIntent>>(raw)
        } catch (err: Exception) {
            throw SigningJournalCorruptionException(
                "Durable signing journal is corrupt and cannot be parsed safely (${err.message}).",
                err,
            )
        }
    }

    private fun writeAllLocked(intents: List<SigningIntent>) {
        val parent = journalFile.parentFile
        if (parent != null && !parent.exists() && !parent.mkdirs()) {
            throw SigningJournalException("Unable to create signing journal directory: ${parent.absolutePath}")
        }
        val bytes = json.encodeToString(intents).toByteArray(StandardCharsets.UTF_8)
        val tmp = File(parent ?: File("."), "${journalFile.name}.tmp")
        try {
            FileOutputStream(tmp).use { fos ->
                fos.write(bytes)
                fos.flush()
                fos.fd.sync()
            }
            try {
                Files.move(
                    tmp.toPath(),
                    journalFile.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(
                    tmp.toPath(),
                    journalFile.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                )
            }
        } catch (err: Exception) {
            runCatching { tmp.delete() }
            if (err is SigningJournalException) throw err
            throw SigningJournalException("Durable signing journal commit failed: ${err.message}", err)
        }
    }
}

/**
 * Rust `redb` (`Durability::Immediate`) journal store backed by [HpmJournalBridge] (`NAT-004`).
 */
class UniFfiSigningIntentStore(
    private val journalBridge: HpmJournalBridge,
    private val json: Json = DefaultBridgeJson,
) : SigningIntentJournalStore, AutoCloseable {
    private val lock = Any()

    override fun saveIntent(intent: SigningIntent) {
        synchronized(lock) {
            try {
                val recordJson = RustWireAdapter.encodeSigningIntentRecord(intent).toString()
                journalBridge.recordPreparedJson(recordJson)
                when (intent.status) {
                    SigningIntentStatus.HANDED_OFF_TO_EXTERNAL_WALLET -> {
                        journalBridge.recordHandoff(intent.intentId, intent.updatedAtUnixMs.coerceAtLeast(1L))
                    }
                    SigningIntentStatus.WALLET_REJECTED -> {
                        journalBridge.recordWalletRejected(
                            intent.intentId,
                            intent.updatedAtUnixMs.coerceAtLeast(1L),
                            intent.note ?: "Rejected in external wallet",
                        )
                    }
                    SigningIntentStatus.RECONCILING_ON_CHAIN -> {
                        journalBridge.beginReconciliation(intent.intentId, intent.updatedAtUnixMs.coerceAtLeast(1L))
                    }
                    SigningIntentStatus.EXPIRED -> {
                        journalBridge.markExpired(
                            intent.intentId,
                            intent.updatedAtUnixMs.coerceAtLeast(1L),
                            intent.note ?: "Expired",
                        )
                    }
                    else -> Unit
                }
            } catch (err: Exception) {
                throw SigningJournalException("Rust redb journal persist failed: ${err.message}", err)
            }
        }
    }

    override fun loadIntent(intentId: String): SigningIntent? = synchronized(lock) {
        try {
            val raw = journalBridge.getIntentJson(intentId) ?: return@synchronized null
            val obj = json.parseToJsonElement(raw) as? JsonObject
                ?: throw SigningJournalCorruptionException("Malformed intent JSON in redb journal for $intentId")
            RustWireAdapter.decodeSigningIntentRecord(obj)
        } catch (err: SigningJournalException) {
            throw err
        } catch (err: Exception) {
            throw SigningJournalCorruptionException("Failed to load intent $intentId from redb journal: ${err.message}", err)
        }
    }

    override fun loadAll(): List<SigningIntent> = synchronized(lock) {
        decodeIntentArray(journalBridge.listAllIntentsJson())
    }

    override fun loadPending(): List<SigningIntent> = synchronized(lock) {
        decodeIntentArray(journalBridge.listPendingIntentsJson())
    }

    override fun deleteIntent(intentId: String) {
        // Durable redb audit log is append-only; terminal intents remain archived safely.
    }

    override fun close() {
        journalBridge.close()
    }

    private fun decodeIntentArray(rawJson: String): List<SigningIntent> {
        return try {
            val arr = json.parseToJsonElement(rawJson) as? JsonArray
                ?: throw SigningJournalCorruptionException("Expected JSON array from redb journal")
            arr.mapNotNull { el ->
                (el as? JsonObject)?.let { RustWireAdapter.decodeSigningIntentRecord(it) }
            }
        } catch (err: SigningJournalException) {
            throw err
        } catch (err: Exception) {
            throw SigningJournalCorruptionException("Failed to decode redb journal list: ${err.message}", err)
        }
    }
}

/** In-memory journal store for JVM unit tests and Compose `@Preview`s. */
class InMemorySigningIntentStore(
    private val failWritesWithMessage: String? = null,
) : SigningIntentJournalStore {
    private val lock = Any()
    private val items = LinkedHashMap<String, SigningIntent>()

    override fun saveIntent(intent: SigningIntent) {
        synchronized(lock) {
            if (failWritesWithMessage != null) {
                throw SigningJournalException(failWritesWithMessage)
            }
            items[intent.intentId] = intent
        }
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
 * verification (`E8100` fail-closed on 1-byte tamper) and canonical BLAKE3 SAS derivation
 * for `HPM-LINK/1` envelopes when running in stub/offline tests.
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

    /** Canonical 6-char BLAKE3 visual SAS matching `hpm_app_core::link::derive_visual_sas`. */
    fun deriveVisualSas(
        initiatorPk: ByteArray,
        responderPk: ByteArray,
        sasSalt: ByteArray,
    ): String = Blake3.deriveVisualSas(initiatorPk, responderPk, sasSalt)

    /** Deterministic 6-char lowercase hex SAS over arbitrary handshake bytes using BLAKE3. */
    fun deriveSas6(handshakeBytes: ByteArray): String {
        val digest = Blake3.hash(handshakeBytes)
        return Blake3.toLowerHex(digest.copyOfRange(0, 3))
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
                reason = "Authentication tag mismatch \u2014 envelope rejected fail-closed.",
            )
        }
        val payloadText = String(payloadBytes, StandardCharsets.UTF_8)
        val parsed = try {
            DefaultBridgeJson.parseToJsonElement(payloadText) as? JsonObject
        } catch (_: Exception) {
            null
        } ?: return HpmLinkVerifyResult.Rejected(
            errorCode = ERROR_CODE_TAMPER,
            reason = "Envelope payload is not a valid JSON object.",
        )

        val actualExecutionId = (parsed["execution_id"] as? JsonPrimitive)
            ?.takeIf { it.isString }?.content?.trim().orEmpty()
        val actualDigest = (parsed["approval_digest"] as? JsonPrimitive)
            ?.takeIf { it.isString }?.content?.trim().orEmpty()
        if (actualExecutionId.isEmpty() || actualDigest.isEmpty()) {
            return HpmLinkVerifyResult.Rejected(
                errorCode = ERROR_CODE_TAMPER,
                reason = "Envelope payload missing required execution_id or approval_digest.",
            )
        }

        val cleanActual = actualDigest.removePrefix("0x").removePrefix("0X").lowercase()
        val cleanExpected = expectedDigestHex.trim().removePrefix("0x").removePrefix("0X").lowercase()
        val digestMatches = cleanExpected.isEmpty() ||
            cleanActual == cleanExpected ||
            (cleanExpected.length == 6 && cleanActual.endsWith(cleanExpected))
        if (!digestMatches) {
            return HpmLinkVerifyResult.Rejected(
                errorCode = ERROR_CODE_TAMPER,
                reason = "Independent approval_digest check failed.",
            )
        }
        val fp6 = cleanActual.takeLast(6)
        return HpmLinkVerifyResult.Verified(
            executionId = actualExecutionId,
            approvalDigestHex = "0x$cleanActual",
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
