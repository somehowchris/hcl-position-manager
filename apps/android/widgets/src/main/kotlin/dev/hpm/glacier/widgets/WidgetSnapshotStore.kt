package dev.hpm.glacier.widgets

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.longPreferencesKey
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import kotlinx.coroutines.flow.first
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

private val Context.glacierWidgetDataStore: DataStore<Preferences> by preferencesDataStore(
    name = "glacier_widget_snapshots",
)

/**
 * Atomic DataStore repository for Glance widgets enforcing:
 * - `SPEC-17 §3.2` `60 s` minimum debounce gate (bypassed strictly for `Critical-Shield` alerts or
 *   immediate privacy redaction enforcement).
 * - `2 min` (`120,000 ms`) auto-rehide privacy TTL on [GlacierNavWidget].
 * - App-wide global Privacy Mode dominance (`globalPrivacyEnforced == true` immediately masks all
 *   widgets and blocks local lock-screen un-redaction, `P2-13`).
 */
object WidgetSnapshotStore {
    const val MIN_UPDATE_DEBOUNCE_MS: Long = 60_000L
    const val PRIVACY_AUTO_REHIDE_MS: Long = GlacierWidgetSnapshot.PRIVACY_AUTO_REHIDE_MS
    const val CRITICAL_SEVERITY_LEVEL: Int = 3

    private val KEY_SNAPSHOT_JSON = stringPreferencesKey("widget_snapshot_v1_json")
    private val KEY_PRIVACY_REDACTED = booleanPreferencesKey("widget_privacy_redacted")
    private val KEY_GLOBAL_PRIVACY_ENFORCED = booleanPreferencesKey("widget_global_privacy_enforced")
    private val KEY_PRIVACY_REHIDE_AT_MS = longPreferencesKey("widget_privacy_auto_rehide_at_ms")
    private val KEY_LAST_PUSH_MS = longPreferencesKey("widget_last_push_unix_ms")
    private val KEY_PENDING_WIDGET_PUSH = booleanPreferencesKey("widget_pending_push")

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
    }

    /** Serializes [snapshot] using the canonical DataStore JSON codec. */
    fun encodeSnapshot(snapshot: GlacierWidgetSnapshot): String = json.encodeToString(snapshot)

    /** Exact UTF-8 encoded byte length matching `String.toByteArray(UTF_8).size` without allocation. */
    internal fun utf8ByteLength(value: String): Int {
        var bytes = 0
        var i = 0
        val len = value.length
        while (i < len) {
            val c = value[i]
            when {
                c.code < 0x80 -> bytes += 1
                c.code < 0x800 -> bytes += 2
                Character.isHighSurrogate(c) && i + 1 < len && Character.isLowSurrogate(value[i + 1]) -> {
                    bytes += 4
                    i += 1
                }
                Character.isSurrogate(c) -> bytes += 1
                else -> bytes += 3
            }
            i += 1
        }
        return bytes
    }

    private fun isWriteRedundant(
        prefs: Preferences,
        encoded: String,
        snapshot: GlacierWidgetSnapshot,
        nowUnixMs: Long,
        forceImmediate: Boolean,
    ): Boolean {
        if (forceImmediate) return false
        if (prefs[KEY_SNAPSHOT_JSON] != encoded) return false
        val prevGlobal = prefs[KEY_GLOBAL_PRIVACY_ENFORCED] ?: false
        if (prevGlobal != snapshot.globalPrivacyEnforced) return false
        if (snapshot.globalPrivacyEnforced) {
            if (prefs[KEY_PRIVACY_REDACTED] != true || prefs[KEY_PRIVACY_REHIDE_AT_MS] != null) {
                return false
            }
        } else if (prefs[KEY_PRIVACY_REDACTED] == null) {
            return false
        }
        // Default absent KEY_PENDING_WIDGET_PUSH to true so snapshots persisted by older builds
        // (before this flag existed) still receive a debounce-respecting widget refresh instead of
        // being treated as already delivered.
        val pendingPush = prefs[KEY_PENDING_WIDGET_PUSH] ?: true
        if (!pendingPush) {
            // Identical payload & privacy state are already persisted AND pushed to Glance.
            return true
        }
        // Payload has not yet been confirmed delivered to Glance: skip if still inside debounce
        // window, otherwise flush once eligible.
        val lastPush = prefs[KEY_LAST_PUSH_MS] ?: 0L
        return !shouldDispatchGlanceUpdate(
            lastPushUnixMs = lastPush,
            nowUnixMs = nowUnixMs,
            severityLevel = snapshot.sentinelSeverityLevel,
            forceImmediate = false,
        )
    }

    /** Pure debounce check suitable for JVM unit testing. */
    fun shouldDispatchGlanceUpdate(
        lastPushUnixMs: Long,
        nowUnixMs: Long,
        severityLevel: Int,
        forceImmediate: Boolean = false,
    ): Boolean {
        if (forceImmediate || severityLevel >= CRITICAL_SEVERITY_LEVEL) return true
        if (lastPushUnixMs <= 0L) return true
        return (nowUnixMs - lastPushUnixMs) >= MIN_UPDATE_DEBOUNCE_MS
    }

    /** Computes the auto-rehide deadline (`now + 120_000 ms`) when revealing balances. */
    fun computeAutoRehideDeadlineMs(nowUnixMs: Long, isRedacted: Boolean): Long? =
        if (isRedacted) null else nowUnixMs + PRIVACY_AUTO_REHIDE_MS

    suspend fun read(
        context: Context,
        nowUnixMs: Long = System.currentTimeMillis(),
    ): GlacierWidgetSnapshot = read(context.glacierWidgetDataStore, nowUnixMs)

    /** Reads the latest persisted snapshot directly from [dataStore]. */
    suspend fun read(
        dataStore: DataStore<Preferences>,
        nowUnixMs: Long = System.currentTimeMillis(),
    ): GlacierWidgetSnapshot {
        val prefs = dataStore.data.first()
        val raw = prefs[KEY_SNAPSHOT_JSON]
        val parsed = if (raw.isNullOrBlank()) {
            GlacierWidgetSnapshot()
        } else {
            runCatching { json.decodeFromString<GlacierWidgetSnapshot>(raw) }
                .getOrElse { GlacierWidgetSnapshot() }
        }
        val globalEnforced = prefs[KEY_GLOBAL_PRIVACY_ENFORCED] ?: parsed.globalPrivacyEnforced
        val redactedOverride = prefs[KEY_PRIVACY_REDACTED]
        val rehideAt = prefs[KEY_PRIVACY_REHIDE_AT_MS]?.takeIf { it > 0L }
        val expiredReveal = rehideAt != null && nowUnixMs >= rehideAt
        val effectiveRedacted = when {
            globalEnforced -> true
            expiredReveal -> true
            redactedOverride != null -> redactedOverride
            else -> parsed.privacyRedacted
        }
        return parsed.copy(
            globalPrivacyEnforced = globalEnforced,
            privacyRedacted = effectiveRedacted,
            privacyAutoRehideAtUnixMs = if (effectiveRedacted) null else rehideAt,
        )
    }

    /**
     * Persists a bounded `<= 32 KiB` snapshot and returns `true` when callers should invoke
     * `GlanceAppWidget.updateAll()` (honoring the 60s `SessionWorker` lock budget).
     *
     * Skips redundant DataStore disk writes when the serialized snapshot and effective privacy
     * flags already match the persisted state and delivery has been confirmed via
     * [markWidgetPushDelivered].
     *
     * Leaves `widget_pending_push` set to `true` until callers invoke [markWidgetPushDelivered]
     * after `updateAllWidgets()` completes, ensuring interrupted deliveries retry once eligible.
     *
     * Preserves widget-local redaction unless app-wide [GlacierWidgetSnapshot.globalPrivacyEnforced]
     * is active (in which case masking takes effect immediately).
     */
    suspend fun write(
        context: Context,
        snapshot: GlacierWidgetSnapshot,
        nowUnixMs: Long = System.currentTimeMillis(),
        forceImmediate: Boolean = false,
    ): Boolean = write(context.glacierWidgetDataStore, snapshot, nowUnixMs, forceImmediate)

    /** Persists [snapshot] directly to [dataStore], skipping redundant writes when unchanged. */
    suspend fun write(
        dataStore: DataStore<Preferences>,
        snapshot: GlacierWidgetSnapshot,
        nowUnixMs: Long = System.currentTimeMillis(),
        forceImmediate: Boolean = false,
    ): Boolean = writeEncoded(
        dataStore = dataStore,
        encoded = encodeSnapshot(snapshot),
        snapshot = snapshot,
        nowUnixMs = nowUnixMs,
        forceImmediate = forceImmediate,
    )

    internal suspend fun writeEncoded(
        context: Context,
        encoded: String,
        snapshot: GlacierWidgetSnapshot,
        nowUnixMs: Long = System.currentTimeMillis(),
        forceImmediate: Boolean = false,
    ): Boolean = writeEncoded(
        dataStore = context.glacierWidgetDataStore,
        encoded = encoded,
        snapshot = snapshot,
        nowUnixMs = nowUnixMs,
        forceImmediate = forceImmediate,
    )

    private suspend fun writeEncoded(
        dataStore: DataStore<Preferences>,
        encoded: String,
        snapshot: GlacierWidgetSnapshot,
        nowUnixMs: Long,
        forceImmediate: Boolean,
    ): Boolean {
        require(utf8ByteLength(encoded) <= GlacierWidgetSnapshot.MAX_SERIALIZED_BYTES) {
            "WidgetSnapshotV1 exceeded ${GlacierWidgetSnapshot.MAX_SERIALIZED_BYTES} byte ceiling"
        }
        val current = dataStore.data.first()
        if (isWriteRedundant(current, encoded, snapshot, nowUnixMs, forceImmediate)) {
            return false
        }
        var shouldUpdate = false
        dataStore.edit { prefs ->
            if (isWriteRedundant(prefs, encoded, snapshot, nowUnixMs, forceImmediate)) {
                shouldUpdate = false
                return@edit
            }
            val lastPush = prefs[KEY_LAST_PUSH_MS] ?: 0L
            val prevGlobal = prefs[KEY_GLOBAL_PRIVACY_ENFORCED] ?: false
            val privacyEscalated = snapshot.globalPrivacyEnforced && !prevGlobal
            shouldUpdate = shouldDispatchGlanceUpdate(
                lastPushUnixMs = lastPush,
                nowUnixMs = nowUnixMs,
                severityLevel = snapshot.sentinelSeverityLevel,
                forceImmediate = forceImmediate || privacyEscalated,
            )
            prefs[KEY_SNAPSHOT_JSON] = encoded
            prefs[KEY_GLOBAL_PRIVACY_ENFORCED] = snapshot.globalPrivacyEnforced
            if (snapshot.globalPrivacyEnforced) {
                prefs[KEY_PRIVACY_REDACTED] = true
                prefs.remove(KEY_PRIVACY_REHIDE_AT_MS)
            } else if (prefs[KEY_PRIVACY_REDACTED] == null) {
                prefs[KEY_PRIVACY_REDACTED] = snapshot.privacyRedacted
                val rehide = snapshot.privacyAutoRehideAtUnixMs
                if (rehide != null && !snapshot.privacyRedacted) {
                    prefs[KEY_PRIVACY_REHIDE_AT_MS] = rehide
                } else {
                    prefs.remove(KEY_PRIVACY_REHIDE_AT_MS)
                }
            }
            if (shouldUpdate) {
                prefs[KEY_LAST_PUSH_MS] = nowUnixMs
            }
            // Keep pending true until callers confirm Glance delivery via markWidgetPushDelivered(),
            // so process death or coroutine cancellation before updateAllWidgets() finishes still
            // retries after the 60s debounce window.
            prefs[KEY_PENDING_WIDGET_PUSH] = true
        }
        return shouldUpdate
    }

    /**
     * Marks [snapshotJson] as delivered to Glance widgets and updates the last-push timestamp,
     * ONLY if [snapshotJson] is still the latest snapshot persisted in DataStore.
     */
    suspend fun markWidgetPushDelivered(
        context: Context,
        snapshotJson: String,
        pushedAtEpochMs: Long = System.currentTimeMillis(),
    ) = markWidgetPushDelivered(
        dataStore = context.glacierWidgetDataStore,
        snapshotJson = snapshotJson,
        pushedAtEpochMs = pushedAtEpochMs,
    )

    /**
     * Marks [snapshot] as delivered to Glance widgets, ONLY if it is still the latest snapshot
     * persisted in DataStore.
     */
    suspend fun markWidgetPushDelivered(
        context: Context,
        snapshot: GlacierWidgetSnapshot,
        pushedAtEpochMs: Long = System.currentTimeMillis(),
    ) = markWidgetPushDelivered(
        dataStore = context.glacierWidgetDataStore,
        snapshotJson = encodeSnapshot(snapshot),
        pushedAtEpochMs = pushedAtEpochMs,
    )

    /**
     * Marks [snapshot] as delivered to Glance widgets directly in [dataStore], ONLY if it is still
     * the latest snapshot persisted in [dataStore].
     */
    suspend fun markWidgetPushDelivered(
        dataStore: DataStore<Preferences>,
        snapshot: GlacierWidgetSnapshot,
        pushedAtEpochMs: Long = System.currentTimeMillis(),
    ) = markWidgetPushDelivered(
        dataStore = dataStore,
        snapshotJson = encodeSnapshot(snapshot),
        pushedAtEpochMs = pushedAtEpochMs,
    )

    /**
     * Marks [snapshotJson] as delivered to Glance widgets directly in [dataStore], ONLY if the
     * currently stored JSON still equals [snapshotJson] (preventing a stale completion from
     * clearing a newer concurrent write).
     */
    suspend fun markWidgetPushDelivered(
        dataStore: DataStore<Preferences>,
        snapshotJson: String,
        pushedAtEpochMs: Long = System.currentTimeMillis(),
    ) {
        dataStore.edit { prefs ->
            if (prefs[KEY_SNAPSHOT_JSON] == snapshotJson) {
                prefs[KEY_PENDING_WIDGET_PUSH] = false
                val prevLastPush = prefs[KEY_LAST_PUSH_MS] ?: 0L
                if (pushedAtEpochMs > prevLastPush) {
                    prefs[KEY_LAST_PUSH_MS] = pushedAtEpochMs
                }
            }
        }
    }

    /** Writes [snapshot] and updates all Glance widgets immediately when allowed by debounce/priority. */
    suspend fun publish(
        context: Context,
        snapshot: GlacierWidgetSnapshot,
        nowUnixMs: Long = System.currentTimeMillis(),
        forceImmediate: Boolean = false,
    ) {
        val encoded = encodeSnapshot(snapshot)
        val shouldUpdate = writeEncoded(
            dataStore = context.glacierWidgetDataStore,
            encoded = encoded,
            snapshot = snapshot,
            nowUnixMs = nowUnixMs,
            forceImmediate = forceImmediate || snapshot.globalPrivacyEnforced,
        )
        if (shouldUpdate) {
            WidgetRefreshWorker.updateAllWidgets(context)
            markWidgetPushDelivered(
                dataStore = context.glacierWidgetDataStore,
                snapshotJson = encoded,
                pushedAtEpochMs = nowUnixMs,
            )
        }
    }

    /**
     * Toggles widget privacy redaction. When app-wide [KEY_GLOBAL_PRIVACY_ENFORCED] is active,
     * refuses local reveal and keeps widgets masked (`P2-13`). Otherwise, stamps a mandatory
     * 2-minute (`120_000 ms`) auto-rehide deadline when revealing.
     */
    suspend fun togglePrivacyRedaction(
        context: Context,
        nowUnixMs: Long = System.currentTimeMillis(),
    ): Boolean {
        var next = true
        context.glacierWidgetDataStore.edit { prefs ->
            val globalEnforced = prefs[KEY_GLOBAL_PRIVACY_ENFORCED] ?: false
            if (globalEnforced) {
                next = true
                prefs[KEY_PRIVACY_REDACTED] = true
                prefs.remove(KEY_PRIVACY_REHIDE_AT_MS)
            } else {
                val current = prefs[KEY_PRIVACY_REDACTED] ?: true
                next = !current
                prefs[KEY_PRIVACY_REDACTED] = next
                val deadline = computeAutoRehideDeadlineMs(nowUnixMs, next)
                if (deadline != null) {
                    prefs[KEY_PRIVACY_REHIDE_AT_MS] = deadline
                } else {
                    prefs.remove(KEY_PRIVACY_REHIDE_AT_MS)
                }
            }
        }
        return next
    }

    /** Forces redaction back ON after the 2-minute auto-rehide window elapses. */
    suspend fun enforcePrivacyAutoRehide(
        context: Context,
        nowUnixMs: Long = System.currentTimeMillis(),
    ): Boolean {
        var didRehide = false
        context.glacierWidgetDataStore.edit { prefs ->
            val rehideAt = prefs[KEY_PRIVACY_REHIDE_AT_MS]
            if (rehideAt != null && nowUnixMs >= rehideAt) {
                prefs[KEY_PRIVACY_REDACTED] = true
                prefs.remove(KEY_PRIVACY_REHIDE_AT_MS)
                didRehide = true
            }
        }
        return didRehide
    }
}
