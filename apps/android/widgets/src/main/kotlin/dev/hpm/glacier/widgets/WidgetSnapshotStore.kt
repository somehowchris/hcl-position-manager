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
import java.nio.charset.StandardCharsets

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

    private val json = Json {
        ignoreUnknownKeys = true
        encodeDefaults = true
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
    ): GlacierWidgetSnapshot {
        val prefs = context.glacierWidgetDataStore.data.first()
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
     * Preserves widget-local redaction unless app-wide [GlacierWidgetSnapshot.globalPrivacyEnforced]
     * is active (in which case masking takes effect immediately).
     */
    suspend fun write(
        context: Context,
        snapshot: GlacierWidgetSnapshot,
        nowUnixMs: Long = System.currentTimeMillis(),
        forceImmediate: Boolean = false,
    ): Boolean {
        val encoded = json.encodeToString(snapshot)
        require(encoded.toByteArray(StandardCharsets.UTF_8).size <= GlacierWidgetSnapshot.MAX_SERIALIZED_BYTES) {
            "WidgetSnapshotV1 exceeded ${GlacierWidgetSnapshot.MAX_SERIALIZED_BYTES} byte ceiling"
        }
        var shouldUpdate = false
        context.glacierWidgetDataStore.edit { prefs ->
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
        }
        return shouldUpdate
    }

    /** Writes [snapshot] and updates all Glance widgets immediately when allowed by debounce/priority. */
    suspend fun publish(
        context: Context,
        snapshot: GlacierWidgetSnapshot,
        nowUnixMs: Long = System.currentTimeMillis(),
        forceImmediate: Boolean = false,
    ) {
        val shouldUpdate = write(
            context = context,
            snapshot = snapshot,
            nowUnixMs = nowUnixMs,
            forceImmediate = forceImmediate || snapshot.globalPrivacyEnforced,
        )
        if (shouldUpdate) {
            WidgetRefreshWorker.updateAllWidgets(context)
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
