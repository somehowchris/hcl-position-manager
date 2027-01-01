package dev.hpm.glacier.bridge

import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.SerializationException
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.decodeFromJsonElement
import kotlinx.serialization.json.put
import java.math.BigInteger

/**
 * Explicit wire-schema adapter translating between canonical `snake_case` Rust `hpm-app-core`
 * JSON payloads (`crates/hpm-app-core/src/{model,engine,format,intel,saga,signing_journal,link}.rs`)
 * and Kotlin presentation models in [HpmCoreModels].
 *
 * Strictly fail-closed: missing or malformed required wire keys throw [SerializationException]
 * instead of silently falling back to stale fixture state (`ADR-031`, `NAT-002`, `NAT-004`).
 */
object RustWireAdapter {

    private val MIN_LONG_BI = BigInteger.valueOf(Long.MIN_VALUE)
    private val MAX_LONG_BI = BigInteger.valueOf(Long.MAX_VALUE)

    /**
     * Decodes a canonical Rust `hpm_app_core::model::ViewModelSnapshot` JSON string.
     *
     * @throws SerializationException when any required wire key is absent or has an unexpected type.
     */
    fun decodeSnapshot(
        rawJson: String,
        json: Json = DefaultBridgeJson,
        selectedWalletOverride: ExternalWalletKind? = null,
    ): ViewModelSnapshot {
        val root = parseObject(rawJson, json, "ViewModelSnapshot")
        val revision = root.reqLong("revision")
        val sliceRevs = decodeSliceRevisions(root.reqObj("slice_revs"))

        val shellObj = root.reqObj("shell")
        val reviewObj = root.reqObj("review")
        val railMapObj = root.reqObj("rail_map")
        val strataObj = root.reqObj("strata")
        val fleetObj = root.reqObj("fleet")
        val historyObj = root.reqObj("history")
        val scoreObj = root.reqObj("score")
        val sentinelObj = root.reqObj("sentinel")
        val sagaObj = root.reqObj("saga")
        val handoffObj = root.reqObj("signing_handoff")

        val connectivity = decodeConnectivity(shellObj.reqStr("connectivity"))
        val nowUnixMs = shellObj.reqLong("now_unix_ms")
        val fixtureMode = shellObj.optBool("fixture_mode", default = false)
        val operatingMode = shellObj.optStrOrNull("operating_mode")?.let(::decodeOperatingMode)
            ?: if (fixtureMode) OperatingMode.DEMO_LOCKED else OperatingMode.OFFLINE_UNCONFIGURED

        val handoff = decodeSigningHandoffSlice(handoffObj, json, selectedWalletOverride)
        val sagas = decodeSagaSlice(sagaObj, nowUnixMs)
        val sentinel = decodeSentinelSlice(sentinelObj, nowUnixMs, json)
        val shell = decodeShellSlice(
            obj = shellObj,
            connectivity = connectivity,
            operatingMode = operatingMode,
            nowUnixMs = nowUnixMs,
            fixtureMode = fixtureMode,
            linkSessions = decodeLinkSessions(handoffObj),
            unreadSentinelCount = sentinelObj.optInt(
                "unresolved_count",
                sentinelObj.optInt("unacknowledged_count", sentinel.alerts.count { !it.resolved }),
            ),
            activeSagaCount = sagaObj.optInt("active_count", sagas.activeSagas.size),
        )
        val review = decodeReviewSlice(
            obj = reviewObj,
            connectivity = connectivity,
            operatingMode = operatingMode,
            fixtureMode = fixtureMode,
            nowUnixMs = nowUnixMs,
            walletVerification = handoff.walletVerification,
            json = json,
        )

        return ViewModelSnapshot(
            revision = revision,
            sliceRevs = sliceRevs,
            review = review,
            railMap = decodeRailMapSlice(railMapObj),
            strata = decodeStrataSlice(strataObj),
            fleet = decodeFleetSlice(fleetObj),
            history = decodeHistorySlice(historyObj),
            score = decodeScoreSlice(scoreObj),
            sentinel = sentinel,
            sagas = sagas,
            handoff = handoff,
            shell = shell,
        )
    }

    /**
     * Decodes a canonical Rust `SliceRevisions` JSON object (`slice_revisions_json`).
     *
     * @throws SerializationException when any required revision counter is missing or invalid.
     */
    fun decodeSliceRevisionsJson(
        rawJson: String,
        json: Json = DefaultBridgeJson,
    ): SliceRevisions = decodeSliceRevisions(parseObject(rawJson, json, "SliceRevisions"))

    /**
     * Encodes Kotlin [SliceRevisions] into canonical Rust `snake_case` `SliceRevisions` JSON
     * for pull-by-revision incremental delta queries (`dirty_slices_if_changed_json`).
     */
    fun encodeSliceRevisionsJson(revs: SliceRevisions): String = sliceRevisionsObject(revs).toString()

    internal fun fleetLocaleCursor(revs: SliceRevisions): String = buildJsonObject {
        sliceRevisionsObject(revs).forEach { (name, value) -> put(name, value) }
        put("fleet_locale_v1", true)
    }.toString()

    internal fun fleetFilterCursor(revs: SliceRevisions): String =
        sliceRevisionsObject(revs, requestFilter = true).toString()

    private fun sliceRevisionsObject(revs: SliceRevisions, requestFilter: Boolean = false): JsonObject = buildJsonObject {
        put("review_rev", revs.reviewRev)
        put("rail_map_rev", revs.railMapRev)
        put("strata_rev", revs.strataRev)
        put("fleet_rev", revs.fleetRev)
        put("history_rev", revs.historyRev)
        put("score_rev", revs.scoreRev)
        put("sentinel_rev", revs.sentinelRev)
        put("saga_rev", revs.sagaRev)
        put("handoff_rev", revs.handoffRev)
        put("shell_rev", revs.shellRev)
        if (requestFilter) put("fleet_filter_v1", true)
    }

    /**
     * Decodes `FfiDispatchResult.dirty_slices_json` (a JSON array of canonical `snake_case` slice names).
     */
    fun decodeDirtySliceNamesJson(
        rawJson: String,
        json: Json = DefaultBridgeJson,
    ): List<String> {
        val el = json.parseToJsonElement(rawJson)
        val arr = el as? JsonArray
            ?: throw SerializationException("Expected JSON array for dirty_slices_json, got ${el::class.simpleName}")
        val out = ArrayList<String>(arr.size)
        for (item in arr) {
            val prim = item as? JsonPrimitive
                ?: throw SerializationException("Expected string element in dirty_slices_json")
            if (!prim.isString) {
                throw SerializationException("Expected string element in dirty_slices_json")
            }
            out += prim.content
        }
        return out
    }

    /**
     * Expands a 10-bit Rust `DirtySlices.mask` into canonical `snake_case` slice names.
     */
    fun sliceNamesFromMask(dirtyMask: Int): List<String> {
        val out = ArrayList<String>(4)
        for (bit in HpmCoreBridge.CANONICAL_SLICE_NAMES.indices) {
            if ((dirtyMask and (1 shl bit)) != 0) {
                out += HpmCoreBridge.CANONICAL_SLICE_NAMES[bit]
            }
        }
        return out
    }

    /**
     * Returns canonical `snake_case` slice names whose counter advanced between [prev] and [curr],
     * or `null` if any slice counter regressed (signaling a handle reset that requires full resync).
     */
    fun diffDirtySliceNames(prev: SliceRevisions, curr: SliceRevisions): List<String>? {
        val pairs = arrayOf(
            Triple("review", prev.reviewRev, curr.reviewRev),
            Triple("rail_map", prev.railMapRev, curr.railMapRev),
            Triple("strata", prev.strataRev, curr.strataRev),
            Triple("fleet", prev.fleetRev, curr.fleetRev),
            Triple("history", prev.historyRev, curr.historyRev),
            Triple("score", prev.scoreRev, curr.scoreRev),
            Triple("sentinel", prev.sentinelRev, curr.sentinelRev),
            Triple("saga", prev.sagaRev, curr.sagaRev),
            Triple("signing_handoff", prev.handoffRev, curr.handoffRev),
            Triple("shell", prev.shellRev, curr.shellRev),
        )
        val dirty = ArrayList<String>(4)
        for ((name, oldRev, newRev) in pairs) {
            if (newRev < oldRev) return null
            if (newRev != oldRev) dirty += name
        }
        return dirty
    }

    /**
     * Decodes a single-call `HpmCoreHandle.dirty_slices_payload_json` / `dirty_slices_if_changed_json`
     * response (`{"revision":N,"slice_revs":{...},"slices":{...}}`) and merges only the dirty slices
     * into [base], leaving unchanged slices untouched by reference.
     */
    fun decodeDirtySlicesPayload(
        rawJson: String,
        base: ViewModelSnapshot,
        json: Json = DefaultBridgeJson,
        selectedWalletOverride: ExternalWalletKind? = null,
    ): ViewModelSnapshot = decodeDirtySlicesPayload(rawJson, base, json, selectedWalletOverride, false)

    internal fun decodeDirtySlicesPayload(
        rawJson: String,
        base: ViewModelSnapshot,
        json: Json,
        selectedWalletOverride: ExternalWalletKind?,
        allowFleetFilter: Boolean,
        localeMask: Int? = null,
        expectedLocale: String? = null,
    ): ViewModelSnapshot {
        val root = parseObject(rawJson, json, "DirtySlicesPayload")
        val revision = root.reqLong("revision")
        val sliceRevs = decodeSliceRevisions(root.reqObj("slice_revs"))
        if (allowFleetFilter) {
            val expected = base.sliceRevs.copy(fleetRev = base.sliceRevs.fleetRev + 1)
            if (root.size != 3 || root["revision"] != JsonPrimitive(base.revision + 1) ||
                root["slice_revs"] != sliceRevisionsObject(expected)
            ) {
                throw SerializationException("Invalid Fleet filter revision")
            }
            val compact = "fleet_filter_v1" in root
            val filter = if (compact) root.reqObj("fleet_filter_v1") else root.reqObj("slices").reqObj("fleet")
            val query = filter.reqStr("search_query")
            val chain = if (filter["chain_filter"] == JsonNull) "All" else filter.reqStr("chain_filter")
            if (compact) {
                if (filter.size != 2) throw SerializationException("Invalid Fleet filter update")
                val fleet = base.fleet.copy(searchQuery = query, selectedChainFilter = chain)
                return mergeDirtySliceObjects(revision, sliceRevs, emptyMap(), base, json, selectedWalletOverride)
                    .copy(fleet = fleet)
            }
        }
        val slicesRoot = root.reqObj("slices")
        val sliceObjects = LinkedHashMap<String, JsonObject>(slicesRoot.size)
        for ((name, el) in slicesRoot) {
            val obj = el as? JsonObject
                ?: throw SerializationException("Expected object for dirty slice '$name'")
            sliceObjects[name] = obj
        }
        if (localeMask != null) {
            val names = sliceNamesFromMask(localeMask)
            val fleet = slicesRoot.reqObj("fleet")
            val shell = slicesRoot.reqObj("shell")
            if (base.shell.privacyMode != PrivacyMode.VISIBLE || base.revision !in 0 until Long.MAX_VALUE ||
                root["revision"] != JsonPrimitive(base.revision + 1) || root.size != 3 ||
                diffDirtySliceNames(base.sliceRevs, sliceRevs) != names || names.toSet() != slicesRoot.keys ||
                sliceRevs.fleetRev != base.sliceRevs.fleetRev + 1 ||
                shell["privacy"] != JsonPrimitive("visible") ||
                expectedLocale == null || shell["locale"] != JsonPrimitive(expectedLocale)
            ) {
                throw SerializationException("Invalid locale transition")
            }
            if ("fleet_locale_v1" in fleet) {
                sliceObjects.remove("fleet")
                return mergeDirtySliceObjects(revision, sliceRevs, sliceObjects, base, json, selectedWalletOverride)
                    .copy(fleet = localizedFleet(fleet, base.fleet))
            }
        }
        return mergeDirtySliceObjects(
            revision = revision,
            sliceRevs = sliceRevs,
            sliceObjects = sliceObjects,
            base = base,
            json = json,
            selectedWalletOverride = selectedWalletOverride,
        )
    }

    /**
     * Merges individual per-slice JSON payloads fetched via `HpmCoreBridge.sliceJson(name)` into
     * [base], leaving all unchanged slices untouched by reference.
     */
    fun mergeDirtySliceJsonMap(
        revision: Long,
        sliceRevs: SliceRevisions,
        dirtySliceJsonByName: Map<String, String>,
        base: ViewModelSnapshot,
        json: Json = DefaultBridgeJson,
        selectedWalletOverride: ExternalWalletKind? = null,
    ): ViewModelSnapshot {
        val sliceObjects = LinkedHashMap<String, JsonObject>(dirtySliceJsonByName.size)
        for ((name, raw) in dirtySliceJsonByName) {
            sliceObjects[name] = parseObject(raw, json, "Slice($name)")
        }
        return mergeDirtySliceObjects(
            revision = revision,
            sliceRevs = sliceRevs,
            sliceObjects = sliceObjects,
            base = base,
            json = json,
            selectedWalletOverride = selectedWalletOverride,
        )
    }

    private fun mergeDirtySliceObjects(
        revision: Long,
        sliceRevs: SliceRevisions,
        sliceObjects: Map<String, JsonObject>,
        base: ViewModelSnapshot,
        json: Json,
        selectedWalletOverride: ExternalWalletKind?,
    ): ViewModelSnapshot {
        val shellObj = sliceObjects["shell"]
        val handoffObj = sliceObjects["signing_handoff"]
        val sagaObj = sliceObjects["saga"]
        val sentinelObj = sliceObjects["sentinel"]
        val reviewObj = sliceObjects["review"]

        val connectivity = shellObj?.let { decodeConnectivity(it.reqStr("connectivity")) }
            ?: base.shell.connectivity
        val nowUnixMs = shellObj?.reqLong("now_unix_ms") ?: base.shell.nowUnixMs
        val fixtureMode = shellObj?.optBool("fixture_mode", default = false) ?: base.shell.fixtureMode
        val operatingMode = if (shellObj != null) {
            shellObj.optStrOrNull("operating_mode")?.let(::decodeOperatingMode)
                ?: if (fixtureMode) OperatingMode.DEMO_LOCKED else OperatingMode.OFFLINE_UNCONFIGURED
        } else {
            base.shell.operatingMode
        }

        val nextHandoff = if (handoffObj != null) {
            decodeSigningHandoffSlice(handoffObj, json, selectedWalletOverride)
        } else if (selectedWalletOverride != null && base.handoff.selectedWallet != selectedWalletOverride) {
            base.handoff.copy(selectedWallet = selectedWalletOverride)
        } else {
            base.handoff
        }
        val nextLinkSessions = if (handoffObj != null) {
            decodeLinkSessions(handoffObj)
        } else {
            base.shell.hpmLinkSessions
        }

        val nextSagas = if (sagaObj != null) {
            decodeSagaSlice(sagaObj, nowUnixMs)
        } else {
            base.sagas
        }
        val nextActiveSagaCount = if (sagaObj != null) {
            sagaObj.optInt("active_count", nextSagas.activeSagas.size)
        } else {
            base.shell.activeSagaCount
        }

        val nextSentinel = if (sentinelObj != null) {
            decodeSentinelSlice(sentinelObj, nowUnixMs, json)
        } else {
            base.sentinel
        }
        val nextUnreadSentinelCount = if (sentinelObj != null) {
            sentinelObj.optInt(
                "unresolved_count",
                sentinelObj.optInt("unacknowledged_count", nextSentinel.alerts.count { !it.resolved }),
            )
        } else {
            base.shell.unreadSentinelCount
        }

        val nextShell = when {
            shellObj != null -> decodeShellSlice(
                obj = shellObj,
                connectivity = connectivity,
                operatingMode = operatingMode,
                nowUnixMs = nowUnixMs,
                fixtureMode = fixtureMode,
                linkSessions = nextLinkSessions,
                unreadSentinelCount = nextUnreadSentinelCount,
                activeSagaCount = nextActiveSagaCount,
            )
            handoffObj != null || sentinelObj != null || sagaObj != null -> base.shell.copy(
                hpmLinkSessions = nextLinkSessions,
                unreadSentinelCount = nextUnreadSentinelCount,
                activeSagaCount = nextActiveSagaCount,
            )
            else -> base.shell
        }

        val nextReview = when {
            reviewObj != null -> decodeReviewSlice(
                obj = reviewObj,
                connectivity = connectivity,
                operatingMode = operatingMode,
                fixtureMode = fixtureMode,
                nowUnixMs = nowUnixMs,
                walletVerification = nextHandoff.walletVerification,
                json = json,
            )
            handoffObj != null && base.review.walletVerification != nextHandoff.walletVerification ->
                base.review.copy(walletVerification = nextHandoff.walletVerification)
            else -> base.review
        }

        return ViewModelSnapshot(
            revision = revision,
            sliceRevs = sliceRevs,
            review = nextReview,
            railMap = sliceObjects["rail_map"]?.let(::decodeRailMapSlice) ?: base.railMap,
            strata = sliceObjects["strata"]?.let(::decodeStrataSlice) ?: base.strata,
            fleet = sliceObjects["fleet"]?.let(::decodeFleetSlice) ?: base.fleet,
            history = sliceObjects["history"]?.let(::decodeHistorySlice) ?: base.history,
            score = sliceObjects["score"]?.let(::decodeScoreSlice) ?: base.score,
            sentinel = nextSentinel,
            sagas = nextSagas,
            handoff = nextHandoff,
            shell = nextShell,
        )
    }

    /**
     * Decodes a canonical Rust `Vec<hpm_app_core::engine::AppEffect>` JSON string (`effects_json`)
     * into ordered Android [AppEffect] values without dropping any emitted effect.
     *
     * @throws SerializationException when the payload is not a JSON array or an effect is malformed.
     */
    fun decodeEffects(
        rawJson: String,
        snapshot: ViewModelSnapshot,
        json: Json = DefaultBridgeJson,
    ): List<AppEffect> {
        val parsed = json.parseToJsonElement(rawJson)
        val arr = parsed as? JsonArray
            ?: throw SerializationException("Expected JSON array for AppEffect list, got ${parsed::class.simpleName}")
        val out = ArrayList<AppEffect>(arr.size)
        val lookupCache = EffectLookupCache(snapshot, buildIndexes = arr.size > 1)
        for (index in arr.indices) {
            val obj = arr[index] as? JsonObject
                ?: throw SerializationException("Expected JSON object at effects[$index]")
            val tag = obj.reqStr("effect")
            out += when (tag) {
                "cancel_request" -> AppEffect.CancelRequest(
                    requestSeq = obj.reqLong("request_seq"),
                )
                "simulate_strategy" -> AppEffect.SimulateStrategy(
                    requestSeq = obj.reqLong("request_seq"),
                    filePath = obj.reqStr("file_path"),
                    sourceBlake3Hex = obj.reqStr("source_blake3_hex"),
                    hclSource = obj.optStr("hcl_source", snapshot.score.sourceHcl),
                )
                "simulate_sentinel_exit" -> AppEffect.SimulateSentinelExit(
                    requestSeq = obj.reqLong("request_seq"),
                    eventId = obj.reqStr("event_id"),
                    policyId = obj.reqStr("policy_id"),
                    chainId = obj.reqLong("chain_id"),
                )
                "refresh_portfolio_snapshot" -> AppEffect.RefreshPortfolioSnapshot(
                    requestSeq = obj.reqLong("request_seq"),
                )
                "request_same_nonce_replacement" -> AppEffect.RequestSameNonceReplacement(
                    intentId = obj.reqStr("intent_id"),
                    chainId = obj.reqLong("chain_id"),
                    submitter = obj.reqStr("submitter"),
                    nonce = obj.reqLong("nonce"),
                    reason = obj.optStr("reason", "Same-nonce replacement requested"),
                )
                "fetch_history_analytics" -> AppEffect.FetchHistoryAnalytics(
                    requestSeq = obj.reqLong("request_seq"),
                    address = obj.reqStr("address"),
                    windowDays = obj.reqInt("window_days"),
                )
                "resync_sse_stream" -> AppEffect.ResyncSseStream(
                    lastEventId = obj.optStrOrNull("last_event_id"),
                )
                "persist_signing_intent" -> {
                    val intent = decodeSigningIntentRecord(obj)
                    AppEffect.PersistSigningIntent(intent = intent)
                }
                "launch_external_wallet_handoff" -> {
                    val intentId = obj.reqStr("intent_id")
                    val transport = decodeTransport(obj.reqStr("transport"))
                    val walletName = obj.reqStr("wallet_name")
                    val digestShort = obj.reqStr("approval_digest_short")
                    val expiresAt = obj.reqLong("expires_at_unix_ms")
                    val wallet = mapWalletKind(walletName, transport)
                    val exec = snapshot.review.unsignedExecution
                    val matched = lookupCache.findIntent(intentId)
                        ?: SigningIntent(
                            intentId = intentId,
                            executionId = exec?.executionId ?: snapshot.review.executionId,
                            approvalDigestHex = exec?.approvalDigest ?: snapshot.review.unsignedTx.approvalDigestHex,
                            digestFingerprint6 = digestShort,
                            chainId = exec?.chainId ?: snapshot.review.unsignedTx.chainId,
                            chainLabel = chainLabelForId(exec?.chainId ?: snapshot.review.unsignedTx.chainId),
                            holderFull = exec?.holder.orEmpty(),
                            submitterShort = exec?.submitter?.let(::abbreviateHex) ?: snapshot.review.unsignedTx.fromDisplay,
                            submitterFull = exec?.submitter.orEmpty(),
                            nonce = exec?.nonce ?: snapshot.review.unsignedTx.nonce,
                            safeTxHashShort = (exec?.safeTxHash ?: snapshot.review.unsignedTx.safeTxHash)?.let(::abbreviateHex),
                            safeTxHashFull = exec?.safeTxHash ?: snapshot.review.unsignedTx.safeTxHash,
                            expectedCalldataKeccak = exec?.calldataKeccak ?: snapshot.review.unsignedTx.signingHashShort,
                            maxFeeCeilingWei = exec?.maxFeeCeilingWei ?: "0",
                            gasCeiling = exec?.gasCeiling ?: snapshot.review.unsignedTx.gasLimit,
                            exportedAtBlock = snapshot.shell.snapshotPin.blockNumber,
                            expiresAtUnixMs = expiresAt,
                            wallet = wallet,
                            transport = transport,
                            status = SigningIntentStatus.HANDED_OFF_TO_EXTERNAL_WALLET,
                        )
                    val wcUri = matched.wcUri ?: "wc:$digestShort@2"
                    val deepLink = FixtureHpmCoreClient.buildExternalWalletUri(
                        wallet = matched.wallet,
                        transport = transport,
                        intentId = intentId,
                        wcUri = wcUri,
                    )
                    AppEffect.LaunchExternalWallet(intent = matched, deepLinkUri = deepLink)
                }
                "reconcile_nonce_on_chain" -> AppEffect.ReconcileNonceOnChain(
                    intentId = obj.reqStr("intent_id"),
                    chainId = obj.reqLong("chain_id"),
                    submitter = obj.reqStr("submitter"),
                    nonce = obj.reqLong("nonce"),
                    safeTxHash = obj.optStrOrNull("safe_tx_hash"),
                )
                "update_live_activity" -> decodeLiveActivityEffect(obj, snapshot, lookupCache)
                "request_wave1_resimulation" -> AppEffect.RequestWave1Resimulation(
                    sagaId = obj.reqStr("saga_id"),
                    dstChainId = obj.reqLong("dst_chain_id"),
                    dstBlockHash = obj.reqStr("dst_block_hash"),
                    actualDeliveredAmountRaw = obj.reqStr("actual_delivered_amount_raw"),
                )
                "push_watch_snapshot" -> AppEffect.PushWidgetSnapshot
                "pause_policy_remote" -> AppEffect.PausePolicyRemote(
                    policyId = obj.reqStr("policy_id"),
                    positionId = obj.optStrOrNull("position_id"),
                    pauseTtlSecs = obj.reqLong("pause_ttl_secs"),
                )
                "emit_companion_handoff" -> AppEffect.EmitCompanionHandoff(
                    activityType = obj.reqStr("activity_type"),
                    entityId = obj.reqStr("entity_id"),
                )
                "display_link_pairing_qr" -> AppEffect.DisplayLinkPairingQr(
                    payloadJson = obj.toString(),
                )
                "send_link_handoff" -> AppEffect.SendLinkHandoff(
                    sessionId = obj.reqStr("session_id"),
                    seq = obj.reqLong("seq"),
                    intentId = obj.reqStr("intent_id"),
                )
                else -> throw SerializationException("Unknown Rust AppEffect variant: '$tag'")
            }
        }
        return out
    }

    /**
     * Decodes a canonical Rust `hpm_app_core::intel::HclAnalysis` JSON string returned by
     * `HpmCoreHandle.analyze_hcl_json` into Android [HclDiagnostic] items.
     */
    fun decodeHclAnalysisDiagnostics(
        rawJson: String,
        json: Json = DefaultBridgeJson,
    ): List<HclDiagnostic> {
        val root = parseObject(rawJson, json, "HclAnalysis")
        val diags = root.reqArr("diagnostics")
        return diags.mapIndexed { idx, el ->
            val obj = el as? JsonObject
                ?: throw SerializationException("Expected object at HclAnalysis.diagnostics[$idx]")
            decodeHclDiagnostic(obj)
        }
    }

    // Encode directly into JSON for the two commands with large row lists. The wire
    // schema requires explicit nulls and defaults regardless of the caller's Json.
    private val commandJson = Json { encodeDefaults = true }

    @Serializable
    private class HydrateWire(
        val cmd: String = "hydrate_live_snapshot",
        @SerialName("server_now_unix_ms") val serverNowUnixMs: Long,
        @SerialName("chain_id") val chainId: Long,
        @SerialName("chain_label") val chainLabel: String,
        @SerialName("block_number") val blockNumber: Long,
        @SerialName("block_hash") val blockHash: String,
        @SerialName("fleet_rows") val fleetRows: List<LiveFleetRowInput>,
        val sagas: List<JsonElement> = emptyList(),
    )

    @Serializable
    private class HistoryWire(
        val cmd: String = "history_query_completed",
        @SerialName("request_seq") val requestSeq: Long,
        val address: String,
        @SerialName("window_days") val windowDays: Int,
        @SerialName("twr_bps") val twrBps: Long,
        @SerialName("mwr_bps") val mwrBps: Long,
        @SerialName("snapshot_pin_label") val snapshotPinLabel: String,
        val points: List<HistoryPointInput>,
    )

    /**
     * Exhaustively encodes an Android [AppCommand] into canonical Rust `hpm_app_core::engine::AppCommand`
     * `snake_case` internally-tagged JSON (`"cmd"` discriminator). Zero fallback `else` branch!
     */
    fun encodeCommand(
        command: AppCommand,
        currentSnapshot: ViewModelSnapshot? = null,
        @Suppress("UNUSED_PARAMETER") json: Json = DefaultBridgeJson,
    ): String {
        val payload: JsonObject = when (command) {
            is AppCommand.Navigate -> buildJsonObject {
                put("cmd", "navigate")
                put("route", routeWireName(command.route))
            }
            is AppCommand.SetOnboardingStage -> buildJsonObject {
                put("cmd", "set_onboarding_stage")
                put("stage", onboardingWireName(command.stage))
            }
            is AppCommand.ConnectLiveBackend -> buildJsonObject {
                put("cmd", "connect_live_backend")
                put("api_base_url", command.apiBaseUrl)
            }
            is AppCommand.DisconnectBackend -> buildJsonObject {
                put("cmd", "disconnect_backend")
                put("reason", command.reason)
            }
            AppCommand.EnterDemoMode -> buildJsonObject {
                put("cmd", "enter_demo_mode")
            }
            AppCommand.ExitDemoMode -> buildJsonObject {
                put("cmd", "exit_demo_mode")
            }
            is AppCommand.HydrateLiveSnapshot -> with(command.payload) {
                return commandJson.encodeToString(
                    HydrateWire(
                        serverNowUnixMs = serverNowUnixMs,
                        chainId = chainId,
                        chainLabel = chainLabel,
                        blockNumber = blockNumber,
                        blockHash = blockHash,
                        fleetRows = fleetRows,
                    ),
                )
            }
            is AppCommand.SetWatchOnlyAddress -> buildJsonObject {
                put("cmd", "set_watch_only_address")
                put("address", command.address)
            }
            is AppCommand.SetTheme -> buildJsonObject {
                put("cmd", "set_theme")
                put("theme", command.theme.name.lowercase())
            }
            is AppCommand.SetContrast -> buildJsonObject {
                put("cmd", "set_contrast")
                put("contrast", command.contrast.name.lowercase())
            }
            is AppCommand.SetCvd -> buildJsonObject {
                put("cmd", "set_cvd")
                put("cvd", command.cvd.name.lowercase())
            }
            AppCommand.TogglePrivacy -> buildJsonObject {
                put("cmd", "toggle_privacy_mode")
            }
            is AppCommand.SetLocale -> buildJsonObject {
                put("cmd", "set_locale")
                put("locale", command.localeTag)
            }
            is AppCommand.SetConnectivity -> buildJsonObject {
                put("cmd", "set_connectivity")
                put("connectivity", connectivityWireName(command.connectivity))
            }
            AppCommand.ClearStatusBanner -> buildJsonObject {
                put("cmd", "clear_status_banner")
            }
            is AppCommand.Tick -> buildJsonObject {
                put("cmd", "tick")
                put("now_unix_ms", command.nowUnixMs)
            }
            is AppCommand.SyncClock -> buildJsonObject {
                put("cmd", "sync_clock")
                put("server_now_unix_ms", command.serverNowUnixMs)
                put("monotonic_elapsed_ms", command.monotonicElapsedMs)
            }
            AppCommand.RefreshSnapshot -> buildJsonObject {
                put("cmd", "refresh_snapshot")
            }
            AppCommand.SimulateReview -> buildJsonObject {
                put("cmd", "request_simulation")
            }
            is AppCommand.SimulationCompleted -> {
                val p = command.payload
                buildJsonObject {
                    put("cmd", "simulation_completed")
                    put("request_seq", p.requestSeq)
                    if (p.certificate != null) {
                        put("certificate", encodeSimulationCertificate(p.certificate))
                    } else {
                        put("certificate", JsonNull)
                    }
                    put(
                        "guard_checks",
                        buildJsonArray {
                            for (g in p.guardChecks) {
                                add(
                                    buildJsonObject {
                                        put("guard_address", "0x0000000000000000000000000000000000000000")
                                        put("label", g.label)
                                        put("status", if (g.passed) "enforced_verified" else "failed_revert")
                                        put("codehash_pin_count", 0)
                                        put("min_output_check_count", 0)
                                        put("health_check_count", 0)
                                        put("tone", if (g.passed) "lagoon" else "garnet")
                                    },
                                )
                            }
                        },
                    )
                    put(
                        "hazards",
                        buildJsonArray {
                            for (h in p.hazards) {
                                add(
                                    buildJsonObject {
                                        put("diag_code", h.guardCode)
                                        put("title", h.headline)
                                        put("detail", h.explanation)
                                        put("blocks_approval", true)
                                    },
                                )
                            }
                        },
                    )
                    put("firn_mark_raw", p.firnMarkRaw)
                    put("ice_realizable_raw", p.iceRealizableRaw)
                    if (p.jointRealizableRaw != null) put("joint_realizable_raw", p.jointRealizableRaw) else put("joint_realizable_raw", JsonNull)
                    put("gap_bps", p.gapBps)
                    put("gas_cost_raw", p.gasCostRaw)
                    put("protocol_exit_fees_raw", p.protocolExitFeesRaw)
                    put("slippage_raw", p.slippageRaw)
                    put("unexplained_leak_raw", p.unexplainedLeakRaw)
                }
            }
            is AppCommand.SimulationFailed -> buildJsonObject {
                put("cmd", "simulation_failed")
                put("request_seq", command.requestSeq)
                put("detail", command.detail)
            }
            AppCommand.ToggleHazardPreview -> buildJsonObject {
                put("cmd", "load_demo_scenario")
                val inject = !(currentSnapshot?.review?.hazardPreviewInjected ?: false)
                put("scenario", if (inject) "garnet_hazard" else "clean_review")
            }
            is AppCommand.UpdateDigestInput -> buildJsonObject {
                put("cmd", "update_digest_input")
                put("input", command.typedHex)
            }
            is AppCommand.SelectRailStep -> buildJsonObject {
                put("cmd", "select_rail_node")
                put("node_id", command.stepId)
            }
            is AppCommand.ToggleStrataNode -> buildJsonObject {
                put("cmd", "toggle_strata_node")
                put("node_id", command.positionId)
            }
            is AppCommand.SelectStrataNode -> buildJsonObject {
                put("cmd", "select_strata_node")
                if (command.positionId != null) put("node_id", command.positionId) else put("node_id", JsonNull)
            }
            is AppCommand.UpdateFleetFilter -> {
                val prev = currentSnapshot?.fleet
                val query = command.query ?: prev?.searchQuery.orEmpty()
                val rawChain = command.chain ?: prev?.selectedChainFilter
                val chainFilter = rawChain?.takeUnless { it.equals("All", ignoreCase = true) || it.isBlank() }
                val sortBy = when (command.sortKey ?: prev?.sortKey ?: FleetSortKey.VALUE_DESC) {
                    FleetSortKey.VALUE_DESC -> "realizable_desc"
                    FleetSortKey.GAP_DESC -> "exit_gap_desc"
                    FleetSortKey.HF_ASC -> "health_factor_asc"
                }
                buildJsonObject {
                    put("cmd", "update_fleet_filter")
                    put("search_query", query)
                    if (chainFilter != null) put("chain_filter", chainFilter.lowercase()) else put("chain_filter", JsonNull)
                    put("sort_by", sortBy)
                }
            }
            is AppCommand.ToggleFleetPin -> buildJsonObject {
                put("cmd", "toggle_fleet_pin")
                put("position_id", command.positionId)
            }
            is AppCommand.SelectHistoryPoint -> buildJsonObject {
                put("cmd", "select_history_point")
                put("index", command.index.coerceAtLeast(0))
            }
            is AppCommand.QueryHistoryAddress -> buildJsonObject {
                put("cmd", "query_history_address")
                put("address", command.address)
                put("window_days", command.windowDays.coerceIn(1, 3650))
            }
            is AppCommand.HistoryQueryCompleted -> with(command.payload) {
                return commandJson.encodeToString(
                    HistoryWire(
                        requestSeq = requestSeq,
                        address = address,
                        windowDays = windowDays,
                        twrBps = twrBps,
                        mwrBps = mwrBps,
                        snapshotPinLabel = snapshotPinLabel,
                        points = points,
                    ),
                )
            }
            is AppCommand.HistoryQueryFailed -> buildJsonObject {
                put("cmd", "history_query_failed")
                put("request_seq", command.requestSeq)
                put("detail", command.detail)
            }
            is AppCommand.EditHclBuffer -> buildJsonObject {
                put("cmd", "edit_hcl_buffer")
                put("buffer", command.buffer)
                put("cursor_utf16", command.cursorUtf16.coerceAtLeast(0))
            }
            is AppCommand.FocusScoreLine -> buildJsonObject {
                put("cmd", "focus_score_line")
                put("line", command.line.coerceAtLeast(1))
            }
            is AppCommand.PrepareSentinelExit -> buildJsonObject {
                put("cmd", "prepare_sentinel_exit")
                put("event_id", command.eventId)
            }
            is AppCommand.AcknowledgeSentinelAlert -> buildJsonObject {
                put("cmd", "acknowledge_sentinel_alert")
                put("event_id", command.alertId)
            }
            is AppCommand.ResolveSentinelAlert -> buildJsonObject {
                put("cmd", "resolve_sentinel_alert")
                put("event_id", command.eventId)
                if (command.resolutionTxHash != null) put("resolution_tx_hash", command.resolutionTxHash) else put("resolution_tx_hash", JsonNull)
                put("note", command.note)
            }
            is AppCommand.SilenceSentinelAlert -> buildJsonObject {
                put("cmd", "silence_sentinel_alert")
                put("event_id", command.alertId)
                put("duration_secs", command.durationMinutes.coerceAtLeast(1).toLong() * 60L)
            }
            is AppCommand.PauseSentinelPolicy -> buildJsonObject {
                put("cmd", "pause_automation_policy")
                put("policy_id", command.policyId)
                val pos = command.positionId.trim().takeIf { it.isNotEmpty() }
                if (pos != null) put("position_id", pos) else put("position_id", JsonNull)
                put("pause_ttl_secs", SentinelAlert.DEFAULT_PAUSE_DURATION_SECS)
            }
            is AppCommand.PolicyPauseConfirmed -> buildJsonObject {
                put("cmd", "policy_pause_confirmed")
                put("policy_id", command.policyId)
                if (command.positionId != null) put("position_id", command.positionId) else put("position_id", JsonNull)
                put("paused_until_unix_ms", command.pausedUntilUnixMs)
            }
            is AppCommand.PolicyPauseFailed -> buildJsonObject {
                put("cmd", "policy_pause_failed")
                put("policy_id", command.policyId)
                if (command.positionId != null) put("position_id", command.positionId) else put("position_id", JsonNull)
                put("reason", command.reason)
            }
            is AppCommand.RecordHeartbeat -> buildJsonObject {
                put("cmd", "record_heartbeat")
                put("observed_at_unix_ms", command.observedAtUnixMs)
            }
            AppCommand.ToggleWakeOnHandledGuardian -> buildJsonObject {
                put("cmd", "toggle_wake_on_handled_guardian")
            }
            is AppCommand.SimulateHeartbeatSilence -> buildJsonObject {
                put("cmd", "simulate_heartbeat_silence")
                put("elapsed_secs", command.silenceSeconds.coerceAtLeast(0L))
            }
            is AppCommand.AdvanceSagaDemo -> buildJsonObject {
                put("cmd", "advance_saga_demo")
                put("saga_id", command.sagaId)
            }
            is AppCommand.SimulateSagaReorg -> buildJsonObject {
                put("cmd", "saga_rollback_dest_reorg")
                put("saga_id", command.sagaId)
                put("reason", "Destination block hash reorg observed via eRPC.")
            }
            is AppCommand.ResimulateSagaWave1 -> buildJsonObject {
                put("cmd", "resimulate_saga_wave1")
                put("saga_id", command.sagaId)
            }
            is AppCommand.PrepareSagaWave1Review -> buildJsonObject {
                put("cmd", "prepare_saga_wave1_review")
                put("saga_id", command.sagaId)
            }
            is AppCommand.SagaRecordWave1Resim -> {
                val r = command.receipt
                buildJsonObject {
                    put("cmd", "saga_record_wave1_resim")
                    put("saga_id", command.sagaId)
                    put(
                        "receipt",
                        buildJsonObject {
                            put("dst_block_number", r.dstBlockNumber)
                            put("dst_block_hash", r.dstBlockHash)
                            put("simulated_input_amount_raw", r.simulatedInputAmountRaw)
                            put("execution_id", r.executionId)
                            put("approval_digest", r.approvalDigest)
                            put("market_drift_bps", r.marketDriftBps)
                            put("expires_at_unix_ms", r.expiresAtUnixMs)
                        },
                    )
                }
            }
            is AppCommand.SagaApproveWave1 -> buildJsonObject {
                put("cmd", "saga_approve_wave1")
                put("saga_id", command.sagaId)
                put("approval_digest", command.approvalDigest)
            }
            is AppCommand.SelectSaga -> buildJsonObject {
                put("cmd", "select_saga")
                if (command.sagaId != null) put("saga_id", command.sagaId) else put("saga_id", JsonNull)
            }
            is AppCommand.TransitionOpStackPhase -> buildJsonObject {
                put("cmd", "transition_op_stack_phase")
                put("saga_id", command.sagaId)
                put("next_phase", opStackPhaseWireName(command.nextPhase))
                if (command.txHash != null) put("tx_hash", command.txHash) else put("tx_hash", JsonNull)
                if (command.evidenceBlock != null) put("evidence_block", command.evidenceBlock) else put("evidence_block", JsonNull)
            }
            is AppCommand.SetSigningSheetVisibility -> buildJsonObject {
                put("cmd", "set_signing_sheet_visibility")
                put("visibility", if (command.open) "open" else "closed")
            }
            is AppCommand.SelectSigningWallet -> buildJsonObject {
                put("cmd", "select_signer_transport")
                put("transport", transportWireName(command.transport))
            }
            is AppCommand.InitiateSigningHandoff -> {
                val exec = currentSnapshot?.review?.unsignedExecution
                val tx = currentSnapshot?.review?.unsignedTx
                buildJsonObject {
                    put("cmd", "initiate_signing_handoff")
                    put("transport", transportWireName(command.transport))
                    put("wallet_name", command.wallet.displayName)
                    put("nonce", exec?.nonce ?: tx?.nonce ?: 0L)
                    val safeHash = exec?.safeTxHash ?: tx?.safeTxHash
                    if (safeHash != null) put("safe_tx_hash", safeHash) else put("safe_tx_hash", JsonNull)
                    put("expected_calldata_keccak", exec?.calldataKeccak ?: tx?.signingHashShort.orEmpty())
                    put("max_fee_ceiling_wei", exec?.maxFeeCeilingWei ?: "0")
                    put("gas_ceiling", exec?.gasCeiling ?: tx?.gasLimit ?: 0L)
                }
            }
            is AppCommand.SigningIntentPersisted -> buildJsonObject {
                put("cmd", "signing_intent_persisted")
                put("intent_id", command.intentId)
            }
            is AppCommand.SigningIntentPersistFailed -> buildJsonObject {
                put("cmd", "signing_intent_persist_failed")
                put("intent_id", command.intentId)
                put("detail", command.detail)
            }
            is AppCommand.WalletLaunchFailed -> buildJsonObject {
                put("cmd", "wallet_launch_failed")
                put("intent_id", command.intentId)
                put("reason", command.reason)
            }
            is AppCommand.RestorePendingIntents -> buildJsonObject {
                put("cmd", "restore_pending_intents")
                put(
                    "intents",
                    buildJsonArray {
                        for (intent in command.intents) {
                            add(encodeSigningIntentRecord(intent))
                        }
                    },
                )
            }
            is AppCommand.RequestSigningReconciliation -> buildJsonObject {
                put("cmd", "request_signing_reconciliation")
                put("intent_id", command.intentId)
            }
            is AppCommand.WalletReturnCallback -> {
                if (command.rejected) {
                    buildJsonObject {
                        put("cmd", "signing_handoff_rejected")
                        put("intent_id", command.intentId)
                        put("code", 4001)
                        put("reason", "Rejected in external wallet")
                    }
                } else {
                    buildJsonObject {
                        put("cmd", "signing_handoff_returned")
                        put("intent_id", command.intentId)
                        if (command.returnedTxHash != null) {
                            put("reported_tx_hash", command.returnedTxHash)
                        } else {
                            put("reported_tx_hash", JsonNull)
                        }
                    }
                }
            }
            is AppCommand.ReconcileSigningIntent -> {
                val obs = command.observation
                val isSafe = currentSnapshot?.handoff?.activeIntent?.safeTxHashShort != null ||
                    obs.safeExecutionSuccessTxHash != null
                val accountObj = if (isSafe) {
                    val execLog = when {
                        !obs.safeExecutionSuccessTxHash.isNullOrBlank() -> buildJsonObject {
                            put("kind", "execution_success")
                            put("tx_hash", obs.safeExecutionSuccessTxHash)
                        }
                        obs.rpcUnavailablePending -> buildJsonObject { put("kind", "unverified") }
                        else -> buildJsonObject { put("kind", "absent") }
                    }
                    buildJsonObject {
                        put("account_kind", "safe")
                        put("safe_nonce", obs.pendingNonceOnChain)
                        put("execution_log", execLog)
                    }
                } else {
                    // P0-04: NEVER echo expectedCalldataKeccak — pass strictly the RPC-observed calldata hash!
                    val txObj = when {
                        !obs.matchingTxHashFound.isNullOrBlank() && !obs.observedCalldataKeccak.isNullOrBlank() -> buildJsonObject {
                            put("tx_hash", obs.matchingTxHashFound)
                            put("calldata_keccak", obs.observedCalldataKeccak)
                        }
                        !obs.conflictingTxHashAtNonce.isNullOrBlank() -> buildJsonObject {
                            put("tx_hash", obs.conflictingTxHashAtNonce)
                            put("calldata_keccak", obs.observedCalldataKeccak ?: "0x" + "00".repeat(32))
                        }
                        else -> JsonNull
                    }
                    buildJsonObject {
                        put("account_kind", "eoa")
                        put("pending_nonce", obs.pendingNonceOnChain)
                        put("tx_at_leased_nonce", txObj)
                    }
                }
                val feedbackObj = if (obs.walletExplicitlyRejected) {
                    buildJsonObject {
                        put("kind", "rejected")
                        put("code", 4001)
                        put("reason", "Rejected in external wallet")
                    }
                } else {
                    buildJsonObject { put("kind", "none") }
                }
                buildJsonObject {
                    put("cmd", "reconcile_signing_intent")
                    put("intent_id", command.intentId)
                    put(
                        "observation",
                        buildJsonObject {
                            put("now_unix_ms", obs.nowUnixMs)
                            put("account", accountObj)
                            put("wallet_feedback", feedbackObj)
                        },
                    )
                }
            }
            is AppCommand.RecordMultisigProgress -> {
                val nowMs = currentSnapshot?.shell?.nowUnixMs ?: TestHarnessConfig.DEFAULT_FIXTURE_CLOCK_MS
                val shelfLife = currentSnapshot?.handoff?.activeIntent?.shelfLifeUnixMs ?: (nowMs + 86_400_000L)
                buildJsonObject {
                    put("cmd", "record_multisig_progress")
                    put("intent_id", command.intentId)
                    put("signed_count", command.signedCount.coerceIn(0, 255))
                    put("threshold", command.threshold.coerceIn(1, 255))
                    put("shelf_life_unix_ms", shelfLife)
                    put(
                        "signer_chips",
                        buildJsonArray {
                            add(
                                buildJsonObject {
                                    put("label", command.signerLabel)
                                    put("signer_short", command.signerShort)
                                    put("signed_at_unix_ms", nowMs)
                                },
                            )
                        },
                    )
                    put("co_signer_brief", JsonNull)
                }
            }
            is AppCommand.ReplaceAtSameNonce -> buildJsonObject {
                put("cmd", "replace_at_same_nonce")
                put("intent_id", command.intentId)
                put("reason", command.reason)
            }
            AppCommand.ClearSigningIntent -> buildJsonObject {
                put("cmd", "cancel_signing_handoff")
                put("intent_id", currentSnapshot?.handoff?.activeIntent?.intentId.orEmpty())
            }
            is AppCommand.RegisterHpmLinkPeer -> buildJsonObject {
                put("cmd", "register_hpm_link_peer")
                put(
                    "qr_json",
                    command.qrJson ?: buildJsonObject {
                        put("proto", "hpm-link/1")
                        put("device_id", "lan_${command.host}:${command.port}")
                        put("device_label", command.peerName)
                        put("platform", command.platform)
                        put("ephemeral_pk_hex", "")
                        put("sas_salt_hex", "")
                        put("lan_mdns_service", "_hpm-link._tcp.local")
                    }.toString(),
                )
                put("responder_device_id", command.responderDeviceId.ifBlank { "android_companion" })
                put("responder_label", command.responderLabel.ifBlank { "Android Companion" })
                put("responder_platform", command.responderPlatform.ifBlank { "android" })
                put("responder_pk_hex", command.responderPkHex)
            }
            is AppCommand.ConfirmHpmLinkSas -> {
                val sas = currentSnapshot?.shell?.hpmLinkSessions
                    ?.firstOrNull { it.sessionId == command.sessionId }
                    ?.sasCode6
                    ?.takeIf { it.isNotBlank() }
                    ?: command.sessionId
                buildJsonObject {
                    put("cmd", "confirm_link_sas")
                    put("sas_code", sas)
                }
            }
            is AppCommand.RejectHpmLinkTamper -> buildJsonObject {
                put("cmd", "revoke_link_session")
            }
        }
        return payload.toString()
    }

    /** Encodes an Android [SigningIntent] into Rust `SigningIntentRecord` JSON for `redb` / `RestorePendingIntents`. */
    fun encodeSigningIntentRecord(intent: SigningIntent): JsonObject = buildJsonObject {
        put("intent_id", intent.intentId)
        put("run_id", intent.runId.ifBlank { intent.intentId })
        put("execution_id", intent.executionId)
        put("approval_digest", intent.approvalDigestHex)
        put("approval_digest_short", intent.digestFingerprint6)
        put("chain_id", intent.chainId)
        put("holder", intent.holderFull.ifBlank { intent.submitterFull.ifBlank { intent.submitterShort } })
        put("submitter", intent.submitterFull.ifBlank { intent.submitterShort })
        put("nonce", intent.nonce)
        val safeHash = intent.safeTxHashFull ?: intent.safeTxHashShort
        if (safeHash != null) put("safe_tx_hash", safeHash) else put("safe_tx_hash", JsonNull)
        put("expected_calldata_keccak", intent.expectedCalldataKeccak)
        put("max_fee_ceiling_wei", intent.maxFeeCeilingWei)
        put("gas_ceiling", intent.gasCeiling)
        put("transport", transportWireName(intent.transport))
        put("wallet_name", intent.wallet.displayName)
        put("exported_at_block", intent.exportedAtBlock)
        put("created_at_unix_ms", intent.createdAtUnixMs)
        put("updated_at_unix_ms", intent.updatedAtUnixMs)
        put("expires_at_unix_ms", intent.expiresAtUnixMs)
        put("status", encodeSigningIntentStatus(intent))
        if (intent.observedTxHash != null) put("observed_tx_hash", intent.observedTxHash) else put("observed_tx_hash", JsonNull)
        if (intent.note != null) put("last_note", intent.note) else put("last_note", JsonNull)
    }

    /** Decodes a Rust `SigningIntentRecord` JSON object into an Android [SigningIntent]. */
    fun decodeSigningIntentRecord(obj: JsonObject): SigningIntent {
        val transport = decodeTransport(obj.reqStr("transport"))
        val walletName = obj.reqStr("wallet_name")
        val chainId = obj.reqLong("chain_id")
        val statusEl = obj["status"]
            ?: throw SerializationException("Missing required key 'status' in SigningIntentRecord")
        val parsedStatus = decodeSigningIntentStatus(statusEl)
        val submitter = obj.reqStr("submitter")
        val holder = obj.optStr("holder", submitter)
        val safeHash = obj.optStrOrNull("safe_tx_hash")
        return SigningIntent(
            intentId = obj.reqStr("intent_id"),
            runId = obj.optStr("run_id", ""),
            executionId = obj.reqStr("execution_id"),
            approvalDigestHex = obj.reqStr("approval_digest"),
            digestFingerprint6 = obj.reqStr("approval_digest_short"),
            chainId = chainId,
            chainLabel = chainLabelForId(chainId),
            holderFull = holder,
            submitterShort = abbreviateHex(submitter),
            submitterFull = submitter,
            nonce = obj.reqLong("nonce"),
            safeTxHashShort = safeHash?.let(::abbreviateHex),
            safeTxHashFull = safeHash,
            expectedCalldataKeccak = obj.reqStr("expected_calldata_keccak"),
            maxFeeCeilingWei = obj.optStr("max_fee_ceiling_wei", "0"),
            gasCeiling = obj.optLong("gas_ceiling", 0L),
            exportedAtBlock = obj.reqLong("exported_at_block"),
            createdAtUnixMs = obj.optLong("created_at_unix_ms", 0L),
            updatedAtUnixMs = obj.optLong("updated_at_unix_ms", 0L),
            expiresAtUnixMs = obj.reqLong("expires_at_unix_ms"),
            wallet = mapWalletKind(walletName, transport),
            transport = transport,
            status = parsedStatus.status,
            signedCount = parsedStatus.signedCount,
            signatureThreshold = parsedStatus.threshold,
            shelfLifeUnixMs = parsedStatus.shelfLifeUnixMs,
            isMempoolStillSafe = parsedStatus.isMempoolStillSafe,
            observedTxHash = obj.optStrOrNull("observed_tx_hash") ?: parsedStatus.observedTxHash,
            note = obj.optStrOrNull("last_note"),
        )
    }

    private fun encodeSigningIntentStatus(intent: SigningIntent): JsonElement = when (intent.status) {
        SigningIntentStatus.PREPARED -> JsonPrimitive("prepared")
        SigningIntentStatus.HANDED_OFF_TO_EXTERNAL_WALLET -> JsonPrimitive("handed_off_to_external_wallet")
        SigningIntentStatus.WALLET_REJECTED -> JsonPrimitive("wallet_rejected")
        SigningIntentStatus.RECONCILING_ON_CHAIN -> JsonPrimitive("reconciling_on_chain")
        SigningIntentStatus.BROADCAST_CONFIRMED -> JsonPrimitive("broadcast_confirmed")
        SigningIntentStatus.ABANDONED_SAFE_TO_RETRY -> JsonPrimitive("abandoned_safe_to_retry")
        SigningIntentStatus.EXPIRED -> JsonPrimitive("expired")
        SigningIntentStatus.SHELF_LIFE_EXPIRED -> JsonPrimitive("shelf_life_expired")
        SigningIntentStatus.SUPERSEDED_AT_NONCE -> JsonPrimitive("superseded_at_nonce")
        SigningIntentStatus.REJECTED_ON_CHAIN -> JsonPrimitive("rejected_on_chain")
        SigningIntentStatus.OUTCOME_UNKNOWN_PENDING_RPC -> JsonPrimitive("outcome_unknown_pending_rpc")
        SigningIntentStatus.SIGNATURE_OBSERVED -> buildJsonObject {
            put(
                "signature_observed",
                buildJsonObject {
                    put("signed_count", intent.signedCount)
                    put("threshold", intent.signatureThreshold)
                },
            )
        }
        SigningIntentStatus.COLLECTING_SIGNATURES -> buildJsonObject {
            put(
                "collecting_signatures",
                buildJsonObject {
                    put("signed_count", intent.signedCount)
                    put("threshold", intent.signatureThreshold)
                    put("shelf_life_unix_ms", intent.shelfLifeUnixMs ?: (intent.expiresAtUnixMs + 86_400_000L))
                },
            )
        }
        SigningIntentStatus.THRESHOLD_MET -> buildJsonObject {
            put(
                "threshold_met",
                buildJsonObject {
                    put("signed_count", intent.signedCount)
                    put("threshold", intent.signatureThreshold)
                },
            )
        }
        SigningIntentStatus.NONCE_CONSUMED_MISMATCH,
        SigningIntentStatus.NONCE_CONSUMED_BY_EXTERNAL_TX,
        -> buildJsonObject {
            put(
                "nonce_consumed_by_external_tx",
                buildJsonObject {
                    val txHash = intent.observedTxHash?.takeIf { EvmFormatValidator.isValidB256Hex(it) }
                        ?: ("0x" + "00".repeat(32))
                    put("observed_tx_hash", txHash)
                },
            )
        }
        SigningIntentStatus.BROADCAST_STUCK_IN_MEMPOOL -> buildJsonObject {
            put(
                "broadcast_stuck_in_mempool",
                buildJsonObject {
                    put("is_still_safe", intent.isMempoolStillSafe)
                },
            )
        }
    }

    private fun encodeSimulationCertificate(cert: SimulationCertificateInput): JsonObject = buildJsonObject {
        put("execution_id", cert.executionId)
        put("approval_digest", cert.approvalDigest)
        put("expires_at_unix_ms", cert.expiresAtUnixMs)
        put("chain_id", cert.chainId)
        put("block_number", cert.blockNumber)
        put("block_hash", cert.blockHash)
        put("block_observed_at_unix_ms", cert.blockObservedAtUnixMs)
        put("guard_verified", cert.guardVerified)
        if (cert.sourceBlake3Hex != null) put("source_blake3_hex", cert.sourceBlake3Hex)
        cert.unsignedExecution?.let { exec ->
            put("unsigned_execution", encodeVerifiedUnsignedExecution(exec))
        }
    }

    private fun encodeVerifiedUnsignedExecution(exec: VerifiedUnsignedExecution): JsonObject = buildJsonObject {
        put("execution_id", exec.executionId)
        put("approval_digest", exec.approvalDigest)
        put("plan_id", exec.planId)
        put("chain_id", exec.chainId)
        put("holder", exec.holder)
        put("submitter", exec.submitter)
        put("to", exec.to)
        put("nonce", exec.nonce)
        put("value_wei", exec.valueWei)
        put("value_display", exec.valueDisplay)
        put("gas_ceiling", exec.gasCeiling)
        put("max_fee_ceiling_wei", exec.maxFeeCeilingWei)
        put("calldata_keccak", exec.calldataKeccak)
        put("method_label", exec.methodLabel)
        put("operation_label", exec.operationLabel)
        if (exec.safeTxHash != null) put("safe_tx_hash", exec.safeTxHash)
        if (exec.eip712DomainHash != null) put("eip712_domain_hash", exec.eip712DomainHash)
        if (exec.eip712MessageHash != null) put("eip712_message_hash", exec.eip712MessageHash)
        if (exec.passkeyRpId != null) put("passkey_rp_id", exec.passkeyRpId)
        put("unsigned_payload_json", exec.unsignedPayloadJson)
    }

    // --- Slice Decoders ---

    private fun decodeSliceRevisions(obj: JsonObject): SliceRevisions = SliceRevisions(
        reviewRev = obj.reqLong("review_rev"),
        railMapRev = obj.reqLong("rail_map_rev"),
        strataRev = obj.reqLong("strata_rev"),
        fleetRev = obj.reqLong("fleet_rev"),
        historyRev = obj.reqLong("history_rev"),
        scoreRev = obj.reqLong("score_rev"),
        sentinelRev = obj.reqLong("sentinel_rev"),
        sagaRev = obj.reqLong("saga_rev"),
        handoffRev = obj.reqLong("handoff_rev"),
        shellRev = obj.reqLong("shell_rev"),
    )

    private fun decodeReviewSlice(
        obj: JsonObject,
        connectivity: ConnectivityState,
        operatingMode: OperatingMode,
        fixtureMode: Boolean,
        nowUnixMs: Long,
        walletVerification: WalletVerificationView?,
        json: Json,
    ): ReviewSlice {
        val signGateObj = obj.reqObj("sign_gate")
        val signGate = decodeSignGate(signGateObj, connectivity, fixtureMode)
        val verdictStr = obj.reqStr("verdict")
        val verdictKind = when (verdictStr) {
            "clean" -> VerdictKind.CLEAN
            "hazard_slab", "expired" -> VerdictKind.HAZARD
            else -> VerdictKind.CAUTION
        }

        val firnMark = obj.reqObj("firn_mark")
        val iceReal = obj.reqObj("ice_realizable")
        val jointValObj = obj.optObjOrNull("joint_valuation")
        val jointRealLegacy = obj.optObjOrNull("joint_realizable")
        val gapBps = obj.reqInt("gap_bps")
        val realizableRatioBps = (10_000 - gapBps).coerceIn(0, 10_000)

        val firnDisplay = formatAmountDisplay(firnMark)
        val iceDisplay = formatAmountDisplay(iceReal)
        val gapAmountDisplay = formatAmountDisplay(obj.reqObj("gap_amount"))
        val soloValuation = DualValuationSummary(
            scopeLabel = "Solo Exit",
            markDisplay = firnDisplay,
            realizableDisplay = iceDisplay,
            gapBps = gapBps,
            realizableRatioBps = realizableRatioBps,
            gapAmountDisplay = gapAmountDisplay,
        )
        // P1-11: Decode reconciled JointValuationView with its OWN gap_bps & aggregate friction!
        val jointValuation = when {
            jointValObj != null -> {
                val jGapBps = jointValObj.reqInt("gap_bps")
                DualValuationSummary(
                    scopeLabel = jointValObj.optStr("label", "Joint exit estimate (aggregate)"),
                    markDisplay = firnDisplay,
                    realizableDisplay = formatAmountDisplay(jointValObj.reqObj("realizable")),
                    gapBps = jGapBps,
                    realizableRatioBps = (10_000 - jGapBps).coerceIn(0, 10_000),
                    gapAmountDisplay = formatAmountDisplay(jointValObj.reqObj("gap_amount")),
                    aggregateFrictionDisplay = formatAmountDisplay(jointValObj.reqObj("aggregate_friction_cost")),
                )
            }
            jointRealLegacy != null -> {
                val firnRaw = firnMark.optBigIntClampedLongOrNull("raw_signed") ?: 0L
                val jointRaw = jointRealLegacy.optBigIntClampedLongOrNull("raw_signed") ?: 0L
                val computedGapBps = if (firnRaw > 0L) {
                    (((firnRaw - jointRaw).coerceAtLeast(0L) * 10_000L) / firnRaw).toInt()
                } else {
                    gapBps
                }
                DualValuationSummary(
                    scopeLabel = "Joint Exit",
                    markDisplay = firnDisplay,
                    realizableDisplay = formatAmountDisplay(jointRealLegacy),
                    gapBps = computedGapBps,
                    realizableRatioBps = (10_000 - computedGapBps).coerceIn(0, 10_000),
                )
            }
            else -> null
        }

        val firnRawAbs = (firnMark.optBigIntClampedLongOrNull("raw_signed") ?: 0L).let { if (it < 0L) -it else it }
        val friction = obj.reqObj("friction")
        val gasObj = friction.reqObj("gas_cost")
        val feesObj = friction.reqObj("protocol_exit_fees")
        val slipObj = friction.reqObj("slippage")
        val leakObj = friction.reqObj("unexplained_leak")

        val proceedsBridge = listOf(
            ProceedsLine(
                id = "mark",
                label = "Accounting Mark (Firn)",
                amountDisplay = firnDisplay,
                ratioBps = 10_000,
                isDeduction = false,
            ),
            ProceedsLine(
                id = "gas",
                label = "Execution + L1 gas",
                amountDisplay = formatAmountDisplay(gasObj),
                ratioBps = computeFrictionRatioBps(gasObj, firnRawAbs),
                isDeduction = true,
            ),
            ProceedsLine(
                id = "fees",
                label = "Protocol exit fees",
                amountDisplay = formatAmountDisplay(feesObj),
                ratioBps = computeFrictionRatioBps(feesObj, firnRawAbs),
                isDeduction = true,
            ),
            ProceedsLine(
                id = "slippage",
                label = "Routing slippage",
                amountDisplay = formatAmountDisplay(slipObj),
                ratioBps = computeFrictionRatioBps(slipObj, firnRawAbs),
                isDeduction = true,
            ),
            ProceedsLine(
                id = "leak",
                label = "Unexplained leak",
                amountDisplay = formatAmountDisplay(leakObj),
                ratioBps = computeFrictionRatioBps(leakObj, firnRawAbs),
                isDeduction = true,
            ),
            ProceedsLine(
                id = "net",
                label = "Realizable Exit (Ice)",
                amountDisplay = iceDisplay,
                bpsDisplay = obj.optStr("gap_bps_display", "$gapBps bps"),
                ratioBps = realizableRatioBps,
                isDeduction = false,
                isNetTotal = true,
            ),
        )

        val guardChecks = obj.reqArr("guard_checks").mapIndexed { idx, el ->
            val g = el as? JsonObject
                ?: throw SerializationException("Expected object at review.guard_checks[$idx]")
            val status = g.reqStr("status")
            val tone = g.optStr("tone", "neutral")
            val passed = tone == "lagoon" || status.startsWith("enforced") || status.startsWith("verified")
            val pinCount = g.optInt("codehash_pin_count", 0)
            val minOutCount = g.optInt("min_output_check_count", 0)
            val hfCount = g.optInt("health_check_count", 0)
            GuardCheckRecord(
                code = status,
                label = g.reqStr("label"),
                passed = passed,
                blocksApproval = !passed,
                detail = "$pinCount codehash pins \u00b7 $minOutCount min-out \u00b7 $hfCount HF checks",
            )
        }

        val hazards = obj.reqArr("hazards").mapIndexed { idx, el ->
            el as? JsonObject
                ?: throw SerializationException("Expected object at review.hazards[$idx]")
        }
        val blockingHazards = hazards.filter { it.optBool("blocks_approval", false) }
        val hazardDetails = blockingHazards.firstOrNull()?.let { first ->
            val combinedExplanation = blockingHazards.joinToString(" | ") { it.reqStr("detail") }
            HazardDetails(
                guardCode = first.optStr("diag_code", "E7001"),
                headline = first.reqStr("title"),
                explanation = combinedExplanation,
                decodedCall = "",
                counterfactualLossDisplay = gapAmountDisplay,
                focusScoreLine = 1,
            )
        }
        val cautionReasons = hazards
            .filter { !it.optBool("blocks_approval", false) }
            .map { it.reqStr("title") }

        val certObj = obj.optObjOrNull("certificate")
        val planId = obj.reqStr("plan_id")
        val unsignedExecution = obj.optObjOrNull("unsigned_execution")?.let {
            json.decodeFromJsonElement<VerifiedUnsignedExecution>(it)
        } ?: certObj?.optObjOrNull("unsigned_execution")?.let {
            json.decodeFromJsonElement<VerifiedUnsignedExecution>(it)
        }

        val executionId = unsignedExecution?.executionId
            ?: certObj?.optStr("execution_id", "")?.ifBlank { null }
            ?: (signGate as? SignGateState.Ready)?.executionId
            ?: ""
        val approvalDigest = unsignedExecution?.approvalDigest
            ?: certObj?.optStr("approval_digest", "")?.ifBlank { null }
            ?: (signGate as? SignGateState.Ready)?.approvalDigestHex
            ?: ""
        val digestTail6 = (signGate as? SignGateState.Ready)?.digestFingerprint6
            ?: approvalDigest.removePrefix("0x").removePrefix("0X").lowercase().takeLast(6)

        val remainingSecs = when (signGate) {
            is SignGateState.Ready -> signGate.remainingSeconds
            is SignGateState.Expired -> 0L
            else -> certObj?.let { c ->
                val exp = c.optLong("expires_at_unix_ms", 0L)
                ((exp - nowUnixMs).coerceAtLeast(0L) + 999L) / 1_000L
            } ?: 0L
        }
        val hasActiveTtl = obj.optBool(
            "has_active_ttl",
            signGate is SignGateState.Ready || signGate is SignGateState.Expired,
        )
        val sourceStale = obj.optBool("source_stale", false)
        val cautionDigestInput = obj.optStr("caution_digest_input", "")
        val progressBps = obj.optInt("ttl_progress_bps", 0)
        val totalSecs = if (remainingSecs > 0L && progressBps in 1..10_000) {
            (remainingSecs * 10_000L / progressBps.toLong()).coerceAtLeast(remainingSecs)
        } else {
            remainingSecs.coerceAtLeast(120L)
        }

        // P0-06: Project UnsignedTxPreview strictly from VerifiedUnsignedExecution (never from==to or cert metadata JSON!)
        val chainId = unsignedExecution?.chainId ?: certObj?.optLong("chain_id", 8453L) ?: 8453L
        val unsignedTx = if (unsignedExecution != null) {
            UnsignedTxPreview(
                chainId = unsignedExecution.chainId,
                chainLabel = chainLabelForId(unsignedExecution.chainId),
                fromDisplay = abbreviateHex(unsignedExecution.submitter),
                toDisplay = abbreviateHex(unsignedExecution.to),
                nonce = unsignedExecution.nonce,
                valueDisplay = unsignedExecution.valueDisplay,
                maxFeeDisplay = formatAmountDisplay(gasObj),
                gasLimit = unsignedExecution.gasCeiling,
                methodLabel = unsignedExecution.methodLabel,
                signingHashShort = unsignedExecution.safeTxHash ?: abbreviateHex(unsignedExecution.calldataKeccak),
                safeTxHash = unsignedExecution.safeTxHash,
                approvalDigestHex = unsignedExecution.approvalDigest,
                digestFingerprint6 = digestTail6,
                isSafeBatch = unsignedExecution.safeTxHash != null,
                unsignedJsonSnippet = unsignedExecution.unsignedPayloadJson,
            )
        } else {
            val safeHash = (walletVerification as? WalletVerificationView.Safe)?.safeTxHash
            UnsignedTxPreview(
                chainId = chainId,
                chainLabel = chainLabelForId(chainId),
                fromDisplay = "\u2014",
                toDisplay = when (walletVerification) {
                    is WalletVerificationView.Safe -> walletVerification.toShort
                    is WalletVerificationView.Eoa -> walletVerification.toShort
                    else -> "\u2014"
                },
                nonce = when (walletVerification) {
                    is WalletVerificationView.Safe -> walletVerification.nonce
                    is WalletVerificationView.Eoa -> walletVerification.nonce
                    else -> 0L
                },
                valueDisplay = (walletVerification as? WalletVerificationView.Eoa)?.valueDisplay ?: "\u2014",
                maxFeeDisplay = formatAmountDisplay(gasObj),
                gasLimit = 0L,
                methodLabel = (walletVerification as? WalletVerificationView.Eoa)?.methodLabel
                    ?: (walletVerification as? WalletVerificationView.Safe)?.operationLabel
                    ?: "\u2014",
                signingHashShort = safeHash ?: "",
                safeTxHash = safeHash,
                approvalDigestHex = approvalDigest,
                digestFingerprint6 = digestTail6,
                isSafeBatch = walletVerification is WalletVerificationView.Safe,
                unsignedJsonSnippet = "",
            )
        }

        val exportAuthorization = obj.optObjOrNull("export_authorization")?.let { ea ->
            ExportAuthorization(
                canExportUnsignedJson = ea.optBool("can_export_unsigned_json", false),
                canLaunchWallet = ea.optBool("can_launch_wallet", false),
                canDisplayQr = ea.optBool("can_display_qr", false),
                requiresCautionConfirmation = ea.optBool("requires_caution_confirmation", false),
                cautionConfirmed = ea.optBool("caution_confirmed", false),
                lockReason = ea.optStrOrNull("lock_reason"),
            )
        } ?: ExportAuthorizationEvaluator.evaluate(
            operatingMode = operatingMode,
            gate = signGate,
            hasVerifiedUnsignedExecution = unsignedExecution?.isCompleteAndValid() == true,
            requiresCautionConfirmation = cautionReasons.isNotEmpty(),
            cautionConfirmed = cautionDigestInput.isNotEmpty() &&
                cautionDigestInput.equals(digestTail6, ignoreCase = true),
            hasBlockingActiveIntent = false,
            journalCommittedForQr = false,
        )

        val reviewOrigin = obj.optObjOrNull("review_origin")?.let { ro ->
            runCatching { json.decodeFromJsonElement<ReviewOrigin>(ro) }.getOrNull()
        } ?: ReviewOrigin.Strategy()

        val activeScenario = obj.optStr("active_scenario", "clean_review")
        return ReviewSlice(
            strategyTitle = obj.reqStr("plan_title"),
            verdictKind = verdictKind,
            verdictHeadline = obj.reqStr("verdict_headline"),
            verdictSummary = obj.reqStr("verdict_detail"),
            cautionReasons = cautionReasons,
            hazard = hazardDetails,
            signGate = signGate,
            exportAuthorization = exportAuthorization,
            reviewOrigin = reviewOrigin,
            executionId = executionId,
            planIdShort = abbreviateHex(planId),
            certificateTotalSeconds = totalSecs,
            certificateRemainingSeconds = remainingSecs,
            certificateSealed = obj.optStr("simulation_status", "idle") == "certified" && certObj != null,
            hasActiveTtl = hasActiveTtl,
            sourceStale = sourceStale,
            soloValuation = soloValuation,
            jointValuation = jointValuation,
            proceedsBridge = proceedsBridge,
            guardChecks = guardChecks,
            unsignedTx = unsignedTx,
            unsignedExecution = unsignedExecution,
            walletVerification = walletVerification,
            typedDigestInput = cautionDigestInput,
            hazardPreviewInjected = activeScenario == "garnet_hazard" || blockingHazards.isNotEmpty(),
        )
    }

    private fun computeFrictionRatioBps(amountObj: JsonObject, firnRawAbs: Long): Int {
        if (firnRawAbs <= 0L) return 0
        val raw = amountObj.optBigIntClampedLongOrNull("raw_signed") ?: 0L
        val absRaw = if (raw < 0L) -raw else raw
        return ((absRaw * 10_000L) / firnRawAbs).toInt().coerceIn(0, 10_000)
    }

    private fun decodeSignGate(
        obj: JsonObject,
        connectivity: ConnectivityState,
        fixtureMode: Boolean,
    ): SignGateState = when (val state = obj.reqStr("state")) {
        "ready" -> SignGateState.Ready(
            executionId = obj.reqStr("execution_id"),
            approvalDigestHex = obj.reqStr("approval_digest"),
            digestFingerprint6 = obj.reqStr("approval_digest_short"),
            expiresAtUnixMs = obj.reqLong("expires_at_unix_ms"),
            remainingSeconds = obj.reqLong("remaining_secs"),
            ttlBand = decodeTtlBand(obj.reqStr("ttl_band")),
            requiresDigestEntry = false,
            digestVerified = false,
        )
        "blocked_by_hazard" -> {
            val reasons = obj.reqArr("reasons").map { (it as JsonPrimitive).content }
            val codes = obj.optArr("diag_codes").map { (it as JsonPrimitive).content }
            SignGateState.BlockedByHazard(
                reasons = reasons,
                guardCode = codes.firstOrNull() ?: "E7001",
            )
        }
        "expired" -> SignGateState.Expired(
            expiredAtUnixMs = obj.reqLong("expired_at_unix_ms"),
        )
        "stale_block_pin" -> SignGateState.StaleBlockPin(
            pinAgeSeconds = obj.reqLong("pin_age_secs"),
            maxGateAgeSeconds = obj.optLong("max_age_secs", SignGateEvaluator.MAX_GATE_AGE_SECS),
            offline = connectivity == ConnectivityState.OFFLINE_503,
        )
        "missing_certificate" -> SignGateState.MissingCertificate(
            demoMode = fixtureMode,
            detail = obj.optStr("reason", "No verified SimulationCertificate attached."),
        )
        "simulation_pending" -> SignGateState.SimulationPending(
            slotKey = obj.optStr("status_label", "review_sim"),
        )
        else -> throw SerializationException("Unknown Rust SignGateState variant: '$state'")
    }

    private fun decodeRailMapSlice(obj: JsonObject): RailMapSlice {
        val chainsArr = obj.reqArr("chains")
        val chains = ArrayList<String>(chainsArr.size)
        val chainIndexMap = HashMap<String, Int>(chainsArr.size * 2 + 2)
        for (idx in chainsArr.indices) {
            val chainName = (chainsArr[idx] as JsonPrimitive).content
            chains.add(chainName)
            chainIndexMap.putIfAbsent(chainName, idx)
        }
        val nodesArr = obj.reqArr("nodes")
        val nodeColMap = HashMap<String, Int>((nodesArr.size * 4) / 3 + 4)
        val occupiedLaneCols = IntIntNextFreeTable(nodesArr.size)
        val boundaryIds = HashSet<String>()
        val steps = ArrayList<RailMapStep>(nodesArr.size)
        for (idx in nodesArr.indices) {
            val n = nodesArr[idx] as? JsonObject
                ?: throw SerializationException("Expected object at rail_map.nodes[$idx]")
            val id = n.reqStr("id")
            val chain = n.reqStr("chain")
            val laneIndex = chainIndexMap[chain] ?: 0
            val col = occupiedLaneCols.claimNextFree(laneIndex, n.optInt("wave", idx))
            nodeColMap[id] = col
            val isAsyncBoundary = n.optBool("is_async_boundary", false)
            if (isAsyncBoundary) {
                boundaryIds.add(id)
            }
            val abi = n.optStr("abi_summary", "")
            val kind = n.optStr("kind", "call")
            val status = n.optStr("status", "ready")
            val glyph = when {
                isAsyncBoundary || kind == "bridge" -> "hpm.status.bridge-attested"
                kind == "guard" -> "hpm.status.simulated"
                status == "blocked" -> "hpm.status.caution"
                status == "settled" -> "hpm.status.succeeded"
                status == "pending" -> "hpm.status.awaiting-approval"
                else -> "hpm.status.live"
            }
            steps.add(
                RailMapStep(
                    stepId = id,
                    label = n.reqStr("label"),
                    chainLabel = chain,
                    protocol = n.optStr("protocol", ""),
                    laneIndex = laneIndex,
                    columnIndex = col,
                    glyphId = glyph,
                    isBridgeBoundary = isAsyncBoundary,
                    bundleId = n.optStrOrNull("bundle_id"),
                    loweredSelector = abi.substringBefore('(').ifBlank { kind },
                    gasEstimate = 0L,
                    summary = status,
                    abiPreview = abi,
                ),
            )
        }
        val edgesArr = obj.reqArr("edges")
        val edges = ArrayList<RailMapEdge>(edgesArr.size)
        for (idx in edgesArr.indices) {
            val e = edgesArr[idx] as? JsonObject
                ?: throw SerializationException("Expected object at rail_map.edges[$idx]")
            val from = e.reqStr("from_id")
            val to = e.reqStr("to_id")
            edges.add(
                RailMapEdge(
                    fromStepId = from,
                    toStepId = to,
                    isAsyncBridge = from in boundaryIds || to in boundaryIds,
                ),
            )
        }
        val bundlesArr = obj.reqArr("bundles")
        val bundles = ArrayList<RailMapBundle>(bundlesArr.size)
        for (idx in bundlesArr.indices) {
            val b = bundlesArr[idx] as? JsonObject
                ?: throw SerializationException("Expected object at rail_map.bundles[$idx]")
            val chain = b.reqStr("chain")
            val nodeIdsArr = b.optArr("node_ids")
            var minCol = Int.MAX_VALUE
            var maxCol = Int.MIN_VALUE
            var hasCol = false
            for (j in nodeIdsArr.indices) {
                val memberId = (nodeIdsArr[j] as JsonPrimitive).content
                val memberCol = nodeColMap[memberId]
                if (memberCol != null) {
                    if (!hasCol) {
                        minCol = memberCol
                        maxCol = memberCol
                        hasCol = true
                    } else {
                        if (memberCol < minCol) minCol = memberCol
                        if (memberCol > maxCol) maxCol = memberCol
                    }
                }
            }
            val wave = b.optInt("wave", 0)
            bundles.add(
                RailMapBundle(
                    bundleId = b.reqStr("id"),
                    label = b.reqStr("label"),
                    laneIndex = chainIndexMap[chain] ?: 0,
                    startColumn = if (hasCol) minCol else wave,
                    endColumn = if (hasCol) maxCol else wave,
                ),
            )
        }
        val selected = obj.optStrOrNull("selected_node_id") ?: steps.firstOrNull()?.stepId.orEmpty()
        return RailMapSlice(
            layoutHash = obj.reqStr("layout_hash"),
            executionMode = obj.reqStr("async_strategy"),
            lanes = chains,
            steps = steps,
            edges = edges,
            bundles = bundles,
            selectedStepId = selected,
        )
    }

    private fun decodeStrataSlice(obj: JsonObject): StrataSlice {
        val nodesArr = obj.reqArr("nodes")
        val parentIds = HashSet<String>()
        for (idx in nodesArr.indices) {
            val n = nodesArr[idx] as? JsonObject
                ?: throw SerializationException("Expected object at strata.nodes[$idx]")
            n.optStrOrNull("parent_id")?.let(parentIds::add)
        }
        val nodes = ArrayList<StrataNode>(nodesArr.size)
        for (idx in nodesArr.indices) {
            val n = nodesArr[idx] as JsonObject
            val id = n.reqStr("id")
            nodes.add(
                StrataNode(
                    positionId = id,
                    parentId = n.optStrOrNull("parent_id"),
                    label = n.reqStr("label"),
                    protocol = n.reqStr("protocol"),
                    chainLabel = n.reqStr("chain"),
                    depth = n.reqInt("depth"),
                    isLookThroughOnly = n.optBool("is_look_through_only", false),
                    realizableDisplay = formatAmountDisplay(n.reqObj("ice_realizable")),
                    markDisplay = formatAmountDisplay(n.reqObj("firn_mark")),
                    principalBps = n.optInt("share_bps", 0),
                    yieldBps = n.optInt("earned_yield_bps", 0),
                    incentivesBps = n.optInt("incentive_bps", 0),
                    debtBps = n.optInt("exit_gap_bps", 0),
                    expanded = n.optBool("expanded", true),
                    hasChildren = id in parentIds,
                ),
            )
        }
        val excludedCount = obj.optInt("excluded_look_through_count", 0)
        // P1-12: Keep look_through_total_mark strictly separate from owned_total_mark & never conflate excludedCount with is_partial_total!
        val lookThroughObj = obj.optObjOrNull("look_through_total_mark")
        return StrataSlice(
            ownedTotalDisplay = formatAmountDisplay(obj.reqObj("owned_total_realizable")),
            lookThroughExposureDisplay = lookThroughObj?.let(::formatAmountDisplay) ?: "0.00 USDC",
            isPartialTotal = obj.optBool("is_partial_total", false),
            excludedLookThroughCount = excludedCount,
            selectedNodeId = obj.optStrOrNull("selected_node_id"),
            nodes = nodes,
            attribution = emptyList(),
        )
    }

    // Only Rust formats money. The compact view carries either a single shared
    // triple of displays or one triple per row in the previous verified order.
    private fun localizedFleet(obj: JsonObject, fleet: FleetSlice): FleetSlice {
        val totals = obj.reqArr("totals")
        val displays = obj.reqArr("displays")
        if (obj.size != 3 || obj["fleet_locale_v1"] != JsonPrimitive(fleet.rows.size) ||
            totals.size != 5 || (displays.size != 1 && displays.size != fleet.rows.size)
        ) {
            throw SerializationException("Invalid localized Fleet size")
        }
        fun JsonArray.display(index: Int): String =
            (get(index) as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: throw SerializationException("Expected a display string")

        var rows: MutableList<FleetPositionRow>? = null
        for (index in fleet.rows.indices) {
            val old = fleet.rows[index]
            val row = displays[if (displays.size == 1) 0 else index] as? JsonArray
            if (row == null || row.size != 3) throw SerializationException("Invalid localized Fleet row")
            val mark = row.display(0)
            val realizable = row.display(1)
            val delta = row.display(2)
            if (mark != old.markDisplay || realizable != old.realizableDisplay || delta != old.delta24hDisplay) {
                if (rows == null) rows = fleet.rows.toMutableList()
                rows[index] = old.copy(markDisplay = mark, realizableDisplay = realizable, delta24hDisplay = delta)
            }
        }
        return fleet.copy(
            accountingMarkDisplay = totals.display(0),
            netRealizableDisplay = totals.display(1),
            delta24hDisplay = totals.display(2),
            inTransitUsdcDisplay = totals.display(3),
            awaitingWave1UsdcDisplay = totals.display(4),
            rows = rows ?: fleet.rows,
        )
    }

    private fun decodeFleetSlice(obj: JsonObject): FleetSlice {
        val pinnedArr = obj.optArr("pinned_ids")
        val pinnedIds: Set<String> = if (pinnedArr.isEmpty()) {
            emptySet()
        } else {
            HashSet<String>(pinnedArr.size * 2 + 2).also { set ->
                for (i in pinnedArr.indices) {
                    (pinnedArr[i] as? JsonPrimitive)?.content?.let(set::add)
                }
            }
        }
        val rowsArr = obj.reqArr("rows")
        val rows = ArrayList<FleetPositionRow>(rowsArr.size)
        for (idx in rowsArr.indices) {
            val r = rowsArr[idx] as? JsonObject
                ?: throw SerializationException("Expected object at fleet.rows[$idx]")
            val id = r.reqStr("id")
            val attention = r.optBool("needs_attention", false)
            rows.add(
                FleetPositionRow(
                    positionId = id,
                    label = r.reqStr("label"),
                    protocol = r.reqStr("protocol"),
                    chainLabel = r.reqStr("chain"),
                    holderShort = "",
                    realizableDisplay = formatAmountDisplay(r.reqObj("ice_realizable")),
                    realizableMinor = r.reqBigIntClampedLong("realizable_raw"),
                    markDisplay = formatAmountDisplay(r.reqObj("firn_mark")),
                    delta24hDisplay = r.optStr("delta_24h_display", "+0.00"),
                    exitGapBps = r.reqInt("exit_gap_bps"),
                    healthFactorBps = r.optIntOrNull("health_factor_bps"),
                    glyphId = if (attention) "hpm.status.caution" else "hpm.status.succeeded",
                    needsAttentionReason = if (attention) r.optStrOrNull("attention_reason") else null,
                    pinned = id in pinnedIds,
                ),
            )
        }
        val sortKey = when (obj.optStr("sort_by", "realizable_desc")) {
            "exit_gap_desc" -> FleetSortKey.GAP_DESC
            "health_factor_asc" -> FleetSortKey.HF_ASC
            else -> FleetSortKey.VALUE_DESC
        }
        val chainFilter = obj.optStrOrNull("chain_filter") ?: "All"
        return FleetSlice(
            totalPositions = obj.reqInt("total_count"),
            netRealizableDisplay = formatAmountDisplay(obj.reqObj("total_ice_realizable")),
            accountingMarkDisplay = formatAmountDisplay(obj.reqObj("total_firn_mark")),
            inTransitUsdcDisplay = obj.optStr("in_transit_usdc_display", "0.00 USDC"),
            awaitingWave1UsdcDisplay = obj.optStr("awaiting_wave1_usdc_display", "0.00 USDC"),
            delta24hDisplay = obj.optStr("delta_24h_display", "+0.00"),
            weightedExitGapBps = obj.reqInt("aggregate_exit_gap_bps"),
            minHealthFactorBps = obj.optIntOrNull("min_health_factor_bps"),
            searchQuery = obj.optStr("search_query", ""),
            selectedChainFilter = chainFilter,
            sortKey = sortKey,
            rows = rows,
        )
    }

    private fun decodeHistorySlice(obj: JsonObject): HistorySlice {
        val pointsArr = obj.reqArr("points")
        val points = ArrayList<HistoryPoint>(pointsArr.size)
        var unpricedCount = 0
        for (idx in pointsArr.indices) {
            val p = pointsArr[idx] as? JsonObject
                ?: throw SerializationException("Expected object at history.points[$idx]")
            val mark = p.optBigIntClampedLongOrNull("mark_raw")
            val real = p.optBigIntClampedLongOrNull("realizable_raw")
            val isUnpriced = mark == null || real == null
            if (isUnpriced) unpricedCount += 1
            points.add(
                HistoryPoint(
                    label = p.reqStr("date_label"),
                    timestampUnixMs = p.reqLong("timestamp_unix_ms"),
                    markMinor = mark,
                    realizableMinor = real,
                    markDisplay = p.optStrOrNull("mark_display"),
                    realizableDisplay = p.optStrOrNull("realizable_display"),
                    exitGapBps = p.optIntOrNull("exit_gap_bps"),
                    isUnpricedGap = isUnpriced,
                ),
            )
        }
        val windowDays = obj.optInt("window_days", 90)
        val completed = obj.optInt("backfill_completed", 0)
        val total = obj.optInt("backfill_total", 0)
        val pinLabel = obj.optStr("snapshot_pin_label", "")
        val hashIdx = pinLabel.indexOf('#')
        val checkpoints = if (hashIdx >= 0) {
            listOf(
                PinnedChainCheckpoint(
                    chainLabel = pinLabel.substring(0, hashIdx),
                    blockNumber = parseDigitsLongOrZero(pinLabel, hashIdx + 1),
                    blockHashShort = pinLabel,
                ),
            )
        } else {
            emptyList()
        }
        val queryStatus = obj.optObjOrNull("query_status")?.let { qs ->
            when (qs.optStr("status", "idle")) {
                "loading" -> HistoryQueryStatus.Loading
                "loaded" -> HistoryQueryStatus.Loaded
                "error" -> HistoryQueryStatus.Error(qs.optStr("detail", "History query failed"))
                else -> HistoryQueryStatus.Idle
            }
        } ?: if (points.isNotEmpty()) HistoryQueryStatus.Loaded else HistoryQueryStatus.Idle
        val selectedIdx = obj.optIntOrNull("selected_point_index")
            ?.coerceIn(0, (points.size - 1).coerceAtLeast(0))
            ?: (points.size - 1).coerceAtLeast(0)
        return HistorySlice(
            addressDisplay = obj.reqStr("queried_address"),
            completedAddress = obj.optStrOrNull("completed_address"),
            queryStatus = queryStatus,
            isFixtureData = obj.optBool("is_fixture_data", false),
            rangeLabel = "${windowDays}d",
            backfillCompleted = completed,
            backfillTotal = total,
            backfillEtaText = if (total > 0 && completed >= total) "Complete" else "$completed/$total",
            twrDisplay = obj.optStr("twr_display", "+0.00%"),
            mwrDisplay = obj.optStr("mwr_display", "+0.00%"),
            unpricedCount = unpricedCount,
            points = points,
            selectedPointIndex = selectedIdx,
            pinnedCheckpoints = checkpoints,
            exportReady = obj.optBool("export_ready", false),
        )
    }

    private fun decodeScoreSlice(obj: JsonObject): ScoreSlice {
        val analysis = obj.reqObj("analysis")
        val diagnostics = analysis.reqArr("diagnostics").mapIndexed { idx, el ->
            val d = el as? JsonObject
                ?: throw SerializationException("Expected object at score.analysis.diagnostics[$idx]")
            decodeHclDiagnostic(d)
        }
        val flow = analysis.optObjOrNull("flow_summary")
        val filePath = obj.reqStr("file_path")
        val diffSummary = if (flow != null) {
            listOf(
                "mode=${flow.optStr("mode", "empty")}",
                "nodes=${flow.optInt("node_count", 0)}",
                "edges=${flow.optInt("edge_count", 0)}",
                "positions=${flow.optInt("position_count", 0)}",
            )
        } else {
            emptyList()
        }
        return ScoreSlice(
            workspaceName = filePath.substringBefore('/', "workspace"),
            fileRelPath = filePath,
            isReadOnlyMobile = true,
            sourceHcl = obj.reqStr("buffer"),
            focusLine = diagnostics.firstOrNull()?.line,
            analyzeLatencyUs = 0L,
            diagnostics = diagnostics,
            moduleCatalog = emptyList(),
            diffSummary = diffSummary,
        )
    }

    private fun decodeHclDiagnostic(obj: JsonObject): HclDiagnostic {
        val severity = when (obj.reqStr("severity")) {
            "error" -> DiagnosticSeverity.ERROR
            "warning" -> DiagnosticSeverity.WARNING
            else -> DiagnosticSeverity.INFO
        }
        return HclDiagnostic(
            code = obj.reqStr("code"),
            severity = severity,
            line = obj.reqInt("line"),
            column = obj.reqInt("col"),
            message = obj.reqStr("message"),
            quickFixLabel = obj.optStrOrNull("help"),
        )
    }

    private fun decodeSentinelSlice(obj: JsonObject, nowUnixMs: Long, json: Json): SentinelSlice {
        val feedsArr = obj.reqArr("feeds")
        val feeds = ArrayList<ExExChainFeed>(feedsArr.size)
        for (idx in feedsArr.indices) {
            val f = feedsArr[idx] as? JsonObject
                ?: throw SerializationException("Expected object at sentinel.feeds[$idx]")
            val tone = f.optStr("tone", "neutral")
            feeds.add(
                ExExChainFeed(
                    chainLabel = f.reqStr("chain_label"),
                    cadenceLabel = f.optStr("cadence_label", "12s"),
                    latestBlock = f.reqLong("head_block"),
                    latencyMs = f.optInt("lag_ms", 0),
                    healthy = tone != "garnet",
                ),
            )
        }
        val policiesArr = obj.optArr("policies")
        val policiesById: Map<String, JsonObject> = if (policiesArr.isEmpty()) {
            emptyMap()
        } else {
            HashMap<String, JsonObject>(policiesArr.size * 2 + 2).also { map ->
                for (i in policiesArr.indices) {
                    val policyObj = policiesArr[i] as? JsonObject ?: continue
                    map[policyObj.reqStr("policy_id")] = policyObj
                }
            }
        }
        val alertsArr = obj.reqArr("alerts")
        val alerts = ArrayList<SentinelAlert>(alertsArr.size)
        var unresolvedFallbackCount = 0
        for (idx in alertsArr.indices) {
            val a = alertsArr[idx] as? JsonObject
                ?: throw SerializationException("Expected object at sentinel.alerts[$idx]")
            val policyId = a.reqStr("policy_id")
            val policy = policiesById[policyId]
            val whoMustAct = decodeWhoMustAct(a.optStr("who_must_act", "user_action_required"))
            val silencedUntil = a.optLongOrNull("silenced_until_unix_ms")
            val framesArr = a.optArr("top_frame_indices")
            val topFrames: List<Int> = if (framesArr.isEmpty()) {
                emptyList()
            } else {
                ArrayList<Int>(framesArr.size).also { list ->
                    for (j in framesArr.indices) {
                        list.add((framesArr[j] as JsonPrimitive).content.toInt())
                    }
                }
            }
            val guardSelector = a.optStr("guard_selector", "")
            val pauseStateObj = policy?.optObjOrNull("pause_state")
            val pauseState = when (pauseStateObj?.optStr("state", "active")) {
                "pending_confirmation" -> PolicyPauseState.PendingConfirmation
                "paused_confirmed" -> PolicyPauseState.PausedConfirmed
                "failed" -> PolicyPauseState.Failed(pauseStateObj.optStr("reason", "Pause request failed"))
                else -> if (policy?.optBool("paused", false) == true) {
                    PolicyPauseState.PausedConfirmed
                } else {
                    PolicyPauseState.Active
                }
            }
            val isGuardian = whoMustAct == WhoMustAct.GUARDIAN_HANDLED || whoMustAct == WhoMustAct.GUARDIAN_IN_FLIGHT
            val resolved = a.optBool("resolved", false)
            if (!resolved) unresolvedFallbackCount += 1
            alerts.add(
                SentinelAlert(
                    alertId = a.reqStr("event_id"),
                    policyId = policyId,
                    positionId = policy?.optStrOrNull("position_id") ?: policyId,
                    policyName = policyId,
                    chainLabel = a.reqStr("chain_label"),
                    chainId = a.optLong("chain_id", 8453L),
                    blockNumber = a.reqLong("block_number"),
                    triggerKind = a.reqStr("trigger_kind"),
                    severity = decodeSentinelSeverity(a.reqStr("severity")),
                    stageLabel = a.optStr("trigger_kind", "Alert"),
                    plainVerdict = a.optStr("plain_verdict", ""),
                    atRiskDisplay = a.optStr("at_risk_display", ""),
                    whoMustAct = whoMustAct,
                    outcomeLabel = a.optStr("outcome_label", "").ifBlank { whoMustAct.defaultOutcomeLabel },
                    deltaLossBps = a.optInt("avoided_loss_bps", 0),
                    totalCostBps = a.optInt("exit_cost_bps", 0),
                    guardV2ContractShort = "HpmPostConditionGuardV2",
                    guardV2Selector = guardSelector.ifBlank { "0x00000000" },
                    guardV2Verified = guardSelector.isNotBlank() && guardSelector != "0x00000000",
                    custodyModeLabel = if (isGuardian) "Isolated Guardian" else "External wallet",
                    isAutonomousGuardian = isGuardian,
                    onnxUncertaintyBps = 0,
                    onnxTopFrames = topFrames,
                    onnxScores = emptyList(),
                    summary = a.reqStr("summary"),
                    acknowledged = a.optBool("acknowledged", false),
                    resolved = resolved,
                    policyPaused = pauseState == PolicyPauseState.PausedConfirmed,
                    pauseState = pauseState,
                    pausedUntilUnixMs = policy?.optLongOrNull("paused_until_unix_ms"),
                    silencedUntilUnixMs = silencedUntil,
                    silencedLabel = silencedUntil?.let { "Silenced" },
                ),
            )
        }
        val capBps = obj.optInt("griefing_budget_cap_bps", 100)
        val lastHeartbeat = obj.optLong("last_heartbeat_unix_ms", 0L).let {
            if (it > 0L) it else nowUnixMs
        }
        val heartbeatStatus = obj.optObjOrNull("heartbeat_status")?.let {
            runCatching { json.decodeFromJsonElement<HeartbeatStatus>(it) }.getOrNull()
        }
        val overnightSummary = obj.optObjOrNull("overnight_summary")?.let {
            runCatching { json.decodeFromJsonElement<OvernightSummary>(it) }.getOrNull()
        }
        return SentinelSlice(
            overallSeverity = decodeSentinelSeverity(obj.reqStr("overall_severity")),
            summaryText = obj.reqStr("summary"),
            griefingBudgetUsedBps = obj.optInt("griefing_budget_used_bps", 0),
            griefingBudgetCapDisplay = "$capBps bps / 24h",
            unresolvedCount = obj.optInt("unresolved_count", unresolvedFallbackCount),
            suppressedOverCapCount = obj.optInt("suppressed_over_cap_count", 0),
            wakeOnHandledGuardian = obj.optBool("wake_on_handled_guardian", false),
            pipelineHeartbeat = PipelineHeartbeat(lastHeartbeatUnixMs = lastHeartbeat),
            heartbeatStatus = heartbeatStatus,
            overnightSummary = overnightSummary,
            chainFeeds = feeds,
            alerts = alerts,
        )
    }

    private fun decodeSagaSlice(obj: JsonObject, nowUnixMs: Long): SagaSlice {
        val all = obj.reqArr("sagas").mapIndexed { idx, el ->
            val s = el as? JsonObject
                ?: throw SerializationException("Expected object at saga.sagas[$idx]")
            val phase = decodeSagaPhase(s.reqStr("state"))
            val src = s.reqStr("src_chain_label")
            val dst = s.reqStr("dst_chain_label")
            val symbol = s.optStr("asset_symbol", "USDC")
            val decimals = s.optInt("asset_decimals", 6)
            val expectedRaw = s.reqRawStr("expected_amount_raw")
            val actualRaw = s.optRawStrOrNull("actual_delivered_amount_raw")
            val opStackPhase = s.optStrOrNull("op_stack_phase")?.let(::decodeOpStackPhase)
            val reorgCount = s.optInt("reorg_rollback_count", 0)
            val note = s.optStr("status_note", "")
            val startedMs = s.optLong("started_at_unix_ms", 0L).let {
                if (it > 0L) it else s.optLong("updated_at_unix_ms", nowUnixMs)
            }
            val dstHashFull = s.optStrOrNull("dst_block_hash")
            val wave1ResimObj = s.optObjOrNull("wave1_resim")
            BridgeSaga(
                sagaId = s.reqStr("saga_id"),
                sagaIdShort = s.reqStr("saga_id_short"),
                routeLabel = "$src \u2192 $dst",
                bridgeProtocol = s.reqStr("bridge_protocol"),
                executionMode = if (opStackPhase != null) "op_stack_canonical" else "async_bridge",
                phase = phase,
                srcChainId = s.optLong("src_chain_id", 1L),
                dstChainId = s.optLong("dst_chain_id", 8453L),
                confirmationsCurrent = s.optInt("current_confirmations", 0),
                confirmationsTarget = s.optInt("target_confirmations", 1),
                confirmationsChain = dst,
                startedAtUnixMs = startedMs,
                etaSeconds = s.optLong("eta_p50_secs", 0L),
                expectedDeliveredDisplay = formatUnsignedUnits(expectedRaw, decimals, symbol),
                actualDeliveredDisplay = actualRaw?.let { formatUnsignedUnits(it, decimals, symbol) },
                actualDeliveredAmountRaw = actualRaw,
                wave1ResimVerified = wave1ResimObj != null,
                wave1ApprovalDigest = s.optStrOrNull("wave1_approved_digest")
                    ?: wave1ResimObj?.optStrOrNull("approval_digest"),
                reorgCount = reorgCount,
                reorgNotice = if (reorgCount > 0 && note.isNotBlank()) note else null,
                statusNote = note.ifBlank { null },
                destBlockHashShort = dstHashFull?.let(::abbreviateHex),
                destBlockHashFull = dstHashFull,
                opStackPhase = opStackPhase,
                opStackProvenAtUnixMs = s.optLongOrNull("op_stack_proven_at_unix_ms"),
                opStackInitiateTxHash = s.optStrOrNull("op_stack_initiate_tx_hash"),
                opStackProveTxHash = s.optStrOrNull("op_stack_prove_tx_hash"),
                opStackFinalizeTxHash = s.optStrOrNull("op_stack_finalize_tx_hash"),
                challengeWindowLabel = if (opStackPhase != null) "7d challenge window" else null,
            )
        }
        val (completed, active) = all.partition { it.phase == SagaPhase.COMPLETED }
        return SagaSlice(
            inTransitUsdcDisplay = obj.optStr("in_transit_usdc_display", "0.00 USDC"),
            awaitingWave1UsdcDisplay = obj.optStr("awaiting_wave1_usdc_display", "0.00 USDC"),
            selectedSagaId = obj.optStrOrNull("selected_saga_id"),
            activeSagas = active,
            completedSagas = completed,
        )
    }

    private fun decodeSigningHandoffSlice(
        obj: JsonObject,
        json: Json,
        selectedWalletOverride: ExternalWalletKind?,
    ): SigningHandoffSlice {
        val activeIntent = obj.optObjOrNull("active_intent")?.let(::decodeSigningIntentRecord)
        val transport = decodeTransport(obj.reqStr("preferred_transport"))
        val walletVerification = obj.optObjOrNull("wallet_verification")?.let {
            json.decodeFromJsonElement<WalletVerificationView>(it)
        }
        val coSignerBrief = obj.optObjOrNull("co_signer_brief")?.let {
            json.decodeFromJsonElement<CoSignerBrief>(it)
        }
        val signerChips = obj.optArr("signer_chips").map {
            json.decodeFromJsonElement<SignerSignatureChip>(it)
        }
        val planId = obj.optStrOrNull("plan_id")
            ?: obj.optStrOrNull("active_digest_short")
            ?: ""
        val approvalDigest = obj.optStrOrNull("approval_digest")
            ?: obj.optStrOrNull("active_digest_short")
        val statusMsg = obj.optStr("status_message", "").ifBlank { null }
        val defaultCanRetry = activeIntent == null || activeIntent.status == SigningIntentStatus.ABANDONED_SAFE_TO_RETRY
        val defaultCanDismiss = activeIntent == null || !activeIntent.status.blocksNewExport()
        val defaultCanReplace = activeIntent?.status?.allowsSameNonceReplacement() == true
        return SigningHandoffSlice(
            activeIntent = activeIntent,
            journalHistory = listOfNotNull(activeIntent),
            lastReconciliationMessage = statusMsg,
            selectedWallet = selectedWalletOverride ?: activeIntent?.wallet ?: ExternalWalletKind.SAFE_MOBILE,
            selectedTransport = transport,
            planId = planId,
            approvalDigest = approvalDigest,
            walletVerification = walletVerification,
            coSignerBrief = coSignerBrief,
            signerChips = signerChips,
            canRetry = obj.optBool("can_retry", defaultCanRetry),
            canReplace = obj.optBool("can_replace", defaultCanReplace),
            canDismiss = obj.optBool("can_dismiss", defaultCanDismiss),
            retryBlockReason = obj.optStrOrNull("retry_block_reason"),
            journalCommitted = obj.optBool("journal_committed", false),
            pendingRecoveryCount = obj.optInt("pending_recovery_count", 0),
            sheetVisible = obj.optStr("sheet_visibility", "closed") == "open",
        )
    }

    private fun decodeLinkSessions(handoffObj: JsonObject): List<HpmLinkSession> =
        handoffObj.optObjOrNull("link_session")?.let { ls ->
            val linkStatus = when (ls.reqStr("state")) {
                "awaiting_peer_scan" -> HpmLinkStatus.DISCOVERING
                "awaiting_sas_confirm" -> HpmLinkStatus.AWAITING_SAS
                "paired" -> HpmLinkStatus.PAIRED_LAN
                "revoked" -> HpmLinkStatus.TAMPER_REJECTED
                else -> HpmLinkStatus.UNPAIRED
            }
            listOf(
                HpmLinkSession(
                    sessionId = ls.reqStr("device_id"),
                    peerDeviceName = ls.reqStr("label"),
                    peerPlatform = ls.reqStr("platform"),
                    transportLabel = "HPM-LINK/1",
                    serviceHost = "127.0.0.1",
                    servicePort = 0,
                    sasCode6 = ls.optStrOrNull("sas_code").orEmpty(),
                    sasVerified = linkStatus == HpmLinkStatus.PAIRED_LAN,
                    status = linkStatus,
                ),
            )
        } ?: emptyList()

    private fun decodeShellSlice(
        obj: JsonObject,
        connectivity: ConnectivityState,
        operatingMode: OperatingMode,
        nowUnixMs: Long,
        fixtureMode: Boolean,
        linkSessions: List<HpmLinkSession>,
        unreadSentinelCount: Int,
        activeSagaCount: Int,
    ): ShellSlice {
        val pinObj = obj.reqObj("block_pin")
        val pin = SnapshotPinInfo(
            chainLabel = pinObj.reqStr("chain_label"),
            blockNumber = pinObj.reqLong("block_number"),
            blockHashShort = pinObj.reqStr("block_hash_short"),
            ageSeconds = pinObj.reqLong("age_secs"),
        )

        val apiBaseUrl = obj.optStrOrNull("api_base_url")
        val backendLabel = when (operatingMode) {
            OperatingMode.LIVE -> apiBaseUrl ?: "Connected (hpm serve)"
            OperatingMode.DEMO_LOCKED -> "Offline Demo (signing locked)"
            OperatingMode.WATCH_ONLY -> "Watch-only (read-only)"
            OperatingMode.OFFLINE_UNCONFIGURED -> "Not connected"
        }
        val motionPhaseBps = obj.optIntOrNull("motion_phase_bps")
        return ShellSlice(
            activeRoute = decodeRoute(obj.reqStr("route")),
            onboardingStage = decodeOnboardingStage(obj.optStr("onboarding_stage", "welcome")),
            operatingMode = operatingMode,
            apiBaseUrl = apiBaseUrl,
            connectivity = connectivity,
            snapshotPin = pin,
            privacyMode = decodePrivacyMode(obj.reqStr("privacy")),
            themeMode = decodeThemeMode(obj.reqStr("theme")),
            contrastMode = decodeContrastMode(obj.reqStr("contrast")),
            cvdMode = decodeCvdMode(obj.reqStr("cvd")),
            localeTag = obj.optStr("locale", "en-US"),
            baseCurrency = obj.optStr("base_currency", "USDC"),
            dynamicTypeOverride = obj.optStr("dynamic_type", "default"),
            fixtureMode = fixtureMode,
            disableMotion = obj.optBool("motion_disabled", false),
            frozenMotionPhase = motionPhaseBps?.let { it.toFloat() / 10_000f },
            nowUnixMs = nowUnixMs,
            clockAnchorServerMs = obj.optLongOrNull("clock_anchor_server_ms"),
            clockAnchorMonotonicMs = obj.optLongOrNull("clock_anchor_monotonic_ms"),
            activeGlowTarget = obj.optStrOrNull("active_glow_target"),
            lastEventId = obj.optStrOrNull("last_event_id"),
            statusBanner = obj.optStrOrNull("status_banner"),
            hpmLinkSessions = linkSessions,
            unreadSentinelCount = unreadSentinelCount,
            activeSagaCount = activeSagaCount,
            backendEndpointLabel = backendLabel,
        )
    }

    private fun decodeLiveActivityEffect(
        obj: JsonObject,
        snapshot: ViewModelSnapshot,
        lookupCache: EffectLookupCache,
    ): AppEffect {
        val kind = obj.reqStr("kind")
        val entityId = obj.reqStr("entity_id")
        val statusLabel = obj.reqStr("status_label")
        val tone = obj.optStr("tone", "neutral")
        return when (kind) {
            "signing_handoff" -> {
                val intent = lookupCache.findIntent(entityId)
                if (intent != null) {
                    val remaining = ((intent.expiresAtUnixMs - snapshot.shell.nowUnixMs).coerceAtLeast(0L) + 999L) / 1_000L
                    val ttlBand = when {
                        tone == "garnet" || remaining <= 0L -> TtlBand.EXPIRED
                        tone == "saffron" || remaining <= SignGateEvaluator.CAUTION_TTL_THRESHOLD_SECS -> TtlBand.CAUTION
                        else -> TtlBand.REST
                    }
                    AppEffect.UpdateLiveSigningChip(
                        intent = intent,
                        remainingSeconds = remaining,
                        ttlBand = ttlBand,
                    )
                } else {
                    AppEffect.DismissLiveSigningChip(intentId = entityId)
                }
            }
            "bridge_saga" -> {
                val saga = lookupCache.findSaga(entityId)
                if (saga != null) {
                    AppEffect.UpdateLiveSagaChip(saga = saga)
                } else {
                    AppEffect.ToastNotice(message = statusLabel)
                }
            }
            "sentinel_threat" -> {
                val alert = lookupCache.findAlert(entityId)
                if (alert != null) {
                    AppEffect.UpdateLiveSentinelChip(alert = alert)
                } else {
                    AppEffect.ToastNotice(message = statusLabel)
                }
            }
            else -> AppEffect.ToastNotice(message = statusLabel)
        }
    }

    // --- Enum Helpers ---

    private data class ParsedIntentStatus(
        val status: SigningIntentStatus,
        val signedCount: Int = 0,
        val threshold: Int = 1,
        val shelfLifeUnixMs: Long? = null,
        val isMempoolStillSafe: Boolean = true,
        val observedTxHash: String? = null,
    )

    private fun decodeSigningIntentStatus(el: JsonElement): ParsedIntentStatus {
        if (el is JsonPrimitive && el.isString) {
            val mapped = when (el.content) {
                "prepared" -> SigningIntentStatus.PREPARED
                "handed_off_to_external_wallet", "handed_off" -> SigningIntentStatus.HANDED_OFF_TO_EXTERNAL_WALLET
                "wallet_rejected" -> SigningIntentStatus.WALLET_REJECTED
                "reconciling_on_chain" -> SigningIntentStatus.RECONCILING_ON_CHAIN
                "broadcast_confirmed" -> SigningIntentStatus.BROADCAST_CONFIRMED
                "abandoned_safe_to_retry" -> SigningIntentStatus.ABANDONED_SAFE_TO_RETRY
                "expired" -> SigningIntentStatus.EXPIRED
                "shelf_life_expired" -> SigningIntentStatus.SHELF_LIFE_EXPIRED
                "superseded_at_nonce" -> SigningIntentStatus.SUPERSEDED_AT_NONCE
                "rejected_on_chain" -> SigningIntentStatus.REJECTED_ON_CHAIN
                "outcome_unknown_pending_rpc" -> SigningIntentStatus.OUTCOME_UNKNOWN_PENDING_RPC
                else -> throw SerializationException("Unknown SigningIntentStatus unit variant: '${el.content}'")
            }
            return ParsedIntentStatus(status = mapped)
        }
        val obj = el as? JsonObject
            ?: throw SerializationException("Expected string or object for SigningIntentStatus")
        val entry = obj.entries.firstOrNull()
            ?: throw SerializationException("Empty SigningIntentStatus object")
        val inner = entry.value as? JsonObject
            ?: throw SerializationException("Expected inner object for SigningIntentStatus.${entry.key}")
        return when (entry.key) {
            "signature_observed" -> ParsedIntentStatus(
                status = SigningIntentStatus.SIGNATURE_OBSERVED,
                signedCount = inner.reqInt("signed_count"),
                threshold = inner.reqInt("threshold"),
            )
            "collecting_signatures" -> ParsedIntentStatus(
                status = SigningIntentStatus.COLLECTING_SIGNATURES,
                signedCount = inner.reqInt("signed_count"),
                threshold = inner.reqInt("threshold"),
                shelfLifeUnixMs = inner.reqLong("shelf_life_unix_ms"),
            )
            "threshold_met" -> ParsedIntentStatus(
                status = SigningIntentStatus.THRESHOLD_MET,
                signedCount = inner.reqInt("signed_count"),
                threshold = inner.reqInt("threshold"),
            )
            "nonce_consumed_by_external_tx" -> ParsedIntentStatus(
                status = SigningIntentStatus.NONCE_CONSUMED_BY_EXTERNAL_TX,
                observedTxHash = inner.reqStr("observed_tx_hash"),
            )
            "broadcast_stuck_in_mempool" -> ParsedIntentStatus(
                status = SigningIntentStatus.BROADCAST_STUCK_IN_MEMPOOL,
                isMempoolStillSafe = inner.optBool("is_still_safe", true),
            )
            else -> throw SerializationException("Unknown SigningIntentStatus struct variant: '${entry.key}'")
        }
    }

    private fun decodeOperatingMode(raw: String): OperatingMode = when (raw) {
        "live" -> OperatingMode.LIVE
        "offline_unconfigured" -> OperatingMode.OFFLINE_UNCONFIGURED
        "watch_only" -> OperatingMode.WATCH_ONLY
        "demo_locked" -> OperatingMode.DEMO_LOCKED
        else -> OperatingMode.OFFLINE_UNCONFIGURED
    }

    private fun decodeRoute(raw: String): AppRoute = when (raw) {
        "review" -> AppRoute.REVIEW
        "rail_map" -> AppRoute.RAIL_MAP
        "strata" -> AppRoute.STRATA
        "fleet" -> AppRoute.FLEET
        "history" -> AppRoute.HISTORY
        "score" -> AppRoute.SCORE
        "sentinel" -> AppRoute.SENTINEL
        "sagas" -> AppRoute.SAGAS
        else -> throw SerializationException("Unknown Route: '$raw'")
    }

    private fun routeWireName(route: AppRoute): String = when (route) {
        AppRoute.REVIEW -> "review"
        AppRoute.RAIL_MAP -> "rail_map"
        AppRoute.STRATA -> "strata"
        AppRoute.FLEET -> "fleet"
        AppRoute.HISTORY -> "history"
        AppRoute.SCORE -> "score"
        AppRoute.SENTINEL -> "sentinel"
        AppRoute.SAGAS -> "sagas"
    }

    private fun decodeOnboardingStage(raw: String): OnboardingStage = when (raw) {
        "welcome" -> OnboardingStage.WELCOME
        "demo_portfolio" -> OnboardingStage.DEMO_PORTFOLIO
        "watch_only_address" -> OnboardingStage.WATCH_ONLY_ADDRESS
        "discovering_local_node" -> OnboardingStage.DISCOVERING_LOCAL_NODE
        "paired_ready" -> OnboardingStage.PAIRED_READY
        else -> throw SerializationException("Unknown OnboardingStage: '$raw'")
    }

    private fun onboardingWireName(stage: OnboardingStage): String = when (stage) {
        OnboardingStage.WELCOME -> "welcome"
        OnboardingStage.DEMO_PORTFOLIO -> "demo_portfolio"
        OnboardingStage.WATCH_ONLY_ADDRESS -> "watch_only_address"
        OnboardingStage.DISCOVERING_LOCAL_NODE -> "discovering_local_node"
        OnboardingStage.PAIRED_READY -> "paired_ready"
    }

    private fun decodeConnectivity(raw: String): ConnectivityState = when (raw) {
        "online" -> ConnectivityState.ONLINE
        "degraded" -> ConnectivityState.DEGRADED
        "offline503", "offline_503" -> ConnectivityState.OFFLINE_503
        else -> throw SerializationException("Unknown ConnectivityState: '$raw'")
    }

    private fun connectivityWireName(state: ConnectivityState): String = when (state) {
        ConnectivityState.ONLINE -> "online"
        ConnectivityState.DEGRADED -> "degraded"
        ConnectivityState.OFFLINE_503 -> "offline503"
    }

    private fun decodeThemeMode(raw: String): ThemePreference = when (raw) {
        "system" -> ThemePreference.SYSTEM
        "light" -> ThemePreference.LIGHT
        "dark" -> ThemePreference.DARK
        else -> throw SerializationException("Unknown ThemeMode: '$raw'")
    }

    private fun decodeContrastMode(raw: String): ContrastPreference = when (raw) {
        "standard" -> ContrastPreference.STANDARD
        "more" -> ContrastPreference.MORE
        else -> throw SerializationException("Unknown ContrastMode: '$raw'")
    }

    private fun decodeCvdMode(raw: String): CvdPreference = when (raw) {
        "off" -> CvdPreference.OFF
        "plus" -> CvdPreference.PLUS
        else -> throw SerializationException("Unknown CvdMode: '$raw'")
    }

    private fun decodePrivacyMode(raw: String): PrivacyMode = when (raw) {
        "visible" -> PrivacyMode.VISIBLE
        "redacted" -> PrivacyMode.REDACTED
        else -> throw SerializationException("Unknown PrivacyMode: '$raw'")
    }

    private fun decodeTtlBand(raw: String): TtlBand = when (raw) {
        "nominal", "rest" -> TtlBand.REST
        "caution" -> TtlBand.CAUTION
        "expired" -> TtlBand.EXPIRED
        else -> throw SerializationException("Unknown TtlBand: '$raw'")
    }

    private fun decodeSentinelSeverity(raw: String): SentinelSeverity = when (raw) {
        "nominal" -> SentinelSeverity.NOMINAL
        "caution" -> SentinelSeverity.CAUTION
        "high" -> SentinelSeverity.HIGH
        "critical" -> SentinelSeverity.CRITICAL
        else -> throw SerializationException("Unknown SentinelSeverity: '$raw'")
    }

    private fun decodeWhoMustAct(raw: String): WhoMustAct = when (raw) {
        "guardian_handled" -> WhoMustAct.GUARDIAN_HANDLED
        "guardian_in_flight" -> WhoMustAct.GUARDIAN_IN_FLIGHT
        "user_action_required" -> WhoMustAct.USER_ACTION_REQUIRED
        "multi_sig_co_sign_needed" -> WhoMustAct.MULTI_SIG_CO_SIGN_NEEDED
        else -> WhoMustAct.USER_ACTION_REQUIRED
    }

    private fun decodeSagaPhase(raw: String): SagaPhase = when (raw) {
        "wave0_pending" -> SagaPhase.WAVE0_PENDING
        "source_confirmed" -> SagaPhase.SOURCE_CONFIRMED
        "dest_observed_unfinalized" -> SagaPhase.DEST_OBSERVED_UNFINALIZED
        "settled_reserved" -> SagaPhase.SETTLED_RESERVED
        "wave1_resim_required" -> SagaPhase.WAVE1_RESIM_REQUIRED
        "wave1_approved" -> SagaPhase.WAVE1_APPROVED
        "completed" -> SagaPhase.COMPLETED
        "recoverable_custody_hold" -> SagaPhase.RECOVERABLE_CUSTODY_HOLD
        else -> throw SerializationException("Unknown BridgeSagaState: '$raw'")
    }

    private fun decodeOpStackPhase(raw: String): OpStackWithdrawalPhase = when (raw) {
        "initiate" -> OpStackWithdrawalPhase.INITIATE
        "prove" -> OpStackWithdrawalPhase.PROVE
        "finalize" -> OpStackWithdrawalPhase.FINALIZE
        "proof_invalidated" -> OpStackWithdrawalPhase.PROOF_INVALIDATED
        else -> throw SerializationException("Unknown OpStackWithdrawalPhase: '$raw'")
    }

    private fun opStackPhaseWireName(phase: OpStackWithdrawalPhase): String = when (phase) {
        OpStackWithdrawalPhase.INITIATE -> "initiate"
        OpStackWithdrawalPhase.PROVE -> "prove"
        OpStackWithdrawalPhase.FINALIZE -> "finalize"
        OpStackWithdrawalPhase.PROOF_INVALIDATED -> "proof_invalidated"
    }

    private fun decodeTransport(raw: String): SigningTransportKind = when (raw) {
        "wallet_connect_v2" -> SigningTransportKind.WALLET_CONNECT_V2
        "erc4527_air_gap_qr", "erc4527_qr" -> SigningTransportKind.ERC4527_AIRGAP_QR
        "passkey_safe_cosigner" -> SigningTransportKind.PASSKEY_SAFE_COSIGNER
        "cross_device_hpm_link", "hpm_link_v1" -> SigningTransportKind.HPM_LINK_V1
        "desktop_eip6963_bridge", "external_hardware_bridge", "wallet_intent" -> SigningTransportKind.WALLET_INTENT
        else -> throw SerializationException("Unknown ExternalSignerTransport: '$raw'")
    }

    private fun transportWireName(transport: SigningTransportKind): String = when (transport) {
        SigningTransportKind.WALLET_INTENT -> "wallet_connect_v2"
        SigningTransportKind.WALLET_CONNECT_V2 -> "wallet_connect_v2"
        SigningTransportKind.ERC4527_AIRGAP_QR -> "erc4527_air_gap_qr"
        SigningTransportKind.PASSKEY_SAFE_COSIGNER -> "passkey_safe_cosigner"
        SigningTransportKind.HPM_LINK_V1 -> "cross_device_hpm_link"
    }

    private fun mapWalletKind(walletName: String, transport: SigningTransportKind): ExternalWalletKind {
        val lower = walletName.lowercase()
        return when {
            transport == SigningTransportKind.ERC4527_AIRGAP_QR || "keystone" in lower -> ExternalWalletKind.KEYSTONE_ERC4527
            "rabby" in lower -> ExternalWalletKind.RABBY
            "metamask" in lower -> ExternalWalletKind.METAMASK
            "rainbow" in lower -> ExternalWalletKind.RAINBOW
            "coinbase" in lower -> ExternalWalletKind.COINBASE_WALLET
            "ledger" in lower -> ExternalWalletKind.LEDGER_LIVE
            else -> ExternalWalletKind.SAFE_MOBILE
        }
    }

    private fun chainLabelForId(chainId: Long): String = when (chainId) {
        1L -> "Ethereum"
        8453L -> "Base"
        10L -> "Optimism"
        42161L -> "Arbitrum"
        else -> "Chain $chainId"
    }

    private fun formatAmountDisplay(formattedObj: JsonObject): String {
        val display = formattedObj.reqStr("display")
        val unit = formattedObj.optStr("unit", "")
        return if (unit.isNotBlank() && !display.endsWith(unit)) "$display $unit" else display
    }

    private fun formatUnsignedUnits(rawDecimal: String, decimals: Int, symbol: String): String {
        val digits = rawDecimal.trim().filter { it.isDigit() }.ifEmpty { "0" }
        if (decimals <= 0) return "$digits $symbol".trim()
        val padded = digits.padStart(decimals + 1, '0')
        val whole = padded.dropLast(decimals).trimStart('0').ifEmpty { "0" }
        val frac = padded.takeLast(decimals).take(2).padEnd(2, '0')
        return "$whole.$frac $symbol".trim()
    }

    private fun abbreviateHex(raw: String): String = EvmFormatValidator.abbreviateHex(raw)

    // --- Strict JSON Primitives ---

    private fun parseObject(rawJson: String, json: Json, label: String): JsonObject {
        val el = json.parseToJsonElement(rawJson)
        return el as? JsonObject
            ?: throw SerializationException("Expected JSON object for $label, got ${el::class.simpleName}")
    }

    private fun JsonObject.reqObj(key: String): JsonObject =
        (this[key] as? JsonObject) ?: throw SerializationException("Missing or non-object key '$key'")

    private fun JsonObject.optObjOrNull(key: String): JsonObject? {
        val v = this[key] ?: return null
        if (v is JsonNull) return null
        return v as? JsonObject ?: throw SerializationException("Expected object or null for '$key'")
    }

    private fun JsonObject.reqArr(key: String): JsonArray =
        (this[key] as? JsonArray) ?: throw SerializationException("Missing or non-array key '$key'")

    private fun JsonObject.optArr(key: String): JsonArray {
        val v = this[key] ?: return JsonArray(emptyList())
        if (v is JsonNull) return JsonArray(emptyList())
        return v as? JsonArray ?: throw SerializationException("Expected array for '$key'")
    }

    private fun JsonObject.reqStr(key: String): String {
        val p = this[key] as? JsonPrimitive
            ?: throw SerializationException("Missing string key '$key'")
        if (!p.isString) throw SerializationException("Expected string for key '$key'")
        return p.content
    }

    private fun JsonObject.optStr(key: String, default: String): String {
        val v = this[key] ?: return default
        if (v is JsonNull) return default
        val p = v as? JsonPrimitive ?: throw SerializationException("Expected string for '$key'")
        return p.content
    }

    private fun JsonObject.optStrOrNull(key: String): String? {
        val v = this[key] ?: return null
        if (v is JsonNull) return null
        val p = v as? JsonPrimitive ?: throw SerializationException("Expected string or null for '$key'")
        return p.content
    }

    private fun JsonObject.reqRawStr(key: String): String {
        val p = this[key] as? JsonPrimitive
            ?: throw SerializationException("Missing numeric/string key '$key'")
        return p.content
    }

    private fun JsonObject.optRawStrOrNull(key: String): String? {
        val v = this[key] ?: return null
        if (v is JsonNull) return null
        val p = v as? JsonPrimitive ?: throw SerializationException("Expected primitive or null for '$key'")
        return p.content
    }

    private fun JsonObject.reqLong(key: String): Long {
        val p = this[key] as? JsonPrimitive
            ?: throw SerializationException("Missing integer key '$key'")
        return p.content.toLongOrNull()
            ?: throw SerializationException("Invalid 64-bit integer for '$key': '${p.content}'")
    }

    private fun JsonObject.optLong(key: String, default: Long): Long {
        val v = this[key] ?: return default
        if (v is JsonNull) return default
        val p = v as? JsonPrimitive ?: throw SerializationException("Expected integer for '$key'")
        return p.content.toLongOrNull() ?: default
    }

    private fun JsonObject.optLongOrNull(key: String): Long? {
        val v = this[key] ?: return null
        if (v is JsonNull) return null
        val p = v as? JsonPrimitive ?: throw SerializationException("Expected integer or null for '$key'")
        return p.content.toLongOrNull()
    }

    private fun JsonObject.reqBigIntClampedLong(key: String): Long =
        parseBigIntClampedLong(reqRawStr(key), key)

    private fun JsonObject.optBigIntClampedLongOrNull(key: String): Long? {
        val raw = optRawStrOrNull(key) ?: return null
        return parseBigIntClampedLong(raw, key)
    }

    internal fun parseBigIntClampedLong(raw: String, key: String = "value"): Long {
        if (raw.isNotEmpty() && raw[0] != '+') {
            raw.toLongOrNull()?.let { return it }
        }
        val bi = raw.toBigIntegerOrNull()
            ?: throw SerializationException("Invalid integer for '$key': '$raw'")
        return bi.coerceIn(MIN_LONG_BI, MAX_LONG_BI).toLong()
    }

    private fun parseDigitsLongOrZero(text: String, startIndex: Int): Long {
        if (startIndex >= text.length) return 0L
        var value = 0L
        var hasDigit = false
        for (i in startIndex until text.length) {
            val ch = text[i]
            if (!ch.isDigit()) continue
            val digit = Character.digit(ch, 10)
            if (digit !in 0..9) return 0L
            if (value > (Long.MAX_VALUE - digit) / 10L) return 0L
            value = value * 10L + digit
            hasDigit = true
        }
        return if (hasDigit) value else 0L
    }

    private fun JsonObject.reqInt(key: String): Int {
        val p = this[key] as? JsonPrimitive
            ?: throw SerializationException("Missing int key '$key'")
        return p.content.toIntOrNull()
            ?: throw SerializationException("Invalid 32-bit integer for '$key': '${p.content}'")
    }

    private fun JsonObject.optInt(key: String, default: Int): Int {
        val v = this[key] ?: return default
        if (v is JsonNull) return default
        val p = v as? JsonPrimitive ?: throw SerializationException("Expected int for '$key'")
        return p.content.toIntOrNull() ?: default
    }

    private fun JsonObject.optIntOrNull(key: String): Int? {
        val v = this[key] ?: return null
        if (v is JsonNull) return null
        val p = v as? JsonPrimitive ?: throw SerializationException("Expected int or null for '$key'")
        return p.content.toIntOrNull()
    }

    private fun JsonObject.optBool(key: String, default: Boolean): Boolean {
        val v = this[key] ?: return default
        if (v is JsonNull) return default
        val p = v as? JsonPrimitive ?: throw SerializationException("Expected boolean for '$key'")
        return p.content.toBooleanStrictOrNull() ?: default
    }

    /**
     * Batch-scoped lazy index for [decodeEffects] / [decodeLiveActivityEffect].
     * Preserves exact first-match precedence (active sagas before completed sagas, active intent
     * before journal history) while eliminating per-effect `activeSagas + completedSagas` list copies.
     */
    private class EffectLookupCache(
        private val snapshot: ViewModelSnapshot,
        private val buildIndexes: Boolean,
    ) {
        private var sagasById: HashMap<String, BridgeSaga>? = null
        private var alertsById: HashMap<String, SentinelAlert>? = null
        private var journalIntentsById: HashMap<String, SigningIntent>? = null

        fun findIntent(intentId: String): SigningIntent? {
            val active = snapshot.handoff.activeIntent
            if (active != null && active.intentId == intentId) return active
            val history = snapshot.handoff.journalHistory
            if (history.isEmpty()) return null
            if (!buildIndexes) {
                for (i in history.indices) {
                    val item = history[i]
                    if (item.intentId == intentId) return item
                }
                return null
            }
            val cached = journalIntentsById ?: HashMap<String, SigningIntent>(history.size * 2 + 2).also { map ->
                for (i in history.indices) {
                    val item = history[i]
                    map.putIfAbsent(item.intentId, item)
                }
                journalIntentsById = map
            }
            return cached[intentId]
        }

        fun findSaga(sagaId: String): BridgeSaga? {
            val active = snapshot.sagas.activeSagas
            val completed = snapshot.sagas.completedSagas
            if (!buildIndexes) {
                for (i in active.indices) {
                    val s = active[i]
                    if (s.sagaId == sagaId) return s
                }
                for (i in completed.indices) {
                    val s = completed[i]
                    if (s.sagaId == sagaId) return s
                }
                return null
            }
            val cached = sagasById ?: HashMap<String, BridgeSaga>((active.size + completed.size) * 2 + 2).also { map ->
                for (i in active.indices) {
                    val s = active[i]
                    map.putIfAbsent(s.sagaId, s)
                }
                for (i in completed.indices) {
                    val s = completed[i]
                    map.putIfAbsent(s.sagaId, s)
                }
                sagasById = map
            }
            return cached[sagaId]
        }

        fun findAlert(alertId: String): SentinelAlert? {
            val alerts = snapshot.sentinel.alerts
            if (alerts.isEmpty()) return null
            if (!buildIndexes) {
                for (i in alerts.indices) {
                    val a = alerts[i]
                    if (a.alertId == alertId) return a
                }
                return null
            }
            val cached = alertsById ?: HashMap<String, SentinelAlert>(alerts.size * 2 + 2).also { map ->
                for (i in alerts.indices) {
                    val a = alerts[i]
                    map.putIfAbsent(a.alertId, a)
                }
                alertsById = map
            }
            return cached[alertId]
        }
    }

    /**
     * Open-addressed primitive path-compressing DSU table mapping `(laneIndex, col)` to the next
     * candidate free column in `O(N * alpha(N))` amortized time with zero `Pair` / `Int` boxing.
     *
     * Uses an explicit `used: BooleanArray` occupancy mask so NO valid `(laneIndex, col)` pair
     * (including `(0, 0)`, negative wave columns, or `(Int.MIN_VALUE, 0)`) can ever collide with
     * an empty sentinel.
     */
    internal class IntIntNextFreeTable(expectedEntries: Int = 16) {
        private var keys: LongArray
        private var nextCols: IntArray
        private var used: BooleanArray
        private var mask: Int
        private var threshold: Int
        private var size: Int = 0
        private var trail: IntArray = IntArray(16)

        init {
            val cap = capacityFor(expectedEntries)
            keys = LongArray(cap)
            nextCols = IntArray(cap)
            used = BooleanArray(cap)
            mask = cap - 1
            threshold = cap ushr 1
        }

        fun claimNextFree(laneIndex: Int, startCol: Int): Int {
            var col = startCol
            var trailLen = 0
            while (true) {
                val key = packKey(laneIndex, col)
                val slot = findSlot(key)
                if (!used[slot]) {
                    val nextCol = col + 1
                    for (i in 0 until trailLen) {
                        nextCols[trail[i]] = nextCol
                    }
                    insertAt(slot, key, nextCol)
                    return col
                }
                if (trailLen == trail.size) {
                    trail = trail.copyOf(trail.size shl 1)
                }
                trail[trailLen++] = slot
                col = nextCols[slot]
            }
        }

        private fun insertAt(slot: Int, key: Long, nextCol: Int) {
            if (size + 1 >= threshold) {
                rehash()
                val newSlot = findSlot(key)
                keys[newSlot] = key
                nextCols[newSlot] = nextCol
                used[newSlot] = true
                size += 1
                return
            }
            keys[slot] = key
            nextCols[slot] = nextCol
            used[slot] = true
            size += 1
        }

        private fun findSlot(key: Long): Int {
            var idx = hashSlot(key, mask)
            while (used[idx] && keys[idx] != key) {
                idx = (idx + 1) and mask
            }
            return idx
        }

        private fun rehash() {
            val oldKeys = keys
            val oldNext = nextCols
            val oldUsed = used
            val newCap = oldKeys.size shl 1
            val newMask = newCap - 1
            val newKeys = LongArray(newCap)
            val newNext = IntArray(newCap)
            val newUsed = BooleanArray(newCap)
            for (i in oldKeys.indices) {
                if (!oldUsed[i]) continue
                val key = oldKeys[i]
                var idx = hashSlot(key, newMask)
                while (newUsed[idx]) {
                    idx = (idx + 1) and newMask
                }
                newKeys[idx] = key
                newNext[idx] = oldNext[i]
                newUsed[idx] = true
            }
            keys = newKeys
            nextCols = newNext
            used = newUsed
            mask = newMask
            threshold = newCap ushr 1
        }

        private companion object {
            fun packKey(laneIndex: Int, col: Int): Long =
                (laneIndex.toLong() shl 32) or (col.toLong() and 0xFFFF_FFFFL)

            fun hashSlot(key: Long, mask: Int): Int {
                var z = key xor (key ushr 33)
                z *= -49064778989728563L // SplitMix64 mixer 0xff51afd7ed558ccd
                z = z xor (z ushr 33)
                return z.toInt() and mask
            }

            fun capacityFor(expectedEntries: Int): Int {
                val minCap = (expectedEntries.coerceAtLeast(0).toLong() * 2L + 2L).coerceAtLeast(16L)
                var cap = 16L
                while (cap < minCap && cap < (1L shl 28)) {
                    cap = cap shl 1
                }
                return cap.toInt()
            }
        }
    }
}
