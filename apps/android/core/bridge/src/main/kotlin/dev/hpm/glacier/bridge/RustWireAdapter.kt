package dev.hpm.glacier.bridge

import kotlinx.serialization.SerializationException
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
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
    fun decodeSnapshot(rawJson: String, json: Json = DefaultBridgeJson): ViewModelSnapshot {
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

        val handoff = decodeSigningHandoffSlice(handoffObj, json)
        val sagas = decodeSagaSlice(sagaObj, nowUnixMs)
        val sentinel = decodeSentinelSlice(sentinelObj, nowUnixMs)
        val shell = decodeShellSlice(
            obj = shellObj,
            connectivity = connectivity,
            nowUnixMs = nowUnixMs,
            fixtureMode = fixtureMode,
            handoffObj = handoffObj,
            unreadSentinelCount = sentinelObj.optInt("unacknowledged_count", sentinel.alerts.count { !it.acknowledged }),
            activeSagaCount = sagaObj.optInt("active_count", sagas.activeSagas.size),
        )
        val review = decodeReviewSlice(
            obj = reviewObj,
            connectivity = connectivity,
            fixtureMode = fixtureMode,
            nowUnixMs = nowUnixMs,
            walletVerification = handoff.walletVerification,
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
                    val matched = snapshot.handoff.activeIntent?.takeIf { it.intentId == intentId }
                        ?: snapshot.handoff.journalHistory.firstOrNull { it.intentId == intentId }
                        ?: SigningIntent(
                            intentId = intentId,
                            executionId = snapshot.review.executionId,
                            approvalDigestHex = snapshot.review.unsignedTx.approvalDigestHex,
                            digestFingerprint6 = digestShort,
                            chainId = snapshot.review.unsignedTx.chainId,
                            chainLabel = snapshot.review.unsignedTx.chainLabel,
                            submitterShort = snapshot.review.unsignedTx.fromDisplay,
                            nonce = snapshot.review.unsignedTx.nonce,
                            safeTxHashShort = snapshot.review.unsignedTx.safeTxHash,
                            expectedCalldataKeccak = snapshot.review.unsignedTx.signingHashShort,
                            exportedAtBlock = snapshot.shell.snapshotPin.blockNumber,
                            expiresAtUnixMs = expiresAt,
                            wallet = wallet,
                            transport = transport,
                            status = SigningIntentStatus.HANDED_OFF_TO_EXTERNAL_WALLET,
                        )
                    val wcUri = matched.wcUri ?: "wc:${digestShort}@2"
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
                "update_live_activity" -> decodeLiveActivityEffect(obj, snapshot)
                "request_wave1_resimulation" -> AppEffect.RequestWave1Resimulation(
                    sagaId = obj.reqStr("saga_id"),
                    dstChainId = obj.reqLong("dst_chain_id"),
                    dstBlockHash = obj.reqStr("dst_block_hash"),
                    actualDeliveredAmountRaw = obj.reqStr("actual_delivered_amount_raw"),
                )
                "push_watch_snapshot" -> AppEffect.PushWidgetSnapshot
                "pause_policy_remote" -> AppEffect.PausePolicyRemote(
                    policyId = obj.reqStr("policy_id"),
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

    /**
     * Encodes an Android [AppCommand] into canonical Rust `hpm_app_core::engine::AppCommand`
     * `snake_case` internally-tagged JSON (`"cmd"` discriminator).
     */
    fun encodeCommand(
        command: AppCommand,
        currentSnapshot: ViewModelSnapshot? = null,
        json: Json = DefaultBridgeJson,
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
            is AppCommand.Tick -> buildJsonObject {
                put("cmd", "tick")
                put("now_unix_ms", command.nowUnixMs)
            }
            AppCommand.SimulateReview -> buildJsonObject {
                put("cmd", "request_simulation")
            }
            AppCommand.ToggleHazardPreview -> buildJsonObject {
                put("cmd", "load_demo_scenario")
                val inject = !(currentSnapshot?.review?.hazardPreviewInjected ?: false)
                put("scenario", if (inject) "garnet_hazard" else "clean_review")
            }
            is AppCommand.SelectRailStep -> buildJsonObject {
                put("cmd", "select_rail_node")
                put("node_id", command.stepId)
            }
            is AppCommand.ToggleStrataNode -> buildJsonObject {
                put("cmd", "toggle_strata_node")
                put("node_id", command.positionId)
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
            is AppCommand.QueryHistoryAddress -> buildJsonObject {
                put("cmd", "query_history_address")
                put("address", command.address)
                put("window_days", 90)
            }
            is AppCommand.AcknowledgeSentinelAlert -> buildJsonObject {
                put("cmd", "acknowledge_sentinel_alert")
                put("event_id", command.alertId)
            }
            is AppCommand.SilenceSentinelAlert -> buildJsonObject {
                put("cmd", "silence_sentinel_alert")
                put("event_id", command.alertId)
                put("duration_secs", command.durationMinutes.coerceAtLeast(1).toLong() * 60L)
            }
            is AppCommand.PauseSentinelPolicy -> buildJsonObject {
                put("cmd", "pause_automation_policy")
                put("policy_id", command.policyId)
                put("pause_ttl_secs", SentinelAlert.DEFAULT_PAUSE_DURATION_SECS)
            }
            is AppCommand.SimulateSagaReorg -> buildJsonObject {
                put("cmd", "saga_rollback_dest_reorg")
                put("saga_id", command.sagaId)
                put("reason", "Destination block hash reorg observed via eRPC.")
            }
            is AppCommand.SelectSigningWallet -> buildJsonObject {
                put("cmd", "select_signer_transport")
                put("transport", transportWireName(command.transport))
            }
            is AppCommand.InitiateSigningHandoff -> {
                val tx = currentSnapshot?.review?.unsignedTx
                buildJsonObject {
                    put("cmd", "initiate_signing_handoff")
                    put("transport", transportWireName(command.transport))
                    put("wallet_name", command.wallet.displayName)
                    put("nonce", tx?.nonce ?: 0L)
                    if (tx?.safeTxHash != null) put("safe_tx_hash", tx.safeTxHash) else put("safe_tx_hash", JsonNull)
                    put("expected_calldata_keccak", tx?.signingHashShort ?: "0x00")
                    put("max_fee_ceiling_wei", "1000000000000000")
                    put("gas_ceiling", tx?.gasLimit ?: 250_000L)
                }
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
                    val expectedKeccak = currentSnapshot?.handoff?.activeIntent?.expectedCalldataKeccak ?: "0x00"
                    val txObj = when {
                        !obs.matchingTxHashFound.isNullOrBlank() -> buildJsonObject {
                            put("tx_hash", obs.matchingTxHashFound)
                            put("calldata_keccak", expectedKeccak)
                        }
                        !obs.conflictingTxHashAtNonce.isNullOrBlank() -> buildJsonObject {
                            put("tx_hash", obs.conflictingTxHashAtNonce)
                            put("calldata_keccak", "0xdeadbeef")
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
            AppCommand.ClearSigningIntent -> buildJsonObject {
                put("cmd", "cancel_signing_handoff")
                put("intent_id", currentSnapshot?.handoff?.activeIntent?.intentId.orEmpty())
            }
            is AppCommand.ConfirmHpmLinkSas -> {
                val sas = currentSnapshot?.shell?.hpmLinkSessions
                    ?.firstOrNull { it.sessionId == command.sessionId }
                    ?.sasCode6
                    ?: command.sessionId
                buildJsonObject {
                    put("cmd", "confirm_link_sas")
                    put("sas_code", sas)
                }
            }
            is AppCommand.RejectHpmLinkTamper -> buildJsonObject {
                put("cmd", "revoke_link_session")
            }
            else -> return json.encodeToString(command)
        }
        return payload.toString()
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
        fixtureMode: Boolean,
        nowUnixMs: Long,
        walletVerification: WalletVerificationView?,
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
        val jointReal = obj.optObjOrNull("joint_realizable")
        val gapBps = obj.reqInt("gap_bps")
        val realizableRatioBps = (10_000 - gapBps).coerceIn(0, 10_000)

        val firnDisplay = formatAmountDisplay(firnMark)
        val iceDisplay = formatAmountDisplay(iceReal)
        val soloValuation = DualValuationSummary(
            scopeLabel = "Solo Exit",
            markDisplay = firnDisplay,
            realizableDisplay = iceDisplay,
            gapBps = gapBps,
            realizableRatioBps = realizableRatioBps,
        )
        val jointValuation = jointReal?.let {
            DualValuationSummary(
                scopeLabel = "Joint Exit",
                markDisplay = firnDisplay,
                realizableDisplay = formatAmountDisplay(it),
                gapBps = gapBps,
                realizableRatioBps = realizableRatioBps,
            )
        }

        val friction = obj.reqObj("friction")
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
                amountDisplay = formatAmountDisplay(friction.reqObj("gas_cost")),
                ratioBps = 0,
                isDeduction = true,
            ),
            ProceedsLine(
                id = "fees",
                label = "Protocol exit fees",
                amountDisplay = formatAmountDisplay(friction.reqObj("protocol_exit_fees")),
                ratioBps = 0,
                isDeduction = true,
            ),
            ProceedsLine(
                id = "slippage",
                label = "Routing slippage",
                amountDisplay = formatAmountDisplay(friction.reqObj("slippage")),
                ratioBps = 0,
                isDeduction = true,
            ),
            ProceedsLine(
                id = "leak",
                label = "Unexplained leak",
                amountDisplay = formatAmountDisplay(friction.reqObj("unexplained_leak")),
                ratioBps = 0,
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
        val blockingHazard = hazards.firstOrNull { it.optBool("blocks_approval", false) }
        val hazardDetails = blockingHazard?.let { h ->
            HazardDetails(
                guardCode = h.optStr("diag_code", "E7001"),
                headline = h.reqStr("title"),
                explanation = h.reqStr("detail"),
                decodedCall = "",
                counterfactualLossDisplay = formatAmountDisplay(obj.reqObj("gap_amount")),
                focusScoreLine = 1,
            )
        }
        val cautionReasons = hazards
            .filter { !it.optBool("blocks_approval", false) }
            .map { it.reqStr("title") }

        val certObj = obj.optObjOrNull("certificate")
        val planId = obj.reqStr("plan_id")
        val executionId = certObj?.optStr("execution_id", "")?.ifBlank { null }
            ?: (signGate as? SignGateState.Ready)?.executionId
            ?: planId
        val approvalDigest = certObj?.optStr("approval_digest", "")?.ifBlank { null }
            ?: (signGate as? SignGateState.Ready)?.approvalDigestHex
            ?: planId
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
        val progressBps = obj.optInt("ttl_progress_bps", 0)
        val totalSecs = if (remainingSecs > 0L && progressBps in 1..10_000) {
            (remainingSecs * 10_000L / progressBps.toLong()).coerceAtLeast(remainingSecs)
        } else {
            remainingSecs.coerceAtLeast(120L)
        }
        val chainId = certObj?.optLong("chain_id", 8453L) ?: 8453L
        val safeHash = (walletVerification as? WalletVerificationView.Safe)?.safeTxHash
        val txNonce = when (walletVerification) {
            is WalletVerificationView.Safe -> walletVerification.nonce
            is WalletVerificationView.Eoa -> walletVerification.nonce
            else -> 0L
        }
        val toShort = when (walletVerification) {
            is WalletVerificationView.Safe -> walletVerification.toShort
            is WalletVerificationView.Eoa -> walletVerification.toShort
            else -> "0x0000\u20260000"
        }
        val unsignedTx = UnsignedTxPreview(
            chainId = chainId,
            chainLabel = chainLabelForId(chainId),
            fromDisplay = toShort,
            toDisplay = toShort,
            nonce = txNonce,
            valueDisplay = (walletVerification as? WalletVerificationView.Eoa)?.valueDisplay ?: "0.00 ETH",
            maxFeeDisplay = formatAmountDisplay(friction.reqObj("gas_cost")),
            gasLimit = 250_000L,
            methodLabel = (walletVerification as? WalletVerificationView.Eoa)?.methodLabel
                ?: (walletVerification as? WalletVerificationView.Safe)?.operationLabel
                ?: "execTransaction",
            signingHashShort = safeHash ?: abbreviateHex(approvalDigest),
            safeTxHash = safeHash,
            approvalDigestHex = approvalDigest,
            digestFingerprint6 = digestTail6,
            isSafeBatch = walletVerification is WalletVerificationView.Safe,
            unsignedJsonSnippet = certObj?.toString() ?: "{}",
        )

        val activeScenario = obj.optStr("active_scenario", "clean_review")
        return ReviewSlice(
            strategyTitle = obj.reqStr("plan_title"),
            verdictKind = verdictKind,
            verdictHeadline = obj.reqStr("verdict_headline"),
            verdictSummary = obj.reqStr("verdict_detail"),
            cautionReasons = cautionReasons,
            hazard = hazardDetails,
            signGate = signGate,
            executionId = executionId,
            planIdShort = abbreviateHex(planId),
            certificateTotalSeconds = totalSecs,
            certificateRemainingSeconds = remainingSecs,
            certificateSealed = obj.optStr("simulation_status", "idle") == "certified" && certObj != null,
            soloValuation = soloValuation,
            jointValuation = jointValuation,
            proceedsBridge = proceedsBridge,
            guardChecks = guardChecks,
            unsignedTx = unsignedTx,
            walletVerification = walletVerification,
            hazardPreviewInjected = activeScenario == "garnet_hazard" || blockingHazard != null,
        )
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
            requiresDigestEntry = obj.reqStr("ttl_band") == "caution",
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
        val chains = obj.reqArr("chains").map { (it as JsonPrimitive).content }
        val nodeColMap = HashMap<String, Int>()
        val steps = obj.reqArr("nodes").mapIndexed { idx, el ->
            val n = el as? JsonObject
                ?: throw SerializationException("Expected object at rail_map.nodes[$idx]")
            val id = n.reqStr("id")
            val chain = n.reqStr("chain")
            val laneIndex = chains.indexOf(chain).coerceAtLeast(0)
            val col = n.optInt("wave", idx)
            nodeColMap[id] = col
            val abi = n.optStr("abi_summary", "")
            val kind = n.optStr("kind", "call")
            RailMapStep(
                stepId = id,
                label = n.reqStr("label"),
                chainLabel = chain,
                protocol = n.optStr("protocol", ""),
                laneIndex = laneIndex,
                columnIndex = col,
                glyphId = "hpm.rail.$kind",
                isBridgeBoundary = n.optBool("is_async_boundary", false),
                bundleId = n.optStrOrNull("bundle_id"),
                loweredSelector = abi.substringBefore('(').ifBlank { kind },
                gasEstimate = 0L,
                summary = n.optStr("status", "ready"),
                abiPreview = abi,
            )
        }
        val boundaryIds = steps.filter { it.isBridgeBoundary }.map { it.stepId }.toSet()
        val edges = obj.reqArr("edges").mapIndexed { idx, el ->
            val e = el as? JsonObject
                ?: throw SerializationException("Expected object at rail_map.edges[$idx]")
            val from = e.reqStr("from_id")
            val to = e.reqStr("to_id")
            RailMapEdge(
                fromStepId = from,
                toStepId = to,
                isAsyncBridge = from in boundaryIds || to in boundaryIds,
            )
        }
        val bundles = obj.reqArr("bundles").mapIndexed { idx, el ->
            val b = el as? JsonObject
                ?: throw SerializationException("Expected object at rail_map.bundles[$idx]")
            val chain = b.reqStr("chain")
            val memberIds = b.optArr("node_ids").map { (it as JsonPrimitive).content }
            val cols = memberIds.mapNotNull { nodeColMap[it] }
            val wave = b.optInt("wave", 0)
            RailMapBundle(
                bundleId = b.reqStr("id"),
                label = b.reqStr("label"),
                laneIndex = chains.indexOf(chain).coerceAtLeast(0),
                startColumn = cols.minOrNull() ?: wave,
                endColumn = cols.maxOrNull() ?: wave,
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
        val rawNodes = obj.reqArr("nodes").mapIndexed { idx, el ->
            el as? JsonObject
                ?: throw SerializationException("Expected object at strata.nodes[$idx]")
        }
        val parentIds = rawNodes.mapNotNull { it.optStrOrNull("parent_id") }.toSet()
        val nodes = rawNodes.map { n ->
            val id = n.reqStr("id")
            StrataNode(
                positionId = id,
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
            )
        }
        val excludedCount = obj.optInt("excluded_look_through_count", 0)
        return StrataSlice(
            ownedTotalDisplay = formatAmountDisplay(obj.reqObj("owned_total_realizable")),
            lookThroughExposureDisplay = formatAmountDisplay(obj.reqObj("owned_total_mark")),
            isPartialTotal = excludedCount > 0,
            nodes = nodes,
            attribution = emptyList(),
        )
    }

    private fun decodeFleetSlice(obj: JsonObject): FleetSlice {
        val rows = obj.reqArr("rows").mapIndexed { idx, el ->
            val r = el as? JsonObject
                ?: throw SerializationException("Expected object at fleet.rows[$idx]")
            val id = r.reqStr("id")
            val attention = r.optBool("needs_attention", false)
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
                glyphId = if (attention) "hpm.status.caution" else "hpm.status.nominal",
                needsAttentionReason = if (attention) r.optStrOrNull("attention_reason") else null,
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
        val points = obj.reqArr("points").mapIndexed { idx, el ->
            val p = el as? JsonObject
                ?: throw SerializationException("Expected object at history.points[$idx]")
            val mark = p.optBigIntClampedLongOrNull("mark_raw")
            val real = p.optBigIntClampedLongOrNull("realizable_raw")
            HistoryPoint(
                label = p.reqStr("date_label"),
                timestampUnixMs = p.reqLong("timestamp_unix_ms"),
                markMinor = mark,
                realizableMinor = real,
                exitGapBps = p.optIntOrNull("exit_gap_bps"),
                isUnpricedGap = mark == null || real == null,
            )
        }
        val windowDays = obj.optInt("window_days", 90)
        val completed = obj.optInt("backfill_completed", 0)
        val total = obj.optInt("backfill_total", 0)
        val pinLabel = obj.optStr("snapshot_pin_label", "")
        val checkpoints = if (pinLabel.contains('#')) {
            val parts = pinLabel.split('#', limit = 2)
            listOf(
                PinnedChainCheckpoint(
                    chainLabel = parts[0],
                    blockNumber = parts[1].filter { it.isDigit() }.toLongOrNull() ?: 0L,
                    blockHashShort = pinLabel,
                ),
            )
        } else {
            emptyList()
        }
        return HistorySlice(
            addressDisplay = obj.reqStr("queried_address"),
            rangeLabel = "${windowDays}d",
            backfillCompleted = completed,
            backfillTotal = total,
            backfillEtaText = if (total > 0 && completed >= total) "Complete" else "$completed/$total",
            twrDisplay = obj.optStr("twr_display", "+0.00%"),
            mwrDisplay = obj.optStr("mwr_display", "+0.00%"),
            unpricedCount = points.count { it.isUnpricedGap },
            points = points,
            selectedPointIndex = (points.size - 1).coerceAtLeast(0),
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

    private fun decodeSentinelSlice(obj: JsonObject, nowUnixMs: Long): SentinelSlice {
        val feeds = obj.reqArr("feeds").mapIndexed { idx, el ->
            val f = el as? JsonObject
                ?: throw SerializationException("Expected object at sentinel.feeds[$idx]")
            val tone = f.optStr("tone", "neutral")
            ExExChainFeed(
                chainLabel = f.reqStr("chain_label"),
                cadenceLabel = f.optStr("cadence_label", "12s"),
                latestBlock = f.reqLong("head_block"),
                latencyMs = f.optInt("lag_ms", 0),
                healthy = tone != "garnet",
            )
        }
        val policiesById = obj.optArr("policies").mapNotNull { it as? JsonObject }
            .associateBy { it.reqStr("policy_id") }
        val alerts = obj.reqArr("alerts").mapIndexed { idx, el ->
            val a = el as? JsonObject
                ?: throw SerializationException("Expected object at sentinel.alerts[$idx]")
            val policyId = a.reqStr("policy_id")
            val policy = policiesById[policyId]
            val whoMustAct = decodeWhoMustAct(a.optStr("who_must_act", "user_action_required"))
            val silencedUntil = a.optLongOrNull("silenced_until_unix_ms")
            val topFrames = a.optArr("top_frame_indices").map { (it as JsonPrimitive).content.toInt() }
            SentinelAlert(
                alertId = a.reqStr("event_id"),
                policyId = policyId,
                positionId = policy?.optStrOrNull("position_id") ?: policyId,
                policyName = policyId,
                chainLabel = a.reqStr("chain_label"),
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
                guardV2Selector = a.optStr("guard_selector", "0x00000000"),
                guardV2Verified = true,
                custodyModeLabel = if (whoMustAct == WhoMustAct.GUARDIAN_HANDLED || whoMustAct == WhoMustAct.GUARDIAN_IN_FLIGHT) {
                    "Isolated Guardian"
                } else {
                    "External wallet"
                },
                isAutonomousGuardian = whoMustAct == WhoMustAct.GUARDIAN_HANDLED || whoMustAct == WhoMustAct.GUARDIAN_IN_FLIGHT,
                onnxUncertaintyBps = 0,
                onnxTopFrames = topFrames,
                onnxScores = emptyList(),
                summary = a.reqStr("summary"),
                acknowledged = a.optBool("acknowledged", false),
                policyPaused = policy?.optBool("paused", false) ?: false,
                silencedLabel = silencedUntil?.let { "Silenced" },
            )
        }
        val capBps = obj.optInt("griefing_budget_cap_bps", 100)
        return SentinelSlice(
            overallSeverity = decodeSentinelSeverity(obj.reqStr("overall_severity")),
            summaryText = obj.reqStr("summary"),
            griefingBudgetUsedBps = obj.optInt("griefing_budget_used_bps", 0),
            griefingBudgetCapDisplay = "$capBps bps / 24h",
            pipelineHeartbeat = PipelineHeartbeat(lastHeartbeatUnixMs = nowUnixMs),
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
            BridgeSaga(
                sagaId = s.reqStr("saga_id"),
                sagaIdShort = s.reqStr("saga_id_short"),
                routeLabel = "$src \u2192 $dst",
                bridgeProtocol = s.reqStr("bridge_protocol"),
                executionMode = if (opStackPhase != null) "op_stack_canonical" else "async_bridge",
                phase = phase,
                confirmationsCurrent = s.optInt("current_confirmations", 0),
                confirmationsTarget = s.optInt("target_confirmations", 1),
                confirmationsChain = dst,
                startedAtUnixMs = s.optLong("updated_at_unix_ms", nowUnixMs),
                etaSeconds = s.optLong("eta_p50_secs", 0L),
                expectedDeliveredDisplay = formatUnsignedUnits(expectedRaw, decimals, symbol),
                actualDeliveredDisplay = actualRaw?.let { formatUnsignedUnits(it, decimals, symbol) },
                wave1ResimVerified = s.optObjOrNull("wave1_resim") != null,
                reorgCount = reorgCount,
                reorgNotice = if (reorgCount > 0 && note.isNotBlank()) note else null,
                destBlockHashShort = s.optStrOrNull("dst_block_hash")?.let(::abbreviateHex),
                opStackPhase = opStackPhase,
                challengeWindowLabel = if (opStackPhase != null) "7d challenge window" else null,
            )
        }
        val (completed, active) = all.partition { it.phase == SagaPhase.COMPLETED }
        return SagaSlice(
            inTransitUsdcDisplay = obj.optStr("in_transit_usdc_display", "0.00 USDC"),
            awaitingWave1UsdcDisplay = obj.optStr("awaiting_wave1_usdc_display", "0.00 USDC"),
            activeSagas = active,
            completedSagas = completed,
        )
    }

    private fun decodeSigningHandoffSlice(obj: JsonObject, json: Json): SigningHandoffSlice {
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
        val planId = obj.optStrOrNull("active_digest_short")
            ?: obj.optStrOrNull("plan_id")?.removePrefix("0x")?.takeLast(6)
            ?: ""
        val statusMsg = obj.optStr("status_message", "").ifBlank { null }
        return SigningHandoffSlice(
            activeIntent = activeIntent,
            journalHistory = listOfNotNull(activeIntent),
            lastReconciliationMessage = statusMsg,
            selectedWallet = activeIntent?.wallet ?: ExternalWalletKind.SAFE_MOBILE,
            selectedTransport = transport,
            planId = planId,
            walletVerification = walletVerification,
            coSignerBrief = coSignerBrief,
            signerChips = signerChips,
        )
    }

    private fun decodeSigningIntentRecord(obj: JsonObject): SigningIntent {
        val transport = decodeTransport(obj.reqStr("transport"))
        val walletName = obj.reqStr("wallet_name")
        val chainId = obj.reqLong("chain_id")
        val statusEl = obj["status"]
            ?: throw SerializationException("Missing required key 'status' in SigningIntentRecord")
        val parsedStatus = decodeSigningIntentStatus(statusEl)
        val submitter = obj.reqStr("submitter")
        return SigningIntent(
            intentId = obj.reqStr("intent_id"),
            executionId = obj.reqStr("execution_id"),
            approvalDigestHex = obj.reqStr("approval_digest"),
            digestFingerprint6 = obj.reqStr("approval_digest_short"),
            chainId = chainId,
            chainLabel = chainLabelForId(chainId),
            submitterShort = abbreviateHex(submitter),
            nonce = obj.reqLong("nonce"),
            safeTxHashShort = obj.optStrOrNull("safe_tx_hash")?.let(::abbreviateHex),
            expectedCalldataKeccak = obj.reqStr("expected_calldata_keccak"),
            exportedAtBlock = obj.reqLong("exported_at_block"),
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

    private fun decodeShellSlice(
        obj: JsonObject,
        connectivity: ConnectivityState,
        nowUnixMs: Long,
        fixtureMode: Boolean,
        handoffObj: JsonObject,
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
        val linkSessions = handoffObj.optObjOrNull("link_session")?.let { ls ->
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

        val motionPhaseBps = obj.optIntOrNull("motion_phase_bps")
        return ShellSlice(
            activeRoute = decodeRoute(obj.reqStr("route")),
            onboardingStage = decodeOnboardingStage(obj.optStr("onboarding_stage", "welcome")),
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
            hpmLinkSessions = linkSessions,
            unreadSentinelCount = unreadSentinelCount,
            activeSagaCount = activeSagaCount,
        )
    }

    private fun decodeLiveActivityEffect(obj: JsonObject, snapshot: ViewModelSnapshot): AppEffect {
        val kind = obj.reqStr("kind")
        val entityId = obj.reqStr("entity_id")
        val statusLabel = obj.reqStr("status_label")
        val tone = obj.optStr("tone", "neutral")
        return when (kind) {
            "signing_handoff" -> {
                val intent = snapshot.handoff.activeIntent?.takeIf { it.intentId == entityId }
                    ?: snapshot.handoff.journalHistory.firstOrNull { it.intentId == entityId }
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
                val saga = (snapshot.sagas.activeSagas + snapshot.sagas.completedSagas)
                    .firstOrNull { it.sagaId == entityId }
                if (saga != null) {
                    AppEffect.UpdateLiveSagaChip(saga = saga)
                } else {
                    AppEffect.ToastNotice(message = statusLabel)
                }
            }
            "sentinel_threat" -> {
                val alert = snapshot.sentinel.alerts.firstOrNull { it.alertId == entityId }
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
        "offline_503" -> ConnectivityState.OFFLINE_503
        else -> throw SerializationException("Unknown ConnectivityState: '$raw'")
    }

    private fun connectivityWireName(state: ConnectivityState): String = when (state) {
        ConnectivityState.ONLINE -> "online"
        ConnectivityState.DEGRADED -> "degraded"
        ConnectivityState.OFFLINE_503 -> "offline_503"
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

    private fun abbreviateHex(raw: String): String {
        val clean = raw.trim()
        return if (clean.length <= 14) clean else "${clean.take(6)}\u2026${clean.takeLast(6)}"
    }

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

    private fun JsonObject.reqBigIntClampedLong(key: String): Long {
        val raw = reqRawStr(key)
        val bi = raw.toBigIntegerOrNull()
            ?: throw SerializationException("Invalid integer for '$key': '$raw'")
        return bi.coerceIn(MIN_LONG_BI, MAX_LONG_BI).toLong()
    }

    private fun JsonObject.optBigIntClampedLongOrNull(key: String): Long? {
        val raw = optRawStrOrNull(key) ?: return null
        val bi = raw.toBigIntegerOrNull()
            ?: throw SerializationException("Invalid integer for '$key': '$raw'")
        return bi.coerceIn(MIN_LONG_BI, MAX_LONG_BI).toLong()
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
}
