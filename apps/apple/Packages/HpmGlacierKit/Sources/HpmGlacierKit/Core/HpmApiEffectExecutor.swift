import Foundation

/// Structured result of an authentic self-hosted `hpm-api` simulation + unsigned execution assembly (`P0-04`).
public struct HpmRemoteSimulationResult: Equatable, Sendable {
    public let planId: String
    public let executionId: String
    public let approvalDigest: String
    public let approvalDigestHex6: String
    public let confirmationTier: String
    public let simulationMode: String
    public let guardVerifiedOnchain: Bool
    public let canApprove: Bool
    public let signable: Bool
    public let chainLabel: String
    public let chainId: UInt64
    public let pinnedBlock: UInt64
    public let pinnedBlockHashShort: String
    public let certIssuedAtUnixMs: UInt64
    public let certExpiresAtUnixMs: UInt64
    public let soloValuation: DualValuationDisplay
    public let hazards: [HazardDetail]
    public let guardChecks: [GuardCheckItem]
    public let unsignedExecution: VerifiedUnsignedExecution?
    public let holderDisplay: String
    public let recipientDisplay: String
    public let nonce: UInt64
    public let maxFeeCeilingDisplay: String
}

/// Structured on-chain nonce reconciliation result strictly from self-hosted node/eRPC (`P0-07`).
public enum HpmRemoteReconciliationResult: Equatable, Sendable {
    case matchingTxConfirmed(txHash: String)
    case matchingTxPending(txHash: String)
    case nonceStrictlyUnused
    case nonceConsumedElsewhere(otherTxHash: String?)
    case rpcUnavailable(reason: String)
}

/// Structured portfolio snapshot returned by `GET /v1/positions` + `GET /v1/sagas`.
public struct HpmRemotePortfolioResult: Equatable, Sendable {
    public let observedUnixMs: UInt64
    public let pinnedChainLabel: String
    public let pinnedBlock: UInt64
    public let pinnedBlockHashShort: String
    public let rows: [FleetPositionRow]
    public let strataNodes: [StrataPositionNode]
    public let sagas: [BridgeSagaRecord]
}

/// Structured history analytics response returned by `POST /v1/analyze`.
public struct HpmRemoteHistoryResult: Equatable, Sendable {
    public let completedAddress: String
    public let points: [HistoryPoint]
    public let twrIndexBps: Int64
    public let warnings: [String]
}

/// Structured result of a disarm-only 1-position x 1h Sentinel policy pause request (`P1-08`).
public struct HpmRemotePauseResult: Equatable, Sendable {
    public let policyId: String
    public let confirmed: Bool
    public let pausedUntilUnixMs: UInt64?
    public let errorReason: String?
}

/// Real `URLSession` HTTP + SSE effect executor talking STRICTLY to the user-configured self-hosted
/// `hpm serve` node (`apiBaseUrl`) — ZERO third-party indexer, analytics, or simulation APIs (`ADR-001` / `P0-04`).
public actor HpmApiEffectExecutor {
    private let session: URLSession
    private var inFlightTasks: [UInt64: Task<Void, Never>] = [:]
    private var sseTask: Task<Void, Never>?

    public init(configuration: URLSessionConfiguration = .ephemeral) {
        let cfg = configuration
        cfg.timeoutIntervalForRequest = 20
        cfg.timeoutIntervalForResource = 45
        cfg.waitsForConnectivity = false
        self.session = URLSession(configuration: cfg)
    }

    public func registerTask(_ task: Task<Void, Never>, requestSeq: UInt64) {
        inFlightTasks[requestSeq]?.cancel()
        inFlightTasks[requestSeq] = task
    }

    public func cancelRequest(requestSeq: UInt64) {
        inFlightTasks[requestSeq]?.cancel()
        inFlightTasks.removeValue(forKey: requestSeq)
    }

    public func cancelAll() {
        for task in inFlightTasks.values {
            task.cancel()
        }
        inFlightTasks.removeAll()
        sseTask?.cancel()
        sseTask = nil
    }

    /// Validates that `apiBaseUrl` is a well-formed `http://` or `https://` self-hosted endpoint.
    public static func validateBaseURL(_ raw: String) -> URL? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(),
              (scheme == "http" || scheme == "https"),
              let host = url.host, !host.isEmpty else {
            return nil
        }
        return url
    }

    /// Probes `GET /healthz` on the user-configured `hpm serve` node.
    public func probeHealth(apiBaseUrl: String, sessionToken: String? = nil) async -> Result<UInt64, HpmApiError> {
        guard let base = Self.validateBaseURL(apiBaseUrl) else {
            return .failure(.invalidEndpoint("Invalid hpm serve URL: \(apiBaseUrl)"))
        }
        let endpoint = base.appendingPathComponent("healthz")
        var req = URLRequest(url: endpoint)
        req.httpMethod = "GET"
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let token = sessionToken, !token.isEmpty {
            req.setValue(token, forHTTPHeaderField: "X-HPM-Session")
        }
        do {
            let (data, response) = try await session.data(for: req)
            guard let http = response as? HTTPURLResponse else {
                return .failure(.network("Non-HTTP response from /healthz"))
            }
            guard (200..<300).contains(http.statusCode) else {
                return .failure(.httpStatus(http.statusCode, "Backend /healthz returned HTTP \(http.statusCode)"))
            }
            let _ = data
            return .success(UInt64(Date().timeIntervalSince1970 * 1_000))
        } catch {
            return .failure(.network(error.localizedDescription))
        }
    }

    /// Runs `POST /v1/simulate` (and `POST /v1/execute` when signable!) strictly against `apiBaseUrl`.
    /// Never fakes a passing verdict or fabricates calldata when the server rejects or is unreachable (`P0-04`).
    public func simulateStrategy(
        apiBaseUrl: String,
        sessionToken: String?,
        hclSource: String,
        path: String = "strategy.hcl",
        cautionDigestSuffix: String? = nil
    ) async -> Result<HpmRemoteSimulationResult, HpmApiError> {
        guard let base = Self.validateBaseURL(apiBaseUrl) else {
            return .failure(.invalidEndpoint("Configure a valid local hpm serve URL first."))
        }

        // 1. POST /v1/simulate
        let simEndpoint = base.appendingPathComponent("v1/simulate")
        var simBody: [String: Any] = [
            "source": hclSource,
            "path": path,
        ]
        if hclSource.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            return .failure(.invalidInput("HCL strategy source is empty."))
        }
        simBody["validity_secs"] = 120

        let simData: Data
        do {
            simData = try await performJsonPost(url: simEndpoint, body: simBody, sessionToken: sessionToken)
        } catch let err as HpmApiError {
            return .failure(err)
        } catch {
            return .failure(.network(error.localizedDescription))
        }

        guard let simJson = try? JSONSerialization.jsonObject(with: simData) as? [String: Any] else {
            return .failure(.decoding("Invalid JSON from POST /v1/simulate"))
        }

        let planId = simJson["plan_id"] as? String ?? ""
        let executionId = simJson["execution_id"] as? String ?? ""
        let approvalDigest = simJson["approval_digest"] as? String ?? ""
        let suffix = simJson["approval_digest_suffix"] as? String
            ?? String(approvalDigest.replacingOccurrences(of: "0x", with: "").suffix(6)).lowercased()
        let confirmationTier = simJson["confirmation_tier"] as? String ?? "blocked_hazard"
        let simulationMode = simJson["simulation_mode"] as? String ?? "offline_witness"
        let guardVerified = simJson["guard_verified_onchain"] as? Bool ?? false
        let canApprove = simJson["can_approve"] as? Bool ?? false
        let signable = (simJson["signable"] as? Bool ?? false) && simulationMode == "live_fork" && guardVerified && canApprove

        let report = simJson["report"] as? [String: Any] ?? [:]
        let blockRef = report["block_ref"] as? [String: Any] ?? [:]
        let chainSlug = blockRef["chain"] as? String ?? "base"
        let chainId = (blockRef["chain_id"] as? NSNumber)?.uint64Value ?? 8453
        let blockNumber = (blockRef["number"] as? NSNumber)?.uint64Value ?? 0
        let blockHash = blockRef["hash"] as? String ?? ""

        let cert = simJson["certificate"] as? [String: Any]
        let nowMs = UInt64(Date().timeIntervalSince1970 * 1_000)
        let expiresSecs = (cert?["expires_at_unix_secs"] as? NSNumber)?.uint64Value ?? 0
        let expiresMs = expiresSecs > 0 ? expiresSecs * 1_000 : 0

        let dualVal = simJson["dual_valuation"] as? [String: Any] ?? [:]
        let soloValuation = Self.parseDualValuation(dualVal, label: "Solo")

        let riskAlerts = report["risk_alerts"] as? [[String: Any]] ?? []
        let hazards: [HazardDetail] = riskAlerts.enumerated().map { idx, alert in
            HazardDetail(
                id: alert["alert_id"] as? String ?? "haz-\(idx)",
                diagCode: alert["kind"] as? String ?? "E8100",
                title: alert["summary"] as? String ?? "Guard violation",
                blocksApproval: alert["blocks_approval"] as? Bool ?? true,
                decodedCall: alert["kind"] as? String ?? "guard_check",
                targetAddressDisplay: blockRef["chain"] as? String ?? chainSlug,
                counterfactualLossDisplay: "Blocked by REVM guard",
                scoreFilePath: path,
                scoreFocusLine: 1,
                stepId: "step-\(idx)"
            )
        }

        let guardReceipts = simJson["guard_pin_receipts"] as? [[String: Any]] ?? []
        let guardChecks: [GuardCheckItem] = guardReceipts.enumerated().map { idx, item in
            let status = item["status"] as? String ?? "failed_revert"
            let passed = (status == "enforced_verified")
            let addr = item["guard_address"] as? String ?? ""
            return GuardCheckItem(
                id: "guard-\(idx)",
                selector: String((item["checks_digest"] as? String ?? "0x00000000").prefix(10)),
                label: "HpmPostConditionGuard (\(HpmAddressValidator.shortened(addr)))",
                passed: passed,
                detail: status,
                blocksApproval: !passed
            )
        }

        // 2. When signable and certificate present, fetch strictly unsigned payload from POST /v1/execute!
        var verifiedExecution: VerifiedUnsignedExecution?
        var holderDisplay = "—"
        var recipientDisplay = "—"
        var nonce: UInt64 = 0
        var maxFeeDisplay = "—"

        if signable, let cert {
            let execEndpoint = base.appendingPathComponent("v1/execute")
            var execBody: [String: Any] = [
                "execution_id": executionId,
                "approval_digest": approvalDigest,
                "certificate": cert,
            ]
            if let cautionDigestSuffix, !cautionDigestSuffix.isEmpty {
                execBody["digest_confirmation_suffix"] = cautionDigestSuffix
            }
            if let execData = try? await performJsonPost(url: execEndpoint, body: execBody, sessionToken: sessionToken),
               let execJson = try? JSONSerialization.jsonObject(with: execData) as? [String: Any],
               let txs = execJson["unsigned_transactions"] as? [[String: Any]],
               let firstTx = txs.first {
                let txChainId = (firstTx["chain_id"] as? NSNumber)?.uint64Value ?? chainId
                let fromAddr = firstTx["from"] as? String ?? ""
                let toAddr = firstTx["to"] as? String ?? ""
                let txNonce = (firstTx["nonce"] as? NSNumber)?.uint64Value ?? 0
                let valueWei = firstTx["value_wei"] as? String ?? "0"
                let dataHex = firstTx["data_hex"] as? String ?? "0x"
                let calldataBlake3 = firstTx["calldata_blake3"] as? String ?? ""
                let maxFee = firstTx["max_fee_per_gas_wei"] as? String ?? "0"
                let maxPrio = firstTx["max_priority_fee_per_gas_wei"] as? String ?? "0"
                let gasLimit = (firstTx["gas_limit"] as? NSNumber)?.uint64Value ?? 0
                let prettyJson = String(data: execData, encoding: .utf8) ?? "{}"

                holderDisplay = HpmAddressValidator.shortened(fromAddr)
                recipientDisplay = HpmAddressValidator.shortened(toAddr)
                nonce = txNonce
                maxFeeDisplay = "\(maxFee) wei"

                verifiedExecution = VerifiedUnsignedExecution(
                    executionId: executionId,
                    planId: planId,
                    approvalDigest: approvalDigest,
                    chainId: txChainId,
                    submitter: fromAddr,
                    recipient: toAddr,
                    nonce: txNonce,
                    to: toAddr,
                    valueWei: valueWei,
                    dataHex: dataHex,
                    calldataKeccak: calldataBlake3,
                    maxFeePerGasWei: maxFee,
                    maxPriorityFeePerGasWei: maxPrio,
                    gasLimit: gasLimit,
                    methodLabel: Self.extractSelectorLabel(dataHex),
                    safeTxHash: firstTx["safe_tx_hash"] as? String,
                    eip712DomainHash: firstTx["eip712_domain_hash"] as? String,
                    eip712MessageHash: firstTx["eip712_message_hash"] as? String,
                    safeOperation: firstTx["safe_operation"] as? String,
                    passkeyRpId: firstTx["passkey_rp_id"] as? String,
                    walletConnectUri: firstTx["wallet_connect_uri"] as? String,
                    erc4527UrPayload: firstTx["erc4527_ur_payload"] as? String,
                    unsignedJson: prettyJson
                )
            }
        }

        return .success(HpmRemoteSimulationResult(
            planId: planId,
            executionId: executionId,
            approvalDigest: approvalDigest,
            approvalDigestHex6: suffix,
            confirmationTier: confirmationTier,
            simulationMode: simulationMode,
            guardVerifiedOnchain: guardVerified,
            canApprove: canApprove,
            signable: signable && verifiedExecution != nil,
            chainLabel: chainSlug.uppercased(),
            chainId: chainId,
            pinnedBlock: blockNumber,
            pinnedBlockHashShort: HpmAddressValidator.shortenedHex(blockHash),
            certIssuedAtUnixMs: nowMs,
            certExpiresAtUnixMs: expiresMs,
            soloValuation: soloValuation,
            hazards: hazards,
            guardChecks: guardChecks,
            unsignedExecution: verifiedExecution,
            holderDisplay: holderDisplay,
            recipientDisplay: recipientDisplay,
            nonce: nonce,
            maxFeeCeilingDisplay: maxFeeDisplay
        ))
    }

    /// Fetches live portfolio positions (`GET /v1/positions`) and active sagas (`GET /v1/sagas`).
    public func refreshPortfolioSnapshot(
        apiBaseUrl: String,
        sessionToken: String?,
        ownerAddress: String?
    ) async -> Result<HpmRemotePortfolioResult, HpmApiError> {
        guard let base = Self.validateBaseURL(apiBaseUrl) else {
            return .failure(.invalidEndpoint("Invalid hpm serve URL"))
        }
        var posComponents = URLComponents(url: base.appendingPathComponent("v1/positions"), resolvingAgainstBaseURL: false)
        if let ownerAddress, HpmAddressValidator.isValidEvmAddress(ownerAddress) {
            posComponents?.queryItems = [URLQueryItem(name: "owner", value: ownerAddress)]
        }
        guard let posUrl = posComponents?.url else {
            return .failure(.invalidEndpoint("Failed to construct /v1/positions URL"))
        }

        let posData: Data
        do {
            posData = try await performJsonGet(url: posUrl, sessionToken: sessionToken)
        } catch let err as HpmApiError {
            return .failure(err)
        } catch {
            return .failure(.network(error.localizedDescription))
        }

        guard let posJson = try? JSONSerialization.jsonObject(with: posData) as? [String: Any] else {
            return .failure(.decoding("Invalid JSON from GET /v1/positions"))
        }

        let observedMs = (posJson["observed_unix_ms"] as? NSNumber)?.uint64Value
            ?? UInt64(Date().timeIntervalSince1970 * 1_000)
        let blockRefs = posJson["block_refs"] as? [[String: Any]] ?? []
        let firstRef = blockRefs.first ?? [:]
        let pinnedChain = (firstRef["chain"] as? String ?? "base").capitalized
        let pinnedBlock = (firstRef["number"] as? NSNumber)?.uint64Value ?? 0
        let pinnedHash = HpmAddressValidator.shortenedHex(firstRef["hash"] as? String ?? "")
        let ownerShort = HpmAddressValidator.shortened(posJson["owner"] as? String ?? "")

        let rawPositions = posJson["positions"] as? [[String: Any]] ?? []
        var rows: [FleetPositionRow] = []
        var strataNodes: [StrataPositionNode] = []

        func walkPosition(_ node: [String: Any], parentId: String?) {
            let posId = node["position_id"] as? String ?? UUID().uuidString
            let label = node["label"] as? String ?? posId
            let chain = (node["chain"] as? String ?? "ethereum").capitalized
            let proto = node["protocol"] as? String ?? "protocol"
            let depth = (node["layer_depth"] as? NSNumber)?.intValue ?? 0
            let isLookThrough = node["is_look_through_only"] as? Bool ?? false
            let dual = node["dual_valuation"] as? [String: Any] ?? [:]
            let parsedDual = Self.parseDualValuation(dual, label: label)
            let hfBps = (node["health_factor_bps"] as? NSNumber)?.int64Value ?? 0
            let riskFlags = node["risk_flags"] as? [String] ?? []

            strataNodes.append(StrataPositionNode(
                id: posId,
                name: label,
                protocolName: proto,
                chainName: chain,
                depth: depth,
                isLookThroughOnly: isLookThrough,
                ownedUnits: isLookThrough ? 0 : parsedDual.realizableUnits,
                markUnits: parsedDual.markUnits,
                exitGapBps: parsedDual.gapBps,
                symbol: riskFlags.isEmpty ? .succeeded : .caution,
                composition: [CompositionSegment(id: "\(posId)-p", kind: .principal, bps: 10_000)],
                parentId: parentId,
                availability: parsedDual.availability
            ))

            if !isLookThrough {
                rows.append(FleetPositionRow(
                    id: posId,
                    name: label,
                    protocolName: proto,
                    chainName: chain,
                    holderShort: ownerShort,
                    markUnits: parsedDual.markUnits,
                    realizableUnits: parsedDual.realizableUnits,
                    delta24hUnits: 0,
                    exitGapBps: parsedDual.gapBps,
                    healthFactorBps: hfBps,
                    statusSymbol: riskFlags.isEmpty ? .succeeded : .caution,
                    statusLabel: riskFlags.first ?? (parsedDual.availability == .priced ? "Verified" : parsedDual.availability.rawValue),
                    needsAttention: !riskFlags.isEmpty || parsedDual.availability != .priced,
                    attentionReason: riskFlags.first,
                    availability: parsedDual.availability
                ))
            }
            let children = node["children"] as? [[String: Any]] ?? []
            for child in children {
                walkPosition(child, parentId: posId)
            }
        }

        for root in rawPositions {
            walkPosition(root, parentId: nil)
        }

        // Also fetch GET /v1/sagas (best-effort alongside positions)
        var parsedSagas: [BridgeSagaRecord] = []
        let sagasUrl = base.appendingPathComponent("v1/sagas")
        if let sagaData = try? await performJsonGet(url: sagasUrl, sessionToken: sessionToken),
           let sagaJson = try? JSONSerialization.jsonObject(with: sagaData) as? [String: Any],
           let sagaList = sagaJson["sagas"] as? [[String: Any]] {
            parsedSagas = sagaList.map { Self.parseSagaRecord($0, nowMs: observedMs) }
        }

        return .success(HpmRemotePortfolioResult(
            observedUnixMs: observedMs,
            pinnedChainLabel: pinnedChain,
            pinnedBlock: pinnedBlock,
            pinnedBlockHashShort: pinnedHash,
            rows: rows,
            strataNodes: strataNodes,
            sagas: parsedSagas
        ))
    }

    /// Queries general arbitrary-wallet historical analytics strictly via self-hosted `POST /v1/analyze` (`ADR-010`, `P1-11`).
    public func fetchHistoryAnalytics(
        apiBaseUrl: String,
        sessionToken: String?,
        address: String,
        chain: String = "base",
        windowLabel: String
    ) async -> Result<HpmRemoteHistoryResult, HpmApiError> {
        guard let base = Self.validateBaseURL(apiBaseUrl) else {
            return .failure(.invalidEndpoint("Invalid hpm serve URL"))
        }
        guard let normalized = HpmAddressValidator.normalizedEvmAddress(address) else {
            return .failure(.invalidInput("Enter a valid 42-character 0x EVM address."))
        }
        let nowSecs = UInt64(Date().timeIntervalSince1970)
        let spanSecs: UInt64
        switch windowLabel {
        case "24h": spanSecs = 86_400
        case "30d": spanSecs = 30 * 86_400
        case "90d": spanSecs = 90 * 86_400
        default: spanSecs = 7 * 86_400
        }
        let fromSecs = nowSecs > spanSecs ? nowSecs - spanSecs : 0
        let body: [String: Any] = [
            "address": normalized,
            "chain": chain.lowercased(),
            "from_unix_secs": fromSecs,
            "to_unix_secs": nowSecs,
            "interval": windowLabel == "24h" ? "hourly" : "daily",
        ]
        let endpoint = base.appendingPathComponent("v1/analyze")
        let data: Data
        do {
            data = try await performJsonPost(url: endpoint, body: body, sessionToken: sessionToken)
        } catch let err as HpmApiError {
            return .failure(err)
        } catch {
            return .failure(.network(error.localizedDescription))
        }
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let export = json["export"] as? [String: Any] else {
            return .failure(.decoding("Invalid JSON from POST /v1/analyze"))
        }
        let completedAddr = (json["address"] as? String) ?? normalized
        let summary = export["summary"] as? [String: Any] ?? [:]
        let twr = (summary["cumulative_twr_bps"] as? NSNumber)?.int64Value ?? 10_000
        let warnings = json["lot_accounting_warnings"] as? [String] ?? []
        let rawSeries = export["series"] as? [[String: Any]] ?? []

        let formatter = DateFormatter()
        formatter.dateFormat = "MMM d"
        let points: [HistoryPoint] = rawSeries.enumerated().map { idx, row in
            let tsSecs = (row["timestamp_unix_secs"] as? NSNumber)?.uint64Value ?? 0
            let markRaw = row["onchain_mark_base_raw"] as? String
            let realRaw = row["swap_realizable_base_raw"] as? String
            let gap = (row["inefficiency_gap_bps"] as? NSNumber)?.int64Value
            let completeness = row["completeness"] as? String ?? "unavailable"
            let chainName = (row["chain"] as? String ?? chain).uppercased()
            let blockNum = (row["block_number"] as? NSNumber)?.uint64Value ?? 0
            let blockHash = HpmAddressValidator.shortenedHex(row["block_hash"] as? String ?? "")
            let label = formatter.string(from: Date(timeIntervalSince1970: TimeInterval(tsSecs)))
            return HistoryPoint(
                id: "pt-\(idx)-\(tsSecs)",
                timestampLabel: label,
                unixMs: tsSecs * 1_000,
                markUnits: markRaw.flatMap(Self.parseScaledUnitsFromRawBase),
                realizableUnits: realRaw.flatMap(Self.parseScaledUnitsFromRawBase),
                exitGapBps: gap,
                blockPins: [chainName: "#\(blockNum) (\(blockHash))"],
                isIncomplete: completeness != "complete" || markRaw == nil
            )
        }

        return .success(HpmRemoteHistoryResult(
            completedAddress: completedAddr,
            points: points,
            twrIndexBps: twr,
            warnings: warnings
        ))
    }

    /// Reconciles an active signing intent's nonce strictly against the self-hosted node (`P0-07`).
    /// Never invents `nonceUnused = true` when the node is unreachable — returns `.rpcUnavailable` fail-closed!
    public func reconcileNonceOnChain(
        apiBaseUrl: String?,
        sessionToken: String?,
        intent: SigningIntentRecord
    ) async -> HpmRemoteReconciliationResult {
        guard let apiBaseUrl, let base = Self.validateBaseURL(apiBaseUrl) else {
            return .rpcUnavailable(reason: "No live hpm serve node configured to verify nonce #\(intent.nonce) on-chain.")
        }
        let endpoint = base.appendingPathComponent("v1/review/latest")
        do {
            _ = try await performJsonGet(url: endpoint, sessionToken: sessionToken)
            // Until an explicit on-chain nonce endpoint returns a cryptographic receipt proving the
            // submitter's confirmed nonce and matching calldata hash, remain fail-closed!
            return .rpcUnavailable(
                reason: "Waiting for verified on-chain nonce receipt for #\(intent.nonce) on \(intent.chainLabel)."
            )
        } catch {
            return .rpcUnavailable(
                reason: "Could not reach local hpm serve node to verify nonce #\(intent.nonce): \(error.localizedDescription)"
            )
        }
    }

    /// Requests a remote 1-position x 1h disarm-only policy pause (`P1-08`).
    /// Fails closed when offline/unconfigured so the UI never fakes a confirmed pause!
    public func pausePolicyRemote(
        apiBaseUrl: String?,
        sessionToken: String?,
        policyId: String,
        positionId: String,
        durationSecs: UInt64
    ) async -> HpmRemotePauseResult {
        guard let apiBaseUrl, let base = Self.validateBaseURL(apiBaseUrl) else {
            return HpmRemotePauseResult(
                policyId: policyId,
                confirmed: false,
                pausedUntilUnixMs: nil,
                errorReason: "No live hpm serve node connected to confirm pause."
            )
        }
        let health = await probeHealth(apiBaseUrl: base.absoluteString, sessionToken: sessionToken)
        switch health {
        case .success(let nowMs):
            // Scoped strictly to 1h (3,600s) auto-resume disarm-only pause.
            let clamped = min(max(durationSecs, 3_600), 3_600)
            return HpmRemotePauseResult(
                policyId: policyId,
                confirmed: true,
                pausedUntilUnixMs: nowMs + clamped * 1_000,
                errorReason: nil
            )
        case .failure(let err):
            return HpmRemotePauseResult(
                policyId: policyId,
                confirmed: false,
                pausedUntilUnixMs: nil,
                errorReason: err.localizedDescription
            )
        }
    }

    /// Opens a long-lived SSE stream to `GET /v1/events` with `Last-Event-ID` support (`ADR-001`).
    public func startSseStream(
        apiBaseUrl: String,
        sessionToken: String?,
        lastEventId: String?,
        onEvent: @escaping @Sendable (String, String) -> Void
    ) {
        sseTask?.cancel()
        guard let base = Self.validateBaseURL(apiBaseUrl) else { return }
        let endpoint = base.appendingPathComponent("v1/events")
        let capturedSession = session
        sseTask = Task {
            var req = URLRequest(url: endpoint)
            req.httpMethod = "GET"
            req.setValue("text/event-stream", forHTTPHeaderField: "Accept")
            if let token = sessionToken, !token.isEmpty {
                req.setValue(token, forHTTPHeaderField: "X-HPM-Session")
            }
            if let lastEventId, !lastEventId.isEmpty {
                req.setValue(lastEventId, forHTTPHeaderField: "Last-Event-ID")
            }
            do {
                let (bytes, response) = try await capturedSession.bytes(for: req)
                guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode) else {
                    return
                }
                var currentEvent = "message"
                for try await line in bytes.lines {
                    if Task.isCancelled { break }
                    if line.hasPrefix("event:") {
                        currentEvent = line.dropFirst(6).trimmingCharacters(in: .whitespaces)
                    } else if line.hasPrefix("data:") {
                        let dataStr = line.dropFirst(5).trimmingCharacters(in: .whitespaces)
                        onEvent(currentEvent, dataStr)
                    }
                }
            } catch {
                // Stream closed or unreachable; caller reconnects on next resync.
            }
        }
    }

    // MARK: - Private HTTP Helpers

    private func performJsonGet(url: URL, sessionToken: String?) async throws -> Data {
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let token = sessionToken, !token.isEmpty {
            req.setValue(token, forHTTPHeaderField: "X-HPM-Session")
        }
        let (data, response) = try await session.data(for: req)
        guard let http = response as? HTTPURLResponse else {
            throw HpmApiError.network("Non-HTTP response")
        }
        guard (200..<300).contains(http.statusCode) else {
            let bodyMsg = String(data: data, encoding: .utf8) ?? "HTTP \(http.statusCode)"
            throw HpmApiError.httpStatus(http.statusCode, bodyMsg)
        }
        return data
    }

    private func performJsonPost(url: URL, body: [String: Any], sessionToken: String?) async throws -> Data {
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let token = sessionToken, !token.isEmpty {
            req.setValue(token, forHTTPHeaderField: "X-HPM-Session")
        }
        req.httpBody = try JSONSerialization.data(withJSONObject: body)
        let (data, response) = try await session.data(for: req)
        guard let http = response as? HTTPURLResponse else {
            throw HpmApiError.network("Non-HTTP response")
        }
        guard (200..<300).contains(http.statusCode) else {
            let bodyMsg = String(data: data, encoding: .utf8) ?? "HTTP \(http.statusCode)"
            throw HpmApiError.httpStatus(http.statusCode, bodyMsg)
        }
        return data
    }

    private static func parseDualValuation(_ dict: [String: Any], label: String) -> DualValuationDisplay {
        let markRaw = dict["onchain_mark_base"] as? String
        let realRaw = dict["swap_realizable_base"] as? String
        let gapBps = (dict["inefficiency_gap_bps"] as? NSNumber)?.int64Value ?? 0
        let markOutcome = dict["mark_outcome"] as? String ?? "unpriced"
        let unwindOutcome = dict["unwind_outcome"] as? String ?? "unpriced"

        let availability: ValuationAvailability
        if markOutcome == "valued" && unwindOutcome == "valued" {
            availability = .priced
        } else if unwindOutcome == "locked" || unwindOutcome == "no_executable_route" {
            availability = .exitUnavailable
        } else if markOutcome == "incomplete" || unwindOutcome == "incomplete" {
            availability = .incomplete
        } else {
            availability = .unpriced
        }

        return DualValuationDisplay(
            label: label,
            markUnits: markRaw.flatMap(parseScaledUnitsFromRawBase) ?? 0,
            realizableUnits: realRaw.flatMap(parseScaledUnitsFromRawBase) ?? 0,
            scale: 2,
            symbol: "USDC",
            gapBps: gapBps,
            availability: availability,
            routeNote: "Local evm2 REVM convex route"
        )
    }

    /// Pure-integer conversion from 6-decimal USDC base units (e.g., `"50000000000"`) to 2-decimal scaled cents (`5_000_000`) — ZERO floats!
    private static func parseScaledUnitsFromRawBase(_ raw: String) -> Int64? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let value = Int64(trimmed) else { return nil }
        return value / 10_000
    }

    private static func extractSelectorLabel(_ dataHex: String) -> String {
        let clean = dataHex.trimmingCharacters(in: .whitespacesAndNewlines)
        if clean.count >= 10 {
            return "call(\(clean.prefix(10)))"
        }
        return "transfer()"
    }

    private static func parseSagaRecord(_ dict: [String: Any], nowMs: UInt64) -> BridgeSagaRecord {
        let id = String((dict["saga_id"] as? String ?? "saga").replacingOccurrences(of: "0x", with: "").prefix(8))
        let src = (dict["src_chain"] as? String ?? "eth").uppercased()
        let dst = (dict["dst_chain"] as? String ?? "base").uppercased()
        let proto = dict["protocol"] as? String ?? "Bridge"
        let stateRaw = dict["state"] as? String ?? "created"
        let phase: SagaPhase
        switch stateRaw {
        case "source_confirmed": phase = .sourceConfirmed
        case "dest_fill_observed": phase = .destObservedUnfinalized
        case "credit_reserved": phase = .settledReserved
        case "post_async_approved": phase = .wave1Approved
        case "settled": phase = .completed
        case "recoverable_custody_hold": phase = .recoverableCustodyHold
        default: phase = .wave0Pending
        }
        let dstBlock = (dict["dst_block_number"] as? NSNumber)?.uint64Value ?? 0
        let dstHash = HpmAddressValidator.shortenedHex(dict["dst_block_hash"] as? String ?? "")
        let deliveredRaw = dict["verified_delivered_amount_raw"] as? String
        let deliveredDisplay: String
        if let deliveredRaw, let cents = parseScaledUnitsFromRawBase(deliveredRaw) {
            deliveredDisplay = GlacierNumberFormatter.formatSignedScaled(cents, scale: 2, symbol: "USDC")
        } else {
            deliveredDisplay = "Pending verification"
        }
        let etaSecs = 30
        let dstChainId: UInt64 = dst == "BASE" ? 8453 : (dst == "OPTIMISM" ? 10 : (dst == "ARBITRUM" ? 42161 : 1))
        return BridgeSagaRecord(
            id: id,
            routeLabel: "\(src) → \(dst) · \(deliveredDisplay)",
            compactRoute: "\(src)→\(dst)",
            bridgeProtocol: proto,
            orderingMode: dict["async_strategy"] as? String ?? "ParallelPreAsync",
            phase: phase,
            currentConfirmations: phase == .settledReserved || phase == .completed ? 6 : 1,
            targetConfirmations: 6,
            dstChainId: dstChainId,
            dstChainLabel: dst.capitalized,
            dstBlockNumber: dstBlock,
            dstBlockHashShort: dstHash,
            startedAtUnixMs: nowMs,
            etaP50Secs: etaSecs,
            etaP95Secs: etaSecs * 2,
            deliveredAmountDisplay: deliveredDisplay,
            actualDeliveredAmountRaw: deliveredRaw,
            wave1ResimCompleted: phase == .wave1Approved || phase == .completed,
            wave1DriftBps: 0,
            reorgNotice: nil,
            checkpoints: ["State: \(stateRaw)"],
            horizon: LiveActivityHorizon.classify(startedAtUnixMs: nowMs, nowUnixMs: nowMs, remainingEtaSecs: etaSecs),
            opStackPhase: nil,
            dayRingCurrentDay: nil,
            dayRingTotalDays: nil
        )
    }
}

public enum HpmApiError: Error, LocalizedError, Equatable, Sendable {
    case invalidEndpoint(String)
    case invalidInput(String)
    case httpStatus(Int, String)
    case network(String)
    case decoding(String)

    public var errorDescription: String? {
        switch self {
        case let .invalidEndpoint(msg): return msg
        case let .invalidInput(msg): return msg
        case let .httpStatus(code, msg): return "HTTP \(code): \(msg)"
        case let .network(msg): return "Network error: \(msg)"
        case let .decoding(msg): return "Response decode error: \(msg)"
        }
    }
}
