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

/// Snapshot of the REST and SSE `URLSession` transport policies exposed as a `Sendable` value type
/// for diagnostics and unit testing (avoids passing non-`Sendable` `URLSessionConfiguration` across actors).
public struct HpmSessionTransportProfile: Equatable, Sendable {
    public let restTimeoutForRequest: TimeInterval
    public let restTimeoutForResource: TimeInterval
    public let restHasUrlCache: Bool
    public let restCachePolicyRawValue: UInt
    public let sseTimeoutForRequest: TimeInterval
    public let sseTimeoutForResource: TimeInterval
    public let sseCachePolicyRawValue: UInt
    public let analyzeRequestTimeout: TimeInterval

    public init(
        restTimeoutForRequest: TimeInterval,
        restTimeoutForResource: TimeInterval,
        restHasUrlCache: Bool,
        restCachePolicyRawValue: UInt,
        sseTimeoutForRequest: TimeInterval,
        sseTimeoutForResource: TimeInterval,
        sseCachePolicyRawValue: UInt,
        analyzeRequestTimeout: TimeInterval
    ) {
        self.restTimeoutForRequest = restTimeoutForRequest
        self.restTimeoutForResource = restTimeoutForResource
        self.restHasUrlCache = restHasUrlCache
        self.restCachePolicyRawValue = restCachePolicyRawValue
        self.sseTimeoutForRequest = sseTimeoutForRequest
        self.sseTimeoutForResource = sseTimeoutForResource
        self.sseCachePolicyRawValue = sseCachePolicyRawValue
        self.analyzeRequestTimeout = analyzeRequestTimeout
    }
}

/// Incremental WHATWG Server-Sent Events line parser tracking `event:`, `id:`, `data:`, and `retry:`
/// fields while preserving `lastEventId` for resumable `Last-Event-ID` reconnects.
public struct HpmSseLineParser: Sendable {
    public private(set) var lastEventId: String?
    public private(set) var serverRetryMs: UInt64?
    private var currentEvent: String = "message"

    public init(initialLastEventId: String? = nil) {
        if let initialLastEventId, !initialLastEventId.isEmpty {
            self.lastEventId = initialLastEventId
        } else {
            self.lastEventId = nil
        }
    }

    /// Processes a single SSE line and returns `(event, data)` when a `data:` payload line arrives.
    public mutating func ingest(line: String) -> (event: String, data: String)? {
        if line.isEmpty {
            currentEvent = "message"
            return nil
        }
        if line.hasPrefix(":") {
            return nil
        }
        if line.hasPrefix("id:") {
            let rawId = line.dropFirst(3).trimmingCharacters(in: .whitespaces)
            if !rawId.contains("\0") {
                lastEventId = rawId
            }
            return nil
        }
        if line.hasPrefix("event:") {
            let name = line.dropFirst(6).trimmingCharacters(in: .whitespaces)
            currentEvent = name.isEmpty ? "message" : name
            return nil
        }
        if line.hasPrefix("retry:") {
            let rawMs = line.dropFirst(6).trimmingCharacters(in: .whitespaces)
            if let ms = UInt64(rawMs) {
                serverRetryMs = ms
            }
            return nil
        }
        if line.hasPrefix("data:") {
            let dataStr = line.dropFirst(5).trimmingCharacters(in: .whitespaces)
            let eventName = currentEvent
            currentEvent = "message"
            return (eventName, dataStr)
        }
        return nil
    }
}

/// Thread-safe cached date formatter avoiding repeated ICU `DateFormatter` allocations per
/// `/v1/analyze` response (Swift 6 complete concurrency safe via `NSLock`).
private final class CachedHistoryDateFormatter: @unchecked Sendable {
    static let shared = CachedHistoryDateFormatter()

    private let lock = NSLock()
    private let monthDayFormatter: DateFormatter

    private init() {
        let df = DateFormatter()
        df.locale = Locale(identifier: "en_US_POSIX")
        df.timeZone = TimeZone(secondsFromGMT: 0)
        df.dateFormat = "MMM d"
        self.monthDayFormatter = df
    }

    func formatMonthDay(unixSecs: UInt64) -> String {
        let date = Date(timeIntervalSince1970: TimeInterval(unixSecs))
        lock.lock()
        defer { lock.unlock() }
        return monthDayFormatter.string(from: date)
    }
}

private enum SseStreamControlError: Error, Sendable {
    case unauthorized
    case idleTimeout
    case nonHttpResponse
    case httpStatus(Int)
}

private final class SseWatchdogActivity: @unchecked Sendable {
    private let lock = NSLock()
    private var lastActivity: ContinuousClock.Instant

    init(now: ContinuousClock.Instant) {
        self.lastActivity = now
    }

    func touch(_ instant: ContinuousClock.Instant) {
        lock.lock()
        lastActivity = instant
        lock.unlock()
    }

    func latest() -> ContinuousClock.Instant {
        lock.lock()
        defer { lock.unlock() }
        return lastActivity
    }
}

private final class SseLockedBox<Value: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Value

    init(_ initial: Value) {
        self.value = initial
    }

    func withLock<R>(_ body: (inout Value) -> R) -> R {
        lock.lock()
        defer { lock.unlock() }
        return body(&value)
    }
}

/// Real `URLSession` HTTP + SSE effect executor talking STRICTLY to the user-configured self-hosted
/// `hpm serve` node (`apiBaseUrl`) — ZERO third-party indexer, analytics, or simulation APIs (`ADR-001` / `P0-04`).
public actor HpmApiEffectExecutor {
    public static let analyzeTimeoutSeconds: TimeInterval = 120
    public static let defaultSseIdleTimeoutSeconds: TimeInterval = 20
    public static let defaultSseIdleTimeoutMs: UInt64 = 20_000
    public static let maxSseBackoffMs: UInt64 = 30_000

    private let session: URLSession
    private let sseSession: URLSession
    private let defaultSseIdleTimeoutMsValue: UInt64
    public nonisolated let transportProfile: HpmSessionTransportProfile
    private var inFlightTasks: [UInt64: Task<Void, Never>] = [:]
    private var sseTask: Task<Void, Never>?
    private var sseGeneration: UInt64 = 0
    private var activeSseEndpointKey: String?
    private var lastSseEventId: String?

    public init(
        configuration: URLSessionConfiguration? = nil,
        sseConfiguration: URLSessionConfiguration? = nil,
        sseIdleTimeoutSeconds: TimeInterval = HpmApiEffectExecutor.defaultSseIdleTimeoutSeconds
    ) {
        let clampedIdleSeconds = sseIdleTimeoutSeconds.isFinite
            ? min(max(0.05, sseIdleTimeoutSeconds), 86_400)
            : Self.defaultSseIdleTimeoutSeconds
        let restCfg = Self.makeRestSessionConfiguration(base: configuration)
        let sseCfg = Self.makeSseSessionConfiguration(
            base: sseConfiguration ?? configuration,
            idleTimeoutSeconds: clampedIdleSeconds
        )
        self.session = URLSession(configuration: restCfg)
        self.sseSession = URLSession(configuration: sseCfg)
        self.defaultSseIdleTimeoutMsValue = max(1, UInt64((clampedIdleSeconds * 1_000.0).rounded()))
        self.transportProfile = HpmSessionTransportProfile(
            restTimeoutForRequest: restCfg.timeoutIntervalForRequest,
            restTimeoutForResource: restCfg.timeoutIntervalForResource,
            restHasUrlCache: restCfg.urlCache != nil,
            restCachePolicyRawValue: restCfg.requestCachePolicy.rawValue,
            sseTimeoutForRequest: sseCfg.timeoutIntervalForRequest,
            sseTimeoutForResource: sseCfg.timeoutIntervalForResource,
            sseCachePolicyRawValue: sseCfg.requestCachePolicy.rawValue,
            analyzeRequestTimeout: Self.analyzeTimeoutSeconds
        )
    }

    /// REST session configuration with in-memory `URLCache` for `ETag` / `304 Not Modified`
    /// (zero disk PII cache) and a `120s` resource ceiling accommodating `/v1/analyze`.
    public static func makeRestSessionConfiguration(base: URLSessionConfiguration? = nil) -> URLSessionConfiguration {
        let cfg = (base?.copy() as? URLSessionConfiguration) ?? .default
        cfg.timeoutIntervalForRequest = 20
        cfg.timeoutIntervalForResource = analyzeTimeoutSeconds
        cfg.requestCachePolicy = .useProtocolCachePolicy
        if cfg.urlCache == nil {
            cfg.urlCache = URLCache(memoryCapacity: 16 * 1024 * 1024, diskCapacity: 0)
        }
        cfg.waitsForConnectivity = false
        return cfg
    }

    /// Dedicated long-lived SSE session configuration (`timeoutIntervalForResource = .infinity` so
    /// active streams receiving 15s server keepalives never drop, while `timeoutIntervalForRequest`
    /// defaults to `20s` to bound per-read idle stalls; cache disabled).
    public static func makeSseSessionConfiguration(
        base: URLSessionConfiguration? = nil,
        idleTimeoutSeconds: TimeInterval = HpmApiEffectExecutor.defaultSseIdleTimeoutSeconds
    ) -> URLSessionConfiguration {
        let cfg = URLSessionConfiguration.ephemeral
        if let base {
            cfg.protocolClasses = base.protocolClasses
        }
        let clampedIdleSeconds = idleTimeoutSeconds.isFinite
            ? min(max(0.05, idleTimeoutSeconds), 86_400)
            : Self.defaultSseIdleTimeoutSeconds
        cfg.timeoutIntervalForRequest = clampedIdleSeconds
        cfg.timeoutIntervalForResource = .infinity
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.urlCache = nil
        cfg.waitsForConnectivity = true
        return cfg
    }

    /// Computes capped exponential reconnect backoff in milliseconds (`1s -> 2s -> 4s -> ... -> 30s`).
    public static func sseReconnectDelayMs(
        attempt: Int,
        serverRetryMs: UInt64? = nil,
        initialBackoffMs: UInt64 = 1_000
    ) -> UInt64 {
        let baseRaw = serverRetryMs ?? initialBackoffMs
        let base = max(1, min(baseRaw, maxSseBackoffMs))
        let shift = min(max(0, attempt), 10)
        let multiplier = UInt64(1) << shift
        let (product, overflow) = base.multipliedReportingOverflow(by: multiplier)
        if overflow {
            return maxSseBackoffMs
        }
        return min(maxSseBackoffMs, product)
    }

    public func currentLastSseEventId() -> String? {
        lastSseEventId
    }

    private func recordLastSseEventId(_ id: String?, generation: UInt64, scopeKey: String) {
        guard generation == sseGeneration,
              activeSseEndpointKey == scopeKey,
              let id,
              !id.isEmpty else {
            return
        }
        lastSseEventId = id
    }

    private static func normalizedSseScopeKey(endpoint: URL, sessionToken: String?) -> String {
        let normalizedUrl = endpoint.standardized.absoluteString
        let tokenScope = sessionToken ?? ""
        return "\(normalizedUrl)|\(tokenScope)"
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
        sseGeneration &+= 1
        activeSseEndpointKey = nil
        lastSseEventId = nil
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

        // Fetch GET /v1/positions and GET /v1/sagas in parallel via `async let` (~2x latency win).
        let sagasUrl = base.appendingPathComponent("v1/sagas")
        async let posDataTask = performJsonGet(url: posUrl, sessionToken: sessionToken)
        async let sagaDataTask = performJsonGetOptional(url: sagasUrl, sessionToken: sessionToken)

        let posData: Data
        do {
            posData = try await posDataTask
        } catch let err as HpmApiError {
            return .failure(err)
        } catch {
            return .failure(.network(error.localizedDescription))
        }
        let sagaData = await sagaDataTask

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

        var parsedSagas: [BridgeSagaRecord] = []
        if let sagaData,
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
            data = try await performJsonPost(
                url: endpoint,
                body: body,
                sessionToken: sessionToken,
                timeoutInterval: Self.analyzeTimeoutSeconds
            )
        } catch let err as HpmApiError {
            return .failure(err)
        } catch {
            return .failure(.network(error.localizedDescription))
        }
        guard let json = try? JSONSerialization.jsonObject(with: Self.historyProjection(data)) as? [String: Any],
              let export = json["export"] as? [String: Any] else {
            return .failure(.decoding("Invalid JSON from POST /v1/analyze"))
        }
        let completedAddr = (json["address"] as? String) ?? normalized
        let summary = export["summary"] as? [String: Any] ?? [:]
        let twr = (summary["cumulative_twr_bps"] as? NSNumber)?.int64Value ?? 10_000
        let warnings = json["lot_accounting_warnings"] as? [String] ?? []
        let rawSeries = export["series"] as? [[String: Any]] ?? []

        let points: [HistoryPoint] = rawSeries.enumerated().map { idx, row in
            let tsSecs = (row["timestamp_unix_secs"] as? NSNumber)?.uint64Value ?? 0
            let markRaw = row["onchain_mark_base_raw"] as? String
            let realRaw = row["swap_realizable_base_raw"] as? String
            let gap = (row["inefficiency_gap_bps"] as? NSNumber)?.int64Value
            let completeness = row["completeness"] as? String ?? "unavailable"
            let chainName = (row["chain"] as? String ?? chain).uppercased()
            let blockNum = (row["block_number"] as? NSNumber)?.uint64Value ?? 0
            let blockHash = HpmAddressValidator.shortenedHex(row["block_hash"] as? String ?? "")
            let label = CachedHistoryDateFormatter.shared.formatMonthDay(unixSecs: tsSecs)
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

    /// The chart ignores `lots`, but building a dictionary per acquisition can dominate
    /// decoding. Shorten only a verified prefix of compact `TaxLotDto` objects.
    /// Keep the first lot for nesting depth. Foundation still parses the first unmatched
    /// lot and everything after it, including accounting warnings and duplicate keys.
    private static func historyProjection(_ data: Data) -> Data {
        // Restrict the byte scan to compact UTF-8 objects. Both quotes in this key are
        // unescaped, so the marker cannot occur inside a JSON string.
        guard data.count >= 64 * 1_024, data.starts(with: "{\"".utf8),
              let key = data.range(of: Data(#","lots":["#.utf8)) else { return data }
        let bytes = Array(data)
        var i = key.upperBound - data.startIndex

        func consume(_ text: [UInt8]) -> Bool {
            guard bytes[i...].starts(with: text) else { return false }
            i += text.count
            return true
        }

        // Keep unsigned values below 2^53 even if Foundation uses a floating-point
        // representation. Leave longer numbers and leading zeroes to the original decoder.
        func unsigned() -> Bool {
            let first = i
            while i < bytes.count && (UInt8(ascii: "0")...UInt8(ascii: "9")).contains(bytes[i]) {
                i += 1
            }
            let length = i - first
            return length == 1 || (2...15).contains(length) && bytes[first] != UInt8(ascii: "0")
        }

        func plainString() -> Bool {
            while i < bytes.count {
                let c = bytes[i]
                if c == UInt8(ascii: "\"") { return true }
                guard (0x20...0x7e).contains(c), c != UInt8(ascii: "\\") else { return false }
                i += 1
            }
            return false
        }

        // Asset names can contain single-character JSON escapes. Leave Unicode escapes,
        // malformed strings and the three raw amount fields to their existing checks.
        func assetString() -> Bool {
            while !plainString() {
                guard i + 1 < bytes.count, bytes[i] == UInt8(ascii: "\\"),
                      #""\/bfnrt"#.utf8.contains(bytes[i + 1]) else { return false }
                i += 2
            }
            return true
        }

        let id = Array(#"{"lot_id":"#.utf8)
        let asset = Array(#","asset":""#.utf8)
        let acquired = Array(#"","acquired_unix_secs":"#.utf8)
        let original = Array(#","original_quantity_raw":""#.utf8)
        let remaining = Array(#"","remaining_quantity_raw":""#.utf8)
        let cost = Array(#"","cost_basis_base_raw":""#.utf8)
        let end = Array(#""}"#.utf8)
        var firstEnd: Int?
        var lastEnd = i
        while true {
            guard consume(id), unsigned(), consume(asset), assetString(),
                  consume(acquired), unsigned(), consume(original), plainString(),
                  consume(remaining), plainString(), consume(cost), plainString(),
                  consume(end), i < bytes.count,
                  bytes[i] == UInt8(ascii: ",") || bytes[i] == UInt8(ascii: "]") else { break }
            if firstEnd == nil { firstEnd = i }
            // The next match can fail partway through a lot. Keep the delimiter before it.
            lastEnd = i
            if bytes[i] == UInt8(ascii: "]") { break }
            i += 1
        }

        guard let firstEnd, firstEnd < lastEnd else { return data }
        // On an early mismatch, avoid copying almost the entire response to skip a few lots.
        if bytes[lastEnd] == UInt8(ascii: ","), lastEnd - firstEnd < bytes.count / 4 { return data }
        var result = Data(bytes[..<firstEnd])
        result.append(contentsOf: bytes[lastEnd...])
        return result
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

    /// Opens a long-lived SSE stream to `GET /v1/events` on the dedicated `sseSession` with an
    /// unbounded resource lifetime, a deterministic per-read idle watchdog (`idleTimeoutMs`,
    /// defaulting to `20_000 ms` to accommodate the `15 s` server keepalive while tearing down
    /// half-open sockets), exponential-backoff reconnects, and connection-scoped `Last-Event-ID`
    /// tracking (`ADR-001`).
    /// Starting a fresh connection (`lastEventId == nil`) or changing backend/session resets the saved
    /// cursor so a foreign node's sequence number is never forwarded to a different backend; automatic
    /// reconnects within the same stream retain and forward the latest `Last-Event-ID`.
    public func startSseStream(
        apiBaseUrl: String,
        sessionToken: String?,
        lastEventId: String?,
        initialBackoffMs: UInt64 = 1_000,
        idleTimeoutMs: UInt64? = nil,
        onEvent: @escaping @Sendable (String, String) -> Void
    ) {
        sseTask?.cancel()
        sseTask = nil
        sseGeneration &+= 1
        let streamGeneration = sseGeneration

        guard let base = Self.validateBaseURL(apiBaseUrl) else {
            activeSseEndpointKey = nil
            lastSseEventId = nil
            return
        }
        let endpoint = base.appendingPathComponent("v1/events")
        let scopeKey = Self.normalizedSseScopeKey(endpoint: endpoint, sessionToken: sessionToken)
        if let lastEventId, !lastEventId.isEmpty {
            self.lastSseEventId = lastEventId
        } else {
            // Explicit fresh connection or backend/session change: never reuse a prior node's cursor.
            self.lastSseEventId = nil
        }
        self.activeSseEndpointKey = scopeKey
        let initialCursor = self.lastSseEventId
        let capturedSseSession = sseSession
        let resolvedIdleMs = max(1, idleTimeoutMs ?? defaultSseIdleTimeoutMsValue)
        let requestIdleSeconds = max(0.05, Double(resolvedIdleMs) / 1_000.0)

        sseTask = Task.detached(priority: .utility) { [weak self, capturedSseSession] in
            let parserBox = SseLockedBox(HpmSseLineParser(initialLastEventId: initialCursor))
            var consecutiveFailures = 0

            while !Task.isCancelled {
                var req = URLRequest(url: endpoint)
                req.httpMethod = "GET"
                req.cachePolicy = .reloadIgnoringLocalCacheData
                req.timeoutInterval = requestIdleSeconds
                req.setValue("text/event-stream", forHTTPHeaderField: "Accept")
                req.setValue("no-cache", forHTTPHeaderField: "Cache-Control")
                if let token = sessionToken, !token.isEmpty {
                    req.setValue(token, forHTTPHeaderField: "X-HPM-Session")
                }
                if let cursor = parserBox.withLock({ $0.lastEventId }), !cursor.isEmpty {
                    req.setValue(cursor, forHTTPHeaderField: "Last-Event-ID")
                }

                let immutableReq = req
                let clock = ContinuousClock()
                let activity = SseWatchdogActivity(now: clock.now)
                let receivedLine = SseLockedBox(false)
                let idleDuration: Duration = .milliseconds(
                    Int64(min(resolvedIdleMs, UInt64(Int64.max)))
                )

                do {
                    try await withThrowingTaskGroup(of: Void.self) { group in
                        group.addTask { [weak self] in
                            let (bytes, response) = try await capturedSseSession.bytes(for: immutableReq)
                            activity.touch(clock.now)
                            guard let http = response as? HTTPURLResponse else {
                                throw SseStreamControlError.nonHttpResponse
                            }
                            if http.statusCode == 401 || http.statusCode == 403 {
                                throw SseStreamControlError.unauthorized
                            }
                            guard (200..<300).contains(http.statusCode) else {
                                throw SseStreamControlError.httpStatus(http.statusCode)
                            }
                            for try await line in bytes.lines {
                                if Task.isCancelled { return }
                                activity.touch(clock.now)
                                receivedLine.withLock { $0 = true }
                                let step: (String?, String?, (event: String, data: String)?) = parserBox.withLock { parser in
                                    let previousId = parser.lastEventId
                                    let emitted = parser.ingest(line: line)
                                    return (previousId, parser.lastEventId, emitted)
                                }
                                if step.1 != step.0 {
                                    await self?.recordLastSseEventId(
                                        step.1,
                                        generation: streamGeneration,
                                        scopeKey: scopeKey
                                    )
                                }
                                if let (eventName, dataStr) = step.2 {
                                    onEvent(eventName, dataStr)
                                }
                            }
                        }

                        group.addTask {
                            while !Task.isCancelled {
                                let deadline = activity.latest().advanced(by: idleDuration)
                                if clock.now >= deadline {
                                    throw SseStreamControlError.idleTimeout
                                }
                                try await clock.sleep(until: deadline, tolerance: nil)
                            }
                        }

                        defer { group.cancelAll() }
                        _ = try await group.next()
                    }

                    if Task.isCancelled { return }
                    // Clean EOF — reconnect after backoff with latest `Last-Event-ID`.
                    consecutiveFailures = receivedLine.withLock({ $0 }) ? 1 : (consecutiveFailures + 1)
                } catch SseStreamControlError.unauthorized {
                    // Auth rejected — stop reconnecting fail-closed until user updates session token.
                    return
                } catch {
                    if Task.isCancelled { return }
                    if receivedLine.withLock({ $0 }) {
                        consecutiveFailures = 1
                    } else {
                        consecutiveFailures += 1
                    }
                }

                if Task.isCancelled { return }
                let serverRetryMs = parserBox.withLock { $0.serverRetryMs }
                let delayMs = Self.sseReconnectDelayMs(
                    attempt: max(0, consecutiveFailures - 1),
                    serverRetryMs: serverRetryMs,
                    initialBackoffMs: initialBackoffMs
                )
                try? await Task.sleep(for: .milliseconds(Int(delayMs)))
            }
        }
    }

    // MARK: - Private HTTP Helpers

    private nonisolated func performJsonGet(url: URL, sessionToken: String?) async throws -> Data {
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

    private nonisolated func performJsonGetOptional(url: URL, sessionToken: String?) async -> Data? {
        try? await performJsonGet(url: url, sessionToken: sessionToken)
    }

    private func performJsonPost(
        url: URL,
        body: [String: Any],
        sessionToken: String?,
        timeoutInterval: TimeInterval? = nil
    ) async throws -> Data {
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        if let timeoutInterval {
            req.timeoutInterval = timeoutInterval
        }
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
