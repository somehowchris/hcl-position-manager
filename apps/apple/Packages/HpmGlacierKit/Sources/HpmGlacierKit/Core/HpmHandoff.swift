import Foundation

/// All 6 canonical Apple Ecosystem Continuity `NSUserActivity` identifiers (SPEC-17 §4.1).
/// Every payload carries strictly opaque short IDs / digest tails — ZERO secrets, ZERO keys,
/// ZERO raw 40-hex wallet addresses, ZERO USD balances, ZERO raw HCL over BLE Handoff (`NAT-008`).
public enum HpmActivityType: String, CaseIterable, Sendable {
    case reviewPlan = "org.hpm.glacier.activity.review-plan"
    case signHandoff = "org.hpm.glacier.activity.sign-handoff"
    case triageSentinel = "org.hpm.glacier.activity.triage-sentinel"
    case trackSaga = "org.hpm.glacier.activity.track-saga"
    case inspectStrata = "org.hpm.glacier.activity.inspect-strata"
    case editScore = "org.hpm.glacier.activity.edit-score"
}

/// Typed zero-PII Handoff payload serialized into `NSUserActivity.userInfo`.
public enum HpmHandoffPayload: Equatable, Sendable {
    case reviewPlan(planId: String, executionId: String, approvalDigestTail: String, blockPinHash: String, soloOrJoint: String)
    case signHandoff(intentId: String, runId: String, executionId: String, approvalDigestTail: String, preferredWallet: String)
    case triageSentinel(sentinelEventId: String, chainId: UInt64, blockHash: String, policyId: String)
    case trackSaga(sagaId: String, runId: String, focusedWave: Int)
    case inspectStrata(positionId: String, chainId: UInt64, blockPinHash: String)
    case editScore(workspaceId: String, fileRelPath: String, line: Int, col: Int, draftBlake3: String)

    public var activityType: HpmActivityType {
        switch self {
        case .reviewPlan: return .reviewPlan
        case .signHandoff: return .signHandoff
        case .triageSentinel: return .triageSentinel
        case .trackSaga: return .trackSaga
        case .inspectStrata: return .inspectStrata
        case .editScore: return .editScore
        }
    }

    /// Strict zero-PII generic activity title (never exposes file paths, strategy names, or balances over BLE, `P1-15`).
    public var title: String {
        switch self {
        case let .reviewPlan(_, _, tail, _, _):
            return tail.isEmpty ? "Glacier Review" : "Glacier Review · \(tail)"
        case let .signHandoff(_, _, _, tail, _):
            return tail.isEmpty ? "Glacier Signing" : "Glacier Signing · \(tail)"
        case .triageSentinel:
            return "Glacier Sentinel Triage"
        case let .trackSaga(sagaId, _, _):
            return "Glacier Bridge Saga #\(sagaId)"
        case .inspectStrata:
            return "Glacier Position Strata"
        case let .editScore(_, _, line, _, _):
            return "Glacier Score · L\(max(1, line))"
        }
    }

    /// Produces a strictly zero-PII string dictionary verified free of 40-hex EVM addresses & secret fields.
    public func toSanitizedUserInfo() -> [String: String] {
        let raw: [String: String]
        switch self {
        case let .reviewPlan(planId, executionId, tail, blockPinHash, mode):
            raw = [
                "plan_id": Self.sanitizeToken(planId),
                "execution_id": Self.sanitizeToken(executionId),
                "approval_digest_tail": String(Self.sanitizeHex(tail).suffix(6)),
                "block_pin_hash": String(Self.sanitizeHex(blockPinHash).prefix(16)),
                "solo_or_joint": mode == "joint" ? "joint" : "solo",
            ]
        case let .signHandoff(intentId, runId, executionId, tail, wallet):
            raw = [
                "intent_id": Self.sanitizeToken(intentId),
                "run_id": Self.sanitizeToken(runId),
                "execution_id": Self.sanitizeToken(executionId),
                "approval_digest_tail": String(Self.sanitizeHex(tail).suffix(6)),
                "preferred_wallet": Self.sanitizeToken(String(wallet.prefix(32))),
            ]
        case let .triageSentinel(eventId, chainId, blockHash, policyId):
            raw = [
                "sentinel_event_id": Self.sanitizeToken(eventId),
                "chain_id": String(chainId),
                "block_hash": String(Self.sanitizeHex(blockHash).prefix(16)),
                "policy_id": Self.sanitizeToken(policyId),
            ]
        case let .trackSaga(sagaId, runId, wave):
            raw = [
                "saga_id": Self.sanitizeToken(sagaId),
                "run_id": Self.sanitizeToken(runId),
                "focused_wave": String(max(0, min(wave, 8))),
            ]
        case let .inspectStrata(posId, chainId, blockPinHash):
            raw = [
                "position_id": Self.sanitizeToken(posId),
                "chain_id": String(chainId),
                "block_pin_hash": String(Self.sanitizeHex(blockPinHash).prefix(16)),
            ]
        case let .editScore(workspaceId, path, line, col, blake3):
            // Use opaque sanitized relative handle (never full filesystem paths or secrets).
            let safeBase = URL(fileURLWithPath: path).lastPathComponent
            raw = [
                "workspace_id": Self.sanitizeToken(workspaceId),
                "file_rel_path": Self.sanitizeToken(String(safeBase.prefix(64))),
                "line": String(max(1, line)),
                "col": String(max(1, col)),
                "draft_blake3": String(Self.sanitizeHex(blake3).prefix(16)),
            ]
        }
        return raw
    }

    public func makeUserActivity() -> NSUserActivity {
        let activity = NSUserActivity(activityType: activityType.rawValue)
        activity.title = title
        activity.isEligibleForSearch = false
        let info = toSanitizedUserInfo()
        // Fail closed on PII check before publishing over BLE Handoff (`P1-15`).
        if Self.containsForbiddenPii(info) {
            activity.isEligibleForHandoff = false
            activity.userInfo = [:]
            activity.requiredUserInfoKeys = []
            return activity
        }
        activity.isEligibleForHandoff = true
        activity.userInfo = info
        activity.requiredUserInfoKeys = Set(info.keys)
        return activity
    }

    public static func decode(from activity: NSUserActivity) -> HpmHandoffPayload? {
        guard let kind = HpmActivityType(rawValue: activity.activityType),
              let info = activity.userInfo as? [String: Any] else {
            return nil
        }
        var stringInfo: [String: String] = [:]
        for (k, v) in info {
            if let s = v as? String {
                stringInfo[k] = s
            }
        }
        if containsForbiddenPii(stringInfo) {
            return nil
        }
        func str(_ key: String) -> String? {
            stringInfo[key]
        }
        switch kind {
        case .reviewPlan:
            guard let plan = str("plan_id"),
                  let exec = str("execution_id"),
                  let tail = str("approval_digest_tail"),
                  let pin = str("block_pin_hash") else { return nil }
            return .reviewPlan(
                planId: sanitizeToken(plan),
                executionId: sanitizeToken(exec),
                approvalDigestTail: String(sanitizeHex(tail).suffix(6)),
                blockPinHash: String(sanitizeHex(pin).prefix(16)),
                soloOrJoint: str("solo_or_joint") == "joint" ? "joint" : "solo"
            )
        case .signHandoff:
            guard let intent = str("intent_id"),
                  let run = str("run_id"),
                  let exec = str("execution_id"),
                  let tail = str("approval_digest_tail") else { return nil }
            return .signHandoff(
                intentId: sanitizeToken(intent),
                runId: sanitizeToken(run),
                executionId: sanitizeToken(exec),
                approvalDigestTail: String(sanitizeHex(tail).suffix(6)),
                preferredWallet: String((str("preferred_wallet") ?? "Safe{Mobile}").prefix(32))
            )
        case .triageSentinel:
            guard let evt = str("sentinel_event_id"),
                  let chainStr = str("chain_id"), let chainId = UInt64(chainStr),
                  let hash = str("block_hash"),
                  let policy = str("policy_id") else { return nil }
            return .triageSentinel(
                sentinelEventId: sanitizeToken(evt),
                chainId: chainId,
                blockHash: String(sanitizeHex(hash).prefix(16)),
                policyId: sanitizeToken(policy)
            )
        case .trackSaga:
            guard let saga = str("saga_id"), let run = str("run_id") else { return nil }
            let wave = Int(str("focused_wave") ?? "0") ?? 0
            return .trackSaga(sagaId: sanitizeToken(saga), runId: sanitizeToken(run), focusedWave: max(0, wave))
        case .inspectStrata:
            guard let pos = str("position_id"),
                  let chainStr = str("chain_id"), let chainId = UInt64(chainStr),
                  let pin = str("block_pin_hash") else { return nil }
            return .inspectStrata(
                positionId: sanitizeToken(pos),
                chainId: chainId,
                blockPinHash: String(sanitizeHex(pin).prefix(16))
            )
        case .editScore:
            guard let ws = str("workspace_id"),
                  let path = str("file_rel_path"),
                  let blake3 = str("draft_blake3") else { return nil }
            let line = Int(str("line") ?? "1") ?? 1
            let col = Int(str("col") ?? "1") ?? 1
            return .editScore(
                workspaceId: sanitizeToken(ws),
                fileRelPath: String(path.prefix(128)),
                line: max(1, line),
                col: max(1, col),
                draftBlake3: String(sanitizeHex(blake3).prefix(16))
            )
        }
    }

    /// Checks that a serialized dictionary contains ZERO 40-hex EVM addresses or forbidden secret keys (NAT-008).
    public static func containsForbiddenPii(_ userInfo: [String: String]) -> Bool {
        let bannedKeys = ["private_key", "mnemonic", "seed", "keystore", "password", "secret", "balance", "usd"]
        for (k, v) in userInfo {
            let lk = k.lowercased()
            if bannedKeys.contains(where: { lk.contains($0) }) { return true }
            if v.range(of: "0x[0-9a-fA-F]{40}", options: .regularExpression) != nil { return true }
            if v.contains("$") { return true }
        }
        return false
    }

    private static func sanitizeToken(_ raw: String) -> String {
        let allowed = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "_-.:"))
        let cleaned = raw.unicodeScalars.filter { allowed.contains($0) }.map(Character.init)
        return String(cleaned.prefix(64))
    }

    private static func sanitizeHex(_ raw: String) -> String {
        let stripped = raw.replacingOccurrences(of: "0x", with: "")
        let hexChars = CharacterSet(charactersIn: "0123456789abcdefABCDEF")
        let cleaned = stripped.unicodeScalars.filter { hexChars.contains($0) }.map(Character.init)
        return String(cleaned).lowercased()
    }
}

/// Allowlisted `hpm://` and self-hosted Universal Link route decoder.
/// Deep links land strictly on read/verify surfaces — NEVER execute side effects on open (`INV-NAT-05`).
/// Duplicate query parameters are rejected fail-closed (`P1-14`) so malformed URLs can NEVER crash `Dictionary(uniqueKeysWithValues:)`.
public enum HpmDeepLink: Equatable, Sendable {
    case review(planId: String?)
    case sagas(sagaId: String?)
    case sentinel(eventId: String?)
    case strata(positionId: String?)
    case fleet
    case score(line: Int?)
    case signReturn(intentId: String, txHash: String?, rejectedCode: Int?)
    case hpmLinkPair(payload: String)

    public static func parse(_ url: URL, allowedUniversalLinkHost: String? = nil) -> HpmDeepLink? {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            return nil
        }
        let routeHost: String
        let pathSegments: [String]

        let scheme = url.scheme?.lowercased() ?? ""
        if scheme == "hpm" {
            routeHost = (components.host ?? "").lowercased()
            pathSegments = url.pathComponents.filter { $0 != "/" }
        } else if scheme == "https" {
            // Verify self-hosted origin when an allowed host is configured (`P1-14`).
            if let allowedHost = allowedUniversalLinkHost?.trimmingCharacters(in: .whitespacesAndNewlines),
               !allowedHost.isEmpty {
                guard let urlHost = components.host?.lowercased(),
                      urlHost == allowedHost.lowercased() else {
                    return nil
                }
            }
            let parts = url.pathComponents.filter { $0 != "/" }
            guard parts.count >= 4, parts[0] == "hpm", parts[1] == "v1", parts[2] == "open" else {
                return nil
            }
            routeHost = parts[3].lowercased()
            pathSegments = Array(parts.dropFirst(4))
        } else {
            return nil
        }

        // Reject duplicate query keys fail-closed (`P1-14`, prevents crash on duplicate params!).
        var query: [String: String] = [:]
        for item in components.queryItems ?? [] {
            guard let val = item.value else { continue }
            if query[item.name] != nil {
                return nil
            }
            query[item.name] = val
        }

        switch routeHost {
        case "review":
            return .review(planId: pathSegments.first ?? query["plan"])
        case "sagas":
            return .sagas(sagaId: pathSegments.first ?? query["id"])
        case "sentinel":
            return .sentinel(eventId: pathSegments.first ?? query["event"])
        case "strata":
            return .strata(positionId: pathSegments.first ?? query["position"])
        case "fleet":
            return .fleet
        case "score":
            let line = query["line"].flatMap(Int.init)
            return .score(line: line)
        case "sign-return":
            guard let intent = query["intent"], !intent.isEmpty else { return nil }
            let tx: String?
            if let rawTx = query["tx"], !rawTx.isEmpty {
                // Only accept valid 0x-prefixed hex tx hash candidates.
                let hex = rawTx.hasPrefix("0x") ? String(rawTx.dropFirst(2)) : rawTx
                let validHex = hex.count == 64 && hex.unicodeScalars.allSatisfy {
                    ("0"..."9").contains($0) || ("a"..."f").contains($0) || ("A"..."F").contains($0)
                }
                tx = validHex ? "0x" + hex.lowercased() : nil
            } else {
                tx = nil
            }
            return .signReturn(
                intentId: String(intent.prefix(64)),
                txHash: tx,
                rejectedCode: query["error"].flatMap(Int.init)
            )
        case "link":
            guard let payload = query["p"], !payload.isEmpty else { return nil }
            return .hpmLinkPair(payload: payload)
        default:
            return nil
        }
    }
}
