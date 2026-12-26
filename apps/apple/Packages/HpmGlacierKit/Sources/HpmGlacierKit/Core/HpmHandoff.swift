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

    private static let bannedKeys: [String] = [
        "private_key", "mnemonic", "seed", "keystore", "password", "secret", "balance", "usd",
    ]
    private static let kwPrivateKey: [UInt8] = Array("private_key".utf8)
    private static let kwPassword: [UInt8] = Array("password".utf8)
    private static let kwMnemonic: [UInt8] = Array("mnemonic".utf8)
    private static let kwSeed: [UInt8] = Array("seed".utf8)
    private static let kwSecret: [UInt8] = Array("secret".utf8)
    private static let kwKeystore: [UInt8] = Array("keystore".utf8)
    private static let kwBalance: [UInt8] = Array("balance".utf8)
    private static let kwUsd: [UInt8] = Array("usd".utf8)
    private static let tokenAllowedCharacterSet: CharacterSet = CharacterSet.alphanumerics.union(
        CharacterSet(charactersIn: "_-.:")
    )
    private static let tokenAllowedAsciiLut: [Bool] = (0..<128).map { code in
        (code >= 0x30 && code <= 0x39)
            || (code >= 0x41 && code <= 0x5a)
            || (code >= 0x61 && code <= 0x7a)
            || code == 0x5f // '_'
            || code == 0x2d // '-'
            || code == 0x2e // '.'
            || code == 0x3a // ':'
    }

    /// Checks that a serialized dictionary contains ZERO 40-hex EVM addresses or forbidden secret keys (NAT-008).
    public static func containsForbiddenPii(_ userInfo: [String: String]) -> Bool {
        for (k, v) in userInfo {
            if keyContainsBannedToken(k) { return true }
            if valueContainsForbiddenAddressOrDollar(v) { return true }
        }
        return false
    }

    @inline(__always)
    private static func isAsciiHexByte(_ b: UInt8) -> Bool {
        (b >= 0x30 && b <= 0x39) || (b >= 0x61 && b <= 0x66) || (b >= 0x41 && b <= 0x46)
    }

    @inline(__always)
    private static func asciiLowerByte(_ b: UInt8) -> UInt8 {
        (b >= 0x41 && b <= 0x5a) ? (b &+ 32) : b
    }

    @inline(__always)
    private static func matchesAsciiSuffix(
        _ utf8: String.UTF8View,
        from start: String.UTF8View.Index,
        remaining: Int,
        needle: [UInt8]
    ) -> Bool {
        let nLen = needle.count
        if remaining < nLen { return false }
        var cursor = utf8.index(after: start)
        var j = 1
        while j < nLen {
            let b = utf8[cursor]
            if b >= 0x80 || asciiLowerByte(b) != needle[j] {
                return false
            }
            cursor = utf8.index(after: cursor)
            j += 1
        }
        return true
    }

    private static func keyContainsBannedToken(_ key: String) -> Bool {
        let utf8 = key.utf8
        var remaining = utf8.count
        if remaining < 3 { return false }
        var idx = utf8.startIndex
        let end = utf8.endIndex
        while idx < end {
            let rawByte = utf8[idx]
            if rawByte >= 0x80 {
                let lk = key.lowercased()
                return bannedKeys.contains(where: { lk.contains($0) })
            }
            switch asciiLowerByte(rawByte) {
            case 0x70: // 'p'
                if matchesAsciiSuffix(utf8, from: idx, remaining: remaining, needle: kwPrivateKey)
                    || matchesAsciiSuffix(utf8, from: idx, remaining: remaining, needle: kwPassword)
                {
                    return true
                }
            case 0x6d: // 'm'
                if matchesAsciiSuffix(utf8, from: idx, remaining: remaining, needle: kwMnemonic) {
                    return true
                }
            case 0x73: // 's'
                if matchesAsciiSuffix(utf8, from: idx, remaining: remaining, needle: kwSeed)
                    || matchesAsciiSuffix(utf8, from: idx, remaining: remaining, needle: kwSecret)
                {
                    return true
                }
            case 0x6b: // 'k'
                if matchesAsciiSuffix(utf8, from: idx, remaining: remaining, needle: kwKeystore) {
                    return true
                }
            case 0x62: // 'b'
                if matchesAsciiSuffix(utf8, from: idx, remaining: remaining, needle: kwBalance) {
                    return true
                }
            case 0x75: // 'u'
                if matchesAsciiSuffix(utf8, from: idx, remaining: remaining, needle: kwUsd) {
                    return true
                }
            default:
                break
            }
            idx = utf8.index(after: idx)
            remaining -= 1
        }
        return false
    }

    /// Zero-alloc single-pass UTF-8 DFA matching `"$"` OR `"0x[0-9a-fA-F]{40}"` (exact regex parity).
    private static func valueContainsForbiddenAddressOrDollar(_ value: String) -> Bool {
        var hexCount = -1
        var prevWasZero = false
        for b in value.utf8 {
            if b == 0x24 { // '$'
                return true
            }
            if hexCount >= 0 {
                if isAsciiHexByte(b) {
                    hexCount += 1
                    if hexCount == 40 {
                        return true
                    }
                    prevWasZero = (b == 0x30)
                } else if b == 0x78 && prevWasZero { // 'x' immediately after '0'
                    hexCount = 0
                    prevWasZero = false
                } else {
                    hexCount = -1
                    prevWasZero = false
                }
            } else {
                if b == 0x78 && prevWasZero { // 'x' immediately after '0'
                    hexCount = 0
                    prevWasZero = false
                } else {
                    prevWasZero = (b == 0x30)
                }
            }
        }
        return false
    }

    private static func sanitizeToken(_ raw: String) -> String {
        var asciiOut: [UInt8] = []
        asciiOut.reserveCapacity(min(raw.utf8.count, 64))
        var hitNonAscii = false
        for b in raw.utf8 {
            if b >= 0x80 {
                hitNonAscii = true
                break
            }
            if tokenAllowedAsciiLut[Int(b)] {
                asciiOut.append(b)
                if asciiOut.count == 64 {
                    return String(decoding: asciiOut, as: UTF8.self)
                }
            }
        }
        if !hitNonAscii {
            return String(decoding: asciiOut, as: UTF8.self)
        }
        var result = ""
        result.reserveCapacity(64)
        var count = 0
        for scalar in raw.unicodeScalars {
            if tokenAllowedCharacterSet.contains(scalar) {
                result.unicodeScalars.append(scalar)
                count += 1
                if count == 64 { break }
            }
        }
        return result
    }

    private static func sanitizeHex(_ raw: String) -> String {
        let utf8 = raw.utf8
        let end = utf8.endIndex
        var out: [UInt8] = []
        out.reserveCapacity(utf8.count)
        var idx = utf8.startIndex
        while idx < end {
            let b = utf8[idx]
            let next = utf8.index(after: idx)
            if b == 0x30 && next < end && utf8[next] == 0x78 {
                idx = utf8.index(after: next)
                continue
            }
            if (b >= 0x30 && b <= 0x39) || (b >= 0x61 && b <= 0x66) {
                out.append(b)
            } else if b >= 0x41 && b <= 0x46 {
                out.append(b &+ 32)
            }
            idx = next
        }
        return String(decoding: out, as: UTF8.self)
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
