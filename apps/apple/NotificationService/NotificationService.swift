import CryptoKit
import Foundation
import Security
import UserNotifications

/// Zero-PII on-device E2EE push decryption extension (`NAT-008` / `INV-NAT-08`, `<= 24 MiB` pure Swift CryptoKit).
///
/// Remote APNs cleartext envelopes sent by the operator's self-hosted `hpm-api` carry ONLY:
/// - `notification_id` (UUIDv7)
/// - `topic_kind` (`silent_sync` | `saga` | `signing` | `sentinel`)
/// - `tier` (`0..=4`)
/// - `collapse_id`
/// - `nonce_b64` (`12` bytes for IETF `ChaChaPoly`, or `24` bytes for `XChaCha20-Poly1305` via HChaCha20 subkey)
/// - `ciphertext_b64` (`ciphertext || 16-byte Poly1305 tag`)
///
/// Apple APNs servers NEVER see wallet addresses, USD balances, token amounts, or strategy internals.
/// Strictly zero Rust FFI and zero EVM private keys (`INV-CLI-06`).
final class NotificationService: UNNotificationServiceExtension {
    private let completionLock = NSLock()
    private var hasDelivered = false
    private var contentHandler: ((UNNotificationContent) -> Void)?
    private var bestAttemptContent: UNMutableNotificationContent?
    private var activeTopicKind: String = "sentinel"

    private struct DecryptedPushPayload: Codable {
        let title: String
        let body: String
        let redactedBody: String?
        let threadId: String?
        let tier: Int?
        let deepLink: String?
    }

    private func deliverOnce(_ content: UNNotificationContent) {
        completionLock.lock()
        guard !hasDelivered, let handler = contentHandler else {
            completionLock.unlock()
            return
        }
        hasDelivered = true
        contentHandler = nil
        completionLock.unlock()
        handler(content)
    }

    override func didReceive(
        _ request: UNNotificationRequest,
        withContentHandler contentHandler: @escaping (UNNotificationContent) -> Void
    ) {
        completionLock.lock()
        self.hasDelivered = false
        self.contentHandler = contentHandler
        let mutable = (request.content.mutableCopy() as? UNMutableNotificationContent) ?? UNMutableNotificationContent()
        self.bestAttemptContent = mutable
        let userInfo = request.content.userInfo
        let topicKind = (userInfo["topic_kind"] as? String) ?? "sentinel"
        self.activeTopicKind = topicKind
        completionLock.unlock()

        let tier = (userInfo["tier"] as? Int) ?? 2

        if let nonceB64 = userInfo["nonce_b64"] as? String,
           let ctB64 = userInfo["ciphertext_b64"] as? String,
           let nonceData = Data(base64Encoded: nonceB64),
           let ctAndTag = Data(base64Encoded: ctB64),
           let deviceKey = loadDevicePushSymmetricKey(),
           let decrypted = decryptPayload(keyData: deviceKey, nonce: nonceData, ciphertextAndTag: ctAndTag)
        {
            let prefs = HpmAppGroupStore.readPreferences()
            // Redact BOTH title AND body when privacy redaction is active (`P1-16`).
            if prefs.privacyRedacted {
                mutable.title = genericTitle(for: topicKind)
                mutable.subtitle = ""
                mutable.body = decrypted.redactedBody ?? "Open Glacier Ledger to view encrypted update."
            } else {
                mutable.title = decrypted.title
                mutable.body = decrypted.body
            }
            if let thread = decrypted.threadId {
                mutable.threadIdentifier = thread
            }
            if let deepLink = decrypted.deepLink {
                mutable.userInfo["hpm_deep_link"] = deepLink
            }
            applyInterruptionLevel(to: mutable, tier: decrypted.tier ?? tier)
        } else {
            // Fail-closed generic zero-PII fallback if envelope is tampered or key unavailable.
            mutable.title = genericTitle(for: topicKind)
            mutable.subtitle = ""
            mutable.body = "Open Glacier Ledger to verify update."
            applyInterruptionLevel(to: mutable, tier: min(tier, 2))
        }

        deliverOnce(mutable)
    }

    override func serviceExtensionTimeWillExpire() {
        completionLock.lock()
        let fallback = bestAttemptContent ?? UNMutableNotificationContent()
        let topic = activeTopicKind
        completionLock.unlock()
        fallback.title = genericTitle(for: topic)
        fallback.subtitle = ""
        fallback.body = "Open Glacier Ledger to view encrypted update."
        fallback.userInfo.removeValue(forKey: "hpm_deep_link")
        deliverOnce(fallback)
    }

    private func applyInterruptionLevel(to content: UNMutableNotificationContent, tier: Int) {
        switch tier {
        case ...1:
            content.interruptionLevel = .passive
        case 2:
            content.interruptionLevel = .active
        case 3:
            content.interruptionLevel = .timeSensitive
        default:
            content.interruptionLevel = .timeSensitive
        }
    }

    private func genericTitle(for topicKind: String) -> String {
        switch topicKind {
        case "saga": return "Glacier · Cross-Chain Saga"
        case "signing": return "Glacier · External Signing"
        case "sentinel": return "Glacier · Sentinel Notice"
        default: return "Glacier Ledger"
        }
    }

    /// Reads the paired symmetric transport-push decryption key from the shared App Group Keychain.
    /// Strictly a symmetric notification key — NEVER an EVM signing key!
    private func loadDevicePushSymmetricKey() -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "org.hpm.glacier.push.e2ee",
            kSecAttrAccount as String: "device-transport-key-v1",
            kSecAttrAccessGroup as String: HpmAppGroup.identifier,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data, data.count == 32 else {
            return nil
        }
        return data
    }

    /// Supports both standard 12-byte IETF `ChaChaPoly` and 24-byte `XChaCha20-Poly1305` (via HChaCha20).
    private func decryptPayload(keyData: Data, nonce: Data, ciphertextAndTag: Data) -> DecryptedPushPayload? {
        guard keyData.count == 32, ciphertextAndTag.count >= 16 else { return nil }
        let tagStart = ciphertextAndTag.count - 16
        let ciphertext = ciphertextAndTag.prefix(tagStart)
        let tag = ciphertextAndTag.suffix(16)

        let effectiveKey: SymmetricKey
        let ietfNonceBytes: Data

        if nonce.count == 12 {
            effectiveKey = SymmetricKey(data: keyData)
            ietfNonceBytes = nonce
        } else if nonce.count == 24 {
            let subkey = hChaCha20Subkey(key32: keyData, nonce16: Data(nonce.prefix(16)))
            effectiveKey = SymmetricKey(data: subkey)
            var padded = Data(count: 4)
            padded.append(nonce.suffix(8))
            ietfNonceBytes = padded
        } else {
            return nil
        }

        do {
            let chachaNonce = try ChaChaPoly.Nonce(data: ietfNonceBytes)
            let sealed = try ChaChaPoly.SealedBox(nonce: chachaNonce, ciphertext: ciphertext, tag: tag)
            let plaintext = try ChaChaPoly.open(sealed, using: effectiveKey)
            return try JSONDecoder().decode(DecryptedPushPayload.self, from: plaintext)
        } catch {
            return nil
        }
    }

    /// RFC draft-irtf-cfrg-xchacha HChaCha20 subkey derivation (pure safe Swift, zero unsafe pointers).
    private func hChaCha20Subkey(key32: Data, nonce16: Data) -> Data {
        func readU32LE(_ data: Data, offset: Int) -> UInt32 {
            let b0 = UInt32(data[data.startIndex + offset])
            let b1 = UInt32(data[data.startIndex + offset + 1]) << 8
            let b2 = UInt32(data[data.startIndex + offset + 2]) << 16
            let b3 = UInt32(data[data.startIndex + offset + 3]) << 24
            return b0 | b1 | b2 | b3
        }
        func rotl(_ v: UInt32, _ n: UInt32) -> UInt32 {
            (v << n) | (v >> (32 - n))
        }
        func qr(_ s: inout [UInt32], _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
            s[a] = s[a] &+ s[b]; s[d] = rotl(s[d] ^ s[a], 16)
            s[c] = s[c] &+ s[d]; s[b] = rotl(s[b] ^ s[c], 12)
            s[a] = s[a] &+ s[b]; s[d] = rotl(s[d] ^ s[a], 8)
            s[c] = s[c] &+ s[d]; s[b] = rotl(s[b] ^ s[c], 7)
        }

        var state: [UInt32] = [
            0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574,
            readU32LE(key32, offset: 0), readU32LE(key32, offset: 4),
            readU32LE(key32, offset: 8), readU32LE(key32, offset: 12),
            readU32LE(key32, offset: 16), readU32LE(key32, offset: 20),
            readU32LE(key32, offset: 24), readU32LE(key32, offset: 28),
            readU32LE(nonce16, offset: 0), readU32LE(nonce16, offset: 4),
            readU32LE(nonce16, offset: 8), readU32LE(nonce16, offset: 12),
        ]

        for _ in 0..<10 {
            qr(&state, 0, 4, 8, 12)
            qr(&state, 1, 5, 9, 13)
            qr(&state, 2, 6, 10, 14)
            qr(&state, 3, 7, 11, 15)
            qr(&state, 0, 5, 10, 15)
            qr(&state, 1, 6, 11, 12)
            qr(&state, 2, 7, 8, 13)
            qr(&state, 3, 4, 9, 14)
        }

        let words = [state[0], state[1], state[2], state[3], state[12], state[13], state[14], state[15]]
        var out = Data(capacity: 32)
        for w in words {
            out.append(UInt8(w & 0xff))
            out.append(UInt8((w >> 8) & 0xff))
            out.append(UInt8((w >> 16) & 0xff))
            out.append(UInt8((w >> 24) & 0xff))
        }
        return out
    }
}
