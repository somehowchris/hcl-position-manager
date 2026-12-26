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
    private let decoderLock = NSLock()
    private let jsonDecoder = JSONDecoder()
    private var cachedDeviceKey: Data?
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
           let decrypted = decryptWithCachedDeviceKey(nonce: nonceData, ciphertextAndTag: ctAndTag)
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

    /// Decrypts using the process-cached symmetric notification key, transparently reloading
    /// from the App Group Keychain once on AEAD mismatch in case the device key rotated.
    private func decryptWithCachedDeviceKey(nonce: Data, ciphertextAndTag: Data) -> DecryptedPushPayload? {
        completionLock.lock()
        let cached = cachedDeviceKey
        completionLock.unlock()

        if let cached {
            if let decrypted = decryptPayload(keyData: cached, nonce: nonce, ciphertextAndTag: ciphertextAndTag) {
                return decrypted
            }
            guard let refreshed = loadDevicePushSymmetricKey() else {
                completionLock.lock()
                cachedDeviceKey = nil
                completionLock.unlock()
                return nil
            }
            completionLock.lock()
            cachedDeviceKey = refreshed
            completionLock.unlock()
            if refreshed == cached {
                return nil
            }
            return decryptPayload(keyData: refreshed, nonce: nonce, ciphertextAndTag: ciphertextAndTag)
        }

        guard let fresh = loadDevicePushSymmetricKey() else {
            return nil
        }
        completionLock.lock()
        cachedDeviceKey = fresh
        completionLock.unlock()
        return decryptPayload(keyData: fresh, nonce: nonce, ciphertextAndTag: ciphertextAndTag)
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
            let subkey = hChaCha20Subkey(key32: keyData, nonce24: nonce)
            effectiveKey = SymmetricKey(data: subkey)
            var padded = Data(capacity: 12)
            padded.append(0)
            padded.append(0)
            padded.append(0)
            padded.append(0)
            padded.append(nonce.suffix(8))
            ietfNonceBytes = padded
        } else {
            return nil
        }

        do {
            let chachaNonce = try ChaChaPoly.Nonce(data: ietfNonceBytes)
            let sealed = try ChaChaPoly.SealedBox(nonce: chachaNonce, ciphertext: ciphertext, tag: tag)
            let plaintext = try ChaChaPoly.open(sealed, using: effectiveKey)
            decoderLock.lock()
            defer { decoderLock.unlock() }
            return try jsonDecoder.decode(DecryptedPushPayload.self, from: plaintext)
        } catch {
            return nil
        }
    }

    /// RFC draft-irtf-cfrg-xchacha HChaCha20 subkey derivation (pure value-type Swift, zero heap arrays, zero unsafe).
    private func hChaCha20Subkey(key32: Data, nonce24: Data) -> Data {
        @inline(__always)
        func readU32LE(_ data: Data, offset: Int) -> UInt32 {
            let base = data.startIndex + offset
            let b0 = UInt32(data[base])
            let b1 = UInt32(data[base + 1]) << 8
            let b2 = UInt32(data[base + 2]) << 16
            let b3 = UInt32(data[base + 3]) << 24
            return b0 | b1 | b2 | b3
        }
        @inline(__always)
        func rotl(_ v: UInt32, _ n: UInt32) -> UInt32 {
            (v << n) | (v >> (32 - n))
        }
        @inline(__always)
        func quarterRound(_ a: inout UInt32, _ b: inout UInt32, _ c: inout UInt32, _ d: inout UInt32) {
            a = a &+ b; d = rotl(d ^ a, 16)
            c = c &+ d; b = rotl(b ^ c, 12)
            a = a &+ b; d = rotl(d ^ a, 8)
            c = c &+ d; b = rotl(b ^ c, 7)
        }
        @inline(__always)
        func appendU32LE(_ w: UInt32, to out: inout Data) {
            out.append(UInt8(w & 0xff))
            out.append(UInt8((w >> 8) & 0xff))
            out.append(UInt8((w >> 16) & 0xff))
            out.append(UInt8((w >> 24) & 0xff))
        }

        var s0: UInt32 = 0x6170_7865
        var s1: UInt32 = 0x3320_646e
        var s2: UInt32 = 0x7962_2d32
        var s3: UInt32 = 0x6b20_6574
        var s4 = readU32LE(key32, offset: 0)
        var s5 = readU32LE(key32, offset: 4)
        var s6 = readU32LE(key32, offset: 8)
        var s7 = readU32LE(key32, offset: 12)
        var s8 = readU32LE(key32, offset: 16)
        var s9 = readU32LE(key32, offset: 20)
        var s10 = readU32LE(key32, offset: 24)
        var s11 = readU32LE(key32, offset: 28)
        var s12 = readU32LE(nonce24, offset: 0)
        var s13 = readU32LE(nonce24, offset: 4)
        var s14 = readU32LE(nonce24, offset: 8)
        var s15 = readU32LE(nonce24, offset: 12)

        for _ in 0..<10 {
            quarterRound(&s0, &s4, &s8, &s12)
            quarterRound(&s1, &s5, &s9, &s13)
            quarterRound(&s2, &s6, &s10, &s14)
            quarterRound(&s3, &s7, &s11, &s15)
            quarterRound(&s0, &s5, &s10, &s15)
            quarterRound(&s1, &s6, &s11, &s12)
            quarterRound(&s2, &s7, &s8, &s13)
            quarterRound(&s3, &s4, &s9, &s14)
        }

        var out = Data(capacity: 32)
        appendU32LE(s0, to: &out)
        appendU32LE(s1, to: &out)
        appendU32LE(s2, to: &out)
        appendU32LE(s3, to: &out)
        appendU32LE(s12, to: &out)
        appendU32LE(s13, to: &out)
        appendU32LE(s14, to: &out)
        appendU32LE(s15, to: &out)
        return out
    }
}
