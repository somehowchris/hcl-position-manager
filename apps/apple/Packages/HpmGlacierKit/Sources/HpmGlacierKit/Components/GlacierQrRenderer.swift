import Foundation
import SwiftUI
#if canImport(CoreGraphics)
import CoreGraphics
#endif
#if canImport(CoreImage)
import CoreImage
#endif
#if canImport(UIKit)
import UIKit
#elseif canImport(AppKit)
import AppKit
#endif

#if canImport(CoreImage)
private final class CachedQrImageBox {
    let image: CGImage

    init(_ image: CGImage) {
        self.image = image
    }
}

/// Thread-safe shared `CIContext` + bounded `NSCache` backing `GlacierQrCodeView` so 1 Hz TTL
/// countdown re-renders hit memory in O(1) instead of allocating a fresh Metal `CIContext` and
/// rasterizing a new `CGImage` on every SwiftUI `body` evaluation.
final class GlacierQrImageCache: @unchecked Sendable {
    static let shared = GlacierQrImageCache()

    private let context: CIContext
    private let cache: NSCache<NSString, CachedQrImageBox>
    private let lock = NSLock()
    private var hitCount: Int = 0
    private var missCount: Int = 0

    init(countLimit: Int = 64, totalCostLimit: Int = 8 * 1024 * 1024) {
        self.context = CIContext(options: [.useSoftwareRenderer: false])
        let boundedCache = NSCache<NSString, CachedQrImageBox>()
        boundedCache.countLimit = countLimit
        boundedCache.totalCostLimit = totalCostLimit
        self.cache = boundedCache
    }

    func image(
        for payload: String,
        scale: CGFloat = 10,
        correctionLevel: String = "M"
    ) -> CGImage? {
        guard !payload.isEmpty, scale.isFinite, scale > 0 else {
            return nil
        }
        let key = GlacierQrCodeView.cacheKey(
            payload: payload,
            scale: scale,
            correctionLevel: correctionLevel
        ) as NSString
        if let cached = cache.object(forKey: key) {
            lock.lock()
            hitCount += 1
            lock.unlock()
            return cached.image
        }
        guard let cgImage = generateUncached(
            from: payload,
            scale: scale,
            correctionLevel: correctionLevel
        ) else {
            return nil
        }
        let cost = max(1, cgImage.bytesPerRow * cgImage.height)
        cache.setObject(CachedQrImageBox(cgImage), forKey: key, cost: cost)
        lock.lock()
        missCount += 1
        lock.unlock()
        return cgImage
    }

    func generateUncached(
        from payload: String,
        scale: CGFloat = 10,
        correctionLevel: String = "M"
    ) -> CGImage? {
        guard !payload.isEmpty, scale.isFinite, scale > 0, let data = payload.data(using: .utf8) else {
            return nil
        }
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else {
            return nil
        }
        filter.setValue(data, forKey: "inputMessage")
        filter.setValue(correctionLevel, forKey: "inputCorrectionLevel")
        guard let outputImage = filter.outputImage else {
            return nil
        }
        let scaled = outputImage.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        return context.createCGImage(scaled, from: scaled.extent)
    }

    func stats() -> (hits: Int, misses: Int) {
        lock.lock()
        defer { lock.unlock() }
        return (hitCount, missCount)
    }

    func reset() {
        cache.removeAllObjects()
        lock.lock()
        hitCount = 0
        missCount = 0
        lock.unlock()
    }
}
#endif

/// Real ISO/IEC 18004 QR code generator powered by `CoreImage` (`CIQRCodeGenerator`) with
/// crisp nearest-neighbor pixel scaling (`P0-09`) backed by a shared `CIContext` and bounded `NSCache`.
/// Renders a fail-closed lock plate whenever `isAuthorized == false` or `payload.isEmpty`.
public struct GlacierQrCodeView: View {
    public let payload: String
    public let isAuthorized: Bool
    public let lockedMessage: String
    public let size: CGFloat
    public let accessibilityLabelText: String

    @Environment(\.glacierTheme) private var theme

    public init(
        payload: String,
        isAuthorized: Bool = true,
        lockedMessage: String = "QR locked until durable journal commits.",
        size: CGFloat = 176,
        accessibilityLabelText: String = "Scannable QR code"
    ) {
        self.payload = payload
        self.isAuthorized = isAuthorized
        self.lockedMessage = lockedMessage
        self.size = size
        self.accessibilityLabelText = accessibilityLabelText
    }

    public var body: some View {
        Group {
            if isAuthorized, !payload.isEmpty, let qrImage = Self.makeSwiftUIImage(from: payload) {
                qrImage
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .frame(width: size, height: size)
                    .padding(10)
                    .background(Color.white, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .stroke(theme.hairline, lineWidth: 1)
                    )
                    .accessibilityLabel(accessibilityLabelText)
            } else {
                VStack(spacing: 8) {
                    GlacierStatusGlyphView(.awaitingApproval, size: 22, color: theme.ink3)
                    Text(lockedMessage)
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(theme.ink3)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 12)
                }
                .frame(width: size + 20, height: size + 20)
                .background(theme.well, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .stroke(theme.hairline, lineWidth: 1)
                )
                .accessibilityLabel("QR unavailable. \(lockedMessage)")
            }
        }
    }

    /// Deterministic cache key incorporating error-correction level, exact canonical IEEE-754
    /// scale bit pattern (normalizing `-0.0` to `+0.0`), UTF-8 byte length, and exact payload so
    /// nearby fractional scales (e.g. `10.0` vs `10.004`) never collide and results never depend on
    /// request order.
    public nonisolated static func cacheKey(
        payload: String,
        scale: CGFloat = 10,
        correctionLevel: String = "M"
    ) -> String {
        let canonicalScale = scale == 0 ? 0.0 : Double(scale)
        return "\(correctionLevel)|\(canonicalScale.bitPattern)|\(payload.utf8.count)|\(payload)"
    }

    /// Generates (or retrieves from the bounded `NSCache`) an exact scannable `CGImage` using
    /// `CIQRCodeGenerator` (error-correction level `M`, `10x` pixel scale).
    public nonisolated static func generateCGImage(from payload: String) -> CGImage? {
        generateCGImage(from: payload, scale: 10, correctionLevel: "M")
    }

    /// Generates (or retrieves from the bounded `NSCache`) an exact scannable `CGImage` using
    /// `CIQRCodeGenerator` with explicit pixel scale and ISO/IEC 18004 error-correction level.
    public nonisolated static func generateCGImage(
        from payload: String,
        scale: CGFloat,
        correctionLevel: String = "M"
    ) -> CGImage? {
        #if canImport(CoreImage)
        return GlacierQrImageCache.shared.image(
            for: payload,
            scale: scale,
            correctionLevel: correctionLevel
        )
        #else
        let _ = (payload, scale, correctionLevel)
        return nil
        #endif
    }

    private static func makeSwiftUIImage(from payload: String) -> Image? {
        guard let cg = generateCGImage(from: payload) else { return nil }
        #if canImport(UIKit)
        return Image(uiImage: UIImage(cgImage: cg))
        #elseif canImport(AppKit)
        let nsSize = NSSize(width: cg.width, height: cg.height)
        return Image(nsImage: NSImage(cgImage: cg, size: nsSize))
        #else
        return Image(decorative: cg, scale: 1.0)
        #endif
    }
}
