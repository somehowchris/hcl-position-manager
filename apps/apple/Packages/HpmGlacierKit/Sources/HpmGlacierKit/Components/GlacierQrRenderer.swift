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

/// Real ISO/IEC 18004 QR code generator powered by `CoreImage` (`CIQRCodeGenerator`) with
/// crisp nearest-neighbor pixel scaling (`P0-09`).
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

    /// Generates an exact scannable `CGImage` using `CIQRCodeGenerator` (error-correction level `M`).
    public static func generateCGImage(from payload: String) -> CGImage? {
        #if canImport(CoreImage)
        guard !payload.isEmpty, let data = payload.data(using: .utf8) else {
            return nil
        }
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else {
            return nil
        }
        filter.setValue(data, forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let outputImage = filter.outputImage else {
            return nil
        }
        let scale: CGFloat = 10
        let scaled = outputImage.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        let context = CIContext(options: [.useSoftwareRenderer: false])
        return context.createCGImage(scaled, from: scaled.extent)
        #else
        let _ = payload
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
