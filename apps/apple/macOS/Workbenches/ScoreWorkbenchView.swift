import HpmGlacierKit
import SwiftUI

/// macOS Strategy Score HCL IDE (`hpm.score.*`).
/// - Strictly 100% opaque `surface` editor ground (zero blur behind code!).
/// - Monochrome-by-weight Glacier Ink syntax coloring (`hclKeyword` mauve in Dark / plum in Light,
///   verified `sha256:` pins in `lagoonInk`, unverified SHA-256 strings in `ink2`, `focusLineWash` ice wash,
///   `ink` identifiers/numbers, `ink-3` upright comments — ZERO rainbow colors, ZERO italics, SPEC-16 §4.4).
/// - Live `< 5 ms` offline `hpm-hcl` diagnostics (`E1xxx`–`E9xxx`, `Wxxxx`) with 1-click quick fixes.
/// - `ADR-025` SHA-256 Protocol Module Catalog drawer.
struct ScoreWorkbenchView: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore

    @State private var showHighlightedPreview: Bool = true

    var body: some View {
        VStack(alignment: .leading, spacing: GlacierSpacing.md) {
            // Header + actions
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Strategy score")
                        .glacierText(.pageTitle)
                        .foregroundStyle(theme.ink)
                    Text("\(store.score.filePath) · Offline hpm-hcl intel: \(store.score.analysisLatencyUs) µs")
                        .glacierText(.hash)
                        .foregroundStyle(theme.ink3)
                }
                Spacer()

                Toggle("Monochrome syntax overlay", isOn: $showHighlightedPreview)
                    .toggleStyle(.checkbox)
                    .glacierText(.label)

                if store.review.sourceStale {
                    StatusPillView(symbol: .caution, label: "Edited · Re-simulate", compact: true)
                }

                Button {
                    store.dispatch(.updateHclSource(store.score.source))
                    GlacierHaptics.shared.play(.tick, disabled: store.testConfig.disableMotion)
                } label: {
                    Text("Compile (Cmd+↵)")
                        .glacierText(.label)
                        .foregroundStyle(theme.ink)
                        .padding(.horizontal, 12)
                        .frame(minHeight: 36)
                        .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.well))
                        .overlay(RoundedRectangle(cornerRadius: GlacierRadius.input).strokeBorder(theme.lineControl, lineWidth: 1))
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("hpm.score.compile-btn")

                Button {
                    store.dispatch(.requestSimulation)
                    store.dispatch(.selectRoute(.review))
                } label: {
                    Text("Plan & REVM Simulate")
                        .glacierText(.labelSemibold)
                        .foregroundStyle(theme.onAction)
                        .padding(.horizontal, 14)
                        .frame(minHeight: 36)
                        .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(theme.action))
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("hpm.score.simulate-btn")
            }

            // Editor + Syntax-Highlighted Gutter & Diagnostics Split
            HSplitView {
                VStack(alignment: .leading, spacing: 0) {
                    HStack {
                        Text("HCL buffer (100% opaque surface)")
                            .glacierText(.axisTick)
                            .foregroundStyle(theme.ink3)
                        Spacer()
                        if let focus = store.score.focusLine {
                            Text("Focused L\(focus) from Review")
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.signalInk)
                        }
                    }
                    .padding(.horizontal, GlacierSpacing.sm)
                    .padding(.vertical, 6)
                    .background(theme.well)

                    if showHighlightedPreview {
                        HStack(alignment: .top, spacing: 0) {
                            ScrollView {
                                HclMonochromeSyntaxView(
                                    source: store.score.source,
                                    focusLine: store.score.focusLine,
                                    diagnostics: store.score.diagnostics
                                )
                                .frame(maxWidth: .infinity, alignment: .leading)
                            }
                            .frame(minWidth: 320)
                            .background(theme.surface)

                            Divider().overlay(theme.lineHair)

                            TextEditor(
                                text: Binding(
                                    get: { store.score.source },
                                    set: { store.dispatch(.updateHclSource($0)) }
                                )
                            )
                            .font(.system(size: 13, design: .monospaced))
                            .scrollContentBackground(.hidden)
                            .background(theme.surface)
                            .foregroundStyle(theme.ink)
                            .padding(GlacierSpacing.xs)
                            .accessibilityIdentifier("hpm.score.editor")
                        }
                    } else {
                        TextEditor(
                            text: Binding(
                                get: { store.score.source },
                                set: { store.dispatch(.updateHclSource($0)) }
                            )
                        )
                        .font(.system(size: 13, design: .monospaced))
                        .scrollContentBackground(.hidden)
                        .background(theme.surface)
                        .foregroundStyle(theme.ink)
                        .padding(GlacierSpacing.sm)
                        .accessibilityIdentifier("hpm.score.editor")
                    }
                }
                .clipShape(RoundedRectangle(cornerRadius: GlacierRadius.card))
                .overlay(RoundedRectangle(cornerRadius: GlacierRadius.card).strokeBorder(theme.lineHair, lineWidth: theme.controlBorderWidth))

                // Right column: Diagnostics + ADR-025 Protocol Module Catalog
                VStack(alignment: .leading, spacing: GlacierSpacing.md) {
                    VStack(alignment: .leading, spacing: GlacierSpacing.xs) {
                        HStack {
                            Text("Diagnostics (\(store.score.diagnostics.count))")
                                .glacierText(.title)
                                .foregroundStyle(theme.ink)
                            Spacer()
                            StatusPillView(
                                symbol: store.score.diagnostics.contains(where: { $0.severity == .error }) ? .failed : (store.score.diagnostics.isEmpty ? .succeeded : .caution),
                                label: store.score.diagnostics.isEmpty ? "Clean" : "\(store.score.diagnostics.count) notice",
                                compact: true
                            )
                        }

                        if store.score.diagnostics.isEmpty {
                            Text("Zero syntax or risk_mandate violations detected.")
                                .glacierText(.body)
                                .foregroundStyle(theme.ink3)
                                .padding(GlacierSpacing.sm)
                        } else {
                            ForEach(store.score.diagnostics) { diag in
                                VStack(alignment: .leading, spacing: 4) {
                                    HStack(spacing: 6) {
                                        GlacierStatusGlyphView(diag.severity == .error ? .failed : .caution, size: 13)
                                        Text("\(diag.code) · L\(diag.line):\(diag.column)")
                                            .glacierText(.hash)
                                            .foregroundStyle(diag.severity == .error ? theme.emberInk : theme.saffronInk)
                                        Spacer()
                                        Button("Jump") {
                                            store.dispatch(.focusHclLine(diag.line))
                                        }
                                        .glacierText(.axisTick)
                                        .foregroundStyle(theme.signalInk)
                                        .buttonStyle(.plain)
                                    }
                                    Text(diag.message)
                                        .glacierText(.body)
                                        .foregroundStyle(theme.ink)
                                    if let fixLabel = diag.quickFixLabel {
                                        Button(fixLabel) {
                                            store.dispatch(.applyQuickFix(diagnosticId: diag.id))
                                        }
                                        .glacierText(.label)
                                        .foregroundStyle(theme.lagoonInk)
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 4)
                                        .background(RoundedRectangle(cornerRadius: 4).fill(theme.lagoonWash))
                                        .buttonStyle(.plain)
                                    }
                                }
                                .padding(GlacierSpacing.sm)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(RoundedRectangle(cornerRadius: GlacierRadius.input).fill(diag.severity == .error ? theme.emberWash : theme.saffronWash))
                                .overlay(
                                    RoundedRectangle(cornerRadius: GlacierRadius.input)
                                        .strokeBorder(
                                            diag.severity == .error ? theme.emberInk : (theme.colorScheme == .light ? theme.saffronInk : theme.cautionBorder),
                                            lineWidth: (diag.severity != .error && theme.colorScheme == .light) ? 1.5 : 1.0
                                        )
                                )
                            }
                        }
                    }
                    .accessibilityIdentifier("hpm.score.diagnostics-list")

                    // ADR-025 SHA-256 Protocol Catalog (`hpm.score.module-catalog`)
                    VStack(alignment: .leading, spacing: 0) {
                        Text("ADR-025 pinned modules")
                            .glacierText(.title)
                            .foregroundStyle(theme.ink)
                            .padding(.bottom, GlacierSpacing.xs)
                        ForEach(store.score.modules) { mod in
                            HStack {
                                VStack(alignment: .leading, spacing: 1) {
                                    Text("\(mod.name) @ \(mod.version)")
                                        .glacierText(.label)
                                        .foregroundStyle(theme.ink)
                                    Text("\(mod.sha256Short) · \(mod.chains)")
                                        .glacierText(.axisTick)
                                        .foregroundStyle(theme.ink3)
                                }
                                Spacer()
                                Text("\(mod.bindingsCount) ABI")
                                    .glacierText(.axisTick)
                                    .foregroundStyle(theme.lagoonInk)
                            }
                            .padding(.vertical, 6)
                            .glacierHairlineTop()
                        }
                    }
                    .padding(GlacierSpacing.sm)
                    .glacierDataSurface(.e1SeatedFocalCard, cornerRadius: GlacierRadius.card)
                    .accessibilityIdentifier("hpm.score.module-catalog")

                    Spacer()
                }
                .frame(minWidth: 260, idealWidth: 310, maxWidth: 380)
                .padding(.leading, GlacierSpacing.sm)
            }
        }
        .padding(GlacierSpacing.lg)
        .background(theme.canvas)
    }
}

/// Monochrome-by-weight Glacier Ink HCL renderer (SPEC-16 §4.4 — upright comments, zero italics, zero rainbow).
/// Uses `GlacierHclDocumentCache` for O(1) focus-move reuse, incremental line re-highlighting,
/// coalesced run styling, and O(1) `[Int: HclDiagnosticItem]` lookup.
private struct HclMonochromeSyntaxView: View {
    @Environment(\.glacierTheme) private var theme
    let source: String
    let focusLine: Int?
    let diagnostics: [HclDiagnosticItem]

    @State private var cache = GlacierHclDocumentCache()

    var body: some View {
        let highlightedLines = cache.highlightedLines(for: source, theme: theme)
        let diagByLine = cache.diagnosticsByLine(for: diagnostics)
        LazyVStack(alignment: .leading, spacing: 0) {
            ForEach(0..<highlightedLines.count, id: \.self) { idx in
                let lineNo = idx + 1
                let isFocused = focusLine == lineNo
                let diag = diagByLine[lineNo]
                let rowBg: Color = {
                    if isFocused { return theme.focusLineWash }
                    if let diag { return diag.severity == .error ? theme.emberWash.opacity(0.6) : theme.saffronWash.opacity(0.45) }
                    return .clear
                }()

                HStack(alignment: .firstTextBaseline, spacing: 10) {
                    Text("\(lineNo)")
                        .font(.system(size: 12, weight: isFocused ? .medium : .regular, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(isFocused ? theme.ink : theme.ink3)
                        .frame(width: 28, alignment: .trailing)

                    Text(highlightedLines[idx])
                        .font(.system(size: 13, design: .monospaced))
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 2)
                .background(rowBg)
                .overlay(alignment: .leading) {
                    if isFocused {
                        Rectangle().fill(theme.signalInk).frame(width: 2.5)
                    } else if let diag {
                        Rectangle().fill(diag.severity == .error ? theme.emberInk : theme.saffronInk).frame(width: 2)
                    }
                }
            }
        }
        .padding(.vertical, GlacierSpacing.xs)
    }
}
