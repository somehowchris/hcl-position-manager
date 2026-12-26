import HpmGlacierKit
import SwiftUI

/// macOS Strata Explorer workbench (`hpm.strata.*`).
/// Strictly separates owned outermost claims (`∑`, `ink` AAA) from `is_look_through_only` underlying exposures
/// (`"≈ exposure"`, `ink-3` with dotted depth rails) so recursive DeFi wrappers are NEVER double-counted!
struct StrataWorkbenchView: View {
    @Environment(\.glacierTheme) private var theme
    let store: HpmCoreStore

    var body: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: GlacierSpacing.lg) {
                HStack(alignment: .firstTextBaseline) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Liquidity strata")
                            .glacierText(.pageTitle)
                            .foregroundStyle(theme.ink)
                        Text("Recursive 4-layer claim graph separating owned outermost balances from look-through underlying exposures.")
                            .glacierText(.body)
                            .foregroundStyle(theme.ink2)
                    }
                    Spacer()
                }

                // Owned vs Look-through KPI banner
                let isPartial = store.strata.isPartialTotal || store.strata.hasIncompleteLeaf
                HStack(spacing: GlacierSpacing.xl) {
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 6) {
                            Text("\u{2211} Owned realizable total (Ice)")
                                .glacierText(.label)
                                .foregroundStyle(theme.ink2)
                            if isPartial {
                                Text("Partial")
                                    .glacierText(.axisTick)
                                    .foregroundStyle(theme.saffronInk)
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 1)
                                    .background(Capsule().fill(theme.saffronWash))
                            }
                        }
                        FormattedAmountText(
                            rawUnits: store.strata.ownedTotalUnits,
                            scale: 2,
                            symbol: store.strata.baseCurrency,
                            availability: store.strata.nodes.isEmpty ? .unpriced : (isPartial ? .incomplete : .priced),
                            locale: store.shell.locale,
                            redacted: store.shell.privacyMode.isRedacted,
                            role: .figure
                        )
                        .accessibilityIdentifier("hpm.strata.owned-total")
                    }

                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: 4) {
                            Text("\u{2248} Look-through mark")
                                .glacierText(.label)
                                .foregroundStyle(theme.ink3)
                            Text("excluded from \u{2211}")
                                .glacierText(.axisTick)
                                .foregroundStyle(theme.ink3)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Capsule().fill(theme.well))
                                .accessibilityIdentifier("hpm.strata.lookthrough-badge")
                        }
                        PrivacyRedactedText(
                            GlacierNumberFormatter.formatSignedScaled(
                                store.strata.lookThroughTotalMark,
                                scale: 2,
                                symbol: store.strata.baseCurrency,
                                locale: store.shell.locale
                            ),
                            redacted: store.shell.privacyMode.isRedacted,
                            role: .title,
                            color: theme.ink3
                        )
                    }
                    Spacer()
                }
                .padding(.vertical, GlacierSpacing.sm)
                .glacierHairlineTop()

                // Treegrid rows (virtualized via LazyVStack + O(1) parentIds lookup)
                LazyVStack(alignment: .leading, spacing: 0) {
                    HStack(spacing: GlacierSpacing.sm) {
                        Text("Position claim")
                            .glacierText(.label)
                            .foregroundStyle(theme.ink2)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        Text("Return (0 tick)")
                            .glacierText(.label)
                            .foregroundStyle(theme.ink2)
                            .frame(width: 120, alignment: .center)
                        Text("Gap")
                            .glacierText(.label)
                            .foregroundStyle(theme.ink2)
                            .frame(width: 68, alignment: .trailing)
                        Text("Value")
                            .glacierText(.label)
                            .foregroundStyle(theme.ink2)
                            .frame(width: 146, alignment: .trailing)
                    }
                    .padding(.horizontal, GlacierSpacing.sm)
                    .padding(.vertical, 8)
                    .background(theme.well)

                    ForEach(store.strata.visibleNodes) { node in
                        let hasChildren = store.strata.hasChildren(node.id)
                        let isExpanded = store.strata.expandedIds.contains(node.id)
                        let isSelected = store.strata.selectedNodeId == node.id

                        HStack(spacing: GlacierSpacing.sm) {
                            HStack(spacing: 6) {
                                // Dotted depth rails for look-through children
                                if node.depth > 0 {
                                    HStack(spacing: 14) {
                                        ForEach(0..<node.depth, id: \.self) { _ in
                                            Rectangle()
                                                .fill(theme.lineControl.opacity(0.6))
                                                .frame(width: 1, height: 26)
                                        }
                                    }
                                    .padding(.leading, 8)
                                }

                                if hasChildren {
                                    Button {
                                        store.dispatch(.toggleStrataExpand(node.id))
                                    } label: {
                                        Image(systemName: isExpanded ? "chevron.down" : "chevron.right")
                                            .font(.system(size: 11, weight: .medium))
                                            .foregroundStyle(theme.ink2)
                                            .frame(width: 18, height: 18)
                                    }
                                    .buttonStyle(.plain)
                                } else {
                                    Spacer().frame(width: 18)
                                }

                                GlacierStatusGlyphView(node.symbol, size: theme.isCvdPlus ? 18 : 15)

                                VStack(alignment: .leading, spacing: 1) {
                                    HStack(spacing: 6) {
                                        Text(node.name)
                                            .glacierText(node.isLookThroughOnly ? .body : .bodyMedium)
                                            .foregroundStyle(node.isLookThroughOnly ? theme.ink3 : theme.ink)
                                        if node.isLookThroughOnly {
                                            Text("\u{2248} exposure")
                                                .glacierText(.axisTick)
                                                .foregroundStyle(theme.ink3)
                                                .padding(.horizontal, 5)
                                                .padding(.vertical, 1)
                                                .background(RoundedRectangle(cornerRadius: 4).fill(theme.well))
                                        }
                                    }
                                    Text("\(node.protocolName) · \(node.chainName)")
                                        .glacierText(.axisTick)
                                        .foregroundStyle(theme.ink3)
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)

                            StrataReturnMicrobarView(segments: node.composition, width: 120)

                            Text(GlacierNumberFormatter.formatBps(node.exitGapBps, locale: store.shell.locale))
                                .glacierText(.hash)
                                .foregroundStyle(theme.ink2)
                                .frame(width: 68, alignment: .trailing)

                            if node.isLookThroughOnly {
                                PrivacyRedactedText(
                                    "\u{2248} \(GlacierNumberFormatter.formatSignedScaled(node.markUnits, scale: 2, symbol: store.strata.baseCurrency, locale: store.shell.locale))",
                                    redacted: store.shell.privacyMode.isRedacted,
                                    role: .hash,
                                    color: theme.ink3
                                )
                                .frame(width: 146, alignment: .trailing)
                            } else {
                                FormattedAmountText(
                                    rawUnits: node.ownedUnits,
                                    scale: 2,
                                    symbol: store.strata.baseCurrency,
                                    availability: node.availability,
                                    locale: store.shell.locale,
                                    redacted: store.shell.privacyMode.isRedacted,
                                    role: .bodyMedium
                                )
                                .frame(width: 146, alignment: .trailing)
                            }
                        }
                        .padding(.horizontal, GlacierSpacing.sm)
                        .padding(.vertical, 9)
                        .frame(minHeight: 40)
                        .background(isSelected ? theme.signalWash : theme.surface)
                        .contentShape(Rectangle())
                        .onTapGesture {
                            store.dispatch(.selectStrataNode(node.id))
                        }
                        .glacierHairlineTop()
                        .accessibilityIdentifier("hpm.strata.row.\(node.id)")
                    }
                }
                .clipShape(RoundedRectangle(cornerRadius: GlacierRadius.card, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: GlacierRadius.card, style: .continuous)
                        .strokeBorder(theme.lineHair, lineWidth: theme.controlBorderWidth)
                )
                .accessibilityIdentifier("hpm.strata.treegrid")

                // 3-segment microbar legend (slivers < 2pt omitted automatically)
                HStack(spacing: GlacierSpacing.md) {
                    legendChip(label: "Costs (left of 0)", fill: theme.emberMark, hollow: false)
                    legendChip(label: "Earned yield & fees", fill: theme.lagoonMark, hollow: false)
                    legendChip(label: "Incentives (hollow)", fill: theme.lilacInk, hollow: true)
                    Spacer()
                    Text("Slivers < 2pt omitted for legibility")
                        .glacierText(.axisTick)
                        .foregroundStyle(theme.ink3)
                }
            }
            .padding(GlacierSpacing.lg)
        }
        .glacierScrollEdgeHardTop()
        .background(theme.canvas)
    }

    private func legendChip(label: String, fill: Color, hollow: Bool) -> some View {
        HStack(spacing: 5) {
            RoundedRectangle(cornerRadius: 1.5)
                .fill(hollow ? theme.surface : fill)
                .frame(width: 10, height: 8)
                .overlay(RoundedRectangle(cornerRadius: 1.5).strokeBorder(fill, lineWidth: hollow ? 1.2 : 0))
            Text(label)
                .glacierText(.axisTick)
                .foregroundStyle(theme.ink3)
        }
    }
}
