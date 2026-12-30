//! Emits `fixtures/ui/openapi.json` and 10 deterministic golden JSON UI scenario fixtures
//! produced directly from real Rust DTOs (`SPEC-09 §4.6.1`, `SPEC-11 §1.3`).
//!
//! Strictly enforces:
//! - 100% deterministic output pinned to frozen clock `2026-11-28T14:30:00Z` (`1_795_876_200`)
//! - 100% synthetic non-repeating wallet addresses & BLAKE3-derived hashes — ZERO held-out addresses (`ADR-010`)
//! - Zero `unsafe`, zero `dyn`, zero non-test `unwrap`/`expect`/`panic!`, zero `as` casts.

use std::fs;
use std::path::Path;

use alloy_primitives::{Address, B256, U256, address, b256};
use hpm_accounting::{
    AcquisitionRequest, CashFlowKind, CustodyRootKey, DenomDisplaySpec, DisposalRequest,
    DualValuationPolicy, HistoricalCheckpointInput, LayerAttribution, LotLedger, OwnershipClaim,
    PortfolioBuildInput, PositionLayerSpec, SignedU256, UnwindValuationInput,
    build_historical_analytics_export, build_portfolio_snapshot, classify_spread_status,
    compute_dual_valuation, export_historical_csv, export_historical_json,
};
use hpm_api::dto::{
    AnalyzeResponse, BlockRefDto, ClaimGraphSummaryDto, CompileResponse, ComponentReadiness,
    DiagnosticEnvelopeDto, DualValuationDto, GuardPinReceiptDto, HistoricalAnalyticsExportDto,
    HistoricalCheckpointRowDto, PlanApiResponse, PortfolioSnapshotDto, PositionNodeDto,
    ProtocolCatalogResponse, ReadinessResponse, SignedBaseAmountWire, SimulateResponse,
    SimulationCertificateDto, SimulationReportDto, SourceSpanDto, TaxLotDto, UnsignedEip1559TxDto,
    completeness_str, inefficiency_status_str, valuation_outcome_str,
};
use hpm_api::{
    EventBus, StreamEventEnvelope, build_openapi_json, build_problem, build_protocol_catalog,
    empty_portfolio_snapshot, heartbeat_event, resync_required_event,
};
use hpm_domain::{
    AlertSeverity, AnomalyAlert, AnomalyKind, ApprovalDeltaDto, AssetId, AsyncBoundary,
    AsyncBoundaryStatus, AsyncExecutionStrategy, AtomicBundle, BlockRef, BoundaryId, Bps,
    BundleSimulationRef, Chain, CostBasisMethod, DecodedEventDto, DecodedRevert, DependencyKind,
    DiagCode, DiagnosticEnvelope, DualValuation, ExecutionDag, ExecutionTarget, FlowEdge, FlowNode,
    FlowNodeKind, FrictionBreakdown, GasBreakdown, GraphIdx, Health, InefficiencyStatus, Known,
    MakinaDialect, NettedFlowRecord, NodeStateDto, OptimizationSummary, PlanId, PlanResponse,
    PositionId, ProgramId, ProtocolId, Ratio, ReceiptStandard, SCHEMA_VERSION,
    SimulationCertificate, SimulationReport, Stage, StateDiffSummary, TokenAmountDto,
    TokenDeltaDto, ValuationCompleteness, ValuationOutcome,
};
use hpm_hcl::{CompileMode, RenderTheme, compile_str, render_envelope};
use hpm_kernel::{CustodyNodeMode, inefficiency_gap_bps_u128};
use hpm_protocols::ProtocolModuleRegistry;
use hpm_registry::ContractRegistry;
use http::StatusCode;
use serde::Serialize;
use sha2::{Digest as _, Sha256};

/// Frozen clock pinned across all deterministic UI fixtures (`2026-11-28T14:30:00Z`, `SPEC-11 §1.3`).
const FROZEN_UNIX_SECS: u64 = 1_795_876_200;
const FROZEN_UNIX_MS: u64 = FROZEN_UNIX_SECS * 1_000;
/// Exact UTC start of the 90-day Q3/Q4 historical window (`2026-09-01T00:00:00Z`).
const HISTORY_START_UNIX_SECS: u64 = 1_788_220_800;
/// Realistic Nov 2026 Base canonical block anchor (`~54.2M` at 2s block cadence).
const BASE_PINNED_BLOCK_NUMBER: u64 = 54_218_400;
/// Realistic Nov 2026 Ethereum Mainnet canonical block anchor (`~26.5M` at 12s block cadence).
const MAINNET_PINNED_BLOCK_NUMBER: u64 = 26_520_881;

/// Formats a Unix timestamp (seconds since 1970-01-01T00:00:00Z) as ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`)
/// using pure integer civil-calendar arithmetic (zero floats, zero `as` casts).
fn format_unix_secs_iso8601(secs: u64) -> String {
    let days_since_epoch = secs / 86_400;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant's civil-from-days algorithm in pure u64/i64 arithmetic.
    let z = i64::try_from(days_since_epoch)
        .unwrap_or(0)
        .saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = u64::try_from(z.rem_euclid(146_097)).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

// Strictly synthetic non-repeating deterministic fixture addresses (ZERO held-out addresses,
// ZERO repeating placeholder patterns like 0x1111/0xdeadbeef!).
const SYNTH_OWNER: Address = address!("0x7a93c4e28b1f6d045e39a7c12d84f06b91e52a38");
const SYNTH_EXECUTOR: Address = address!("0xcA11bde05977b3631167028862bE2a173976CA11");
const SYNTH_GUARD: Address = address!("0x5c84d2a93f17e6b084a29c51d7f30e68b421a9c7");
const SYNTH_ROGUE_SPENDER: Address = address!("0x8b4e91c7d20a5f63e184c9b2d07a3f56e91c48a2");
// Chain-accurate Base token/protocol addresses
const USDC_BASE: Address = address!("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
const USDT_BASE: Address = address!("0xfde4C96c8593536E31F229EA8f37b2ADa2699bb2");
const WETH_BASE: Address = address!("0x4200000000000000000000000000000000000006");
const WSTETH_BASE: Address = address!("0xc1CBa3fCea344f92D9239c08C0568f6F2F0ee452");
const BEEFY_CLM_VAULT: Address = address!("0x1C7877051af66a0BC519f1245Eb1FaCFdB2F2A41");
const PENDLE_PT_BASE: Address = address!("0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81");
const AERO_BASE: Address = address!("0x940181a94A35A4569E4529A3CDfB74e38FD98631");
const AAVE_A_WETH: Address = address!("0xD4a0e0b9149BCee3C920d2E00b5dE09138fd8bb7");
// Chain-accurate Ethereum Mainnet token addresses
const WETH_MAINNET: Address = address!("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2");
const USDC_MAINNET: Address = address!("0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48");
const USDT_MAINNET: Address = address!("0xdAC17F958D2ee523a2206206994597C13D831ec7");
const WSTETH_MAINNET: Address = address!("0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0");
const WBTC_MAINNET: Address = address!("0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599");
// Chain-accurate Optimism token addresses
const WETH_OP: Address = address!("0x4200000000000000000000000000000000000006");
const USDC_OP: Address = address!("0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85");
const USDT_OP: Address = address!("0x94b008aA00579c1307B0EF2c499aD98a8ce58e58");
const VELO_OP: Address = address!("0x9560e827aF36c94D2Ac33a39bCE1Fe78631088Db");
const WBTC_OP: Address = address!("0x68f180fcCe6836688e9084f035309E29Bf0A2095");
// Chain-accurate Arbitrum One token addresses
const WETH_ARB: Address = address!("0x82aF49447D8a07e3bd95BD0d56f35241523fBab1");
const USDC_ARB: Address = address!("0xaf88d065e77c8cC2239327C5EDb3A432268e5831");
const USDT_ARB: Address = address!("0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9");
const WSTETH_ARB: Address = address!("0x5979D7b546E38E414F7E9822514be443A4800529");
const WBTC_ARB: Address = address!("0x2f2a2543B76A4166549F7aaB2e75Bef0aefC5B0f");

/// Scales a synthetic 6-decimal USDC mark value into a realistic raw receipt quantity
/// matching the declared receipt asset's true decimals (zero floats, zero `as` casts).
fn synthetic_receipt_quantity_u128(receipt_addr: Address, mark_usdc: u64) -> u128 {
    match receipt_addr {
        // 6-decimal USD stablecoins: exact 1:1 USD value in 6-decimal base units.
        USDC_MAINNET | USDC_BASE | USDC_OP | USDC_ARB | USDT_MAINNET | USDT_BASE | USDT_OP
        | USDT_ARB => u128::from(mark_usdc),
        // 8-decimal WBTC at $100,000/BTC: mark_usdc (1e6/USD) * 1e8 / (100_000 * 1e6) = mark_usdc / 1_000.
        WBTC_MAINNET | WBTC_OP | WBTC_ARB => u128::from(mark_usdc / 1_000),
        // 18-decimal ETH / wstETH / PT / vault share receipts (~$3,333/unit).
        _ => u128::from(mark_usdc).saturating_mul(300_000_000u128),
    }
}

/// String wrapper around [`synthetic_receipt_quantity_u128`] used by non-streaming fixture tests.
#[cfg(test)]
fn synthetic_receipt_quantity_raw(receipt_addr: Address, mark_usdc: u64) -> String {
    synthetic_receipt_quantity_u128(receipt_addr, mark_usdc).to_string()
}

#[derive(Serialize)]
struct FixtureManifestEntry {
    file: String,
    scenario: String,
    bytes: usize,
    sha256: String,
}

#[derive(Serialize)]
struct FixtureManifest {
    schema_version: String,
    frozen_clock_unix_secs: u64,
    frozen_clock_iso: String,
    fixture_count: usize,
    files: Vec<FixtureManifestEntry>,
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "binary-crate private module entrypoint"
)]
pub(crate) fn run(workspace_root: &Path) -> Result<String, String> {
    let out_dir = workspace_root.join("fixtures").join("ui");
    run_into(workspace_root, &out_dir)
}

#[expect(
    clippy::too_many_lines,
    reason = "cohesive deterministic UI fixture emitter covering openapi.json + 10 golden scenarios + manifest"
)]
fn run_into(workspace_root: &Path, out_dir: &Path) -> Result<String, String> {
    fs::create_dir_all(out_dir)
        .map_err(|err| format!("failed creating {}: {err}", out_dir.display()))?;

    let contracts_dir = workspace_root.join("contracts");

    // Wave 1: run registry loads, OpenAPI generation, heavy 520-position fleet emission, and the
    // six registry-independent scenario fixtures concurrently while preserving canonical manifest
    // ordering `[0..=10]`.
    let (contract_registry, protocol_registry, e00, e01, e02, e03, e04, e05, e06, e10) =
        std::thread::scope(|scope| {
            let h_contracts = scope.spawn(|| {
                ContractRegistry::load_from_dir(&contracts_dir)
                    .map_err(|err| format!("failed loading ContractRegistry: {err}"))
            });
            let h_protocols = scope.spawn(|| {
                ProtocolModuleRegistry::load_from_workspace(workspace_root)
                    .map_err(|err| format!("failed loading ProtocolModuleRegistry: {err}"))
            });
            let h_openapi = scope.spawn(|| {
                let openapi_json = build_openapi_json();
                write_fixture_bytes(
                    out_dir,
                    "openapi.json",
                    "OpenAPI 3.1.0 specification generated via utoipa 5",
                    openapi_json.into_bytes(),
                )
            });
            let h_f04 = scope.spawn(|| write_fixture_04_ledger_wall_520(out_dir));

            let f01 = build_fixture_01_review_desk()?;
            let e01 = write_fixture_json(
                out_dir,
                "01-review-desk-dual-valuation.json",
                "Review Desk Ghost-vs-Solid dual-valuation gap (Tier 1 Clean & Tier 2 Caution)",
                &f01,
                18_432,
            )?;

            let f02 = build_fixture_02_rail_map_fc07()?;
            let e02 = write_fixture_json(
                out_dir,
                "02-rail-map-multiwave-fc07.json",
                "Rail Map multi-wave cross-chain FC-07 DAG (parallel_pre_async vs sequential_source_first)",
                &f02,
                28_672,
            )?;

            let f03 = build_fixture_03_strata_4layer()?;
            let e03 = write_fixture_json(
                out_dir,
                "03-strata-4layer-nested.json",
                "Strata 4-layer nested position (ETH -> WETH -> Beefy CLM -> Pendle v4 PT, FC-09 deduplicated)",
                &f03,
                32_768,
            )?;

            let f05_bytes = build_fixture_05_historical_analytics_bytes()?;
            let e05 = write_fixture_bytes(
                out_dir,
                "05-historical-analytics-reconcile.json",
                "Historical Analytics 90-day multi-chain TWR/MWR/lots + RFC 4180 CSV/JSON reconciliation",
                f05_bytes,
            )?;

            let f06 = build_fixture_06_hazard_slab()?;
            let e06 = write_fixture_json(
                out_dir,
                "06-hazard-slab-guard-anomaly.json",
                "HpmPostConditionGuard critical anomaly & Garnet Hazard Slab (blocks_approval = true)",
                &f06,
                10_240,
            )?;

            let f10 = build_fixture_10_live_sse_transcript()?;
            let e10 = write_fixture_json(
                out_dir,
                "10-live-sse-transcript.json",
                "Live SSE event transcript with Last-Event-ID cursors, stream.resync_required & WS frames",
                &f10,
                8_192,
            )?;

            let contract_registry = h_contracts
                .join()
                .map_err(|_| String::from("ContractRegistry worker thread panicked"))??;
            let protocol_registry = h_protocols
                .join()
                .map_err(|_| String::from("ProtocolModuleRegistry worker thread panicked"))??;
            let e00 = h_openapi
                .join()
                .map_err(|_| String::from("openapi.json worker thread panicked"))??;
            let e04 = h_f04
                .join()
                .map_err(|_| String::from("fixture 04 worker thread panicked"))??;

            Ok::<_, String>((
                contract_registry,
                protocol_registry,
                e00,
                e01,
                e02,
                e03,
                e04,
                e05,
                e06,
                e10,
            ))
        })?;

    // Wave 2: registry-dependent fixtures (07, 08, 09) executed concurrently.
    let (e07, e08, e09) = std::thread::scope(|scope| {
        let h_f07 = scope.spawn(|| {
            let (f07_bytes, protocol_count) =
                build_fixture_07_score_editor_catalog_bytes(&protocol_registry, &contract_registry)?;
            let module_count = protocol_registry.len();
            let f07_desc = format!(
                "Score Editor ADR-025 {module_count}-module protocol catalog, {protocol_count} protocols, compiled 4-layer strategy & diagnostics"
            );
            write_fixture_bytes(
                out_dir,
                "07-score-editor-catalog.json",
                &f07_desc,
                f07_bytes,
            )
        });

        let f08 = build_fixture_08_empty_onboarding(&protocol_registry, &contract_registry);
        let e08 = write_fixture_json(
            out_dir,
            "08-empty-onboarding.json",
            "Clean empty & onboarding state with verified starter HCL strategy",
            &f08,
            4_096,
        )?;

        let f09 = build_fixture_09_degraded_rpc_quorum(&protocol_registry, &contract_registry)?;
        let e09 = write_fixture_json(
            out_dir,
            "09-degraded-rpc-quorum.json",
            "Degraded RPC/quorum warning, Unpriced/Locked exits & expired SimulationCertificate",
            &f09,
            8_192,
        )?;

        let e07 = h_f07
            .join()
            .map_err(|_| String::from("fixture 07 worker thread panicked"))??;

        Ok::<_, String>((e07, e08, e09))
    })?;

    let manifest_entries = vec![e00, e01, e02, e03, e04, e05, e06, e07, e08, e09, e10];

    // Write deterministic manifest.json (clock ISO derived directly from FROZEN_UNIX_SECS!)
    let manifest = FixtureManifest {
        schema_version: String::from(SCHEMA_VERSION),
        frozen_clock_unix_secs: FROZEN_UNIX_SECS,
        frozen_clock_iso: format_unix_secs_iso8601(FROZEN_UNIX_SECS),
        fixture_count: manifest_entries.len(),
        files: manifest_entries,
    };
    let manifest_bytes = encode_fixture_manifest_json(&manifest);
    fs::write(out_dir.join("manifest.json"), &manifest_bytes)
        .map_err(|err| format!("failed writing fixtures/ui/manifest.json: {err}"))?;

    Ok(format!(
        "emit-ui-fixtures OK: emitted openapi.json + 10 golden JSON scenarios + manifest.json into {}",
        out_dir.display()
    ))
}

fn write_fixture_json<T: Serialize>(
    out_dir: &Path,
    filename: &str,
    scenario: &str,
    payload: &T,
    capacity_hint: usize,
) -> Result<FixtureManifestEntry, String> {
    let mut buf = Vec::with_capacity(capacity_hint);
    serde_json::to_writer_pretty(&mut buf, payload)
        .map_err(|err| format!("failed serializing {filename}: {err}"))?;
    write_fixture_bytes(out_dir, filename, scenario, buf)
}

/// Minimum payload size (bytes) at which [`write_fixture_bytes`] overlaps SHA-256 hashing with
/// writing the file to disk.
const PARALLEL_HASH_WRITE_THRESHOLD: usize = 131_072;

fn write_fixture_bytes(
    out_dir: &Path,
    filename: &str,
    scenario: &str,
    mut bytes: Vec<u8>,
) -> Result<FixtureManifestEntry, String> {
    if bytes.last() != Some(&b'\n') {
        bytes.push(b'\n');
    }
    let dest = out_dir.join(filename);
    let digest = if bytes.len() >= PARALLEL_HASH_WRITE_THRESHOLD {
        let bytes_ref = bytes.as_slice();
        let dest_ref = dest.as_path();
        let (digest, write_res) = std::thread::scope(|scope| {
            let hash_handle = scope.spawn(|| hex::encode(Sha256::digest(bytes_ref)));
            let write_res = fs::write(dest_ref, bytes_ref);
            let digest = match hash_handle.join() {
                Ok(hex_digest) => hex_digest,
                Err(payload) => std::panic::resume_unwind(payload),
            };
            (digest, write_res)
        });
        write_res.map_err(|err| format!("failed writing {}: {err}", dest.display()))?;
        digest
    } else {
        let digest = hex::encode(Sha256::digest(&bytes));
        fs::write(&dest, &bytes)
            .map_err(|err| format!("failed writing {}: {err}", dest.display()))?;
        digest
    };
    Ok(FixtureManifestEntry {
        file: String::from(filename),
        scenario: String::from(scenario),
        bytes: bytes.len(),
        sha256: digest,
    })
}

const fn pinned_mainnet_block() -> BlockRef {
    BlockRef {
        chain: Chain::EthereumMainnet,
        number: MAINNET_PINNED_BLOCK_NUMBER,
        hash: b256!("0x4a7e9c21b5d8f3062e9a4c71d8b5f6037c1e9a42b8d5306f4e9a1c7b2d5803f6"),
        parent_hash: b256!("0x7b3d8e52c9a1f4065d8b3e72a9c1f6048e2d7b53c9a4106f5b8e2d7a3c9104f6"),
        state_root: b256!("0x2c8f4a63e1b9d5074f8c2a63b1e9d7056a3f8c24e1b9507d4c8a3f2e1b6095d7"),
        timestamp: FROZEN_UNIX_SECS.saturating_sub(12),
    }
}

const fn pinned_base_block() -> BlockRef {
    BlockRef {
        chain: Chain::Base,
        number: BASE_PINNED_BLOCK_NUMBER,
        hash: b256!("0x8f4c2a91e3b7d5064c8a1f9e2b7d40536a8e1c94f2b5703d6e1a84c9b2f057e3"),
        parent_hash: b256!("0x3d9a7c14f8b2e6059a4d7c1e3f8b52061c9e4a73b8d2605f4a1c9e7b3d8025f6"),
        state_root: b256!("0x6e2b9d47a1f5c8302e7b9d4a6f1c58034b9e2d76a1f8305c7d4b9e1a6f2083c5"),
        timestamp: FROZEN_UNIX_SECS.saturating_sub(4),
    }
}

const fn usdc_base_asset() -> AssetId {
    AssetId::erc20(Chain::Base, USDC_BASE)
}

fn sha_pin(reg: &ProtocolModuleRegistry, path: &str) -> Result<String, String> {
    let hex_str = reg
        .module_sha256(path)
        .ok_or_else(|| format!("missing expected protocol module `{path}`"))?;
    Ok(format!("sha256:{hex_str}"))
}

// ============================================================================
// Fixture 01: Review Desk Ghost-vs-Solid Dual-Valuation Gap
// ============================================================================

#[expect(
    clippy::too_many_lines,
    reason = "constructs complete authentic Tier 1 and Tier 2 Review Desk SimulationReports, Certificates, GuardPinReceipts, and Unsigned EIP-1559 payloads"
)]
fn build_fixture_01_review_desk() -> Result<serde_json::Value, String> {
    let base_usdc = usdc_base_asset();
    let policy = DualValuationPolicy::standard(Bps::new(250).map_err(|e| format!("{e}"))?, 2);

    // 42,804.010000 USDC mark vs 42,630.500000 USDC solo unwind vs 42,692.150000 USDC joint unwind
    let mark = U256::from(42_804_010_000u64);
    let solo_real = U256::from(42_630_500_000u64);
    let joint_real = U256::from(42_692_150_000u64);
    let dv_clean = compute_dual_valuation(
        base_usdc,
        Known::Known(mark),
        &UnwindValuationInput::Executable {
            net_realizable_base: solo_real,
            joint_realizable_base: Some(joint_real),
            exit_capacity_cap_base: None,
            slippage_base: U256::from(134_200_000u64),
            protocol_exit_fees_base: U256::from(34_490_000u64),
            gas_cost_base: U256::from(4_820_000u64),
        },
        policy,
    )
    .map_err(|e| format!("dv_clean failed: {e}"))?;

    let plan_id = PlanId(B256::from_slice(
        blake3::hash(b"hpm.fixture.01.review-desk.clean").as_bytes(),
    ));
    let exec_id = B256::from_slice(blake3::hash(b"hpm.fixture.01.exec.clean").as_bytes());
    let mandate_hash = B256::from_slice(blake3::hash(b"hpm.fixture.mandate.v1").as_bytes());
    let outcome_digest = B256::from_slice(blake3::hash(b"hpm.fixture.01.outcome.clean").as_bytes());
    let cert_clean = SimulationCertificate::new_authenticated(
        exec_id,
        pinned_base_block(),
        mandate_hash,
        FROZEN_UNIX_SECS.saturating_add(120),
        outcome_digest,
    );

    let report_clean = SimulationReport {
        schema_version: String::from(SCHEMA_VERSION),
        plan_id,
        bundle_id: 1,
        block_ref: pinned_base_block(),
        success: true,
        revert_reason: None,
        token_deltas: vec![
            TokenDeltaDto {
                account: SYNTH_OWNER,
                asset: AssetId::erc20(Chain::EthereumMainnet, WETH_MAINNET),
                delta_raw_signed: String::from("-12500000000000000000"),
                display: String::from("-12.500000 WETH"),
            },
            TokenDeltaDto {
                account: SYNTH_OWNER,
                asset: AssetId::erc20(Chain::Base, PENDLE_PT_BASE),
                delta_raw_signed: String::from("+11428100000000000000"),
                display: String::from("+11.428100 PT-aBasWstETH"),
            },
            TokenDeltaDto {
                account: SYNTH_OWNER,
                asset: AssetId::erc20(Chain::Base, AERO_BASE),
                delta_raw_signed: String::from("+148200000000000000000"),
                display: String::from("+148.200000 AERO"),
            },
        ],
        approval_deltas: vec![ApprovalDeltaDto {
            token: AssetId::erc20(Chain::Base, WETH_BASE),
            owner: SYNTH_OWNER,
            spender: SYNTH_EXECUTOR,
            previous_raw: String::from("0"),
            next_raw: String::from("0"),
        }],
        dual_valuation: dv_clean.clone(),
        gas_breakdown: GasBreakdown {
            chain: Chain::Base,
            tx_gas_used: 184_220,
            gas_limit: 260_000,
            base_fee_wei: String::from("8000000"),
            priority_fee_wei: String::from("2000000"),
            effective_gas_price_wei: String::from("10000000"),
            execution_fee_wei: String::from("1842200000000"),
            l1_data_fee_wei: String::from("94200000000000"),
            operator_fee_wei: String::from("1240000000000"),
            total_native_fee_wei: String::from("97282200000000"),
            total_fee_base_raw: String::from("4820000"),
        },
        decoded_events: vec![
            DecodedEventDto {
                emitter: WETH_BASE,
                event_name: String::from("Deposit"),
                summary: String::from("dst=0x7a93...2A38 wad=12.500000 WETH"),
            },
            DecodedEventDto {
                emitter: PENDLE_PT_BASE,
                event_name: String::from("Mint"),
                summary: String::from("receiver=0x7a93...2A38 netPtOut=11.428100"),
            },
        ],
        state_diff_summary: StateDiffSummary {
            touched_accounts: 7,
            storage_writes: 19,
            emitted_logs: 11,
        },
        risk_alerts: Vec::new(),
        approval_digest: cert_clean.approval_digest,
        certificate: Some(cert_clean.clone()),
    };

    // Tier 2 Caution variant with 138 bps exit friction warning (requires 6-char digest suffix)
    let dv_caution = compute_dual_valuation(
        base_usdc,
        Known::Known(mark),
        &UnwindValuationInput::Executable {
            net_realizable_base: U256::from(42_213_310_000u64),
            joint_realizable_base: Some(U256::from(42_310_000_000u64)),
            exit_capacity_cap_base: None,
            slippage_base: U256::from(512_000_000u64),
            protocol_exit_fees_base: U256::from(73_880_000u64),
            gas_cost_base: U256::from(4_820_000u64),
        },
        policy,
    )
    .map_err(|e| format!("dv_caution failed: {e}"))?;

    let exec_id_caution = B256::from_slice(blake3::hash(b"hpm.fixture.01.exec.caution").as_bytes());
    let cert_caution = SimulationCertificate::new_authenticated(
        exec_id_caution,
        pinned_base_block(),
        mandate_hash,
        FROZEN_UNIX_SECS.saturating_add(120),
        B256::from_slice(blake3::hash(b"hpm.fixture.01.outcome.caution").as_bytes()),
    );
    let mut report_caution = report_clean.clone();
    report_caution.dual_valuation = dv_caution.clone();
    report_caution.approval_digest = cert_caution.approval_digest;
    report_caution.certificate = Some(cert_caution.clone());
    report_caution.risk_alerts = vec![AnomalyAlert {
        alert_id: String::from("alert_spread_watch_b3"),
        severity: AlertSeverity::Warning,
        kind: AnomalyKind::ValuationSpreadAnomaly {
            onchain_mark_base_raw: String::from("42804010000"),
            swap_realizable_base_raw: String::from("42213310000"),
            spread_bps: 139,
            threshold_bps: 100,
        },
        summary: String::from(
            "Pendle PT pool depth implies 139 bps realizable exit friction (above 100 bps caution threshold; below 250 bps hard block cap).",
        ),
        blocks_approval: false,
    }];

    let digest_clean_hex = format!("{:#x}", cert_clean.approval_digest);
    let clean_suffix = String::from(
        digest_clean_hex
            .get(digest_clean_hex.len().saturating_sub(6)..)
            .unwrap_or("000000"),
    );
    let digest_caution_hex = format!("{:#x}", cert_caution.approval_digest);
    let caution_suffix = String::from(
        digest_caution_hex
            .get(digest_caution_hex.len().saturating_sub(6)..)
            .unwrap_or("000000"),
    );

    let guard_receipt = GuardPinReceiptDto {
        guard_address: SYNTH_GUARD.to_checksum(None),
        mandatory_guard_call_index: 4,
        checks_digest: format!(
            "{:#x}",
            B256::from_slice(blake3::hash(b"hpm.fixture.01.guard.checks").as_bytes())
        ),
        min_output_check_count: 2,
        health_check_count: 1,
        codehash_pin_count: 7,
        status: String::from("enforced_verified"),
    };

    let claim_graph = ClaimGraphSummaryDto {
        base_currency: format!("{base_usdc}"),
        held_root_count: 2,
        excluded_look_through_count: 3,
        gross_mark_base: String::from("42804010000"),
        gross_realizable_base: String::from("42630500000"),
        total_liabilities_base: String::from("0"),
        net_mark_base: String::from("42804010000"),
        net_realizable_base: String::from("42630500000"),
        capacity_haircut_base: String::from("0"),
    };

    let clean_sim = SimulateResponse {
        schema_version: String::from(SCHEMA_VERSION),
        plan_id: format!("{:#x}", plan_id.0),
        execution_id: format!("{exec_id:#x}"),
        approval_digest: digest_clean_hex,
        approval_digest_suffix: clean_suffix,
        confirmation_tier: String::from("tier_1_clean"),
        simulation_mode: String::from("live_fork"),
        guard_verified_onchain: true,
        can_approve: true,
        signable: true,
        report: SimulationReportDto::from_domain(&report_clean),
        certificate: Some(SimulationCertificateDto::from_domain(&cert_clean)),
        dual_valuation: DualValuationDto::from_domain(&dv_clean),
        claim_graph: claim_graph.clone(),
        guard_pin_receipts: vec![guard_receipt.clone()],
        unsigned_tx_count: 1,
    };

    let caution_sim = SimulateResponse {
        schema_version: String::from(SCHEMA_VERSION),
        plan_id: format!("{:#x}", plan_id.0),
        execution_id: format!("{exec_id_caution:#x}"),
        approval_digest: digest_caution_hex,
        approval_digest_suffix: caution_suffix,
        confirmation_tier: String::from("tier_2_caution_digest"),
        simulation_mode: String::from("live_fork"),
        guard_verified_onchain: true,
        can_approve: true,
        signable: true,
        report: SimulationReportDto::from_domain(&report_caution),
        certificate: Some(SimulationCertificateDto::from_domain(&cert_caution)),
        dual_valuation: DualValuationDto::from_domain(&dv_caution),
        claim_graph,
        guard_pin_receipts: vec![guard_receipt],
        unsigned_tx_count: 1,
    };

    let sample_data = b"\x82\xad\x56\xcb\x00\x00\x00\x00\x00\x00\x00\x00";
    let unsigned_tx = UnsignedEip1559TxDto {
        tx_index: 0,
        chain_id: Chain::Base.chain_id().0,
        chain: String::from(Chain::Base.slug()),
        from: SYNTH_OWNER.to_checksum(None),
        to: SYNTH_EXECUTOR.to_checksum(None),
        nonce: 42,
        value_wei: String::from("0"),
        max_fee_per_gas_wei: String::from("12000000"),
        max_priority_fee_per_gas_wei: String::from("2000000"),
        gas_limit: 260_000,
        data_hex: format!("0x{}", hex::encode(sample_data)),
        calldata_blake3: format!(
            "{:#x}",
            B256::from_slice(blake3::hash(sample_data).as_bytes())
        ),
    };

    Ok(serde_json::json!({
        "schema_version": SCHEMA_VERSION,
        "scenario": "review_desk_dual_valuation",
        "frozen_unix_secs": FROZEN_UNIX_SECS,
        "tier_1_clean": clean_sim,
        "tier_2_caution": caution_sim,
        "unsigned_tx_preview": [unsigned_tx]
    }))
}

// ============================================================================
// Fixture 02: Rail Map Multi-Wave Cross-Chain FC-07 DAG
// ============================================================================

#[expect(
    clippy::too_many_lines,
    reason = "constructs both parallel_pre_async and sequential_source_first multi-wave FC-07 PlanApiResponse DAGs"
)]
fn build_fixture_02_rail_map_fc07() -> Result<serde_json::Value, String> {
    let base_usdc = usdc_base_asset();
    let weth_eth = AssetId::erc20(Chain::EthereumMainnet, WETH_MAINNET);
    let weth_base = AssetId::erc20(Chain::Base, WETH_BASE);
    let wsteth_base = AssetId::erc20(Chain::Base, WSTETH_BASE);
    let beefy_base = AssetId::erc20(Chain::Base, BEEFY_CLM_VAULT);
    let pt_base = AssetId::erc20(Chain::Base, PENDLE_PT_BASE);
    let aero_base = AssetId::erc20(Chain::Base, AERO_BASE);

    let program_id = ProgramId(B256::from_slice(
        blake3::hash(b"hpm.fixture.02.fc07.program").as_bytes(),
    ));
    let plan_id_parallel = PlanId(B256::from_slice(
        blake3::hash(b"hpm.fixture.02.fc07.parallel").as_bytes(),
    ));
    let plan_id_seq = PlanId(B256::from_slice(
        blake3::hash(b"hpm.fixture.02.fc07.sequential").as_bytes(),
    ));

    let make_dag = |strategy: AsyncExecutionStrategy| -> Result<PlanResponse, String> {
        let b2_wave = match strategy {
            AsyncExecutionStrategy::ParallelPreAsync => 0u16,
            AsyncExecutionStrategy::SequentialSourceFirst => 1u16,
        };
        let b2_boundaries = match strategy {
            AsyncExecutionStrategy::ParallelPreAsync => Vec::new(),
            AsyncExecutionStrategy::SequentialSourceFirst => vec![BoundaryId(1)],
        };
        let dependent_bundles = match strategy {
            AsyncExecutionStrategy::ParallelPreAsync => vec![3u32],
            AsyncExecutionStrategy::SequentialSourceFirst => vec![2u32, 3u32],
        };

        let nodes = vec![
            FlowNode {
                idx: GraphIdx(0),
                label: String::from("Wrap 12.50 ETH -> WETH"),
                kind: FlowNodeKind::Deposit,
                chain: Chain::EthereumMainnet,
                position_id: Some(PositionId::new("eth_funding_root").map_err(|e| format!("{e}"))?),
                pool_id: None,
                wave: 0,
                bundle_id: Some(1),
                stage: Stage::Transaction,
                state: NodeStateDto::Ready,
                token_in: vec![TokenAmountDto {
                    asset: AssetId::native(Chain::EthereumMainnet),
                    amount_raw: String::from("12500000000000000000"),
                    display: String::from("12.500000 ETH"),
                }],
                token_out: vec![TokenAmountDto {
                    asset: weth_eth,
                    amount_raw: String::from("12500000000000000000"),
                    display: String::from("12.500000 WETH"),
                }],
                min_amount_out: None,
                source_span: None,
            },
            FlowNode {
                idx: GraphIdx(1),
                label: String::from("Convex Merged Swap (3 legs -> WETH)"),
                kind: FlowNodeKind::ConvexSwap,
                chain: Chain::EthereumMainnet,
                position_id: None,
                pool_id: None,
                wave: 0,
                bundle_id: Some(1),
                stage: Stage::Transaction,
                state: NodeStateDto::Ready,
                token_in: vec![TokenAmountDto {
                    asset: weth_eth,
                    amount_raw: String::from("12500000000000000000"),
                    display: String::from("12.500000 WETH"),
                }],
                token_out: vec![TokenAmountDto {
                    asset: weth_eth,
                    amount_raw: String::from("12500000000000000000"),
                    display: String::from("12.500000 WETH"),
                }],
                min_amount_out: None,
                source_span: None,
            },
            FlowNode {
                idx: GraphIdx(2),
                label: String::from("Across v3 depositV3 (Mainnet -> Base)"),
                kind: FlowNodeKind::Bridge,
                chain: Chain::EthereumMainnet,
                position_id: None,
                pool_id: None,
                wave: 0,
                bundle_id: Some(1),
                stage: Stage::Transaction,
                state: NodeStateDto::Ready,
                token_in: vec![TokenAmountDto {
                    asset: weth_eth,
                    amount_raw: String::from("12500000000000000000"),
                    display: String::from("12.500000 WETH"),
                }],
                token_out: vec![TokenAmountDto {
                    asset: weth_base,
                    amount_raw: String::from("12498100000000000000"),
                    display: String::from("12.498100 WETH"),
                }],
                min_amount_out: None,
                source_span: None,
            },
            FlowNode {
                idx: GraphIdx(3),
                label: String::from("Claim AERO Incentives (Independent Base Pre-Async)"),
                kind: FlowNodeKind::Claim,
                chain: Chain::Base,
                position_id: Some(PositionId::new("base_aero_gauge").map_err(|e| format!("{e}"))?),
                pool_id: None,
                wave: b2_wave,
                bundle_id: Some(2),
                stage: Stage::Transaction,
                state: NodeStateDto::Ready,
                token_in: Vec::new(),
                token_out: vec![TokenAmountDto {
                    asset: aero_base,
                    amount_raw: String::from("148200000000000000000"),
                    display: String::from("148.200000 AERO"),
                }],
                min_amount_out: None,
                source_span: None,
            },
            FlowNode {
                idx: GraphIdx(4),
                label: String::from("Mint wstETH + Enter Beefy CLM Vault"),
                kind: FlowNodeKind::Deposit,
                chain: Chain::Base,
                position_id: Some(
                    PositionId::new("eth_stack.beefy_clm").map_err(|e| format!("{e}"))?,
                ),
                pool_id: None,
                wave: 1,
                bundle_id: Some(3),
                stage: Stage::Transaction,
                state: NodeStateDto::Ready,
                token_in: vec![TokenAmountDto {
                    asset: weth_base,
                    amount_raw: String::from("12498100000000000000"),
                    display: String::from("12.498100 WETH"),
                }],
                token_out: vec![TokenAmountDto {
                    asset: beefy_base,
                    amount_raw: String::from("11428100000000000000"),
                    display: String::from("11.428100 mooAeroCLM"),
                }],
                min_amount_out: None,
                source_span: None,
            },
            FlowNode {
                idx: GraphIdx(5),
                label: String::from("Pendle v4 Router Mint PT-aBasWstETH"),
                kind: FlowNodeKind::Deposit,
                chain: Chain::Base,
                position_id: Some(
                    PositionId::new("eth_stack.pendle_pt").map_err(|e| format!("{e}"))?,
                ),
                pool_id: None,
                wave: 1,
                bundle_id: Some(3),
                stage: Stage::Transaction,
                state: NodeStateDto::Ready,
                token_in: vec![TokenAmountDto {
                    asset: beefy_base,
                    amount_raw: String::from("11428100000000000000"),
                    display: String::from("11.428100 mooAeroCLM"),
                }],
                token_out: vec![TokenAmountDto {
                    asset: pt_base,
                    amount_raw: String::from("11428100000000000000"),
                    display: String::from("11.428100 PT-aBasWstETH"),
                }],
                min_amount_out: None,
                source_span: None,
            },
            FlowNode {
                idx: GraphIdx(6),
                label: String::from("Terminal HpmPostConditionGuard STATICCALL (FC-10)"),
                kind: FlowNodeKind::Assert,
                chain: Chain::Base,
                position_id: None,
                pool_id: None,
                wave: 1,
                bundle_id: Some(3),
                stage: Stage::Transaction,
                state: NodeStateDto::Ready,
                token_in: Vec::new(),
                token_out: Vec::new(),
                min_amount_out: None,
                source_span: None,
            },
        ];

        let edges = vec![
            FlowEdge {
                from: GraphIdx(0),
                to: GraphIdx(1),
                kind: DependencyKind::RuntimeBinding,
                asset: Some(weth_eth),
                amount_raw: Some(String::from("12500000000000000000")),
                base_value_raw: Some(String::from("42660560000")),
            },
            FlowEdge {
                from: GraphIdx(1),
                to: GraphIdx(2),
                kind: DependencyKind::TokenFlow,
                asset: Some(weth_eth),
                amount_raw: Some(String::from("12500000000000000000")),
                base_value_raw: Some(String::from("42660560000")),
            },
            FlowEdge {
                from: GraphIdx(2),
                to: GraphIdx(4),
                kind: DependencyKind::AsyncBridgeArrival,
                asset: Some(weth_base),
                amount_raw: Some(String::from("12498100000000000000")),
                base_value_raw: Some(String::from("42654160000")),
            },
            FlowEdge {
                from: GraphIdx(4),
                to: GraphIdx(5),
                kind: DependencyKind::RuntimeBinding,
                asset: Some(wsteth_base),
                amount_raw: Some(String::from("11428100000000000000")),
                base_value_raw: Some(String::from("42589120000")),
            },
            FlowEdge {
                from: GraphIdx(5),
                to: GraphIdx(6),
                kind: DependencyKind::ResourceOrder,
                asset: None,
                amount_raw: None,
                base_value_raw: None,
            },
        ];

        let bundles = vec![
            AtomicBundle {
                bundle_id: 1,
                execution_id: B256::from_slice(blake3::hash(b"hpm.fixture.02.b1").as_bytes()),
                wave: 0,
                chain: Chain::EthereumMainnet,
                target: ExecutionTarget::Weiroll,
                sender: SYNTH_OWNER,
                executor: SYNTH_EXECUTOR,
                node_indices: vec![GraphIdx(0), GraphIdx(1), GraphIdx(2)],
                required_boundaries: Vec::new(),
                calldata_hash: B256::from_slice(blake3::hash(b"hpm.fixture.02.b1.cd").as_bytes()),
                approval_digest: B256::from_slice(blake3::hash(b"hpm.fixture.02.b1.ap").as_bytes()),
                simulation: None,
            },
            AtomicBundle {
                bundle_id: 2,
                execution_id: B256::from_slice(blake3::hash(b"hpm.fixture.02.b2").as_bytes()),
                wave: b2_wave,
                chain: Chain::Base,
                target: ExecutionTarget::Multicall3,
                sender: SYNTH_OWNER,
                executor: SYNTH_EXECUTOR,
                node_indices: vec![GraphIdx(3)],
                required_boundaries: b2_boundaries,
                calldata_hash: B256::from_slice(blake3::hash(b"hpm.fixture.02.b2.cd").as_bytes()),
                approval_digest: B256::from_slice(blake3::hash(b"hpm.fixture.02.b2.ap").as_bytes()),
                simulation: None,
            },
            AtomicBundle {
                bundle_id: 3,
                execution_id: B256::from_slice(blake3::hash(b"hpm.fixture.02.b3").as_bytes()),
                wave: 1,
                chain: Chain::Base,
                target: ExecutionTarget::Makina {
                    dialect: MakinaDialect::MakinaCoreV2,
                },
                sender: SYNTH_OWNER,
                executor: SYNTH_EXECUTOR,
                node_indices: vec![GraphIdx(4), GraphIdx(5), GraphIdx(6)],
                required_boundaries: vec![BoundaryId(1)],
                calldata_hash: B256::from_slice(blake3::hash(b"hpm.fixture.02.b3.cd").as_bytes()),
                approval_digest: B256::from_slice(blake3::hash(b"hpm.fixture.02.b3.ap").as_bytes()),
                simulation: None,
            },
        ];

        let boundary = AsyncBoundary {
            boundary_id: 1,
            from_wave: 0,
            to_wave: 1,
            source_chain: Chain::EthereumMainnet,
            dest_chain: Chain::Base,
            bridge_protocol: String::from("across_v3"),
            source_bundle_id: 1,
            dependent_bundle_ids: dependent_bundles,
            expected_arrival_p50_secs: 18,
            expected_arrival_p95_secs: 65,
            requires_fresh_resimulation: true,
            requires_explicit_approval: true,
            status: AsyncBoundaryStatus::Pending,
        };

        Ok(PlanResponse {
            schema_version: String::from(SCHEMA_VERSION),
            plan_id: match strategy {
                AsyncExecutionStrategy::ParallelPreAsync => plan_id_parallel,
                AsyncExecutionStrategy::SequentialSourceFirst => plan_id_seq,
            },
            async_strategy: strategy,
            base_currency: base_usdc,
            dag: ExecutionDag {
                nodes,
                edges,
                atomic_bundles: bundles,
                async_boundaries: vec![boundary],
            },
            optimization_summary: OptimizationSummary {
                pooled_reads_count: 6,
                coalesced_approvals_count: 2,
                netted_flows: vec![NettedFlowRecord {
                    chain: Chain::EthereumMainnet,
                    asset: weth_eth,
                    netted_amount_raw: String::from("5400000000000000000"),
                    supplier_position: PositionId::new("eth_rebalance_out")
                        .map_err(|e| format!("{e}"))?,
                    consumer_position: PositionId::new("eth_funding_root")
                        .map_err(|e| format!("{e}"))?,
                }],
                merged_swap_groups: 3,
                eliminated_bridges_count: 1,
                estimated_gas_saved_units: 248_600,
                estimated_slippage_saved_base_raw: String::from("41200000"),
            },
            simulations: vec![
                BundleSimulationRef {
                    bundle_id: 1,
                    execution_id: B256::from_slice(blake3::hash(b"hpm.fixture.02.b1").as_bytes()),
                    passed: true,
                },
                BundleSimulationRef {
                    bundle_id: 2,
                    execution_id: B256::from_slice(blake3::hash(b"hpm.fixture.02.b2").as_bytes()),
                    passed: true,
                },
                BundleSimulationRef {
                    bundle_id: 3,
                    execution_id: B256::from_slice(blake3::hash(b"hpm.fixture.02.b3").as_bytes()),
                    passed: false,
                },
            ],
            diagnostics: DiagnosticEnvelope::new(),
            can_approve: false,
        })
    };

    let preview_dv = DualValuationDto::from_domain(&DualValuation {
        base_currency: base_usdc,
        mark_outcome: ValuationOutcome::Valued,
        unwind_outcome: ValuationOutcome::Valued,
        onchain_mark_base: Some(String::from("42804010000")),
        swap_realizable_base: Some(String::from("42630500000")),
        joint_realizable_base: Some(String::from("42692150000")),
        inefficiency_gap_base: Some(String::from("173510000")),
        inefficiency_gap_bps: Some(41),
        friction_breakdown: FrictionBreakdown {
            slippage_base: String::from("134200000"),
            protocol_exit_fees_base: String::from("34490000"),
            gas_cost_base: String::from("4820000"),
            unexplained_leak_base: String::from("0"),
        },
        status: InefficiencyStatus::Nominal,
        completeness: ValuationCompleteness::Complete,
    });

    let lowered_abi_calls: [&str; 7] = [
        "WETH9.deposit{value: 12500000000000000000}()",
        "ConvexRouteMerger.executeBatch(legs: 3, tokenOut: 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2, minOut: 12500000000000000000)",
        "AcrossV3SpokePool.depositV3(depositor: 0x7a93...2A38, recipient: 0x7a93...2A38, inputToken: WETH, outputToken: WETH_BASE, inputAmount: 12500000000000000000, outputAmount: 12498100000000000000, destinationChainId: 8453)",
        "AerodromeCLGauge.getReward(account: 0x7a93...2A38)",
        "BeefyClmVault.deposit(amount0: 6249050000000000000, amount1: 5179050000000000000, minShares: 11428100000000000000)",
        "PendleRouterV4.mintPyFromToken(receiver: 0x7a93...2A38, YT: 0xE00b...7b81, minPyOut: 11428100000000000000, input: mooAeroCLM)",
        "HpmPostConditionGuard.verifyAll(deadline: 1795876320, codeChecks: 7, balanceFloors: 2, healthChecks: 1)",
    ];

    let mut parallel_resp = PlanApiResponse::from_domain(
        &make_dag(AsyncExecutionStrategy::ParallelPreAsync)?,
        program_id,
        preview_dv.clone(),
        None,
    );
    let mut sequential_resp = PlanApiResponse::from_domain(
        &make_dag(AsyncExecutionStrategy::SequentialSourceFirst)?,
        program_id,
        preview_dv,
        None,
    );
    for (node, abi) in parallel_resp
        .dag
        .nodes
        .iter_mut()
        .zip(lowered_abi_calls.iter())
    {
        node.abi_call = Some(String::from(*abi));
    }
    for (node, abi) in sequential_resp
        .dag
        .nodes
        .iter_mut()
        .zip(lowered_abi_calls.iter())
    {
        node.abi_call = Some(String::from(*abi));
    }

    Ok(serde_json::json!({
        "schema_version": SCHEMA_VERSION,
        "scenario": "rail_map_multiwave_fc07",
        "frozen_unix_secs": FROZEN_UNIX_SECS,
        "parallel_pre_async": parallel_resp,
        "sequential_source_first": sequential_resp
    }))
}

// ============================================================================
// Fixture 03: Strata 4-Layer Nested Position (ETH -> WETH -> Beefy CLM -> Pendle v4 PT)
// ============================================================================

#[expect(
    clippy::too_many_lines,
    reason = "builds authentic 4-layer nested ClaimGraph + PortfolioSnapshot via hpm_accounting::build_portfolio_snapshot"
)]
fn build_fixture_03_strata_4layer() -> Result<serde_json::Value, String> {
    let base_usdc = usdc_base_asset();
    let policy = DualValuationPolicy::standard(Bps::new(250).map_err(|e| format!("{e}"))?, 5);
    let dv = |mark: u64, real: u64, slip: u64, fee: u64| -> Result<DualValuation, String> {
        compute_dual_valuation(
            base_usdc,
            Known::Known(U256::from(mark)),
            &UnwindValuationInput::Executable {
                net_realizable_base: U256::from(real),
                joint_realizable_base: Some(U256::from(real)),
                exit_capacity_cap_base: None,
                slippage_base: U256::from(slip),
                protocol_exit_fees_base: U256::from(fee),
                gas_cost_base: U256::from(1_200_000u64),
            },
            policy,
        )
        .map_err(|e| format!("{e}"))
    };

    // Outer Layer 3 (Held): Pendle v4 PT-aBasWstETH
    let pendle_root = CustodyRootKey {
        chain: Chain::Base,
        owner: SYNTH_OWNER,
        protocol: ProtocolId::PendleV4,
        receipt_asset: AssetId::erc20(Chain::Base, PENDLE_PT_BASE),
        token_id: None,
    };
    let layer3 = PositionLayerSpec {
        position_id: PositionId::new("strata.pendle_v4_pt").map_err(|e| format!("{e}"))?,
        label: String::from("Pendle v4 PT-mooAeroCLM (25DEC2026)"),
        chain: Chain::Base,
        protocol: ProtocolId::PendleV4,
        layer_depth: 3,
        layer_kind: String::from("yield_tokenization"),
        claim: OwnershipClaim {
            root: pendle_root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(11_428_100_000_000_000_000u128),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::Held,
            pledged_into: None,
            mark_value_base: U256::from(42_589_120_000u64),
            realizable_value_base: U256::from(42_418_400_000u64),
        },
        attribution: LayerAttribution {
            principal: SignedU256::positive(U256::from(39_800_000_000u64)),
            native_yield: SignedU256::positive(U256::from(1_280_000_000u64)),
            swap_fees: SignedU256::ZERO,
            incentive_emissions: SignedU256::ZERO,
            borrow_interest_paid: SignedU256::ZERO,
            protocol_fees_paid: SignedU256::positive(U256::from(18_000_000u64)),
            gas_fees_paid: SignedU256::positive(U256::from(2_680_000u64)),
            price_move_and_il: SignedU256::positive(U256::from(329_000_000u64)),
            realized_pnl: SignedU256::ZERO,
            unrealized_pnl: SignedU256::positive(U256::from(2_304_120_000u64)),
        },
        dual_valuation: dv(42_589_120_000, 42_418_400_000, 142_000_000, 27_520_000)?,
        health: Some(Health::NoDebt),
        risk_flags: vec![String::from("pendle_maturity_27d")],
        children: Vec::new(),
    };

    // Layer 2 (LookThroughOnly): Beefy CLM ERC-20 Wrapper over Aerodrome Slipstream
    let beefy_root = CustodyRootKey {
        chain: Chain::Base,
        owner: SYNTH_OWNER,
        protocol: ProtocolId::BeefyClm,
        receipt_asset: AssetId::erc20(Chain::Base, BEEFY_CLM_VAULT),
        token_id: None,
    };
    let layer2 = PositionLayerSpec {
        position_id: PositionId::new("strata.beefy_clm").map_err(|e| format!("{e}"))?,
        label: String::from("Beefy CLM ERC-20 Wrapper (Aerodrome Slipstream WETH/wstETH)"),
        chain: Chain::Base,
        protocol: ProtocolId::BeefyClm,
        layer_depth: 2,
        layer_kind: String::from("clmm_vault_wrapper"),
        claim: OwnershipClaim {
            root: beefy_root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(11_428_100_000_000_000_000u128),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::LookThroughOnly,
            pledged_into: Some(pendle_root),
            mark_value_base: U256::from(42_589_120_000u64),
            realizable_value_base: U256::from(42_418_400_000u64),
        },
        attribution: LayerAttribution {
            principal: SignedU256::positive(U256::from(39_800_000_000u64)),
            native_yield: SignedU256::ZERO,
            swap_fees: SignedU256::positive(U256::from(612_000_000u64)),
            incentive_emissions: SignedU256::positive(U256::from(485_000_000u64)),
            borrow_interest_paid: SignedU256::ZERO,
            protocol_fees_paid: SignedU256::positive(U256::from(24_000_000u64)),
            gas_fees_paid: SignedU256::positive(U256::from(3_600_000u64)),
            price_move_and_il: SignedU256::ZERO,
            realized_pnl: SignedU256::positive(U256::from(485_000_000u64)),
            unrealized_pnl: SignedU256::positive(U256::from(1_044_800_000u64)),
        },
        dual_valuation: dv(42_589_120_000, 42_418_400_000, 142_000_000, 27_520_000)?,
        health: Some(Health::NoDebt),
        risk_flags: vec![String::from("clmm_narrow_tick_band")],
        children: vec![layer3],
    };

    // Layer 1 (LookThroughOnly): WETH Base
    let weth_root = CustodyRootKey {
        chain: Chain::Base,
        owner: SYNTH_OWNER,
        protocol: ProtocolId::Weth,
        receipt_asset: AssetId::erc20(Chain::Base, WETH_BASE),
        token_id: None,
    };
    let layer1 = PositionLayerSpec {
        position_id: PositionId::new("strata.weth_base").map_err(|e| format!("{e}"))?,
        label: String::from("Wrapped Ether (WETH9 on Base)"),
        chain: Chain::Base,
        protocol: ProtocolId::Weth,
        layer_depth: 1,
        layer_kind: String::from("wrapped_native"),
        claim: OwnershipClaim {
            root: weth_root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(12_498_100_000_000_000_000u128),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::LookThroughOnly,
            pledged_into: Some(beefy_root),
            mark_value_base: U256::from(42_589_120_000u64),
            realizable_value_base: U256::from(42_418_400_000u64),
        },
        attribution: LayerAttribution {
            principal: SignedU256::positive(U256::from(39_800_000_000u64)),
            native_yield: SignedU256::positive(U256::from(140_000_000u64)),
            gas_fees_paid: SignedU256::positive(U256::from(2_400_000u64)),
            unrealized_pnl: SignedU256::positive(U256::from(460_400_000u64)),
            ..LayerAttribution::default()
        },
        dual_valuation: dv(42_589_120_000, 42_418_400_000, 142_000_000, 27_520_000)?,
        health: None,
        risk_flags: Vec::new(),
        children: vec![layer2],
    };

    // Layer 0 (LookThroughOnly funding root): Native ETH -> WETH -> Beefy CLM -> Pendle v4 PT
    let eth_root = CustodyRootKey {
        chain: Chain::Base,
        owner: SYNTH_OWNER,
        protocol: ProtocolId::Weth,
        receipt_asset: AssetId::native(Chain::Base),
        token_id: None,
    };
    let layer0 = PositionLayerSpec {
        position_id: PositionId::new("strata.eth_funding_root").map_err(|e| format!("{e}"))?,
        label: String::from("ETH Funding Root -> WETH -> Beefy CLM -> Pendle v4 PT"),
        chain: Chain::Base,
        protocol: ProtocolId::Weth,
        layer_depth: 0,
        layer_kind: String::from("funding_root"),
        claim: OwnershipClaim {
            root: eth_root,
            standard: ReceiptStandard::Native,
            observed_quantity: U256::from(12_500_000_000_000_000_000u128),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::LookThroughOnly,
            pledged_into: Some(weth_root),
            mark_value_base: U256::from(42_589_120_000u64),
            realizable_value_base: U256::from(42_418_400_000u64),
        },
        attribution: LayerAttribution {
            principal: SignedU256::positive(U256::from(39_800_000_000u64)),
            gas_fees_paid: SignedU256::positive(U256::from(6_200_000u64)),
            price_move_and_il: SignedU256::positive(U256::from(329_000_000u64)),
            unrealized_pnl: SignedU256::positive(U256::from(322_800_000u64)),
            ..LayerAttribution::default()
        },
        dual_valuation: dv(42_589_120_000, 42_418_400_000, 142_000_000, 27_520_000)?,
        health: None,
        risk_flags: Vec::new(),
        children: vec![layer1],
    };

    // Companion leveraged lending position showing active Health Factor (1.84)
    let aave_root = CustodyRootKey {
        chain: Chain::Base,
        owner: SYNTH_OWNER,
        protocol: ProtocolId::AaveV3,
        receipt_asset: AssetId::erc20(Chain::Base, AAVE_A_WETH),
        token_id: None,
    };
    let aave_pos = PositionLayerSpec {
        position_id: PositionId::new("lending.aave_v3_wsteth").map_err(|e| format!("{e}"))?,
        label: String::from("Aave v3 Base wstETH Collateral / USDC Debt"),
        chain: Chain::Base,
        protocol: ProtocolId::AaveV3,
        layer_depth: 0,
        layer_kind: String::from("lending_collateral"),
        claim: OwnershipClaim {
            root: aave_root,
            standard: ReceiptStandard::Erc20Fungible,
            observed_quantity: U256::from(8_500_000_000_000_000_000u128),
            exit_capacity_quantity: None,
            custody_mode: CustodyNodeMode::Held,
            pledged_into: None,
            mark_value_base: U256::from(31_400_000_000u64),
            realizable_value_base: U256::from(31_290_000_000u64),
        },
        attribution: LayerAttribution {
            principal: SignedU256::positive(U256::from(30_000_000_000u64)),
            native_yield: SignedU256::positive(U256::from(1_520_000_000u64)),
            borrow_interest_paid: SignedU256::positive(U256::from(120_000_000u64)),
            unrealized_pnl: SignedU256::positive(U256::from(1_400_000_000u64)),
            ..LayerAttribution::default()
        },
        dual_valuation: dv(31_400_000_000, 31_290_000_000, 88_000_000, 20_800_000)?,
        health: Some(Health::Ratio(
            Ratio::new(U256::from(18_400u64), U256::from(10_000u64)).map_err(|e| format!("{e}"))?,
        )),
        risk_flags: vec![String::from("variable_borrow_rate_412bps")],
        children: Vec::new(),
    };

    let input = PortfolioBuildInput {
        owner: SYNTH_OWNER,
        denom: DenomDisplaySpec {
            base_currency: base_usdc,
            decimals: 6,
            symbol: String::from("USDC"),
        },
        block_refs: vec![pinned_base_block()],
        observed_unix_ms: FROZEN_UNIX_MS,
        position_trees: vec![layer0, aave_pos],
        liabilities: Vec::new(),
        portfolio_joint_unwind_base: Some(U256::from(73_740_000_000u64)),
        policy,
    };

    let (snapshot, graph) =
        build_portfolio_snapshot(&input).map_err(|e| format!("strata snapshot failed: {e}"))?;
    let nav = graph
        .compute_deduplicated_nav()
        .map_err(|e| format!("claim graph nav failed: {e}"))?;
    let cg_dto = ClaimGraphSummaryDto::from_accounting(base_usdc, &nav);
    let dto = PortfolioSnapshotDto::from_domain(&snapshot, Some(cg_dto));

    Ok(serde_json::json!({
        "schema_version": SCHEMA_VERSION,
        "scenario": "strata_4layer_nested_fc09",
        "frozen_unix_secs": FROZEN_UNIX_SECS,
        "portfolio": dto
    }))
}

// ============================================================================
// Fixture 04: Ledger Wall 520-Position Multi-Chain Fleet
// ============================================================================

/// Strictly chain-accurate `(chain, protocol, layer_kind, receipt_asset, market_label)` specs:
/// ZERO cross-chain mismatches (e.g., never AERO on Optimism, never OP/USDC on Ethereum!).
const FLEET_CHAIN_PROTOCOLS: [(Chain, &str, &str, Address, &str); 28] = [
    // Base (9)
    (
        Chain::Base,
        "pendle_v4",
        "yield_tokenization",
        PENDLE_PT_BASE,
        "PT-mooAeroCLM 25DEC2026",
    ),
    (
        Chain::Base,
        "beefy_clm",
        "clmm_vault_wrapper",
        BEEFY_CLM_VAULT,
        "mooAeroCLM WETH/wstETH",
    ),
    (
        Chain::Base,
        "aerodrome_slipstream",
        "clmm_dex",
        AERO_BASE,
        "Slipstream WETH/USDC",
    ),
    (
        Chain::Base,
        "aave_v3",
        "lending_collateral",
        AAVE_A_WETH,
        "aBasWETH Collateral",
    ),
    (
        Chain::Base,
        "morpho_blue",
        "isolated_lending",
        USDC_BASE,
        "Moonwell Flagship USDC",
    ),
    (
        Chain::Base,
        "moonwell",
        "lending_market",
        WETH_BASE,
        "mWETH Supply",
    ),
    (
        Chain::Base,
        "uniswap_v4",
        "clmm_dex",
        WSTETH_BASE,
        "wstETH/ETH 1bp",
    ),
    (
        Chain::Base,
        "beefy_v7",
        "erc4626_vault",
        USDC_BASE,
        "mooAero USDC/cbBTC",
    ),
    (
        Chain::Base,
        "spectra_v2",
        "yield_tokenization",
        WSTETH_BASE,
        "PT-sw-wstETH 29DEC2026",
    ),
    // Ethereum Mainnet (8)
    (
        Chain::EthereumMainnet,
        "lido",
        "lst_lrt",
        WSTETH_MAINNET,
        "wstETH Staked ETH",
    ),
    (
        Chain::EthereumMainnet,
        "aave_v3",
        "lending_collateral",
        WETH_MAINNET,
        "aEthWETH Collateral",
    ),
    (
        Chain::EthereumMainnet,
        "morpho_blue",
        "isolated_lending",
        USDC_MAINNET,
        "Steakhouse USDC Vault",
    ),
    (
        Chain::EthereumMainnet,
        "curve_ng",
        "stableswap_dex",
        USDC_MAINNET,
        "crvUSD/USDC Pool",
    ),
    (
        Chain::EthereumMainnet,
        "balancer_v3",
        "weighted_dex",
        WSTETH_MAINNET,
        "wstETH/WETH Boosted",
    ),
    (
        Chain::EthereumMainnet,
        "pendle_v4",
        "yield_tokenization",
        WSTETH_MAINNET,
        "PT-wstETH 25DEC2026",
    ),
    (
        Chain::EthereumMainnet,
        "uniswap_v4",
        "clmm_dex",
        WETH_MAINNET,
        "ETH/USDC 5bp",
    ),
    (
        Chain::EthereumMainnet,
        "makina",
        "erc4626_vault",
        USDC_MAINNET,
        "Makina Core USDC",
    ),
    // Optimism (6 — VELO/Velodrome only, ZERO AERO!)
    (
        Chain::Optimism,
        "velodrome_cl",
        "clmm_dex",
        VELO_OP,
        "Velodrome CL WETH/USDC",
    ),
    (
        Chain::Optimism,
        "aave_v3",
        "lending_collateral",
        WETH_OP,
        "aOptWETH Collateral",
    ),
    (
        Chain::Optimism,
        "beefy_clm",
        "clmm_vault_wrapper",
        WETH_OP,
        "mooVeloCLM WETH/wstETH",
    ),
    (
        Chain::Optimism,
        "beefy_v7",
        "erc4626_vault",
        USDC_OP,
        "mooVelo USDC/USDT",
    ),
    (
        Chain::Optimism,
        "uniswap_v4",
        "clmm_dex",
        WETH_OP,
        "WETH/OP 30bp",
    ),
    (
        Chain::Optimism,
        "moonwell",
        "lending_market",
        USDC_OP,
        "mUSDC Supply",
    ),
    // Arbitrum One (5)
    (
        Chain::ArbitrumOne,
        "pendle_v4",
        "yield_tokenization",
        WSTETH_ARB,
        "PT-wstETH 25DEC2026",
    ),
    (
        Chain::ArbitrumOne,
        "aave_v3",
        "lending_collateral",
        WETH_ARB,
        "aArbWETH Collateral",
    ),
    (
        Chain::ArbitrumOne,
        "curve_ng",
        "stableswap_dex",
        USDC_ARB,
        "2pool USDC/USDT",
    ),
    (
        Chain::ArbitrumOne,
        "balancer_v3",
        "weighted_dex",
        WSTETH_ARB,
        "wstETH/WETH Pool",
    ),
    (
        Chain::ArbitrumOne,
        "uniswap_v4",
        "clmm_dex",
        WETH_ARB,
        "WETH/USDC 5bp",
    ),
];

/// Two-digit ASCII decimal lookup table (`"00"`..`"99"`) for branch-light base-10 formatting.
const DIGIT_PAIRS: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// Stack-formats a decimal `u64` directly into `buf` with native 64-bit math and zero allocations.
fn push_u64(buf: &mut Vec<u8>, mut value: u64) {
    let mut digits = [0u8; 20];
    let mut pos = digits.len();
    while value >= 100 {
        let rem = usize::try_from(value % 100).unwrap_or(0).saturating_mul(2);
        value /= 100;
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            digits.get_mut(pos..pos.saturating_add(2)),
            DIGIT_PAIRS.get(rem..rem.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
        }
    }
    if value >= 10 {
        let rem = usize::try_from(value).unwrap_or(0).saturating_mul(2);
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            digits.get_mut(pos..pos.saturating_add(2)),
            DIGIT_PAIRS.get(rem..rem.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
        }
    } else {
        pos = pos.saturating_sub(1);
        let d = u8::try_from(value).unwrap_or(0);
        if let Some(slot) = digits.get_mut(pos) {
            *slot = b'0'.saturating_add(d);
        }
    }
    if let Some(slice) = digits.get(pos..) {
        buf.extend_from_slice(slice);
    }
}

/// Stack-formats a decimal `u128` directly into `buf`, dispatching `<= u64::MAX` to native
/// 64-bit formatting and splitting larger values into 18-digit `u64` chunks.
fn push_u128(buf: &mut Vec<u8>, value: u128) {
    const CHUNK: u128 = 1_000_000_000_000_000_000;
    if let Ok(small) = u64::try_from(value) {
        push_u64(buf, small);
        return;
    }
    let hi = value / CHUNK;
    let lo = u64::try_from(value % CHUNK).unwrap_or(0);
    push_u128(buf, hi);
    push_u64_zero_padded(buf, lo, 18);
}

/// Stack-formats a decimal `u64` zero-padded to at least `min_width` digits (up to 20).
fn push_u64_zero_padded(buf: &mut Vec<u8>, mut value: u64, min_width: usize) {
    let mut digits = [b'0'; 24];
    let mut pos = digits.len();
    while value >= 100 {
        let rem = usize::try_from(value % 100).unwrap_or(0).saturating_mul(2);
        value /= 100;
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            digits.get_mut(pos..pos.saturating_add(2)),
            DIGIT_PAIRS.get(rem..rem.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
        }
    }
    if value >= 10 {
        let rem = usize::try_from(value).unwrap_or(0).saturating_mul(2);
        pos = pos.saturating_sub(2);
        if let (Some(dst), Some(src)) = (
            digits.get_mut(pos..pos.saturating_add(2)),
            DIGIT_PAIRS.get(rem..rem.saturating_add(2)),
        ) {
            dst.copy_from_slice(src);
        }
    } else {
        pos = pos.saturating_sub(1);
        let d = u8::try_from(value).unwrap_or(0);
        if let Some(slot) = digits.get_mut(pos) {
            *slot = b'0'.saturating_add(d);
        }
    }
    let width = digits.len().saturating_sub(pos);
    let start = pos.saturating_sub(min_width.saturating_sub(width));
    if let Some(slice) = digits.get(start..) {
        buf.extend_from_slice(slice);
    }
}

/// Stack-formats a decimal `usize` zero-padded to at least `min_width` digits.
fn push_usize_zero_padded(buf: &mut Vec<u8>, value: usize, min_width: usize) {
    push_u64_zero_padded(buf, u64::try_from(value).unwrap_or(0), min_width);
}

/// Appends a 6-decimal USDC display string (`"{whole}.{cents:02} USDC"`) with zero allocations.
fn push_usdc_display(buf: &mut Vec<u8>, raw: u128) {
    let cents_idx = if let Ok(small) = u64::try_from(raw) {
        push_u64(buf, small / 1_000_000);
        usize::try_from((small % 1_000_000) / 10_000).unwrap_or(0)
    } else {
        push_u128(buf, raw / 1_000_000);
        usize::try_from((raw % 1_000_000) / 10_000).unwrap_or(0)
    };
    buf.push(b'.');
    let pair = cents_idx.saturating_mul(2);
    if let Some(src) = DIGIT_PAIRS.get(pair..pair.saturating_add(2)) {
        buf.extend_from_slice(src);
    }
    buf.extend_from_slice(b" USDC");
}

#[inline]
const fn swar_needs_json_escape(word: u64) -> bool {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    let ctrl = word.wrapping_sub(0x2020_2020_2020_2020) & !word & HI;
    let q_xor = word ^ 0x2222_2222_2222_2222;
    let quote = q_xor.wrapping_sub(LO) & !q_xor & HI;
    let b_xor = word ^ 0x5c5c_5c5c_5c5c_5c5c;
    let slash = b_xor.wrapping_sub(LO) & !b_xor & HI;
    (ctrl | quote | slash) != 0
}

#[inline]
fn push_i64(buf: &mut Vec<u8>, value: i64) {
    if value < 0 {
        buf.push(b'-');
    }
    push_u64(buf, value.unsigned_abs());
}

/// Appends RFC 8259 JSON string content (without surrounding quotes) using SWAR chunked scanning
/// and bulk slice copies, matching `serde_json` byte-for-byte.
fn push_json_str_body(buf: &mut Vec<u8>, text: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut run_start = 0usize;
    let mut pos = 0usize;
    while pos < len {
        let Some(rem) = bytes.get(pos..) else { break };
        let (chunks, _) = rem.as_chunks::<8>();
        for &chunk in chunks {
            if swar_needs_json_escape(u64::from_ne_bytes(chunk)) {
                break;
            }
            pos = pos.saturating_add(8);
        }
        while let Some(&b) = bytes.get(pos) {
            if b == b'"' || b == b'\\' || b < 0x20 {
                if let Some(clean) = bytes.get(run_start..pos) {
                    buf.extend_from_slice(clean);
                }
                match b {
                    b'"' => buf.extend_from_slice(b"\\\""),
                    b'\\' => buf.extend_from_slice(b"\\\\"),
                    0x08 => buf.extend_from_slice(b"\\b"),
                    0x0c => buf.extend_from_slice(b"\\f"),
                    b'\n' => buf.extend_from_slice(b"\\n"),
                    b'\r' => buf.extend_from_slice(b"\\r"),
                    b'\t' => buf.extend_from_slice(b"\\t"),
                    _ => {
                        buf.extend_from_slice(b"\\u00");
                        let hi = usize::from(b >> 4);
                        let lo = usize::from(b & 0x0f);
                        if let (Some(&h), Some(&l)) = (HEX.get(hi), HEX.get(lo)) {
                            buf.push(h);
                            buf.push(l);
                        }
                    }
                }
                pos = pos.saturating_add(1);
                run_start = pos;
                break;
            }
            pos = pos.saturating_add(1);
        }
    }
    if let Some(tail) = bytes.get(run_start..) {
        buf.extend_from_slice(tail);
    }
}

/// Compact zero-DOM pretty-JSON buffer writer (2-space indentation matching `serde_json`).
struct PrettyJsonBuf(Vec<u8>);

impl PrettyJsonBuf {
    const SPACES: &'static [u8; 20] = b"                    ";

    fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    #[inline]
    fn raw(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    #[inline]
    fn indent(&mut self, n: usize) {
        if let Some(sp) = Self::SPACES.get(..n) {
            self.0.extend_from_slice(sp);
        }
    }

    #[inline]
    fn key(&mut self, ind: usize, k: &str) {
        self.indent(ind);
        self.0.push(b'"');
        self.0.extend_from_slice(k.as_bytes());
        self.0.extend_from_slice(b"\": ");
    }

    #[inline]
    fn quoted(&mut self, s: &str) {
        self.0.push(b'"');
        push_json_str_body(&mut self.0, s);
        self.0.push(b'"');
    }

    #[inline]
    fn sf(&mut self, ind: usize, k: &str, v: &str) {
        self.key(ind, k);
        self.quoted(v);
        self.raw(b",\n");
    }

    #[inline]
    fn sl(&mut self, ind: usize, k: &str, v: &str) {
        self.key(ind, k);
        self.quoted(v);
        self.0.push(b'\n');
    }

    #[inline]
    fn osf(&mut self, ind: usize, k: &str, v: Option<&str>) {
        self.key(ind, k);
        if let Some(s) = v {
            self.quoted(s);
        } else {
            self.raw(b"null");
        }
        self.raw(b",\n");
    }

    #[inline]
    fn osl(&mut self, ind: usize, k: &str, v: Option<&str>) {
        self.key(ind, k);
        if let Some(s) = v {
            self.quoted(s);
        } else {
            self.raw(b"null");
        }
        self.0.push(b'\n');
    }

    #[inline]
    fn uf(&mut self, ind: usize, k: &str, v: u64) {
        self.key(ind, k);
        push_u64(&mut self.0, v);
        self.raw(b",\n");
    }

    #[inline]
    fn ul(&mut self, ind: usize, k: &str, v: u64) {
        self.key(ind, k);
        push_u64(&mut self.0, v);
        self.0.push(b'\n');
    }

    #[inline]
    fn zf(&mut self, ind: usize, k: &str, v: usize) {
        self.uf(ind, k, u64::try_from(v).unwrap_or(u64::MAX));
    }

    #[inline]
    fn zl(&mut self, ind: usize, k: &str, v: usize) {
        self.ul(ind, k, u64::try_from(v).unwrap_or(u64::MAX));
    }

    #[inline]
    fn ouf(&mut self, ind: usize, k: &str, v: Option<u64>) {
        self.key(ind, k);
        if let Some(n) = v {
            push_u64(&mut self.0, n);
        } else {
            self.raw(b"null");
        }
        self.raw(b",\n");
    }

    #[inline]
    fn oif(&mut self, ind: usize, k: &str, v: Option<i64>) {
        self.key(ind, k);
        if let Some(n) = v {
            push_i64(&mut self.0, n);
        } else {
            self.raw(b"null");
        }
        self.raw(b",\n");
    }

    fn str_arr(&mut self, ind: usize, k: &str, items: &[String]) {
        self.key(ind, k);
        if items.is_empty() {
            self.raw(b"[],\n");
            return;
        }
        self.raw(b"[\n");
        let item_ind = ind.saturating_add(2);
        for (i, item) in items.iter().enumerate() {
            self.indent(item_ind);
            self.quoted(item);
            self.raw(if i.saturating_add(1) < items.len() {
                b",\n"
            } else {
                b"\n"
            });
        }
        self.indent(ind);
        self.raw(b"],\n");
    }

    #[inline]
    fn close_item(&mut self, ind: usize, idx: usize, len: usize) {
        self.indent(ind);
        self.raw(if idx.saturating_add(1) < len {
            b"},\n"
        } else {
            b"}\n"
        });
    }
}

fn encode_fixture_manifest_json(manifest: &FixtureManifest) -> Vec<u8> {
    let mut w = PrettyJsonBuf::with_capacity(4_096);
    w.raw(b"{\n");
    w.sf(2, "schema_version", &manifest.schema_version);
    w.uf(2, "frozen_clock_unix_secs", manifest.frozen_clock_unix_secs);
    w.sf(2, "frozen_clock_iso", &manifest.frozen_clock_iso);
    w.zf(2, "fixture_count", manifest.fixture_count);
    w.key(2, "files");
    if manifest.files.is_empty() {
        w.raw(b"[]\n}\n");
        return w.0;
    }
    w.raw(b"[\n");
    for (i, e) in manifest.files.iter().enumerate() {
        w.raw(b"    {\n");
        w.sf(6, "file", &e.file);
        w.sf(6, "scenario", &e.scenario);
        w.zf(6, "bytes", e.bytes);
        w.sl(6, "sha256", &e.sha256);
        w.close_item(4, i, manifest.files.len());
    }
    w.raw(b"  ]\n}\n");
    w.0
}

/// Writes a canonical alphabetically ordered `SignedBaseAmountWire` JSON object at `indent`.
fn push_signed_wire_json(
    buf: &mut Vec<u8>,
    indent: &[u8],
    denom: &[u8],
    sign: Option<u8>,
    raw: u128,
) {
    buf.extend_from_slice(b"{\n");
    buf.extend_from_slice(indent);
    buf.extend_from_slice(b"  \"denom\": \"");
    buf.extend_from_slice(denom);
    buf.extend_from_slice(b"\",\n");
    buf.extend_from_slice(indent);
    buf.extend_from_slice(b"  \"display\": \"");
    if let Some(ch) = sign {
        buf.push(ch);
    }
    push_usdc_display(buf, raw);
    buf.extend_from_slice(b"\",\n");
    buf.extend_from_slice(indent);
    buf.extend_from_slice(b"  \"raw_signed\": \"");
    if let Some(ch) = sign {
        buf.push(ch);
    }
    push_u128(buf, raw);
    buf.extend_from_slice(b"\"\n");
    buf.extend_from_slice(indent);
    buf.push(b'}');
}

/// Writes a canonical alphabetically ordered `DualValuationDto` JSON object for an executable
/// unwind (`mark >= real`) using the exact canonical `hpm_kernel::inefficiency_gap_bps_u128`
/// and `hpm_accounting::classify_spread_status` functions.
fn push_executable_dual_valuation_json(
    buf: &mut Vec<u8>,
    indent: &[u8],
    base_currency: &[u8],
    mark: u128,
    real: u128,
    policy: DualValuationPolicy,
) -> Result<(), String> {
    let gap = mark.saturating_sub(real);
    let slip = gap.saturating_mul(75) / 100;
    let exit_fees = gap.saturating_mul(20) / 100;
    let gas = gap.saturating_mul(5) / 100;
    let unexplained = gap.saturating_sub(slip.saturating_add(exit_fees).saturating_add(gas));
    let bps = inefficiency_gap_bps_u128(mark, real).map_err(|e| format!("fleet gap bps: {e}"))?;
    let status = inefficiency_status_str(classify_spread_status(bps, policy));
    let valued = valuation_outcome_str(ValuationOutcome::Valued);
    let complete = completeness_str(ValuationCompleteness::Complete);

    buf.extend_from_slice(b"{\n");
    buf.extend_from_slice(indent);
    buf.extend_from_slice(b"  \"base_currency\": \"");
    buf.extend_from_slice(base_currency);
    buf.extend_from_slice(b"\",\n");
    buf.extend_from_slice(indent);
    buf.extend_from_slice(b"  \"completeness\": \"");
    buf.extend_from_slice(complete.as_bytes());
    buf.extend_from_slice(b"\",\n");
    buf.extend_from_slice(indent);
    buf.extend_from_slice(b"  \"friction_breakdown\": {\n");
    buf.extend_from_slice(indent);
    buf.extend_from_slice(b"    \"gas_cost_base\": \"");
    push_u128(buf, gas);
    buf.extend_from_slice(b"\",\n");
    buf.extend_from_slice(indent);
    buf.extend_from_slice(b"    \"protocol_exit_fees_base\": \"");
    push_u128(buf, exit_fees);
    buf.extend_from_slice(b"\",\n");
    buf.extend_from_slice(indent);
    buf.extend_from_slice(b"    \"slippage_base\": \"");
    push_u128(buf, slip);
    buf.extend_from_slice(b"\",\n");
    buf.extend_from_slice(indent);
    buf.extend_from_slice(b"    \"unexplained_leak_base\": \"");
    push_u128(buf, unexplained);
    buf.extend_from_slice(b"\"\n");
    buf.extend_from_slice(indent);
    buf.extend_from_slice(b"  },\n");
    buf.extend_from_slice(indent);
    buf.extend_from_slice(b"  \"inefficiency_gap_base\": \"");
    push_u128(buf, gap);
    buf.extend_from_slice(b"\",\n");
    buf.extend_from_slice(indent);
    buf.extend_from_slice(b"  \"inefficiency_gap_bps\": ");
    push_u64(buf, u64::from(bps));
    buf.extend_from_slice(b",\n");
    buf.extend_from_slice(indent);
    buf.extend_from_slice(b"  \"joint_realizable_base\": \"");
    push_u128(buf, real);
    buf.extend_from_slice(b"\",\n");
    buf.extend_from_slice(indent);
    buf.extend_from_slice(b"  \"mark_outcome\": \"");
    buf.extend_from_slice(valued.as_bytes());
    buf.extend_from_slice(b"\",\n");
    buf.extend_from_slice(indent);
    buf.extend_from_slice(b"  \"onchain_mark_base\": \"");
    push_u128(buf, mark);
    buf.extend_from_slice(b"\",\n");
    buf.extend_from_slice(indent);
    buf.extend_from_slice(b"  \"status\": \"");
    buf.extend_from_slice(status.as_bytes());
    buf.extend_from_slice(b"\",\n");
    buf.extend_from_slice(indent);
    buf.extend_from_slice(b"  \"swap_realizable_base\": \"");
    push_u128(buf, real);
    buf.extend_from_slice(b"\",\n");
    buf.extend_from_slice(indent);
    buf.extend_from_slice(b"  \"unwind_outcome\": \"");
    buf.extend_from_slice(valued.as_bytes());
    buf.extend_from_slice(b"\"\n");
    buf.extend_from_slice(indent);
    buf.push(b'}');
    Ok(())
}

/// Writes a canonical alphabetically ordered `BlockRefDto` JSON object at 6-space indent.
fn push_block_ref_json(buf: &mut Vec<u8>, b: &BlockRefDto) {
    buf.extend_from_slice(b"      {\n        \"chain\": \"");
    push_json_str_body(buf, &b.chain);
    buf.extend_from_slice(b"\",\n        \"chain_id\": ");
    push_u64(buf, b.chain_id);
    buf.extend_from_slice(b",\n        \"hash\": \"");
    push_json_str_body(buf, &b.hash);
    buf.extend_from_slice(b"\",\n        \"number\": ");
    push_u64(buf, b.number);
    buf.extend_from_slice(b",\n        \"parent_hash\": \"");
    push_json_str_body(buf, &b.parent_hash);
    buf.extend_from_slice(b"\",\n        \"state_root\": \"");
    push_json_str_body(buf, &b.state_root);
    buf.extend_from_slice(b"\",\n        \"timestamp\": ");
    push_u64(buf, b.timestamp);
    buf.extend_from_slice(b"\n      }");
}

/// Deterministic protocol-stratified base yield rate in bps for fleet position emission.
fn fleet_proto_base_yield_bps(proto_slug: &str) -> u64 {
    match proto_slug {
        "lido" => 260,
        "aave_v3" => 340,
        "curve_ng" => 410,
        "moonwell" => 480,
        "balancer_v3" => 540,
        "morpho_blue" => 610,
        "makina" => 670,
        "uniswap_v4" => 730,
        "beefy_v7" => 790,
        "spectra_v2" => 840,
        "pendle_v4" => 890,
        "velodrome_cl" => 1_010,
        "aerodrome_slipstream" => 1_090,
        "beefy_clm" => 1_180,
        _ => 500,
    }
}

/// Running portfolio totals accumulated while streaming fleet positions.
#[derive(Default)]
struct FleetTotals {
    mark: u128,
    real: u128,
    principal: u128,
    yield_accrued: u128,
    fees: u128,
}

/// Streams a single canonical alphabetically ordered `PositionNodeDto` JSON entry directly into
/// `buf` with zero intermediate heap allocations and updates `totals`.
#[expect(
    clippy::too_many_lines,
    reason = "single-pass canonical pretty-JSON emitter for one fleet PositionNodeDto with exact field order"
)]
fn push_fleet_position_json(
    buf: &mut Vec<u8>,
    i: usize,
    base_usdc_bytes: &[u8],
    receipt_asset_strs: &[String],
    policy: DualValuationPolicy,
    totals: &mut FleetTotals,
) -> Result<(), String> {
    let i_u64 = u64::try_from(i).unwrap_or(0);
    let spec_idx = i % FLEET_CHAIN_PROTOCOLS.len();
    let (chain, proto_slug, layer_kind, receipt_addr, market_label) =
        FLEET_CHAIN_PROTOCOLS.get(spec_idx).copied().unwrap_or((
            Chain::Base,
            "pendle_v4",
            "yield_tokenization",
            PENDLE_PT_BASE,
            "PT-mooAeroCLM 25DEC2026",
        ));
    let receipt_asset_bytes = receipt_asset_strs
        .get(spec_idx)
        .map_or(base_usdc_bytes, String::as_bytes);

    let mark_usdc: u64 =
        2_500_000_000u64.saturating_add((i_u64.wrapping_mul(271_913_000)) % 142_500_000_000);
    let gap_bps: u64 = if i.is_multiple_of(43) {
        310
    } else if i.is_multiple_of(17) {
        145
    } else {
        12u64.saturating_add((i_u64.wrapping_mul(7)) % 39)
    };
    let gap_usdc = mark_usdc.saturating_mul(gap_bps) / 10_000;
    let real_usdc = mark_usdc.saturating_sub(gap_usdc);
    let yield_rate_bps =
        fleet_proto_base_yield_bps(proto_slug).saturating_add((i_u64.wrapping_mul(37)) % 185);
    let yield_usdc = mark_usdc.saturating_mul(yield_rate_bps) / 10_000;
    let principal_usdc = mark_usdc.saturating_sub(yield_usdc);
    let fee_usdc: u64 = 1_200_000u64.saturating_add((i_u64 % 7).saturating_mul(350_000));

    totals.mark = totals.mark.saturating_add(u128::from(mark_usdc));
    totals.real = totals.real.saturating_add(u128::from(real_usdc));
    totals.principal = totals.principal.saturating_add(u128::from(principal_usdc));
    totals.yield_accrued = totals.yield_accrued.saturating_add(u128::from(yield_usdc));
    totals.fees = totals.fees.saturating_add(u128::from(fee_usdc));

    let hf_bps = if layer_kind.contains("lending") {
        Some(if i.is_multiple_of(43) {
            12_400u32
        } else {
            16_500u32.saturating_add(u32::try_from((i % 9) * 450).unwrap_or(0))
        })
    } else {
        None
    };
    let spread_flag: Option<&[u8]> = if gap_bps >= 250 {
        Some(b"high_exit_friction")
    } else if gap_bps >= 100 {
        Some(b"elevated_spread")
    } else {
        None
    };
    let hf_flag: Option<&[u8]> = hf_bps
        .is_some_and(|hf| hf < 13_500)
        .then_some(b"health_factor_watch");

    let one_based = i.saturating_add(1);
    let receipt_qty = synthetic_receipt_quantity_u128(receipt_addr, mark_usdc);

    buf.extend_from_slice(b"      {\n        \"accrued_yield_base\": ");
    push_signed_wire_json(
        buf,
        b"        ",
        base_usdc_bytes,
        Some(b'+'),
        u128::from(yield_usdc),
    );
    buf.extend_from_slice(b",\n        \"base_currency\": \"");
    buf.extend_from_slice(base_usdc_bytes);
    buf.extend_from_slice(b"\",\n        \"chain\": \"");
    buf.extend_from_slice(chain.slug().as_bytes());
    buf.extend_from_slice(b"\",\n        \"children\": [],\n        \"dual_valuation\": ");
    push_executable_dual_valuation_json(
        buf,
        b"        ",
        base_usdc_bytes,
        u128::from(mark_usdc),
        u128::from(real_usdc),
        policy,
    )?;
    buf.extend_from_slice(b",\n        \"fees_base\": ");
    push_signed_wire_json(
        buf,
        b"        ",
        base_usdc_bytes,
        Some(b'-'),
        u128::from(fee_usdc),
    );
    buf.extend_from_slice(b",\n        \"health_factor_bps\": ");
    if let Some(hf) = hf_bps {
        push_u64(buf, u64::from(hf));
    } else {
        buf.extend_from_slice(b"null");
    }
    buf.extend_from_slice(b",\n        \"incentives_base\": ");
    push_signed_wire_json(buf, b"        ", base_usdc_bytes, None, 0);
    buf.extend_from_slice(b",\n        \"is_look_through_only\": false,\n        \"label\": \"");
    push_json_str_body(buf, market_label);
    buf.extend_from_slice(" · pos-".as_bytes());
    push_usize_zero_padded(buf, one_based, 3);
    buf.extend_from_slice(b"\",\n        \"layer_depth\": ");
    push_u64(buf, u64::from(u8::try_from(i % 4).unwrap_or(0)));
    buf.extend_from_slice(b",\n        \"layer_kind\": \"");
    buf.extend_from_slice(layer_kind.as_bytes());
    buf.extend_from_slice(b"\",\n        \"position_id\": \"fleet_");
    push_usize_zero_padded(buf, one_based, 4);
    buf.push(b'_');
    buf.extend_from_slice(chain.slug().as_bytes());
    buf.push(b'_');
    buf.extend_from_slice(proto_slug.as_bytes());
    buf.extend_from_slice(b"\",\n        \"principal_base\": ");
    push_signed_wire_json(
        buf,
        b"        ",
        base_usdc_bytes,
        None,
        u128::from(principal_usdc),
    );
    buf.extend_from_slice(b",\n        \"protocol\": \"");
    buf.extend_from_slice(proto_slug.as_bytes());
    buf.extend_from_slice(b"\",\n        \"realized_pnl_base\": ");
    push_signed_wire_json(buf, b"        ", base_usdc_bytes, None, 0);
    buf.extend_from_slice(b",\n        \"receipt_asset\": \"");
    buf.extend_from_slice(receipt_asset_bytes);
    buf.extend_from_slice(b"\",\n        \"receipt_quantity_raw\": \"");
    push_u128(buf, receipt_qty);
    buf.extend_from_slice(b"\",\n        \"risk_flags\": ");
    match (spread_flag, hf_flag) {
        (None, None) => buf.extend_from_slice(b"[]"),
        (Some(f1), None) | (None, Some(f1)) => {
            buf.extend_from_slice(b"[\n          \"");
            buf.extend_from_slice(f1);
            buf.extend_from_slice(b"\"\n        ]");
        }
        (Some(f1), Some(f2)) => {
            buf.extend_from_slice(b"[\n          \"");
            buf.extend_from_slice(f1);
            buf.extend_from_slice(b"\",\n          \"");
            buf.extend_from_slice(f2);
            buf.extend_from_slice(b"\"\n        ]");
        }
    }
    buf.extend_from_slice(b",\n        \"unrealized_pnl_base\": ");
    push_signed_wire_json(
        buf,
        b"        ",
        base_usdc_bytes,
        Some(b'+'),
        u128::from(yield_usdc),
    );
    buf.extend_from_slice(
        b",\n        \"yield_breakdown\": [\n          {\n            \"amount_base\": ",
    );
    push_signed_wire_json(
        buf,
        b"            ",
        base_usdc_bytes,
        Some(b'+'),
        u128::from(yield_usdc),
    );
    buf.extend_from_slice(
        b",\n            \"kind\": \"native_yield\",\n            \"source_asset\": null\n          }\n        ]\n      }",
    );
    Ok(())
}

/// Streams the complete canonical pretty-printed JSON payload for the `fleet_count`-position
/// Ledger Wall fixture directly into one pre-sized `Vec<u8>`, eliminating ~21,000 intermediate
/// DTO/string allocations while preserving byte-exact equality with `serde_json::to_writer_pretty`.
fn encode_fixture_04_ledger_wall_json(fleet_count: usize) -> Result<Vec<u8>, String> {
    let base_usdc = usdc_base_asset();
    let base_usdc_str = format!("{base_usdc}");
    let base_usdc_bytes = base_usdc_str.as_bytes();
    let policy = DualValuationPolicy::standard(Bps::new(250).map_err(|e| format!("{e}"))?, 5);
    let receipt_asset_strs: Vec<String> = FLEET_CHAIN_PROTOCOLS
        .iter()
        .map(|&(chain, _, _, addr, _)| format!("{}", AssetId::erc20(chain, addr)))
        .collect();
    let owner_checksum = SYNTH_OWNER.to_checksum(None);
    let mainnet_ref = BlockRefDto::from_domain(pinned_mainnet_block());
    let base_ref = BlockRefDto::from_domain(pinned_base_block());
    let complete = completeness_str(ValuationCompleteness::Complete);

    let mut buf = Vec::with_capacity(fleet_count.saturating_mul(2_750).saturating_add(4_096));
    buf.extend_from_slice(b"{\n  \"frozen_unix_secs\": ");
    push_u64(&mut buf, FROZEN_UNIX_SECS);
    buf.extend_from_slice(b",\n  \"portfolio\": {\n    \"base_currency\": \"");
    buf.extend_from_slice(base_usdc_bytes);
    buf.extend_from_slice(b"\",\n    \"block_refs\": [\n");
    push_block_ref_json(&mut buf, &mainnet_ref);
    buf.extend_from_slice(b",\n");
    push_block_ref_json(&mut buf, &base_ref);
    buf.extend_from_slice(b"\n    ],\n    \"completeness\": \"");
    buf.extend_from_slice(complete.as_bytes());
    buf.extend_from_slice(b"\",\n    \"observed_unix_ms\": ");
    push_u64(&mut buf, FROZEN_UNIX_MS);
    buf.extend_from_slice(b",\n    \"owner\": \"");
    buf.extend_from_slice(owner_checksum.as_bytes());
    buf.extend_from_slice(b"\",\n    \"positions\": ");

    let mut totals = FleetTotals::default();
    if fleet_count == 0 {
        buf.extend_from_slice(b"[]");
    } else {
        buf.extend_from_slice(b"[\n");
        for i in 0..fleet_count {
            if i > 0 {
                buf.extend_from_slice(b",\n");
            }
            push_fleet_position_json(
                &mut buf,
                i,
                base_usdc_bytes,
                &receipt_asset_strs,
                policy,
                &mut totals,
            )?;
        }
        buf.extend_from_slice(b"\n    ]");
    }

    buf.extend_from_slice(b",\n    \"schema_version\": \"");
    buf.extend_from_slice(SCHEMA_VERSION.as_bytes());
    buf.extend_from_slice(b"\",\n    \"total_accrued_yield_base\": ");
    push_signed_wire_json(
        &mut buf,
        b"    ",
        base_usdc_bytes,
        Some(b'+'),
        totals.yield_accrued,
    );
    buf.extend_from_slice(b",\n    \"total_dual_valuation\": ");
    push_executable_dual_valuation_json(
        &mut buf,
        b"    ",
        base_usdc_bytes,
        totals.mark,
        totals.real,
        policy,
    )?;
    buf.extend_from_slice(b",\n    \"total_fees_base\": ");
    push_signed_wire_json(&mut buf, b"    ", base_usdc_bytes, Some(b'-'), totals.fees);
    buf.extend_from_slice(b",\n    \"total_incentives_base\": ");
    push_signed_wire_json(&mut buf, b"    ", base_usdc_bytes, None, 0);
    buf.extend_from_slice(b",\n    \"total_principal_base\": ");
    push_signed_wire_json(&mut buf, b"    ", base_usdc_bytes, None, totals.principal);
    buf.extend_from_slice(b",\n    \"total_realized_pnl_base\": ");
    push_signed_wire_json(&mut buf, b"    ", base_usdc_bytes, None, 0);
    buf.extend_from_slice(b",\n    \"total_unrealized_pnl_base\": ");
    push_signed_wire_json(
        &mut buf,
        b"    ",
        base_usdc_bytes,
        Some(b'+'),
        totals.yield_accrued,
    );
    buf.extend_from_slice(b"\n  },\n  \"position_count\": ");
    push_u128(&mut buf, u128::try_from(fleet_count).unwrap_or(0));
    buf.extend_from_slice(
        b",\n  \"risk_flag_descriptions\": {\n    \"elevated_spread\": \"Elevated mark-to-exit spread: realizable unwind friction (100-249 bps) requires Tier-2 caution confirmation.\",\n    \"health_factor_watch\": \"Health factor watch: lending collateral ratio (HF < 1.35) is approaching liquidation buffer thresholds.\",\n    \"high_exit_friction\": \"High exit friction: simulated unwind spread (>= 250 bps) exceeds the active RiskMandate ceiling.\"\n  },\n  \"scenario\": \"ledger_wall_fleet_520\",\n  \"schema_version\": \"",
    );
    buf.extend_from_slice(SCHEMA_VERSION.as_bytes());
    buf.extend_from_slice(b"\"\n}\n");
    Ok(buf)
}

fn write_fixture_04_ledger_wall_520(out_dir: &Path) -> Result<FixtureManifestEntry, String> {
    const FLEET_COUNT: usize = 520;
    let bytes = encode_fixture_04_ledger_wall_json(FLEET_COUNT)?;
    write_fixture_bytes(
        out_dir,
        "04-ledger-wall-fleet-500.json",
        "Ledger Wall 520-position multi-chain fleet",
        bytes,
    )
}

// ============================================================================
// Fixture 05: Historical Analytics TWR/MWR/Lots Reconciliation
// ============================================================================

fn write_checkpoint_row_json(w: &mut PrettyJsonBuf, r: &HistoricalCheckpointRowDto) {
    w.raw(b"        {\n");
    w.sf(10, "block_hash", &r.block_hash);
    w.uf(10, "block_number", r.block_number);
    w.sf(10, "chain", &r.chain);
    w.sf(10, "completeness", &r.completeness);
    w.oif(10, "cumulative_mwr_bps", r.cumulative_mwr_bps);
    w.oif(10, "cumulative_twr_bps", r.cumulative_twr_bps);
    w.sf(
        10,
        "external_cashflow_base_raw",
        &r.external_cashflow_base_raw,
    );
    w.sf(10, "gas_fees_base_raw", &r.gas_fees_base_raw);
    w.sf(10, "incentives_base_raw", &r.incentives_base_raw);
    w.ouf(
        10,
        "inefficiency_gap_bps",
        r.inefficiency_gap_bps.map(u64::from),
    );
    w.ouf(10, "layer_depth", r.layer_depth.map(u64::from));
    w.sf(10, "native_yield_base_raw", &r.native_yield_base_raw);
    w.osf(
        10,
        "onchain_mark_base_raw",
        r.onchain_mark_base_raw.as_deref(),
    );
    w.osf(10, "position_id", r.position_id.as_deref());
    w.sf(10, "principal_base_raw", &r.principal_base_raw);
    w.osf(10, "protocol", r.protocol.as_deref());
    w.sf(10, "protocol_fees_base_raw", &r.protocol_fees_base_raw);
    w.sf(10, "realized_pnl_base_raw", &r.realized_pnl_base_raw);
    w.sf(10, "swap_fees_base_raw", &r.swap_fees_base_raw);
    w.osf(
        10,
        "swap_realizable_base_raw",
        r.swap_realizable_base_raw.as_deref(),
    );
    w.uf(10, "timestamp_unix_secs", r.timestamp_unix_secs);
    w.sl(10, "unrealized_pnl_base_raw", &r.unrealized_pnl_base_raw);
}

fn encode_fixture_05_historical_analytics_json(
    a: &AnalyzeResponse,
    journal_events_count: usize,
) -> Vec<u8> {
    let cap = 16_384usize
        .saturating_add(a.export.series.len().saturating_mul(896))
        .saturating_add(a.reconciliation_csv.len().saturating_mul(2))
        .saturating_add(a.reconciliation_json.len().saturating_mul(2));
    let mut w = PrettyJsonBuf::with_capacity(cap);
    w.raw(b"{\n  \"analysis\": {\n");
    w.sf(4, "address", &a.address);
    w.sf(4, "chain", &a.chain);
    w.zf(
        4,
        "discovered_interactions_count",
        a.discovered_interactions_count,
    );
    w.zf(
        4,
        "discovered_positions_count",
        a.discovered_positions_count,
    );
    let e = &a.export;
    w.raw(b"    \"export\": {\n");
    w.sf(6, "address", &e.address);
    w.sf(6, "base_currency", &e.base_currency);
    w.sf(6, "cost_basis_method", &e.cost_basis_method);
    w.uf(6, "from_unix_secs", e.from_unix_secs);
    w.sf(6, "schema_version", &e.schema_version);
    w.raw(b"      \"series\": ");
    if e.series.is_empty() {
        w.raw(b"[],\n");
    } else {
        w.raw(b"[\n");
        for (i, row) in e.series.iter().enumerate() {
            write_checkpoint_row_json(&mut w, row);
            w.close_item(8, i, e.series.len());
        }
        w.raw(b"      ],\n");
    }
    let s = &e.summary;
    w.raw(b"      \"summary\": {\n");
    w.oif(8, "cumulative_mwr_bps", s.cumulative_mwr_bps);
    w.oif(8, "cumulative_twr_bps", s.cumulative_twr_bps);
    w.osf(8, "end_nav_base_raw", s.end_nav_base_raw.as_deref());
    w.uf(8, "max_drawdown_bps", u64::from(s.max_drawdown_bps));
    w.sf(
        8,
        "net_external_cashflow_base_raw",
        &s.net_external_cashflow_base_raw,
    );
    w.osf(8, "start_nav_base_raw", s.start_nav_base_raw.as_deref());
    w.osl(8, "total_pnl_base_raw", s.total_pnl_base_raw.as_deref());
    w.raw(b"      },\n");
    w.ul(6, "to_unix_secs", e.to_unix_secs);
    w.raw(b"    },\n");
    w.str_arr(4, "lot_accounting_warnings", &a.lot_accounting_warnings);
    w.raw(b"    \"lots\": ");
    if a.lots.is_empty() {
        w.raw(b"[],\n");
    } else {
        w.raw(b"[\n");
        for (i, lot) in a.lots.iter().enumerate() {
            w.raw(b"      {\n");
            w.uf(8, "acquired_unix_secs", lot.acquired_unix_secs);
            w.sf(8, "asset", &lot.asset);
            w.sf(8, "cost_basis_base_raw", &lot.cost_basis_base_raw);
            w.uf(8, "lot_id", lot.lot_id);
            w.sf(8, "original_quantity_raw", &lot.original_quantity_raw);
            w.sl(8, "remaining_quantity_raw", &lot.remaining_quantity_raw);
            w.close_item(6, i, a.lots.len());
        }
        w.raw(b"    ],\n");
    }
    w.sf(4, "reconciliation_csv", &a.reconciliation_csv);
    w.sf(4, "reconciliation_json", &a.reconciliation_json);
    w.sl(4, "schema_version", &a.schema_version);
    w.raw(b"  },\n");
    w.uf(2, "frozen_unix_secs", FROZEN_UNIX_SECS);
    w.zf(2, "journal_events_count", journal_events_count);
    w.sf(2, "scenario", "historical_analytics_reconcile");
    w.sl(2, "schema_version", SCHEMA_VERSION);
    w.0.push(b'}');
    w.0
}

#[expect(
    clippy::too_many_lines,
    reason = "builds 90-day multi-chain checkpoints with external deposits/withdrawals, honest Unpriced gap, LotLedger, and exact RFC 4180 CSV/JSON"
)]
fn build_fixture_05_historical_analytics_bytes() -> Result<Vec<u8>, String> {
    let base_usdc = usdc_base_asset();
    let day_secs: u64 = 86_400;
    // Strictly aligned to Q3/Q4 2026 window: 2026-09-01T00:00:00Z ..= 2026-11-28T14:30:00Z
    // Explicitly hits month boundaries 2026-09-01, 2026-10-01 (day 30), 2026-11-01 (day 61),
    // and the exact frozen end timestamp 2026-11-28T14:30:00Z!
    let start_ts = HISTORY_START_UNIX_SECS;
    let base_start_block =
        BASE_PINNED_BLOCK_NUMBER.saturating_sub(FROZEN_UNIX_SECS.saturating_sub(start_ts) / 2);
    let checkpoint_day_offsets: [u64; 30] = [
        0, 3, 6, 9, 12, 15, 18, 21, 24, 27, 30, 33, 36, 39, 42, 45, 48, 51, 54, 57, 61, 64, 67, 70,
        73, 76, 79, 82, 85, 87,
    ];
    let mut checkpoint_timestamps: Vec<u64> = checkpoint_day_offsets
        .iter()
        .map(|&days| start_ts.saturating_add(days.saturating_mul(day_secs)))
        .collect();
    checkpoint_timestamps.push(FROZEN_UNIX_SECS);

    let mut checkpoints: Vec<HistoricalCheckpointInput> =
        Vec::with_capacity(checkpoint_timestamps.len());
    let mut nav: u64 = 50_000_000_000; // 50,000 USDC starting principal
    let mut principal: u64 = 50_000_000_000;
    let mut cum_yield: u64 = 0;
    let mut cum_swap_fees: u64 = 0;
    let mut cum_incentives: u64 = 0;

    for (step_idx, &ts) in checkpoint_timestamps.iter().enumerate() {
        let step = u64::try_from(step_idx).unwrap_or(0);
        // Base 2-second block cadence from 50,390,700 (2026-09-01) -> 54,218,400 (2026-11-28T14:30Z)
        let block_num = base_start_block.saturating_add(ts.saturating_sub(start_ts) / 2);
        let blk = BlockRef {
            chain: Chain::Base,
            number: block_num,
            hash: B256::from_slice(
                blake3::hash(format!("hpm.fixture.05.base.block.{block_num}.hash").as_bytes())
                    .as_bytes(),
            ),
            parent_hash: B256::from_slice(
                blake3::hash(format!("hpm.fixture.05.base.block.{block_num}.parent").as_bytes())
                    .as_bytes(),
            ),
            state_root: B256::from_slice(
                blake3::hash(format!("hpm.fixture.05.base.block.{block_num}.state").as_bytes())
                    .as_bytes(),
            ),
            timestamp: ts,
        };

        // External cashflows: +25,000 USDC deposit on 2026-10-01 (step 10), -10,000 USDC withdrawal at step 22
        let ext_cf = if step == 10 {
            principal = principal.saturating_add(25_000_000_000);
            nav = nav.saturating_add(25_000_000_000);
            SignedU256::positive(U256::from(25_000_000_000u64))
        } else if step == 22 {
            principal = principal.saturating_sub(10_000_000_000);
            nav = nav.saturating_sub(10_000_000_000);
            SignedU256::negative(U256::from(10_000_000_000u64))
        } else {
            SignedU256::ZERO
        };

        // Honest Unpriced archive gap at step 16 (2026-10-19T00:00:00Z, NEVER head-backfilled!)
        if step == 16 {
            checkpoints.push(HistoricalCheckpointInput {
                block_ref: blk,
                onchain_mark_base: None,
                swap_realizable_base: None,
                external_cashflow_base: SignedU256::ZERO,
                principal_base: SignedU256::positive(U256::from(principal)),
                native_yield_base: SignedU256::positive(U256::from(cum_yield)),
                swap_fees_base: SignedU256::positive(U256::from(cum_swap_fees)),
                incentives_base: SignedU256::positive(U256::from(cum_incentives)),
                protocol_fees_base: SignedU256::positive(U256::from(
                    step.saturating_mul(2_000_000),
                )),
                gas_fees_base: SignedU256::positive(U256::from(step.saturating_mul(850_000))),
                realized_pnl_base: SignedU256::positive(U256::from(cum_incentives)),
                unrealized_pnl_base: SignedU256::positive(U256::from(
                    nav.saturating_sub(principal),
                )),
                completeness: ValuationCompleteness::Partial,
                position_layers: Vec::new(),
            });
            continue;
        }

        // Mild drawdown at steps 12..14, steady organic yield growth elsewhere
        let period_yield: u64 = 185_000_000;
        let period_fees: u64 = 62_000_000;
        let period_inc: u64 = 45_000_000;
        cum_yield = cum_yield.saturating_add(period_yield);
        cum_swap_fees = cum_swap_fees.saturating_add(period_fees);
        cum_incentives = cum_incentives.saturating_add(period_inc);

        if (12..=14).contains(&step) {
            nav = nav.saturating_sub(920_000_000);
        } else if step > 0 {
            nav = nav.saturating_add(period_yield + period_fees + period_inc);
        }

        let spread_bps: u64 = 28u64.saturating_add((step.wrapping_mul(5)) % 45);
        let unwind = nav.saturating_sub(nav.saturating_mul(spread_bps) / 10_000);

        checkpoints.push(HistoricalCheckpointInput {
            block_ref: blk,
            onchain_mark_base: Some(U256::from(nav)),
            swap_realizable_base: Some(U256::from(unwind)),
            external_cashflow_base: ext_cf,
            principal_base: SignedU256::positive(U256::from(principal)),
            native_yield_base: SignedU256::positive(U256::from(cum_yield)),
            swap_fees_base: SignedU256::positive(U256::from(cum_swap_fees)),
            incentives_base: SignedU256::positive(U256::from(cum_incentives)),
            protocol_fees_base: SignedU256::positive(U256::from(step.saturating_mul(2_000_000))),
            gas_fees_base: SignedU256::positive(U256::from(step.saturating_mul(850_000))),
            realized_pnl_base: SignedU256::positive(U256::from(cum_incentives)),
            unrealized_pnl_base: if nav >= principal {
                SignedU256::positive(U256::from(nav.saturating_sub(principal)))
            } else {
                SignedU256::negative(U256::from(principal.saturating_sub(nav)))
            },
            completeness: ValuationCompleteness::Complete,
            position_layers: Vec::new(),
        });
    }

    let export = build_historical_analytics_export(
        SYNTH_OWNER,
        base_usdc,
        CostBasisMethod::Fifo,
        &checkpoints,
    )
    .map_err(|e| format!("build_historical_analytics_export failed: {e}"))?;
    let csv = export_historical_csv(&export);
    let json = export_historical_json(&export)
        .map_err(|e| format!("export_historical_json failed: {e}"))?;

    let mut ledger = LotLedger::new(base_usdc, CostBasisMethod::Fifo);
    let pos_id = PositionId::new("strata.pendle_v4_pt").map_err(|e| format!("{e}"))?;
    let pt_asset = AssetId::erc20(Chain::Base, PENDLE_PT_BASE);
    ledger
        .record_acquisition(AcquisitionRequest {
            lot_id: String::from("lot-001"),
            position_id: pos_id.clone(),
            asset: pt_asset,
            timestamp_unix_secs: start_ts,
            quantity: U256::from(14_500_000_000_000_000_000u128),
            cost_base: U256::from(50_000_000_000u64),
            cash_flow_kind: CashFlowKind::ExternalDeposit,
        })
        .map_err(|e| format!("lot 1 failed: {e}"))?;
    ledger
        .record_acquisition(AcquisitionRequest {
            lot_id: String::from("lot-002"),
            position_id: pos_id.clone(),
            asset: pt_asset,
            timestamp_unix_secs: start_ts.saturating_add(30 * day_secs),
            quantity: U256::from(7_120_000_000_000_000_000u128),
            cost_base: U256::from(25_000_000_000u64),
            cash_flow_kind: CashFlowKind::ExternalDeposit,
        })
        .map_err(|e| format!("lot 2 failed: {e}"))?;
    // Step 22 (day 67): -10,000 USDC partial disposal relieving 2.90 PT from lot-001 via FIFO!
    let _disposal = ledger
        .record_disposal(&DisposalRequest {
            position_id: pos_id,
            asset: pt_asset,
            timestamp_unix_secs: start_ts.saturating_add(67 * day_secs),
            quantity: U256::from(2_900_000_000_000_000_000u128),
            proceeds_base: U256::from(10_000_000_000u64),
            specific_lot_id: None,
            cash_flow_kind: CashFlowKind::ExternalWithdrawal,
        })
        .map_err(|e| format!("step 22 disposal failed: {e}"))?;

    let lots: Vec<TaxLotDto> = ledger
        .open_lots()
        .into_iter()
        .enumerate()
        .map(|(idx, lot)| TaxLotDto {
            lot_id: u64::try_from(idx.saturating_add(1)).unwrap_or(u64::MAX),
            asset: format!("{}", lot.asset),
            acquired_unix_secs: lot.acquired_unix_secs,
            original_quantity_raw: format!("{}", lot.original_quantity),
            remaining_quantity_raw: format!("{}", lot.remaining_quantity),
            cost_basis_base_raw: format!("{}", lot.remaining_cost_base),
        })
        .collect();

    let response = AnalyzeResponse {
        schema_version: String::from(SCHEMA_VERSION),
        address: SYNTH_OWNER.to_checksum(None),
        chain: String::from(Chain::Base.slug()),
        discovered_positions_count: 4,
        discovered_interactions_count: 29,
        export: HistoricalAnalyticsExportDto::from_domain(&export),
        lots,
        lot_accounting_warnings: vec![String::from(
            "checkpoint 2026-10-19T00:00:00Z lacked canonical-block AaveV3Oracle pool pricing and was recorded honestly as partial without head-price backfill",
        )],
        reconciliation_csv: csv,
        reconciliation_json: json,
    };

    Ok(encode_fixture_05_historical_analytics_json(
        &response,
        ledger.journal().len(),
    ))
}

// ============================================================================
// Fixture 06: HpmPostConditionGuard Anomaly / Garnet Hazard Slab
// ============================================================================

#[expect(
    clippy::too_many_lines,
    reason = "constructs complete Garnet Hazard Slab SimulationReport with 3 Critical AnomalyAlerts, DecodedRevert, and RFC 9457 ProblemDetails"
)]
fn build_fixture_06_hazard_slab() -> Result<serde_json::Value, String> {
    let base_usdc = usdc_base_asset();
    let policy = DualValuationPolicy::standard(Bps::new(250).map_err(|e| format!("{e}"))?, 2);
    let dv_trap = compute_dual_valuation(
        base_usdc,
        Known::Known(U256::from(50_000_000_000u64)),
        &UnwindValuationInput::Executable {
            net_realizable_base: U256::from(48_440_000_000u64),
            joint_realizable_base: None,
            exit_capacity_cap_base: None,
            slippage_base: U256::from(140_000_000u64),
            protocol_exit_fees_base: U256::from(20_000_000u64),
            gas_cost_base: U256::from(5_000_000u64),
        },
        policy,
    )
    .map_err(|e| format!("dv_trap failed: {e}"))?;

    let plan_id = PlanId(B256::from_slice(
        blake3::hash(b"hpm.fixture.06.hazard.plan").as_bytes(),
    ));
    let exec_id = B256::from_slice(blake3::hash(b"hpm.fixture.06.hazard.exec").as_bytes());
    let digest = B256::from_slice(blake3::hash(b"hpm.fixture.06.hazard.digest").as_bytes());

    let report = SimulationReport {
        schema_version: String::from(SCHEMA_VERSION),
        plan_id,
        bundle_id: 1,
        block_ref: pinned_base_block(),
        success: false,
        revert_reason: Some(DecodedRevert {
            target: SYNTH_GUARD,
            selector: Some(String::from("0x79454b19")),
            reason: String::from(
                "HpmPostConditionGuard::BalanceFloorNotMet(token=0xE00b...7b81, expected>=49500000000, actual=48440000000)",
            ),
            raw_data_hex: String::from("0x79454b19"),
            source_span: None,
        }),
        token_deltas: vec![TokenDeltaDto {
            account: SYNTH_OWNER,
            asset: base_usdc,
            delta_raw_signed: String::from("-1560000000"),
            display: String::from("-1,560.00 USDC"),
        }],
        approval_deltas: vec![ApprovalDeltaDto {
            token: base_usdc,
            owner: SYNTH_OWNER,
            spender: SYNTH_ROGUE_SPENDER,
            previous_raw: String::from("0"),
            next_raw: format!("{}", U256::MAX),
        }],
        dual_valuation: dv_trap.clone(),
        gas_breakdown: GasBreakdown {
            chain: Chain::Base,
            tx_gas_used: 141_800,
            gas_limit: 250_000,
            base_fee_wei: String::from("8000000"),
            priority_fee_wei: String::from("2000000"),
            effective_gas_price_wei: String::from("10000000"),
            execution_fee_wei: String::from("1418000000000"),
            l1_data_fee_wei: String::from("81000000000000"),
            operator_fee_wei: String::from("980000000000"),
            total_native_fee_wei: String::from("83398000000000"),
            total_fee_base_raw: String::from("5000000"),
        },
        decoded_events: Vec::new(),
        state_diff_summary: StateDiffSummary {
            touched_accounts: 5,
            storage_writes: 8,
            emitted_logs: 2,
        },
        risk_alerts: vec![
            AnomalyAlert {
                alert_id: String::from("hazard_unlimited_approval"),
                severity: AlertSeverity::Critical,
                kind: AnomalyKind::UnexpectedApproval {
                    token: base_usdc,
                    spender: SYNTH_ROGUE_SPENDER,
                    allowance_raw: format!("{}", U256::MAX),
                    is_unlimited: true,
                },
                summary: String::from(
                    "CRITICAL: Unlimited ERC-20 approval (2^256-1) granted to unallowlisted spender 0x8b4E...48A2.",
                ),
                blocks_approval: true,
            },
            AnomalyAlert {
                alert_id: String::from("hazard_net_drain_312bps"),
                severity: AlertSeverity::Critical,
                kind: AnomalyKind::NetBaseValueDrain {
                    pre_base_raw: String::from("50000000000"),
                    post_base_raw: String::from("48440000000"),
                    loss_base_raw: String::from("1560000000"),
                    loss_bps: 312,
                    threshold_bps: 250,
                },
                summary: String::from(
                    "CRITICAL: Simulated net value drain of 312 bps (1,560.00 USDC) breaches RiskMandate cap of 250 bps.",
                ),
                blocks_approval: true,
            },
            AnomalyAlert {
                alert_id: String::from("hazard_codehash_drift"),
                severity: AlertSeverity::Critical,
                kind: AnomalyKind::UntrustedCodeExecution {
                    target: SYNTH_ROGUE_SPENDER,
                    call_type: String::from("DELEGATECALL"),
                    observed_codehash: B256::from_slice(
                        blake3::hash(b"hpm.fixture.06.untrusted.delegatecall.bytecode").as_bytes(),
                    ),
                },
                summary: String::from(
                    "CRITICAL: DELEGATECALL targeted unverified bytecode hash absent from contracts/manifest.toml.",
                ),
                blocks_approval: true,
            },
        ],
        approval_digest: digest,
        certificate: None,
    };

    let sim = SimulateResponse {
        schema_version: String::from(SCHEMA_VERSION),
        plan_id: format!("{:#x}", plan_id.0),
        execution_id: format!("{exec_id:#x}"),
        approval_digest: format!("{digest:#x}"),
        approval_digest_suffix: String::from("blocked"),
        confirmation_tier: String::from("blocked_hazard"),
        simulation_mode: String::from("live_fork"),
        guard_verified_onchain: true,
        can_approve: false,
        signable: false,
        report: SimulationReportDto::from_domain(&report),
        certificate: None,
        dual_valuation: DualValuationDto::from_domain(&dv_trap),
        claim_graph: ClaimGraphSummaryDto {
            base_currency: format!("{base_usdc}"),
            held_root_count: 1,
            excluded_look_through_count: 0,
            gross_mark_base: String::from("50000000000"),
            gross_realizable_base: String::from("48440000000"),
            total_liabilities_base: String::from("0"),
            net_mark_base: String::from("50000000000"),
            net_realizable_base: String::from("48440000000"),
            capacity_haircut_base: String::from("0"),
        },
        guard_pin_receipts: vec![GuardPinReceiptDto {
            guard_address: SYNTH_GUARD.to_checksum(None),
            mandatory_guard_call_index: 3,
            checks_digest: format!(
                "{:#x}",
                B256::from_slice(blake3::hash(b"hpm.fixture.06.guard").as_bytes())
            ),
            min_output_check_count: 1,
            health_check_count: 0,
            codehash_pin_count: 3,
            status: String::from("failed_revert"),
        }],
        unsigned_tx_count: 0,
    };

    let problem = build_problem(
        StatusCode::UNPROCESSABLE_ENTITY,
        DiagCode::E5010,
        "Scam/Drain Loss Guard Triggered",
        "Simulated realizable unwind drain of 312 bps and unlimited approval to 0x8b4E...48A2 blocked by HpmPostConditionGuard.",
        String::from("/v1/simulate"),
        String::from("4bf92f3577b34da6a3ce929d0e0e4736"),
        &[],
    );

    Ok(serde_json::json!({
        "schema_version": SCHEMA_VERSION,
        "scenario": "hazard_slab_guard_anomaly",
        "frozen_unix_secs": FROZEN_UNIX_SECS,
        "verdict_headline": "Do not sign.",
        "simulation": sim,
        "problem": problem
    }))
}

// ============================================================================
// Fixture 07: Score Editor ADR-025 35-Module Catalog + Real Compile & Diagnostics
// ============================================================================

fn write_source_span_json(w: &mut PrettyJsonBuf, sp: &SourceSpanDto, ind: usize) {
    let f = ind.saturating_add(2);
    w.raw(b"{\n");
    w.uf(f, "end", u64::from(sp.end));
    w.uf(f, "file_id", u64::from(sp.file_id));
    if sp.start_col.is_some() || sp.start_line.is_some() {
        w.uf(f, "start", u64::from(sp.start));
    } else {
        w.ul(f, "start", u64::from(sp.start));
    }
    if let Some(col) = sp.start_col {
        if sp.start_line.is_some() {
            w.uf(f, "start_col", u64::from(col));
        } else {
            w.ul(f, "start_col", u64::from(col));
        }
    }
    if let Some(line) = sp.start_line {
        w.ul(f, "start_line", u64::from(line));
    }
    w.indent(ind);
    w.0.push(b'}');
}

fn write_diagnostic_envelope_json(w: &mut PrettyJsonBuf, env: &DiagnosticEnvelopeDto) {
    w.raw(b"    \"diagnostics\": {\n      \"diagnostics\": ");
    if env.diagnostics.is_empty() {
        w.raw(b"[],\n");
    } else {
        w.raw(b"[\n");
        for (di, d) in env.diagnostics.iter().enumerate() {
            w.raw(b"        {\n");
            w.sf(10, "code", &d.code);
            w.osf(10, "help", d.help.as_deref());
            w.sf(10, "hpm_code", &d.hpm_code);
            w.raw(b"          \"labels\": ");
            if d.labels.is_empty() {
                w.raw(b"[],\n");
            } else {
                w.raw(b"[\n");
                for (li, l) in d.labels.iter().enumerate() {
                    w.raw(b"            {\n              \"is_primary\": ");
                    w.raw(if l.is_primary {
                        b"true,\n"
                    } else {
                        b"false,\n"
                    });
                    w.sf(14, "message", &l.message);
                    w.raw(b"              \"span\": ");
                    write_source_span_json(w, &l.span, 14);
                    w.0.push(b'\n');
                    w.close_item(12, li, d.labels.len());
                }
                w.raw(b"          ],\n");
            }
            w.sf(10, "message", &d.message);
            w.raw(b"          \"primary_span\": ");
            if let Some(ref ps) = d.primary_span {
                write_source_span_json(w, ps, 10);
            } else {
                w.raw(b"null");
            }
            w.raw(b",\n          \"remediations\": ");
            if d.remediations.is_empty() {
                w.raw(b"[],\n");
            } else {
                w.raw(b"[\n");
                for (ri, r) in d.remediations.iter().enumerate() {
                    w.raw(b"            {\n");
                    w.sf(14, "applicability", &r.applicability);
                    w.raw(b"              \"edits\": ");
                    if r.edits.is_empty() {
                        w.raw(b"[],\n");
                    } else {
                        w.raw(b"[\n");
                        for (ei, e) in r.edits.iter().enumerate() {
                            w.raw(b"                {\n");
                            w.sf(18, "replacement", &e.replacement);
                            w.raw(b"                  \"span\": ");
                            write_source_span_json(w, &e.span, 18);
                            w.0.push(b'\n');
                            w.close_item(16, ei, r.edits.len());
                        }
                        w.raw(b"              ],\n");
                    }
                    w.sl(14, "message", &r.message);
                    w.close_item(12, ri, d.remediations.len());
                }
                w.raw(b"          ],\n");
            }
            w.sl(10, "severity", &d.severity);
            w.close_item(8, di, env.diagnostics.len());
        }
        w.raw(b"      ],\n");
    }
    w.zf(6, "error_count", env.error_count);
    w.sf(6, "schema_version", &env.schema_version);
    w.zl(6, "warning_count", env.warning_count);
    w.raw(b"    },\n");
}

fn write_compile_actions_and_calls_json(w: &mut PrettyJsonBuf, resp: &CompileResponse) {
    w.raw(b"{\n    \"actions\": ");
    if resp.actions.is_empty() {
        w.raw(b"[],\n");
    } else {
        w.raw(b"[\n");
        for (i, a) in resp.actions.iter().enumerate() {
            w.raw(b"      {\n");
            w.sf(8, "chain", &a.chain);
            w.sf(8, "label", &a.label);
            w.uf(8, "node_id", u64::from(a.node_id));
            w.sf(8, "op", &a.op);
            w.sl(8, "stage", &a.stage);
            w.close_item(6, i, resp.actions.len());
        }
        w.raw(b"    ],\n");
    }
    w.raw(b"    \"contract_calls\": ");
    if resp.contract_calls.is_empty() {
        w.raw(b"[],\n");
    } else {
        w.raw(b"[\n");
        for (i, c) in resp.contract_calls.iter().enumerate() {
            w.raw(b"      {\n");
            w.zf(8, "arg_count", c.arg_count);
            w.sf(8, "chain", &c.chain);
            w.sf(8, "contract_alias", &c.contract_alias);
            w.osf(8, "encoded_calldata_hex", c.encoded_calldata_hex.as_deref());
            w.sf(8, "label", &c.label);
            w.osf(8, "method_name", c.method_name.as_deref());
            w.sf(8, "native_value_wei", &c.native_value_wei);
            w.uf(8, "node_id", u64::from(c.node_id));
            w.osf(8, "selector_hex", c.selector_hex.as_deref());
            w.sl(8, "target", &c.target);
            w.close_item(6, i, resp.contract_calls.len());
        }
        w.raw(b"    ],\n");
    }
}

fn write_compile_response_json(w: &mut PrettyJsonBuf, resp: &CompileResponse) {
    write_compile_actions_and_calls_json(w, resp);
    write_diagnostic_envelope_json(w, &resp.diagnostics);
    w.raw(b"    \"positions\": ");
    if resp.positions.is_empty() {
        w.raw(b"[],\n");
    } else {
        w.raw(b"[\n");
        for (i, p) in resp.positions.iter().enumerate() {
            w.raw(b"      {\n");
            w.sf(8, "base_currency", &p.base_currency);
            w.sf(8, "chain", &p.chain);
            w.sf(8, "custody_root", &p.custody_root);
            w.sf(8, "id", &p.id);
            w.uf(8, "layer_depth", u64::from(p.layer_depth));
            w.sf(8, "layer_kind", &p.layer_kind);
            w.sf(8, "owner", &p.owner);
            w.osf(8, "parent", p.parent.as_deref());
            w.osf(8, "pool_address", p.pool_address.as_deref());
            w.osf(8, "protocol", p.protocol.as_deref());
            w.sf(8, "receipt_asset", &p.receipt_asset);
            w.sf(8, "receipt_standard", &p.receipt_standard);
            w.osl(8, "underlying_protocol", p.underlying_protocol.as_deref());
            w.close_item(6, i, resp.positions.len());
        }
        w.raw(b"    ],\n");
    }
    w.osf(4, "program_id", resp.program_id.as_deref());
    w.str_arr(4, "protocols_used", &resp.protocols_used);
    if let Some(ref rendered) = resp.rendered_diagnostics {
        w.sf(4, "rendered_diagnostics", rendered);
    }
    w.sf(4, "schema_version", &resp.schema_version);
    w.raw(if resp.success {
        b"    \"success\": true,\n    \"workspace\": "
    } else {
        b"    \"success\": false,\n    \"workspace\": "
    });
    if let Some(ref ws) = resp.workspace {
        w.raw(b"{\n");
        w.sf(6, "async_strategy", &ws.async_strategy);
        w.osf(6, "base_currency", ws.base_currency.as_deref());
        w.sf(6, "default_backend", &ws.default_backend);
        w.osf(6, "default_owner", ws.default_owner.as_deref());
        w.sf(6, "name", &ws.name);
        w.sl(6, "schema_version", &ws.schema_version);
        w.raw(b"    }\n  }");
    } else {
        w.raw(b"null\n  }");
    }
}

fn write_protocol_catalog_json(w: &mut PrettyJsonBuf, cat: &ProtocolCatalogResponse) {
    w.raw(b"{\n");
    w.zf(4, "archetype_count", cat.archetype_count);
    w.zf(4, "catalog_module_count", cat.catalog_module_count);
    w.raw(b"    \"contract_bindings\": ");
    if cat.contract_bindings.is_empty() {
        w.raw(b"[],\n");
    } else {
        w.raw(b"[\n");
        for (i, b) in cat.contract_bindings.iter().enumerate() {
            w.raw(b"      {\n");
            w.sf(8, "abi_path", &b.abi_path);
            w.sf(8, "address", &b.address);
            w.uf(8, "chain_id", b.chain_id);
            w.sf(8, "codehash", &b.codehash);
            w.sf(8, "id", &b.id);
            w.sf(8, "protocol", &b.protocol);
            w.sf(8, "proxy_kind", &b.proxy_kind);
            w.uf(8, "tier", u64::from(b.tier));
            w.sl(8, "version", &b.version);
            w.close_item(6, i, cat.contract_bindings.len());
        }
        w.raw(b"    ],\n");
    }
    w.raw(b"    \"depends_on_dag\": ");
    if cat.depends_on_dag.is_empty() {
        w.raw(b"[],\n");
    } else {
        w.raw(b"[\n");
        for (i, e) in cat.depends_on_dag.iter().enumerate() {
            w.raw(b"      {\n");
            w.sf(8, "from_path", &e.from_path);
            w.sl(8, "to_path", &e.to_path);
            w.close_item(6, i, cat.depends_on_dag.len());
        }
        w.raw(b"    ],\n");
    }
    w.zf(4, "manifest_contracts_count", cat.manifest_contracts_count);
    w.zf(4, "module_count", cat.module_count);
    w.raw(b"    \"modules\": ");
    if cat.modules.is_empty() {
        w.raw(b"[],\n");
    } else {
        w.raw(b"[\n");
        for (i, m) in cat.modules.iter().enumerate() {
            w.raw(b"      {\n");
            w.str_arr(8, "depends_on", &m.depends_on);
            w.sf(8, "id", &m.id);
            w.sf(8, "import_snippet", &m.import_snippet);
            w.sf(8, "kind", &m.kind);
            w.sf(8, "path", &m.path);
            w.str_arr(8, "protocols", &m.protocols);
            w.sf(8, "sha256", &m.sha256);
            w.sl(8, "version", &m.version);
            w.close_item(6, i, cat.modules.len());
        }
        w.raw(b"    ],\n");
    }
    w.zf(4, "protocol_count", cat.protocol_count);
    w.zf(4, "protocol_module_count", cat.protocol_module_count);
    w.str_arr(4, "protocols", &cat.protocols);
    w.sf(4, "schema_version", &cat.schema_version);
    w.zl(
        4,
        "verified_contract_bindings_count",
        cat.verified_contract_bindings_count,
    );
    w.raw(b"  }");
}

fn encode_fixture_07_score_editor_catalog_json(
    catalog: &ProtocolCatalogResponse,
    starter_strategy_hcl: &str,
    valid_compile: &CompileResponse,
    diagnostic_sample_hcl: &str,
    diagnostic_compile: &CompileResponse,
) -> Vec<u8> {
    let cap = 24_576usize
        .saturating_add(catalog.contract_bindings.len().saturating_mul(384))
        .saturating_add(catalog.modules.len().saturating_mul(640))
        .saturating_add(starter_strategy_hcl.len().saturating_mul(2))
        .saturating_add(diagnostic_sample_hcl.len().saturating_mul(2));
    let mut w = PrettyJsonBuf::with_capacity(cap);
    w.raw(b"{\n  \"catalog\": ");
    write_protocol_catalog_json(&mut w, catalog);
    w.raw(b",\n  \"diagnostic_compile\": ");
    write_compile_response_json(&mut w, diagnostic_compile);
    w.raw(b",\n");
    w.sf(2, "diagnostic_sample_hcl", diagnostic_sample_hcl);
    w.uf(2, "frozen_unix_secs", FROZEN_UNIX_SECS);
    w.sf(2, "scenario", "score_editor_adr025_catalog");
    w.sf(2, "schema_version", SCHEMA_VERSION);
    w.sf(2, "starter_strategy_hcl", starter_strategy_hcl);
    w.raw(b"  \"valid_compile\": ");
    write_compile_response_json(&mut w, valid_compile);
    w.raw(b"\n}");
    w.0
}

#[expect(
    clippy::too_many_lines,
    reason = "compiles both valid 4-layer HCL strategy and broken diagnostic HCL sample against live ADR-025 protocol registry"
)]
fn build_fixture_07_score_editor_catalog_bytes(
    protocol_registry: &ProtocolModuleRegistry,
    contract_registry: &ContractRegistry,
) -> Result<(Vec<u8>, usize), String> {
    let weth_sha = sha_pin(protocol_registry, "protocols/weth/protocol.hcl")?;
    let clm_sha = sha_pin(protocol_registry, "protocols/beefy_clm/protocol.hcl")?;
    let pendle_sha = sha_pin(protocol_registry, "protocols/pendle_v4/protocol.hcl")?;

    let owner_checksum = SYNTH_OWNER.to_checksum(None);
    let valid_strategy = format!(
        r#"workspace "glacier_4layer_score" {{
  schema_version  = "1.0.0"
  default_backend = "multicall3"
  base_currency   = asset.usdc_base
  owner           = "{owner_checksum}"
}}

module "weth" {{
  source  = "protocols/weth/protocol.hcl"
  version = "1.0.0"
  sha256  = "{weth_sha}"
}}

module "beefy_clm" {{
  source  = "protocols/beefy_clm/protocol.hcl"
  version = "1.0.0"
  sha256  = "{clm_sha}"
}}

module "pendle" {{
  source  = "protocols/pendle_v4/protocol.hcl"
  version = "1.0.0"
  sha256  = "{pendle_sha}"
}}

asset "eth_base" {{
  chain    = "base"
  native   = true
  decimals = 18
}}

asset "weth_base" {{
  chain    = "base"
  address  = "0x4200000000000000000000000000000000000006"
  decimals = 18
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
  decimals = 6
}}

asset "moo_aero_clm" {{
  chain            = "base"
  address          = "0x1C7877051af66a0BC519f1245Eb1FaCFdB2F2A41"
  decimals         = 18
  receipt_standard = "erc20"
}}

asset "pt_moo_aero" {{
  chain            = "base"
  address          = "0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81"
  decimals         = 18
  receipt_standard = "erc20"
}}

position "eth_root" {{
  chain            = "base"
  receipt_standard = "native"
  receipt_asset    = asset.eth_base
  base_currency    = asset.usdc_base
  layer_kind       = "funding_root"
}}

use "weth_pos" {{
  template = "weth.position"
  params = {{
    parent        = position.eth_root
    chain         = "base"
    wrapped_asset = asset.weth_base
    base_currency = asset.usdc_base
  }}
}}

use "wrap_eth" {{
  template = "weth.wrap_base"
  params = {{
    amount = 1000000000000000000
  }}
}}

use "clm_pos" {{
  template = "beefy_clm.position"
  params = {{
    parent          = position.weth_pos.inner.wrapped
    clm_share_asset = asset.moo_aero_clm
    base_currency   = asset.usdc_base
  }}
}}
"#
    );

    // Deliberately invalid HCL exercising real hpm-hcl diagnostics (E3023 ERC-721 into Pendle + W3014 checksum)
    let broken_strategy = format!(
        r#"workspace "broken_nft_to_pendle" {{
  schema_version  = "1.0.0"
  default_backend = "weiroll"
  base_currency   = asset.usdc_base
}}

module "pendle" {{
  source  = "protocols/pendle_v4/protocol.hcl"
  version = "1.0.0"
  sha256  = "{pendle_sha}"
}}

asset "usdc_base" {{
  chain    = "base"
  address  = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
  decimals = 6
}}

asset "aero_nft" {{
  chain            = "base"
  address          = "0x827922686190790b37229fd06084350E74485b72"
  decimals         = 0
  receipt_standard = "erc721"
}}

asset "pt_invalid" {{
  chain            = "base"
  address          = "0xE00bd3Df25fb187d6ABBB620b3dfd19839947b81"
  decimals         = 18
  receipt_standard = "erc20"
}}

position "raw_clmm" {{
  chain            = "base"
  protocol         = "aerodrome_slipstream"
  receipt_standard = "erc721"
  receipt_asset    = asset.aero_nft
  base_currency    = asset.usdc_base
  layer_kind       = "clmm_nft"
}}

position "illegal_pendle" {{
  chain            = "base"
  parent           = position.raw_clmm
  protocol         = "pendle_v4"
  receipt_standard = "erc20"
  receipt_asset    = asset.pt_invalid
  base_currency    = asset.usdc_base
  layer_kind       = "yield_tokenization"
}}
"#
    );

    let opts = protocol_registry.build_compile_options(CompileMode::Check);
    let (catalog, valid_compile, broken_compile) = std::thread::scope(|scope| {
        let h_catalog =
            scope.spawn(|| build_protocol_catalog(protocol_registry, contract_registry));
        let h_valid = scope.spawn(|| {
            let valid_outcome = compile_str(
                "strategies/glacier_4layer.hcl",
                valid_strategy.as_str(),
                Some(contract_registry),
                &opts,
            );
            if valid_outcome.diagnostics.has_errors() {
                return Err(format!(
                    "fixture 07 valid_strategy unexpectedly failed to compile: {:?}",
                    valid_outcome.diagnostics.diagnostics
                ));
            }
            Ok(CompileResponse::from_outcome(
                &valid_outcome,
                valid_strategy.as_str(),
                None,
            ))
        });

        let broken_outcome = compile_str(
            "strategies/broken_nft_to_pendle.hcl",
            broken_strategy.as_str(),
            Some(contract_registry),
            &opts,
        );
        let sf = hpm_domain::SourceFile::new(
            hpm_domain::FileId(0),
            "strategies/broken_nft_to_pendle.hcl",
            broken_strategy.as_str(),
        )
        .map_err(|e| format!("fixture 07 broken_strategy SourceFile construction failed: {e}"))?;
        let rendered_miette = Some(render_envelope(
            &broken_outcome.diagnostics,
            &sf,
            RenderTheme::UnicodeNoColor,
        ));
        let broken_compile = CompileResponse::from_outcome(
            &broken_outcome,
            broken_strategy.as_str(),
            rendered_miette,
        );

        let catalog = h_catalog
            .join()
            .map_err(|_| String::from("fixture 07 catalog worker thread panicked"))?;
        let valid_compile = h_valid
            .join()
            .map_err(|_| String::from("fixture 07 valid compile worker thread panicked"))??;

        Ok::<_, String>((catalog, valid_compile, broken_compile))
    })?;

    let protocol_count = catalog.protocol_count;
    let bytes = encode_fixture_07_score_editor_catalog_json(
        &catalog,
        &valid_strategy,
        &valid_compile,
        &broken_strategy,
        &broken_compile,
    );
    Ok((bytes, protocol_count))
}

// ============================================================================
// Fixture 08: Empty / Onboarding State
// ============================================================================

fn build_fixture_08_empty_onboarding(
    protocol_registry: &ProtocolModuleRegistry,
    contract_registry: &ContractRegistry,
) -> serde_json::Value {
    let base_usdc = usdc_base_asset();
    let empty_portfolio = empty_portfolio_snapshot(Address::ZERO, base_usdc, FROZEN_UNIX_MS);
    let readiness = ReadinessResponse {
        schema_version: String::from(SCHEMA_VERSION),
        status: String::from("ready"),
        components: vec![
            ComponentReadiness {
                component: String::from("contract_registry"),
                status: String::from("ready"),
                detail: format!(
                    "{} verified contracts loaded",
                    contract_registry.contract_count()
                ),
            },
            ComponentReadiness {
                component: String::from("protocol_modules"),
                status: String::from("ready"),
                detail: format!(
                    "{} SHA-256 verified .hcl modules loaded",
                    protocol_registry.len()
                ),
            },
            ComponentReadiness {
                component: String::from("erpc"),
                status: String::from("unconfigured"),
                detail: String::from("connect local eRPC at http://127.0.0.1:4000 for live state"),
            },
        ],
        verified_contracts: contract_registry.contract_count(),
        protocol_modules: protocol_registry.len(),
        checked_at_unix_secs: FROZEN_UNIX_SECS,
    };

    serde_json::json!({
        "schema_version": SCHEMA_VERSION,
        "scenario": "empty_onboarding",
        "frozen_unix_secs": FROZEN_UNIX_SECS,
        "portfolio": empty_portfolio,
        "readiness": readiness,
        "onboarding_steps": [
            "Verify local eRPC gateway (http://127.0.0.1:4000) or enter an arbitrary EVM wallet on /analytics/history",
            "Author or import an ADR-025 protocol module strategy on /score",
            "Inspect multi-wave Flow DAG on /rails and verify Ghost-vs-Solid dual valuation on /"
        ]
    })
}

// ============================================================================
// Fixture 09: Degraded RPC / Quorum Warning + Unpriced/Locked + Expired Cert
// ============================================================================

#[expect(
    clippy::too_many_lines,
    reason = "constructs degraded readiness, RFC 9457 E6002, Unpriced/Locked/NoExecutableRoute valuations, and expired SimulationCertificate"
)]
fn build_fixture_09_degraded_rpc_quorum(
    protocol_registry: &ProtocolModuleRegistry,
    contract_registry: &ContractRegistry,
) -> Result<serde_json::Value, String> {
    let base_usdc = usdc_base_asset();
    let policy = DualValuationPolicy::standard(Bps::new(250).map_err(|e| format!("{e}"))?, 2);

    let dv_unpriced = compute_dual_valuation(
        base_usdc,
        Known::Unknown(hpm_domain::UnknownReason::MissingOraclePrice),
        &UnwindValuationInput::Locked {
            unlock_unix_secs: Some(FROZEN_UNIX_SECS.saturating_add(14 * 86_400)),
            reason: String::from(
                "veAERO lockup active until unlock_unix_secs; protocol exit paused",
            ),
        },
        policy,
    )
    .map_err(|e| format!("dv_unpriced failed: {e}"))?;

    let dv_no_route = compute_dual_valuation(
        base_usdc,
        Known::Known(U256::from(18_400_000_000u64)),
        &UnwindValuationInput::NoExecutableRoute {
            reason: String::from("zero executable AMM exit liquidity on base quorum snapshot"),
        },
        policy,
    )
    .map_err(|e| format!("dv_no_route failed: {e}"))?;

    let readiness_degraded = ReadinessResponse {
        schema_version: String::from(SCHEMA_VERSION),
        status: String::from("degraded"),
        components: vec![
            ComponentReadiness {
                component: String::from("contract_registry"),
                status: String::from("ready"),
                detail: format!(
                    "{} verified contracts loaded",
                    contract_registry.contract_count()
                ),
            },
            ComponentReadiness {
                component: String::from("protocol_modules"),
                status: String::from("ready"),
                detail: format!(
                    "{} SHA-256 verified .hcl modules loaded",
                    protocol_registry.len()
                ),
            },
            ComponentReadiness {
                component: String::from("erpc"),
                status: String::from("degraded"),
                detail: String::from(
                    "quorum warning: archive RPC lagging 14 blocks behind canonical head on base (p95=1,420ms)",
                ),
            },
        ],
        verified_contracts: contract_registry.contract_count(),
        protocol_modules: protocol_registry.len(),
        checked_at_unix_secs: FROZEN_UNIX_SECS,
    };

    let problem = build_problem(
        StatusCode::SERVICE_UNAVAILABLE,
        DiagCode::E6002,
        "eRPC Quorum Degraded",
        "Upstream eRPC archive quorum returned stale head (+14 blocks behind); valuation marked incomplete and signing paused.",
        String::from("/readyz"),
        String::from("9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b"),
        &[],
    );

    // Expired certificate (expired 45s BEFORE FROZEN_UNIX_SECS -> Sign disabled, Re-simulate primary!)
    let exec_id = B256::from_slice(blake3::hash(b"hpm.fixture.09.expired.exec").as_bytes());
    let expired_cert = SimulationCertificate::new_authenticated(
        exec_id,
        pinned_base_block(),
        B256::from_slice(blake3::hash(b"hpm.fixture.mandate.v1").as_bytes()),
        FROZEN_UNIX_SECS.saturating_sub(45),
        B256::from_slice(blake3::hash(b"hpm.fixture.09.expired.out").as_bytes()),
    );

    let partial_position = PositionNodeDto {
        position_id: String::from("degraded.locked_veaero"),
        label: String::from("Locked veAERO & Unpriced Custom Vault"),
        chain: String::from(Chain::Base.slug()),
        protocol: String::from("aerodrome_v2"),
        layer_depth: 0,
        layer_kind: String::from("locked_governance"),
        is_look_through_only: false,
        receipt_asset: format!("{}", AssetId::erc20(Chain::Base, AERO_BASE)),
        receipt_quantity_raw: String::from("12000000000000000000000"),
        base_currency: format!("{base_usdc}"),
        principal_base: SignedBaseAmountWire {
            denom: format!("{base_usdc}"),
            raw_signed: String::from("18400000000"),
            display: String::from("18,400.00 USDC"),
        },
        accrued_yield_base: SignedBaseAmountWire {
            denom: format!("{base_usdc}"),
            raw_signed: String::from("0"),
            display: String::from("0.00 USDC"),
        },
        incentives_base: SignedBaseAmountWire {
            denom: format!("{base_usdc}"),
            raw_signed: String::from("0"),
            display: String::from("0.00 USDC"),
        },
        fees_base: SignedBaseAmountWire {
            denom: format!("{base_usdc}"),
            raw_signed: String::from("0"),
            display: String::from("0.00 USDC"),
        },
        realized_pnl_base: SignedBaseAmountWire {
            denom: format!("{base_usdc}"),
            raw_signed: String::from("0"),
            display: String::from("0.00 USDC"),
        },
        unrealized_pnl_base: SignedBaseAmountWire {
            denom: format!("{base_usdc}"),
            raw_signed: String::from("0"),
            display: String::from("0.00 USDC"),
        },
        yield_breakdown: Vec::new(),
        dual_valuation: DualValuationDto::from_domain(&dv_unpriced),
        health_factor_bps: None,
        risk_flags: vec![
            String::from("erpc_quorum_lag"),
            String::from("exit_locked_or_unpriced"),
        ],
        children: Vec::new(),
    };

    Ok(serde_json::json!({
        "schema_version": SCHEMA_VERSION,
        "scenario": "degraded_rpc_quorum",
        "frozen_unix_secs": FROZEN_UNIX_SECS,
        "readiness": readiness_degraded,
        "problem": problem,
        "unpriced_dual_valuation": DualValuationDto::from_domain(&dv_unpriced),
        "no_route_dual_valuation": DualValuationDto::from_domain(&dv_no_route),
        "partial_position": partial_position,
        "expired_certificate": SimulationCertificateDto::from_domain(&expired_cert)
    }))
}

// ============================================================================
// Fixture 10: Live SSE Event Transcript & WebSocket Frames
// ============================================================================

#[expect(
    clippy::too_many_lines,
    reason = "emits complete deterministic 10-topic EventBus replay transcript + heartbeat + resync_required + WebSocket frames"
)]
fn build_fixture_10_live_sse_transcript() -> Result<serde_json::Value, String> {
    let bus = EventBus::new(64);
    let plan_id = format!(
        "{:#x}",
        B256::from_slice(blake3::hash(b"hpm.fixture.02.fc07.parallel").as_bytes())
    );
    let exec_id = format!(
        "{:#x}",
        B256::from_slice(blake3::hash(b"hpm.fixture.01.exec.clean").as_bytes())
    );

    let events_spec: [(&str, Option<&str>, Option<&str>, serde_json::Value); 10] = [
        (
            "indexer.progress",
            None,
            None,
            serde_json::json!({
                "chain": "base",
                "block_number": BASE_PINNED_BLOCK_NUMBER,
                "indexed_pools": 1_842,
                "erpc_p50_ms": 14,
                "status": "synced"
            }),
        ),
        (
            "history.backfill_progress",
            None,
            None,
            serde_json::json!({
                "address": SYNTH_OWNER.to_checksum(None),
                "chain": "base",
                "completed_checkpoints": 15,
                "total_checkpoints": 31,
                "current_block": BASE_PINNED_BLOCK_NUMBER.saturating_sub(1_913_850),
                "eta_sec": 4
            }),
        ),
        (
            "history.backfill_progress",
            None,
            None,
            serde_json::json!({
                "address": SYNTH_OWNER.to_checksum(None),
                "chain": "base",
                "completed_checkpoints": 31,
                "total_checkpoints": 31,
                "current_block": BASE_PINNED_BLOCK_NUMBER,
                "eta_sec": 0
            }),
        ),
        (
            "plan.created",
            Some(plan_id.as_str()),
            None,
            serde_json::json!({
                "wave_count": 2,
                "atomic_bundle_count": 3,
                "async_boundary_count": 1
            }),
        ),
        (
            "simulation.progress",
            Some(plan_id.as_str()),
            Some(exec_id.as_str()),
            serde_json::json!({
                "stage": "revm_43_execute_bundle",
                "bundle_id": 1,
                "percent": 60
            }),
        ),
        (
            "simulation.completed",
            Some(plan_id.as_str()),
            Some(exec_id.as_str()),
            serde_json::json!({
                "execution_id": exec_id,
                "confirmation_tier": "tier_1_clean",
                "can_approve": true,
                "inefficiency_gap_bps": 41
            }),
        ),
        (
            "execution.unsigned_ready",
            Some(plan_id.as_str()),
            Some(exec_id.as_str()),
            serde_json::json!({
                "unsigned_tx_count": 1,
                "custody_mode": "unsigned_client_side_only"
            }),
        ),
        (
            "bridge.arrival_poll",
            Some(plan_id.as_str()),
            Some(exec_id.as_str()),
            serde_json::json!({
                "boundary_id": 1,
                "bridge_protocol": "across_v3",
                "state": "dest_fill_observed",
                "confirmations": 2,
                "required_confirmations": 3
            }),
        ),
        (
            "boundary.resim_ready",
            Some(plan_id.as_str()),
            Some(exec_id.as_str()),
            serde_json::json!({
                "boundary_id": 1,
                "dst_block_number": BASE_PINNED_BLOCK_NUMBER.saturating_add(16),
                "requires_fresh_resimulation": true,
                "requires_explicit_approval": true
            }),
        ),
        (
            "portfolio.updated",
            None,
            None,
            serde_json::json!({
                "owner": SYNTH_OWNER.to_checksum(None),
                "total_mark_usdc_raw": "73989120000",
                "total_realizable_usdc_raw": "73708400000"
            }),
        ),
    ];

    for (idx, (topic, pid, rid, data)) in events_spec.into_iter().enumerate() {
        let ts =
            FROZEN_UNIX_MS.saturating_add(u64::try_from(idx).unwrap_or(0).saturating_mul(1_000));
        let _ = bus.publish(
            topic,
            ts,
            pid.map(String::from),
            rid.map(String::from),
            data,
        );
    }

    let mut transcript: Vec<StreamEventEnvelope> = bus
        .snapshot()
        .into_iter()
        .map(|arc| (*arc).clone())
        .collect();
    transcript.push(heartbeat_event(
        bus.latest_seq(),
        FROZEN_UNIX_MS.saturating_add(15_000),
    ));
    let resync_sample = resync_required_event(0, 1, FROZEN_UNIX_MS.saturating_add(16_000));

    // Also include wire-format SSE text frames so clients can validate exact `id:`/`event:`/`data:` parsing
    let mut sse_wire_sample: Vec<String> = Vec::with_capacity(3);
    for ev in transcript.iter().take(3) {
        let data = serde_json::to_string(ev)
            .map_err(|e| format!("failed encoding fixture 10 SSE event: {e}"))?;
        sse_wire_sample.push(format!(
            "id: {}\nevent: {}\ndata: {data}\n\n",
            ev.seq, ev.event
        ));
    }

    Ok(serde_json::json!({
        "schema_version": SCHEMA_VERSION,
        "scenario": "live_sse_transcript",
        "frozen_unix_secs": FROZEN_UNIX_SECS,
        "events": transcript,
        "resync_required_sample": resync_sample,
        "sse_wire_sample": sse_wire_sample,
        "ws_samples": {
            "ping_request": { "op": "ping" },
            "pong_response": { "type": "pong", "timestamp_unix_ms": FROZEN_UNIX_MS },
            "check_hcl_request": { "op": "check_hcl", "path": "editor.hcl", "source": "workspace \"demo\" { schema_version = \"1.0.0\" }" }
        }
    }))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::scratch::Scratch;

    #[test]
    fn emit_ui_fixtures_generates_deterministic_golden_bundle() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let scratch = Scratch::new("emit-ui-fixtures-golden");
        let scratch_ui_dir = scratch.root().join("fixtures/ui");
        let summary = super::run_into(root, &scratch_ui_dir)
            .expect("emit-ui-fixtures into scratch dir should succeed");
        assert!(summary.contains("emit-ui-fixtures OK"));
        assert!(scratch_ui_dir.join("openapi.json").exists());
        assert!(scratch_ui_dir.join("manifest.json").exists());
        assert!(
            scratch_ui_dir
                .join("01-review-desk-dual-valuation.json")
                .exists()
        );
        assert!(scratch_ui_dir.join("10-live-sse-transcript.json").exists());

        // Verify ZERO placeholder hashes/addresses, ZERO 2025 contradictions, and strict
        // chain/protocol accuracy across every generated fixture JSON.
        let forbidden_patterns = [
            "0x1111111111111111",
            "0x2222222222222222",
            "0x3333333333333333",
            "0x4444444444444444",
            "0xaaaaaaaaaaaaaaaa",
            "0xbbbbbbbbbbbbbbbb",
            "0xa1b2c3",
            "0xdead0000",
            "0xfefefefefefefefe",
            "2025-",
            "DEC2025",
        ];
        let hash_one_eleven = format!("{}{}", "#", 111u16);
        for entry in std::fs::read_dir(&scratch_ui_dir).expect("read scratch fixtures/ui") {
            let path = entry.expect("dir entry").path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("read fixture json");
            let lower = text.to_ascii_lowercase();
            assert!(
                !lower.contains(hash_one_eleven.as_str()),
                "fixture {} contains forbidden pattern",
                path.display()
            );
            for pat in forbidden_patterns {
                assert!(
                    !lower.contains(&pat.to_ascii_lowercase()),
                    "fixture {} contains forbidden placeholder/contradictory pattern `{pat}`",
                    path.display()
                );
            }
        }

        verify_fixture_realism_invariants(scratch.root());
    }

    fn verify_fixture_realism_invariants(root: &std::path::Path) {
        // Verify single-source-of-truth frozen clock alignment (`#428 Minor 1`):
        assert_eq!(
            super::format_unix_secs_iso8601(super::FROZEN_UNIX_SECS),
            "2026-11-28T14:30:00Z"
        );
        let manifest_text = std::fs::read_to_string(root.join("fixtures/ui/manifest.json"))
            .expect("read manifest.json");
        let manifest: serde_json::Value =
            serde_json::from_str(&manifest_text).expect("parse manifest.json");
        assert_eq!(
            manifest
                .get("frozen_clock_unix_secs")
                .and_then(serde_json::Value::as_u64),
            Some(1_795_876_200)
        );
        assert_eq!(
            manifest
                .get("frozen_clock_iso")
                .and_then(serde_json::Value::as_str),
            Some("2026-11-28T14:30:00Z")
        );

        // Verify Rail Map fixture populates lowered ABI calls on all nodes (`#429 §2`):
        let rail_text =
            std::fs::read_to_string(root.join("fixtures/ui/02-rail-map-multiwave-fc07.json"))
                .expect("read rail fixture");
        let rail: serde_json::Value = serde_json::from_str(&rail_text).expect("parse rail json");
        let parallel_nodes = rail
            .pointer("/parallel_pre_async/dag/nodes")
            .and_then(serde_json::Value::as_array)
            .expect("parallel nodes array");
        assert_eq!(parallel_nodes.len(), 7);
        for node in parallel_nodes {
            let abi = node
                .get("abi_call")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            assert!(
                !abi.is_empty(),
                "Rail Map node missing lowered abi_call: {node}"
            );
        }

        // Verify Strata 4-layer fixture has realistic non-zero principal on every layer (`#429 §2`):
        let strata_text =
            std::fs::read_to_string(root.join("fixtures/ui/03-strata-4layer-nested.json"))
                .expect("read strata fixture");
        let strata: serde_json::Value =
            serde_json::from_str(&strata_text).expect("parse strata json");
        let mut cursor = strata
            .pointer("/portfolio/positions/0")
            .expect("strata root position");
        for depth in 0..4 {
            assert_eq!(
                cursor
                    .pointer("/principal_base/raw_signed")
                    .and_then(serde_json::Value::as_str),
                Some("39800000000"),
                "strata depth {depth} missing principal_base"
            );
            assert_ne!(
                cursor
                    .pointer("/unrealized_pnl_base/raw_signed")
                    .and_then(serde_json::Value::as_str),
                Some("0"),
                "strata depth {depth} should have non-zero unrealized_pnl_base"
            );
            if depth < 3 {
                cursor = cursor
                    .pointer("/children/0")
                    .expect("strata child position");
            }
        }

        verify_history_fixture_invariants(root);
        verify_fleet_fixture_invariants(root);
    }

    fn verify_history_fixture_invariants(root: &std::path::Path) {
        // Verify Historical Analytics fixture aligns strictly to 2026-09-01..2026-11-28,
        // uses Nov-2026 Base block heights (~54M), and includes 2026-11-01 in CSV (`#429 §2`):
        let hist_text = std::fs::read_to_string(
            root.join("fixtures/ui/05-historical-analytics-reconcile.json"),
        )
        .expect("read history fixture");
        let hist: serde_json::Value = serde_json::from_str(&hist_text).expect("parse history json");
        let series = hist
            .pointer("/analysis/export/series")
            .and_then(serde_json::Value::as_array)
            .expect("history series");
        assert_eq!(series.len(), 31);
        for row in series {
            let ts = row
                .get("timestamp_unix_secs")
                .and_then(serde_json::Value::as_u64)
                .expect("ts");
            assert!(
                (super::HISTORY_START_UNIX_SECS..=super::FROZEN_UNIX_SECS).contains(&ts),
                "checkpoint timestamp {ts} outside 2026-09-01..2026-11-28"
            );
            let blk = row
                .get("block_number")
                .and_then(serde_json::Value::as_u64)
                .expect("block_number");
            assert!(
                (50_000_000..=55_000_000).contains(&blk),
                "Base Nov-2026 block number {blk} out of realistic 50M..55M band"
            );
        }
        let csv = hist
            .pointer("/analysis/reconciliation_csv")
            .and_then(serde_json::Value::as_str)
            .expect("reconciliation_csv");
        assert!(csv.contains("2026-09-01T00:00:00Z"));
        assert!(csv.contains("2026-10-01T00:00:00Z"));
        assert!(csv.contains("2026-11-01T00:00:00Z"));
        assert!(csv.contains("2026-11-28T14:30:00Z"));
        assert!(!csv.contains("2026-08-29"));
    }

    fn verify_fleet_receipt_quantities(positions: &[serde_json::Value]) {
        let usdc_assets = [
            format!(
                "{}",
                super::AssetId::erc20(super::Chain::EthereumMainnet, super::USDC_MAINNET)
            ),
            format!(
                "{}",
                super::AssetId::erc20(super::Chain::Base, super::USDC_BASE)
            ),
            format!(
                "{}",
                super::AssetId::erc20(super::Chain::Optimism, super::USDC_OP)
            ),
            format!(
                "{}",
                super::AssetId::erc20(super::Chain::ArbitrumOne, super::USDC_ARB)
            ),
        ];
        assert_eq!(
            super::synthetic_receipt_quantity_raw(super::USDC_OP, 7_938_260_000),
            "7938260000"
        );
        assert_eq!(
            super::synthetic_receipt_quantity_raw(super::WBTC_MAINNET, 7_938_260_000),
            "7938260"
        );
        assert_eq!(
            super::synthetic_receipt_quantity_raw(super::WETH_MAINNET, 7_938_260_000),
            "2381478000000000000"
        );
        let mut saw_fleet_0021 = false;
        for pos in positions {
            let pos_id = pos
                .get("position_id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let receipt_asset = pos
                .get("receipt_asset")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let receipt_qty_raw = pos
                .get("receipt_quantity_raw")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let mark_raw_str = pos
                .pointer("/dual_valuation/onchain_mark_base")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("1");
            let mark_raw: u128 = mark_raw_str.parse().unwrap_or(1);
            if usdc_assets.iter().any(|a| a == receipt_asset) {
                assert_eq!(
                    receipt_qty_raw, mark_raw_str,
                    "6-decimal USDC fleet row {pos_id} must use 1:1 6-decimal raw quantity"
                );
            } else {
                assert_eq!(
                    receipt_qty_raw,
                    format!("{}", mark_raw.saturating_mul(300_000_000u128)),
                    "18-decimal fleet row {pos_id} must match 18-decimal synthetic scaling"
                );
            }
            if pos_id == "fleet_0021_optimism_beefy_v7" {
                saw_fleet_0021 = true;
                assert_eq!(receipt_qty_raw, "7938260000");
            }
        }
        assert!(
            saw_fleet_0021,
            "expected fleet_0021_optimism_beefy_v7 in fleet fixture"
        );
    }

    fn verify_fleet_fixture_invariants(root: &std::path::Path) {
        let fleet_text =
            std::fs::read_to_string(root.join("fixtures/ui/04-ledger-wall-fleet-500.json"))
                .expect("read fleet fixture");
        let fleet: serde_json::Value = serde_json::from_str(&fleet_text).expect("parse fleet json");
        assert!(
            fleet
                .pointer("/risk_flag_descriptions/high_exit_friction")
                .and_then(serde_json::Value::as_str)
                .is_some()
        );
        let positions = fleet
            .pointer("/portfolio/positions")
            .and_then(serde_json::Value::as_array)
            .expect("fleet positions array");
        assert_eq!(positions.len(), 520);
        verify_fleet_receipt_quantities(positions);
        let mut distinct_yield_ratios = std::collections::BTreeSet::new();
        for pos in positions {
            let chain = pos
                .get("chain")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let proto = pos
                .get("protocol")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let label = pos
                .get("label")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            let mark_raw: u128 = pos
                .pointer("/dual_valuation/onchain_mark_base")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("1")
                .parse()
                .unwrap_or(1);
            let yield_raw: u128 = pos
                .pointer("/accrued_yield_base/raw_signed")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("0")
                .trim_start_matches('+')
                .parse()
                .unwrap_or(0);
            let bps_approx = yield_raw.saturating_mul(10_000) / mark_raw.max(1);
            let _ = distinct_yield_ratios.insert(bps_approx);
            assert!(
                !(chain == "optimism"
                    && (proto == "aerodrome_slipstream" || label.contains("AERO"))),
                "invalid Base-only Aerodrome/AERO row on Optimism: {pos}"
            );
            assert!(
                !(chain == "mainnet" && label.contains("OP/USDC")),
                "invalid Optimism OP/USDC row on Ethereum Mainnet: {pos}"
            );
            assert!(
                !(chain != "optimism" && proto == "velodrome_cl"),
                "invalid Optimism-only Velodrome row on {chain}: {pos}"
            );
        }
        assert!(
            distinct_yield_ratios.len() > 25,
            "expected varied realistic protocol yield ratios across 520 positions, got only {}",
            distinct_yield_ratios.len()
        );
    }

    #[test]
    fn fleet_04_direct_encoder_is_byte_exact_with_committed_golden_and_compute_dual_valuation() {
        use alloy_primitives::U256;
        use hpm_accounting::{DualValuationPolicy, UnwindValuationInput, compute_dual_valuation};
        use hpm_api::dto::DualValuationDto;
        use hpm_domain::{Bps, Known};
        use sha2::{Digest as _, Sha256};

        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let golden = std::fs::read(root.join("fixtures/ui/04-ledger-wall-fleet-500.json"))
            .expect("read committed 04-ledger-wall-fleet-500.json");
        let encoded = super::encode_fixture_04_ledger_wall_json(520)
            .expect("direct fleet encoder should succeed");

        assert_eq!(
            hex::encode(Sha256::digest(&encoded)),
            hex::encode(Sha256::digest(&golden)),
            "direct fleet JSON SHA-256 must match committed golden fixture byte-for-byte"
        );
        assert_eq!(
            encoded, golden,
            "direct fleet JSON bytes must match committed golden fixture"
        );

        // Differential check against `compute_dual_valuation` across all 520 positions.
        let parsed: serde_json::Value =
            serde_json::from_slice(&encoded).expect("direct fleet JSON parses cleanly");
        let positions = parsed
            .pointer("/portfolio/positions")
            .and_then(serde_json::Value::as_array)
            .expect("positions array");
        assert_eq!(positions.len(), 520);
        let base_usdc = super::usdc_base_asset();
        let policy = DualValuationPolicy::standard(Bps::new(250).expect("valid bps"), 5);
        for (i, pos) in positions.iter().enumerate() {
            let mark: u64 = pos
                .pointer("/dual_valuation/onchain_mark_base")
                .and_then(serde_json::Value::as_str)
                .expect("mark")
                .parse()
                .expect("u64 mark");
            let real: u64 = pos
                .pointer("/dual_valuation/swap_realizable_base")
                .and_then(serde_json::Value::as_str)
                .expect("real")
                .parse()
                .expect("u64 real");
            let gap = mark.saturating_sub(real);
            let ref_dv = compute_dual_valuation(
                base_usdc,
                Known::Known(U256::from(mark)),
                &UnwindValuationInput::Executable {
                    net_realizable_base: U256::from(real),
                    joint_realizable_base: Some(U256::from(real)),
                    exit_capacity_cap_base: None,
                    slippage_base: U256::from(gap.saturating_mul(75) / 100),
                    protocol_exit_fees_base: U256::from(gap.saturating_mul(20) / 100),
                    gas_cost_base: U256::from(gap.saturating_mul(5) / 100),
                },
                policy,
            )
            .expect("reference compute_dual_valuation");
            let ref_dto = DualValuationDto::from_domain(&ref_dv);
            let ref_val = serde_json::to_value(&ref_dto).expect("ref dto to value");
            assert_eq!(
                pos.get("dual_valuation").expect("dual_valuation"),
                &ref_val,
                "dual_valuation mismatch at fleet index {i}"
            );
        }

        // JSON string escape parity vs serde_json across special/control/UTF-8 characters.
        let tricky = format!("plain · \"quoted\" \\ slash \n\r\t{}end", char::from(7u8));
        let mut buf = Vec::new();
        buf.push(b'"');
        super::push_json_str_body(&mut buf, &tricky);
        buf.push(b'"');
        assert_eq!(
            String::from_utf8(buf).expect("valid utf8"),
            serde_json::to_string(&tricky).expect("serde_json string"),
            "push_json_str_body must match serde_json escaping"
        );
    }

    #[test]
    fn direct_fixtures_05_07_and_manifest_match_serde_json_byte_for_byte() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = manifest_dir.parent().unwrap_or(&manifest_dir);
        let contracts =
            super::ContractRegistry::load_from_dir(&root.join("contracts")).expect("contracts");
        let protocols =
            super::ProtocolModuleRegistry::load_from_workspace(root).expect("protocols");

        let f05_direct = super::build_fixture_05_historical_analytics_bytes().expect("f05 direct");
        let f05_val: serde_json::Value =
            serde_json::from_slice(&f05_direct).expect("f05 direct valid JSON");
        let mut f05_ref = Vec::with_capacity(f05_direct.len());
        serde_json::to_writer_pretty(&mut f05_ref, &f05_val).expect("f05 ref");
        assert_eq!(
            f05_direct, f05_ref,
            "direct Fixture 05 JSON must match serde_json::to_writer_pretty byte-for-byte"
        );

        let (f07_direct, proto_count) =
            super::build_fixture_07_score_editor_catalog_bytes(&protocols, &contracts)
                .expect("f07 direct");
        let f07_val: serde_json::Value =
            serde_json::from_slice(&f07_direct).expect("f07 direct valid JSON");
        assert_eq!(
            u64::try_from(proto_count).expect("u64"),
            f07_val
                .get("catalog")
                .and_then(|c| c.get("protocol_count"))
                .and_then(serde_json::Value::as_u64)
                .expect("protocol_count")
        );
        let mut f07_ref = Vec::with_capacity(f07_direct.len());
        serde_json::to_writer_pretty(&mut f07_ref, &f07_val).expect("f07 ref");
        assert_eq!(
            f07_direct, f07_ref,
            "direct Fixture 07 JSON must match serde_json::to_writer_pretty byte-for-byte"
        );

        let manifest = super::FixtureManifest {
            schema_version: String::from(super::SCHEMA_VERSION),
            frozen_clock_unix_secs: super::FROZEN_UNIX_SECS,
            frozen_clock_iso: super::format_unix_secs_iso8601(super::FROZEN_UNIX_SECS),
            fixture_count: 2,
            files: vec![
                super::FixtureManifestEntry {
                    file: String::from("05-historical-analytics-reconcile.json"),
                    scenario: String::from("Historical \"quoted\" \\ scenario"),
                    bytes: f05_direct.len(),
                    sha256: String::from(
                        "a949ffeee29df4c67c396a96be5b23172a8da82df2d881d91ab51aa65d8175ab",
                    ),
                },
                super::FixtureManifestEntry {
                    file: String::from("07-score-editor-catalog.json"),
                    scenario: String::from("Score Editor catalog"),
                    bytes: f07_direct.len(),
                    sha256: String::from(
                        "b177234f2695f05ae56cc2b4837408298049fba5b3cd2c8ebda1d1aacd2129ca",
                    ),
                },
            ],
        };
        let man_direct = super::encode_fixture_manifest_json(&manifest);
        let mut man_ref = Vec::with_capacity(man_direct.len());
        serde_json::to_writer_pretty(&mut man_ref, &manifest).expect("manifest ref");
        man_ref.push(b'\n');
        assert_eq!(
            man_direct, man_ref,
            "direct manifest.json must match serde_json::to_writer_pretty byte-for-byte"
        );
    }
}
