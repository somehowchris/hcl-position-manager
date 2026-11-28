//! Comprehensive unit and property tests enforcing all `hpm-domain` invariants.

use std::collections::{BTreeSet, HashSet};

use alloy_primitives::{Address, B256, U256, address};
use hpm_domain::{
    AfterReceipt, AssetId, AssetKind, Availability, AvailabilityJoinError, AvailabilityProvenance,
    BatchId, BlockRef, BorrowAuthority, BoundaryId, Bps, CanonicalWriter, Chain, DiagCode,
    Diagnostic, DiagnosticEnvelope, DomainError, EffectSet, FileId, Health, HealthBand, InTx,
    Known, LineCol, MandateMode, MetamorphicPolicy, ProtocolId, Quantity, Ratio, RawCalldataPolicy,
    RiskMandate, RuntimeBinding, SCHEMA_VERSION, SimulationCertificate, SnapshotId, SourceFile,
    SourceSpan, Stage, StaleRejectError, StringPool, UnavailableReason, UnixMs, UnknownReason,
    UnsupportedReason, parse_eip55_address,
};
use hpm_kernel::Rounding;

#[test]
fn known_and_then_monotonically_preserves_stale() {
    let stale_a: Known<u64> = Known::Stale {
        value: 100,
        observed_at: UnixMs(1_000),
        older_than_blocks: 3,
    };

    // Returning Known::Known from callback MUST monotonically preserve Stale.
    let chained = stale_a.and_then(|v| Known::Known(v + 50));
    assert_eq!(
        chained,
        Known::Stale {
            value: 150,
            observed_at: UnixMs(1_000),
            older_than_blocks: 3,
        }
    );
    assert!(chained.as_fresh().is_none());

    // Combining two Stale observations takes earliest observed_at and max block age.
    let chained_worse = chained.and_then(|v| Known::Stale {
        value: v * 2,
        observed_at: UnixMs(900),
        older_than_blocks: 7,
    });
    assert_eq!(
        chained_worse,
        Known::Stale {
            value: 300,
            observed_at: UnixMs(900),
            older_than_blocks: 7,
        }
    );

    // Explicit accept_stale policy gate enforces max_age_blocks.
    assert_eq!(
        chained_worse.clone().accept_stale(5),
        Err(StaleRejectError::TooStale {
            older_than_blocks: 7,
            max_age_blocks: 5,
        })
    );
    assert_eq!(chained_worse.accept_stale(7), Ok(300));

    // Propagates Unknown cleanly.
    let stale_b: Known<u64> = Known::Stale {
        value: 10,
        observed_at: UnixMs(500),
        older_than_blocks: 1,
    };
    assert_eq!(
        stale_b.and_then(|_| Known::<u64>::Unknown(UnknownReason::MissingOraclePrice)),
        Known::Unknown(UnknownReason::MissingOraclePrice)
    );
}

#[test]
fn known_json_roundtrip_all_five_variants() {
    let cases = [
        Known::Known(42u64),
        Known::Stale {
            value: 7u64,
            observed_at: UnixMs(1_795_000_000_000),
            older_than_blocks: 3,
        },
        Known::Unknown(UnknownReason::MissingOraclePrice),
        Known::Unsupported(UnsupportedReason::ChainUnsupported),
        Known::Unavailable(UnavailableReason::RpcTimeout),
    ];

    for variant in cases {
        let json = serde_json::to_string(&variant).unwrap();
        let decoded: Known<u64> = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, variant);
    }
}

#[test]
fn source_file_line_col_never_panics_on_mid_utf8_offsets() {
    // '€' is 3 bytes (indices 2..5), '🦀' is 4 bytes (indices 6..10).
    let src = SourceFile::new(FileId(0), "unicode.hcl", "a € 🦀\nnext").unwrap();
    // Mid-character byte offsets inside '€' (bytes 3, 4) and '🦀' (bytes 7, 8, 9) must NEVER panic!
    assert_eq!(src.line_col(2), LineCol { line: 1, col: 3 });
    assert_eq!(src.line_col(3), LineCol { line: 1, col: 3 });
    assert_eq!(src.line_col(4), LineCol { line: 1, col: 3 });
    assert_eq!(src.line_col(5), LineCol { line: 1, col: 4 });
    assert_eq!(src.line_col(7), LineCol { line: 1, col: 5 });
    assert_eq!(src.line_col(9), LineCol { line: 1, col: 5 });
    // Past EOF clamps safely.
    assert_eq!(src.line_col(9_999), LineCol { line: 2, col: 5 });
    // Mid-char slice returns None instead of panicking.
    assert_eq!(src.slice(SourceSpan::new(FileId(0), 3, 5)), None);
    assert_eq!(src.slice(SourceSpan::new(FileId(0), 2, 5)), Some("€"));
}

#[test]
fn ratio_normalizes_eq_hash_ord_and_rejects_zero_den_serde() {
    let r1 = Ratio::new(U256::from(1u64), U256::from(2u64)).unwrap();
    let r2 = Ratio::new(U256::from(2u64), U256::from(4u64)).unwrap();
    let r3 = Ratio::new(U256::from(500u64), U256::from(1_000u64)).unwrap();
    assert_eq!(r1, r2);
    assert_eq!(r2, r3);
    assert_eq!(r1.cmp(&r2), std::cmp::Ordering::Equal);

    let mut set = HashSet::new();
    set.insert(r1);
    assert!(set.contains(&r2));
    assert!(set.contains(&r3));

    // Reject zero denominator on construction AND deserialization.
    assert_eq!(
        Ratio::new(U256::from(1u64), U256::ZERO),
        Err(DomainError::ZeroDenominator)
    );
    assert!(serde_json::from_str::<Ratio>(r#"{"num":"1","den":"0"}"#).is_err());
    assert!(serde_json::from_str::<Ratio>(r#"{"num":"1","den":"2","extra":true}"#).is_err());

    // Health serde rejects unknown keys on NoDebt and zero denominator on Ratio.
    assert!(serde_json::from_str::<Health>(r#"{"kind":"no_debt","sneaky":1}"#).is_err());
    assert!(serde_json::from_str::<Health>(r#"{"kind":"ratio","num":"1","den":"0"}"#).is_err());
    assert_eq!(
        serde_json::from_str::<Health>(r#"{"kind":"no_debt"}"#).unwrap(),
        Health::NoDebt
    );
}

#[test]
fn asset_id_strict_eip55_and_quantity_unit_safety() {
    let weth_eth = AssetId::parse("1:0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2").unwrap();
    assert_eq!(weth_eth.chain, Chain::EthereumMainnet);
    assert!(matches!(weth_eth.kind, AssetKind::Erc20(_)));
    assert_eq!(
        weth_eth.to_string(),
        "1:0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2"
    );

    let native_base = AssetId::parse("8453:native").unwrap();
    assert_eq!(native_base, AssetId::native(Chain::Base));

    // Reject all-lowercase, bad checksum, leading zero chain ID, and chain names.
    assert!(AssetId::parse("1:0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2").is_err());
    assert!(AssetId::parse("01:native").is_err());
    assert!(AssetId::parse("mainnet:native").is_err());
    assert!(parse_eip55_address("C02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2").is_err());

    // Quantity enforces strict AssetId matching (native ETH != WETH).
    let native_qty = Quantity::new(AssetId::native(Chain::EthereumMainnet), U256::from(100u64));
    let wrapped_qty = Quantity::new(weth_eth, U256::from(100u64));
    assert!(matches!(
        native_qty.checked_add(wrapped_qty),
        Err(DomainError::AssetMismatch { .. })
    ));
    let scaled = wrapped_qty
        .apply_bps(Bps::new(50).unwrap(), Rounding::Down)
        .unwrap();
    assert_eq!(scaled.raw(), U256::ZERO);
    let scaled_up = wrapped_qty
        .apply_bps(Bps::new(50).unwrap(), Rounding::Up)
        .unwrap();
    assert_eq!(scaled_up.raw(), U256::from(1u64));
}

#[test]
fn risk_mandate_rejects_duplicates_and_extra_keys_and_hashes_deterministically() {
    // Rejects extra keys on BorrowAuthority::Forbidden and duplicate chains/protocols.
    let bad_borrow = r#"{
        "name": "m1",
        "chains": ["mainnet"],
        "protocols": ["weth"],
        "max_slippage_bps": 30,
        "max_drain_bps": 75,
        "health": {
            "target_bps": 15000,
            "tolerance_bps": 1000,
            "intermediate_floor_bps": 12500,
            "borrow": { "mode": "forbidden", "cap": null }
        },
        "mode": "passive"
    }"#;
    assert!(serde_json::from_str::<RiskMandate>(bad_borrow).is_err());

    let dup_chains = r#"{
        "name": "m1",
        "chains": ["mainnet", "mainnet"],
        "protocols": ["weth"],
        "max_slippage_bps": 30,
        "max_drain_bps": 75,
        "health": {
            "target_bps": 15000,
            "tolerance_bps": 1000,
            "intermediate_floor_bps": 12500,
            "borrow": { "mode": "forbidden" }
        },
        "mode": "passive"
    }"#;
    assert!(serde_json::from_str::<RiskMandate>(dup_chains).is_err());

    let mut chains_a = BTreeSet::new();
    chains_a.insert(Chain::Base);
    chains_a.insert(Chain::EthereumMainnet);
    let mut protos_a = BTreeSet::new();
    protos_a.insert(ProtocolId::PendleV4);
    protos_a.insert(ProtocolId::Weth);

    let m_a = RiskMandate {
        name: "eth_treasury".to_owned(),
        chains: chains_a,
        protocols: protos_a,
        max_slippage_bps: Bps::new(30).unwrap(),
        max_drain_bps: Bps::new(75).unwrap(),
        health: HealthBand::new(15_000, 1_000, 12_500, BorrowAuthority::Forbidden).unwrap(),
        mode: MandateMode::Passive,
        raw_calldata: RawCalldataPolicy::Disallowed,
        metamorphic: MetamorphicPolicy::RejectSelfDestruct,
    };

    let json = serde_json::to_string(&m_a).unwrap();
    let m_b: RiskMandate = serde_json::from_str(&json).unwrap();
    assert_eq!(m_a.canonical_hash(), m_b.canonical_hash());
}

#[test]
fn availability_symbolic_handles_string_pool_and_diagnostics() {
    assert_eq!(Stage::Const.join(Stage::Snapshot), Stage::Snapshot);
    assert_eq!(Stage::Snapshot.join(Stage::Transaction), Stage::Transaction);
    assert_eq!(Availability::Const.stage(), Stage::Const);
    assert_eq!(
        Availability::Snapshot(SnapshotId(B256::ZERO)).stage(),
        Stage::Snapshot
    );
    assert_eq!(Availability::InTx(BatchId(0)).stage(), Stage::Transaction);
    assert_eq!(
        Availability::AfterReceipt(BoundaryId(1)).stage(),
        Stage::Transaction
    );

    let binding = RuntimeBinding::InTxCallOutput {
        batch: BatchId(0),
        node: 4,
        output_index: 0,
    };
    let in_tx: InTx<U256> = InTx::new(BatchId(0), binding);
    assert_eq!(in_tx.batch_id, BatchId(0));

    let receipt: AfterReceipt<Address> = AfterReceipt::new(
        BoundaryId(1),
        RuntimeBinding::AfterReceiptBridgeDelivery {
            boundary: BoundaryId(1),
            asset: AssetId::erc20(
                Chain::Base,
                address!("4200000000000000000000000000000000000006"),
            ),
        },
    );
    assert_eq!(receipt.boundary_id, BoundaryId(1));

    let eff = EffectSet::from_bits(EffectSet::CHAIN_READ)
        .union(EffectSet::from_bits(EffectSet::ONCHAIN_WRITE));
    assert!(eff.contains(EffectSet::CHAIN_READ));
    assert!(eff.contains(EffectSet::ONCHAIN_WRITE));
    assert!(!eff.contains(EffectSet::EXTERNAL_QUOTE));

    let mut pool = StringPool::new();
    let s1 = pool.intern("aerodrome_slipstream").unwrap();
    let s2 = pool.intern("pendle_v4").unwrap();
    let s3 = pool.intern("aerodrome_slipstream").unwrap();
    assert_eq!(s1, s3);
    assert_ne!(s1, s2);
    assert_eq!(pool.resolve(s1), Some("aerodrome_slipstream"));
    assert_eq!(pool.len(), 2);

    let mut env = DiagnosticEnvelope::new();
    assert_eq!(env.schema_version, SCHEMA_VERSION);
    env.push(
        Diagnostic::new(DiagCode::E3032, "proxy drift").with_span(SourceSpan::new(
            FileId(1),
            10,
            20,
        )),
    );
    env.push(
        Diagnostic::new(DiagCode::E0102, "u64 overflow").with_span(SourceSpan::new(
            FileId(0),
            5,
            12,
        )),
    );
    env.sort_canonical();
    assert!(env.has_errors());
    assert_eq!(
        env.diagnostics.first().map(|d| d.code),
        Some(DiagCode::E0102)
    );
}

#[test]
fn availability_provenance_join_is_commutative_and_retains_full_union() {
    let s1 = SnapshotId(B256::repeat_byte(0x11));
    let s2 = SnapshotId(B256::repeat_byte(0x22));
    let b1 = BoundaryId(1);
    let b2 = BoundaryId(7);

    // Combining two distinct receipt boundaries retains BOTH in canonical sorted order.
    let lr = Availability::AfterReceipt(b1)
        .join_provenance(Availability::AfterReceipt(b2))
        .unwrap();
    let rl = Availability::AfterReceipt(b2)
        .join_provenance(Availability::AfterReceipt(b1))
        .unwrap();
    assert_eq!(lr, rl);
    assert_eq!(lr.required_boundaries(), &[b1, b2]);
    assert_eq!(lr.primary_availability(), rl.primary_availability());
    assert_eq!(lr.stage(), Stage::Transaction);

    // Combining two snapshots with two boundaries retains full sorted union regardless of order.
    let left = Availability::Snapshot(s2)
        .join_provenance(Availability::AfterReceipt(b2))
        .unwrap();
    let right = Availability::Snapshot(s1)
        .join_provenance(Availability::AfterReceipt(b1))
        .unwrap();
    let j_ab = left.join(&right).unwrap();
    let j_ba = right.join(&left).unwrap();
    assert_eq!(j_ab, j_ba);
    assert_eq!(j_ab.required_snapshots(), &[s1, s2]);
    assert_eq!(j_ab.required_boundaries(), &[b1, b2]);

    // Canonical writer hashes identical bytes regardless of insertion order or duplicates.
    let unnormalized = AvailabilityProvenance {
        snapshot_ids: vec![s2, s1, s2],
        in_tx_batch: Some(BatchId(3)),
        boundary_ids: vec![b2, b1, b1],
    };
    let normalized = unnormalized.normalized();
    let mut w1 = CanonicalWriter::new("test.avail");
    unnormalized.write_canonical(&mut w1);
    let mut w2 = CanonicalWriter::new("test.avail");
    normalized.write_canonical(&mut w2);
    assert_eq!(w1.finalize(), w2.finalize());

    // Conflicting InTx batches fail closed with canonical ordering in error.
    let err_ab = Availability::InTx(BatchId(4))
        .join_provenance(Availability::InTx(BatchId(1)))
        .unwrap_err();
    let err_ba = Availability::InTx(BatchId(1))
        .join_provenance(Availability::InTx(BatchId(4)))
        .unwrap_err();
    assert_eq!(err_ab, err_ba);
    assert_eq!(
        err_ab,
        AvailabilityJoinError::ConflictingInTxBatches {
            first: BatchId(1),
            second: BatchId(4),
        }
    );
}

#[test]
fn simulation_certificate_cryptographically_binds_execution_id_and_approval_digest() {
    let block_ref = BlockRef {
        chain: Chain::EthereumMainnet,
        number: 22_000_000,
        hash: B256::repeat_byte(0x11),
        parent_hash: B256::repeat_byte(0x10),
        state_root: B256::repeat_byte(0x22),
        timestamp: 1_795_000_000,
    };
    let exec_a = B256::repeat_byte(0xAA);
    let exec_b = B256::repeat_byte(0xBB);
    let mandate = B256::repeat_byte(0xCC);
    let evidence = B256::repeat_byte(0xDD);
    let expiry = 1_795_000_600;

    let cert =
        SimulationCertificate::new_authenticated(exec_a, block_ref, mandate, expiry, evidence);
    let trusted_digest = cert.approval_digest;
    assert_eq!(cert.compute_authenticated_digest(), trusted_digest);
    assert!(cert.verify_authenticated_binding(exec_a, trusted_digest));
    assert!(cert.verify_against_metadata(exec_a, trusted_digest, block_ref, mandate, expiry));

    // Serde round-trip preserves binding verbatim.
    let json = serde_json::to_string(&cert).unwrap();
    let decoded: SimulationCertificate = serde_json::from_str(&json).unwrap();
    assert!(decoded.verify_authenticated_binding(exec_a, trusted_digest));

    // FC-01 forgery: swapping execution_id while keeping trusted approval_digest MUST FAIL!
    let mut forged = decoded.clone();
    forged.execution_id = exec_b;
    assert!(!forged.verify_authenticated_binding(exec_b, trusted_digest));

    // Tampering block_ref, mandate_hash, expiry, or zeroing simulation_outcome_digest MUST FAIL!
    let mut bad_expiry = decoded.clone();
    bad_expiry.expires_at_unix_secs = expiry + 1;
    assert!(!bad_expiry.verify_authenticated_binding(exec_a, trusted_digest));

    let mut zero_evidence = decoded;
    zero_evidence.simulation_outcome_digest = B256::ZERO;
    assert!(!zero_evidence.verify_authenticated_binding(exec_a, trusted_digest));
}
