//! End-to-end live history barrier against the same HTTP fault server as ordinary header reads.

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use alloy_primitives::B256;
use hpm_domain::Chain;
use hpm_rpc::{ErpcClient, ErpcConfig, RpcError, SnapshotHeader};
use serde_json::{Value, json};

use super::{
    BatchFaultServerState, FaultScript, LiveWire, hash_for_block, rpc_error, set_block_field,
    spawn_batch_fault_server, test_client,
};

impl LiveWire {
    pub(super) fn should_drop(&self, request: &Value) -> bool {
        self.drop_when.is_some_and(|drop| {
            self.dropped
                .try_update(SeqCst, SeqCst, |n| drop(request, n).then_some(n + 1))
                .is_ok()
        })
    }

    pub(super) fn http_response(&self, request: &Value, mut reply: Value) -> String {
        if !request.is_array()
            && self
                .throttle_singles
                .try_update(SeqCst, SeqCst, |n| n.checked_sub(1))
                .is_ok()
        {
            return super::fault_http_response(FaultScript::Http429Once)
                .unwrap_or_default()
                .to_owned();
        }
        if let Some(edit) = self.edit {
            edit(&mut reply);
        }
        let payload = reply.to_string();
        let status = self
            .status
            .filter(|_| request.is_array())
            .unwrap_or("200 OK");
        format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{payload}",
            payload.len()
        )
    }

    pub(super) async fn record(&self, request: &Value, bypass: Option<&str>) {
        let items = request.as_array().map_or_else(
            || std::slice::from_ref(request),
            |batch| {
                self.batches.fetch_add(1, SeqCst);
                batch.as_slice()
            },
        );
        if bypass != Some("true")
            || items.len() > 50
            || items.iter().any(|q| {
                q.get("method").and_then(Value::as_str) != Some("eth_getBlockByNumber")
                    || q.pointer("/params/1").and_then(Value::as_bool) != Some(false)
            })
        {
            self.invalid.fetch_add(1, SeqCst);
        }
        self.items.fetch_add(items.len(), SeqCst);
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
    }
}

fn fixture(edit: fn(&mut Value)) -> BatchFaultServerState {
    BatchFaultServerState {
        live: LiveWire {
            edit: Some(edit),
            ..LiveWire::default()
        },
        ..BatchFaultServerState::new()
    }
}

async fn start(
    state: BatchFaultServerState,
) -> Result<(ErpcClient, Arc<BatchFaultServerState>), String> {
    let state = Arc::new(state);
    let url = spawn_batch_fault_server(Chain::Base, Arc::clone(&state)).await?;
    Ok((
        test_client(Chain::Base, url).map_err(|err| err.to_string())?,
        state,
    ))
}

fn counts(state: &BatchFaultServerState) -> (usize, usize, usize) {
    let wire = &state.live;
    assert_eq!(
        wire.invalid.load(SeqCst),
        0,
        "wrong method, size, transaction flag or bypass"
    );
    (
        state.http_posts.load(SeqCst),
        wire.batches.load(SeqCst),
        wire.items.load(SeqCst),
    )
}

fn headers(n: u64) -> Vec<SnapshotHeader> {
    (100..100 + n)
        .rev()
        .map(|height| SnapshotHeader {
            chain: Chain::Base,
            block_number: height,
            block_hash: hash_for_block(height),
            parent_hash: hash_for_block(height - 1),
            state_root: B256::repeat_byte(0x33),
            timestamp: 1_700_000_000 + height * 12,
            base_fee_per_gas: 1_000_000_000,
            excess_blob_gas: None,
            prevrandao: Some(B256::repeat_byte(0x44)),
        })
        .collect()
}

#[tokio::test]
async fn reordered_repeated_and_mixed_chain_inputs_keep_every_live_check() {
    let (client, state) = start(fixture(|reply| {
        if let Some(batch) = reply.as_array_mut() {
            batch.reverse();
        }
    }))
    .await
    .unwrap();
    for n in [0, 1, 16] {
        client.verify_headers_canonical(&headers(n)).await.unwrap();
    }
    assert_eq!(counts(&state), (17, 0, 17));
    let mut schedule = headers(512);
    let mut pin = *schedule.first().unwrap();
    pin.prevrandao = None;
    schedule.push(pin);
    client.verify_headers_canonical(&schedule).await.unwrap();
    assert_eq!(counts(&state), (28, 11, 530));
    assert_eq!(client.telemetry().canonical_checks, 530);
    schedule.last_mut().unwrap().timestamp += 1;
    assert!(matches!(
        client.verify_headers_canonical(&schedule).await,
        Err(RpcError::ReorgDetected { .. })
    ));

    let base = Arc::new(fixture(|_| {}));
    let optimism = Arc::new(fixture(|_| {}));
    let urls = [
        (
            Chain::Base,
            spawn_batch_fault_server(Chain::Base, Arc::clone(&base))
                .await
                .unwrap(),
        ),
        (
            Chain::Optimism,
            spawn_batch_fault_server(Chain::Optimism, Arc::clone(&optimism))
                .await
                .unwrap(),
        ),
    ];
    let client = ErpcClient::new(
        ErpcConfig::from_endpoints(
            urls.into(),
            super::ErpcEndpointPolicy::LoopbackOrClusterInternal,
            super::PathValidationMode::RequireErpcChainPath,
        )
        .unwrap(),
    )
    .unwrap();
    let mut mixed = headers(20);
    mixed.last_mut().unwrap().chain = Chain::Optimism;
    client.verify_headers_canonical(&mixed).await.unwrap();
    assert_eq!(counts(&base), (19, 0, 19));
    assert_eq!(counts(&optimism), (1, 0, 1));
}

#[tokio::test]
async fn canonical_fields_and_nulls_match_single_read_errors() {
    for field in [
        "hash",
        "number",
        "parentHash",
        "timestamp",
        "stateRoot",
        "mixHash",
    ] {
        let mut config = fixture(|_| {});
        let mut schedule = headers(20);
        let header = schedule.first_mut().unwrap();
        match field {
            "hash" => header.block_hash = B256::ZERO,
            "number" => config.mismatch_block = header.block_number,
            "parentHash" => header.parent_hash = B256::ZERO,
            "timestamp" => header.timestamp += 1,
            "stateRoot" => header.state_root = B256::ZERO,
            _ => header.prevrandao = Some(B256::ZERO),
        }
        let (client, state) = start(config).await.unwrap();
        let single = client.verify_header_canonical(header).await.unwrap_err();
        let batch = client
            .verify_headers_canonical(&schedule)
            .await
            .unwrap_err();
        assert!(matches!(batch, RpcError::ReorgDetected { .. }), "{field}");
        assert_eq!(single.to_string(), batch.to_string());
        assert_eq!(counts(&state), (2, 1, 17));
    }
    let mut config = fixture(|_| {});
    config.missing_block = 119;
    let (client, _) = start(config).await.unwrap();
    let schedule = headers(20);
    let single = client
        .verify_header_canonical(schedule.first().unwrap())
        .await
        .unwrap_err();
    let batch = client
        .verify_headers_canonical(&schedule)
        .await
        .unwrap_err();
    assert!(matches!(batch, RpcError::BlockNotFound { .. }));
    assert_eq!(single.to_string(), batch.to_string());
}

#[tokio::test]
async fn batch_reorg_evicts_the_same_pinned_code_as_a_single_read() {
    let (client, state) = start(fixture(|_| {})).await.unwrap();
    let mut schedule = headers(20);
    let header = *schedule.first().unwrap();
    let address = super::numbered_address(1);
    client.get_code_pinned(&header, address).await.unwrap();
    schedule.first_mut().unwrap().state_root = B256::ZERO;
    assert!(matches!(
        client.verify_headers_canonical(&schedule).await,
        Err(RpcError::ReorgDetected { .. })
    ));
    client.get_code_pinned(&header, address).await.unwrap();
    assert_eq!(
        state.code_items.load(SeqCst),
        2,
        "reorg must evict the original pin"
    );
}

#[tokio::test]
async fn no_replay_can_hide_mixed_errors_or_incomplete_envelopes() {
    let cases: [fn(&mut Value); 8] = [
        |r| {
            r.as_array_mut().unwrap().pop();
        },
        |r| *r.pointer_mut("/0/id").unwrap() = json!(1),
        |r| *r.pointer_mut("/0/id").unwrap() = json!(9999),
        |r| *r.pointer_mut("/0/result").unwrap() = json!({"malformed": true}),
        |r| *r = rpc_error(&Value::Null, -32000, "denied"),
        |r| r[0] = rpc_error(&json!(0), -32005, "execution reverted"),
        |r| {
            r[0] = rpc_error(&json!(0), -32005, "response too large");
            r[2] = rpc_error(&json!(2), -32000, "batch internal error");
        },
        |r| {
            r[0] = rpc_error(&json!(0), 429, "rate limit");
            r[2] = rpc_error(&json!(2), -32000, "not canonical");
        },
    ];
    for edit in cases {
        let (client, state) = start(fixture(edit)).await.unwrap();
        assert!(matches!(
            client.verify_headers_canonical(&headers(20)).await,
            Err(RpcError::RpcCallFailed { .. })
        ));
        assert_eq!(counts(&state), (1, 1, 16));
        assert!(client.is_json_rpc_batch_supported(Chain::Base));
    }
    let (client, state) = start(fixture(|r| {
        r[0] = rpc_error(&json!(0), -32005, "response too large");
        *r.pointer_mut("/1/result/stateRoot").unwrap() = json!(B256::ZERO);
        *r.pointer_mut("/2/result").unwrap() = Value::Null;
        r.as_array_mut().unwrap().reverse();
    }))
    .await
    .unwrap();
    assert!(
        matches!(client.verify_headers_canonical(&headers(20)).await, Err(RpcError::ReorgDetected{expected,..}) if expected == hash_for_block(118))
    );
    assert_eq!(counts(&state), (1, 1, 16));
}

#[tokio::test]
async fn dropped_and_rate_limited_posts_have_one_shared_retry_budget() {
    for fault in [
        FaultScript::DropSocketOnce,
        FaultScript::Http429Once,
        FaultScript::Http503Once,
    ] {
        let (client, state) = start(fixture(|_| {})).await.unwrap();
        state.set_fault(fault, 1);
        client.verify_headers_canonical(&headers(99)).await.unwrap();
        assert_eq!(counts(&state), (20, 4, 115));
        assert_eq!(client.telemetry().canonical_checks, 99);
        assert!(client.is_json_rpc_batch_supported(Chain::Base));

        let (client, state) = start(fixture(|_| {})).await.unwrap();
        state.set_fault(fault, usize::MAX);
        assert!(matches!(
            client.verify_headers_canonical(&headers(512)).await,
            Err(RpcError::RpcCallFailed { .. })
        ));
        // The failed opening array spent one attempt. Only the first slot gets
        // the remaining three while the endpoint stays down.
        assert_eq!(counts(&state), (4, 1, 19));
        assert!(client.is_json_rpc_batch_supported(Chain::Base));
    }
    for status in [None, Some("429 Too Many Requests")] {
        let mut config = fixture(|r| {
            if r.is_array() {
                r[0] = rpc_error(&json!(0), 429, "rate limit");
            }
        });
        config.live.status = status;
        let (client, state) = start(config).await.unwrap();
        client.verify_headers_canonical(&headers(20)).await.unwrap();
        assert_eq!(counts(&state), (4, 2, 22), "only retry rate-limited items");
        assert_eq!(client.telemetry().canonical_checks, 20);
    }
}

// The descending 512-header fixture starts at 611. The opening probe consumes 16.
const FIRST_WIDE_HEIGHT: &str = "0x253"; // 595

#[tokio::test]
async fn rejected_wave_then_disconnect_keeps_the_original_budget() {
    let mut config = fixture(|_| {});
    // 16 clean, then 200 rejected with HTTP 413. Only the first fallback stays down.
    config.max_batch_items.store(16, SeqCst);
    config.live.drop_when =
        Some(|req, _| req.pointer("/params/0").and_then(Value::as_str) == Some(FIRST_WIDE_HEIGHT));
    let (client, state) = start(config).await.unwrap();
    assert!(matches!(
        client.verify_headers_canonical(&headers(512)).await,
        Err(RpcError::RpcCallFailed { .. })
    ));
    assert_eq!(counts(&state), (8, 5, 219));
    assert_eq!(state.live.dropped.load(SeqCst), 3);
    assert!(client.is_json_rpc_batch_supported(Chain::Base));
}

#[tokio::test]
async fn repeated_array_disconnects_do_not_expand_to_the_whole_schedule() {
    let mut config = fixture(|_| {});
    config.live.drop_when = Some(|req, _| req.is_array());
    let (client, state) = start(config).await.unwrap();
    client
        .verify_headers_canonical(&headers(512))
        .await
        .unwrap();
    assert_eq!(counts(&state), (514, 2, 544));
    assert_eq!(client.telemetry().canonical_checks, 512);
    assert!(client.is_json_rpc_batch_supported(Chain::Base));
}

#[tokio::test]
async fn fallback_errors_follow_input_order_even_when_the_first_retry_backs_off() {
    let mut config = fixture(|r| {
        if r.is_array() {
            r[0] = rpc_error(&json!(0), 429, "rate limit");
            r[1] = rpc_error(&json!(1), -32005, "response too large");
            r.as_array_mut().unwrap().reverse();
        }
    });
    config.missing_block = 119;
    config.mismatch_block = 118;
    let (client, state) = start(config).await.unwrap();
    assert!(matches!(
        client.verify_headers_canonical(&headers(20)).await,
        Err(RpcError::BlockNotFound { .. })
    ));
    assert_eq!(counts(&state), (3, 1, 18));
}

fn first_batch_height(req: &Value) -> Option<u64> {
    super::parse_hex_u64(req.pointer("/0/params/0")?.as_str()?).ok()
}

fn drop_middle_array() -> BatchFaultServerState {
    let mut config = fixture(|reply| {
        if let Some(batch) = reply.as_array_mut() {
            batch.reverse();
        }
    });
    // 512 descending anchors. The second array after 216 clean slots covers 345..=296.
    config.live.drop_when = Some(|req, n| n == 0 && first_batch_height(req) == Some(345));
    config
}

#[tokio::test]
async fn isolated_disconnect_recovers_once_then_probes_one_throttled_single() {
    let schedule = headers(512);
    for (drops, mut config) in [(1, drop_middle_array()), (2, two_isolated_drops())] {
        config.live.throttle_singles = usize::MAX.into();
        config.live.delay = Duration::from_millis(5);
        let (client, state) = start(config).await.unwrap();
        let started = std::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            client.verify_headers_canonical(&schedule),
        )
        .await
        .unwrap();
        let (posts, batches, items) = counts(&state);
        let checks = client.telemetry().canonical_checks;
        eprintln!(
            "drops={drops} elapsed_us={} posts={posts} batches={batches} items={items} checks={checks} outcome={result:?}",
            started.elapsed().as_micros()
        );
        assert_eq!(state.live.dropped.load(SeqCst), drops);
        assert!(client.is_json_rpc_batch_supported(Chain::Base));
        if drops == 1 {
            result.unwrap();
            assert_eq!((posts, batches, items, checks), (12, 12, 562, 512));
        } else {
            // One attempt was spent in the second lost array. Only its first slot
            // gets the remaining three attempts until we know singles work again.
            assert!(
                matches!(result, Err(RpcError::RpcCallFailed { detail, .. }) if detail.contains("429"))
            );
            assert_eq!((posts, batches, items, checks), (13, 10, 469, 416));
        }
    }
}

#[tokio::test]
async fn isolated_drop_cannot_mask_a_sibling_or_replayed_reorg() {
    for (height, expected_counts) in [(196, (9, 9, 416)), (296, (10, 10, 466))] {
        let mut config = drop_middle_array();
        config.mismatch_block = height;
        let (client, state) = start(config).await.unwrap();
        let result = client.verify_headers_canonical(&headers(512)).await;
        assert!(
            matches!(result, Err(RpcError::ReorgDetected { expected, .. }) if expected == hash_for_block(height))
        );
        assert_eq!(counts(&state), expected_counts);
        assert_eq!(client.telemetry().canonical_checks, 416);
    }
}

fn two_isolated_drops() -> BatchFaultServerState {
    let mut config = drop_middle_array();
    config.live.drop_when = Some(|req, n| {
        matches!(
            (n, first_batch_height(req)),
            (0, Some(545)) | (1, Some(345))
        )
    });
    config
}

#[tokio::test]
async fn only_one_array_replay_is_allowed_across_waves() {
    let (client, state) = start(two_isolated_drops()).await.unwrap();
    client
        .verify_headers_canonical(&headers(512))
        .await
        .unwrap();
    // First lost POST gets one replay. The second gets exactly 50 bounded singles.
    assert_eq!(counts(&state), (63, 13, 612));
    assert_eq!(state.live.dropped.load(SeqCst), 2);
    assert_eq!(client.telemetry().canonical_checks, 512);
}

#[tokio::test]
async fn last_single_attempt_still_checks_the_dropped_header_and_discovery_pin() {
    // The first fallback is height 345. Height 612 is a separate discovery pin
    // appended after all 512 schedule entries, just as in history.
    for (stale, expected_counts, checks) in [
        (None, (65, 13, 615), 513),
        (Some(345), (13, 10, 469), 416),
        (Some(612), (65, 13, 615), 513),
    ] {
        let mut config = two_isolated_drops();
        config.live.throttle_singles = 2.into();
        let mut schedule = headers(513);
        schedule.rotate_left(1);
        if let Some(height) = stale {
            let header = schedule
                .iter_mut()
                .find(|h| h.block_number == height)
                .unwrap();
            header.block_hash = B256::ZERO;
        }
        let (client, state) = start(config).await.unwrap();
        let result = client.verify_headers_canonical(&schedule).await;
        if let Some(height) = stale {
            assert!(
                matches!(result, Err(RpcError::ReorgDetected { expected, observed, .. })
                    if expected == B256::ZERO && observed == hash_for_block(height))
            );
        } else {
            result.unwrap();
        }
        assert_eq!(counts(&state), expected_counts);
        assert_eq!(state.live.dropped.load(SeqCst), 2);
        assert_eq!(client.telemetry().canonical_checks, checks);
    }
}

#[tokio::test]
async fn second_disconnect_leaves_only_two_single_attempts() {
    let mut config = drop_middle_array();
    config.live.drop_when = Some(|req, _| first_batch_height(req) == Some(345));
    config.live.throttle_singles = usize::MAX.into();
    let (client, state) = start(config).await.unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(5),
        client.verify_headers_canonical(&headers(512)),
    )
    .await
    .unwrap();
    assert!(
        matches!(result, Err(RpcError::RpcCallFailed { detail, .. }) if detail.contains("429"))
    );
    assert_eq!(counts(&state), (12, 10, 468));
    assert_eq!(state.live.dropped.load(SeqCst), 2);
    assert_eq!(client.telemetry().canonical_checks, 416);
    assert!(client.is_json_rpc_batch_supported(Chain::Base));
}

#[tokio::test]
async fn fully_dropped_late_wave_recovers_every_slot_before_advancing() {
    for reorg in [false, true] {
        let mut config = fixture(|_| {});
        config.live.drop_when =
            Some(|req, _| first_batch_height(req).is_some_and(|n| (196..=395).contains(&n)));
        if reorg {
            config.mismatch_block = 196;
        }
        let (client, state) = start(config).await.unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(5),
            client.verify_headers_canonical(&headers(512)),
        )
        .await
        .unwrap();
        if reorg {
            assert!(
                matches!(result, Err(RpcError::ReorgDetected { expected, .. }) if expected == hash_for_block(196))
            );
            assert_eq!(counts(&state), (209, 9, 616));
        } else {
            result.unwrap();
            assert_eq!(counts(&state), (212, 12, 712));
            assert_eq!(client.telemetry().canonical_checks, 512);
        }
        assert_eq!(state.live.dropped.load(SeqCst), 4);
        assert!(client.is_json_rpc_batch_supported(Chain::Base));
    }
}

#[tokio::test]
async fn lost_wave_checks_the_first_slot_before_sending_more_throttled_singles() {
    // After the initial 216 slots, lose either the last 50 or all four arrays.
    // Two 429s leave exactly one attempt to observe a stale first header.
    for (n, throttles, expected_counts) in [
        (266, usize::MAX, (9, 6, 269)),
        (512, usize::MAX, (12, 9, 419)),
        (512, 2, (12, 9, 419)),
    ] {
        let mut config = fixture(|r| add_transactions(r, 300));
        config.live.drop_when = Some(if n == 266 {
            |req, _| first_batch_height(req) == Some(149)
        } else {
            |req, _| first_batch_height(req).is_some_and(|h| (196..=395).contains(&h))
        });
        config.live.throttle_singles = throttles.into();
        let (client, state) = start(config).await.unwrap();
        let mut schedule = headers(n);
        if throttles == 2 {
            schedule
                .iter_mut()
                .find(|h| h.block_number == 395)
                .unwrap()
                .block_hash = B256::ZERO;
        }
        let result = client.verify_headers_canonical(&schedule).await;
        if throttles == 2 {
            assert!(
                matches!(result, Err(RpcError::ReorgDetected { expected, observed, .. })
                    if expected == B256::ZERO && observed == hash_for_block(395))
            );
        } else {
            assert!(
                matches!(result, Err(RpcError::RpcCallFailed { detail, .. }) if detail.contains("429"))
            );
        }
        assert_eq!(counts(&state), expected_counts);
        assert!(client.is_json_rpc_batch_supported(Chain::Base));
    }
}

#[tokio::test]
async fn later_batch_terminal_error_prevents_replaying_a_dropped_sibling() {
    for missing in [false, true] {
        let mut config = fixture(|_| {});
        // After 216 successes, the first three POSTs disconnect. The final slot of
        // the fourth POST must still win over recovery of all 150 missing replies.
        config.live.drop_when =
            Some(|req, _| first_batch_height(req).is_some_and(|n| (246..=395).contains(&n)));
        if missing {
            config.missing_block = 196;
        } else {
            config.mismatch_block = 196;
        }
        let (client, state) = start(config).await.unwrap();
        let error = client
            .verify_headers_canonical(&headers(512))
            .await
            .unwrap_err();
        if missing {
            assert!(matches!(error, RpcError::BlockNotFound { .. }));
        } else {
            assert!(
                matches!(error, RpcError::ReorgDetected {expected,..} if expected == hash_for_block(196))
            );
        }
        assert_eq!(counts(&state), (9, 9, 416));
        assert_eq!(state.live.dropped.load(SeqCst), 3);
    }
}

#[tokio::test]
async fn transport_or_size_indications_cannot_hide_a_terminal_response() {
    let mut config = fixture(|_| {});
    config.mismatch_block = 119;
    config.live.status = Some("503 Service Unavailable");
    let (client, state) = start(config).await.unwrap();
    assert!(matches!(
        client.verify_headers_canonical(&headers(20)).await,
        Err(RpcError::ReorgDetected { .. })
    ));
    assert_eq!(counts(&state), (1, 1, 16));

    let mut config = fixture(|r| {
        if r.is_array() {
            *r = rpc_error(&Value::Null, -32000, "block is not canonical");
        }
    });
    config.live.status = Some("413 Payload Too Large");
    let (client, state) = start(config).await.unwrap();
    assert!(matches!(
        client.verify_headers_canonical(&headers(20)).await,
        Err(RpcError::RpcCallFailed {detail,..}) if detail.contains("not canonical")
    ));
    assert_eq!(counts(&state), (1, 1, 16));
}

#[tokio::test]
async fn payload_limits_do_not_poison_batch_support_or_skip_live_verification() {
    let (client, state) = start(fixture(|reply| {
        if reply.is_array() {
            *reply = rpc_error(&Value::Null, -32600, "batch too large");
        }
    }))
    .await
    .unwrap();
    client.verify_headers_canonical(&headers(99)).await.unwrap();
    assert_eq!(counts(&state), (100, 1, 115));
    assert!(client.is_json_rpc_batch_supported(Chain::Base));
    for supported in [true, false] {
        let (client, state) = start(fixture(|_| {})).await.unwrap();
        state.batch_supported.store(supported, SeqCst);
        state.max_batch_items.store(8, SeqCst);
        client.verify_headers_canonical(&headers(99)).await.unwrap();
        assert_eq!(counts(&state), (100, 1, 115));
        assert_eq!(client.telemetry().canonical_checks, 99);
        assert_eq!(client.is_json_rpc_batch_supported(Chain::Base), supported);
        state.max_batch_items.store(50, SeqCst);
        client.verify_headers_canonical(&headers(99)).await.unwrap();
        assert_eq!(
            counts(&state),
            if supported {
                (103, 4, 214)
            } else {
                (199, 1, 214)
            }
        );
    }
}

fn add_transactions(response: &mut Value, count: usize) {
    let txs = json!(vec![B256::repeat_byte(0x77); count]);
    if let Some(items) = response.as_array_mut() {
        for item in items {
            set_block_field(item, "transactions", txs.clone());
        }
    } else {
        set_block_field(response, "transactions", txs);
    }
}

fn dense_after_probe(reply: &mut Value) {
    let probe = reply.as_array().is_some_and(|items| items.len() == 16);
    add_transactions(reply, if probe { 300 } else { 700 });
}

#[tokio::test]
async fn transaction_heavy_blocks_fit_and_oversize_arrays_are_bounded() {
    let (client, state) = start(fixture(|r| add_transactions(r, 300))).await.unwrap();
    client.verify_headers_canonical(&headers(66)).await.unwrap();
    assert_eq!(counts(&state), (2, 2, 66));
    // A consistently dense response fits at 16 but exceeds 2 MiB at 50.
    let mut config = fixture(|r| add_transactions(r, 700));
    config.live.throttle_singles = usize::MAX.into();
    let (client, state) = start(config).await.unwrap();
    client
        .verify_headers_canonical(&headers(512))
        .await
        .unwrap();
    assert_eq!(counts(&state), (32, 32, 512));
    assert_eq!(client.telemetry().canonical_checks, 512);

    // The probe is only an estimate. A sudden increase must still hit the cap.
    let (client, state) = start(fixture(dense_after_probe)).await.unwrap();
    client.verify_headers_canonical(&headers(66)).await.unwrap();
    assert_eq!(counts(&state), (52, 2, 116));
    assert!(client.is_json_rpc_batch_supported(Chain::Base));
}

#[tokio::test]
async fn dense_wave_disconnects_and_size_rejections_share_one_recovery_probe() {
    // The same outage loses four 16-item arrays or three 50-item arrays with
    // one oversized sibling. Both leave only three attempts for the first slot.
    for (mut config, drops, items) in [
        (fixture(|r| add_transactions(r, 700)), 4, 83),
        (fixture(dense_after_probe), 3, 219),
    ] {
        config.live.drop_when =
            Some(|req, _| first_batch_height(req).is_some_and(|h| (495..=595).contains(&h)));
        config.live.throttle_singles = usize::MAX.into();
        let (client, state) = start(config).await.unwrap();
        let result = client.verify_headers_canonical(&headers(512)).await;
        assert!(
            matches!(result, Err(RpcError::RpcCallFailed { detail, .. }) if detail.contains("429"))
        );
        assert_eq!(state.live.dropped.load(SeqCst), drops);
        assert_eq!(counts(&state), (8, 5, items));
        assert!(client.is_json_rpc_batch_supported(Chain::Base));
    }
}

fn denser_late_blocks(reply: &mut Value) {
    // After 216 verified slots, half the next wave still fits at 50.
    // The remaining blocks fit at 16 but exceed the body cap at 50.
    let height = reply
        .pointer("/0/result/number")
        .or_else(|| reply.pointer("/result/number"))
        .and_then(Value::as_str)
        .and_then(|s| super::parse_hex_u64(s).ok());
    add_transactions(
        reply,
        if height.is_some_and(|n| n <= 295) {
            700
        } else {
            300
        },
    );
}

#[tokio::test]
async fn partial_wave_loss_probes_one_single_even_with_healthy_siblings() {
    for drops in [0, 2] {
        let mut config = fixture(denser_late_blocks);
        if drops == 2 {
            config.live.drop_when =
                Some(|req, _| matches!(first_batch_height(req), Some(345 | 295)));
        }
        config.live.throttle_singles = usize::MAX.into();
        let (client, state) = start(config).await.unwrap();
        let result = client.verify_headers_canonical(&headers(512)).await;
        assert!(
            matches!(result, Err(RpcError::RpcCallFailed { detail, .. }) if detail.contains("429"))
        );
        assert_eq!(state.live.dropped.load(SeqCst), drops);
        assert_eq!(counts(&state), (12, 9, 419));
        assert_eq!(client.telemetry().canonical_checks, 416);
    }
}

#[tokio::test]
async fn sudden_density_increase_shrinks_future_arrays_and_checks_the_last_header() {
    for stale in [false, true] {
        let mut config = fixture(denser_late_blocks);
        if stale {
            config.mismatch_block = 100;
        }
        let (client, state) = start(config).await.unwrap();
        let result = client.verify_headers_canonical(&headers(512)).await;
        if stale {
            assert!(
                matches!(result, Err(RpcError::ReorgDetected { expected, .. }) if expected == hash_for_block(100))
            );
        } else {
            result.unwrap();
        }
        // Nine original arrays, 100 affected slots as singles, then six small arrays.
        assert_eq!(counts(&state), (115, 15, 612));
        assert_eq!(client.telemetry().canonical_checks, 512);
        assert!(client.is_json_rpc_batch_supported(Chain::Base));
    }
}

/// Loopback timing control for the final barrier only. Alternate order to reduce warm-up bias.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "wall-clock probe with injected per-POST latency"]
async fn live_barrier_probe() {
    use futures_util::stream::{self, StreamExt};

    let schedule = headers(512);
    for (ms, drops) in [(35, 0), (35, 1), (100, 1), (0, 0)] {
        for round in 0..5 {
            for batched in [round % 2 == 1, round % 2 == 0] {
                let mut config = fixture(|r| add_transactions(r, 100));
                config.live.delay = Duration::from_millis(ms);
                config.set_fault(FaultScript::DropSocketOnce, drops);
                let (client, state) = start(config).await.unwrap();
                let started = std::time::Instant::now();
                if batched {
                    client.verify_headers_canonical(&schedule).await.unwrap();
                } else {
                    let mut singles = stream::iter(&schedule)
                        .map(|h| client.verify_header_canonical(h))
                        .buffer_unordered(16);
                    while let Some(result) = singles.next().await {
                        result.unwrap();
                    }
                }
                let elapsed = started.elapsed();
                let (posts, _, items) = counts(&state);
                assert_eq!(client.telemetry().canonical_checks, 512);
                eprintln!(
                    "ms={ms} drops={drops} batched={batched} elapsed_us={} posts={posts} items={items}",
                    elapsed.as_micros()
                );
            }
        }
    }
}

#[tokio::test]
async fn live_headers_reuse_the_accepted_width_after_a_wide_size_limit() {
    for status_limit in [true, false] {
        let config = if status_limit {
            let config = fixture(|_| {});
            config.max_batch_items.store(25, SeqCst);
            config
        } else {
            fixture(|reply| {
                if reply.as_array().is_some_and(|items| items.len() > 25) {
                    *reply = rpc_error(&Value::Null, -32005, "max batch size exceeded");
                } else if let Some(batch) = reply.as_array_mut() {
                    batch.reverse();
                }
            })
        };
        let (client, state) = start(config).await.unwrap();
        client
            .verify_headers_canonical(&headers(512))
            .await
            .unwrap();
        // One accepted probe, four large refusals, one single recovery
        // probe, then 199 retried and 296 fresh checks, at most 16 per POST.
        assert_eq!(counts(&state), (38, 37, 712));
        assert_eq!(client.telemetry().canonical_checks, 512);
        assert!(client.is_json_rpc_batch_supported(Chain::Base));
    }
}

#[tokio::test]
async fn narrow_live_recovery_still_checks_for_reorgs_and_charges_retries() {
    let mut config = fixture(|_| {});
    config.max_batch_items.store(25, SeqCst);
    config.mismatch_block = 590;
    let (client, state) = start(config).await.unwrap();
    assert!(matches!(
        client.verify_headers_canonical(&headers(512)).await,
        Err(RpcError::ReorgDetected { expected, .. }) if expected == hash_for_block(590)
    ));
    assert_eq!(counts(&state), (7, 6, 233));

    let mut config = fixture(|_| {});
    config.max_batch_items.store(25, SeqCst);
    // Height 594 follows the single probe at 595. The large refusal
    // and the dropped smaller array leave two single attempts.
    config.live.drop_when = Some(|req, _| {
        first_batch_height(req) == Some(594)
            || req.pointer("/params/0").and_then(Value::as_str) == Some("0x252")
    });
    let (client, state) = start(config).await.unwrap();
    assert!(matches!(
        client.verify_headers_canonical(&headers(512)).await,
        Err(RpcError::RpcCallFailed { .. })
    ));
    assert_eq!(counts(&state), (9, 6, 235));
}

fn throttle_narrow_member(reply: &mut Value) {
    if reply.pointer("/0/result/number").and_then(Value::as_str) == Some("0x94")
        && let Some(items) = reply.as_array_mut()
        && let Some(item) = items.get_mut(3)
    {
        *item = rpc_error(&json!(3), 429, "rate limit");
        items.reverse();
    }
}

fn narrow_throttle() -> BatchFaultServerState {
    // Of 66 descending checks, 16 pass, 50 are refused and the single at
    // 149 succeeds. The gateway throttles only item 3 in 148..=133.
    let config = fixture(throttle_narrow_member);
    config.max_batch_items.store(25, SeqCst);
    config
}

#[tokio::test]
async fn narrow_throttle_bounds_the_untouched_singles_and_preserves_attempts() {
    let mut config = narrow_throttle();
    // Block the first untouched header at 132. Only its three peers
    // may be sent before it exhausts the three remaining attempts.
    config.live.drop_when =
        Some(|req, _| req.pointer("/params/0").and_then(Value::as_str) == Some("0x84"));
    let (client, state) = start(config).await.unwrap();
    assert!(matches!(
        client.verify_headers_canonical(&headers(66)).await,
        Err(RpcError::RpcCallFailed { .. })
    ));
    assert_eq!(state.live.dropped.load(SeqCst), 3);
    assert_eq!(counts(&state), (11, 3, 90));
}

#[tokio::test]
async fn narrow_throttle_still_checks_the_last_header() {
    let mut config = narrow_throttle();
    config.mismatch_block = 100;
    let (client, state) = start(config).await.unwrap();
    assert!(matches!(
        client.verify_headers_canonical(&headers(66)).await,
        Err(RpcError::ReorgDetected {expected,..}) if expected == hash_for_block(100)
    ));
    assert_eq!(client.telemetry().canonical_checks, 66);
    assert_eq!(counts(&state), (38, 3, 117));
    assert!(client.is_json_rpc_batch_supported(Chain::Base));
}

#[tokio::test]
async fn narrow_throttle_holds_the_next_group_behind_a_stalled_tail() {
    // 132, 131 and 130 can complete, but a persistent throttle on 129
    // must not admit 128 through 126 while that last slot retries.
    let mut config = narrow_throttle();
    config.live.edit = Some(|reply| {
        throttle_narrow_member(reply);
        if reply.pointer("/result/number").and_then(Value::as_str) == Some("0x81") {
            *reply = rpc_error(&reply["id"], 429, "rate limit");
        }
    });
    let (client, state) = start(config).await.unwrap();
    assert!(matches!(
        client.verify_headers_canonical(&headers(66)).await,
        Err(RpcError::RpcCallFailed { detail, .. }) if detail.contains("429")
    ));
    // Five POSTs through the throttled member's single retry, three
    // successful peers, and the three remaining attempts at height 129.
    assert_eq!(counts(&state), (11, 3, 90));
}

#[tokio::test]
async fn a_falling_cap_stops_array_recovery_without_disabling_future_batches() {
    let (client, state) = start(fixture(|reply| {
        // Only the opening probe at height 165 is accepted at width 16.
        if reply.as_array().is_some_and(|items| items.len() > 8)
            && reply.pointer("/0/result/number").and_then(Value::as_str) != Some("0xa5")
        {
            *reply = rpc_error(&Value::Null, -32005, "max batch size exceeded");
        }
    }))
    .await
    .unwrap();
    client.verify_headers_canonical(&headers(66)).await.unwrap();
    // Three arrays (16 accepted, 50 and 16 refused) and 50 singles.
    assert_eq!(counts(&state), (53, 3, 132));
    assert_eq!(client.telemetry().canonical_checks, 66);
    assert!(client.is_json_rpc_batch_supported(Chain::Base));
}
