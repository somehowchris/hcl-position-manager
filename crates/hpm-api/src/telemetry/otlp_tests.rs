use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::{
    ApiMetrics, CompletedHttpSpan, OTLP_FALLBACK_BATCH, OTLP_MAX_BATCH_BYTES, OTLP_QUEUE_CAPACITY,
    OtlpSpanExporter, encode_otlp_json_batch, export_otlp_queue,
};

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const TOO_LARGE: &[u8] =
    b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const UNAVAILABLE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

// Count only spans dropped by the worker, excluding the collector's expected bodies.
tokio::task_local! {
    static RELEASED_SPANS: Arc<AtomicUsize>;
}

impl Drop for CompletedHttpSpan {
    fn drop(&mut self) {
        let _ = RELEASED_SPANS.try_with(|count| count.fetch_add(1, Ordering::Relaxed));
    }
}

fn span(id: usize) -> CompletedHttpSpan {
    CompletedHttpSpan {
        trace_id: format!("{id:032x}"),
        span_id: format!("{id:016x}"),
        parent_span_id: None,
        method: String::from("GET"),
        path: String::from("/v1/plans/{plan_id}"),
        status_code: 200,
        start_time_unix_nano: 1,
        end_time_unix_nano: 2,
    }
}

async fn receive(listener: &TcpListener, expected: &[CompletedHttpSpan]) -> TcpStream {
    receive_at(listener, "/v1/traces", expected).await
}

async fn receive_at(
    listener: &TcpListener,
    path: &str,
    expected: &[CompletedHttpSpan],
) -> TcpStream {
    let (socket, _) = listener.accept().await.expect("accept POST");
    let mut reader = BufReader::new(socket);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .await
        .expect("read request line");
    let mut request = line.split_whitespace();
    assert_eq!(request.next(), Some("POST"), "unexpected request: {line}");
    assert_eq!(request.next(), Some(path), "unexpected target: {line}");
    let mut length = None;
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await.expect("read header");
        assert_ne!(n, 0, "incomplete headers");
        if line == "\r\n" {
            break;
        }
        if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            length = value.trim().parse::<usize>().ok();
        }
    }
    let json = serde_json::to_vec(&encode_otlp_json_batch(expected)).expect("expected body");
    assert_eq!(length, Some(json.len()), "unexpected POST size");
    assert!(
        expected.len() == 1 || json.len() <= OTLP_MAX_BATCH_BYTES,
        "oversized multi-span POST"
    );
    let mut body = vec![0; json.len()];
    reader.read_exact(&mut body).await.expect("read body");
    assert_eq!(body, json, "spans must arrive intact and in order");
    reader.into_inner()
}

// Optionally hold a single-span request open while filling the queue. Enqueue the final
// spans and close the sender during the next POST. An empty reply drops the connection.
// The allocation scanner reads this file independently of the parent module's test gate.
#[cfg(test)]
async fn check_drain(
    primer: Option<CompletedHttpSpan>,
    queued: &[CompletedHttpSpan],
    final_spans: &[CompletedHttpSpan],
    replies: &[(&[CompletedHttpSpan], &[u8])],
    successes: usize,
    failures: usize,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind collector");
    let url = format!(
        "http://{}/v1/traces",
        listener.local_addr().expect("collector address")
    );
    let client = reqwest::Client::builder()
        .no_proxy()
        .build()
        .expect("client");
    let metrics = Arc::new(ApiMetrics::new());
    let (tx, rx) = mpsc::channel(OTLP_QUEUE_CAPACITY);
    let worker = export_otlp_queue(rx, client, url, Arc::clone(&metrics));
    let released = Arc::new(AtomicUsize::new(0));
    let worker = RELEASED_SPANS.scope(Arc::clone(&released), worker);
    let collector = async move {
        let exporter = OtlpSpanExporter { tx: Some(tx) };
        let first = if let Some(item) = primer {
            exporter.record_span(item.clone());
            Some(receive(&listener, &[item]).await)
        } else {
            None
        };
        for item in queued {
            exporter.record_span(item.clone());
        }
        let mut settled = usize::from(first.is_some());
        if let Some(mut socket) = first {
            socket.write_all(OK).await.expect("release first POST");
        }
        let mut sender = Some(exporter);
        for (expected, reply) in replies {
            let mut socket = receive(&listener, expected).await;
            assert_eq!(
                released.load(Ordering::Relaxed),
                settled,
                "release settled spans before waiting for the next reply"
            );
            if *reply != TOO_LARGE || expected.len() <= OTLP_FALLBACK_BATCH {
                settled += expected.len();
            }
            if let Some(sender) = sender.take() {
                for item in final_spans {
                    sender.record_span(item.clone());
                }
            }
            socket.write_all(reply).await.expect("respond");
        }
    };
    timeout(Duration::from_secs(10), async {
        tokio::join!(worker, collector)
    })
    .await
    .expect("worker must finish draining after sender drop");
    assert_counts(&metrics, successes, failures);
}

fn assert_counts(metrics: &ApiMetrics, successes: usize, failures: usize) {
    let text = metrics.render_prometheus();
    assert!(
        text.contains(&format!("hpm_otlp_spans_exported_total {successes}\n")),
        "{text}"
    );
    assert!(
        text.contains(&format!("hpm_otlp_export_failures_total {failures}\n")),
        "{text}"
    );
}

#[test]
fn exporter_stays_disabled_without_a_runtime() {
    let exporter = OtlpSpanExporter::start_optional(
        Some("http://127.0.0.1:4318"),
        Arc::new(ApiMetrics::new()),
    );
    assert!(!exporter.is_enabled(), "no worker without a runtime");
}

#[test]
fn runtime_shutdown_counts_only_the_in_flight_post_as_failed() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let metrics = Arc::new(ApiMetrics::new());
    let collect = async {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind collector");
        let url = format!(
            "http://{}",
            listener.local_addr().expect("collector address")
        );
        let exporter = OtlpSpanExporter::start_optional(Some(&url), Arc::clone(&metrics));
        exporter.record_span(span(1));
        let mut first = receive(&listener, &[span(1)]).await;
        let queued: Vec<_> = (2..=257).map(span).collect();
        for item in &queued {
            exporter.record_span(item.clone());
        }
        first.write_all(OK).await.expect("acknowledge first POST");
        let held = receive(&listener, &queued).await;
        exporter.record_span(span(258)); // Queued, but never attempted.
        drop(exporter);
        assert_counts(&metrics, 1, 0);
        held
    };
    let held = runtime
        .block_on(async { timeout(Duration::from_secs(10), collect).await })
        .expect("receive both POSTs");
    // Keep the socket open so only runtime shutdown can interrupt the pending reply.
    drop(runtime);
    assert_counts(&metrics, 1, 1);
    drop(held);
}

#[tokio::test]
async fn first_post_uses_the_previous_limit_until_acknowledged() {
    let queued: Vec<_> = (1..=256).map(span).collect();
    let (first, rest) = queued.split_at(16);
    check_drain(None, &queued, &[], &[(first, OK), (rest, OK)], 256, 0).await;
}

#[tokio::test]
async fn dropped_first_reply_only_risks_sixteen_and_recovers_without_replay() {
    let queued: Vec<_> = (1..=256).map(span).collect();
    let (first, tail) = queued.split_at(16);
    let (small, tail) = tail.split_at(16);
    let (medium, tail) = tail.split_at(32);
    let (large, rest) = tail.split_at(64);
    check_drain(
        None,
        &queued,
        &[],
        &[
            (first, b""),
            (small, OK),
            (medium, OK),
            (large, OK),
            (rest, OK),
        ],
        240,
        1,
    )
    .await;
}

#[tokio::test]
async fn slow_collector_gets_one_ordered_post_for_a_full_queue() {
    let queued: Vec<_> = (2..=257).map(span).collect();
    check_drain(Some(span(1)), &queued, &[], &[(&queued, OK)], 257, 0).await;
}

#[tokio::test]
async fn dropped_reply_reduces_the_next_batch_and_successes_restore_capacity_without_replay() {
    let queued: Vec<_> = (2..=257).map(span).collect();
    let later: Vec<_> = (258..=513).map(span).collect();
    let (failed, tail) = later.split_at(16);
    let (small, tail) = tail.split_at(16);
    let (medium, tail) = tail.split_at(32);
    let (large, rest) = tail.split_at(64);
    check_drain(
        Some(span(1)),
        &queued,
        &later,
        &[
            (&queued, b""),
            (failed, UNAVAILABLE),
            (small, OK),
            (medium, OK),
            (large, OK),
            (rest, OK),
        ],
        241,
        2,
    )
    .await;
}

#[tokio::test]
async fn continuing_outage_keeps_subsequent_posts_at_sixteen_without_retries() {
    let queued: Vec<_> = (2..=257).map(span).collect();
    let later: Vec<_> = (258..=513).map(span).collect();
    let mut replies = vec![(queued.as_slice(), UNAVAILABLE)];
    replies.extend(later.chunks(16).map(|chunk| (chunk, UNAVAILABLE)));
    check_drain(Some(span(1)), &queued, &later, &replies, 1, 17).await;
}

#[tokio::test]
async fn size_rejection_falls_back_once_even_if_smaller_post_is_rejected() {
    let queued: Vec<_> = (2..=34).map(span).collect();
    let (a, tail) = queued.split_at(16);
    let (b, c) = tail.split_at(16);
    let later: Vec<_> = (35..=51).map(span).collect();
    let (first, last) = later.split_at(16);
    check_drain(
        Some(span(1)),
        &queued,
        &later,
        &[
            (&queued, TOO_LARGE),
            (a, OK),
            (b, TOO_LARGE),
            (c, OK),
            (first, OK),
            (last, OK),
        ],
        35,
        2,
    )
    .await;
}

#[tokio::test]
async fn split_releases_accepted_rejected_and_unconfirmed_prefixes_in_order() {
    let queued: Vec<_> = (2..=50).map(span).collect();
    let (accepted, tail) = queued.split_at(16);
    let (rejected, tail) = tail.split_at(16);
    let (unconfirmed, last) = tail.split_at(16);
    check_drain(
        Some(span(1)),
        &queued,
        &[],
        &[
            (&queued, TOO_LARGE),
            (accepted, OK),
            (rejected, TOO_LARGE),
            (unconfirmed, b""),
            (last, OK),
        ],
        18,
        3,
    )
    .await;
}

#[tokio::test]
async fn oversized_escaped_paths_are_sent_alone_and_counted_by_response() {
    let mut long = span(2);
    long.path = "\0".repeat(6_000);
    let mut second = span(3);
    second.path.clone_from(&long.path);
    let mut oversized = span(4);
    oversized.path = "\0".repeat(12_000);
    let queued = [long, second, oversized, span(5)];
    let (a, tail) = queued.split_at(1);
    let (b, tail) = tail.split_at(1);
    let (singleton, last) = tail.split_at(1);
    let later: Vec<_> = (6..=261).map(span).collect();
    for (reply, successes, failures) in [(OK, 261, 0), (TOO_LARGE, 260, 1)] {
        check_drain(
            Some(span(1)),
            &queued,
            &later,
            &[
                (a, OK),
                (b, OK),
                (singleton, reply),
                (last, OK),
                (&later, OK),
            ],
            successes,
            failures,
        )
        .await;
    }
}

#[tokio::test]
async fn only_redirects_preserving_the_post_can_acknowledge_a_batch() {
    let check = async {
        for code in [301, 302, 303, 307, 308] {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind collector");
            let url = format!(
                "http://{}",
                listener.local_addr().expect("collector address")
            );
            let metrics = Arc::new(ApiMetrics::new());
            let exporter = OtlpSpanExporter::start_optional(Some(&url), Arc::clone(&metrics));
            exporter.record_span(span(1));
            let mut first = receive(&listener, &[span(1)]).await;
            let queued: Vec<_> = (2..=257).map(span).collect();
            for item in &queued {
                exporter.record_span(item.clone());
            }
            first.write_all(OK).await.expect("acknowledge first POST");
            let mut batch = receive(&listener, &queued).await;
            let later: Vec<_> = (258..=274).map(span).collect();
            for item in &later {
                exporter.record_span(item.clone());
            }
            drop(exporter);
            let redirect = format!(
                "HTTP/1.1 {code} Redirect\r\nLocation: /sink\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            batch
                .write_all(redirect.as_bytes())
                .await
                .expect("redirect batch");

            // The next POST proves the previous attempt settled. Expect the full
            // batch at /sink only when the redirect preserves the method and body.
            let (limit, mut successes, failures) = if matches!(code, 307 | 308) {
                let mut redirected = receive_at(&listener, "/sink", &queued).await;
                redirected
                    .write_all(OK)
                    .await
                    .expect("accept redirected POST");
                (later.len(), 257, 0)
            } else {
                (OTLP_FALLBACK_BATCH, 1, 1)
            };
            for chunk in later.chunks(limit) {
                let mut next = receive(&listener, chunk).await;
                assert_counts(&metrics, successes, failures);
                next.write_all(OK).await.expect("accept later spans");
                successes += chunk.len();
            }
        }
    };
    timeout(Duration::from_secs(10), check)
        .await
        .expect("drain redirects");
}
