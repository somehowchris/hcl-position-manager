use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::{
    ApiMetrics, CompletedHttpSpan, OTLP_MAX_BODY_BYTES, OTLP_QUEUE_CAPACITY, OtlpSpanExporter,
    encode_otlp_json_batch, export_otlp_queue,
};

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const TOO_LARGE: &[u8] =
    b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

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
    let (socket, _) = listener.accept().await.expect("accept POST");
    let mut reader = BufReader::new(socket);
    let mut line = String::new();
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
    assert!(json.len() <= OTLP_MAX_BODY_BYTES, "oversized POST");
    let mut body = vec![0; json.len()];
    reader.read_exact(&mut body).await.expect("read body");
    assert_eq!(body, json, "spans must arrive intact and in order");
    reader.into_inner()
}

// Hold a single-span request open while filling the queue, then enqueue the final spans and
// close the sender during the next POST. An empty reply closes the socket without a status.
async fn check_drain(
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
    let collector = async move {
        let exporter = OtlpSpanExporter { tx: Some(tx) };
        exporter.record_span(span(1));
        let mut first = receive(&listener, &[span(1)]).await;
        for item in queued {
            exporter.record_span(item.clone());
        }
        first.write_all(OK).await.expect("release first POST");
        let mut sender = Some(exporter);
        for (expected, reply) in replies {
            let mut socket = receive(&listener, expected).await;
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

#[tokio::test]
async fn slow_collector_gets_one_ordered_post_for_a_full_queue() {
    let queued: Vec<_> = (2..=257).map(span).collect();
    check_drain(&queued, &[], &[(&queued, OK)], 257, 0).await;
}

#[tokio::test]
async fn dropped_reply_fails_once_without_replaying_spans() {
    let queued: Vec<_> = (2..=257).map(span).collect();
    let tail = [span(258)];
    check_drain(&queued, &tail, &[(&queued, b""), (&tail, OK)], 2, 1).await;
}

#[tokio::test]
async fn size_rejection_falls_back_once_even_if_smaller_post_is_rejected() {
    let queued: Vec<_> = (2..=34).map(span).collect();
    let (a, tail) = queued.split_at(16);
    let (b, c) = tail.split_at(16);
    let later: Vec<_> = (35..=51).map(span).collect();
    let (first, last) = later.split_at(16);
    check_drain(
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
async fn escaped_paths_split_locally_and_only_an_oversized_singleton_is_lost() {
    let mut long = span(2);
    long.path = "\0".repeat(6_000);
    let mut second = span(3);
    second.path.clone_from(&long.path);
    let mut too_big = span(4);
    too_big.path = "\0".repeat(12_000);
    let queued = [long, second, too_big, span(5)];
    let (a, tail) = queued.split_at(1);
    let (b, tail) = tail.split_at(1);
    let (_, c) = tail.split_at(1);
    check_drain(&queued, &[], &[(a, OK), (b, OK), (c, OK)], 4, 1).await;
}
