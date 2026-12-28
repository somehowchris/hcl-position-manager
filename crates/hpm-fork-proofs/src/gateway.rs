//! The loopback gateway the harness hands out instead of its node's own address (design §11.1).
//!
//! The clients a proof gets from the harness ([`crate::EphemeralAnvilHarness::erpc`],
//! [`crate::EphemeralAnvilHarness::build_erpc_client`], the runtimes of
//! [`crate::EphemeralAnvilHarness::build_runtime`]) and the harness's own reads talk to this
//! gateway, never to the node's port. The gateway listens on a loopback port of this process, at a
//! random path (anvil answers 404 off `/`, so a client that outlives its harness never reaches
//! another node that later binds the port), on its own thread and runtime (the simulator blocks
//! the caller's thread while its database reads through the gateway).
//!
//! It serves single JSON-RPC requests whose method is a read or `eth_sendRawTransaction`
//! (every [`NodeMethod`] but the two clock RPCs); any other method, a batch or a malformed request gets a JSON-RPC
//! error and never reaches the node. A send is admitted only under the harness's write permit and
//! is recorded as unsettled before it is forwarded ([`crate::writes`]). Every request is rebuilt
//! from its parsed fields, with the method name taken from [`NodeMethod::name`], and forwarded
//! through the harness's [`NodeLink`], so once the node exits or the harness retires it, every
//! handed-out client is refused. The gateway stops when the harness finishes or is dropped.

use std::borrow::Cow;
use std::hash::{BuildHasher, RandomState};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::thread::JoinHandle;

use alloy_primitives::{Bytes, keccak256};
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use serde::de::{IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use tokio::sync::oneshot;
use url::Url;

use crate::error::ForkProofError;
use crate::link::{LinkError, NodeLink, NodeMethod, Retirement};
use crate::writes::{ChainWrites, send_recorded};

/// JSON-RPC: the request is not valid JSON.
const PARSE_ERROR: i64 = -32_700;
/// JSON-RPC: the request is not a single request object.
const INVALID_REQUEST: i64 = -32_600;
/// JSON-RPC: the method is not served.
const METHOD_NOT_FOUND: i64 = -32_601;
/// JSON-RPC: the parameters are not usable.
const INVALID_PARAMS: i64 = -32_602;
/// Server error: refused by the harness, or the node could not be reached.
const REFUSED: i64 = -32_000;

/// The gateway of one harness; dropping it retires the link and stops the gateway.
#[derive(Debug)]
pub(crate) struct Gateway {
    url: Url,
    link: Arc<NodeLink>,
    shutdown: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

/// What the gateway's handler needs.
#[derive(Debug)]
struct Served {
    link: Arc<NodeLink>,
    writes: Arc<ChainWrites>,
}

impl Gateway {
    /// Starts the gateway in front of `link`, admitting sends through `writes`.
    pub(crate) fn start(
        link: Arc<NodeLink>,
        writes: Arc<ChainWrites>,
    ) -> Result<Self, ForkProofError> {
        let failed = |what: &str, e: std::io::Error| ForkProofError::AnvilProcess {
            detail: format!("the harness's loopback gateway {what}: {e}"),
        };
        let listener =
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|e| failed("cannot bind", e))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| failed("cannot be made non-blocking", e))?;
        let port = listener
            .local_addr()
            .map_err(|e| failed("has no address", e))?
            .port();
        let path = format!("/hpm-fork-proofs/{}", random_token());
        let url = Url::parse(&format!("http://127.0.0.1:{port}{path}")).map_err(|e| {
            ForkProofError::AnvilProcess {
                detail: format!("invalid gateway url: {e}"),
            }
        })?;
        let (shutdown, stopped) = oneshot::channel();
        let served = Arc::new(Served {
            link: Arc::clone(&link),
            writes,
        });
        let thread = std::thread::Builder::new()
            .name(String::from("hpm-node-gateway"))
            .spawn(move || serve(listener, &path, served, stopped))
            .map_err(|e| failed("cannot start its thread", e))?;
        Ok(Self {
            url,
            link,
            shutdown: Some(shutdown),
            thread: Some(thread),
        })
    }

    /// The URL handed out for the node: `http://127.0.0.1:<port>/hpm-fork-proofs/<token>`.
    pub(crate) const fn url(&self) -> &Url {
        &self.url
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        // Revoke first, so requests in flight end now, then stop serving.
        self.link.retire(Retirement::Finished);
        drop(self.shutdown.take());
        if let Some(thread) = self.thread.take()
            && thread.join().is_err()
        {
            tracing::warn!("the harness's loopback gateway thread panicked");
        }
    }
}

/// Runs the gateway on its own bounded multi-thread runtime until `stopped` fires (or its sender
/// is dropped).
fn serve(listener: TcpListener, path: &str, served: Arc<Served>, stopped: oneshot::Receiver<()>) {
    let workers = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 4));
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .thread_name("hpm-node-gw-wrk")
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            tracing::error!(error = %e, "the harness's loopback gateway has no runtime");
            return;
        }
    };
    runtime.block_on(async move {
        let listener = match tokio::net::TcpListener::from_std(listener) {
            Ok(listener) => listener,
            Err(e) => {
                tracing::error!(error = %e, "the harness's loopback gateway cannot listen");
                return;
            }
        };
        let app = axum::Router::new()
            .route(path, axum::routing::post(handle))
            .with_state(served);
        tokio::select! {
            served = axum::serve(listener, app) => {
                if let Err(e) = served {
                    tracing::error!(error = %e, "the harness's loopback gateway stopped");
                }
            }
            _ = stopped => {}
        }
    });
}

/// A random path segment: 128 bits from the standard library's randomly keyed hasher.
fn random_token() -> String {
    let state = RandomState::new();
    let high = state.hash_one(std::process::id());
    let low = RandomState::new().hash_one(std::time::SystemTime::now());
    format!("{high:016x}{low:016x}")
}

/// Serves one request body.
async fn handle(State(served): State<Arc<Served>>, body: axum::body::Bytes) -> Response {
    let reply = match answer(&served, &body).await {
        Ok(reply) => reply,
        Err((id, code, message)) => error_reply(&id, code, &message),
    };
    ([(CONTENT_TYPE, "application/json")], reply).into_response()
}

/// A refusal: the request id, a JSON-RPC error code and a message.
type Refused = (Value, i64, String);

/// Minimal JSON-RPC request envelope parsed without building an outer DOM map.
///
/// Implemented manually with a map-only [`Visitor`] (no `visit_seq`) so JSON arrays such as
/// batch requests or positional tuples like `[1, "eth_chainId", []]` are strictly rejected as
/// non-object `-32600` invalid requests rather than deserialized positionally.
struct RpcEnvelope<'a> {
    id: Value,
    method: Option<Cow<'a, str>>,
    params: Value,
}

impl<'de> Deserialize<'de> for RpcEnvelope<'de> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EnvelopeVisitor;

        impl<'de> Visitor<'de> for EnvelopeVisitor {
            type Value = RpcEnvelope<'de>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON-RPC request object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut id = Value::Null;
                let mut method: Option<Cow<'de, str>> = None;
                let mut params: Option<Value> = None;
                while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                    match key.as_ref() {
                        "id" => id = map.next_value()?,
                        "method" => method = map.next_value::<OptionalStr<'de>>()?.0,
                        "params" => params = Some(map.next_value()?),
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(RpcEnvelope {
                    id,
                    method,
                    params: params.unwrap_or_else(|| Value::Array(Vec::new())),
                })
            }
        }

        deserializer.deserialize_map(EnvelopeVisitor)
    }
}

/// Wrapper that deserializes a JSON string into `Some(Cow<'de, str>)` (borrowed zero-copy when
/// unescaped, owned when JSON escapes appear) and skips any other valid JSON value (returning
/// `None`) so non-string `method` values still preserve the request `id` on `-32600`.
struct OptionalStr<'a>(Option<Cow<'a, str>>);

impl<'de> Deserialize<'de> for OptionalStr<'de> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OptionalStrVisitor;

        impl<'de> Visitor<'de> for OptionalStrVisitor {
            type Value = Option<Cow<'de, str>>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a JSON value")
            }

            fn visit_borrowed_str<E>(self, value: &'de str) -> Result<Self::Value, E> {
                Ok(Some(Cow::Borrowed(value)))
            }

            fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
                Ok(Some(Cow::Owned(String::from(value))))
            }

            fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
                Ok(Some(Cow::Owned(value)))
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_bool<E>(self, _value: bool) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_i64<E>(self, _value: i64) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_u64<E>(self, _value: u64) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_f64<E>(self, _value: f64) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                while seq.next_element::<IgnoredAny>()?.is_some() {}
                Ok(None)
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                Ok(None)
            }
        }

        deserializer.deserialize_any(OptionalStrVisitor).map(Self)
    }
}

/// Parses a single JSON-RPC request body without materializing the outer JSON object map.
fn parse_request(body: &[u8]) -> Result<(Value, NodeMethod, Value), Refused> {
    let envelope: RpcEnvelope<'_> = match serde_json::from_slice(body) {
        Ok(envelope) => envelope,
        Err(error) if error.is_data() => {
            // Confirm the body is syntactically valid JSON so malformed non-objects such as
            // `[invalid` still report `-32700` parse error rather than `-32600`.
            if let Err(syntax) = serde_json::from_slice::<IgnoredAny>(body) {
                return Err((Value::Null, PARSE_ERROR, format!("not JSON: {syntax}")));
            }
            return Err((
                Value::Null,
                INVALID_REQUEST,
                String::from("only single JSON-RPC requests are served"),
            ));
        }
        Err(error) => {
            return Err((Value::Null, PARSE_ERROR, format!("not JSON: {error}")));
        }
    };
    let Some(name) = envelope.method else {
        return Err((
            envelope.id,
            INVALID_REQUEST,
            String::from("the request names no method"),
        ));
    };
    let Some(method) = NodeMethod::handed_out(name.as_ref()) else {
        return Err((
            envelope.id,
            METHOD_NOT_FOUND,
            format!(
                "`{name}` is not served to clients of a fork-proof harness (ADR-003 C8: reads and signed sends only)"
            ),
        ));
    };
    Ok((envelope.id, method, envelope.params))
}

/// The node's answer to `body`, or why it was refused.
async fn answer(served: &Served, body: &[u8]) -> Result<Vec<u8>, Refused> {
    let (id, method, params) = parse_request(body)?;
    let answer = if method == NodeMethod::SendRawTransaction {
        let Some(raw) = raw_transaction(&params) else {
            return Err((
                id,
                INVALID_PARAMS,
                String::from("eth_sendRawTransaction takes one hex-encoded transaction"),
            ));
        };
        let tx_hash = keccak256(&raw);
        // Admitted and recorded as unsettled in one step, then sent to the end even if the
        // client stops waiting.
        if let Err(error) = served.writes.admit_handed_out_send(tx_hash) {
            return Err((id, REFUSED, error.to_string()));
        }
        // The task owns one ID so it can finish even if this request is dropped.
        // Keep the other ID for a gateway error if the task fails.
        send_recorded(&served.link, &served.writes, tx_hash, id.clone(), params)
            .await
            .unwrap_or_else(|e| {
                Err(LinkError::Transport {
                    method,
                    detail: format!("the send task did not finish: {e}"),
                })
            })
    } else {
        served.link.forward(method, &id, params).await
    };
    answer.map_err(|e| (id, REFUSED, e.to_string()))
}

/// The one raw transaction of `eth_sendRawTransaction` params.
fn raw_transaction(params: &Value) -> Option<Bytes> {
    match params.as_array()?.as_slice() {
        [raw] => raw.as_str()?.parse().ok(),
        _ => None,
    }
}

/// A JSON-RPC error answer.
fn error_reply(id: &Value, code: i64, message: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    }))
    .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_request_borrows_unescaped_methods_and_defaults_params() {
        let raw = br#"{"jsonrpc":"2.0","id":7,"method":"eth_chainId","extra":{"ignored":[1,2]}}"#;
        let envelope: RpcEnvelope<'_> = serde_json::from_slice(raw).expect("valid envelope");
        assert!(
            matches!(envelope.method, Some(Cow::Borrowed("eth_chainId"))),
            "unescaped method borrows zero-copy"
        );
        let (id, method, params) = parse_request(raw).expect("accepted read");
        assert_eq!(id, Value::from(7), "numeric id preserved");
        assert_eq!(method, NodeMethod::ChainId, "method parsed");
        assert_eq!(
            params,
            Value::Array(Vec::new()),
            "missing params default to []"
        );

        let explicit_null = br#"{"jsonrpc":"2.0","id":"req-1","method":"eth_call","params":null}"#;
        let (id, method, params) = parse_request(explicit_null).expect("null params preserved");
        assert_eq!(id, Value::from("req-1"), "string id preserved");
        assert_eq!(method, NodeMethod::Call, "eth_call parsed");
        assert_eq!(params, Value::Null, "explicit null params stay null");

        let dup_key =
            br#"{"jsonrpc":"2.0","id":1,"id":2,"method":"eth_chainId","method":"eth_blockNumber"}"#;
        let (id, method, _) = parse_request(dup_key).expect("duplicate key takes last value");
        assert_eq!(id, Value::from(2), "last id wins like Value::Object");
        assert_eq!(
            method,
            NodeMethod::BlockNumber,
            "last method wins like Value::Object"
        );
    }

    #[test]
    fn parse_request_decodes_escaped_method_strings_into_owned_cow() {
        for (body, expected_id, expected_substr) in [
            (
                br#"{"jsonrpc":"2.0","id":11,"method":"bad\"method","params":[]}"#.as_slice(),
                Value::from(11),
                "bad\"method",
            ),
            (
                br#"{"jsonrpc":"2.0","id":12,"method":"eth\/chainId","params":[]}"#.as_slice(),
                Value::from(12),
                "eth/chainId",
            ),
            (
                br#"{"jsonrpc":"2.0","id":13,"method":"eth\\call","params":[]}"#.as_slice(),
                Value::from(13),
                "eth\\call",
            ),
        ] {
            let envelope: RpcEnvelope<'_> =
                serde_json::from_slice(body).expect("escaped method string deserializes");
            assert!(
                matches!(envelope.method, Some(Cow::Owned(_))),
                "escaped method produces Cow::Owned"
            );
            let err = parse_request(body).expect_err("disallowed escaped method refused");
            assert_eq!(err.0, expected_id, "id preserved for escaped method");
            assert_eq!(
                err.1, METHOD_NOT_FOUND,
                "escaped unknown method yields -32601, not -32700 parse error"
            );
            assert!(
                err.2.contains(expected_substr),
                "error message names decoded method: {}",
                err.2
            );
        }
    }

    #[test]
    fn parse_request_rejects_non_object_roots_and_batches_with_invalid_request() {
        for body in [
            br#"[{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}]"#.as_slice(),
            br#"[1,"eth_chainId",[]]"#,
            b"[]",
            b"123",
            b"null",
            b"true",
            br#""eth_chainId""#,
        ] {
            let err = parse_request(body).expect_err("non-object root refused");
            assert_eq!(err.0, Value::Null, "non-object root uses null id");
            assert_eq!(
                err.1,
                INVALID_REQUEST,
                "valid non-object JSON yields -32600 for {}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn parse_request_rejects_malformed_json_with_parse_error() {
        for body in [
            b"".as_slice(),
            b"{",
            b"[invalid",
            br#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId",}"#,
            br#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId"} trailing"#,
        ] {
            let err = parse_request(body).expect_err("malformed JSON refused");
            assert_eq!(err.0, Value::Null, "malformed JSON uses null id");
            assert_eq!(
                err.1,
                PARSE_ERROR,
                "malformed JSON yields -32700 for {}",
                String::from_utf8_lossy(body)
            );
        }
    }

    #[test]
    fn parse_request_preserves_id_on_missing_or_non_string_method() {
        for (body, expected_id) in [
            (br#"{"jsonrpc":"2.0","id":21}"#.as_slice(), Value::from(21)),
            (
                br#"{"jsonrpc":"2.0","id":22,"method":null}"#.as_slice(),
                Value::from(22),
            ),
            (
                br#"{"jsonrpc":"2.0","id":23,"method":42}"#.as_slice(),
                Value::from(23),
            ),
            (
                br#"{"jsonrpc":"2.0","id":24,"method":true}"#.as_slice(),
                Value::from(24),
            ),
            (
                br#"{"jsonrpc":"2.0","id":25,"method":1.5}"#.as_slice(),
                Value::from(25),
            ),
            (
                br#"{"jsonrpc":"2.0","id":26,"method":["eth_chainId"]}"#.as_slice(),
                Value::from(26),
            ),
            (
                br#"{"jsonrpc":"2.0","id":27,"method":{"name":"eth_chainId"}}"#.as_slice(),
                Value::from(27),
            ),
        ] {
            let err = parse_request(body).expect_err("missing/non-string method refused");
            assert_eq!(err.0, expected_id, "id preserved for non-string method");
            assert_eq!(
                err.1, INVALID_REQUEST,
                "missing/non-string method yields -32600"
            );
        }
    }

    #[test]
    fn parse_request_refuses_clock_and_disallowed_methods_with_id() {
        for method in [
            crate::clock::MINE,
            crate::clock::INCREASE_TIME,
            "debug_traceTransaction",
            "eth_sendTransaction",
            "eth_sign",
        ] {
            let body = format!(r#"{{"jsonrpc":"2.0","id":99,"method":"{method}","params":[]}}"#);
            let err = parse_request(body.as_bytes()).expect_err("disallowed method refused");
            assert_eq!(err.0, Value::from(99), "id preserved for {method}");
            assert_eq!(err.1, METHOD_NOT_FOUND, "{method} yields -32601");
        }
    }
}
