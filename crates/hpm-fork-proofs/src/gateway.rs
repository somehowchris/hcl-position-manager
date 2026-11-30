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

use std::hash::{BuildHasher, RandomState};
use std::net::{Ipv4Addr, TcpListener};
use std::sync::Arc;
use std::thread::JoinHandle;

use alloy_primitives::{Bytes, keccak256};
use axum::extract::State;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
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

/// Runs the gateway on its own current-thread runtime until `stopped` fires (or its sender is
/// dropped).
fn serve(listener: TcpListener, path: &str, served: Arc<Served>, stopped: oneshot::Receiver<()>) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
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

/// The node's answer to `body`, or why it was refused.
async fn answer(served: &Served, body: &[u8]) -> Result<Vec<u8>, Refused> {
    let request: Value = serde_json::from_slice(body)
        .map_err(|e| (Value::Null, PARSE_ERROR, format!("not JSON: {e}")))?;
    let Value::Object(mut request) = request else {
        return Err((
            Value::Null,
            INVALID_REQUEST,
            String::from("only single JSON-RPC requests are served"),
        ));
    };
    let id = request.remove("id").unwrap_or(Value::Null);
    let Some(name) = request.get("method").and_then(Value::as_str) else {
        return Err((
            id,
            INVALID_REQUEST,
            String::from("the request names no method"),
        ));
    };
    let Some(method) = NodeMethod::handed_out(name) else {
        return Err((
            id,
            METHOD_NOT_FOUND,
            format!(
                "`{name}` is not served to clients of a fork-proof harness (ADR-003 C8: reads and signed sends only)"
            ),
        ));
    };
    let params = request
        .remove("params")
        .unwrap_or_else(|| Value::Array(Vec::new()));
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
