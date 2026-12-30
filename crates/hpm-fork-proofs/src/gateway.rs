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
    if let Some(res) = gateway_fast_json::try_parse_request_fast(body) {
        return res;
    }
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
    gateway_fast_json::encode_error_reply(id, code, message)
}

/// Zero-DOM SWAR JSON codecs for loopback JSON-RPC request parsing and error reply encoding.
/// Any escape, non-ASCII text, float/scientific number, deeply nested value, non-object root, or
/// syntax error returns `None` on parse so `parse_request` falls back seamlessly to `serde_json`
/// with identical `-32700` / `-32600` / `-32601` semantics.
mod gateway_fast_json {
    use serde_json::{Map, Number, Value};

    use super::{INVALID_REQUEST, METHOD_NOT_FOUND, NodeMethod, Refused};

    const HI: u64 = 0x8080_8080_8080_8080;

    #[inline]
    const fn swar_ascii_str_mask(w: u64) -> u64 {
        let ctrl = w.wrapping_sub(0x2020_2020_2020_2020) & !w & HI;
        let q = w ^ 0x2222_2222_2222_2222;
        let quote = q.wrapping_sub(0x0101_0101_0101_0101) & !q & HI;
        let s = w ^ 0x5c5c_5c5c_5c5c_5c5c;
        let slash = s.wrapping_sub(0x0101_0101_0101_0101) & !s & HI;
        (w & HI) | ctrl | quote | slash
    }

    #[inline]
    fn is_plain_ascii_json_str(bytes: &[u8]) -> bool {
        let (chunks, rem) = bytes.as_chunks::<8>();
        chunks
            .iter()
            .all(|&c| swar_ascii_str_mask(u64::from_ne_bytes(c)) == 0)
            && rem
                .iter()
                .all(|&b| (0x20..0x80).contains(&b) && b != b'"' && b != b'\\')
    }

    #[cold]
    #[inline(never)]
    fn push_json_str_escaped(out: &mut Vec<u8>, s: &str) {
        let _ = serde_json::to_writer(out, s);
    }

    #[inline]
    fn push_json_str(out: &mut Vec<u8>, s: &str) {
        let bytes = s.as_bytes();
        if is_plain_ascii_json_str(bytes) {
            out.push(b'"');
            out.extend_from_slice(bytes);
            out.push(b'"');
        } else {
            push_json_str_escaped(out, s);
        }
    }

    #[inline]
    fn push_u64(out: &mut Vec<u8>, mut n: u64) {
        if n < 10 {
            out.push(b'0'.saturating_add(u8::try_from(n).unwrap_or(0)));
            return;
        }
        let mut buf = [0u8; 20];
        let mut idx = buf.len();
        while n > 0 {
            idx = idx.saturating_sub(1);
            if let Some(slot) = buf.get_mut(idx) {
                *slot = b'0'.saturating_add(u8::try_from(n % 10).unwrap_or(0));
            }
            n /= 10;
        }
        if let Some(digits) = buf.get(idx..) {
            out.extend_from_slice(digits);
        }
    }

    #[inline]
    fn push_i64(out: &mut Vec<u8>, n: i64) {
        if n < 0 {
            out.push(b'-');
        }
        push_u64(out, n.unsigned_abs());
    }

    #[cold]
    #[inline(never)]
    fn push_value_slow(out: &mut Vec<u8>, val: &Value) {
        let _ = serde_json::to_writer(out, val);
    }

    /// Directly encodes `{"error":{"code":...,"message":...},"id":...,"jsonrpc":"2.0"}`
    /// matching `serde_json::to_vec(&serde_json::json!(...))` byte-for-byte with one allocation.
    pub(super) fn encode_error_reply(id: &Value, code: i64, message: &str) -> Vec<u8> {
        let id_hint = match id {
            Value::String(s) => s.len().saturating_add(2),
            Value::Number(_) => 20,
            Value::Null | Value::Bool(_) => 5,
            Value::Array(_) | Value::Object(_) => 32,
        };
        let mut out = Vec::with_capacity(
            64usize
                .saturating_add(message.len())
                .saturating_add(id_hint),
        );
        out.extend_from_slice(b"{\"error\":{\"code\":");
        push_i64(&mut out, code);
        out.extend_from_slice(b",\"message\":");
        push_json_str(&mut out, message);
        out.extend_from_slice(b"},\"id\":");
        match id {
            Value::Null => out.extend_from_slice(b"null"),
            Value::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
            Value::Number(n) => {
                if let Some(u) = n.as_u64() {
                    push_u64(&mut out, u);
                } else if let Some(i) = n.as_i64() {
                    push_i64(&mut out, i);
                } else {
                    push_value_slow(&mut out, id);
                }
            }
            Value::String(s) => push_json_str(&mut out, s),
            Value::Array(_) | Value::Object(_) => push_value_slow(&mut out, id),
        }
        out.extend_from_slice(b",\"jsonrpc\":\"2.0\"}");
        out
    }

    struct Cursor<'a> {
        text: &'a str,
        bytes: &'a [u8],
    }

    impl<'a> Cursor<'a> {
        const fn new(text: &'a str) -> Self {
            Self {
                text,
                bytes: text.as_bytes(),
            }
        }

        #[inline]
        fn eat(&mut self, lit: &[u8]) -> bool {
            self.bytes.strip_prefix(lit).is_some_and(|rest| {
                self.bytes = rest;
                true
            })
        }

        #[inline]
        const fn skip_ws(&mut self) {
            while let Some((&b, rest)) = self.bytes.split_first() {
                if !matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                    break;
                }
                self.bytes = rest;
            }
        }

        #[inline]
        fn eat_colon(&mut self) -> Option<()> {
            if self.eat(b":") {
                if self
                    .bytes
                    .first()
                    .is_some_and(|&b| matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
                {
                    self.skip_ws();
                }
                return Some(());
            }
            self.skip_ws();
            self.eat(b":").then_some(())?;
            self.skip_ws();
            Some(())
        }

        #[inline]
        fn eat_comma(&mut self) -> bool {
            if !self.eat(b",") {
                self.skip_ws();
                if !self.eat(b",") {
                    return false;
                }
            }
            if self
                .bytes
                .first()
                .is_some_and(|&b| matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
            {
                self.skip_ws();
            }
            true
        }

        #[inline]
        fn read_ascii_str(&mut self) -> Option<&'a str> {
            self.eat(b"\"").then_some(())?;
            let mut off = 0usize;
            let end = 'find: {
                for &c in self.bytes.as_chunks::<8>().0 {
                    let mask = swar_ascii_str_mask(u64::from_le_bytes(c));
                    if mask != 0 {
                        let lane = usize::try_from(mask.trailing_zeros() >> 3).ok()?;
                        let pos = off.wrapping_add(lane);
                        (*self.bytes.get(pos)? == b'"').then_some(())?;
                        break 'find pos;
                    }
                    off = off.wrapping_add(8);
                }
                for &b in self.bytes.get(off..)? {
                    if b == b'"' {
                        break 'find off;
                    }
                    if !(0x20..0x80).contains(&b) || b == b'\\' {
                        return None;
                    }
                    off = off.wrapping_add(1);
                }
                return None;
            };
            let start = self.text.len().saturating_sub(self.bytes.len());
            let slice = self.text.get(start..start.wrapping_add(end))?;
            self.bytes = self.bytes.get(end.wrapping_add(1)..)?;
            Some(slice)
        }

        #[inline]
        fn read_int_number(&mut self) -> Option<Number> {
            let neg = self.eat(b"-");
            let first = *self.bytes.first()?;
            first.is_ascii_digit().then_some(())?;
            if neg && first == b'0' {
                return None;
            }
            let (mut val, mut idx) = (u64::from(first.saturating_sub(b'0')), 1usize);
            if first == b'0' {
                let bad = self
                    .bytes
                    .get(1)
                    .is_some_and(|&b| b.is_ascii_digit() || matches!(b, b'.' | b'e' | b'E'));
                (!bad).then_some(())?;
            } else {
                while let Some(&b) = self.bytes.get(idx) {
                    if !b.is_ascii_digit() {
                        (!matches!(b, b'.' | b'e' | b'E')).then_some(())?;
                        break;
                    }
                    val = val
                        .checked_mul(10)?
                        .checked_add(u64::from(b.saturating_sub(b'0')))?;
                    idx = idx.wrapping_add(1);
                }
            }
            let num = if neg {
                let signed = if val == i64::MIN.unsigned_abs() {
                    i64::MIN
                } else {
                    i64::try_from(val).ok()?.checked_neg()?
                };
                Number::from(signed)
            } else {
                Number::from(val)
            };
            self.bytes = self.bytes.get(idx..)?;
            Some(num)
        }

        #[inline]
        fn read_scalar_value(&mut self) -> Option<Value> {
            match *self.bytes.first()? {
                b'"' => Some(Value::String(self.read_ascii_str()?.to_owned())),
                b'n' => self.eat(b"null").then_some(Value::Null),
                b't' => self.eat(b"true").then_some(Value::Bool(true)),
                b'f' => self.eat(b"false").then_some(Value::Bool(false)),
                b'-' | b'0'..=b'9' => Some(Value::Number(self.read_int_number()?)),
                _ => None,
            }
        }

        #[inline]
        fn skip_scalar_value(&mut self) -> Option<()> {
            match *self.bytes.first()? {
                b'"' => self.read_ascii_str().map(|_| ()),
                b'n' => self.eat(b"null").then_some(()),
                b't' => self.eat(b"true").then_some(()),
                b'f' => self.eat(b"false").then_some(()),
                b'-' | b'0'..=b'9' => self.read_int_number().map(|_| ()),
                _ => None,
            }
        }

        #[inline]
        fn read_flat_object(&mut self) -> Option<Value> {
            self.eat(b"{").then_some(())?;
            if self
                .bytes
                .first()
                .is_some_and(|&b| matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
            {
                self.skip_ws();
            }
            let mut map = Map::new();
            if self.eat(b"}") {
                return Some(Value::Object(map));
            }
            loop {
                let key = self.read_ascii_str()?.to_owned();
                self.eat_colon()?;
                let val = if self.bytes.first() == Some(&b'[') {
                    self.read_flat_scalar_array()?
                } else {
                    self.read_scalar_value()?
                };
                map.insert(key, val);
                if !self.eat_comma() {
                    self.eat(b"}").then_some(())?;
                    return Some(Value::Object(map));
                }
            }
        }

        #[inline]
        fn read_flat_scalar_array(&mut self) -> Option<Value> {
            if self.eat(b"[]") {
                return Some(Value::Array(Vec::new()));
            }
            self.eat(b"[").then_some(())?;
            self.skip_ws();
            if self.eat(b"]") {
                return Some(Value::Array(Vec::new()));
            }
            let mut items = Vec::with_capacity(4);
            loop {
                items.push(self.read_scalar_value()?);
                if !self.eat_comma() {
                    self.eat(b"]").then_some(())?;
                    return Some(Value::Array(items));
                }
            }
        }

        #[inline]
        fn read_param_elem(&mut self) -> Option<Value> {
            match *self.bytes.first()? {
                b'"' => Some(Value::String(self.read_ascii_str()?.to_owned())),
                b'{' => self.read_flat_object(),
                b'[' => self.read_flat_scalar_array(),
                _ => self.read_scalar_value(),
            }
        }

        #[inline]
        fn read_params_value(&mut self) -> Option<Value> {
            match *self.bytes.first()? {
                b'[' => {
                    if self.eat(b"[]") {
                        return Some(Value::Array(Vec::new()));
                    }
                    self.eat(b"[").then_some(())?;
                    if self
                        .bytes
                        .first()
                        .is_some_and(|&b| matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
                    {
                        self.skip_ws();
                    }
                    if self.eat(b"]") {
                        return Some(Value::Array(Vec::new()));
                    }
                    let e0 = self.read_param_elem()?;
                    if !self.eat_comma() {
                        self.eat(b"]").then_some(())?;
                        return Some(Value::Array(vec![e0]));
                    }
                    let e1 = self.read_param_elem()?;
                    if !self.eat_comma() {
                        self.eat(b"]").then_some(())?;
                        return Some(Value::Array(vec![e0, e1]));
                    }
                    let e2 = self.read_param_elem()?;
                    if !self.eat_comma() {
                        self.eat(b"]").then_some(())?;
                        return Some(Value::Array(vec![e0, e1, e2]));
                    }
                    let mut items = Vec::with_capacity(6);
                    items.push(e0);
                    items.push(e1);
                    items.push(e2);
                    loop {
                        items.push(self.read_param_elem()?);
                        if !self.eat_comma() {
                            self.eat(b"]").then_some(())?;
                            return Some(Value::Array(items));
                        }
                    }
                }
                b'{' => self.read_flat_object(),
                _ => self.read_scalar_value(),
            }
        }
    }

    /// Length-dispatched O(1) lookup for the closed ADR-003 C8 handed-out method set,
    /// avoiding `NodeMethod::ALL`'s 18-entry linear scan on every request.
    #[inline]
    pub(super) fn match_handed_out_method(name: &str) -> Option<NodeMethod> {
        match name.len() {
            8 if name == "eth_call" => Some(NodeMethod::Call),
            11 => match name {
                "eth_chainId" => Some(NodeMethod::ChainId),
                "eth_getCode" => Some(NodeMethod::GetCode),
                "eth_getLogs" => Some(NodeMethod::GetLogs),
                _ => None,
            },
            14 if name == "eth_getBalance" => Some(NodeMethod::GetBalance),
            15 if name == "eth_blockNumber" => Some(NodeMethod::BlockNumber),
            16 if name == "eth_getStorageAt" => Some(NodeMethod::GetStorageAt),
            18 => match name {
                "web3_clientVersion" => Some(NodeMethod::ClientVersion),
                "eth_getBlockByHash" => Some(NodeMethod::GetBlockByHash),
                _ => None,
            },
            20 if name == "eth_getBlockByNumber" => Some(NodeMethod::GetBlockByNumber),
            22 if name == "eth_sendRawTransaction" => Some(NodeMethod::SendRawTransaction),
            23 if name == "eth_getTransactionCount" => Some(NodeMethod::GetTransactionCount),
            24 => match name {
                "eth_getTransactionByHash" => Some(NodeMethod::GetTransactionByHash),
                "eth_maxPriorityFeePerGas" => Some(NodeMethod::MaxPriorityFeePerGas),
                _ => None,
            },
            25 if name == "eth_getTransactionReceipt" => Some(NodeMethod::GetTransactionReceipt),
            _ => None,
        }
    }

    #[inline]
    fn finish_request(
        id: Value,
        method: Option<&str>,
        params: Option<Value>,
    ) -> Result<(Value, NodeMethod, Value), Refused> {
        let Some(name) = method else {
            return Err((
                id,
                INVALID_REQUEST,
                String::from("the request names no method"),
            ));
        };
        let Some(parsed_method) = match_handed_out_method(name) else {
            return Err((
                id,
                METHOD_NOT_FOUND,
                format!(
                    "`{name}` is not served to clients of a fork-proof harness (ADR-003 C8: reads and signed sends only)"
                ),
            ));
        };
        Ok((
            id,
            parsed_method,
            params.unwrap_or_else(|| Value::Array(Vec::new())),
        ))
    }

    pub(super) fn try_parse_request_fast(
        body: &[u8],
    ) -> Option<Result<(Value, NodeMethod, Value), Refused>> {
        let text = std::str::from_utf8(body).ok()?;
        let mut c = Cursor::new(text);

        // Fast path 1: compact canonical `{"jsonrpc":"2.0","id":...,"method":"...","params":...}`
        if c.eat(b"{\"jsonrpc\":\"2.0\",\"id\":") {
            let id = c.read_scalar_value()?;
            if c.eat(b",\"method\":") {
                let name = c.read_ascii_str()?;
                let params = if c.eat(b",\"params\":") {
                    let p = c.read_params_value()?;
                    c.eat(b"}").then_some(())?;
                    Some(p)
                } else if c.eat(b"}") {
                    None
                } else {
                    return None;
                };
                return c
                    .bytes
                    .is_empty()
                    .then(|| finish_request(id, Some(name), params));
            }
            return None;
        }

        // Fast path 2: alloy-json-rpc wire order `{"jsonrpc":"2.0","method":"...","params":...,"id":...}`
        if c.eat(b"{\"jsonrpc\":\"2.0\",\"method\":") {
            let name = c.read_ascii_str()?;
            let params = if c.eat(b",\"params\":") {
                Some(c.read_params_value()?)
            } else {
                None
            };
            if c.eat(b",\"id\":") {
                let id = c.read_scalar_value()?;
                c.eat(b"}").then_some(())?;
                return c
                    .bytes
                    .is_empty()
                    .then(|| finish_request(id, Some(name), params));
            }
            return None;
        }

        c.skip_ws();
        c.eat(b"{").then_some(())?;
        c.skip_ws();

        let mut id = Value::Null;
        let mut method: Option<&str> = None;
        let mut params: Option<Value> = None;

        if !c.eat(b"}") {
            loop {
                let key = c.read_ascii_str()?;
                c.eat_colon()?;
                match key {
                    "jsonrpc" => {
                        if !c.eat(b"\"2.0\"") {
                            c.skip_scalar_value()?;
                        }
                    }
                    "id" => id = c.read_scalar_value()?,
                    "method" => method = Some(c.read_ascii_str()?),
                    "params" => params = Some(c.read_params_value()?),
                    _ => c.skip_scalar_value()?,
                }
                if !c.eat_comma() {
                    c.eat(b"}").then_some(())?;
                    break;
                }
            }
        }
        c.skip_ws();
        c.bytes
            .is_empty()
            .then(|| finish_request(id, method, params))
    }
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

    #[test]
    fn fast_method_dispatch_matches_node_method_handed_out_exhaustively() {
        for method in NodeMethod::ALL {
            assert_eq!(
                gateway_fast_json::match_handed_out_method(method.name()),
                NodeMethod::handed_out(method.name()),
                "fast dispatch must match NodeMethod::handed_out for {}",
                method.name()
            );
        }
        for unknown in ["", "eth_sign", "eth_accounts", "eth_sendTransaction"] {
            assert_eq!(
                gateway_fast_json::match_handed_out_method(unknown),
                None,
                "unknown method `{unknown}` must return None"
            );
        }
    }

    #[test]
    fn fast_error_reply_matches_serde_json_byte_for_byte_across_edge_cases() {
        let mut tricky = String::new();
        for code in 0u8..=127u8 {
            tricky.push(char::from(code));
        }
        if let Some(ch) = char::from_u32(0x00E9) {
            tricky.push(ch);
        }
        if let Some(ch) = char::from_u32(0x1F980) {
            tricky.push(ch);
        }

        let ids = [
            Value::Null,
            Value::Bool(true),
            Value::Bool(false),
            Value::from(0u64),
            Value::from(42u64),
            Value::from(u64::MAX),
            Value::from(-1i64),
            Value::from(i64::MIN),
            Value::from(1.5f64),
            Value::from("req-1"),
            Value::from(tricky.clone()),
            serde_json::json!([1, "a"]),
            serde_json::json!({"k": "v"}),
        ];
        let codes = [0i64, -32_700, -32_600, -32_601, i64::MIN, i64::MAX];
        let messages = ["", "plain ascii message", tricky.as_str()];

        for id in &ids {
            for &code in &codes {
                for &msg in &messages {
                    let expected = serde_json::to_vec(&serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": code, "message": msg },
                    }))
                    .expect("reference error_reply");
                    let actual = error_reply(id, code, msg);
                    assert_eq!(
                        actual, expected,
                        "error_reply mismatch for id={id:?}, code={code}"
                    );
                }
            }
        }
    }

    #[test]
    fn fast_request_parser_matches_serde_across_wire_orders_params_and_boundary_ints() {
        let cases: &[(&[u8], Value, NodeMethod, Value)] = &[
            (
                br#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#,
                Value::from(1u64),
                NodeMethod::ChainId,
                serde_json::json!([]),
            ),
            (
                br#"{"jsonrpc":"2.0","method":"eth_call","params":[{"to":"0x01","data":"0x02"},"latest"],"id":"c1"}"#,
                Value::from("c1"),
                NodeMethod::Call,
                serde_json::json!([{"to": "0x01", "data": "0x02"}, "latest"]),
            ),
            (
                br#"{"jsonrpc":"2.0","method":"eth_blockNumber","id":0}"#,
                Value::from(0u64),
                NodeMethod::BlockNumber,
                serde_json::json!([]),
            ),
            (
                br#"{"jsonrpc":"2.0","id":-9223372036854775808,"method":"eth_getStorageAt","params":["0x1","0x2","latest"]}"#,
                Value::from(i64::MIN),
                NodeMethod::GetStorageAt,
                serde_json::json!(["0x1", "0x2", "latest"]),
            ),
            (
                br#"{"jsonrpc":"2.0","id":18446744073709551615,"method":"eth_getLogs","params":[{"topics":["0xaa","0xbb"],"fromBlock":"0x1"}]}"#,
                Value::from(u64::MAX),
                NodeMethod::GetLogs,
                serde_json::json!([{"topics": ["0xaa", "0xbb"], "fromBlock": "0x1"}]),
            ),
            (
                br#" { "params" : [ "0x1" , "latest" ] , "method" : "eth_getBalance" , "id" : null , "jsonrpc" : "2.0" } "#,
                Value::Null,
                NodeMethod::GetBalance,
                serde_json::json!(["0x1", "latest"]),
            ),
        ];

        for (raw, exp_id, exp_method, exp_params) in cases {
            let fast = gateway_fast_json::try_parse_request_fast(raw)
                .expect("case must take fast path")
                .expect("case must parse Ok");
            assert_eq!(&fast.0, exp_id, "id mismatch on fast path");
            assert_eq!(fast.1, *exp_method, "method mismatch on fast path");
            assert_eq!(&fast.2, exp_params, "params mismatch on fast path");
        }

        // Negative zero, float ids, and overflowing integers fall back seamlessly to serde_json.
        for fallback in [
            br#"{"jsonrpc":"2.0","id":-0,"method":"eth_chainId","params":[]}"#.as_slice(),
            br#"{"jsonrpc":"2.0","id":1.5,"method":"eth_chainId","params":[]}"#,
            br#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[{"nested":{"a":1}}]}"#,
        ] {
            assert!(
                gateway_fast_json::try_parse_request_fast(fallback).is_none(),
                "edge case must fall back to serde_json"
            );
            assert!(
                parse_request(fallback).is_ok(),
                "serde fallback must parse valid request"
            );
        }

        // Leading-zero integers and trailing commas fail closed as -32700 parse errors.
        for bad in [
            br#"{"jsonrpc":"2.0","id":01,"method":"eth_chainId","params":[]}"#.as_slice(),
            br#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":["0x1",]}"#,
        ] {
            let err = parse_request(bad).expect_err("malformed JSON must be refused");
            assert_eq!(err.1, PARSE_ERROR, "malformed JSON must return -32700");
        }
    }
}
