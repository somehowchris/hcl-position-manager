//! HTTP transport that keeps the status of a refused request and hides the endpoint's credentials.
//!
//! Alloy's own transport returns the JSON-RPC error in a response body whatever the HTTP status is,
//! so a 503 or 429 with such a body looks like the node's answer. eRPC, for one, sends 429 when any
//! upstream was rate limited while the body names the most common upstream error.
//!
//! It also names the full URL in its errors, and providers put their keys into it.

use core::task::{Context, Poll};
use core::time::Duration;
use std::borrow::Cow;
use std::collections::BTreeSet;
use std::sync::Arc;

use alloy_json_rpc::{RequestMeta, RequestPacket, ResponsePacket, SerializedRequest};
use alloy_rpc_client::RpcClient;
use alloy_transport::{TransportError, TransportErrorKind, TransportFut, TransportResult};
use alloy_transport_http::reqwest;
use alloy_transport_http::reqwest::header::{CONNECTION, HeaderMap, HeaderValue};
use tower::Service;
use url::Url;

use crate::logs::is_log_limit_error;
use crate::outage::observe;

/// Longest part of a refused or malformed reply that an error keeps.
const MAX_EXCERPT: usize = 512;
/// Parts of a URL shorter than this name a network or a version, not a key.
const MIN_CREDENTIAL: usize = 8;

/// A part of a URL without its percent-encoding, in which `+` stands for itself.
fn decode(part: &str) -> Cow<'_, str> {
    if !part.contains('%') {
        return Cow::Borrowed(part);
    }
    let name = part
        .replace('+', "%2B")
        .replace('=', "%3D")
        .replace('&', "%26");
    let decoded = url::form_urlencoded::parse(name.as_bytes())
        .map(|(name, _)| name.into_owned())
        .next();
    Cow::Owned(decoded.unwrap_or_default())
}

/// The parts of an endpoint's URL that may be its key. Each is given as written and decoded, since a
/// server may echo either.
fn credentials(url: &Url) -> impl Iterator<Item = Cow<'_, str>> {
    let path = url.path_segments().into_iter().flatten();
    let query = url.query().into_iter().flat_map(|query| query.split('&'));
    let values = query.map(|pair| pair.split_once('=').map_or(pair, |(_, value)| value));
    let user = [url.username(), url.password().unwrap_or_default()];
    let written = path.chain(values).chain(user);
    let form_values = url.query_pairs().map(|(_, value)| value);
    written
        .flat_map(|part| [Cow::Borrowed(part), decode(part)])
        .chain(form_values)
        .filter(|part| part.len() >= MIN_CREDENTIAL)
}

/// The rest of `text` if it starts with `part`. The case of ASCII letters does not count, and any
/// character may be written as JSON escapes it, such as `\/`, `\u002f` or `\u003d`.
fn after_part<'text>(text: &'text str, part: &str) -> Option<&'text str> {
    part.chars().try_fold(text, |text, wanted| {
        text.strip_prefix(|found: char| found.eq_ignore_ascii_case(&wanted))
            .or_else(|| {
                let escaped = text.strip_prefix('\\')?;
                let Some(code) = escaped.strip_prefix('u') else {
                    return escaped.strip_prefix('/').filter(|_| wanted == '/');
                };
                let (code, rest) = code.split_at_checked(4)?;
                let found = char::from_u32(u32::from_str_radix(code, 16).ok()?)?;
                found.eq_ignore_ascii_case(&wanted).then_some(rest)
            })
    })
}

/// The reply of an endpoint as text without the credentials of its `url`, for a server or proxy
/// that repeats them.
///
/// Parts of the URL with less than 8 characters stay, since they usually name a network or version.
#[must_use]
pub fn hide_credentials<'body>(url: &Url, body: &'body [u8]) -> Cow<'body, str> {
    let text = String::from_utf8_lossy(body);
    let parts: Vec<_> = credentials(url).collect();
    let mut shown = String::new();
    // What is not copied to `shown` yet, and the place in it that is looked at.
    let (mut kept, mut rest) = (text.as_ref(), text.as_ref());
    while !rest.is_empty() {
        let ends = parts.iter().filter_map(|part| after_part(rest, part));
        if let Some(after) = ends.min_by_key(|after| after.len()) {
            let passed = kept.len().saturating_sub(rest.len());
            shown.push_str(kept.get(..passed).unwrap_or_default());
            shown.push_str("<redacted>");
            (kept, rest) = (after, after);
        } else {
            let mut chars = rest.chars();
            let _ = chars.next();
            rest = chars.as_str();
        }
    }
    if shown.is_empty() {
        return text;
    }
    shown.push_str(kept);
    Cow::Owned(shown)
}

/// The start of `text`, for logs and messages that quote what an upstream sent.
#[must_use]
pub fn excerpt(text: &str) -> Cow<'_, str> {
    if text.len() <= MAX_EXCERPT {
        return Cow::Borrowed(text);
    }
    let start = text.get(..text.floor_char_boundary(MAX_EXCERPT));
    Cow::Owned(format!("{}...", start.unwrap_or_default()))
}

#[derive(Clone)]
struct StatusTransport {
    client: reqwest::Client,
    url: Arc<Url>,
}

/// Builds an [`RpcClient`] on `client` that reports refused requests with their HTTP status.
pub(crate) fn rpc_client(client: reqwest::Client, url: Url) -> RpcClient {
    let transport = StatusTransport {
        client,
        url: Arc::new(url),
    };
    // The flag only sets the interval of filter polling, which is not used here.
    RpcClient::new(transport, true)
}

/// The status alone says what happened, whatever the body says: the client is not admitted, the
/// request is too large, or the server or a proxy could not process it now.
const fn is_refusal(status: u16) -> bool {
    matches!(status, 401 | 403 | 408 | 413 | 425 | 429 | 500..=599)
}

/// Whether each error says that the range or the result of a log query is too large. eRPC sends 429 if
/// any node was rate limited, while the text gives the refusal of the others, and waiting does not
/// cure that. The code is no evidence: nodes send `-32005` for a rate limit too. Other reads ask for
/// less at once only if there was no rate limit.
fn asks_for_a_shorter_range(packet: &ResponsePacket) -> bool {
    let mut messages = packet.iter_errors().map(|error| match error.code {
        -32005 => error.message.to_string(),
        code => format!("error code {code}: {}", error.message),
    });
    packet.is_error() && messages.all(|message| names_too_large_a_range(&message))
}

/// As [`is_log_limit_error`], for a reply with the status of a rate limit. Digits such as `413`, or a
/// limit per second, may then belong to the rate limit. Narrowing such a query would send many more.
fn names_too_large_a_range(message: &str) -> bool {
    const TOO_LARGE: [&str; 9] = [
        "block range",
        "max range",
        "maximum range",
        "allowed range",
        "range too",
        "query returned more than",
        "too many results",
        "response size exceeded",
        "response too large",
    ];
    const PER_TIME: [&str; 4] = ["per second", "per minute", "/sec", "quota"];
    let lower = message.to_ascii_lowercase();
    is_log_limit_error(message)
        && TOO_LARGE.iter().any(|text| lower.contains(text))
        && !PER_TIME.iter().any(|text| lower.contains(text))
}

/// The delay in seconds that a refusal asks for. The form with a date is not supported.
fn retry_after(response: &reqwest::Response) -> Option<Duration> {
    let value = response.headers().get(reqwest::header::RETRY_AFTER)?;
    let seconds = value.to_str().ok()?.trim().parse().ok()?;
    Some(Duration::from_secs(seconds))
}

/// What a request reads, as far as that decides what a refusal means.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reads {
    Logs,
    Other,
}

impl Reads {
    fn of(request: &RequestPacket) -> Self {
        if request
            .requests()
            .iter()
            .all(|one| one.method() == "eth_getLogs")
        {
            Self::Logs
        } else {
            Self::Other
        }
    }
}

async fn receive(
    client: reqwest::Client,
    url: Arc<Url>,
    sending: impl Future<Output = reqwest::Result<reqwest::Response>>,
    reads: Reads,
) -> TransportResult<ResponsePacket> {
    let response = observe(&client, &url, sending).await.map_err(lost)?;
    read(response, &url, reads).await
}

fn lost(error: reqwest::Error) -> TransportError {
    TransportErrorKind::custom(error.without_url())
}

async fn read(
    response: reqwest::Response,
    url: &Url,
    reads: Reads,
) -> TransportResult<ResponsePacket> {
    let (status, wait) = (response.status(), retry_after(&response));
    let refused =
        |body| TransportErrorKind::http_error_with_retry_after(status.as_u16(), body, wait);
    let body = match response.bytes().await {
        Ok(body) => body,
        Err(error) if status.is_success() => return Err(lost(error)),
        Err(_) => return Err(refused(String::from("(the body was not received)"))),
    };
    if status.is_success() {
        let packet = serde_json::from_slice::<ResponsePacket>(&body).map_err(|error| {
            TransportError::deser_err(error, excerpt(&hide_credentials(url, &body)))
        })?;
        return Ok(if packet.is_error() {
            // Hiding a credential cannot break the JSON around it.
            serde_json::from_str(&hide_credentials(url, &body)).unwrap_or(packet)
        } else {
            packet
        });
    }
    let body = hide_credentials(url, &body);
    // Nodes may send a revert with a client error status.
    if let Ok(packet) = serde_json::from_str::<ResponsePacket>(&body)
        && packet.is_error()
        && (!is_refusal(status.as_u16())
            || status.as_u16() == 429 && reads == Reads::Logs && asks_for_a_shorter_range(&packet))
    {
        return Ok(packet);
    }
    Err(refused(String::from(excerpt(&body))))
}

/// Closes the connection after this request, so that a later one may reach another node behind a load
/// balancer that chooses the node when a client connects.
pub(crate) fn close_connection(mut meta: RequestMeta) -> RequestMeta {
    let close = HeaderValue::from_static("close");
    let headers = HeaderMap::from_iter([(CONNECTION, close)]);
    let _ = meta.extensions_mut().insert(headers);
    meta
}

/// Sends one request and closes its connection, so that the next one may reach another node behind a
/// load balancer. Also returns how many nodes eRPC says it asked, or 0.
pub(crate) async fn ask_once(
    client: &reqwest::Client,
    url: &Url,
    request: SerializedRequest,
) -> (TransportResult<ResponsePacket>, u32) {
    let sending = client
        .post(url.as_str())
        .header(CONNECTION, "close")
        .json(&RequestPacket::Single(request));
    let response = match sending.send().await {
        Ok(response) => response,
        Err(error) => return (Err(lost(error)), 0),
    };
    // One entry per attempt, such as `node-1=primary:missing_data:2ms;node-2=...`.
    let attempts = response.headers().get("x-erpc-upstreams");
    let attempts = attempts.and_then(|names| names.to_str().ok());
    let nodes: BTreeSet<&str> = attempts
        .into_iter()
        .flat_map(|attempts| attempts.split(';'))
        .filter_map(|attempt| Some(attempt.split_once('=')?.0.trim()))
        .collect();
    let asked = u32::try_from(nodes.len()).unwrap_or(u32::MAX);
    (read(response, url, Reads::Other).await, asked)
}

/// Asks the health check of eRPC whether each of its nodes answers now. That includes the nodes that
/// it stopped asking and, by the first check, those that never answered since it started.
///
/// A lost reply counts as a no. `None` if the server does not know this check. eRPC 0.5.0 and 0.7.0
/// do. eRPC fails a check that it does not know.
pub(crate) async fn do_all_nodes_answer(client: &reqwest::Client, url: &Url) -> Option<bool> {
    for check in ["all:activeUpstreams", "all:evm:eth_chainId"] {
        let mut request = client.get(url.as_str()).build().ok()?;
        let url = request.url_mut();
        let _ = url
            .path_segments_mut()
            .ok()?
            .pop_if_empty()
            .push("healthcheck");
        let _ = url.query_pairs_mut().append_pair("eval", check);
        let Ok(response) = client.execute(request).await else {
            return Some(false);
        };
        let has_failed = response.status().is_server_error();
        let Ok(reply) = response.bytes().await else {
            return Some(false);
        };
        let reply = String::from_utf8_lossy(&reply);
        if has_failed || reply.contains(r#""state":"ERROR""#) {
            return Some(false);
        }
        if !reply.contains(r#""state":"OK""#) {
            return None;
        }
    }
    Some(true)
}

impl Service<RequestPacket> for StatusTransport {
    type Response = ResponsePacket;
    type Error = TransportError;
    type Future = TransportFut<'static>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: RequestPacket) -> Self::Future {
        let reads = Reads::of(&request);
        let sending = self
            .client
            .post(self.url.as_str())
            .json(&request)
            .headers(request.headers());
        let client = reqwest::Client::clone(&self.client);
        Box::pin(receive(
            client,
            Arc::clone(&self.url),
            sending.send(),
            reads,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_are_hidden_in_every_spelling() {
        let url = "http://us%2Fername:pass%2Bword@host/v2/PATH%2Fkey+1%3D?key=QUERY%2Fkey&s=short";
        let url = Url::parse(url).unwrap();
        for (body, shown) in [
            ("/v2/PATH%2Fkey+1%3D?", "/v2/<redacted>?"),
            ("no app PATH/key+1=.", "no app <redacted>."),
            (r"v2\/PATH\/key+1=\/", r"v2\/<redacted>\/"),
            ("path%2fkey+1%3d", "<redacted>"),
            ("QUERY%2Fkey, Query/Key", "<redacted>, <redacted>"),
            ("us/ername:pass+word@", "<redacted>:<redacted>@"),
            ("/v2/ and short", "/v2/ and short"),
            (
                r"v2/PATH\u002Fkey\u002b1\u003d\u003d",
                r"v2/<redacted>\u003d",
            ),
            (r"path\/key+1\u003D, \u002f", r"<redacted>, \u002f"),
            (r"PATH\u002gkey+1=, PATH\u00", r"PATH\u002gkey+1=, PATH\u00"),
        ] {
            assert_eq!(hide_credentials(&url, body.as_bytes()), shown);
        }
    }

    #[test]
    fn only_a_text_about_ranges_or_results_asks_for_a_shorter_range() {
        let reply = |errors: &[(i64, &str)]| {
            let errors = errors.iter().map(|(code, message)| {
                serde_json::json!({
                    "jsonrpc": "2.0", "id": 1, "error": {"code": code, "message": message}
                })
            });
            serde_json::from_value(errors.collect()).unwrap()
        };
        let results = (-32005, "query returned more than 10000 results");
        let range = (-32600, "eth_getLogs is limited to a block range of 1000");
        let cap = "getLogs request exceeded max allowed range";
        for errors in [
            &[results][..],
            &[range],
            &[(-32012, cap)],
            &[results, range],
        ] {
            assert!(asks_for_a_shorter_range(&reply(errors)), "{errors:?}");
        }
        for throttled in [
            (-32005, "limit exceeded"),
            (-32005, "daily request count exceeded, request rate limited"),
            (429, "Too Many Requests"),
            (-32000, ""),
            (-32000, "request limit reached, retry in 413ms"),
            (-32000, "request count exceeds max per second"),
            (-32000, "quota of block range queries per second reached"),
        ] {
            assert!(
                !asks_for_a_shorter_range(&reply(&[throttled])),
                "{throttled:?}"
            );
            assert!(!asks_for_a_shorter_range(&reply(&[results, throttled])));
        }
    }

    /// A server chooses how often its reply repeats the key. Lowering the case of the rest after every
    /// match took over a minute for this one.
    #[test]
    fn a_long_reply_full_of_credentials_is_read_once() {
        const MATCHES: usize = 40_000;
        let url = Url::parse("http://host/v2/0123456789abcdef").unwrap();
        let body = "0123456789ABCDEF, ".repeat(MATCHES);
        let started = std::time::Instant::now();
        let shown = hide_credentials(&url, body.as_bytes());
        assert_eq!(shown, "<redacted>, ".repeat(MATCHES));
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}
