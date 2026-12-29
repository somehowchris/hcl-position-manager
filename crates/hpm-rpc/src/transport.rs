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
use std::sync::Arc;

use alloy_json_rpc::{RequestPacket, ResponsePacket};
use alloy_rpc_client::RpcClient;
use alloy_transport::{TransportError, TransportErrorKind, TransportFut, TransportResult};
use alloy_transport_http::reqwest;
use tower::Service;
use url::Url;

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

/// Replaces `part` in `text` whatever the case of its ASCII letters is. JSON may write a slash as
/// `\/`.
fn redact<'text>(text: Cow<'text, str>, part: &str) -> Cow<'text, str> {
    let part = part.to_ascii_lowercase();
    let escaped = part.replace('/', "\\/");
    [part.as_str(), escaped.as_str()]
        .into_iter()
        .fold(text, |text, part| {
            let mut rest = text.as_ref();
            let mut shown = String::new();
            // Changing the case of ASCII letters moves no other byte.
            while let Some(at) = rest.to_ascii_lowercase().find(part)
                && let Some((before, found)) = rest.split_at_checked(at)
                && let Some((_, after)) = found.split_at_checked(part.len())
            {
                shown.push_str(before);
                shown.push_str("<redacted>");
                rest = after;
            }
            if shown.is_empty() {
                text
            } else {
                shown.push_str(rest);
                Cow::Owned(shown)
            }
        })
}

/// The reply of an endpoint as text without the credentials of its `url`, for a server or proxy
/// that repeats them.
///
/// Parts of the URL with less than 8 characters stay, since they usually name a network or version.
#[must_use]
pub fn hide_credentials<'body>(url: &Url, body: &'body [u8]) -> Cow<'body, str> {
    credentials(url).fold(String::from_utf8_lossy(body), |text, part| {
        redact(text, &part)
    })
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

/// The delay in seconds that a refusal asks for. The form with a date is not supported.
fn retry_after(response: &reqwest::Response) -> Option<Duration> {
    let value = response.headers().get(reqwest::header::RETRY_AFTER)?;
    let seconds = value.to_str().ok()?.trim().parse().ok()?;
    Some(Duration::from_secs(seconds))
}

async fn receive(
    sending: impl Future<Output = reqwest::Result<reqwest::Response>>,
    url: Arc<Url>,
) -> TransportResult<ResponsePacket> {
    let lost = |error: reqwest::Error| TransportErrorKind::custom(error.without_url());
    let response = sending.await.map_err(lost)?;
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
            TransportError::deser_err(error, excerpt(&hide_credentials(&url, &body)))
        })?;
        return Ok(if packet.is_error() {
            // Hiding a credential cannot break the JSON around it.
            serde_json::from_str(&hide_credentials(&url, &body)).unwrap_or(packet)
        } else {
            packet
        });
    }
    // Nodes may send a revert with a client error status.
    if !is_refusal(status.as_u16())
        && let Ok(packet) = serde_json::from_str::<ResponsePacket>(&hide_credentials(&url, &body))
        && packet.is_error()
    {
        return Ok(packet);
    }
    Err(refused(String::from(excerpt(&hide_credentials(
        &url, &body,
    )))))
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
        let sending = self
            .client
            .post(self.url.as_str())
            .json(&request)
            .headers(request.headers());
        Box::pin(receive(sending.send(), Arc::clone(&self.url)))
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
        ] {
            assert_eq!(hide_credentials(&url, body.as_bytes()), shown);
        }
    }
}
