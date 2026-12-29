//! HTTP transport that hides the endpoint's credentials.
//!
//! Alloy's own transport names the full URL in its errors, and providers put their keys into it.
//! Otherwise this one treats every reply as alloy does.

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

/// The parts of an endpoint's URL that may be its key. Values are given as written and decoded,
/// since a server may echo either.
fn credentials(url: &Url) -> impl Iterator<Item = Cow<'_, str>> {
    let path = url.path_segments().into_iter().flatten();
    let query = url.query().into_iter().flat_map(|query| query.split('&'));
    let values = query.map(|pair| pair.split_once('=').map_or(pair, |(_, value)| value));
    let user = [url.username(), url.password().unwrap_or_default()];
    let written = path.chain(values).chain(user).map(Cow::Borrowed);
    let decoded = url.query_pairs().map(|(_, value)| value);
    written
        .chain(decoded)
        .filter(|part| part.len() >= MIN_CREDENTIAL)
}

/// `body` as text without the credentials of `url`, for a server or proxy that repeats the URL.
fn hide<'body>(url: &Url, body: &'body [u8]) -> Cow<'body, str> {
    credentials(url).fold(String::from_utf8_lossy(body), |text, part| {
        if text.contains(part.as_ref()) {
            Cow::Owned(text.replace(part.as_ref(), "<redacted>"))
        } else {
            text
        }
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

/// Builds an [`RpcClient`] on `client` whose errors do not name the credentials in `url`.
pub(crate) fn rpc_client(client: reqwest::Client, url: Url) -> RpcClient {
    let transport = StatusTransport {
        client,
        url: Arc::new(url),
    };
    // The flag only sets the interval of filter polling, which is not used here.
    RpcClient::new(transport, true)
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
        let packet = serde_json::from_slice::<ResponsePacket>(&body)
            .map_err(|error| TransportError::deser_err(error, excerpt(&hide(&url, &body))))?;
        return Ok(if packet.is_error() {
            // Hiding a credential cannot break the JSON around it.
            serde_json::from_str(&hide(&url, &body)).unwrap_or(packet)
        } else {
            packet
        });
    }
    // Nodes may send a JSON-RPC error with any status.
    if let Ok(packet) = serde_json::from_str::<ResponsePacket>(&hide(&url, &body))
        && packet.is_error()
    {
        return Ok(packet);
    }
    Err(refused(String::from(excerpt(&hide(&url, &body)))))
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
