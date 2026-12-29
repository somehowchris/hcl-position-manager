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
    // Nodes may send a JSON-RPC error with any status.
    if let Ok(packet) = serde_json::from_str::<ResponsePacket>(&hide_credentials(&url, &body))
        && packet.is_error()
    {
        return Ok(packet);
    }
    Err(refused(String::from(excerpt(&hide_credentials(
        &url, &body,
    )))))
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
            (
                r"v2/PATH\u002Fkey\u002b1\u003d\u003d",
                r"v2/<redacted>\u003d",
            ),
            (r"\u0070ath\/key+1\u003D, \u002f", r"<redacted>, \u002f"),
            (r"PATH\u002gkey+1=, PATH\u00", r"PATH\u002gkey+1=, PATH\u00"),
        ] {
            assert_eq!(hide_credentials(&url, body.as_bytes()), shown);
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
