//! Waiting for an endpoint that is away, for example while its gateway restarts.
//!
//! A read on its own gives up on a lost connection within half a second. That suits a single command,
//! but a long analysis would lose all its work. The reads inside [`wait_out_outages`] wait together:
//!
//! - Nothing changes until a connection is lost. A reply of any status, a refusal for the rate
//!   included, is not an outage, and neither is a reply that takes too long.
//! - Then no read leaves until the endpoint replies again. One of them at a time asks for that.
//! - All reads share the time to wait, which starts with the first lost connection. Once it is over,
//!   they fail as they would without waiting.
//! - A read that loses its connection waits before it repeats itself. One that never repeats itself,
//!   like the batched receipts, still fails then. No analysis has such a read.

use core::time::Duration;
use std::ops::Deref;
use std::sync::Arc;

use alloy_transport_http::reqwest;
use tokio::sync::{AcquireError, Semaphore, SemaphorePermit, watch};
use tokio::time::{Instant, timeout, timeout_at};
use url::Url;

/// Wait before the endpoint is asked a second time. It doubles up to [`MAX_PAUSE`].
const FIRST_PAUSE: Duration = Duration::from_millis(100);
const MAX_PAUSE: Duration = Duration::from_millis(500);
/// Time for one reply to that question, since a reply can get lost too.
const ONE_REPLY: Duration = Duration::from_secs(5);

tokio::task_local! {
    static CURRENT: Arc<Outages>;
}

/// Runs `work`. Its reads wait up to `window` for an endpoint that is away, instead of failing at
/// once. Tasks that `work` spawns are not included.
pub async fn wait_out_outages<F: Future>(window: Duration, work: F) -> F::Output {
    let outages = Outages {
        window,
        lost: watch::Sender::new(None),
        turn: Semaphore::new(1),
    };
    CURRENT.scope(Arc::new(outages), work).await
}

struct Outages {
    window: Duration,
    /// Set from the first lost connection to the next reply.
    lost: watch::Sender<Option<Lost>>,
    /// Lets one read at a time ask whether the endpoint is back.
    turn: Semaphore,
}

struct Lost {
    since: Instant,
    client: reqwest::Client,
    url: Url,
}

/// Whether the endpoint was not reached or hung up. A reply that only takes too long is not meant.
fn is_lost(error: &reqwest::Error) -> bool {
    error.is_connect() || error.is_request() && !error.is_timeout()
}

impl Outages {
    fn give_up_at(&self) -> Option<Instant> {
        let lost = self.lost.borrow();
        lost.as_ref().map(|lost| lost.since + self.window)
    }

    fn note_lost(&self, client: &reqwest::Client, url: &Url) {
        let _ = self.lost.send_if_modified(|lost| {
            if lost.is_some() {
                return false;
            }
            *lost = Some(Lost {
                since: Instant::now(),
                client: reqwest::Client::clone(client),
                url: Url::clone(url),
            });
            true
        });
    }

    fn note_reply(&self) {
        let _ = self.lost.send_if_modified(|lost| lost.take().is_some());
    }

    /// Returns when the endpoint is not known to be away, or when the time to wait is over.
    async fn wait(&self) {
        let Some(give_up_at) = self.give_up_at().filter(|&end| end > Instant::now()) else {
            return;
        };
        let mut lost = self.lost.subscribe();
        let wait = async {
            tokio::select! {
                _ = lost.wait_for(Option::is_none) => {}
                () = self.ask_until_it_replies() => {}
            }
        };
        let _ = timeout_at(give_up_at, wait).await;
    }

    async fn ask_until_it_replies(&self) {
        let _turn = self.turn.acquire().await;
        let mut pause = FIRST_PAUSE;
        loop {
            let question = self.lost.borrow().as_ref().map(|lost| {
                let chain_id = r#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#;
                let request = lost.client.post(lost.url.as_str());
                let request = request.header(reqwest::header::CONTENT_TYPE, "application/json");
                request.body(chain_id)
            });
            let Some(question) = question else {
                return;
            };
            if let Ok(Ok(_)) = timeout(ONE_REPLY, question.send()).await {
                self.note_reply();
                return;
            }
            if pause == FIRST_PAUSE {
                tracing::warn!(
                    "lost the connection to the RPC endpoint, waiting for it for up to {} s",
                    self.window.as_secs()
                );
            }
            tokio::time::sleep(pause).await;
            pause = pause.saturating_mul(2).min(MAX_PAUSE);
        }
    }
}

/// Takes note of whether the endpoint at `url` replied to a request that `client` sent.
pub(crate) fn note(
    client: &reqwest::Client,
    url: &Url,
    reply: &reqwest::Result<reqwest::Response>,
) {
    let _ = CURRENT.try_with(|outages| match reply {
        Ok(_) => outages.note_reply(),
        Err(error) if is_lost(error) => outages.note_lost(client, url),
        Err(_) => {}
    });
}

/// Whether the endpoint was away for so long that this read must not wait for it any more.
pub(crate) fn has_given_up() -> bool {
    let end = CURRENT.try_with(|outages| outages.give_up_at());
    end.is_ok_and(|end| end.is_some_and(|end| end <= Instant::now()))
}

/// Permits for requests. A read that waits for the endpoint holds none, since others may share them.
pub(crate) struct Permits(Semaphore);

impl Permits {
    pub(crate) fn new(permits: usize) -> Self {
        Self(Semaphore::new(permits))
    }

    pub(crate) async fn acquire(&self) -> Result<SemaphorePermit<'_>, AcquireError> {
        let away = CURRENT.try_with(|outages| {
            let is_away = outages.lost.borrow().is_some();
            is_away.then(|| Arc::clone(outages))
        });
        if let Ok(Some(outages)) = away {
            // Boxed, since every read contains this future and waits are rare.
            Box::pin(outages.wait()).await;
        }
        self.0.acquire().await
    }
}

impl Deref for Permits {
    type Target = Semaphore;

    fn deref(&self) -> &Semaphore {
        &self.0
    }
}
