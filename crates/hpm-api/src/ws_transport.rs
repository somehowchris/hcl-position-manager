//! Keep Nagle coalescing for HTTP and SSE, but avoid delayed ACK stalls between
//! adjacent short WebSocket writes (e.g. an event and a pong) on loopback.

use std::convert::Infallible;
use std::future::Future;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use axum::Router;
use axum::http::StatusCode;
use axum::response::Response;
use axum::serve::{IncomingStream, Listener};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tower::{Service as _, service_fn, util::MapResponse};

#[expect(
    clippy::redundant_pub_crate,
    reason = "rustc's unreachable_pub requires crate-internal visibility in this private module"
)]
pub(super) async fn serve(
    listener: TcpListener,
    router: Router,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> io::Result<()> {
    let loopback = listener
        .local_addr()
        .is_ok_and(|addr| addr.ip().is_loopback());
    let mut make_router = router.into_make_service();
    let make_service = service_fn(move |conn: IncomingStream<'_, ApiListener>| {
        let upgrade = conn.io().upgrade.as_ref().map(Arc::clone);
        let next = make_router.call(conn);
        async move {
            let service = MapResponse::new(next.await?, move |response: Response| {
                if response.status() == StatusCode::SWITCHING_PROTOCOLS
                    && let Some(flag) = &upgrade
                {
                    flag.store(true, Ordering::Relaxed);
                }
                response
            });
            Ok::<_, Infallible>(service)
        }
    });
    axum::serve(ApiListener { listener, loopback }, make_service)
        .with_graceful_shutdown(shutdown)
        .await
}

struct ApiListener {
    listener: TcpListener,
    loopback: bool,
}

impl Listener for ApiListener {
    type Io = Connection;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (socket, addr) = Listener::accept(&mut self.listener).await;
        let upgrade = self.loopback.then(|| Arc::new(AtomicBool::new(false)));
        (Connection { socket, upgrade }, addr)
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

// Axum hides the socket after upgrading. Apply the option once on the first
// write after a successful handshake, without duplicating the socket handle.
struct Connection {
    socket: TcpStream,
    upgrade: Option<Arc<AtomicBool>>,
}

impl Connection {
    fn writer(&mut self) -> Pin<&mut TcpStream> {
        if self
            .upgrade
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Relaxed))
        {
            self.upgrade = None;
            let _ = self.socket.set_nodelay(true);
        }
        Pin::new(&mut self.socket)
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_read(cx, buf)
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.writer().poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.writer().poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.socket.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::io::IoSlice;
    use std::net::Ipv4Addr;
    use std::sync::atomic::Ordering;

    use axum::serve::Listener as _;
    use tokio::io::AsyncWriteExt as _;
    use tokio::net::{TcpListener, TcpStream};

    use super::ApiListener;

    #[tokio::test]
    async fn only_upgraded_loopback_sockets_disable_nagle() {
        for loopback in [true, false] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("local address");
            let _peer = TcpStream::connect(addr).await.expect("connect");
            let (mut conn, _) = ApiListener { listener, loopback }.accept().await;

            conn.write_all(b"http").await.expect("write response");
            assert!(
                !conn.socket.nodelay().expect("TCP_NODELAY"),
                "ordinary HTTP retains coalescing"
            );
            if let Some(flag) = &conn.upgrade {
                flag.store(true, Ordering::Relaxed);
            }
            let sent = conn
                .write_vectored(&[IoSlice::new(b"101")])
                .await
                .expect("write upgrade");
            assert!(sent > 0, "upgrade response made progress");
            assert_eq!(conn.socket.nodelay().expect("TCP_NODELAY"), loopback);
            assert!(conn.upgrade.is_none(), "the option is only set once");
        }
    }
}
