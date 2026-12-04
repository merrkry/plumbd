use crate::{CancelGuard, Context, CoreError, Endpoint, Result, WorkGuard, context::CancelOnDrop};
use bytes::Bytes;
use parking_lot::Mutex;
use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait ProxyStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + ?Sized> ProxyStream for T {}

pub type BoxStream = Pin<Box<dyn ProxyStream>>;

/// Lock-free atomic traffic counters shared by relay loops and session snapshots.
#[derive(Debug, Default)]
pub struct TrafficCounters {
    tx_bytes: AtomicU64,
    rx_bytes: AtomicU64,
    tx_packets: AtomicU64,
    rx_packets: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TrafficSnapshot {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
}

impl TrafficCounters {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn add_tx(&self, bytes: u64, packets: u64) {
        self.tx_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.tx_packets.fetch_add(packets, Ordering::Relaxed);
    }

    pub fn add_rx(&self, bytes: u64, packets: u64) {
        self.rx_bytes.fetch_add(bytes, Ordering::Relaxed);
        self.rx_packets.fetch_add(packets, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> TrafficSnapshot {
        TrafficSnapshot {
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_packets: self.tx_packets.load(Ordering::Relaxed),
            rx_packets: self.rx_packets.load(Ordering::Relaxed),
        }
    }
}

/// Lifetime binding for a [`UdpFlow`]. Releases its [`WorkGuard`] immediately
/// when `flow_ctx` cancels so an abort/timeout completes even while callers still
/// retain a closed sender/receiver half.
struct FlowLifetime {
    work: Arc<Mutex<Option<WorkGuard>>>,
    _release_on_cancel: CancelGuard,
    _cancel_on_drop: CancelOnDrop,
    _caller_link: CancelGuard,
}

impl Drop for FlowLifetime {
    fn drop(&mut self) {
        let guard = self.work.lock().take();
        drop(guard);
    }
}

/// Sending half of a [`UdpFlow`]. Keeps attached nested lifetimes alive until dropped.
#[derive(Clone)]
pub struct UdpFlowSender {
    tx: mpsc::Sender<Bytes>,
    _lifetimes: Arc<Vec<Arc<FlowLifetime>>>,
}

impl UdpFlowSender {
    pub async fn send(&self, payload: Bytes) -> Result<()> {
        self.tx.send(payload).await.map_err(|_| CoreError::Closed)
    }
}

/// Receiving half of a [`UdpFlow`]. Keeps attached nested lifetimes alive until dropped.
pub struct UdpFlowReceiver {
    rx: mpsc::Receiver<Bytes>,
    _lifetimes: Arc<Vec<Arc<FlowLifetime>>>,
}

impl UdpFlowReceiver {
    pub async fn recv(&mut self) -> Option<Bytes> {
        self.rx.recv().await
    }
}

/// Single-target UDP flow (e.g. direct forward or connected socket).
/// Avoids cloning an [`Endpoint`] on every datagram and preserves nested carrier
/// lifetimes when composed across outbounds.
pub struct UdpFlow {
    tx: mpsc::Sender<Bytes>,
    rx: mpsc::Receiver<Bytes>,
    lifetimes: Vec<Arc<FlowLifetime>>,
}

impl UdpFlow {
    pub fn new(tx: mpsc::Sender<Bytes>, rx: mpsc::Receiver<Bytes>) -> Self {
        Self {
            tx,
            rx,
            lifetimes: Vec::new(),
        }
    }

    pub fn pair(capacity: usize) -> (Self, Self) {
        let (a_tx, b_rx) = mpsc::channel(capacity);
        let (b_tx, a_rx) = mpsc::channel(capacity);
        (Self::new(a_tx, a_rx), Self::new(b_tx, b_rx))
    }

    /// Push an outer resource lifetime onto this flow without displacing any
    /// inner carrier lifetimes. On `flow_ctx` cancellation, the tracked work
    /// guard releases immediately even if the caller keeps holding the flow.
    pub fn push_lifetime(
        mut self,
        flow_ctx: &Context,
        work: WorkGuard,
        cancel_on_drop: CancelOnDrop,
        caller_link: CancelGuard,
    ) -> Self {
        let work = Arc::new(Mutex::new(Some(work)));
        let weak_work = Arc::downgrade(&work);
        let release_on_cancel = flow_ctx.after_cancel(move |_| {
            if let Some(slot) = weak_work.upgrade() {
                let guard = slot.lock().take();
                drop(guard);
            }
        });
        // Insert at front so outer lifetimes drop BEFORE inner carrier lifetimes.
        self.lifetimes.insert(
            0,
            Arc::new(FlowLifetime {
                work,
                _release_on_cancel: release_on_cancel,
                _cancel_on_drop: cancel_on_drop,
                _caller_link: caller_link,
            }),
        );
        self
    }

    pub fn split(self) -> (UdpFlowSender, UdpFlowReceiver) {
        let lifetimes = Arc::new(self.lifetimes);
        (
            UdpFlowSender {
                tx: self.tx,
                _lifetimes: lifetimes.clone(),
            },
            UdpFlowReceiver {
                rx: self.rx,
                _lifetimes: lifetimes,
            },
        )
    }

    pub async fn send(&self, payload: Bytes) -> Result<()> {
        self.tx.send(payload).await.map_err(|_| CoreError::Closed)
    }

    pub async fn recv(&mut self) -> Option<Bytes> {
        self.rx.recv().await
    }
}

/// Unified outbound transport connector. Every outbound protocol chains over a
/// lower `Connector`, terminating at the host network (`System`).
pub trait Connector: Send + Sync {
    fn connect_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, Result<BoxStream>>;

    fn connect_udp_flow<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a Endpoint,
    ) -> BoxFuture<'a, Result<UdpFlow>> {
        let _ = (ctx, target);
        Box::pin(async { Err(CoreError::Unsupported("udp flow")) })
    }
}

const RELAY_BUF_SIZE: usize = 32 * 1024;

/// Bidirectional TCP relay with buffered-stream flushing, half-close propagation,
/// prompt termination on fatal I/O errors in either direction, cancellation via
/// `ctx`, and lock-free byte counting.
pub async fn relay_tcp<A, B>(
    ctx: &Context,
    inbound: A,
    outbound: B,
    counters: &TrafficCounters,
) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (mut in_read, mut in_write) = tokio::io::split(inbound);
    let (mut out_read, mut out_write) = tokio::io::split(outbound);

    let up = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            let n = in_read.read(&mut buf).await?;
            if n == 0 {
                out_write.flush().await?;
                out_write.shutdown().await?;
                return Ok::<(), std::io::Error>(());
            }
            out_write.write_all(&buf[..n]).await?;
            out_write.flush().await?;
            counters.add_tx(n as u64, 0);
        }
    };

    let down = async {
        let mut buf = vec![0u8; RELAY_BUF_SIZE];
        loop {
            let n = out_read.read(&mut buf).await?;
            if n == 0 {
                in_write.flush().await?;
                in_write.shutdown().await?;
                return Ok::<(), std::io::Error>(());
            }
            in_write.write_all(&buf[..n]).await?;
            in_write.flush().await?;
            counters.add_rx(n as u64, 0);
        }
    };

    let work = async {
        tokio::try_join!(up, down)?;
        Ok::<(), CoreError>(())
    };

    match ctx.run(work).await {
        Ok(result) => result,
        Err(cause) => Err(CoreError::Cancelled(cause)),
    }
}

/// Bidirectional single-target UDP flow relay with cancellation and packet/byte counters.
pub async fn relay_udp_flow(
    ctx: &Context,
    inbound: UdpFlow,
    outbound: UdpFlow,
    counters: &TrafficCounters,
) -> Result<()> {
    let (in_tx, mut in_rx) = inbound.split();
    let (out_tx, mut out_rx) = outbound.split();

    let up = async {
        while let Some(payload) = in_rx.recv().await {
            let len = payload.len() as u64;
            if out_tx.send(payload).await.is_err() {
                break;
            }
            counters.add_tx(len, 1);
        }
    };

    let down = async {
        while let Some(payload) = out_rx.recv().await {
            let len = payload.len() as u64;
            if in_tx.send(payload).await.is_err() {
                break;
            }
            counters.add_rx(len, 1);
        }
    };

    let work = async {
        tokio::select! {
            () = up => {}
            () = down => {}
        }
    };

    match ctx.run(work).await {
        Ok(()) => Ok(()),
        Err(cause) => Err(CoreError::Cancelled(cause)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::task::{Context as TaskContext, Poll};
    use tokio::io::{BufStream, ReadBuf};

    #[tokio::test]
    async fn relay_tcp_flushes_buffered_streams_and_propagates_half_close() {
        let (ctx, _cancel) = Context::root();
        let (mut client, in_server) = tokio::io::duplex(256);
        let (out_client, mut target) = tokio::io::duplex(256);
        let counters = TrafficCounters::new();

        let relay = tokio::spawn({
            let ctx = ctx.clone();
            let counters = counters.clone();
            async move {
                relay_tcp(
                    &ctx,
                    BufStream::new(in_server),
                    BufStream::new(out_client),
                    &counters,
                )
                .await
            }
        });

        client.write_all(b"ping").await.unwrap();
        let mut req = [0u8; 4];
        target.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"ping");

        target.write_all(b"pong!").await.unwrap();
        let mut resp = [0u8; 5];
        client.read_exact(&mut resp).await.unwrap();
        assert_eq!(&resp, b"pong!");

        client.shutdown().await.unwrap();
        target.shutdown().await.unwrap();

        relay.await.unwrap().unwrap();
        let snap = counters.snapshot();
        assert_eq!(snap.tx_bytes, 4);
        assert_eq!(snap.rx_bytes, 5);
    }

    #[tokio::test]
    async fn relay_tcp_ends_promptly_on_one_sided_io_error() {
        struct ResetReader;
        impl AsyncRead for ResetReader {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Err(io::Error::from(io::ErrorKind::ConnectionReset)))
            }
        }
        impl AsyncWrite for ResetReader {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut TaskContext<'_>,
            ) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let (ctx, _cancel) = Context::root();
        let (idle_out, _idle_peer) = tokio::io::duplex(64);
        let counters = TrafficCounters::new();
        let err = relay_tcp(&ctx, ResetReader, idle_out, &counters)
            .await
            .unwrap_err();
        assert!(matches!(err, CoreError::Io(ref e) if e.kind() == io::ErrorKind::ConnectionReset));
    }

    #[tokio::test]
    async fn relay_udp_flow_counts_packets_and_stops_on_cancel() {
        let (ctx, cancel) = Context::root();
        let (mut client, in_flow) = UdpFlow::pair(8);
        let (out_flow, mut target) = UdpFlow::pair(8);
        let counters = TrafficCounters::new();

        let relay = tokio::spawn({
            let ctx = ctx.clone();
            let counters = counters.clone();
            async move { relay_udp_flow(&ctx, in_flow, out_flow, &counters).await }
        });

        client.send(Bytes::from_static(b"ping")).await.unwrap();
        assert_eq!(target.recv().await.unwrap(), Bytes::from_static(b"ping"));
        target.send(Bytes::from_static(b"pong!")).await.unwrap();
        assert_eq!(client.recv().await.unwrap(), Bytes::from_static(b"pong!"));

        cancel.cancel();
        assert!(relay.await.unwrap().unwrap_err().is_closed_or_cancelled());
        let snap = counters.snapshot();
        assert_eq!(snap.tx_bytes, 4);
        assert_eq!(snap.tx_packets, 1);
        assert_eq!(snap.rx_bytes, 5);
        assert_eq!(snap.rx_packets, 1);
    }
}
