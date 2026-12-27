//! A Tailscale IP interface backed by the Plumbd TCP and UDP stack.
//! The caller owns routing. Apply the addresses reported by the interface
//! to the stack's routing configuration as control assigns or replaces them.

use bytes::Bytes;
use futures_util::task::AtomicWaker;
use plumbd_core::{
    BoxFuture, CancelCause, CancelGuard, Context, Endpoint, ResolveStream, Resolver, TcpDialer,
    WorkGuard, server::DatagramSocket,
};
use plumbd_ip::{Attachable, IpInterface, memory};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, OnceLock, Weak},
    task::{Context as TaskContext, Poll},
};
use tokio::{
    io::ReadBuf,
    sync::{oneshot, watch},
};
use ts_runtime::{
    ActorRef, Runtime, Spawn,
    network::{Connection, Datagram, Dialer, Netstack, Network, Overlay},
};

mod state;
pub use state::{DnsConfig, DnsResolver, DnsState, NetworkState, State};
use state::{Publisher, Snapshot};

/// Persist these bytes as a secret. The discovery key is regenerated on every start.
pub fn generate_identity() -> io::Result<Vec<u8>> {
    serde_json::to_vec(&ts_keys::PersistState::default()).map_err(io::Error::other)
}

pub struct Config {
    pub identity: Vec<u8>,
    pub auth_key: Option<String>,
    pub control_url: Option<String>,
    pub hostname: Option<String>,
    pub tags: Vec<String>,
    pub ephemeral: bool,
}

impl Config {
    fn into_runtime(self) -> Result<ts_runtime::Config, String> {
        let keys: ts_keys::PersistState = serde_json::from_slice(&self.identity)
            .map_err(|_| "invalid Tailscale identity".to_owned())?;
        let mut config = ts_runtime::Config {
            control_config: Default::default(),
            auth_key: self.auth_key,
            keys: keys.into(),
        };
        let control = &mut config.control_config;
        if let Some(url) = self.control_url {
            control.server_url = url.parse().map_err(|_| "invalid Tailscale control URL")?;
            if !matches!(control.server_url.scheme(), "http" | "https")
                || !control.server_url.has_host()
            {
                return Err("invalid Tailscale control URL".into());
            }
        }
        control.client_name = Some("plumbd".to_owned());
        if let Some(hostname) = self.hostname {
            control.hostname = Some(hostname);
        }
        control.tags = self.tags;
        control.ephemeral = self.ephemeral;
        Ok(config)
    }
}

/// Direct traffic, discovery and STUN share the same bound sockets.
pub struct Underlay<S> {
    pub control: Arc<dyn TcpDialer<Endpoint>>,
    pub relay: Arc<dyn TcpDialer<Endpoint>>,
    pub resolver: Option<Arc<dyn Resolver>>,
    pub ipv4: S,
    pub ipv6: Option<S>,
    pub advertise_local: bool,
}

pub struct Tailscale {
    interface: IpInterface,
    tailnet: Tailnet,
}

/// Address updates and peer DNS for an attached interface. Keeping this handle
/// does not keep the interface or its network resources alive.
#[derive(Clone)]
pub struct Tailnet {
    updates: watch::Receiver<Snapshot>,
    runtime: Arc<OnceLock<Weak<ActorRef<Runtime>>>>,
}

// Resolve only names known to the tailnet. Never forward a private name to
// the resolver used to reach the control and relay servers.
impl Resolver for Tailnet {
    fn resolve(&self, ctx: &Context, host: &str) -> ResolveStream {
        if !matches!(self.network().state, State::Ready { .. }) {
            return ResolveStream::from_error("Tailscale interface is not ready");
        }
        let Some(runtime) = self.runtime.get().and_then(Weak::upgrade) else {
            return ResolveStream::from_error("Tailscale interface is not running");
        };
        let request = ts_runtime::PeerByName {
            name: host.trim_end_matches('.').to_ascii_lowercase(),
        };
        let (query, tx, stream) = ResolveStream::scoped_channel(ctx, 1);
        let _ = query.spawn(async move {
            match runtime.ask(request).await {
                Ok(Some(peer)) => {
                    let ips = peer.tailnet_address;
                    tx.send_addresses(vec![ips.ipv4.addr().into(), ips.ipv6.addr().into()])
                        .await;
                }
                Ok(None) => {}
                Err(err) => {
                    tx.send_error(err.to_string()).await;
                }
            }
        });
        stream
    }
}

impl Attachable for Tailscale {
    type Control = Tailnet;

    fn into_parts(self) -> (IpInterface, Self::Control) {
        (self.interface, self.tailnet)
    }
}

/// Claim the underlay at stack startup. No node is started until the driver runs.
pub fn bind<S: AsRef<dyn DatagramSocket> + Send + Sync + 'static>(
    name: impl Into<String>,
    config: Config,
    open: impl FnOnce(&Context) -> io::Result<Underlay<S>> + Send + 'static,
) -> Result<Tailscale, String> {
    let config = config.into_runtime()?;
    let (tx, updates) = watch::channel(Snapshot::default());
    let tailnet = Tailnet {
        updates: updates.clone(),
        runtime: Arc::default(),
    };
    let handle = tailnet.runtime.clone();
    let stop = Stop(Arc::new(Publisher(tx)));
    let interface = IpInterface::driven(name, 1280, 256, move |admission, work, mut link| {
        let admission = admission.clone();
        let (ctx, cancel) = work.child();
        let guard = cancel.cancel_on_drop(CancelCause::Cancelled);
        let network = open(&ctx).and_then(|u| u.network(ctx));
        Ok(async move {
            let run = async {
                let (transport, rx) = oneshot::channel();
                let stack = Netstack::External {
                    transport,
                    observer: stop.0.clone(),
                };
                let runtime = Node(Arc::new(Runtime::spawn((config, network?, stack))));
                let set = handle.set(Arc::downgrade(&runtime.0));
                debug_assert!(set.is_ok());
                tokio::select! {
                    result = bridge(&admission, rx, &mut link, &updates) => result,
                    () = runtime.0.wait_for_shutdown() => Err(io::Error::other("Tailscale runtime stopped")),
                }
            };
            if let Err(error) = run.await {
                tracing::warn!(%error, "Tailscale interface stopped");
            }
            drop(stop);
            drop(guard);
            // Closing the memory link would take every interface on this stack down.
            // Keep consuming egress until the stack itself closes the device.
            while link.0.recv().await.is_some() {}
            Ok(())
        })
    });
    Ok(Tailscale { interface, tailnet })
}

// Also covers cancellation before the driver is polled and discarded devices.
struct Stop(Arc<Publisher>);
impl Drop for Stop {
    fn drop(&mut self) {
        self.0.stop();
    }
}

// Dropping an actor reference alone does not stop its supervised tasks.
struct Node(Arc<ActorRef<Runtime>>);

impl Drop for Node {
    fn drop(&mut self) {
        self.0.kill();
    }
}

async fn bridge(
    admission: &Context,
    transport: oneshot::Receiver<Overlay>,
    (outgoing, incoming): &mut memory::Interface,
    updates: &watch::Receiver<Snapshot>,
) -> io::Result<()> {
    // Drain can abandon startup. Once connected, serve existing flows
    // until the last worker closes its sender.
    let Ok(overlay) = admission.run(transport).await else {
        return Ok(());
    };
    let mut overlay = overlay.map_err(io::Error::other)?;
    let mut out_batch = Vec::with_capacity(64);
    loop {
        tokio::select! {
            count = outgoing.recv_many(&mut out_batch, 64) => {
                if count == 0 {
                    return Ok(());
                }
                let ready = matches!(updates.borrow().network.state, State::Ready { .. });
                for packet in out_batch.drain(..) {
                    if ready {
                        overlay.send(packet.into_bytes())?;
                    }
                }
            }
            batch = overlay.recv() => {
                let batch = batch.ok_or(io::ErrorKind::BrokenPipe)?;
                if !matches!(updates.borrow().network.state, State::Ready { .. }) { continue; }
                // A full ingress queue must not stall egress.
                for packet in batch {
                    match incoming.try_send(Bytes::from_owner(packet)) {
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                        result => result?,
                    }
                }
            }
        }
    }
}

impl<S: AsRef<dyn DatagramSocket> + Send + Sync + 'static> Underlay<S> {
    fn network(self, ctx: Context) -> io::Result<Network> {
        fn socket<S: AsRef<dyn DatagramSocket> + Send + Sync + 'static>(
            ctx: &Context,
            socket: S,
            ipv4: bool,
        ) -> io::Result<Arc<dyn Datagram>> {
            let addr = socket.as_ref().local_addr()?;
            if addr.is_ipv4() != ipv4 || addr.port() == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid Tailscale UDP binding {addr}"),
                ));
            }
            let writer = Arc::new(AtomicWaker::new());
            let wake = writer.clone();
            Ok(Arc::new(Udp {
                socket,
                writer,
                ctx: ctx.clone(),
                _cancel: ctx.after_cancel(move |_| wake.wake()),
                _work: ctx.track().map_err(io::Error::other)?,
            }))
        }
        Ok(Network {
            advertise_local: self.advertise_local,
            control: Arc::new(Carrier {
                _work: ctx.track().map_err(io::Error::other)?,
                ctx: ctx.clone(),
                tcp: self.control,
                resolver: None,
            }),
            relay: Arc::new(Carrier {
                _work: ctx.track().map_err(io::Error::other)?,
                ctx: ctx.clone(),
                tcp: self.relay,
                resolver: self.resolver,
            }),
            ipv4: socket(&ctx, self.ipv4, true)?,
            ipv6: self.ipv6.map(|s| socket(&ctx, s, false)).transpose()?,
        })
    }
}

struct Carrier {
    ctx: Context,
    tcp: Arc<dyn TcpDialer<Endpoint>>,
    resolver: Option<Arc<dyn Resolver>>,
    _work: WorkGuard,
}

impl Carrier {
    async fn connect(&self, target: Endpoint) -> io::Result<(Connection, Option<SocketAddr>)> {
        let mut conn = self
            .ctx
            .run(self.tcp.dial_tcp(&self.ctx, &target))
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        conn.establish(&self.ctx).await.map_err(io::Error::other)?;
        let addr = conn.remote_addr();
        let stream = conn.into_io(&self.ctx).await.map_err(io::Error::other)?;
        Ok((Box::new(stream), addr))
    }
}

impl Dialer for Carrier {
    fn dial_host<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, io::Result<(Connection, Option<SocketAddr>)>> {
        Box::pin(self.connect(Endpoint::domain(host, port)))
    }

    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            self.resolver
                .as_ref()
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::Unsupported,
                        "STUN or family-specific DERP lookup requires a resolver",
                    )
                })?
                .resolve(&self.ctx, host)
                .collect_ips(&self.ctx)
                .await
                .map_err(io::Error::other)
        })
    }

    fn dial(&self, addr: SocketAddr) -> BoxFuture<'_, io::Result<Connection>> {
        Box::pin(async move { Ok(self.connect(Endpoint::Ip(addr)).await?.0) })
    }
}

struct Udp<S> {
    socket: S,
    ctx: Context,
    writer: Arc<AtomicWaker>,
    _cancel: CancelGuard,
    _work: WorkGuard,
}

impl<S: AsRef<dyn DatagramSocket> + Send + Sync> Datagram for Udp<S> {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.as_ref().local_addr()
    }

    fn poll_recv_from(
        &self,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<SocketAddr>> {
        self.socket.as_ref().poll_recv_from(cx, buf)
    }

    fn poll_send_to(
        &self,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
        peer: SocketAddr,
    ) -> Poll<io::Result<usize>> {
        // A pending send blocks the direct actor's mailbox, including the
        // shutdown message. Wake the writer when the interface is cancelled.
        let result = self.socket.as_ref().poll_send_to(cx, buf, peer);
        if result.is_pending() {
            self.writer.register(cx.waker());
            if self.ctx.cause().is_some() {
                return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
            }
        }
        result
    }
}

#[cfg(test)]
mod tests;
