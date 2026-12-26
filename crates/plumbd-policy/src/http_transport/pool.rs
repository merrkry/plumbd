use super::{HttpTarget, Upload};
use crate::io::{BoxStream, IoStream};
use http::uri::{Authority, Scheme, Uri};
use hyper::client::conn::{http1, http2};
use parking_lot::Mutex;
use plumbd_core::{Context, Endpoint};
use plumbd_engine::OutboundId;
use plumbd_proto::tls;
use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::Duration,
};
use tokio::sync::{mpsc, oneshot, watch};
use wasmtime_wasi_http::{Error, WasiBody, io::TokioIo};

const MAX_CACHED: usize = 32;
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

pub(super) struct Http1 {
    pub sender: http1::SendRequest<WasiBody>,
    pub driver: http1::Connection<TokioIo<BoxStream>, WasiBody>,
    key: Key,
    invalidated: Pin<Box<dyn Future<Output = ()> + Send>>,
}

pub(super) enum Connection {
    Exclusive(Box<Http1>),
    Shared(http2::SendRequest<Upload>, watch::Receiver<()>),
}

#[derive(Clone, PartialEq)]
struct Key {
    outbound: OutboundId,
    tls: bool,
    authority: Authority,
}

impl Key {
    fn endpoint(&self) -> Endpoint {
        let port = self
            .authority
            .port_u16()
            .unwrap_or(if self.tls { 443 } else { 80 });
        let raw_host = self.authority.host();
        let host_unbracketed = raw_host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(raw_host);

        match host_unbracketed.parse::<IpAddr>() {
            Ok(ip) => Endpoint::Ip(SocketAddr::new(ip, port)),
            Err(_) => Endpoint::Domain {
                host: host_unbracketed.to_owned(),
                port,
            },
        }
    }
}

type Checkout = oneshot::Sender<Connection>;
type Requests = mpsc::Receiver<Checkout>;

struct Entry {
    key: Key,
    checkout: mpsc::Sender<Checkout>,
}

/// Eviction and store teardown drop the checkout senders, waking idle
/// drivers. No cached entry retains the outbound itself.
#[derive(Clone, Default)]
pub(super) struct Pool(Arc<Mutex<VecDeque<Entry>>>);

fn reserve(entries: &mut VecDeque<Entry>, key: Key) -> Requests {
    entries.retain(|entry| !entry.checkout.is_closed());
    if entries.len() == MAX_CACHED {
        entries.pop_front();
    }
    let (checkout, requests) = mpsc::channel(1);
    entries.push_back(Entry { key, checkout });
    requests
}

impl HttpTarget {
    pub(super) async fn connect(&self, ctx: &Context, uri: &Uri) -> Result<Connection, Error> {
        let key = Key {
            outbound: self.outbound.id(),
            tls: uri.scheme() == Some(&Scheme::HTTPS),
            authority: uri.authority().ok_or(Error::HttpRequestUriInvalid)?.clone(),
        };

        // Reserve before TLS negotiation so concurrent requests can use the
        // first HTTP/2 socket. HTTP/1.1 and failed dials release the waiters.
        let mut requests = loop {
            if !self.outbound.is_admitting() {
                return Err(Error::ConnectionTerminated);
            }
            let checkout = {
                let mut entries = self.trust.pool.0.lock();
                let cached = entries
                    .iter()
                    .rev()
                    .find(|e| e.key == key && !e.checkout.is_closed());
                let Some(entry) = cached else {
                    break key.tls.then(|| reserve(&mut entries, key.clone()));
                };
                entry.checkout.clone()
            };
            let (reply, result) = oneshot::channel();
            if checkout.send(reply).await.is_ok()
                && let Ok(connection) = result.await
            {
                return Ok(connection);
            }
        };

        let mut invalidated: Pin<Box<dyn Future<Output = ()> + Send>> =
            Box::pin(self.outbound.pool_invalidated());
        let (stream, h2) = {
            let dial = self.dial(ctx, &key);
            tokio::pin!(dial);
            tokio::select! {
                result = &mut dial => result?,
                _ = &mut invalidated => {
                    // The original caller can finish, but requests on the new
                    // network must not queue behind a stalled handshake.
                    drop(requests.take());
                    invalidated = Box::pin(std::future::ready(()));
                    dial.await?
                }
            }
        };
        if h2 {
            return share(ctx, stream, requests, invalidated).await;
        }
        let (sender, driver) = http1::handshake(TokioIo::new(stream)).await?;
        Ok(Connection::Exclusive(Box::new(Http1 {
            sender,
            driver,
            key,
            invalidated,
        })))
    }

    async fn dial(&self, ctx: &Context, key: &Key) -> Result<(BoxStream, bool), Error> {
        let endpoint = key.endpoint();
        let stream = self
            .outbound
            .dial_tcp(ctx, &endpoint)
            .await
            .map_err(map_dial_error)?
            .into_io(ctx)
            .await
            .map_err(|err| map_dial_error(plumbd_engine::EngineError::Core(err)))?;
        if key.tls {
            let name =
                tls::server_name(None, &endpoint).map_err(|_| Error::HttpRequestUriInvalid)?;
            let stream = tokio_rustls::TlsConnector::from(self.trust.config.clone())
                .connect(name, stream)
                .await
                .map_err(map_tls_error)?;
            let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
            Ok((stream.boxed(), h2))
        } else {
            Ok((stream.boxed(), false))
        }
    }
}

impl Pool {
    pub(super) fn park(&self, ctx: &Context, mut connection: Box<Http1>) {
        let mut requests = reserve(&mut self.0.lock(), connection.key.clone());
        let _ = ctx.spawn(async move {
            tokio::select! {
                biased;
                _ = &mut connection.invalidated => {},
                _ = &mut connection.driver => {},
                _ = tokio::time::sleep(IDLE_TIMEOUT) => {},
                checkout = requests.recv() => {
                    if let Some(tx) = checkout {
                        let _ = tx.send(Connection::Exclusive(connection));
                    }
                }
            }
        });
    }
}

#[derive(Clone)]
struct Executor(Context);

impl<F: Future<Output = ()> + Send + 'static> hyper::rt::Executor<F> for Executor {
    fn execute(&self, future: F) {
        let _ = self.0.spawn(future);
    }
}

async fn share(
    ctx: &Context,
    stream: BoxStream,
    mut requests: Option<Requests>,
    invalidated: impl Future<Output = ()> + Send + 'static,
) -> Result<Connection, Error> {
    let (sender, mut conn) = http2::handshake(Executor(ctx.clone()), TokioIo::new(stream)).await?;
    // Each upload and response owns a receiver. Only start the idle clock
    // when both halves of every exchange have finished or been dropped.
    let (activity, first) = watch::channel(());
    let initial = Connection::Shared(sender.clone(), first);
    ctx.spawn(async move {
        tokio::pin!(invalidated);
        while let Some(requests) = requests.as_mut() {
            tokio::select! {
                biased;
                _ = &mut invalidated => break,
                _ = &mut conn => return,
                _ = async {
                    activity.closed().await;
                    tokio::time::sleep(IDLE_TIMEOUT).await;
                } => break,
                checkout = requests.recv() => {
                    let Some(tx) = checkout else { break };
                    let _ = tx.send(Connection::Shared(sender.clone(), activity.subscribe()));
                }
            }
        }
        // Stop accepting new streams while Hyper finishes accepted requests.
        drop(requests);
        drop(sender);
        let _ = conn.await;
    })
    .map_err(|_| Error::ConnectionTerminated)?;
    Ok(initial)
}

fn map_tls_error(err: std::io::Error) -> Error {
    match err
        .get_ref()
        .and_then(|e| e.downcast_ref::<rustls::Error>())
    {
        Some(rustls::Error::InvalidCertificate(_)) => Error::TlsCertificateError,
        _ => Error::TlsProtocolError,
    }
}

fn map_dial_error(err: plumbd_engine::EngineError) -> Error {
    match err {
        plumbd_engine::EngineError::Stopped | plumbd_engine::EngineError::Closed => {
            Error::ConnectionTerminated
        }
        plumbd_engine::EngineError::Core(plumbd_core::CoreError::Io(io)) => match io.kind() {
            std::io::ErrorKind::ConnectionRefused => Error::ConnectionRefused,
            std::io::ErrorKind::TimedOut => Error::ConnectionTimeout,
            _ => Error::InternalError(Some(io.to_string())),
        },
        other => Error::InternalError(Some(other.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn http1_reset_during_handoff_prevents_return_to_idle_pool() -> Result<(), Error> {
        let engine = plumbd_engine::Engine::new(Arc::new(plumbd_core::DefaultPlatformHost));
        let target = HttpTarget {
            outbound: engine.system().outbound().unwrap(),
            trust: Default::default(),
        };
        let pool = &target.trust.pool;
        let (ctx, _cancel) = Context::root();
        let uri = Uri::from_static("http://127.0.0.1:1/");
        let (client, _peer) = tokio::io::duplex(8192);
        let (sender, driver) = http1::handshake(TokioIo::new(client.boxed())).await?;
        pool.park(
            &ctx,
            Box::new(Http1 {
                sender,
                driver,
                key: Key {
                    outbound: target.outbound.id(),
                    tls: false,
                    authority: uri.authority().unwrap().clone(),
                },
                invalidated: Box::pin(target.outbound.pool_invalidated()),
            }),
        );

        let mut checkout = std::pin::pin!(target.connect(&ctx, &uri));
        assert!(
            checkout
                .as_mut()
                .poll(&mut std::task::Context::from_waker(std::task::Waker::noop()))
                .is_pending()
        );
        // The idle task has sent the socket. The caller has yet to receive it.
        ctx.wait().await;
        engine.reset_pools();
        let Connection::Exclusive(conn) = checkout.await? else {
            panic!("expected an HTTP/1.1 socket");
        };
        let now = tokio::time::Instant::now();
        pool.park(&ctx, conn);
        ctx.wait().await;
        assert_eq!(tokio::time::Instant::now(), now);
        assert!(pool.0.lock().iter().all(|entry| entry.checkout.is_closed()));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn http2_idle_timeout_starts_after_the_last_exchange() -> Result<(), Error> {
        let (ctx, _cancel) = Context::root();
        let (client, _peer) = tokio::io::duplex(8192);
        let (checkout, requests) = mpsc::channel(1);
        let first = share(&ctx, client.boxed(), Some(requests), std::future::pending()).await?;
        let acquire = async || {
            let (reply, result) = oneshot::channel();
            checkout
                .send(reply)
                .await
                .map_err(|_| Error::ConnectionTerminated)?;
            result.await.map_err(|_| Error::ConnectionTerminated)
        };
        let second = acquire().await?;
        drop(first);
        tokio::time::advance(IDLE_TIMEOUT * 2).await;
        drop(acquire().await?);
        drop(second);
        let idle = tokio::time::Instant::now();
        checkout.closed().await;
        assert!(idle.elapsed() >= IDLE_TIMEOUT);
        ctx.wait().await;
        Ok(())
    }
}
