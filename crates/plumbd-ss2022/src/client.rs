//! Shadowsocks 2022 outbound connector (TCP + UDP).

use crate::{
    CipherMethod, HANDSHAKE_TIMEOUT, KeyChain, RawKey, Result,
    tcp::Ss2022TcpStream,
    udp::{UdpSession, decode_server_udp_packet, encode_client_udp_packet},
    window::{PACKET_LIMIT, PacketWindowFilter},
};
use bytes::Bytes;
use plumbd_core::{
    AnyDialer, BoxStream, ConnMeta, Context, CoreError, DomainEndpoint, Endpoint, NoTransport,
    TcpConn, TcpDialer, Transport, UdpConn, UdpDialer,
    udp_mapping::{UdpMappings, relay::Relay},
};
use plumbd_proto::{socks5_addr, with_handshake_timeout};
use rand::RngExt;
use std::sync::Arc;

const MAX_SERVER_WINDOWS: usize = 64;

/// A server can rotate sessions while the client keeps one association.
/// Keep each receive key with its replay window, scoped to this client.
struct ServerWindows<'a> {
    method: CipherMethod,
    key: &'a RawKey,
    client_id: u64,
    entries: Vec<(UdpSession, PacketWindowFilter)>,
}

impl<'a> ServerWindows<'a> {
    fn new(method: CipherMethod, key: &'a RawKey, client_id: u64) -> Self {
        Self {
            method,
            key,
            client_id,
            entries: Vec::new(),
        }
    }

    fn accept(&mut self, wire: &[u8]) -> Option<(Endpoint, Bytes)> {
        let packet = decode_server_udp_packet(self.method, self.key, wire, |id| {
            self.entries
                .iter()
                .find(|(session, _)| session.id() == id)
                .map(|(session, _)| session.clone())
        })
        .ok()?;
        if packet.client_session_id != self.client_id
            || !self.check_and_record(packet.session, packet.packet_id)
        {
            return None;
        }
        Some((packet.source, packet.payload))
    }

    fn check_and_record(&mut self, session: UdpSession, packet_id: u64) -> bool {
        if let Some(pos) = self
            .entries
            .iter()
            .position(|(known, _)| known.id() == session.id())
        {
            self.entries[..=pos].rotate_right(1);
            return self.entries[0].1.check_and_record(packet_id);
        }
        let mut filter = PacketWindowFilter::new();
        if !filter.check_and_record(packet_id) {
            return false;
        }
        if self.entries.len() >= MAX_SERVER_WINDOWS {
            self.entries.pop();
        }
        self.entries.insert(0, (session, filter));
        true
    }
}

struct Ss2022Inner<S, T, U> {
    server: S,
    method: CipherMethod,
    keys: KeyChain,
    tcp_carrier: T,
    udp_carrier: U,
    mappings: Arc<UdpMappings<Relay>>,
}

/// Shadowsocks 2022 outbound supporting generic TCP and/or UDP carriers.
pub struct Ss2022Connector<S, T, U = NoTransport> {
    inner: Arc<Ss2022Inner<S, T, U>>,
}

impl<S, T, U> Clone for Ss2022Connector<S, T, U> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<S, D> Ss2022Connector<S, Transport<D>, Transport<D>>
where
    D: Clone,
{
    pub fn new(server: S, method: CipherMethod, password: &str, carrier: D) -> Result<Self> {
        Self::with_transports(server, method, password, carrier.clone(), carrier)
    }
}

impl<S, T> Ss2022Connector<S, Transport<T>, NoTransport> {
    pub fn tcp_only(
        server: S,
        method: CipherMethod,
        password: &str,
        tcp_carrier: T,
    ) -> Result<Self> {
        Self::build(
            server,
            method,
            password,
            Transport(tcp_carrier),
            NoTransport,
        )
    }
}

impl<S, U> Ss2022Connector<S, NoTransport, Transport<U>> {
    pub fn udp_only(
        server: S,
        method: CipherMethod,
        password: &str,
        udp_carrier: U,
    ) -> Result<Self> {
        Self::build(
            server,
            method,
            password,
            NoTransport,
            Transport(udp_carrier),
        )
    }
}

impl<S, T, U> Ss2022Connector<S, Transport<T>, Transport<U>> {
    pub fn with_transports(
        server: S,
        method: CipherMethod,
        password: &str,
        tcp_carrier: T,
        udp_carrier: U,
    ) -> Result<Self> {
        Self::build(
            server,
            method,
            password,
            Transport(tcp_carrier),
            Transport(udp_carrier),
        )
    }
}

impl<S, T, U> Ss2022Connector<S, T, U> {
    fn build(
        server: S,
        method: CipherMethod,
        password: &str,
        tcp_carrier: T,
        udp_carrier: U,
    ) -> Result<Self> {
        let keys = KeyChain::parse(method, password)?;
        Ok(Self {
            inner: Arc::new(Ss2022Inner {
                server,
                method,
                keys,
                tcp_carrier,
                udp_carrier,
                mappings: Arc::default(),
            }),
        })
    }
}

impl<S, T, U> Ss2022Connector<S, Transport<T>, U>
where
    S: Send + Sync + 'static,
    T: TcpDialer<S> + 'static,
    U: Send + Sync + 'static,
{
    fn dial_tcp_endpoint(&self, ctx: &Context, target: Endpoint) -> plumbd_core::Result<TcpConn> {
        if let Some(cause) = ctx.cause() {
            return Err(CoreError::Cancelled(cause));
        }
        socks5_addr::encoded_len(&target)
            .map_err(|err| CoreError::InvalidTarget(err.to_string()))?;
        let inner = self.inner.clone();
        let remote_addr = target.as_ip();
        let meta = ConnMeta {
            resource_id: None,
            target: Some(target.clone()),
            remote_addr,
        };
        Ok(TcpConn::lazy(meta, move |dial_ctx, conn_ctx| {
            Box::pin(async move {
                let mut carrier_conn = inner
                    .tcp_carrier
                    .0
                    .dial_tcp(&conn_ctx, &inner.server)
                    .await?;
                carrier_conn.establish_with(&dial_ctx, &conn_ctx).await?;
                let carrier_stream = carrier_conn.into_datapath(&conn_ctx).await?;
                let ss_stream = with_handshake_timeout(
                    &dial_ctx,
                    HANDSHAKE_TIMEOUT,
                    Ss2022TcpStream::connect_client(
                        carrier_stream,
                        inner.method,
                        &inner.keys,
                        &target,
                    ),
                )
                .await
                .map_err(CoreError::from)?;
                Ok((Box::pin(ss_stream) as BoxStream, remote_addr))
            })
        }))
    }
}

impl<S, T, U> Ss2022Connector<S, T, Transport<U>>
where
    S: Send + Sync + 'static,
    T: Send + Sync + 'static,
    U: UdpDialer<S> + 'static,
{
    fn dial_udp_endpoint(&self, ctx: &Context, target: Endpoint) -> plumbd_core::Result<UdpConn> {
        if let Some(cause) = ctx.cause() {
            return Err(CoreError::Cancelled(cause));
        }
        socks5_addr::encoded_len(&target)
            .map_err(|err| CoreError::InvalidTarget(err.to_string()))?;
        let inner = self.inner.clone();
        Ok(self
            .inner
            .mappings
            .dial(target, move |flow_ctx, mut uploads, replies| async move {
                let carrier_flow = inner
                    .udp_carrier
                    .0
                    .dial_udp(&flow_ctx, &inner.server)
                    .await?
                    .into_datapath(&flow_ctx)
                    .await?;
                let (carrier_tx, mut carrier_rx) = carrier_flow.split();
                let keys = inner.keys.clone();
                let method = inner.method;
                let session = UdpSession::new(method, keys.session_key(), rand::rng().random())?;
                Ok(async move {
                    let up = async {
                        let mut packet_id: u64 = 1;
                        while let Some((target, payload)) = uploads.recv().await {
                            if packet_id >= PACKET_LIMIT {
                                break;
                            }
                            let Ok(wire) = encode_client_udp_packet(
                                method, &keys, &session, packet_id, &target, &payload,
                            ) else {
                                continue;
                            };
                            packet_id = packet_id.saturating_add(1);
                            if carrier_tx.send(wire).await.is_err() {
                                break;
                            }
                            uploads.sent(payload.len());
                        }
                    };
                    let down = async {
                        let mut windows =
                            ServerWindows::new(method, keys.session_key(), session.id());
                        while let Some(wire) = carrier_rx.recv().await {
                            if let Some((source, payload)) = windows.accept(&wire) {
                                replies.deliver(source, payload).await;
                            }
                        }
                    };
                    tokio::select! {
                        () = up => {}
                        () = down => {}
                    }
                })
            }))
    }
}

plumbd_core::impl_endpoint_dialers!(
    tcp for [S, T, U] Ss2022Connector<S, Transport<T>, U>
    where [S: Send + Sync + 'static, T: TcpDialer<S> + 'static, U: Send + Sync + 'static]
    via dial_tcp_endpoint
);

plumbd_core::impl_endpoint_dialers!(
    udp for [S, T, U] Ss2022Connector<S, T, Transport<U>>
    where [S: Send + Sync + 'static, T: Send + Sync + 'static, U: UdpDialer<S> + 'static]
    via dial_udp_endpoint
);

impl<S, T, U> AnyDialer for Ss2022Connector<S, Transport<T>, Transport<U>>
where
    S: Send + Sync + 'static,
    T: TcpDialer<S> + 'static,
    U: UdpDialer<S> + 'static,
{
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<std::net::SocketAddr>> {
        Some(self)
    }

    fn connection_pool(&self) -> Option<Arc<dyn plumbd_core::ConnectionPool>> {
        Some(self.inner.mappings.clone())
    }

    fn as_ip_udp(&self) -> Option<&dyn UdpDialer<std::net::SocketAddr>> {
        Some(self)
    }

    fn as_domain_tcp(&self) -> Option<&dyn TcpDialer<DomainEndpoint>> {
        Some(self)
    }

    fn as_domain_udp(&self) -> Option<&dyn UdpDialer<DomainEndpoint>> {
        Some(self)
    }
}

impl<S, T> AnyDialer for Ss2022Connector<S, Transport<T>, NoTransport>
where
    S: Send + Sync + 'static,
    T: TcpDialer<S> + 'static,
{
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<std::net::SocketAddr>> {
        Some(self)
    }

    fn as_domain_tcp(&self) -> Option<&dyn TcpDialer<DomainEndpoint>> {
        Some(self)
    }
}

impl<S, U> AnyDialer for Ss2022Connector<S, NoTransport, Transport<U>>
where
    S: Send + Sync + 'static,
    U: UdpDialer<S> + 'static,
{
    fn connection_pool(&self) -> Option<Arc<dyn plumbd_core::ConnectionPool>> {
        Some(self.inner.mappings.clone())
    }

    fn as_ip_udp(&self) -> Option<&dyn UdpDialer<std::net::SocketAddr>> {
        Some(self)
    }

    fn as_domain_udp(&self) -> Option<&dyn UdpDialer<DomainEndpoint>> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plumbd_core::BoxFuture;
    use std::net::SocketAddr;

    #[cfg(feature = "inbound")]
    #[test]
    fn rotating_server_sessions_keep_independent_replay_windows() {
        let method = CipherMethod::Aes128Gcm;
        let key = RawKey::from_slice(method, &[0x35; 16]).unwrap();
        let target = Endpoint::Ip("192.0.2.1:53".parse().unwrap());
        let first = UdpSession::new(method, &key, 1).unwrap();
        let second = UdpSession::new(method, &key, 2).unwrap();
        let reply = |session, id, client, data: &'static [u8]| {
            crate::udp::encode_server_udp_packet(method, &key, session, id, client, &target, data)
                .unwrap()
        };
        let mut windows = ServerWindows::new(method, &key, 3);
        let old = reply(&first, 1, 3, b"old");
        let new = reply(&second, 1, 3, b"new");
        assert_eq!(windows.accept(&old).unwrap().1, b"old"[..]);
        assert_eq!(windows.accept(&new).unwrap().1, b"new"[..]);
        assert!(windows.accept(&old).is_none());
        // A valid reply for another client must not advance our replay window.
        assert!(
            windows
                .accept(&reply(&first, 10_000, 4, b"other"))
                .is_none()
        );
        let next = reply(&first, 2, 3, b"next");
        let mut damaged = next.to_vec();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(windows.accept(&damaged).is_none());
        assert_eq!(
            windows.accept(&next),
            Some((target, Bytes::from_static(b"next")))
        );
        assert!(windows.accept(&new).is_none());
    }

    #[derive(Clone, Copy)]
    struct TypedOnlyCarrier;

    impl TcpDialer<SocketAddr> for TypedOnlyCarrier {
        fn dial_tcp<'a>(
            &'a self,
            _ctx: &'a Context,
            _target: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
            Box::pin(async { Err(CoreError::Closed) })
        }
    }

    impl UdpDialer<SocketAddr> for TypedOnlyCarrier {
        fn dial_udp<'a>(
            &'a self,
            _ctx: &'a Context,
            _target: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
            Box::pin(async { Err(CoreError::Closed) })
        }
    }

    #[test]
    fn ss2022_connector_erases_typed_only_carriers_to_any_dialer() {
        let server: SocketAddr = "127.0.0.1:8388".parse().unwrap();
        let psk = "AAAAAAAAAAAAAAAAAAAAAA==";
        let both =
            Ss2022Connector::new(server, CipherMethod::Aes128Gcm, psk, TypedOnlyCarrier).unwrap();
        let tcp_only =
            Ss2022Connector::tcp_only(server, CipherMethod::Aes128Gcm, psk, TypedOnlyCarrier)
                .unwrap();
        let udp_only =
            Ss2022Connector::udp_only(server, CipherMethod::Aes128Gcm, psk, TypedOnlyCarrier)
                .unwrap();

        let both_any: &dyn AnyDialer = &both;
        let tcp_any: &dyn AnyDialer = &tcp_only;
        let udp_any: &dyn AnyDialer = &udp_only;
        assert!(both_any.as_domain_tcp().is_some() && both_any.as_domain_udp().is_some());
        assert!(tcp_any.as_domain_tcp().is_some() && tcp_any.as_domain_udp().is_none());
        assert!(udp_any.as_domain_tcp().is_none() && udp_any.as_domain_udp().is_some());
    }

    #[tokio::test]
    async fn ss2022_connector_rejects_oversized_domain_target_immediately() {
        let server: SocketAddr = "127.0.0.1:8388".parse().unwrap();
        let psk = "AAAAAAAAAAAAAAAAAAAAAA==";
        let conn =
            Ss2022Connector::new(server, CipherMethod::Aes128Gcm, psk, TypedOnlyCarrier).unwrap();
        let (root, _cancel) = Context::root();
        let oversized = DomainEndpoint::new("a".repeat(256), 443);
        assert!(matches!(
            conn.dial_tcp(&root, &oversized).await,
            Err(CoreError::InvalidTarget(_))
        ));
        assert!(matches!(
            conn.dial_udp(&root, &oversized).await,
            Err(CoreError::InvalidTarget(_))
        ));
    }
}
