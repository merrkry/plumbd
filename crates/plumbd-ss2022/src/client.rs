//! Shadowsocks 2022 outbound connector (TCP + UDP).

use crate::{
    CipherMethod, HANDSHAKE_TIMEOUT, KeyChain, Result,
    tcp::Ss2022TcpStream,
    udp::{decode_server_udp_packet, encode_client_udp_packet},
    window::{PACKET_LIMIT, PacketWindowFilter},
};
use plumbd_core::{
    AnyDialer, BoxStream, ConnMeta, Context, CoreError, DomainEndpoint, Endpoint, NoTransport,
    TcpConn, TcpDialer, Transport, UdpConn, UdpDialer,
    udp_mapping::{UdpMappings, relay::Relay},
};
use plumbd_proto::{socks5_addr, with_handshake_timeout};
use rand::RngExt;
use std::sync::Arc;

const MAX_SERVER_WINDOWS: usize = 64;

/// MRU table of server UDP session replay windows (bounded to 64 active server sessions).
struct ServerWindows {
    entries: Vec<(u64, PacketWindowFilter)>,
}

impl ServerWindows {
    fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn check_and_record(&mut self, server_session_id: u64, packet_id: u64) -> bool {
        if let Some(pos) = self
            .entries
            .iter()
            .position(|(sid, _)| *sid == server_session_id)
        {
            let entry = self.entries.remove(pos);
            self.entries.insert(0, entry);
            return self.entries[0].1.check_and_record(packet_id);
        }
        let mut filter = PacketWindowFilter::new();
        if !filter.check_and_record(packet_id) {
            return false;
        }
        if self.entries.len() >= MAX_SERVER_WINDOWS {
            self.entries.pop();
        }
        self.entries.insert(0, (server_session_id, filter));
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
                let client_session_id: u64 = rand::rng().random();
                let keys = inner.keys.clone();
                let method = inner.method;
                Ok(async move {
                    let up = async {
                        let mut packet_id: u64 = 1;
                        while let Some((target, payload)) = uploads.recv().await {
                            if packet_id >= PACKET_LIMIT {
                                break;
                            }
                            let Ok(wire) = encode_client_udp_packet(
                                method,
                                &keys,
                                client_session_id,
                                packet_id,
                                &target,
                                &payload,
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
                        let mut windows = ServerWindows::new();
                        while let Some(wire) = carrier_rx.recv().await {
                            let Ok(decoded) =
                                decode_server_udp_packet(method, keys.session_key(), &wire)
                            else {
                                continue;
                            };
                            if decoded.client_session_id != client_session_id {
                                continue;
                            }
                            if !windows
                                .check_and_record(decoded.server_session_id, decoded.packet_id)
                            {
                                continue;
                            }
                            replies.deliver(decoded.source, decoded.payload).await;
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
