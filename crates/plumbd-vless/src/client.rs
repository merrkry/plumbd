use crate::{XhttpConfig, encryption, user_id, wire, xhttp};
use plumbd_core::{
    AnyDialer, BoxStream, ConnMeta, ConnectionPool, Context, CoreError, DomainEndpoint, Endpoint,
    TcpConn, TcpDialer, box_stream,
};
use plumbd_proto::{HANDSHAKE_TIMEOUT, ProtoError, Result, tls, with_handshake_timeout};
use std::{fmt, net::SocketAddr, sync::Arc};
use tokio_rustls::{TlsConnector, rustls::pki_types::ServerName};

#[derive(Clone)]
pub struct VlessClientConfig {
    pub server: Endpoint,
    pub id: String,
    /// "none" or the single-key encryption string from `xray vlessenc`.
    pub encryption: String,
    pub server_name: Option<String>,
    pub ca_pem: Option<Vec<u8>>,
    /// None selects raw VLESS over TLS.
    pub xhttp: Option<XhttpConfig>,
}

impl fmt::Debug for VlessClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VlessClientConfig")
            .field("server", &self.server)
            .field("id", &"<redacted>")
            .field("encryption", &"<redacted>")
            .field("server_name", &self.server_name)
            .field("ca_pem_len", &self.ca_pem.as_ref().map(Vec::len))
            .field("xhttp", &self.xhttp)
            .finish()
    }
}

struct Client<D> {
    server: Endpoint,
    carrier: D,
    id: [u8; 16],
    tls: TlsConnector,
    sni: ServerName<'static>,
    xhttp: Option<Arc<xhttp::client::Client>>,
    encryption: Option<encryption::Client>,
}

impl<D: TcpDialer<Endpoint>> Client<D> {
    async fn connect(&self, dial: &Context, owner: &Context) -> Result<BoxStream> {
        let mut tcp = self.carrier.dial_tcp(owner, &self.server).await?;
        tcp.establish_with(dial, owner).await?;
        let io = tcp.into_datapath(owner).await?;
        let tls = self.tls.connect(self.sni.clone(), io).await?;
        if self.xhttp.is_some() && tls.get_ref().1.alpn_protocol() != Some(b"h2") {
            return Err(ProtoError::Protocol("XHTTP requires HTTP/2 ALPN".into()));
        }
        Ok(box_stream(tls))
    }
}

/// Authenticated streams over a TCP carrier. Compose with `.with_uot(Xudp)`
/// to expose VLESS UDP via Single XUDP.
pub struct VlessConnector<D>(Arc<Client<D>>);

impl<D> Clone for VlessConnector<D> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<D: TcpDialer<Endpoint> + 'static> VlessConnector<D> {
    pub fn new(mut config: VlessClientConfig, carrier: D, owner: Context) -> Result<Self> {
        let sni = tls::server_name(config.server_name.as_deref(), &config.server)?;
        let mut alpn = Vec::new();
        if let Some(http) = &mut config.xhttp {
            http.normalize()?;
            alpn.push(b"h2".to_vec());
        }
        let tls = TlsConnector::from(Arc::new(tls::client_config(
            config.ca_pem.as_deref(),
            alpn,
        )?));
        Ok(Self(Arc::new(Client {
            server: config.server,
            carrier,
            id: user_id(&config.id)?,
            tls,
            sni,
            xhttp: config
                .xhttp
                .map(|http| xhttp::client::Client::new(http, owner)),
            encryption: encryption::Client::new(&config.encryption)?,
        })))
    }

    fn dial_tcp_endpoint(&self, ctx: &Context, target: Endpoint) -> plumbd_core::Result<TcpConn> {
        if let Some(cause) = ctx.cause() {
            return Err(CoreError::Cancelled(cause));
        }
        let client = self.0.clone();
        let remote_addr = target.as_ip();
        let meta = ConnMeta {
            resource_id: None,
            target: Some(target.clone()),
            remote_addr,
        };
        Ok(TcpConn::lazy(meta, move |dial, conn| {
            Box::pin(async move {
                let stream = with_handshake_timeout(&dial, HANDSHAKE_TIMEOUT, async {
                    let io = match &client.xhttp {
                        Some(http) => {
                            http.open(&conn, async |owner| client.connect(&dial, owner).await)
                                .await?
                        }
                        None => client.connect(&dial, &conn).await?,
                    };
                    let io = match &client.encryption {
                        Some(encryption) => encryption.connect(io).await?,
                        None => io,
                    };
                    wire::request(io, &client.id, &target).await
                })
                .await?;
                Ok((stream, remote_addr))
            })
        }))
    }
}

plumbd_core::impl_endpoint_dialers!(
    tcp for [D] VlessConnector<D> where [D:TcpDialer<Endpoint>+'static] via dial_tcp_endpoint
);
impl<D: TcpDialer<Endpoint> + 'static> AnyDialer for VlessConnector<D> {
    fn connection_pool(&self) -> Option<Arc<dyn ConnectionPool>> {
        self.0
            .xhttp
            .clone()
            .map(|http| http as Arc<dyn ConnectionPool>)
    }

    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
        Some(self)
    }
    fn as_domain_tcp(&self) -> Option<&dyn TcpDialer<DomainEndpoint>> {
        Some(self)
    }
}
