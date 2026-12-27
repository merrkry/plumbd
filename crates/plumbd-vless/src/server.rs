//! One authenticated VLESS user per server. Each attachment has its own
//! XHTTP request table and XUDP association registry.
use crate::{
    XhttpConfig, encryption, user_id,
    wire::{self, Command},
    xhttp,
};
use plumbd_core::{
    BoxStream, Context, Graceful, InboundHandler, IncomingTcp, box_stream,
    server::{StreamInput, StreamServer},
};
use plumbd_proto::{
    HANDSHAKE_TIMEOUT, HandshakeLimiter, Result, tls,
    uot::{UotServer, XudpServer, serve_length_prefixed},
    with_handshake_timeout,
};
use std::{fmt, net::SocketAddr, sync::Arc};
use tokio_rustls::TlsAcceptor;

#[derive(Clone)]
pub struct VlessServerConfig {
    pub id: String,
    /// "none" or the single-key decryption string from `xray vlessenc`.
    pub decryption: String,
    /// Omit only on a trusted origin link behind a TLS terminator.
    pub tls: Option<ServerTls>,
    pub xhttp: Option<XhttpConfig>,
}

impl fmt::Debug for VlessServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VlessServerConfig")
            .field("id", &"<redacted>")
            .field("decryption", &"<redacted>")
            .field("tls", &self.tls)
            .field("xhttp", &self.xhttp)
            .finish()
    }
}

#[derive(Clone)]
pub struct ServerTls {
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
}

impl fmt::Debug for ServerTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerTls")
            .field("cert_pem_len", &self.cert_pem.len())
            .field("key_pem", &"<redacted>")
            .finish()
    }
}

pub struct Prepared {
    id: [u8; 16],
    tls: Option<TlsAcceptor>,
    xhttp: Option<XhttpConfig>,
    encryption: Option<encryption::Server>,
}

impl Prepared {
    pub fn new(mut config: VlessServerConfig) -> Result<Self> {
        let mut alpn = Vec::new();
        if let Some(http) = &mut config.xhttp {
            http.normalize()?;
            alpn = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        }
        let tls = if let Some(tls) = config.tls {
            Some(TlsAcceptor::from(Arc::new(tls::server_config(
                &tls.cert_pem,
                &tls.key_pem,
                alpn,
            )?)))
        } else {
            None
        };
        Ok(Self {
            id: user_id(&config.id)?,
            tls,
            xhttp: config.xhttp,
            encryption: encryption::Server::new(&config.decryption)?,
        })
    }

    pub fn attach(self: &Arc<Self>, owner: &Graceful) -> Server {
        Server(Arc::new(State {
            config: self.clone(),
            xudp: XudpServer::new(owner),
            sessions: xhttp::server::Sessions::default(),
            connections: HandshakeLimiter::default(),
            handshakes: HandshakeLimiter::default(),
        }))
    }
}

struct State {
    config: Arc<Prepared>,
    xudp: XudpServer,
    sessions: xhttp::server::Sessions,
    connections: HandshakeLimiter,
    handshakes: HandshakeLimiter,
}

#[derive(Clone)]
pub struct Server(Arc<State>);

#[derive(Clone)]
pub(crate) struct Connection {
    pub server: Server,
    pub ctx: Context,
    pub admission: Context,
    pub peer: Option<SocketAddr>,
    pub handler: Arc<dyn InboundHandler>,
}

impl Connection {
    pub fn sessions(&self) -> &xhttp::server::Sessions {
        &self.server.0.sessions
    }
    pub fn config(&self) -> Option<&XhttpConfig> {
        self.server.0.config.xhttp.as_ref()
    }
    pub async fn run(self, stream: BoxStream) {
        let state = &self.server.0;
        let Some(permit) = state.handshakes.try_acquire(self.peer.map(|p| p.ip())) else {
            return;
        };
        let result = with_handshake_timeout(&self.admission, HANDSHAKE_TIMEOUT, async {
            let mut io = match &state.config.encryption {
                Some(enc) => enc.accept(stream).await?,
                None => stream,
            };
            let command = wire::accept(&mut io, &state.config.id).await?;
            Ok((io, command))
        })
        .await;
        drop(permit);
        let Ok((io, command)) = result else {
            return;
        };
        match command {
            Command::Tcp(target) => {
                self.handler
                    .handle_tcp(&self.ctx, IncomingTcp::accepted(self.peer, target, io))
                    .await
            }
            Command::Udp(target) => {
                serve_length_prefixed(&self.ctx, self.peer, io, self.handler, target).await
            }
            Command::Xudp => {
                state
                    .xudp
                    .serve(&self.ctx, self.peer, io, self.handler)
                    .await
            }
        }
    }
}

impl StreamServer for Server {
    async fn serve(
        &self,
        ctx: &Context,
        admission: &Context,
        input: StreamInput,
        handler: Arc<dyn InboundHandler>,
    ) {
        let Some(permit) = self.0.connections.try_acquire(input.peer.map(|p| p.ip())) else {
            return;
        };
        let conn = Connection {
            server: self.clone(),
            ctx: ctx.clone(),
            admission: admission.clone(),
            peer: input.peer,
            handler,
        };
        let (io, h2) = if let Some(tls) = &self.0.config.tls {
            let Ok(tls) = with_handshake_timeout(admission, HANDSHAKE_TIMEOUT, async {
                Ok(tls.accept(input.stream).await?)
            })
            .await
            else {
                return;
            };
            let h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2");
            (box_stream(tls), h2)
        } else {
            (input.stream, false)
        };
        if self.0.config.xhttp.is_some() {
            xhttp::server::serve(conn, io, h2).await;
        } else {
            drop(permit);
            conn.run(io).await;
        }
    }
}
