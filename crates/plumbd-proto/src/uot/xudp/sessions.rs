//! Only a complete New datagram can take over an association. Its worker
//! owns the routes and polls exactly one stream at a time.
use super::{DatagramCodec, Role, UotServer, Xudp, XudpCodec};
use crate::uot::server::Routes;
use ahash::AHashMap;
use bytes::Bytes;
use parking_lot::Mutex;
use plumbd_core::{BoxStream, Context, Endpoint, Graceful, InboundHandler};
use std::{
    net::SocketAddr,
    num::NonZeroU64,
    sync::{Arc, OnceLock, Weak},
    time::Duration,
};
use tokio::sync::{mpsc, oneshot};

// Xray-core common/mux/session.go retains detached XUDP sessions for one minute.
const RETENTION: Duration = Duration::from_secs(60);
const MAX_SESSIONS: usize = 4096;

type Sessions = Mutex<AHashMap<NonZeroU64, mpsc::Sender<Attachment>>>;

/// Create one server per authenticated principal and routing scope. Clones
/// share associations across carriers. Drain skips retention after detachment.
/// Aborting the owner ends all associations.
/// Never share a server across independent users based on Global ID alone.
#[derive(Clone)]
pub struct XudpServer {
    owner: Graceful,
    sessions: Arc<Sessions>,
}

struct Attachment {
    source: Option<SocketAddr>,
    stream: BoxStream,
    handler: Arc<dyn InboundHandler>,
    codec: XudpCodec,
    first: (Endpoint, Bytes),
    done: oneshot::Sender<()>,
}

impl XudpServer {
    pub fn new(owner: &Graceful) -> Self {
        Self {
            owner: owner.clone(),
            sessions: Arc::default(),
        }
    }

    fn attach(&self, id: NonZeroU64, stream: Attachment) {
        let mut sessions = self.sessions.lock();
        if let Some(tx) = sessions.get(&id) {
            // Bound handovers even if a peer repeatedly replaces a live stream.
            let result = tx.try_send(stream);
            drop(sessions);
            drop(result);
            return;
        }
        if sessions.len() >= MAX_SESSIONS {
            return;
        }
        let (tx, rx) = mpsc::channel(1);
        let worker = run(
            self.owner.clone(),
            Arc::downgrade(&self.sessions),
            id,
            rx,
            stream,
        );
        if self.owner.work().spawn(worker).is_ok() {
            sessions.insert(id, tx);
        }
    }
}

impl UotServer for XudpServer {
    fn matches(&self, destination: &Endpoint) -> bool {
        Xudp::is_destination(destination)
    }

    async fn serve(
        &self,
        ctx: &Context,
        source: Option<SocketAddr>,
        mut stream: BoxStream,
        handler: Arc<dyn InboundHandler>,
    ) {
        let serve = async move {
            let codec = XudpCodec {
                role: Role::Server,
                initial: OnceLock::new(),
            };
            let Ok(Some(first)) = codec.read_packet(&mut stream).await else {
                return;
            };
            let Some(id) = codec.initial.get().and_then(|(_, id)| *id) else {
                Routes::new(ctx)
                    .serve(source, stream, handler, codec, Some(first))
                    .await;
                return;
            };
            let (done, finished) = oneshot::channel();
            self.attach(
                id,
                Attachment {
                    source,
                    stream,
                    handler,
                    codec,
                    first,
                    done,
                },
            );
            let _ = finished.await;
        };
        tokio::select! {
            biased;
            _ = self.owner.work().cancelled() => {}
            _ = ctx.cancelled() => {}
            () = serve => {}
        }
    }
}

async fn run(
    owner: Graceful,
    sessions: Weak<Sessions>,
    id: NonZeroU64,
    mut rx: mpsc::Receiver<Attachment>,
    mut current: Attachment,
) {
    let mut routes = Routes::new(owner.work());
    loop {
        let Attachment {
            source,
            stream,
            handler,
            codec,
            first,
            mut done,
        } = current;
        let serve = routes.serve(source, stream, handler, codec, Some(first));
        tokio::select! {
            biased;
            next = next_live(&mut rx) => {
                let Some(next) = next else {return};
                current = next;
                continue;
            }
            _ = done.closed() => {}
            () = serve => {}
        }
        drop(done);
        current = tokio::select! {
            next = next_live(&mut rx) => match next {Some(next) => next, None => return},
            _ = owner.admission().run(tokio::time::sleep(RETENTION)) => {
                // Serialize expiry and drain with attachment so no accepted stream is
                // stranded in a queue belonging to a retired session.
                let Some(sessions) = sessions.upgrade() else {return};
                let mut sessions = sessions.lock();
                if let Some(next) = try_next_live(&mut rx) {
                    next
                } else {
                    sessions.remove(&id);
                    return;
                }
            }
        };
    }
}

fn try_next_live(rx: &mut mpsc::Receiver<Attachment>) -> Option<Attachment> {
    while let Ok(next) = rx.try_recv() {
        if !next.done.is_closed() {
            return Some(next);
        }
    }
    None
}

// A caller can cancel its connection while the handover is queued.
// In that case the active stream must remain attached.
async fn next_live(rx: &mut mpsc::Receiver<Attachment>) -> Option<Attachment> {
    while let Some(next) = rx.recv().await {
        if !next.done.is_closed() {
            return Some(next);
        }
    }
    None
}
