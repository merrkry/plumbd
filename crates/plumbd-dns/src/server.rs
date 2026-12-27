//! Inline DNS responder (RFC 6891 EDNS normalization and OPT-preserving
//! truncation) plus standalone UDP/TCP DNS listener.

use hickory_proto::{
    op::{Edns, Header, Message, MessageType, OpCode, ResponseCode},
    rr::RecordType,
    serialize::binary::{BinDecodable, BinDecoder, BinEncodable, BinEncoder},
};
use plumbd_core::{BoxFuture, Context};
use std::sync::Arc;

pub enum DnsHandlerResult {
    Reply(Message),
    Drop,
}

/// Callback invoked by [`Responder`] to resolve a validated DNS query.
pub trait DnsHandler: Send + Sync + 'static {
    fn handle<'a>(
        &'a self,
        ctx: &'a Context,
        query: Message,
    ) -> BoxFuture<'a, crate::Result<DnsHandlerResult>>;
}

/// Stateless RFC 6891 DNS responder usable inline (e.g. intercepting port 53)
/// or backed by the standalone UDP/TCP DNS server.
pub struct Responder {
    handler: Arc<dyn DnsHandler>,
}

impl Responder {
    pub fn new(handler: Arc<dyn DnsHandler>) -> Self {
        Self { handler }
    }

    /// Process raw DNS wire query bytes and return encoded response bytes, or
    /// `None` if the packet should be silently dropped (e.g. incoming QR=1 response).
    pub async fn respond(&self, ctx: &Context, raw: &[u8], is_tcp: bool) -> Option<Vec<u8>> {
        // Ignore packets shorter than the 12-byte DNS header or responses (QR=1) to avoid loops.
        if raw.len() < 12 || (raw[2] & 0x80) != 0 {
            return None;
        }

        let request = match Message::from_bytes(raw) {
            Ok(msg) => msg,
            Err(_) => {
                let mut dec = BinDecoder::new(raw);
                let header = Header::read(&mut dec).ok()?;
                let mut reply = Message::error_msg(
                    header.metadata.id,
                    header.metadata.op_code,
                    ResponseCode::FormErr,
                );
                reply.metadata.recursion_desired = header.metadata.recursion_desired;
                return encode_message(&reply, if is_tcp { u16::MAX } else { 512 });
            }
        };

        let client_edns = request.edns.as_ref();
        let udp_limit = client_edns.map_or(512, |e| e.max_payload().max(512));
        let max_size = if is_tcp { u16::MAX } else { udp_limit };

        if let Some((code, include_edns)) = validate_request(&request) {
            let reply = error_reply(&request, code, include_edns);
            return encode_message(&reply, max_size);
        }

        let response = match self.handler.handle(ctx, request.clone()).await {
            Ok(DnsHandlerResult::Drop) => return None,
            Ok(DnsHandlerResult::Reply(mut msg)) => {
                msg.metadata.id = request.metadata.id;
                msg.metadata.message_type = MessageType::Response;
                normalize_edns(&mut msg, client_edns);
                msg
            }
            Err(_) => error_reply(&request, ResponseCode::ServFail, client_edns.is_some()),
        };

        encode_message(&response, max_size).or_else(|| {
            let fail = error_reply(&request, ResponseCode::ServFail, client_edns.is_some());
            encode_message(&fail, max_size)
        })
    }
}

fn validate_request(request: &Message) -> Option<(ResponseCode, bool)> {
    let client_edns = request.edns.as_ref();
    if let Some(edns) = client_edns
        && edns.version() != 0
    {
        return Some((ResponseCode::BADVERS, true));
    }
    let has_edns = client_edns.is_some();
    if request.metadata.op_code != OpCode::Query || request.signature.is_some() {
        return Some((ResponseCode::NotImp, has_edns));
    }
    if request.queries.len() != 1 {
        return Some((ResponseCode::FormErr, has_edns));
    }
    if matches!(
        request.queries[0].query_type(),
        RecordType::AXFR | RecordType::IXFR
    ) {
        return Some((ResponseCode::NotImp, has_edns));
    }
    None
}

fn error_reply(request: &Message, code: ResponseCode, include_edns: bool) -> Message {
    let mut reply = Message::error_msg(request.metadata.id, request.metadata.op_code, code);
    reply.metadata.recursion_desired = request.metadata.recursion_desired;
    reply.queries = request.queries.clone();
    if include_edns {
        let mut edns = Edns::new();
        edns.set_version(0);
        edns.set_max_payload(
            request
                .edns
                .as_ref()
                .map_or(512, |e| e.max_payload().max(512)),
        );
        reply.edns = Some(edns);
    }
    reply
}

fn normalize_edns(response: &mut Message, client_edns: Option<&Edns>) {
    let Some(client) = client_edns else {
        response.edns = None;
        return;
    };
    let client_max = client.max_payload().max(512);
    let mut edns = response.edns.clone().unwrap_or_default();
    edns.set_version(0);
    edns.set_max_payload(edns.max_payload().max(512).min(client_max));
    if !client.flags().dnssec_ok {
        edns.flags_mut().dnssec_ok = false;
    }
    response.edns = Some(edns);
}

fn encode_message(message: &Message, max_size: u16) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(512);
    {
        let mut encoder = BinEncoder::new(&mut bytes);
        encoder.set_max_size(max_size);
        message.emit(&mut encoder).ok()?;
    }
    if message.edns.is_some() && bytes.len() >= 12 && (bytes[2] & 0x02) != 0 {
        let arcount = u16::from_be_bytes([bytes[10], bytes[11]]) as usize;
        let expected_ar = message.additionals.len() + 1 + usize::from(message.signature.is_some());
        if arcount < expected_ar {
            let mut minimal = Message::response(message.metadata.id, message.metadata.op_code);
            minimal.metadata.recursion_desired = message.metadata.recursion_desired;
            minimal.metadata.recursion_available = message.metadata.recursion_available;
            minimal.metadata.response_code = message.metadata.response_code;
            minimal.metadata.truncation = true;
            minimal.queries = message.queries.clone();
            minimal.edns = message.edns.clone();
            let mut min_bytes = Vec::with_capacity(128);
            let mut encoder = BinEncoder::new(&mut min_bytes);
            encoder.set_max_size(max_size);
            minimal.emit(&mut encoder).ok()?;
            return Some(min_bytes);
        }
    }
    Some(bytes)
}

pub mod listener {
    use super::*;
    use crate::{DnsError, Result, transport::write_dns_frame};
    use plumbd_core::{CoreError, Graceful, is_transient_udp_recv_error};
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        sync::Semaphore,
    };

    const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
    const MAX_UDP_CONCURRENCY: usize = 1024;
    const MAX_TCP_CONCURRENCY: usize = 512;
    const MAX_TCP_PIPELINED_QUERIES: usize = 64;

    /// Serve DNS over a listener socket or an intercepted TCP stream.
    pub async fn serve_tcp(
        parent: &Context,
        admission: &Context,
        stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
        responder: Arc<Responder>,
        counters: Option<Arc<plumbd_core::TrafficCounters>>,
    ) {
        let (task_ctx, conn_cancel) = parent.scoped_child();
        let (mut reader, writer) = tokio::io::split(stream);
        let writer = Arc::new(tokio::sync::Mutex::new(writer));
        let query_permits = Arc::new(Semaphore::new(MAX_TCP_PIPELINED_QUERIES));
        let (queries_ctx, _queries_cancel) = task_ctx.child();
        let mut len_buf = [0u8; 2];

        loop {
            let read_len = tokio::select! {
                biased;
                _ = admission.cancelled() => break,
                _ = task_ctx.cancelled() => break,
                res = tokio::time::timeout(TCP_IDLE_TIMEOUT, reader.read_exact(&mut len_buf)) => res,
            };
            let Ok(Ok(_)) = read_len else {
                break;
            };
            let len = usize::from(u16::from_be_bytes(len_buf));
            if len == 0 {
                break;
            }
            let mut query = vec![0u8; len];
            let read_body = tokio::select! {
                biased;
                _ = task_ctx.cancelled() => break,
                _ = admission.cancelled() => break,
                res = tokio::time::timeout(TCP_IDLE_TIMEOUT, reader.read_exact(&mut query)) => res,
            };
            let Ok(Ok(_)) = read_body else {
                break;
            };

            if let Some(counters) = &counters {
                counters.add_tx_bytes(len as u64 + 2);
            }
            // A complete frame has been accepted even if all handlers are busy.
            // Drain stops the next read. Abort still interrupts this wait.
            let Ok(Ok(q_permit)) = task_ctx.run(query_permits.clone().acquire_owned()).await else {
                break;
            };

            let responder = responder.clone();
            let writer = writer.clone();
            let (q_ctx, guard) = queries_ctx.scoped_child();
            let fail_cancel = conn_cancel.handle().clone();
            let counters = counters.clone();
            let _ = queries_ctx.spawn(async move {
                let _q_permit = q_permit;
                let _guard = guard;
                if let Some(reply) = responder.respond(&q_ctx, &query, true).await {
                    let Ok(reply_len) = u16::try_from(reply.len()) else {
                        fail_cancel.cancel();
                        return;
                    };
                    let mut w = writer.lock().await;
                    if write_dns_frame(&mut *w, &reply).await.is_err() {
                        fail_cancel.cancel();
                    } else if let Some(counters) = counters {
                        counters.add_rx_bytes(u64::from(reply_len) + 2);
                    }
                }
            });
        }

        // Wait for already-admitted pipelined queries to finish before closing.
        let _ = task_ctx.run(queries_ctx.wait()).await;
        let _ = task_ctx
            .run(async { writer.lock().await.shutdown().await })
            .await;
    }

    pub struct Server {
        responder: Arc<Responder>,
        permits: Semaphore,
    }

    impl Server {
        pub fn new(responder: Arc<Responder>) -> Self {
            Self {
                responder,
                permits: Semaphore::new(MAX_TCP_CONCURRENCY),
            }
        }

        pub async fn serve(
            &self,
            ctx: &Context,
            admission: &Context,
            stream: plumbd_core::BoxStream,
        ) {
            let Ok(_permit) = self.permits.try_acquire() else {
                return;
            };
            serve_tcp(ctx, admission, stream, self.responder.clone(), None).await;
        }
    }

    /// Each datagram selects a responder before its query task is scheduled.
    pub fn serve_udp(
        sock: Arc<dyn plumbd_core::server::DatagramSocket>,
        graceful: &Graceful,
        select: impl Fn() -> Arc<Server> + Send + 'static,
    ) -> Result<()> {
        let admission = graceful.admission().clone();
        let work = graceful.work();
        let work_c = work.clone();
        let permits = Arc::new(Semaphore::new(MAX_UDP_CONCURRENCY));
        work.spawn_cooperative(async move {
            let mut buf = vec![0u8; usize::from(u16::MAX)];
            loop {
                let recv = tokio::select! {
                    biased;
                    _ = admission.cancelled() => break,
                    res = sock.recv_from(&mut buf) => res,
                };
                let (n, peer) = match recv {
                    Ok(pair) => pair,
                    Err(err) if is_transient_udp_recv_error(&err) => continue,
                    Err(_) => break,
                };
                if peer.port() == 0 {
                    continue;
                }
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    continue;
                };
                let packet = buf[..n].to_vec();
                let sock = sock.clone();
                let responder = select().responder.clone();
                let (q_ctx, guard) = work_c.scoped_child();
                let task_ctx = q_ctx.clone();
                let _ = q_ctx.spawn(async move {
                    let _permit = permit;
                    let _guard = guard;
                    if let Some(reply) = responder.respond(&task_ctx, &packet, false).await {
                        let _ = sock.send_to(&reply, peer).await;
                    }
                });
            }
        })
        .map_err(|_| DnsError::Core(CoreError::Closed))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DnsClient, DnsConfig, DnsUpstream};
    use bytes::Bytes;
    use hickory_proto::rr::{
        Name, RData, Record,
        rdata::{A, AAAA, TXT},
    };
    use http_body_util::{BodyExt, Full};
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use plumbd_core::ConnectionPool;
    use plumbd_core::{
        AnyDialer, BoxStream, ConnMeta, CoreError, Endpoint, Graceful, Resolver, TcpConn,
        TcpDialer, UdpConn, UdpDialer, UdpFlow, queue,
    };
    use plumbd_proto::{happy_eyeballs::order_addresses, tls};
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream, UdpSocket},
    };

    async fn resolve_ips(
        client: &DnsClient,
        ctx: &Context,
        host: &str,
    ) -> plumbd_core::Result<Vec<IpAddr>> {
        let ips = client
            .resolver()
            .resolve(ctx, host)
            .collect_ips(ctx)
            .await?;
        Ok(order_addresses(ips))
    }

    async fn listen(graceful: &Graceful, responder: Arc<Responder>, udp: bool) -> SocketAddr {
        let mut tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server = Arc::new(listener::Server::new(responder));
        if udp {
            // An ephemeral TCP port can already be in use on UDP.
            let mut retries = 7;
            let sock = loop {
                match UdpSocket::bind(tcp.local_addr().unwrap()).await {
                    Ok(sock) => break sock,
                    Err(err) if err.kind() == std::io::ErrorKind::AddrInUse && retries > 0 => {
                        retries -= 1;
                        tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    }
                    Err(err) => panic!("bind UDP on the DNS server port: {err}"),
                }
            };
            let server = server.clone();
            listener::serve_udp(Arc::new(sock), graceful, move || server.clone()).unwrap();
        }
        let addr = tcp.local_addr().unwrap();
        plumbd_core::server::accept_tcp(tcp, graceful, move |ctx, admission, input| {
            let server = server.clone();
            async move { server.serve(&ctx, &admission, input.stream).await }
        })
        .unwrap();
        addr
    }

    struct DirectCarrier;
    impl TcpDialer<SocketAddr> for DirectCarrier {
        fn dial_tcp<'a>(
            &'a self,
            _ctx: &'a Context,
            &addr: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
            Box::pin(async move {
                Ok(TcpConn::established(
                    Box::pin(TcpStream::connect(addr).await?) as BoxStream,
                    ConnMeta {
                        remote_addr: Some(addr),
                        ..ConnMeta::default()
                    },
                ))
            })
        }
    }

    impl UdpDialer<SocketAddr> for DirectCarrier {
        fn dial_udp<'a>(
            &'a self,
            ctx: &'a Context,
            &addr: &'a SocketAddr,
        ) -> BoxFuture<'a, plumbd_core::Result<UdpConn>> {
            Box::pin(async move {
                let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
                sock.connect(addr).await?;
                let flow = ctx.operation()?;
                let flow_ctx = flow.ctx();
                let (app, internal) = UdpFlow::pair(queue::INITIAL_BYTES);
                let (to_app, mut from_app) = internal.split();
                let guard = flow.cancel_handle().cancel_on_drop();
                flow_ctx
                    .spawn(async move {
                        let _guard = guard;
                        let mut buf = vec![0u8; 65536];
                        let s1 = sock.clone();
                        let up = async move {
                            while let Some(pkt) = from_app.recv().await {
                                if s1.send(&pkt).await.is_err() {
                                    break;
                                }
                            }
                        };
                        let down = async move {
                            while let Ok(n) = sock.recv(&mut buf).await {
                                if to_app
                                    .send(Bytes::copy_from_slice(&buf[..n]))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        };
                        tokio::select! { () = up => {} () = down => {} }
                    })
                    .map_err(CoreError::Cancelled)?;
                Ok(UdpConn::established(
                    app.with_lease(flow.into_lease()),
                    ConnMeta {
                        remote_addr: Some(addr),
                        ..ConnMeta::default()
                    },
                ))
            })
        }
    }

    impl AnyDialer for DirectCarrier {
        fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
            Some(self)
        }

        fn as_ip_udp(&self) -> Option<&dyn UdpDialer<SocketAddr>> {
            Some(self)
        }
    }

    fn direct_carrier_set() -> Arc<dyn AnyDialer> {
        Arc::new(DirectCarrier)
    }

    struct StaticHandler {
        truncate_udp_txt: bool,
    }

    impl DnsHandler for StaticHandler {
        fn handle<'a>(
            &'a self,
            _ctx: &'a Context,
            query: Message,
        ) -> BoxFuture<'a, crate::Result<DnsHandlerResult>> {
            let truncate = self.truncate_udp_txt;
            Box::pin(async move {
                let q = &query.queries[0];
                let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
                reply.metadata.recursion_desired = query.metadata.recursion_desired;
                reply.metadata.recursion_available = true;
                reply.add_query(q.clone());
                if q.name().to_ascii() == "nxdomain.example." {
                    reply.metadata.response_code = ResponseCode::NXDomain;
                    return Ok(DnsHandlerResult::Reply(reply));
                }
                match q.query_type() {
                    RecordType::A => {
                        reply.add_answer(Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::A(A(Ipv4Addr::new(198, 51, 100, 7))),
                        ));
                    }
                    RecordType::AAAA => {
                        reply.add_answer(Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::AAAA(AAAA("2001:db8::7".parse::<Ipv6Addr>().unwrap())),
                        ));
                    }
                    RecordType::TXT if truncate => {
                        for i in 0..30 {
                            reply.add_answer(Record::from_rdata(
                                q.name().clone(),
                                60,
                                RData::TXT(
                                    TXT::try_new(
                                        [format!("record-{i:02}-{}", "x".repeat(40)).into_bytes()]
                                            .into_iter(),
                                    )
                                    .unwrap(),
                                ),
                            ));
                        }
                    }
                    _ => {}
                }
                Ok(DnsHandlerResult::Reply(reply))
            })
        }
    }

    fn test_cert_pair() -> (Vec<u8>, Vec<u8>) {
        let cert = rcgen::generate_simple_self_signed(vec!["dns.test".into()]).unwrap();
        (
            cert.cert.pem().into_bytes(),
            cert.signing_key.serialize_pem().into_bytes(),
        )
    }

    #[tokio::test]
    async fn tcp_drain_answers_every_frame_read_before_the_pipeline_filled() {
        let root = Context::root().0;
        let graceful = Graceful::new(&root);
        let counters = plumbd_core::TrafficCounters::new();
        let responder = Arc::new(Responder::new(Arc::new(StaticHandler {
            truncate_udp_txt: false,
        })));
        let (mut client, stream) = tokio::io::duplex(128 * 1024);
        let mut query = Message::new(0, MessageType::Query, OpCode::Query);
        query.add_query(hickory_proto::op::Query::query(
            Name::from_ascii("drain.test.").unwrap(),
            RecordType::A,
        ));
        let mut wire = query.to_bytes().unwrap();
        for id in 1u16..=256 {
            wire[..2].copy_from_slice(&id.to_be_bytes());
            crate::transport::write_dns_frame(&mut client, &wire)
                .await
                .unwrap();
        }

        // Fill the pipeline in one poll, before any handler can return a permit.
        let mut server = Box::pin(tokio::task::unconstrained(listener::serve_tcp(
            graceful.work(),
            graceful.admission(),
            stream,
            responder,
            Some(counters.clone()),
        )));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(server.as_mut().poll(&mut cx).is_pending());
        let accepted = counters.snapshot().tx_bytes / (wire.len() as u64 + 2);
        assert!(accepted > 0 && accepted < 256);
        graceful.begin_drain();
        server.await;

        let mut replies = Vec::new();
        client.read_to_end(&mut replies).await.unwrap();
        let mut rest = replies.as_slice();
        let mut ids = Vec::new();
        while !rest.is_empty() {
            let len = rest.read_u16().await.unwrap();
            let (body, next) = rest.split_at(usize::from(len));
            ids.push(Message::from_bytes(body).unwrap().metadata.id);
            rest = next;
        }
        ids.sort_unstable();
        assert_eq!(
            ids,
            (1..=u16::try_from(accepted).unwrap()).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn cached_wire_labels_cannot_bypass_hostname_validation() {
        let (root, _cancel) = Context::root();
        let graceful = Graceful::new(&root);
        let responder = Arc::new(Responder::new(Arc::new(StaticHandler {
            truncate_udp_txt: false,
        })));
        let addr = listen(&graceful, responder, true).await;
        let client = DnsClient::new(
            DnsConfig::new(DnsUpstream::Udp {
                server: Endpoint::Ip(addr),
            }),
            direct_carrier_set(),
            root.clone(),
            Default::default(),
        )
        .unwrap();

        for label in ["a_b", "-bad", "xn--a"] {
            let host = format!("{label}.example.");
            let name = Name::from_labels([label.as_bytes(), b"example"]).unwrap();
            for rtype in [RecordType::A, RecordType::AAAA] {
                let mut request = Message::new(1, MessageType::Query, OpCode::Query);
                request.metadata.recursion_desired = true;
                request.add_query(hickory_proto::op::Query::query(name.clone(), rtype));
                client
                    .exchange_message(&root, request.clone())
                    .await
                    .unwrap();
                assert!(client.cache().get(&request).is_some());
            }
            let err = resolve_ips(&client, &root, &host).await.unwrap_err();
            assert!(err.to_string().contains("invalid domain"), "{host}: {err}");
        }
        graceful.drain(Some(Duration::from_secs(2))).await;
    }

    #[tokio::test]
    async fn udp_with_tc_tcp_fallback_and_muxed_tcp_and_resolve_ips() {
        let (root, _cancel) = Context::root();
        let graceful = Graceful::new(&root);
        let responder = Arc::new(Responder::new(Arc::new(StaticHandler {
            truncate_udp_txt: true,
        })));
        let addr = listen(&graceful, responder, true).await;

        let client = DnsClient::new(
            DnsConfig::new(DnsUpstream::Udp {
                server: Endpoint::Ip(addr),
            }),
            direct_carrier_set(),
            root.clone(),
            Default::default(),
        )
        .unwrap();

        // 1. Concurrent AAAA + A resolution ordered IPv6-first.
        let ips = resolve_ips(&client, &root, "app.example").await.unwrap();
        assert_eq!(
            ips,
            vec![
                IpAddr::V6("2001:db8::7".parse().unwrap()),
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            ]
        );

        // A warm lookup still yields one batch per address family.
        let mut warm = client.resolver().resolve(&root, "APP.example.");
        let batches = [warm.next().await, warm.next().await];
        for ip in ips {
            assert!(batches.contains(&Some(plumbd_core::ResolveEvent::Addresses(vec![ip]))));
        }
        assert_eq!(warm.next().await, None);

        assert_eq!(
            client.counters().snapshot(),
            crate::DnsMetrics {
                queries: 4,
                cache_hits: 2,
                upstream_attempts: 2,
                ..Default::default()
            }
        );

        // 1b. Non-NoError rcodes surface as errors on `Resolver::resolve`.
        let nx_err = client
            .resolver()
            .resolve(&root, "nxdomain.example")
            .collect_ips(&root)
            .await
            .unwrap_err()
            .to_string();
        assert!(
            nx_err.contains(&ResponseCode::NXDomain.to_string()),
            "unexpected NXDomain error: {nx_err}"
        );

        // 2. Large TXT response truncates over UDP (TC=1) and automatically falls back to TCP.
        let mut txt_query = Message::new(42, MessageType::Query, OpCode::Query);
        txt_query.metadata.recursion_desired = true;
        txt_query.add_query(hickory_proto::op::Query::query(
            Name::from_ascii("big.example.").unwrap(),
            RecordType::TXT,
        ));
        let before = client.counters().snapshot();
        let txt_resp = client.exchange_message(&root, txt_query).await.unwrap();
        let after = client.counters().snapshot();
        assert_eq!(after.queries - before.queries, 1);
        assert_eq!(after.upstream_attempts - before.upstream_attempts, 2);
        assert!(!txt_resp.metadata.truncation);
        assert_eq!(txt_resp.answers.len(), 30);

        // 3. Concurrent queries over multiplexed TCP share one connection cleanly.
        let tcp_client = Arc::new(
            DnsClient::new(
                DnsConfig::new(DnsUpstream::Tcp {
                    server: Endpoint::Ip(addr),
                }),
                direct_carrier_set(),
                root.clone(),
                Default::default(),
            )
            .unwrap(),
        );
        let mut tasks = Vec::new();
        for i in 0..8 {
            let c = tcp_client.clone();
            let ctx = root.clone();
            tasks.push(tokio::spawn(async move {
                resolve_ips(&c, &ctx, &format!("h{i}.example"))
                    .await
                    .unwrap()
            }));
        }
        for t in tasks {
            assert_eq!(t.await.unwrap().len(), 2);
        }

        // 4. UDP-only carrier receiving TC=1 preserves TC on wire exchange but rejects
        // truncated answers in hostname resolution (`resolve_ips` and `Resolver::resolve`).
        struct UdpOnlyDirect;
        impl plumbd_core::UdpDialer<SocketAddr> for UdpOnlyDirect {
            fn dial_udp<'a>(
                &'a self,
                ctx: &'a Context,
                addr: &'a SocketAddr,
            ) -> BoxFuture<'a, plumbd_core::Result<plumbd_core::UdpConn>> {
                DirectCarrier.dial_udp(ctx, addr)
            }
        }
        impl AnyDialer for UdpOnlyDirect {
            fn as_ip_udp(&self) -> Option<&dyn plumbd_core::UdpDialer<SocketAddr>> {
                Some(self)
            }
        }

        let tc_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tc_addr = tc_sock.local_addr().unwrap();
        let tc_server = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((n, peer)) = tc_sock.recv_from(&mut buf).await {
                if let Ok(req) = Message::from_bytes(&buf[..n]) {
                    let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
                    resp.metadata.truncation = true;
                    resp.metadata.response_code = ResponseCode::NoError;
                    if let Some(q) = req.queries.first() {
                        resp.add_query(q.clone());
                        if q.query_type() == RecordType::A {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                60,
                                RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(192, 0, 2, 1))),
                            ));
                        }
                    }
                    if let Ok(wire) = resp.to_bytes() {
                        let _ = tc_sock.send_to(&wire, peer).await;
                    }
                }
            }
        });
        let udp_only_client = DnsClient::new(
            DnsConfig::new(DnsUpstream::Udp {
                server: Endpoint::Ip(tc_addr),
            }),
            Arc::new(UdpOnlyDirect),
            root.clone(),
            Default::default(),
        )
        .unwrap();
        let mut tc_q = Message::new(99, MessageType::Query, OpCode::Query);
        tc_q.metadata.recursion_desired = true;
        tc_q.add_query(hickory_proto::op::Query::query(
            Name::from_ascii("trunc.example.").unwrap(),
            RecordType::A,
        ));
        let wire_resp = udp_only_client.exchange_message(&root, tc_q).await.unwrap();
        assert!(wire_resp.metadata.truncation);
        let mut stream = udp_only_client.resolver().resolve(&root, "trunc.example");
        let mut saw_error = false;
        while let Some(ev) = stream.next().await {
            match ev {
                plumbd_core::ResolveEvent::Addresses(ips) => {
                    panic!("truncated DNS response must not yield addresses: {ips:?}");
                }
                plumbd_core::ResolveEvent::Error(_) => saw_error = true,
            }
        }
        assert!(saw_error);
        tc_server.abort();

        graceful.drain(Some(Duration::from_secs(2))).await;
    }

    #[tokio::test]
    async fn dot_doh_and_doq_transports_resolve_end_to_end() {
        let (root, _cancel) = Context::root();
        let (cert_pem, key_pem) = test_cert_pair();
        let responder = Arc::new(Responder::new(Arc::new(StaticHandler {
            truncate_udp_txt: false,
        })));

        // --- 1. DoT server ---
        let dot_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dot_addr = dot_listener.local_addr().unwrap();
        let dot_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
            tls::server_config(&cert_pem, &key_pem, vec![b"dot".to_vec()]).unwrap(),
        ));
        let dot_resp = responder.clone();
        let dot_ctx = root.clone();
        let dot_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = dot_listener.accept().await {
                let acceptor = dot_acceptor.clone();
                let resp = dot_resp.clone();
                let ctx = dot_ctx.clone();
                tokio::spawn(async move {
                    let Ok(mut tls_s) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut len_buf = [0u8; 2];
                    while tls_s.read_exact(&mut len_buf).await.is_ok() {
                        let len = usize::from(u16::from_be_bytes(len_buf));
                        let mut q = vec![0u8; len];
                        if tls_s.read_exact(&mut q).await.is_err() {
                            break;
                        }
                        if let Some(ans) = resp.respond(&ctx, &q, true).await {
                            let l = (ans.len() as u16).to_be_bytes();
                            let _ = tls_s.write_all(&l).await;
                            let _ = tls_s.write_all(&ans).await;
                            let _ = tls_s.flush().await;
                        }
                    }
                });
            }
        });

        let dot_client = DnsClient::new(
            DnsConfig::new(DnsUpstream::Dot {
                server: Endpoint::Ip(dot_addr),
                server_name: Some("dns.test".into()),
                ca_pem: Some(cert_pem.clone()),
            }),
            direct_carrier_set(),
            root.clone(),
            Default::default(),
        )
        .unwrap();
        let dot_ips = resolve_ips(&dot_client, &root, "dot.example")
            .await
            .unwrap();
        assert_eq!(dot_ips.len(), 2);
        dot_task.abort();

        // --- 2. DoH server (HTTP/1.1 over TLS) ---
        let doh_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let doh_addr = doh_listener.local_addr().unwrap();
        let doh_acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
            tls::server_config(&cert_pem, &key_pem, vec![b"http/1.1".to_vec()]).unwrap(),
        ));
        let doh_resp = responder.clone();
        let doh_ctx = root.clone();
        let doh_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = doh_listener.accept().await {
                let acceptor = doh_acceptor.clone();
                let resp = doh_resp.clone();
                let ctx = doh_ctx.clone();
                tokio::spawn(async move {
                    let Ok(tls_s) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let io = TokioIo::new(tls_s);
                    let service = hyper::service::service_fn(
                        move |req: http::Request<hyper::body::Incoming>| {
                            let resp = resp.clone();
                            let ctx = ctx.clone();
                            async move {
                                assert_eq!(req.uri().path(), "/dns-query");
                                let bytes = req.into_body().collect().await.unwrap().to_bytes();
                                let ans = resp.respond(&ctx, &bytes, true).await.unwrap();
                                Ok::<_, std::convert::Infallible>(
                                    http::Response::builder()
                                        .status(http::StatusCode::OK)
                                        .header(
                                            http::header::CONTENT_TYPE,
                                            "application/dns-message",
                                        )
                                        .body(Full::new(Bytes::from(ans)))
                                        .unwrap(),
                                )
                            }
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, service)
                        .await;
                });
            }
        });

        let doh_client = DnsClient::new(
            DnsConfig::new(DnsUpstream::Doh {
                server: Endpoint::Ip(doh_addr),
                server_name: Some("dns.test".into()),
                path: "/dns-query".into(),
                ca_pem: Some(cert_pem.clone()),
            }),
            direct_carrier_set(),
            root.clone(),
            Default::default(),
        )
        .unwrap();
        let doh_ips = resolve_ips(&doh_client, &root, "doh.example")
            .await
            .unwrap();
        assert_eq!(doh_ips.len(), 2);
        doh_task.abort();

        // --- 3. DoQ server (QUIC ALPN "doq") ---
        let server_tls = tls::server_config(&cert_pem, &key_pem, vec![b"doq".to_vec()]).unwrap();
        let server_quic = quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server_tls)).unwrap(),
        ));
        let doq_endpoint =
            quinn::Endpoint::server(server_quic, "127.0.0.1:0".parse::<SocketAddr>().unwrap())
                .unwrap();
        let doq_addr = doq_endpoint.local_addr().unwrap();
        let doq_resp = responder.clone();
        let doq_ctx = root.clone();
        let doq_accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let doq_accepts_srv = doq_accepts.clone();
        let doq_task = tokio::spawn(async move {
            while let Some(incoming) = doq_endpoint.accept().await {
                doq_accepts_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let resp = doq_resp.clone();
                let ctx = doq_ctx.clone();
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                        let resp = resp.clone();
                        let ctx = ctx.clone();
                        tokio::spawn(async move {
                            let mut len_buf = [0u8; 2];
                            if recv.read_exact(&mut len_buf).await.is_err() {
                                return;
                            }
                            let len = usize::from(u16::from_be_bytes(len_buf));
                            let mut q = vec![0u8; len];
                            if recv.read_exact(&mut q).await.is_err() {
                                return;
                            }
                            assert_eq!(&q[0..2], &[0, 0], "RFC 9250 requires DoQ query ID == 0");
                            if let Some(ans) = resp.respond(&ctx, &q, true).await {
                                let l = (ans.len() as u16).to_be_bytes();
                                let _ = send.write_all(&l).await;
                                let _ = send.write_all(&ans).await;
                                let _ = send.finish();
                            }
                        });
                    }
                });
            }
        });

        let doq_client = DnsClient::new(
            DnsConfig::new(DnsUpstream::Doq {
                server: Endpoint::Ip(doq_addr),
                server_name: Some("dns.test".into()),
                ca_pem: Some(cert_pem),
            }),
            direct_carrier_set(),
            root.clone(),
            Default::default(),
        )
        .unwrap();
        let doq_ips = resolve_ips(&doq_client, &root, "doq.example")
            .await
            .unwrap();
        assert_eq!(doq_ips.len(), 2);

        // A cancelled caller must NOT evict the healthy pooled DoQ connection.
        let (cancelled_ctx, cancel_handle) = root.child();
        cancel_handle.cancel();
        assert!(
            resolve_ips(&doq_client, &cancelled_ctx, "cancelled.example")
                .await
                .is_err()
        );
        let doq_ips2 = resolve_ips(&doq_client, &root, "doq2.example")
            .await
            .unwrap();
        assert_eq!(doq_ips2.len(), 2);
        assert_eq!(
            doq_accepts.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "cancelled caller must not force a new DoQ handshake"
        );
        doq_task.abort();
    }

    #[tokio::test]
    async fn doh_http2_sets_https_authority_and_reuses_single_connection() {
        use http_body_util::{BodyExt, Full};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio_rustls::TlsAcceptor;

        let (root, root_cancel) = Context::root();
        let graceful = Graceful::new(&root);
        let responder = Arc::new(Responder::new(Arc::new(StaticHandler {
            truncate_udp_txt: false,
        })));
        let (cert_pem, key_pem) = test_cert_pair();

        let h2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let h2_addr = h2_listener.local_addr().unwrap();
        let expected_authority = format!("dns.test:{}", h2_addr.port());
        let h2_tls = tls::server_config(&cert_pem, &key_pem, vec![b"h2".to_vec()]).unwrap();
        let h2_acceptor = TlsAcceptor::from(Arc::new(h2_tls));
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_srv = accepts.clone();
        let h2_resp = responder.clone();
        let h2_ctx = root.clone();
        let exp_auth_srv = expected_authority.clone();
        let h2_task = tokio::spawn(async move {
            while let Ok((tcp, _)) = h2_listener.accept().await {
                accepts_srv.fetch_add(1, Ordering::SeqCst);
                let acceptor = h2_acceptor.clone();
                let resp = h2_resp.clone();
                let ctx = h2_ctx.clone();
                let exp_auth = exp_auth_srv.clone();
                tokio::spawn(async move {
                    let Ok(tls_stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let service = hyper::service::service_fn(
                        move |req: http::Request<hyper::body::Incoming>| {
                            let resp = resp.clone();
                            let ctx = ctx.clone();
                            let exp_auth = exp_auth.clone();
                            async move {
                                assert_eq!(req.version(), http::Version::HTTP_2);
                                assert_eq!(req.uri().scheme_str(), Some("https"));
                                assert_eq!(
                                    req.uri().authority().map(|a| a.as_str()),
                                    Some(exp_auth.as_str())
                                );
                                assert_eq!(req.uri().path(), "/dns-query");
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                let ans = resp.respond(&ctx, &body, true).await.unwrap();
                                Ok::<_, std::convert::Infallible>(
                                    http::Response::builder()
                                        .status(200)
                                        .header("content-type", "application/dns-message")
                                        .header("age", "25")
                                        .body(Full::new(Bytes::from(ans)))
                                        .unwrap(),
                                )
                            }
                        },
                    );
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(tls_stream), service)
                        .await;
                });
            }
        });

        let doh_client = DnsClient::new(
            DnsConfig::new(DnsUpstream::Doh {
                server: Endpoint::Ip(h2_addr),
                server_name: Some("dns.test".into()),
                path: "/dns-query".into(),
                ca_pem: Some(cert_pem),
            }),
            direct_carrier_set(),
            graceful.work().clone(),
            Default::default(),
        )
        .unwrap();

        let ips = resolve_ips(&doh_client, &root, "h2.example").await.unwrap();
        assert_eq!(ips.len(), 2);

        // Verify RFC 8484 section 5.1 HTTP Age subtraction (60s - 25s = 35s).
        let mut q = Message::new(0x1122, MessageType::Query, OpCode::Query);
        q.metadata.recursion_desired = true;
        let mut qname = Name::from_utf8("h2-age.example").unwrap();
        qname.set_fqdn(true);
        q.add_query(hickory_proto::op::Query::query(qname, RecordType::A));
        let aged_resp = doh_client.exchange_message(&root, q).await.unwrap();
        assert_eq!(aged_resp.answers[0].ttl, 35);

        let ips2 = resolve_ips(&doh_client, &root, "h2-second.example")
            .await
            .unwrap();
        assert_eq!(ips2.len(), 2);
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "all concurrent and subsequent DoH/h2 queries must reuse a single TLS+h2 connection"
        );

        doh_client.begin_drain();
        assert_eq!(
            graceful.drain(Some(Duration::from_secs(2))).await,
            plumbd_core::ShutdownOutcome::Drained
        );
        root_cancel.cancel();
        h2_task.abort();
    }

    #[tokio::test]
    async fn tcp_pool_shared_dial_survives_first_caller_cancellation_and_pipelining_is_concurrent()
    {
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::sync::Notify;

        // 1. Shared dial survival: first caller is cancelled mid-dial, second caller succeeds.
        struct GatedCarrier {
            started: Arc<Notify>,
            release: Arc<Notify>,
        }
        impl TcpDialer<SocketAddr> for GatedCarrier {
            fn dial_tcp<'a>(
                &'a self,
                ctx: &'a Context,
                &addr: &'a SocketAddr,
            ) -> BoxFuture<'a, plumbd_core::Result<TcpConn>> {
                let started = self.started.clone();
                let release = self.release.clone();
                let ctx = ctx.clone();
                Box::pin(async move {
                    Ok(TcpConn::lazy(
                        ConnMeta {
                            remote_addr: Some(addr),
                            ..ConnMeta::default()
                        },
                        move |dial_ctx, _conn_ctx| {
                            Box::pin(async move {
                                started.notify_one();
                                dial_ctx
                                    .run(release.notified())
                                    .await
                                    .map_err(CoreError::Cancelled)?;
                                let s = tokio::net::TcpStream::connect(addr).await?;
                                Ok((
                                    Box::pin(plumbd_core::ScopedIo::new(&ctx, s)?) as BoxStream,
                                    Some(addr),
                                ))
                            })
                        },
                    ))
                })
            }
        }
        impl AnyDialer for GatedCarrier {
            fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
                Some(self)
            }
        }

        // 2. Also test TCP listener concurrency (RFC 7766 §6.2.1.1): block `slow.example.`
        //    while `fast.example.` overtakes it on the SAME TCP connection.
        struct SlowFastHandler {
            slow_entered: Arc<Notify>,
            slow_release: Arc<Notify>,
            fast_answered: Arc<AtomicBool>,
        }
        impl DnsHandler for SlowFastHandler {
            fn handle<'a>(
                &'a self,
                ctx: &'a Context,
                query: Message,
            ) -> BoxFuture<'a, crate::Result<DnsHandlerResult>> {
                let slow_entered = self.slow_entered.clone();
                let slow_release = self.slow_release.clone();
                let fast_answered = self.fast_answered.clone();
                Box::pin(async move {
                    let q = &query.queries[0];
                    if q.name().to_utf8().starts_with("drop.") {
                        return Ok(DnsHandlerResult::Drop);
                    }
                    if q.name().to_utf8().starts_with("slow.") {
                        slow_entered.notify_one();
                        let _ = ctx.run(slow_release.notified()).await;
                    } else if q.name().to_utf8().starts_with("fast.") {
                        fast_answered.store(true, Ordering::SeqCst);
                    }
                    let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
                    reply.metadata.recursion_desired = query.metadata.recursion_desired;
                    reply.metadata.recursion_available = true;
                    reply.add_query(q.clone());
                    if q.query_type() == RecordType::A {
                        reply.add_answer(Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::A(A(Ipv4Addr::new(198, 51, 100, 9))),
                        ));
                    }
                    Ok(DnsHandlerResult::Reply(reply))
                })
            }
        }

        let (root, root_cancel) = Context::root();
        let srv_graceful = Graceful::new(&root);
        let slow_entered = Arc::new(Notify::new());
        let slow_release = Arc::new(Notify::new());
        let fast_answered = Arc::new(AtomicBool::new(false));
        let responder = Arc::new(Responder::new(Arc::new(SlowFastHandler {
            slow_entered: slow_entered.clone(),
            slow_release: slow_release.clone(),
            fast_answered: fast_answered.clone(),
        })));
        let addr = listen(&srv_graceful, responder, false).await;

        let dial_started = Arc::new(Notify::new());
        let dial_release = Arc::new(Notify::new());
        let client_graceful = Graceful::new(&root);
        let mut cfg = DnsConfig::new(DnsUpstream::Tcp {
            server: Endpoint::Ip(addr),
        });
        cfg.timeout = Duration::from_millis(300);
        let client = Arc::new(
            DnsClient::new(
                cfg,
                Arc::new(GatedCarrier {
                    started: dial_started.clone(),
                    release: dial_release.clone(),
                }),
                client_graceful.work().clone(),
                Default::default(),
            )
            .unwrap(),
        );

        let (ctx_a, cancel_a) = root.child();
        let c1 = client.clone();
        let task_a = tokio::spawn(async move { resolve_ips(&c1, &ctx_a, "first.example").await });
        dial_started.notified().await;

        let c2 = client.clone();
        let root_b = root.clone();
        let task_b = tokio::spawn(async move { resolve_ips(&c2, &root_b, "second.example").await });
        tokio::task::yield_now().await;

        // Cancel caller A before the dial completes; caller B must still succeed.
        cancel_a.cancel();
        assert!(task_a.await.unwrap().is_err());
        dial_release.notify_one();
        let ips_b = task_b.await.unwrap().unwrap();
        assert_eq!(ips_b, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))]);

        // Now send a slow query and a pipelined fast query on the SAME pooled TCP connection.
        let c_slow = client.clone();
        let root_s = root.clone();
        let slow_task =
            tokio::spawn(async move { resolve_ips(&c_slow, &root_s, "slow.example").await });
        slow_entered.notified().await;

        let fast_ips = resolve_ips(&client, &root, "fast.example").await.unwrap();
        assert_eq!(fast_ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))]);
        assert!(fast_answered.load(Ordering::SeqCst));

        slow_release.notify_waiters();
        let slow_ips = slow_task.await.unwrap().unwrap();
        assert_eq!(slow_ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))]);

        // An upstream-dropped query times out and leaves an orphaned entry in
        // `inflight`, which must NOT stall `begin_drain()` / graceful drain.
        let mut drop_q = Message::new(0x55aa, MessageType::Query, OpCode::Query);
        drop_q.metadata.recursion_desired = true;
        drop_q.add_query(hickory_proto::op::Query::query(
            Name::from_ascii("drop.example.").unwrap(),
            RecordType::A,
        ));
        assert!(matches!(
            client.exchange_message(&root, drop_q).await,
            Err(crate::DnsError::Timeout)
        ));

        client.begin_drain();
        assert_eq!(
            client_graceful.drain(Some(Duration::from_secs(2))).await,
            plumbd_core::ShutdownOutcome::Drained
        );
        root_cancel.cancel();
        srv_graceful.abort().await;
    }
}
