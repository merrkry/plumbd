//! Inline DNS responder (RFC 6891 EDNS normalization and OPT-preserving
//! truncation) plus standalone UDP/TCP DNS listener (always built).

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

        if let Some(edns) = client_edns
            && edns.version() != 0
        {
            let reply = error_reply(&request, ResponseCode::BADVERS, true);
            return encode_message(&reply, max_size);
        }
        if request.metadata.op_code != OpCode::Query || request.signature.is_some() {
            let reply = error_reply(&request, ResponseCode::NotImp, client_edns.is_some());
            return encode_message(&reply, max_size);
        }
        if request.queries.len() != 1 {
            let reply = error_reply(&request, ResponseCode::FormErr, client_edns.is_some());
            return encode_message(&reply, max_size);
        }
        if matches!(
            request.queries[0].query_type(),
            RecordType::AXFR | RecordType::IXFR
        ) {
            let reply = error_reply(&request, ResponseCode::NotImp, client_edns.is_some());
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
    use crate::{DnsError, Result};
    use plumbd_core::{CancelCause, CoreError, Graceful};
    use plumbd_proto::is_transient_udp_recv_error;
    use std::{net::SocketAddr, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, UdpSocket},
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
        let (task_ctx, conn_cancel) = parent.child();
        let write_fail_cancel = conn_cancel.clone();
        let _cancel_on_drop = conn_cancel.cancel_on_drop(CancelCause::Cancelled);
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
            let q_permit = tokio::select! {
                biased;
                _ = admission.cancelled() => break,
                _ = task_ctx.cancelled() => break,
                res = query_permits.clone().acquire_owned() => match res {
                    Ok(p) => p,
                    Err(_) => break,
                },
            };

            let responder = responder.clone();
            let writer = writer.clone();
            let (q_ctx, q_cancel) = queries_ctx.child();
            let fail_cancel = write_fail_cancel.clone();
            let counters = counters.clone();
            let _ = queries_ctx.spawn(async move {
                let _q_permit = q_permit;
                let _cancel_on_drop = q_cancel.cancel_on_drop(CancelCause::Cancelled);
                if let Some(reply) = responder.respond(&q_ctx, &query, true).await {
                    let Ok(reply_len) = u16::try_from(reply.len()) else {
                        fail_cancel.cancel_with(CancelCause::Cancelled);
                        return;
                    };
                    let mut w = writer.lock().await;
                    if w.write_all(&reply_len.to_be_bytes()).await.is_err()
                        || w.write_all(&reply).await.is_err()
                        || w.flush().await.is_err()
                    {
                        fail_cancel.cancel_with(CancelCause::Cancelled);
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

    /// Bind and spawn a standalone UDP and/or TCP DNS listener.
    pub async fn spawn(
        listen: SocketAddr,
        enable_udp: bool,
        enable_tcp: bool,
        graceful: Graceful,
        responder: Arc<Responder>,
    ) -> Result<SocketAddr> {
        if !enable_udp && !enable_tcp {
            return Err(DnsError::InvalidConfig(
                "DNS listener requires at least one of UDP or TCP".into(),
            ));
        }

        // Bind TCP first when both are requested so port 0 shares the exact bound port.
        let mut bound_addr = listen;
        let tcp_listener = if enable_tcp {
            let listener = TcpListener::bind(bound_addr).await?;
            bound_addr = listener.local_addr()?;
            Some(listener)
        } else {
            None
        };
        let udp_socket = if enable_udp {
            let sock = UdpSocket::bind(bound_addr).await?;
            bound_addr = sock.local_addr()?;
            Some(Arc::new(sock))
        } else {
            None
        };

        let admission = graceful.admission().clone();
        let work = graceful.work().clone();

        if let Some(sock) = udp_socket {
            let admission = admission.clone();
            let work_c = work.clone();
            let responder = responder.clone();
            let permits = Arc::new(Semaphore::new(MAX_UDP_CONCURRENCY));
            work.spawn_unaborted(async move {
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
                    let responder = responder.clone();
                    let (q_ctx, q_cancel) = work_c.child();
                    let task_ctx = q_ctx.clone();
                    let _ = q_ctx.spawn(async move {
                        let _permit = permit;
                        let _cancel_on_drop = q_cancel.cancel_on_drop(CancelCause::Cancelled);
                        if let Some(reply) = responder.respond(&task_ctx, &packet, false).await {
                            let _ = sock.send_to(&reply, peer).await;
                        }
                    });
                }
            })
            .map_err(|_| DnsError::Core(CoreError::Closed))?;
        }

        if let Some(listener) = tcp_listener {
            let permits = Arc::new(Semaphore::new(MAX_TCP_CONCURRENCY));
            let work_c = work.clone();
            work.spawn_unaborted(async move {
                loop {
                    let accepted = tokio::select! {
                        biased;
                        _ = admission.cancelled() => break,
                        res = listener.accept() => res,
                    };
                    let (stream, _peer) = match accepted {
                        Ok(pair) => pair,
                        Err(_) => continue,
                    };
                    let _ = stream.set_nodelay(true);
                    let Ok(permit) = permits.clone().try_acquire_owned() else {
                        continue;
                    };
                    let responder = responder.clone();
                    let admission = admission.clone();
                    let (conn_ctx, conn_cancel) = work_c.child();
                    let task_ctx = conn_ctx.clone();
                    let _ = conn_ctx.spawn(async move {
                        let _permit = permit;
                        let _cancel_on_drop = conn_cancel.cancel_on_drop(CancelCause::Cancelled);
                        serve_tcp(&task_ctx, &admission, stream, responder, None).await;
                    });
                }
            })
            .map_err(|_| DnsError::Core(CoreError::Closed))?;
        }

        Ok(bound_addr)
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
    use plumbd_core::ConnectionPool;
    use plumbd_core::{
        AnyDialer, BoxStream, CancelCause, ConnMeta, CoreError, Endpoint, Graceful, TcpConn,
        TcpDialer, UdpConn, UdpDialer, UdpFlow, queue,
    };
    use plumbd_proto::tls;
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
        time::Duration,
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream, UdpSocket},
    };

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
                let (flow_ctx, flow_cancel) = ctx.child();
                let tracking = flow_ctx.track().map_err(CoreError::Cancelled)?;
                let (app, internal) = UdpFlow::pair(queue::INITIAL_BYTES);
                let (to_app, mut from_app) = internal.split();
                let cancel_task = flow_cancel.clone();
                flow_ctx
                    .spawn(async move {
                        let _guard = cancel_task.cancel_on_drop(CancelCause::Cancelled);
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
                let cancel_on_drop = flow_cancel.cancel_on_drop(CancelCause::Cancelled);
                Ok(UdpConn::established(
                    app.push_lifetime(&flow_ctx, tracking, cancel_on_drop, None),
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
    async fn udp_with_tc_tcp_fallback_and_muxed_tcp_and_resolve_ips() {
        let (root, _cancel) = Context::root();
        let graceful = Graceful::new(&root);
        let responder = Arc::new(Responder::new(Arc::new(StaticHandler {
            truncate_udp_txt: true,
        })));
        let addr = listener::spawn(
            "127.0.0.1:0".parse().unwrap(),
            true,
            true,
            graceful.clone(),
            responder,
        )
        .await
        .unwrap();

        let client = DnsClient::new(
            DnsConfig::new(DnsUpstream::Udp {
                server: Endpoint::Ip(addr),
            }),
            direct_carrier_set(),
            root.clone(),
        )
        .unwrap();

        // 1. Concurrent AAAA + A resolution ordered IPv6-first.
        let ips = client
            .resolver()
            .resolve_ips(&root, "app.example")
            .await
            .unwrap();
        assert_eq!(
            ips,
            vec![
                IpAddr::V6("2001:db8::7".parse().unwrap()),
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            ]
        );

        // 1b. Non-NoError rcodes surface as errors on both `resolve_ips` and `Resolver::resolve`.
        assert!(matches!(
            client
                .resolver()
                .resolve_ips(&root, "nxdomain.example")
                .await,
            Err(crate::DnsError::Protocol(_))
        ));
        let nx_err = plumbd_core::Resolver::resolve(&client.resolver(), &root, "nxdomain.example")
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
        let txt_resp = client.exchange_message(&root, txt_query).await.unwrap();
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
            )
            .unwrap(),
        );
        let mut tasks = Vec::new();
        for i in 0..8 {
            let c = tcp_client.clone();
            let ctx = root.clone();
            tasks.push(tokio::spawn(async move {
                c.resolver()
                    .resolve_ips(&ctx, &format!("h{i}.example"))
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
        assert!(
            udp_only_client
                .resolver()
                .resolve_ips(&root, "trunc.example")
                .await
                .is_err()
        );
        let mut stream =
            plumbd_core::Resolver::resolve(&udp_only_client.resolver(), &root, "trunc.example");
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
        )
        .unwrap();
        let dot_ips = dot_client
            .resolver()
            .resolve_ips(&root, "dot.example")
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
                    let io = crate::transport::HyperIo(tls_s);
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
        )
        .unwrap();
        let doh_ips = doh_client
            .resolver()
            .resolve_ips(&root, "doh.example")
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
        )
        .unwrap();
        let doq_ips = doq_client
            .resolver()
            .resolve_ips(&root, "doq.example")
            .await
            .unwrap();
        assert_eq!(doq_ips.len(), 2);

        // A cancelled caller must NOT evict the healthy pooled DoQ connection.
        let (cancelled_ctx, cancel_handle) = root.child();
        cancel_handle.cancel();
        assert!(
            doq_client
                .resolver()
                .resolve_ips(&cancelled_ctx, "cancelled.example")
                .await
                .is_err()
        );
        let doq_ips2 = doq_client
            .resolver()
            .resolve_ips(&root, "doq2.example")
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

        #[derive(Clone, Copy)]
        struct TestExec;
        impl<F> hyper::rt::Executor<F> for TestExec
        where
            F: std::future::Future + Send + 'static,
            F::Output: Send + 'static,
        {
            fn execute(&self, fut: F) {
                tokio::spawn(fut);
            }
        }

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
                    let _ = hyper::server::conn::http2::Builder::new(TestExec)
                        .serve_connection(crate::transport::HyperIo(tls_stream), service)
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
        )
        .unwrap();

        let ips = doh_client
            .resolver()
            .resolve_ips(&root, "h2.example")
            .await
            .unwrap();
        assert_eq!(ips.len(), 2);

        // Verify RFC 8484 section 5.1 HTTP Age subtraction (60s - 25s = 35s).
        let mut q = Message::new(0x1122, MessageType::Query, OpCode::Query);
        q.metadata.recursion_desired = true;
        let mut qname = Name::from_utf8("h2-age.example").unwrap();
        qname.set_fqdn(true);
        q.add_query(hickory_proto::op::Query::query(qname, RecordType::A));
        let aged_resp = doh_client.exchange_message(&root, q).await.unwrap();
        assert_eq!(aged_resp.answers[0].ttl, 35);

        let ips2 = doh_client
            .resolver()
            .resolve_ips(&root, "h2-second.example")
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
                                    Box::pin(plumbd_core::ScopedStream::new(&ctx, s)?) as BoxStream,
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
        let addr = listener::spawn(
            "127.0.0.1:0".parse().unwrap(),
            false,
            true,
            srv_graceful.clone(),
            responder,
        )
        .await
        .unwrap();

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
            )
            .unwrap(),
        );

        let (ctx_a, cancel_a) = root.child();
        let c1 = client.clone();
        let task_a =
            tokio::spawn(async move { c1.resolver().resolve_ips(&ctx_a, "first.example").await });
        dial_started.notified().await;

        let c2 = client.clone();
        let root_b = root.clone();
        let task_b =
            tokio::spawn(async move { c2.resolver().resolve_ips(&root_b, "second.example").await });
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
            tokio::spawn(
                async move { c_slow.resolver().resolve_ips(&root_s, "slow.example").await },
            );
        slow_entered.notified().await;

        let fast_ips = client
            .resolver()
            .resolve_ips(&root, "fast.example")
            .await
            .unwrap();
        assert_eq!(fast_ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))]);
        assert!(fast_answered.load(Ordering::SeqCst));

        slow_release.notify_waiters();
        let slow_ips = slow_task.await.unwrap().unwrap();
        assert_eq!(slow_ips, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9))]);

        // An upstream-dropped query times out and leaves an orphaned entry in
        // `inflight`, which must NOT stall `begin_drain()` / graceful drain.
        assert!(matches!(
            client.resolver().resolve_ips(&root, "drop.example").await,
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
