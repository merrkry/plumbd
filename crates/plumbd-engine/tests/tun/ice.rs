//! Run the same two ICE agents over loopback and over a shared TUN device.
use super::*;
use is::{
    Candidate, DefaultSha1HmacProvider, IceAgent, IceAgentEvent, IceCreds, Protocol,
    Sha1HmacProvider,
    stun::{StunMessage, StunPacket, TransId},
};
use std::time::Instant;

enum Network {
    Direct([UdpSocket; 2]),
    Tun {
        input: mpsc::Sender<Bytes>,
        output: mpsc::UnboundedReceiver<Bytes>,
    },
}

impl Network {
    fn addr(&self, i: usize) -> SocketAddr {
        match self {
            Self::Direct(sockets) => sockets[i].local_addr().unwrap(),
            Self::Tun { .. } => SocketAddr::from(([192, 0, 2, i as u8 + 1], 43000)),
        }
    }

    async fn send(&self, i: usize, target: SocketAddr, payload: &[u8]) {
        match self {
            Self::Direct(sockets) => {
                sockets[i].send_to(payload, target).await.unwrap();
            }
            Self::Tun { input, .. } => {
                let frame = encode_ipv4_udp(self.addr(i), target, payload);
                input.send(frame.into()).await.unwrap();
            }
        }
    }

    async fn recv(&mut self) -> (usize, SocketAddr, Vec<u8>) {
        match self {
            Self::Direct(sockets) => {
                let receive = async |i: usize| {
                    let mut buf = vec![0; 1500];
                    let (n, source) = sockets[i].recv_from(&mut buf).await.unwrap();
                    buf.truncate(n);
                    (i, source, buf)
                };
                tokio::select! {
                    a = receive(0) => a,
                    b = receive(1) => b,
                }
            }
            Self::Tun { output, .. } => {
                let (source, destination, payload) = decode_ipv4_udp(&output.recv().await.unwrap());
                let i = (0..2).find(|&i| self.addr(i) == destination).unwrap();
                (i, source, payload)
            }
        }
    }

    async fn discover(&mut self, i: usize, server: &UdpSocket) -> SocketAddr {
        // The ICE codec requires short-term credentials on Binding messages.
        let key = b"local-discovery";
        let sign = |k: &[u8], data: &[&[u8]]| DefaultSha1HmacProvider.sha1_hmac(k, data);
        let id = TransId::new();
        let request = StunMessage::binding_request("server:client", id, true, 1, 1, false);
        let mut buf = [0; 1500];
        let n = request.to_bytes(Some(key), &mut buf, sign).unwrap();
        let address = server.local_addr().unwrap();
        self.send(i, address, &buf[..n]).await;
        let (n, observed) = server.recv_from(&mut buf).await.unwrap();
        let request = StunMessage::parse(&buf[..n]).unwrap();
        assert!(request.is_binding_request() && request.verify(key, sign));
        let reply = StunMessage::binding_reply(request.trans_id(), observed);
        let n = reply.to_bytes(Some(key), &mut buf, sign).unwrap();
        server.send_to(&buf[..n], observed).await.unwrap();
        let (client, source, packet) = self.recv().await;
        assert_eq!((client, source), (i, address));
        let reply = StunMessage::parse(&packet).unwrap();
        assert!(reply.is_successful_binding_response() && reply.verify(key, sign));
        assert_eq!(reply.trans_id(), id);
        let mapped = reply.mapped_address().unwrap();
        assert_eq!(mapped, observed);
        mapped
    }

    async fn nominate(&mut self, mapped: [SocketAddr; 2]) -> [SocketAddr; 2] {
        let mut agents = [
            IceAgent::new(IceCreds::new()),
            IceAgent::new(IceCreds::new()),
        ];
        for i in 0..2 {
            agents[i].set_controlling(i == 0);
            let creds = agents[1 - i].local_credentials().clone();
            agents[i].set_remote_credentials(creds);
            // The agent must know its receiving interface. Never signal that
            // host candidate to the other peer, only the STUN result.
            agents[i].add_local_candidate(Candidate::host(self.addr(i), Protocol::Udp).unwrap());
            let candidate =
                Candidate::server_reflexive(mapped[i], self.addr(i), Protocol::Udp).unwrap();
            agents[i].add_local_candidate(candidate.clone());
            agents[1 - i].add_remote_candidate(candidate);
        }
        let mut selected = [None; 2];
        loop {
            let now = Instant::now();
            for (i, agent) in agents.iter_mut().enumerate() {
                agent.handle_timeout(now);
                while let Some(tx) = agent.poll_transmit() {
                    assert_eq!((tx.source, tx.destination), (self.addr(i), mapped[1 - i]));
                    self.send(i, tx.destination, &tx.contents).await;
                }
                while let Some(event) = agent.poll_event() {
                    if let IceAgentEvent::NominatedSend {
                        source,
                        destination,
                        proto,
                    } = event
                    {
                        assert_eq!(
                            (proto, source, destination),
                            (Protocol::Udp, self.addr(i), mapped[1 - i])
                        );
                        selected[i] = Some(destination);
                    }
                }
                assert!(!agent.state().is_disconnected());
            }
            if let [Some(a), Some(b)] = selected
                && agents.iter().all(|agent| agent.state().is_connected())
            {
                return [a, b];
            }
            let deadline = agents
                .iter_mut()
                .filter_map(IceAgent::poll_timeout)
                .min()
                .unwrap();
            tokio::select! {
                (i, source, data) = self.recv() => {
                    assert_eq!(source, mapped[1-i]);
                    assert!(agents[i].handle_packet(Instant::now(), StunPacket {
                        proto: Protocol::Udp,
                        source,
                        destination: self.addr(i),
                        message: StunMessage::parse(&data).unwrap(),
                    }));
                }
                () = tokio::time::sleep_until(deadline.into()) => {}
            }
        }
    }

    async fn exchange(&mut self, selected: [SocketAddr; 2], round: u8) {
        for i in 0..2 {
            let tag = [0x80, round, i as u8];
            self.send(i, selected[i], &tag).await;
            loop {
                let (client, source, data) = self.recv().await;
                assert_eq!(source, selected[client]);
                // A final check response can already be in flight at nomination.
                if StunMessage::parse(&data).is_ok() {
                    continue;
                }
                assert_eq!(client, 1 - i);
                assert_eq!(data, tag);
                break;
            }
        }
    }
}

async fn call(mut network: Network, engine: Option<&Engine>) {
    let stun = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mapped = [
        network.discover(0, &stun).await,
        network.discover(1, &stun).await,
    ];
    assert_ne!(mapped[0], mapped[1]);
    for (i, addr) in mapped.iter().enumerate() {
        assert_eq!(*addr == network.addr(i), engine.is_none());
    }
    let selected = network.nominate(mapped).await;
    network.exchange(selected, 1).await;
    if let Some(engine) = engine {
        let discovery = Endpoint::Ip(stun.local_addr().unwrap());
        let mut events = engine.subscribe_events();
        let sessions = engine.sessions();
        assert_eq!(
            sessions
                .iter()
                .filter(|s| s.destination == discovery)
                .count(),
            2
        );
        // Force the end of the silent interval without depending on wall time.
        for session in sessions {
            assert!(engine.close_session(session.id));
            assert!(matches!(events.recv().await.unwrap(),
                plumbd_engine::EngineEvent::SessionClosed(s) if s.id == session.id));
        }
        assert!(engine.sessions().is_empty());
    }
    network.exchange(selected, 2).await;
}

#[tokio::test]
async fn ice_peers_resume_on_discovered_endpoints_after_session_closure() {
    let sockets = [
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
    ];
    let limit = Duration::from_secs(10);
    tokio::time::timeout(limit, call(Network::Direct(sockets), None))
        .await
        .unwrap();

    let engine = Engine::new(Arc::new(DefaultPlatformHost));
    let outbound = engine
        .create_outbound(OutboundSpec::System {
            hints: SocketHints::default(),
        })
        .unwrap();
    let (input, rx) = mpsc::channel(16);
    let (tx, output) = mpsc::unbounded_channel();
    let tun = CustomTun::new("ice0", 1500, None, vec![(MemRx(rx), MemTx(tx))]).unwrap();
    let (inbound, _) = engine.bind_tun(TunSource::Custom(tun)).unwrap();
    inbound.serve_tun(Forward::new(outbound)).unwrap();
    tokio::time::timeout(limit, call(Network::Tun { input, output }, Some(&engine)))
        .await
        .unwrap();
    assert_eq!(engine.drain(None).await, ShutdownOutcome::Drained);
}
