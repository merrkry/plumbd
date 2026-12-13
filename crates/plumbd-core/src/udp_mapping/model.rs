//! Compare the real mapping pool to a model keyed by client and outbound.
//! TUN tests exercise the session timer itself. Here the caller drops claims
//! at the model's session deadlines and the pool owns the real mapping timers.

use super::*;
use proptest::prelude::*;
use std::sync::mpsc;
use tokio::{sync::oneshot, time::Instant};

type Transport = oneshot::Sender<()>;

#[derive(Debug, Clone, Copy)]
enum Action {
    Send(u8, u8, u64),
    Rewrite(u8, u8),
    Reply(u8, u64, u8),
    Close(u8, u8),
    Advance(u64),
    Reset(u64),
    Shutdown,
}

struct Session {
    _claim: RouteClaim,
    route: Option<Route>,
    last: u64,
}

struct Route {
    outbound: u64,
    registration: Registration<Transport>,
    incoming: queue::Receiver<Bytes>,
}

struct Expected {
    reader: Weak<Mapping<Transport>>,
    released: oneshot::Receiver<()>,
    traffic: TrafficSnapshot,
    last: u64,
}

fn peer(id: u8) -> SocketAddr {
    ([198, 18, 0, id + 1], 3478).into()
}

type Packet = (u8, SocketAddr, Bytes);

struct Scenario {
    scope: UdpScope,
    pools: [Arc<UdpMappings<Transport>>; 2],
    sessions: BTreeMap<(u8, u8), Session>,
    mappings: BTreeMap<(u8, u64), Expected>,
    observers: BTreeMap<u8, UdpAffinity>,
    tx: mpsc::Sender<Packet>,
    alternate: mpsc::Receiver<Packet>,
    now: u64,
}

impl Scenario {
    async fn send(&mut self, client: u8, target: u8, outbound: Option<u64>, len: usize) {
        let key = (client, target);
        // Close this session before routing it through another outbound.
        // Other sessions can keep using the old mapping.
        if self
            .sessions
            .get(&key)
            .is_some_and(|s| s.route.as_ref().map(|r| r.outbound) != outbound)
        {
            self.sessions.remove(&key);
        }
        if let std::collections::btree_map::Entry::Vacant(slot) = self.sessions.entry(key) {
            let source = SocketAddr::from(([192, 0, 2, client + 1], 43000));
            let tx = self.tx.clone();
            let (origin, claim) =
                self.scope
                    .bind(source, peer(target), move |addr, data, traffic| {
                        traffic.received(data.len());
                        tx.send((client, addr, data)).unwrap();
                    });
            let affinity = origin.affinity();
            if let Some(old) = self.observers.insert(client, affinity.clone()) {
                assert_eq!(old.id() == affinity.id(), !old.is_closed());
            }
            let route = if let Some(id) = outbound {
                let (registration, incoming) = self.pools[id as usize]
                    .register(origin.with_outbound(Some(id)), peer(target))
                    .unwrap();
                let mapping = &registration.mapping;
                let (transport, released) = oneshot::channel();
                mapping.transport(|| async { Ok(transport) }).await.unwrap();
                let expected = self
                    .mappings
                    .entry((client, id))
                    .or_insert_with(|| Expected {
                        reader: Arc::downgrade(mapping),
                        released,
                        traffic: TrafficSnapshot::default(),
                        last: self.now,
                    });
                assert!(expected.reader.ptr_eq(&Arc::downgrade(mapping)));
                Some(Route {
                    outbound: id,
                    registration,
                    incoming,
                })
            } else {
                // A rewritten destination reserves the original peer
                // but its private connection never joins the pool.
                None
            };
            slot.insert(Session {
                _claim: claim,
                route,
                last: self.now,
            });
        }
        let session = self.sessions.get_mut(&key).unwrap();
        session.last = self.now;
        if let Some(route) = &session.route {
            route.registration.mapping.replies.traffic.sent(len, 1);
            let expected = self.mappings.get_mut(&(client, route.outbound)).unwrap();
            expected.last = self.now;
            expected.traffic.tx_packets += 1;
            expected.traffic.tx_bytes += len as u64;
        }
    }

    fn reply(&mut self, client: u8, id: u64, source: u8, tag: Bytes) {
        let Some(expected) = self.mappings.get_mut(&(client, id)) else {
            return;
        };
        let mapping = expected.reader.upgrade().unwrap();
        mapping.replies.deliver(peer(source), tag.clone());
        let accepted = if let Some(session) = self.sessions.get_mut(&(client, source)) {
            if let Some(route) = &mut session.route
                && route.outbound == id
            {
                assert_eq!(route.incoming.try_recv().unwrap(), tag);
                session.last = self.now;
                true
            } else {
                false
            }
        } else {
            assert_eq!(
                self.alternate.try_recv().unwrap(),
                (client, peer(source), tag.clone())
            );
            true
        };
        if accepted {
            expected.last = self.now;
            expected.traffic.rx_packets += 1;
            expected.traffic.rx_bytes += tag.len() as u64;
        }
    }

    async fn check(&mut self, action: Action) {
        // Wait for the transport destructor, without advancing beyond the
        // predicted deadline. Neither observers nor test readers own a lease.
        let mut retired = Vec::new();
        for (&(client, id), expected) in &self.mappings {
            let active = self.sessions.iter().any(|(&(c, _), s)| {
                c == client && s.route.as_ref().is_some_and(|r| r.outbound == id)
            });
            if !active
                && (self.now - expected.last >= IDLE_TIMEOUT.as_secs()
                    || matches!(action, Action::Shutdown)
                    || matches!(action, Action::Reset(outbound) if outbound == id))
            {
                retired.push((client, id));
            }
        }
        for key in retired {
            let expected = self.mappings.remove(&key).unwrap();
            assert!(expected.released.await.is_err());
            assert!(expected.reader.upgrade().is_none());
        }

        assert!(matches!(
            self.alternate.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        for session in self.sessions.values_mut() {
            if let Some(route) = &mut session.route {
                assert_eq!(route.incoming.try_recv(), Err(queue::TryRecvError::Empty));
            }
        }
        for (&client, observer) in &self.observers {
            let mut count = 0;
            for id in 0..2 {
                let expected = self.mappings.get(&(client, id));
                count += usize::from(expected.is_some());
                assert_eq!(
                    observer.mapping(id).map(|m| m.traffic()),
                    expected.map(|e| e.traffic)
                );
            }
            assert_eq!(observer.mappings().len(), count);
            let live = count != 0 || self.sessions.keys().any(|&(c, _)| c == client);
            assert_eq!(observer.is_closed(), !live);
        }
    }

    async fn step(&mut self, action: Action, seq: usize) {
        match action {
            Action::Send(client, target, id) => self.send(client, target, Some(id), seq + 1).await,
            Action::Rewrite(client, target) => self.send(client, target, None, seq + 1).await,
            Action::Reply(client, id, source) => {
                let tag = Bytes::from(vec![seq as u8; seq + 1]);
                self.reply(client, id, source, tag);
            }
            Action::Close(client, target) => {
                self.sessions.remove(&(client, target));
            }
            Action::Advance(seconds) => {
                self.now += seconds;
                tokio::time::advance(Duration::from_secs(seconds)).await;
                self.sessions
                    .retain(|_, session| self.now - session.last < 60);
            }
            Action::Reset(id) => self.pools[id as usize].reset_pools(),
            Action::Shutdown => {
                self.scope.close();
                for observer in self.observers.values() {
                    assert!(observer.is_closed() && observer.mappings().is_empty());
                }
                self.sessions.clear();
                self.scope = UdpScope::default();
            }
        }

        self.check(action).await;
    }
}

async fn replay(actions: &[Action]) {
    let (tx, alternate) = mpsc::channel();
    let mut scenario = Scenario {
        scope: UdpScope::default(),
        pools: Default::default(),
        sessions: BTreeMap::new(),
        mappings: BTreeMap::new(),
        observers: BTreeMap::new(),
        tx,
        alternate,
        now: 0,
    };
    let start = Instant::now();
    for (seq, &action) in actions.iter().enumerate() {
        scenario.step(action, seq).await;
        assert_eq!(
            start.elapsed(),
            Duration::from_secs(scenario.now),
            "{action:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn port_reuse_after_alternate_refresh_and_outbound_replacement() {
    use Action::*;
    replay(&[
        Send(0, 0, 0),
        Send(1, 0, 0),
        Advance(60),
        Reply(0, 0, 1),
        Advance(240),
        Send(1, 0, 1),
        Send(0, 0, 0),
        Send(0, 0, 1),
        Reply(0, 0, 0),
        Rewrite(0, 1),
        Reply(0, 0, 1),
        Close(0, 1),
        Reply(0, 0, 1),
        Reset(0),
        Shutdown,
        Send(0, 0, 0),
    ])
    .await;
}

proptest! {
    #[test]
    fn interleaved_mapping_lifetimes(actions in prop::collection::vec(prop_oneof![
        6 => (0..2u8, 0..2u8, 0..2u64).prop_map(|(c, p, id)| Action::Send(c, p, id)),
        2 => (0..2u8, 0..2u8).prop_map(|(c, p)| Action::Rewrite(c, p)),
        6 => (0..2u8, 0..2u64, 0..3u8).prop_map(|(c, id, p)| Action::Reply(c, id, p)),
        2 => (0..2u8, 0..2u8).prop_map(|(c, p)| Action::Close(c, p)),
        3 => prop::sample::select(vec![1, 59, 60, 240, 299, 300]).prop_map(Action::Advance),
        2 => (0..2u64).prop_map(Action::Reset),
        1 => Just(Action::Shutdown),
    ], 1..=64)) {
        tokio::runtime::Builder::new_current_thread().enable_all().start_paused(true).build()?
            .block_on(replay(&actions));
    }
}
