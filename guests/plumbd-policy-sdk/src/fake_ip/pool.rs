use super::FakeIpConfig;
use ipnet::IpNet;
use std::{
    collections::{BTreeSet, HashMap},
    net::IpAddr,
    rc::Rc,
    time::{Duration, Instant},
};

pub(super) struct Reservation {
    pub(super) ip: IpAddr,
    pub(super) evicted: Option<IpAddr>,
}

pub(super) struct Pool {
    pub(super) net: IpNet,
    first: u128,
    size: u128,
    cursor: u128,
    capacity: usize,
    reuse_delay: Duration,
    by_name: HashMap<Rc<str>, IpAddr>,
    by_ip: HashMap<IpAddr, (Rc<str>, Instant)>,
    expiry: BTreeSet<(Instant, IpAddr)>,
}

impl Pool {
    pub(super) fn new(net: IpNet, config: &FakeIpConfig, start: u128) -> Self {
        let (first, last) = match net {
            IpNet::V4(n) => {
                let skip = u128::from(n.prefix_len() < 31);
                (
                    u128::from(n.network().to_bits()) + skip,
                    u128::from(n.broadcast().to_bits()) - skip,
                )
            }
            IpNet::V6(n) => (
                n.network().to_bits() + u128::from(n.prefix_len() < 127),
                n.broadcast().to_bits(),
            ),
        };
        let size = last - first + 1;
        let reuse_delay_secs = config.reuse_delay_secs.max(config.ttl);
        Self {
            net,
            first,
            size,
            cursor: start % size,
            capacity: config.capacity,
            reuse_delay: Duration::from_secs(reuse_delay_secs.into()),
            by_name: HashMap::new(),
            by_ip: HashMap::new(),
            expiry: BTreeSet::new(),
        }
    }

    pub(super) fn can_load(&self, ip: IpAddr, name: &str) -> bool {
        let bits = match ip {
            IpAddr::V4(v4) => u128::from(v4.to_bits()),
            IpAddr::V6(v6) => v6.to_bits(),
        };
        self.by_ip.len() < self.capacity
            && !self.by_ip.contains_key(&ip)
            && !self.by_name.contains_key(name)
            && (self.first..self.first + self.size).contains(&bits)
    }

    pub(super) fn insert(&mut self, ip: IpAddr, name: &str, now: Instant, previous_ttl: u32) {
        let previous_ttl = Duration::from_secs(previous_ttl.into());
        let until = now + self.reuse_delay.max(previous_ttl);
        let name = Rc::<str>::from(name);
        let old = self.by_name.insert(name.clone(), ip);
        debug_assert!(old.is_none());
        let old = self.by_ip.insert(ip, (name, until));
        debug_assert!(old.is_none());
        let added = self.expiry.insert((until, ip));
        debug_assert!(added);
    }

    pub(super) fn lookup(&mut self, name: &str, now: Instant) -> Option<IpAddr> {
        let ip = *self.by_name.get(name)?;
        let found = self.touch(ip, now);
        debug_assert_eq!(found, Some(name));
        Some(ip)
    }

    pub(super) fn touch(&mut self, ip: IpAddr, now: Instant) -> Option<&str> {
        let (name, until) = self.by_ip.get_mut(&ip)?;
        let removed = self.expiry.remove(&(*until, ip));
        debug_assert!(removed);
        *until = (*until).max(now + self.reuse_delay);
        let added = self.expiry.insert((*until, ip));
        debug_assert!(added);
        Some(name)
    }

    fn next_free(&mut self) -> IpAddr {
        debug_assert!((self.by_ip.len() as u128) < self.size);
        loop {
            let bits = self.first + self.cursor;
            self.cursor += 1;
            if self.cursor == self.size {
                self.cursor = 0;
            }
            let ip = match self.net {
                IpNet::V4(_) => IpAddr::V4((bits as u32).into()),
                IpNet::V6(_) => IpAddr::V6(bits.into()),
            };
            if !self.by_ip.contains_key(&ip) {
                return ip;
            }
        }
    }

    pub(super) fn reserve(&mut self, now: Instant) -> Option<Reservation> {
        let full = self.by_ip.len() as u128 == self.size;
        if !full && self.by_ip.len() < self.capacity {
            return Some(Reservation {
                ip: self.next_free(),
                evicted: None,
            });
        }
        let &(until, victim) = self.expiry.first()?;
        if until > now {
            return None;
        }
        // Choose before eviction so the old address stays unused whenever possible.
        let ip = if full { victim } else { self.next_free() };
        self.expiry.pop_first();
        let (name, _) = self.by_ip.remove(&victim)?;
        let old = self.by_name.remove(&name);
        debug_assert_eq!(old, Some(victim));
        Some(Reservation {
            ip,
            evicted: Some(victim),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipnet::Ipv4Net;
    use std::net::Ipv4Addr;

    #[test]
    fn capacity_limits_mappings_but_the_cursor_visits_every_host() {
        let config = FakeIpConfig {
            capacity: 1,
            reuse_delay_secs: 5,
            ..Default::default()
        };
        let net = Ipv4Net::new_assert(Ipv4Addr::new(192, 0, 2, 0), 29);
        let mut pool = Pool::new(net.into(), &config, 4);
        let start = Instant::now();
        let mut previous = None;
        for (i, host) in [5, 6, 1, 2, 3, 4, 5].into_iter().enumerate() {
            let now = start + Duration::from_secs(i as u64 * 5);
            let Some(reservation) = pool.reserve(now) else {
                panic!("expected a slot after the protection period")
            };
            assert_eq!(reservation.evicted, previous);
            assert_eq!(reservation.ip, IpAddr::from([192, 0, 2, host]));
            pool.insert(reservation.ip, &format!("{i}.test"), now, config.ttl);
            assert!(pool.reserve(now).is_none());
            previous = Some(reservation.ip);
        }
    }

    #[test]
    fn fresh_pools_with_different_starts_leave_old_answers_unassigned() {
        let config = FakeIpConfig::default();
        let net = Ipv4Net::new_assert(Ipv4Addr::new(192, 0, 2, 0), 31);
        let now = Instant::now();
        let mut old = Pool::new(net.into(), &config, 0);
        let Some(cached) = old.reserve(now) else {
            panic!("empty pool")
        };
        old.insert(cached.ip, "old.test", now, config.ttl);
        drop(old);

        let mut fresh = Pool::new(net.into(), &config, u128::MAX);
        let Some(new) = fresh.reserve(now) else {
            panic!("empty pool")
        };
        fresh.insert(new.ip, "new.test", now, config.ttl);
        assert_eq!(fresh.touch(cached.ip, now), None);
        assert_eq!(fresh.touch(new.ip, now), Some("new.test"));
    }

    #[test]
    fn ipv6_wrap_skips_restored_addresses() -> Result<(), Box<dyn std::error::Error>> {
        let config = FakeIpConfig::default();
        let mut pool = Pool::new("2001:2::/48".parse()?, &config, (1 << 80) - 2);
        let now = Instant::now();
        pool.insert("2001:2::1".parse()?, "restored.test", now, config.ttl);
        assert_eq!(
            pool.reserve(now).map(|r| r.ip),
            Some("2001:2:0:ffff:ffff:ffff:ffff:ffff".parse()?)
        );
        assert_eq!(pool.reserve(now).map(|r| r.ip), Some("2001:2::2".parse()?));
        assert_eq!(
            pool.lookup("restored.test", now),
            Some("2001:2::1".parse()?)
        );
        Ok(())
    }

    #[test]
    fn reuse_respects_current_and_previously_advertised_ttls() {
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        let net = Ipv4Net::new_assert(ip, 32);
        let config = FakeIpConfig {
            ttl: 30,
            reuse_delay_secs: 5,
            ..Default::default()
        };
        let mut pool = Pool::new(net.into(), &config, 0);
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        pool.insert(ip.into(), "restored.test", at(0), 60);
        assert_eq!(pool.touch(ip.into(), at(10)), Some("restored.test"));
        assert_eq!(pool.reserve(at(59)).map(|r| r.ip), None);
        assert_eq!(pool.reserve(at(60)).map(|r| r.ip), Some(ip.into()));
        pool.insert(ip.into(), "new.test", at(60), config.ttl);
        assert_eq!(pool.lookup("new.test", at(80)), Some(ip.into()));
        assert_eq!(pool.reserve(at(109)).map(|r| r.ip), None);
        assert_eq!(pool.reserve(at(110)).map(|r| r.ip), Some(ip.into()));
    }

    #[test]
    fn refresh_protects_a_live_answer_and_recycling_forgets_the_old_name() {
        let net = Ipv4Net::new_assert(Ipv4Addr::new(192, 0, 2, 1), 30);
        let mut pool = Pool::new(
            net.into(),
            &FakeIpConfig {
                reuse_delay_secs: 10,
                ..Default::default()
            },
            0,
        );
        let now = Instant::now();
        let first = IpAddr::from([192, 0, 2, 1]);
        let second = IpAddr::from([192, 0, 2, 2]);
        assert_eq!(pool.reserve(now).map(|r| r.ip), Some(first));
        pool.insert(first, "one.test", now, 0);
        assert_eq!(pool.reserve(now).map(|r| r.ip), Some(second));
        pool.insert(second, "two.test", now, 0);
        let later = now + Duration::from_secs(8);
        assert_eq!(pool.lookup("one.test", later), Some(first));
        assert_eq!(pool.reserve(later).map(|r| r.ip), None);
        let expiry = now + Duration::from_secs(10);
        assert_eq!(pool.reserve(expiry).map(|r| r.ip), Some(second));
        pool.insert(second, "three.test", expiry, 0);
        assert_eq!(pool.lookup("two.test", expiry), None);
        assert_eq!(pool.touch(second, expiry), Some("three.test"));
        assert_eq!(pool.reserve(expiry).map(|r| r.ip), None);
        assert_eq!(
            pool.reserve(later + Duration::from_secs(10)).map(|r| r.ip),
            Some(first)
        );
    }
}
