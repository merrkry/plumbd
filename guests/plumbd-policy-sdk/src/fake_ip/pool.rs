use super::FakeIpConfig;
use ipnet::{IpAddrRange, IpNet};
use std::{
    collections::{BTreeSet, HashMap},
    net::IpAddr,
    rc::Rc,
    time::{Duration, Instant},
};

pub(super) struct Pool {
    pub(super) net: IpNet,
    free: IpAddrRange,
    capacity: usize,
    reuse_delay: Duration,
    by_name: HashMap<Rc<str>, IpAddr>,
    by_ip: HashMap<IpAddr, (Rc<str>, Instant)>,
    expiry: BTreeSet<(Instant, IpAddr)>,
}

impl Pool {
    fn hosts(net: IpNet) -> IpAddrRange {
        let mut free = net.hosts();
        if matches!(net, IpNet::V6(n) if n.prefix_len() < 127) {
            free.next();
        }
        free
    }

    pub(super) fn new(net: IpNet, config: &FakeIpConfig) -> Self {
        let reuse_delay_secs = config.reuse_delay_secs.max(config.ttl);
        Self {
            net,
            free: Self::hosts(net),
            capacity: config.capacity,
            reuse_delay: Duration::from_secs(reuse_delay_secs.into()),
            by_name: HashMap::new(),
            by_ip: HashMap::new(),
            expiry: BTreeSet::new(),
        }
    }

    pub(super) fn can_load(&self, ip: IpAddr, name: &str) -> bool {
        let hosts = Self::hosts(self.net);
        self.by_ip.len() < self.capacity
            && !self.by_name.contains_key(name)
            && Iterator::min(hosts).is_some_and(|first| first <= ip)
            && Iterator::max(hosts).is_some_and(|last| ip <= last)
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

    // Only recycle under pressure. An expired answer remains routable until then.
    pub(super) fn reserve(&mut self, now: Instant) -> Option<IpAddr> {
        if self.by_ip.len() < self.capacity
            && let Some(ip) = self.free.find(|ip| !self.by_ip.contains_key(ip))
        {
            return Some(ip);
        }
        let &(until, ip) = self.expiry.first()?;
        if until > now {
            return None;
        }
        self.expiry.pop_first();
        let (name, _) = self.by_ip.remove(&ip)?;
        let old = self.by_name.remove(&name);
        debug_assert_eq!(old, Some(ip));
        Some(ip)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipnet::Ipv4Net;
    use std::net::Ipv4Addr;

    #[test]
    fn reuse_respects_current_and_previously_advertised_ttls() {
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        let net = Ipv4Net::new_assert(ip, 32);
        let config = FakeIpConfig {
            ttl: 30,
            reuse_delay_secs: 5,
            ..Default::default()
        };
        let mut pool = Pool::new(net.into(), &config);
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        pool.insert(ip.into(), "restored.test", at(0), 60);
        assert_eq!(pool.touch(ip.into(), at(10)), Some("restored.test"));
        assert_eq!(pool.reserve(at(59)), None);
        assert_eq!(pool.reserve(at(60)), Some(ip.into()));
        pool.insert(ip.into(), "new.test", at(60), config.ttl);
        assert_eq!(pool.lookup("new.test", at(80)), Some(ip.into()));
        assert_eq!(pool.reserve(at(109)), None);
        assert_eq!(pool.reserve(at(110)), Some(ip.into()));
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
        );
        let now = Instant::now();
        let first = IpAddr::from([192, 0, 2, 1]);
        let second = IpAddr::from([192, 0, 2, 2]);
        assert_eq!(pool.reserve(now), Some(first));
        pool.insert(first, "one.test", now, 0);
        assert_eq!(pool.reserve(now), Some(second));
        pool.insert(second, "two.test", now, 0);
        let later = now + Duration::from_secs(8);
        assert_eq!(pool.lookup("one.test", later), Some(first));
        assert_eq!(pool.reserve(later), None);
        let expiry = now + Duration::from_secs(10);
        assert_eq!(pool.reserve(expiry), Some(second));
        pool.insert(second, "three.test", expiry, 0);
        assert_eq!(pool.lookup("two.test", expiry), None);
        assert_eq!(pool.touch(second, expiry), Some("three.test"));
        assert_eq!(pool.reserve(expiry), None);
        assert_eq!(pool.reserve(later + Duration::from_secs(10)), Some(first));
    }
}
