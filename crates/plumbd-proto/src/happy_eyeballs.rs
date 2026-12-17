//! RFC 8305 Happy Eyeballs v2 address ordering and incremental streaming
//! [`ResolveDialer`] combining an internal [`Resolver`] with generic IP dialers.

use futures_util::stream::{FuturesUnordered, StreamExt};
use plumbd_core::{
    AnyDialer, BoxFuture, CancelCause, ConnLease, ConnMeta, Context, CoreError, DomainEndpoint,
    NoTransport, ResolveEvent, Resolver, Result, TcpConn, TcpDialer, Transport, UdpConn, UdpDialer,
};
use std::{
    cmp::Reverse,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

/// RFC 8305 section 3 recommended resolution delay before trying IPv4 when A arrives before AAAA.
const RESOLUTION_DELAY: Duration = Duration::from_millis(50);

/// RFC 8305 section 5 minimum connection attempt delay between consecutive attempts.
const MIN_ATTEMPT_DELAY: Duration = Duration::from_millis(10);

/// RFC 8305 section 5 recommended connection attempt delay.
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// Carrier-agnostic destination-only subset of RFC 6724 (section 2.1 default
/// policy table precedence and section 3.1/3.2 scope), returning
/// `(Reverse(precedence), scope)` so lower tuples sort first. Source-address
/// and OS routing-table rules are intentionally omitted because `ResolveDialer`
/// composes over arbitrary proxy and tunnel carriers; see
/// `docs/conformance/happy-eyeballs.md`.
fn rfc6724_sort_key(ip: IpAddr) -> (Reverse<u8>, u8) {
    let (precedence, scope) = match ip {
        IpAddr::V4(v4) => {
            let scope = if v4.is_loopback() || v4.is_link_local() {
                2
            } else {
                14
            };
            (35, scope)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return rfc6724_sort_key(IpAddr::V4(mapped));
            }
            let seg = v6.segments();
            let precedence = if v6.is_loopback() {
                50 // ::1/128
            } else if seg[0] == 0x2002 {
                30 // 2002::/16 (6to4)
            } else if seg[0] == 0x2001 && seg[1] == 0 {
                5 // 2001::/32 (Teredo)
            } else if (seg[0] & 0xfe00) == 0xfc00 {
                3 // fc00::/7 (ULA)
            } else if (seg[0] == 0
                && seg[1] == 0
                && seg[2] == 0
                && seg[3] == 0
                && seg[4] == 0
                && seg[5] == 0)
                || (seg[0] & 0xffc0) == 0xfec0
                || seg[0] == 0x3ffe
            {
                1 // ::/96, fec0::/10, 3ffe::/16
            } else {
                40 // ::/0
            };
            let scope = if v6.is_loopback() || (seg[0] & 0xffc0) == 0xfe80 {
                2 // link-local
            } else if (seg[0] & 0xffc0) == 0xfec0 {
                5 // site-local
            } else if (seg[0] & 0xff00) == 0xff00 {
                (seg[0] & 0x000f) as u8 // multicast scope
            } else {
                14 // global
            };
            (precedence, scope)
        }
    };
    (Reverse(precedence), scope)
}

/// Deduplicate, sort per RFC 6724 destination precedence/scope, and interleave
/// IPv6 and IPv4 candidates per RFC 8305 section 4.
pub fn order_addresses(candidates: impl IntoIterator<Item = IpAddr>) -> Vec<IpAddr> {
    let mut queue = InterleavedCandidates::new();
    queue.push_batch(candidates.into_iter().collect());
    let mut ordered = Vec::new();
    while let Some(ip) = queue.pop_next() {
        ordered.push(ip);
    }
    ordered
}

struct ResolveInner<R, T, U> {
    resolver: R,
    tcp: T,
    udp: U,
}

/// Composes an internal [`Resolver`] with generic IP dialers to provide domain
/// dialing (with incremental RFC 8305 Happy Eyeballs for TCP) alongside IP
/// pass-through.
pub struct ResolveDialer<R, T, U = NoTransport> {
    inner: Arc<ResolveInner<R, T, U>>,
}

impl<R, T, U> Clone for ResolveDialer<R, T, U> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl<R, D> ResolveDialer<R, Transport<D>, Transport<D>>
where
    D: Clone,
{
    /// Compose `resolver` with a carrier supporting both IP TCP and IP UDP.
    pub fn new(resolver: R, carrier: D) -> Self {
        Self::with_transports(resolver, carrier.clone(), carrier)
    }
}

impl<R, T> ResolveDialer<R, Transport<T>, NoTransport> {
    /// Compose `resolver` with an IP TCP dialer only.
    pub fn tcp_only(resolver: R, tcp: T) -> Self {
        Self {
            inner: Arc::new(ResolveInner {
                resolver,
                tcp: Transport(tcp),
                udp: NoTransport,
            }),
        }
    }
}

impl<R, U> ResolveDialer<R, NoTransport, Transport<U>> {
    /// Compose `resolver` with an IP UDP dialer only.
    pub fn udp_only(resolver: R, udp: U) -> Self {
        Self {
            inner: Arc::new(ResolveInner {
                resolver,
                tcp: NoTransport,
                udp: Transport(udp),
            }),
        }
    }
}

impl<R, T, U> ResolveDialer<R, Transport<T>, Transport<U>> {
    /// Compose `resolver` with separate IP TCP and IP UDP dialers.
    pub fn with_transports(resolver: R, tcp: T, udp: U) -> Self {
        Self {
            inner: Arc::new(ResolveInner {
                resolver,
                tcp: Transport(tcp),
                udp: Transport(udp),
            }),
        }
    }
}

impl<R, T, U> TcpDialer<SocketAddr> for ResolveDialer<R, Transport<T>, U>
where
    R: Send + Sync,
    T: TcpDialer<SocketAddr>,
    U: Send + Sync,
{
    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a SocketAddr,
    ) -> BoxFuture<'a, Result<TcpConn>> {
        self.inner.tcp.0.dial_tcp(ctx, target)
    }
}

impl<R, T, U> UdpDialer<SocketAddr> for ResolveDialer<R, T, Transport<U>>
where
    R: Send + Sync,
    T: Send + Sync,
    U: UdpDialer<SocketAddr>,
{
    fn dial_udp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a SocketAddr,
    ) -> BoxFuture<'a, Result<UdpConn>> {
        self.inner.udp.0.dial_udp(ctx, target)
    }
}

impl<R, T, U> TcpDialer<DomainEndpoint> for ResolveDialer<R, Transport<T>, U>
where
    R: Resolver + 'static,
    T: TcpDialer<SocketAddr> + 'static,
    U: Send + Sync + 'static,
{
    fn dial_tcp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a DomainEndpoint,
    ) -> BoxFuture<'a, Result<TcpConn>> {
        if let Some(cause) = ctx.cause() {
            return Box::pin(std::future::ready(Err(CoreError::Cancelled(cause))));
        }
        let inner = self.inner.clone();
        let host = target.host.clone();
        let port = target.port;
        let meta = ConnMeta {
            resource_id: None,
            target: Some(target.clone().into()),
            remote_addr: None,
        };
        Box::pin(std::future::ready(Ok(TcpConn::lazy(
            meta,
            move |dial_ctx, conn_ctx| {
                Box::pin(async move {
                    let conn =
                        dial_tcp_streaming_happy_eyeballs(&dial_ctx, &conn_ctx, inner, host, port)
                            .await?;
                    let remote = conn.remote_addr();
                    let stream = conn.into_datapath(&conn_ctx).await?;
                    Ok((stream, remote))
                })
            },
        ))))
    }
}

impl<R, T, U> UdpDialer<DomainEndpoint> for ResolveDialer<R, T, Transport<U>>
where
    R: Resolver + 'static,
    T: Send + Sync + 'static,
    U: UdpDialer<SocketAddr> + 'static,
{
    fn dial_udp<'a>(
        &'a self,
        ctx: &'a Context,
        target: &'a DomainEndpoint,
    ) -> BoxFuture<'a, Result<UdpConn>> {
        if let Some(cause) = ctx.cause() {
            return Box::pin(std::future::ready(Err(CoreError::Cancelled(cause))));
        }
        let inner = self.inner.clone();
        let host = target.host.clone();
        let port = target.port;
        let meta = ConnMeta {
            resource_id: None,
            target: Some(target.clone().into()),
            remote_addr: None,
        };
        Box::pin(std::future::ready(Ok(UdpConn::lazy(
            meta,
            move |dial_ctx, conn_ctx| {
                Box::pin(async move {
                    let ips = if let Ok(ip) = host.parse::<IpAddr>() {
                        vec![ip]
                    } else {
                        let resolved = inner
                            .resolver
                            .resolve(&dial_ctx, &host)
                            .collect_ips(&dial_ctx)
                            .await?;
                        order_addresses(resolved)
                    };
                    let mut last_err: Option<CoreError> = None;
                    for ip in ips {
                        let addr = SocketAddr::new(ip, port);
                        let candidate_lease = ConnLease::new(&conn_ctx)?;
                        let candidate_ctx = candidate_lease.ctx().clone();
                        match inner.udp.0.dial_udp(&candidate_ctx, &addr).await {
                            Ok(conn) => {
                                let mut conn = conn.with_lease(candidate_lease);
                                match conn.establish_with(&dial_ctx, &candidate_ctx).await {
                                    Ok(()) => {
                                        let remote = conn.remote_addr().or(Some(addr));
                                        let flow = conn.into_datapath(&conn_ctx).await?;
                                        return Ok((flow, remote));
                                    }
                                    Err(err) => last_err = Some(err),
                                }
                            }
                            Err(err) => last_err = Some(err),
                        }
                    }
                    Err(last_err.unwrap_or_else(|| {
                        CoreError::Io(io::Error::new(
                            io::ErrorKind::AddrNotAvailable,
                            format!(
                                "DNS resolution returned no reachable UDP address for '{host}'"
                            ),
                        ))
                    }))
                })
            },
        ))))
    }
}

impl<R, T, U> AnyDialer for ResolveDialer<R, Transport<T>, Transport<U>>
where
    R: Resolver + 'static,
    T: TcpDialer<SocketAddr> + 'static,
    U: UdpDialer<SocketAddr> + 'static,
{
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
        Some(self)
    }

    fn as_ip_udp(&self) -> Option<&dyn UdpDialer<SocketAddr>> {
        Some(self)
    }

    fn as_domain_tcp(&self) -> Option<&dyn TcpDialer<DomainEndpoint>> {
        Some(self)
    }

    fn as_domain_udp(&self) -> Option<&dyn UdpDialer<DomainEndpoint>> {
        Some(self)
    }
}

impl<R, T> AnyDialer for ResolveDialer<R, Transport<T>, NoTransport>
where
    R: Resolver + 'static,
    T: TcpDialer<SocketAddr> + 'static,
{
    fn as_ip_tcp(&self) -> Option<&dyn TcpDialer<SocketAddr>> {
        Some(self)
    }

    fn as_domain_tcp(&self) -> Option<&dyn TcpDialer<DomainEndpoint>> {
        Some(self)
    }
}

impl<R, U> AnyDialer for ResolveDialer<R, NoTransport, Transport<U>>
where
    R: Resolver + 'static,
    U: UdpDialer<SocketAddr> + 'static,
{
    fn as_ip_udp(&self) -> Option<&dyn UdpDialer<SocketAddr>> {
        Some(self)
    }

    fn as_domain_udp(&self) -> Option<&dyn UdpDialer<DomainEndpoint>> {
        Some(self)
    }
}

/// Incremental RFC 6724-sorted IPv6/IPv4 interleaving queue for streaming
/// RFC 8305 Happy Eyeballs.
struct InterleavedCandidates {
    seen: Vec<IpAddr>,
    v6: Vec<IpAddr>,
    v4: Vec<IpAddr>,
    last_v6: Option<bool>,
}

impl InterleavedCandidates {
    fn new() -> Self {
        Self {
            seen: Vec::new(),
            v6: Vec::new(),
            v4: Vec::new(),
            last_v6: None,
        }
    }

    fn push_batch(&mut self, ips: Vec<IpAddr>) {
        let mut added_v6 = false;
        let mut added_v4 = false;
        for ip in ips {
            if self.seen.contains(&ip) {
                continue;
            }
            self.seen.push(ip);
            match ip {
                IpAddr::V6(_) => {
                    self.v6.push(ip);
                    added_v6 = true;
                }
                IpAddr::V4(_) => {
                    self.v4.push(ip);
                    added_v4 = true;
                }
            }
        }
        if added_v6 {
            self.v6.sort_by_key(|&ip| rfc6724_sort_key(ip));
        }
        if added_v4 {
            self.v4.sort_by_key(|&ip| rfc6724_sort_key(ip));
        }
    }

    fn has_v6(&self) -> bool {
        !self.v6.is_empty()
    }

    fn is_empty(&self) -> bool {
        self.v6.is_empty() && self.v4.is_empty()
    }

    fn pop_next(&mut self) -> Option<IpAddr> {
        let choose_v6 = match self.last_v6 {
            None => match (self.v6.first(), self.v4.first()) {
                (Some(&v6), Some(&v4)) => rfc6724_sort_key(v6) <= rfc6724_sort_key(v4),
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => return None,
            },
            Some(true) => self.v4.is_empty(),
            Some(false) => !self.v6.is_empty(),
        };
        let next = if choose_v6 {
            if self.v6.is_empty() {
                None
            } else {
                Some(self.v6.remove(0))
            }
        } else if self.v4.is_empty() {
            None
        } else {
            Some(self.v4.remove(0))
        };
        if let Some(ip) = next {
            self.last_v6 = Some(ip.is_ipv6());
        }
        next
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Delay {
    Off,
    Resolution(tokio::time::Instant),
    Attempt(tokio::time::Instant),
}

enum NextStep {
    Launch(IpAddr),
    Wait(Option<tokio::time::Instant>),
    Done,
}

struct HappyEyeballs {
    candidates: InterleavedCandidates,
    delay: Delay,
    last_attempt_at: Option<tokio::time::Instant>,
    resolution_delay_elapsed: bool,
    resolve_done: bool,
    resolve_err: Option<String>,
    last_dial_err: Option<CoreError>,
}

impl HappyEyeballs {
    fn new() -> Self {
        Self {
            candidates: InterleavedCandidates::new(),
            delay: Delay::Off,
            last_attempt_at: None,
            resolution_delay_elapsed: false,
            resolve_done: false,
            resolve_err: None,
            last_dial_err: None,
        }
    }

    // Enforce RFC 8305 section 5 Minimum Connection Attempt Delay (10ms) on every
    // launch path, including immediately after a fast failure.
    fn try_launch(&mut self, now: tokio::time::Instant, in_flight: usize) -> Option<IpAddr> {
        if self.candidates.is_empty() {
            if in_flight == 0 {
                self.delay = Delay::Off;
            }
            return None;
        }
        if let Some(prev) = self.last_attempt_at {
            let earliest = prev + MIN_ATTEMPT_DELAY;
            if now < earliest {
                self.delay = Delay::Attempt(earliest);
                return None;
            }
        }
        let ip = self.candidates.pop_next()?;
        self.last_attempt_at = Some(now);
        self.delay = Delay::Attempt(now + ATTEMPT_DELAY);
        Some(ip)
    }

    fn next_step(&mut self, now: tokio::time::Instant, in_flight: usize) -> NextStep {
        if in_flight == 0 && !self.candidates.is_empty() {
            // RFC 8305 section 3: if IPv4 arrives first while resolution is still
            // in flight and no IPv6 candidate has arrived yet, wait up to
            // RESOLUTION_DELAY before starting IPv4.
            if self.last_attempt_at.is_none()
                && !self.resolve_done
                && !self.candidates.has_v6()
                && !self.resolution_delay_elapsed
            {
                if !matches!(self.delay, Delay::Resolution(_)) {
                    self.delay = Delay::Resolution(now + RESOLUTION_DELAY);
                }
            } else if !matches!(self.delay, Delay::Attempt(_))
                && let Some(ip) = self.try_launch(now, in_flight)
            {
                return NextStep::Launch(ip);
            }
        }

        if self.resolve_done && in_flight == 0 && self.candidates.is_empty() {
            return NextStep::Done;
        }

        let deadline = match self.delay {
            Delay::Off => None,
            Delay::Resolution(at) => Some(at),
            Delay::Attempt(at) => (!self.candidates.is_empty()).then_some(at),
        };
        NextStep::Wait(deadline)
    }

    fn on_resolve_event(&mut self, event: Option<ResolveEvent>) {
        match event {
            Some(ResolveEvent::Addresses(ips)) => {
                self.candidates.push_batch(ips);
                // Once any IPv6 answer arrives, AAAA has responded so the
                // resolution delay ends and RFC 6724 order picks the first attempt.
                if matches!(self.delay, Delay::Resolution(_)) && self.candidates.has_v6() {
                    self.delay = Delay::Off;
                }
            }
            Some(ResolveEvent::Error(msg)) => {
                if self.resolve_err.is_none() {
                    self.resolve_err = Some(msg);
                }
            }
            None => {
                self.resolve_done = true;
                if matches!(self.delay, Delay::Resolution(_)) {
                    self.delay = Delay::Off;
                }
            }
        }
    }

    fn on_attempt_failed(
        &mut self,
        err: CoreError,
        now: tokio::time::Instant,
        in_flight: usize,
    ) -> Option<IpAddr> {
        self.last_dial_err = Some(err);
        self.try_launch(now, in_flight)
    }

    fn on_timer(&mut self, now: tokio::time::Instant, in_flight: usize) -> Option<IpAddr> {
        match self.delay {
            Delay::Resolution(_) => {
                self.resolution_delay_elapsed = true;
                self.delay = Delay::Off;
                None
            }
            Delay::Attempt(_) => self.try_launch(now, in_flight),
            Delay::Off => None,
        }
    }

    fn into_error(self, host: &str) -> CoreError {
        self.last_dial_err.unwrap_or_else(|| {
            CoreError::Io(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                self.resolve_err.unwrap_or_else(|| {
                    format!("DNS resolution returned no addresses for '{host}'")
                }),
            ))
        })
    }
}

async fn dial_tcp_streaming_happy_eyeballs<R, T, U>(
    dial_ctx: &Context,
    conn_ctx: &Context,
    inner: Arc<ResolveInner<R, Transport<T>, U>>,
    host: String,
    port: u16,
) -> Result<TcpConn>
where
    R: Resolver + 'static,
    T: TcpDialer<SocketAddr> + 'static,
    U: Send + Sync + 'static,
{
    if let Ok(ip) = host.parse::<IpAddr>() {
        let addr = SocketAddr::new(ip, port);
        let candidate_lease = ConnLease::new(conn_ctx)?;
        let candidate_ctx = candidate_lease.ctx().clone();
        let conn = inner.tcp.0.dial_tcp(&candidate_ctx, &addr).await?;
        let mut conn = conn.with_lease(candidate_lease);
        conn.establish_with(dial_ctx, &candidate_ctx).await?;
        return Ok(conn);
    }

    let (race_ctx, race_cancel) = dial_ctx.child();
    let _cancel_on_drop = race_cancel.clone().cancel_on_drop(CancelCause::Cancelled);

    let mut resolve_stream = inner.resolver.resolve(&race_ctx, &host);
    let mut state = HappyEyeballs::new();
    let mut in_flight: FuturesUnordered<BoxFuture<'static, Result<TcpConn>>> =
        FuturesUnordered::new();

    let timer = tokio::time::sleep(ATTEMPT_DELAY);
    tokio::pin!(timer);
    let mut armed: Option<tokio::time::Instant> = None;

    let spawn_attempt =
        |ip: IpAddr, in_flight: &mut FuturesUnordered<BoxFuture<'static, Result<TcpConn>>>| {
            let inner = inner.clone();
            let attempt_ctx = race_ctx.clone();
            let persistent_ctx = conn_ctx.clone();
            let addr = SocketAddr::new(ip, port);
            in_flight.push(Box::pin(async move {
                // Give each candidate its own child lease of `persistent_ctx` so
                // losing or failing attempts cancel any worker spawned under their
                // connection context as soon as they drop, while the winner transfers
                // ownership of its lease onto the returned datapath stream.
                let candidate_lease = ConnLease::new(&persistent_ctx)?;
                let candidate_ctx = candidate_lease.ctx().clone();
                let conn = inner.tcp.0.dial_tcp(&candidate_ctx, &addr).await?;
                let mut conn = conn.with_lease(candidate_lease);
                conn.establish_with(&attempt_ctx, &candidate_ctx).await?;
                Ok(conn)
            }));
        };

    let outcome = loop {
        let deadline = match state.next_step(tokio::time::Instant::now(), in_flight.len()) {
            NextStep::Launch(ip) => {
                spawn_attempt(ip, &mut in_flight);
                continue;
            }
            NextStep::Done => break Err(state.into_error(&host)),
            NextStep::Wait(deadline) => deadline,
        };
        if let Some(at) = deadline
            && armed != Some(at)
        {
            timer.as_mut().reset(at);
            armed = Some(at);
        }

        tokio::select! {
            biased;
            cause = dial_ctx.cancelled() => break Err(CoreError::Cancelled(cause)),
            Some(res) = in_flight.next(), if !in_flight.is_empty() => {
                match res {
                    Ok(conn) => break Ok(conn),
                    Err(err) => {
                        if let Some(ip) =
                            state.on_attempt_failed(err, tokio::time::Instant::now(), in_flight.len())
                        {
                            spawn_attempt(ip, &mut in_flight);
                        }
                    }
                }
            }
            event = resolve_stream.next(), if !state.resolve_done => {
                state.on_resolve_event(event);
            }
            () = &mut timer, if deadline.is_some() => {
                armed = None;
                if let Some(ip) = state.on_timer(tokio::time::Instant::now(), in_flight.len()) {
                    spawn_attempt(ip, &mut in_flight);
                }
            }
        }
    };

    race_cancel.cancel();
    drop(in_flight);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use plumbd_core::{BoxStream, ResolveStream};
    use std::sync::atomic::{AtomicBool, Ordering};

    #[test]
    fn interleaves_ipv6_and_ipv4_and_deduplicates() {
        let input: Vec<IpAddr> = vec![
            "192.0.2.1".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            "192.0.2.1".parse().unwrap(),
            "2001:db8::2".parse().unwrap(),
            "2001:db8::3".parse().unwrap(),
        ];
        let ordered = order_addresses(input);
        let expected: Vec<IpAddr> = vec![
            "2001:db8::1".parse().unwrap(),
            "192.0.2.1".parse().unwrap(),
            "2001:db8::2".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
            "2001:db8::3".parse().unwrap(),
        ];
        assert_eq!(ordered, expected);

        // RFC 6724 destination sorting: loopback (50) > global IPv6 (40) > IPv4 (35) > ULA (3).
        let mixed: Vec<IpAddr> = vec![
            "fc00::1".parse().unwrap(),
            "192.0.2.1".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            "::1".parse().unwrap(),
        ];
        assert_eq!(
            order_addresses(mixed),
            vec![
                "::1".parse::<IpAddr>().unwrap(),
                "192.0.2.1".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
                "fc00::1".parse().unwrap(),
            ]
        );
        // When only ULA IPv6 and global IPv4 exist, IPv4 (precedence 35) goes before ULA (3).
        assert_eq!(
            order_addresses(vec![
                "fc00::1".parse().unwrap(),
                "192.0.2.1".parse().unwrap(),
            ]),
            vec![
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "fc00::1".parse().unwrap(),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn resolve_dialer_starts_dialing_first_family_while_second_resolves() {
        use tokio::sync::oneshot;

        struct StreamingResolver {
            v6_started_rx: std::sync::Mutex<Option<oneshot::Receiver<()>>>,
        }
        impl Resolver for StreamingResolver {
            fn resolve(&self, _ctx: &Context, _host: &str) -> ResolveStream {
                let (tx, stream) = ResolveStream::channel(4);
                let v6_started_rx = self.v6_started_rx.lock().unwrap().take().unwrap();
                tokio::spawn(async move {
                    // IPv6 arrives immediately; withhold IPv4 until the IPv6 dial attempt
                    // actually starts so buffering all DNS events before dialing deadlocks.
                    let _ = tx
                        .send_addresses(vec!["2001:db8::1".parse().unwrap()])
                        .await;
                    let _ = v6_started_rx.await;
                    let _ = tx.send_addresses(vec!["192.0.2.1".parse().unwrap()]).await;
                });
                stream
            }
        }

        struct FakeIpDialer {
            owner: Context,
            v6_started_tx: Arc<std::sync::Mutex<Option<oneshot::Sender<()>>>>,
            v6_cancelled: Arc<AtomicBool>,
        }
        impl TcpDialer<SocketAddr> for FakeIpDialer {
            fn dial_tcp<'a>(
                &'a self,
                _ctx: &'a Context,
                &addr: &'a SocketAddr,
            ) -> BoxFuture<'a, Result<TcpConn>> {
                let lease = ConnLease::new(&self.owner).unwrap();
                let v6_started_tx = self.v6_started_tx.clone();
                let v6_cancelled = self.v6_cancelled.clone();
                Box::pin(async move {
                    Ok(TcpConn::lazy(
                        ConnMeta {
                            remote_addr: Some(addr),
                            ..ConnMeta::default()
                        },
                        move |dial_ctx, _conn_ctx| {
                            Box::pin(async move {
                                if addr.is_ipv6() {
                                    let _guard = dial_ctx.after_cancel(move |_| {
                                        v6_cancelled.store(true, Ordering::SeqCst);
                                    });
                                    if let Some(tx) = v6_started_tx.lock().unwrap().take() {
                                        let _ = tx.send(());
                                    }
                                    // Black-holed IPv6 hangs.
                                    tokio::time::sleep(Duration::from_secs(10)).await;
                                } else {
                                    tokio::time::sleep(Duration::from_millis(5)).await;
                                }
                                let (_peer, local) = tokio::io::duplex(64);
                                Ok((Box::pin(local) as BoxStream, Some(addr)))
                            })
                        },
                    )
                    .with_lease(lease))
                })
            }
        }

        let (root, _cancel) = Context::root();
        let (v6_started_tx, v6_started_rx) = oneshot::channel();
        let v6_cancelled = Arc::new(AtomicBool::new(false));
        let resolver = StreamingResolver {
            v6_started_rx: std::sync::Mutex::new(Some(v6_started_rx)),
        };
        let ip_dialer = FakeIpDialer {
            owner: root.clone(),
            v6_started_tx: Arc::new(std::sync::Mutex::new(Some(v6_started_tx))),
            v6_cancelled: v6_cancelled.clone(),
        };
        let resolve_dialer = ResolveDialer::tcp_only(resolver, ip_dialer);

        let target = DomainEndpoint::new("app.example", 443);
        let mut conn = resolve_dialer.dial_tcp(&root, &target).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), conn.establish(&root))
            .await
            .expect("first family must start dialing before second family resolves")
            .unwrap();

        assert_eq!(conn.remote_addr(), Some("192.0.2.1:443".parse().unwrap()));
        assert!(v6_cancelled.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn resolve_dialer_enforces_min_attempt_delay_on_fast_failure() {
        struct StaticResolver;
        impl Resolver for StaticResolver {
            fn resolve(&self, _ctx: &Context, _host: &str) -> ResolveStream {
                ResolveStream::from_ips(vec![
                    "2001:db8::1".parse().unwrap(),
                    "192.0.2.1".parse().unwrap(),
                ])
            }
        }

        struct FailV6Dialer;
        impl TcpDialer<SocketAddr> for FailV6Dialer {
            fn dial_tcp<'a>(
                &'a self,
                _ctx: &'a Context,
                &addr: &'a SocketAddr,
            ) -> BoxFuture<'a, Result<TcpConn>> {
                Box::pin(async move {
                    if addr.is_ipv6() {
                        Err(CoreError::Io(io::Error::from(
                            io::ErrorKind::NetworkUnreachable,
                        )))
                    } else {
                        let (_peer, local) = tokio::io::duplex(64);
                        Ok(TcpConn::established(
                            Box::pin(local) as BoxStream,
                            ConnMeta {
                                remote_addr: Some(addr),
                                ..ConnMeta::default()
                            },
                        ))
                    }
                })
            }
        }

        let (root, _cancel) = Context::root();
        let start = tokio::time::Instant::now();
        let dialer = ResolveDialer::tcp_only(StaticResolver, FailV6Dialer);
        let target = DomainEndpoint::new("app.example", 443);
        let mut conn = dialer.dial_tcp(&root, &target).await.unwrap();
        conn.establish(&root).await.unwrap();
        assert_eq!(conn.remote_addr(), Some("192.0.2.1:443".parse().unwrap()));
        assert_eq!(start.elapsed(), MIN_ATTEMPT_DELAY);
    }

    #[tokio::test]
    async fn resolve_dialer_preserves_unleased_winner_io_and_erases_typed_carriers() {
        use plumbd_core::ScopedStream;
        use tokio::io::AsyncWriteExt;

        struct StaticResolver;
        impl Resolver for StaticResolver {
            fn resolve(&self, _ctx: &Context, _host: &str) -> ResolveStream {
                ResolveStream::from_ips(vec!["127.0.0.1".parse().unwrap()])
            }
        }

        // Deliberately does NOT implement `AnyDialer`.
        struct ScopedIpDialer;
        impl TcpDialer<SocketAddr> for ScopedIpDialer {
            fn dial_tcp<'a>(
                &'a self,
                _ctx: &'a Context,
                &addr: &'a SocketAddr,
            ) -> BoxFuture<'a, Result<TcpConn>> {
                Box::pin(async move {
                    Ok(TcpConn::lazy(
                        ConnMeta::default(),
                        move |_dial, conn_ctx| {
                            Box::pin(async move {
                                let stream = tokio::net::TcpStream::connect(addr).await?;
                                Ok((
                                    Box::pin(ScopedStream::new(&conn_ctx, stream)?) as BoxStream,
                                    Some(addr),
                                ))
                            })
                        },
                    ))
                })
            }
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = DomainEndpoint::new("loopback.test", listener.local_addr().unwrap().port());
        let (root, _cancel) = Context::root();
        let dialer = ResolveDialer::tcp_only(StaticResolver, ScopedIpDialer);
        // Composed dialer erases to `&dyn AnyDialer` without requiring `ScopedIpDialer: AnyDialer`.
        let erased: &dyn AnyDialer = &dialer;
        assert!(erased.as_domain_tcp().is_some());
        assert!(erased.as_ip_tcp().is_some());

        let mut io = dialer
            .dial_tcp(&root, &target)
            .await
            .unwrap()
            .into_io(&root)
            .await
            .unwrap();
        io.write_all(b"winner").await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn resolve_dialer_waits_resolution_delay_for_aaaa_and_advances_early_on_a_only() {
        struct Ipv4ThenIpv6;
        impl Resolver for Ipv4ThenIpv6 {
            fn resolve(&self, _ctx: &Context, _host: &str) -> ResolveStream {
                let (tx, stream) = ResolveStream::channel(2);
                tokio::spawn(async move {
                    let _ = tx.send_addresses(vec!["192.0.2.1".parse().unwrap()]).await;
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    let _ = tx
                        .send_addresses(vec!["2001:db8::1".parse().unwrap()])
                        .await;
                });
                stream
            }
        }

        struct Ipv4OnlyDoneEarly;
        impl Resolver for Ipv4OnlyDoneEarly {
            fn resolve(&self, _ctx: &Context, _host: &str) -> ResolveStream {
                let (tx, stream) = ResolveStream::channel(2);
                tokio::spawn(async move {
                    let _ = tx.send_addresses(vec!["192.0.2.2".parse().unwrap()]).await;
                    tokio::time::sleep(Duration::from_millis(3)).await;
                });
                stream
            }
        }

        struct InstantDialer;
        impl TcpDialer<SocketAddr> for InstantDialer {
            fn dial_tcp<'a>(
                &'a self,
                _ctx: &'a Context,
                &addr: &'a SocketAddr,
            ) -> BoxFuture<'a, Result<TcpConn>> {
                Box::pin(async move {
                    let (local, _peer) = tokio::io::duplex(16);
                    Ok(TcpConn::established(
                        Box::pin(local),
                        ConnMeta {
                            remote_addr: Some(addr),
                            ..ConnMeta::default()
                        },
                    ))
                })
            }
        }

        let (root, _cancel) = Context::root();
        // AAAA arriving 5ms after A wins the first attempt within the 50ms resolution delay.
        let dialer = ResolveDialer::tcp_only(Ipv4ThenIpv6, InstantDialer);
        let mut conn = dialer
            .dial_tcp(&root, &DomainEndpoint::new("dual.test", 80))
            .await
            .unwrap();
        conn.establish(&root).await.unwrap();
        assert_eq!(
            conn.remote_addr(),
            Some("[2001:db8::1]:80".parse().unwrap())
        );

        // When AAAA finishes with no addresses after 3ms, IPv4 starts immediately without waiting 50ms.
        let start = tokio::time::Instant::now();
        let dialer_v4 = ResolveDialer::tcp_only(Ipv4OnlyDoneEarly, InstantDialer);
        let mut conn_v4 = dialer_v4
            .dial_tcp(&root, &DomainEndpoint::new("v4only.test", 80))
            .await
            .unwrap();
        conn_v4.establish(&root).await.unwrap();
        assert_eq!(conn_v4.remote_addr(), Some("192.0.2.2:80".parse().unwrap()));
        assert!(start.elapsed() < RESOLUTION_DELAY);
    }

    #[tokio::test]
    async fn resolve_dialer_udp_prefers_ipv6_first_regardless_of_arrival_order() {
        use plumbd_core::UdpFlow;

        struct V4FirstResolver;
        impl Resolver for V4FirstResolver {
            fn resolve(&self, _ctx: &Context, _host: &str) -> ResolveStream {
                let (tx, stream) = ResolveStream::channel(2);
                tokio::spawn(async move {
                    let _ = tx.send_addresses(vec!["127.0.0.1".parse().unwrap()]).await;
                    let _ = tx.send_addresses(vec!["::1".parse().unwrap()]).await;
                });
                stream
            }
        }

        struct InstantUdp(std::sync::Mutex<Vec<UdpFlow>>);
        impl UdpDialer<SocketAddr> for InstantUdp {
            fn dial_udp<'a>(
                &'a self,
                _ctx: &'a Context,
                &addr: &'a SocketAddr,
            ) -> BoxFuture<'a, Result<UdpConn>> {
                let (peer, flow) = UdpFlow::pair(plumbd_core::queue::INITIAL_BYTES);
                self.0.lock().unwrap().push(peer);
                Box::pin(async move {
                    Ok(UdpConn::established(
                        flow,
                        ConnMeta {
                            remote_addr: Some(addr),
                            ..ConnMeta::default()
                        },
                    ))
                })
            }
        }

        let (root, _cancel) = Context::root();
        let dialer = ResolveDialer::udp_only(V4FirstResolver, InstantUdp(Default::default()));
        let mut conn = dialer
            .dial_udp(&root, &DomainEndpoint::new("dual.test", 5353))
            .await
            .unwrap();
        conn.establish(&root).await.unwrap();
        assert_eq!(conn.remote_addr(), Some("[::1]:5353".parse().unwrap()));
    }

    #[tokio::test(start_paused = true)]
    async fn losing_attempt_worker_cancels_when_winner_completes() {
        let (loser_started_tx, loser_started_rx) = tokio::sync::oneshot::channel();
        let (loser_cancelled_tx, loser_cancelled_rx) = tokio::sync::oneshot::channel();
        let winner_cancelled = Arc::new(AtomicBool::new(false));

        struct RaceResolver;
        impl Resolver for RaceResolver {
            fn resolve(&self, _ctx: &Context, _host: &str) -> ResolveStream {
                let (tx, stream) = ResolveStream::channel(2);
                tokio::spawn(async move {
                    let _ = tx
                        .send_addresses(vec![
                            "2001:db8::1".parse().unwrap(),
                            "192.0.2.1".parse().unwrap(),
                        ])
                        .await;
                });
                stream
            }
        }

        struct WorkerSpawningDialer {
            loser_started: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
            loser_cancelled: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
            winner_cancelled: Arc<AtomicBool>,
        }
        impl TcpDialer<SocketAddr> for WorkerSpawningDialer {
            fn dial_tcp<'a>(
                &'a self,
                _ctx: &'a Context,
                &addr: &'a SocketAddr,
            ) -> BoxFuture<'a, Result<TcpConn>> {
                let is_loser = addr.is_ipv6();
                let started = if is_loser {
                    self.loser_started.lock().unwrap().take()
                } else {
                    None
                };
                let cancelled = if is_loser {
                    self.loser_cancelled.lock().unwrap().take()
                } else {
                    None
                };
                let winner_cancelled = self.winner_cancelled.clone();
                Box::pin(async move {
                    Ok(TcpConn::lazy(
                        ConnMeta {
                            remote_addr: Some(addr),
                            ..ConnMeta::default()
                        },
                        move |_dial_ctx, conn_ctx| {
                            Box::pin(async move {
                                if is_loser {
                                    struct NotifyOnDrop(Option<tokio::sync::oneshot::Sender<()>>);
                                    impl Drop for NotifyOnDrop {
                                        fn drop(&mut self) {
                                            if let Some(tx) = self.0.take() {
                                                let _ = tx.send(());
                                            }
                                        }
                                    }
                                    let _ = conn_ctx.spawn(async move {
                                        let _on_drop = NotifyOnDrop(cancelled);
                                        if let Some(tx) = started {
                                            let _ = tx.send(());
                                        }
                                        std::future::pending::<()>().await;
                                    });
                                    std::future::pending::<Result<(BoxStream, Option<SocketAddr>)>>(
                                    )
                                    .await
                                } else {
                                    let flag = winner_cancelled.clone();
                                    drop(tokio::spawn(async move {
                                        conn_ctx.cancelled().await;
                                        flag.store(true, Ordering::SeqCst);
                                    }));
                                    let (local, _peer) = tokio::io::duplex(16);
                                    Ok((Box::pin(local) as BoxStream, Some(addr)))
                                }
                            })
                        },
                    ))
                })
            }
        }

        let (root, _cancel) = Context::root();
        let dialer = ResolveDialer::tcp_only(
            RaceResolver,
            WorkerSpawningDialer {
                loser_started: std::sync::Mutex::new(Some(loser_started_tx)),
                loser_cancelled: std::sync::Mutex::new(Some(loser_cancelled_tx)),
                winner_cancelled: winner_cancelled.clone(),
            },
        );
        let mut conn = dialer
            .dial_tcp(&root, &DomainEndpoint::new("race.test", 443))
            .await
            .unwrap();
        conn.establish(&root).await.unwrap();
        loser_started_rx.await.unwrap();
        tokio::time::timeout(Duration::from_millis(200), loser_cancelled_rx)
            .await
            .expect("losing candidate worker must cancel when winner completes")
            .unwrap();
        assert_eq!(conn.remote_addr(), Some("192.0.2.1:443".parse().unwrap()));
        assert!(!winner_cancelled.load(Ordering::SeqCst));

        drop(conn);
        tokio::time::timeout(Duration::from_millis(200), root.wait())
            .await
            .expect("owner context must become idle after winner drops");
    }
}
