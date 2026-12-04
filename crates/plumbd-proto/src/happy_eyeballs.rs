//! RFC 8305 Happy Eyeballs v2 multi-IP TCP dialer.
//!
//! Interleaves IPv6 and IPv4 candidates, staggers subsequent connection attempts
//! by `attempt_delay` (default 250 ms), returns the first connected stream, and
//! immediately cancels all losing attempts via structured child [`Context`]s.

use futures_util::stream::{FuturesUnordered, StreamExt};
use plumbd_core::{BoxFuture, Context, CoreError, Result};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

/// RFC 8305 section 5 recommended connection attempt delay.
pub const DEFAULT_ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// Deduplicate and interleave IPv6 and IPv4 candidates per RFC 8305 section 4,
/// starting with IPv6 when present and alternating families thereafter.
pub fn order_addresses(candidates: impl IntoIterator<Item = IpAddr>) -> Vec<IpAddr> {
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for ip in candidates {
        match ip {
            IpAddr::V6(_) if !v6.contains(&ip) => v6.push(ip),
            IpAddr::V4(_) if !v4.contains(&ip) => v4.push(ip),
            _ => {}
        }
    }
    let mut ordered = Vec::with_capacity(v6.len() + v4.len());
    let mut i6 = v6.into_iter();
    let mut i4 = v4.into_iter();
    loop {
        match (i6.next(), i4.next()) {
            (Some(a), Some(b)) => {
                ordered.push(a);
                ordered.push(b);
            }
            (Some(a), None) => {
                ordered.push(a);
                ordered.extend(i6);
                break;
            }
            (None, Some(b)) => {
                ordered.push(b);
                ordered.extend(i4);
                break;
            }
            (None, None) => break,
        }
    }
    ordered
}

/// Dial `addresses` (already ordered or raw; this function deduplicates and
/// interleaves IPv6/IPv4) on `port` using `dial`, staggering new attempts by
/// `attempt_delay` and starting the next candidate early whenever an active
/// attempt fails.
pub async fn dial_happy_eyeballs<T, F>(
    ctx: &Context,
    addresses: Vec<IpAddr>,
    port: u16,
    attempt_delay: Duration,
    dial: F,
) -> Result<T>
where
    F: Fn(Context, SocketAddr) -> BoxFuture<'static, Result<T>>,
{
    let ordered = order_addresses(addresses);
    if ordered.is_empty() {
        return Err(CoreError::Io(std::io::Error::new(
            std::io::ErrorKind::AddrNotAvailable,
            "no target IP addresses to dial",
        )));
    }
    if ordered.len() == 1 {
        let addr = SocketAddr::new(ordered[0], port);
        return match ctx.run(dial(ctx.clone(), addr)).await {
            Ok(res) => res,
            Err(cause) => Err(CoreError::Cancelled(cause)),
        };
    }

    let (race_ctx, race_cancel) = ctx.child();
    let _cancel_on_drop = race_cancel
        .clone()
        .cancel_on_drop(plumbd_core::CancelCause::Cancelled);

    let mut remaining = ordered.into_iter();
    let mut in_flight: FuturesUnordered<BoxFuture<'static, Result<T>>> = FuturesUnordered::new();

    if let Some(first) = remaining.next() {
        in_flight.push(dial(race_ctx.clone(), SocketAddr::new(first, port)));
    }

    let timer = tokio::time::sleep(attempt_delay);
    tokio::pin!(timer);

    let result = loop {
        let has_more = remaining.len() > 0;
        tokio::select! {
            biased;
            cause = ctx.cancelled() => {
                break Err(CoreError::Cancelled(cause));
            }
            Some(outcome) = in_flight.next() => {
                match outcome {
                    Ok(stream) => break Ok(stream),
                    Err(err) => {
                        if let Some(next_ip) = remaining.next() {
                            in_flight.push(dial(race_ctx.clone(), SocketAddr::new(next_ip, port)));
                            timer.as_mut().reset(tokio::time::Instant::now() + attempt_delay);
                        } else if in_flight.is_empty() {
                            break Err(err);
                        }
                    }
                }
            }
            () = &mut timer, if has_more => {
                if let Some(next_ip) = remaining.next() {
                    in_flight.push(dial(race_ctx.clone(), SocketAddr::new(next_ip, port)));
                    timer.as_mut().reset(tokio::time::Instant::now() + attempt_delay);
                }
            }
        }
    };

    race_cancel.cancel();
    drop(in_flight);
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };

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
    }

    #[tokio::test(start_paused = true)]
    async fn staggers_second_family_and_cancels_slow_loser() {
        let (ctx, _cancel) = Context::root();
        let v6_cancelled = Arc::new(AtomicBool::new(false));
        let v6_flag = v6_cancelled.clone();

        let addrs: Vec<IpAddr> = vec!["2001:db8::1".parse().unwrap(), "192.0.2.1".parse().unwrap()];
        let winner =
            dial_happy_eyeballs(&ctx, addrs, 443, DEFAULT_ATTEMPT_DELAY, move |c, addr| {
                let v6_flag = v6_flag.clone();
                Box::pin(async move {
                    if addr.is_ipv6() {
                        let _guard = c.after_cancel(move |_| {
                            v6_flag.store(true, Ordering::SeqCst);
                        });
                        // Black-holed IPv6 stalls past the 250ms stagger delay.
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        Ok(addr)
                    } else {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        Ok(addr)
                    }
                })
            })
            .await
            .unwrap();

        assert_eq!(winner, "192.0.2.1:443".parse::<SocketAddr>().unwrap());
        assert!(v6_cancelled.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn starts_next_candidate_immediately_when_first_fails() {
        let (ctx, _cancel) = Context::root();
        let start = tokio::time::Instant::now();
        let addrs: Vec<IpAddr> = vec!["2001:db8::1".parse().unwrap(), "192.0.2.1".parse().unwrap()];
        let winner = dial_happy_eyeballs(&ctx, addrs, 443, DEFAULT_ATTEMPT_DELAY, |_c, addr| {
            Box::pin(async move {
                if addr.is_ipv6() {
                    Err(CoreError::Io(std::io::Error::from(
                        std::io::ErrorKind::NetworkUnreachable,
                    )))
                } else {
                    Ok(addr)
                }
            })
        })
        .await
        .unwrap();
        assert_eq!(winner, "192.0.2.1:443".parse::<SocketAddr>().unwrap());
        assert_eq!(start.elapsed(), Duration::ZERO);
    }
}
