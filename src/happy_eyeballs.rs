//! implementation of happy eyeballs v2

use std::cmp::Reverse;
use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};

use anyhow::{anyhow, Context, Result};
use dns_lookup::{getaddrinfo, AddrFamily, AddrInfoHints, SockType};
use futures_util::{stream::FuturesUnordered, StreamExt};
use if_addrs::IfAddr;
use tokio::net::TcpStream;
use tokio::time::{sleep_until, timeout, Duration, Instant};

/// [RFC 8305 §3](https://www.rfc-editor.org/rfc/rfc8305#section-3):
///
/// > If a positive A response is received first due to reordering, the client SHOULD
/// > wait a short time for the AAAA response to ensure that preference is
/// > given to IPv6 (it is common for the AAAA response to follow the A
/// > response by a few milliseconds).  This delay will be referred to as
/// > the "Resolution Delay".  The recommended value for the Resolution
/// > Delay is 50 milliseconds.
const RESOLUTION_DELAY: Duration = Duration::from_millis(50);

/// [RFC 8305 §5](https://www.rfc-editor.org/rfc/rfc8305#section-5):
///
/// > A simple implementation can have a fixed delay for how long to wait
/// > before starting the next connection attempt.  This delay is referred
/// > to as the "Connection Attempt Delay".  One recommended value for a
/// > default delay is 250 milliseconds.
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

/// [RFC 8305 §5](https://www.rfc-editor.org/rfc/rfc8305#section-5):
///
/// > The Connection Attempt Delay MUST have a lower bound, especially if
/// > it is computed using historical data.  More specifically, a
/// > subsequent connection MUST NOT be started within 10 milliseconds of
/// > the previous attempt.  The recommended minimum value is 100
/// > milliseconds, which is referred to as the "Minimum Connection Attempt
/// > Delay".  This minimum value is required to avoid congestion collapse
/// > in the presence of high packet-loss rates.  The Connection Attempt
/// > Delay SHOULD have an upper bound, referred to as the "Maximum
/// > Connection Attempt Delay".  The current recommended value is 2
/// > seconds.
const MIN_DELAY: Duration = Duration::from_millis(100);

// Local timeout for each TCP connect attempt. RFC 8305 doesn't set one.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

pub(crate) async fn connect(edge: &str) -> Result<TcpStream> {
    if let Ok(addr) = edge.parse::<SocketAddr>() {
        return attempt(addr, TcpStream::connect(addr)).await;
    }
    let (host, port) = edge.rsplit_once(':').context("missing port")?;
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let port = port.parse().context("invalid port")?;
    race(
        resolve(host, port, AddrFamily::Inet6),
        resolve(host, port, AddrFamily::Inet),
        TcpStream::connect,
    )
    .await
}

type Candidates = VecDeque<(Rank, SocketAddr)>;

async fn resolve(host: &str, port: u16, family: AddrFamily) -> Result<Candidates> {
    let host = host.to_owned();
    tokio::task::spawn_blocking(move || {
        let hints = AddrInfoHints {
            address: family.into(),
            socktype: SockType::Stream.into(),
            ..Default::default()
        };
        let entries = getaddrinfo(Some(&host), None, Some(hints)).context("resolve edge")?;
        let addrs = entries
            .map(|entry| {
                let mut addr = entry?.sockaddr;
                addr.set_port(port);
                Ok(addr)
            })
            .collect::<Result<Vec<_>>>()?;
        let interfaces = if addrs.len() > 1 {
            if_addrs::get_if_addrs().unwrap_or_default()
        } else {
            Vec::new()
        };
        Ok(rank_addresses(addrs, |addr| {
            let ip = route_source(addr)?;
            let prefix = interfaces.iter().find_map(|iface| match &iface.addr {
                IfAddr::V4(a) if ip == a.ip => Some(a.prefixlen),
                IfAddr::V6(a) if ip == a.ip => Some(a.prefixlen),
                _ => None,
            });
            Some((ip, prefix.unwrap_or(0)))
        }))
    })
    .await?
}

// This performs a zero-packet kernel route lookup to find the local source IP for `addr`.
fn route_source(addr: SocketAddr) -> Option<IpAddr> {
    let bind = if addr.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind).ok()?;
    socket.connect(addr).ok()?;
    Some(socket.local_addr().ok()?.ip())
}

// Default (precedence, label) from RFC 6724 §2.1.
// A matching source and destination label beats higher precedence (§6, 5–6).
fn policy(ip: IpAddr) -> (u8, u8) {
    let IpAddr::V6(v6) = ip else { return (35, 4) };
    match v6.segments() {
        [0, 0, 0, 0, 0, 0, 0, 1] => (50, 0),
        [0, 0, 0, 0, 0, 0xffff, ..] => (35, 4),
        [0x2002, ..] => (30, 2),
        [0x2001, 0, ..] => (5, 5),
        [0xfc00..=0xfdff, ..] => (3, 13),
        [0, 0, 0, 0, 0, 0, ..] => (1, 3),
        [0xfec0..=0xfeff, ..] => (1, 11),
        [0x3ffe, ..] => (1, 12),
        _ => (40, 1),
    }
}

fn scope(ip: IpAddr) -> u8 {
    match ip.to_canonical() {
        IpAddr::V4(v4) if v4.is_link_local() || v4.is_loopback() => 2,
        IpAddr::V6(v6) if v6.is_unicast_link_local() || v6.is_loopback() => 2,
        IpAddr::V6(v6) if v6.is_multicast() => v6.octets()[1] & 0xf,
        IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfec0 => 5,
        _ => 14,
    }
}

// Field order follows RFC 6724 §6. We skip rules 3, 4 and 7 because we
// lack reliable data on deprecated addresses, home addresses and tunnels.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
struct Rank {
    usable: bool,
    matching_scope: bool,
    matching_label: bool,
    precedence: u8,
    scope: Reverse<u8>,
}

// Count matching bits only up to the source prefix length (RFC 6724 §2.2).
fn common_prefix(src: IpAddr, dst: IpAddr, prefix: u8) -> u8 {
    let bits = match (src, dst) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)).leading_zeros(),
        (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)).leading_zeros(),
        _ => 0,
    };
    prefix.min(bits as u8)
}

fn rank_addresses(
    addrs: impl IntoIterator<Item = SocketAddr>,
    source: impl Fn(SocketAddr) -> Option<(IpAddr, u8)>,
) -> Candidates {
    let mut seen = HashSet::new();
    let mut ranked = Vec::new();
    for addr in addrs {
        if !seen.insert(addr) {
            continue;
        }
        let src = source(addr);
        let (precedence, label) = policy(addr.ip());
        let dst_scope = scope(addr.ip());
        let rank = Rank {
            usable: src.is_some(),
            matching_scope: src.is_some_and(|(ip, _)| scope(ip) == dst_scope),
            matching_label: src.is_some_and(|(ip, _)| policy(ip).1 == label),
            precedence,
            scope: Reverse(dst_scope),
        };
        let prefix = src.map_or(0, |(ip, len)| common_prefix(ip, addr.ip(), len));
        ranked.push((rank, prefix, addr));
    }
    // Prefix length only breaks ties within a family. Keep the resolver's
    // order for any remaining ties (RFC 6724 §6, rules 9–10).
    ranked.sort_by_key(|&(rank, prefix, _)| Reverse((rank, prefix)));
    ranked
        .into_iter()
        .map(|(rank, _, addr)| (rank, addr))
        .collect()
}

async fn attempt<T>(addr: SocketAddr, dial: impl Future<Output = io::Result<T>>) -> Result<T> {
    timeout(CONNECT_TIMEOUT, dial)
        .await
        .map_err(|_| anyhow!("dial {addr}: timeout"))?
        .with_context(|| format!("dial {addr}"))
}

async fn race<T, F: Future<Output = io::Result<T>>>(
    ipv6: impl Future<Output = Result<Candidates>>,
    ipv4: impl Future<Output = Result<Candidates>>,
    mut dial: impl FnMut(SocketAddr) -> F,
) -> Result<T> {
    tokio::pin!(ipv6, ipv4);
    let (mut resolving6, mut resolving4) = (true, true);
    let (mut v6, mut v4) = (Candidates::new(), Candidates::new());
    let mut pending = FuturesUnordered::new();
    let mut last_start = Instant::now();
    let mut next = last_start;
    let mut last_was_v6 = None;
    let mut last_error = None;

    loop {
        tokio::select! {
            biased;
            Some(result) = pending.next(), if !pending.is_empty() => match result {
                Ok(stream) => return Ok(stream),
                // The failure might be from an earlier attempt, so time the
                // next one from the last start, not from the failure.
                Err(err) => {
                    last_error = Some(err);
                    next = last_start + MIN_DELAY;
                }
            },
            result = &mut ipv6, if resolving6 => {
                resolving6 = false;
                if last_was_v6.is_none() {
                    next = Instant::now();
                }
                match result {
                    Ok(addrs) => v6 = addrs,
                    Err(err) => { last_error.get_or_insert(err); }
                }
            },
            result = &mut ipv4, if resolving4 => {
                resolving4 = false;
                match result {
                    Ok(addrs) => v4 = addrs,
                    Err(err) => { last_error.get_or_insert(err); }
                }
                if resolving6 && !v4.is_empty() {
                    next = Instant::now() + RESOLUTION_DELAY;
                }
            },
            _ = sleep_until(next), if !v6.is_empty() || !v4.is_empty() => {
                // When both families are ready, start with the higher rank
                // (IPv6 on a tie), then alternate (RFC 8305 §4).
                let take_v6 = match (v6.front(), v4.front()) {
                    (Some((a, _)), Some((b, _))) => last_was_v6.map_or(a >= b, |v6: bool| !v6),
                    _ => !v6.is_empty(),
                };
                let queue = if take_v6 { &mut v6 } else { &mut v4 };
                let (_, addr) = queue.pop_front().unwrap();
                last_was_v6 = Some(take_v6);
                last_start = Instant::now();
                next = last_start + ATTEMPT_DELAY;
                pending.push(attempt(addr, dial(addr)));
            },
            else => return Err(last_error.unwrap_or_else(|| anyhow!("no address"))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, ready};

    async fn answers(ips: &[&str], delay_ms: u64) -> Result<Candidates> {
        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        Ok(rank_addresses(
            ips.iter().map(|ip| ip.parse().unwrap()),
            |a| Some((a.ip(), 0)),
        ))
    }

    #[tokio::test(start_paused = true)]
    async fn late_ipv6_joins_the_race_and_duplicates_are_skipped() {
        let start = Instant::now();
        let mut launches = Vec::new();
        let winner = race(
            answers(&["[::1]:1", "[::1]:2"], 150),
            answers(&["127.0.0.1:3", "127.0.0.1:3", "127.0.0.1:4"], 0),
            |addr| {
                launches.push((addr.port(), start.elapsed().as_millis()));
                async move {
                    if addr.port() == 2 {
                        Ok(addr)
                    } else {
                        pending().await
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(winner.port(), 2);
        assert_eq!(launches, [(3, 50), (1, 300), (4, 550), (2, 800)]);
    }

    #[tokio::test(start_paused = true)]
    async fn ipv6_refusal_accelerates_ipv4() {
        let start = Instant::now();
        let mut launches = Vec::new();
        race(
            answers(&["[::1]:1"], 20),
            answers(&["127.0.0.1:2"], 0),
            |addr| {
                launches.push((addr.port(), start.elapsed().as_millis()));
                ready(if addr.is_ipv6() {
                    Err(io::ErrorKind::ConnectionRefused.into())
                } else {
                    Ok(())
                })
            },
        )
        .await
        .unwrap();
        assert_eq!(launches, [(1, 20), (2, 120)]);
    }

    #[tokio::test(start_paused = true)]
    async fn older_failure_respects_minimum_since_latest_launch() {
        let start = Instant::now();
        let mut launches = Vec::new();
        race(
            answers(&["[::1]:1", "[::1]:3"], 0),
            answers(&["127.0.0.1:2"], 0),
            |addr| {
                launches.push((addr.port(), start.elapsed().as_millis()));
                async move {
                    match addr.port() {
                        1 => {
                            tokio::time::sleep(Duration::from_millis(270)).await;
                            Err(io::ErrorKind::ConnectionRefused.into())
                        }
                        2 => pending().await,
                        _ => Ok(()),
                    }
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(launches, [(1, 0), (2, 250), (3, 350)]);
    }

    #[tokio::test(start_paused = true)]
    async fn single_family_exhausts_all_attempts() {
        let start = Instant::now();
        let err = race(
            answers(&[], 0),
            answers(&["127.0.0.1:1", "127.0.0.1:2"], 0),
            |_| pending::<io::Result<()>>(),
        )
        .await
        .unwrap_err();
        assert_eq!(start.elapsed(), CONNECT_TIMEOUT + ATTEMPT_DELAY);
        assert!(err.to_string().contains("127.0.0.1:2: timeout"));
    }

    #[tokio::test(start_paused = true)]
    async fn first_usable_answer_does_not_wait_for_both_families() {
        let start = Instant::now();
        let addr = race(answers(&["[::1]:1"], 0), pending(), |addr| ready(Ok(addr)))
            .await
            .unwrap();
        assert!(addr.is_ipv6());
        assert_eq!(start.elapsed(), Duration::ZERO);
        let addr = race(answers(&[], 15), answers(&["127.0.0.1:2"], 0), |addr| {
            ready(Ok(addr))
        })
        .await
        .unwrap();
        assert!(addr.is_ipv4());
        assert_eq!(start.elapsed(), Duration::from_millis(15));
    }

    #[tokio::test(start_paused = true)]
    async fn usable_ipv4_beats_unroutable_ipv6_and_low_precedence_ula() {
        let v6 = rank_addresses(
            [
                "[2001:db8::1]:1".parse().unwrap(),
                "[fd00::1]:2".parse().unwrap(),
            ],
            |a| (a.port() == 2).then_some((a.ip(), 64)),
        );
        let addr = race(ready(Ok(v6)), answers(&["192.0.2.1:3"], 0), |addr| {
            ready(Ok(addr))
        })
        .await
        .unwrap();
        assert!(addr.is_ipv4());
    }

    #[test]
    fn prefix_matching_stops_at_the_subnet_boundary() {
        let source = "2001:db8:1::1".parse().unwrap();
        let ranked = rank_addresses(
            [
                "[2001:db8:2::1]:1",
                "[2001:db8:1::ffff]:2",
                "[2001:db8:1::2]:3",
            ]
            .map(|addr| addr.parse().unwrap()),
            |_| Some((source, 64)),
        );
        let ports: Vec<_> = ranked.iter().map(|(_, addr)| addr.port()).collect();
        assert_eq!(ports, [2, 3, 1]);
    }

    #[tokio::test]
    async fn connects_to_localhost_and_literal() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        for host in [format!("localhost:{}", addr.port()), addr.to_string()] {
            let stream = connect(&host).await.unwrap();
            assert_eq!(stream.peer_addr().unwrap(), addr);
        }
    }
}
