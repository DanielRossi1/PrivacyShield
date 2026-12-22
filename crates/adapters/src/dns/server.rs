//! DNS filtering proxy (UDP + TCP). A *driving* adapter: for every query it
//! asks the core for a verdict, answers blocked names locally and forwards
//! everything else to the configured upstream resolvers.

use super::wire::{blocked_response, parse_query, servfail};
use privacyshield_core::Shield;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const MAX_INFLIGHT: usize = 512;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);

/// Firewall mark ("PSHD") put on our own upstream sockets so the system-wide
/// DNS redirect (see [`crate::redirect`]) lets them through instead of looping.
pub const UPSTREAM_MARK: u32 = 0x5053_4844;

/// True while the system-wide DNS capture redirects port 53 into the filter.
/// Set by [`crate::redirect::DnsRedirect`].
static CAPTURE_ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "linux")]
static MARK_FAILURE_LOGGED: AtomicBool = AtomicBool::new(false);

pub fn set_capture_active(active: bool) {
    CAPTURE_ACTIVE.store(active, Ordering::SeqCst);
}

pub fn capture_active() -> bool {
    CAPTURE_ACTIVE.load(Ordering::SeqCst)
}

/// Marks an upstream socket so the capture lets it through. Without the mark
/// (no CAP_NET_ADMIN) there is no capture to loop through, so that is harmless
/// unless the capture is active: then the upstream query must fail instead of
/// looping back into the filter.
fn mark(sock: &socket2::Socket, strict: bool) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        if let Err(e) = sock.set_mark(UPSTREAM_MARK) {
            if strict {
                if !MARK_FAILURE_LOGGED.swap(true, Ordering::Relaxed) {
                    log::error!("cannot mark upstream DNS sockets while capture is active, failing those queries: {e}");
                }
                return Err(e);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (sock, strict);
    Ok(())
}

fn upstream_udp(up: &SocketAddr, strict: bool) -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::for_address(*up), Type::DGRAM, Some(Protocol::UDP))?;
    mark(&s, strict)?;
    let bind: SocketAddr =
        if up.is_ipv4() { ([0, 0, 0, 0], 0).into() } else { (std::net::Ipv6Addr::UNSPECIFIED, 0).into() };
    s.bind(&bind.into())?;
    Ok(s.into())
}

fn upstream_tcp(up: &SocketAddr, strict: bool) -> std::io::Result<TcpStream> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::for_address(*up), Type::STREAM, Some(Protocol::TCP))?;
    mark(&s, strict)?;
    s.connect_timeout(&(*up).into(), UPSTREAM_TIMEOUT)?;
    Ok(s.into())
}

#[derive(Debug, Clone)]
pub struct DnsConfig {
    pub listen: SocketAddr,
    pub upstreams: Vec<SocketAddr>,
}

pub struct DnsServer {
    stop: Arc<AtomicBool>,
    threads: Vec<thread::JoinHandle<()>>,
    pub local_addr: SocketAddr,
}

/// Decide a query: `Some(answer)` if handled locally, `None` if it must be forwarded.
pub fn decide(shield: &Shield, query: &[u8]) -> Option<Vec<u8>> {
    match parse_query(query) {
        Some(q) if shield.resolve(&q.name).is_blocked() => Some(blocked_response(query, &q)),
        _ => None,
    }
}

/// Forward over UDP, trying each upstream in order.
pub fn forward_udp(query: &[u8], upstreams: &[SocketAddr]) -> Option<Vec<u8>> {
    forward_udp_with(query, upstreams, capture_active())
}

/// As [`forward_udp`], `strict` makes an unmarked upstream socket a failure.
pub fn forward_udp_with(query: &[u8], upstreams: &[SocketAddr], strict: bool) -> Option<Vec<u8>> {
    if query.len() < 2 {
        return None;
    }
    for up in upstreams {
        let Ok(sock) = upstream_udp(up, strict) else { continue };
        let _ = sock.set_read_timeout(Some(UPSTREAM_TIMEOUT));
        if sock.connect(up).and_then(|_| sock.send(query)).is_err() {
            continue;
        }
        let mut buf = vec![0u8; 4096];
        while let Ok(n) = sock.recv(&mut buf) {
            // Ignore stray datagrams whose id does not match.
            if n >= 2 && buf[..2] == query[..2] {
                buf.truncate(n);
                return Some(buf);
            }
        }
    }
    None
}

fn forward_tcp(query: &[u8], upstreams: &[SocketAddr], strict: bool) -> Option<Vec<u8>> {
    for up in upstreams {
        let Ok(mut s) = upstream_tcp(up, strict) else { continue };
        let _ = s.set_read_timeout(Some(UPSTREAM_TIMEOUT));
        let mut msg = (query.len() as u16).to_be_bytes().to_vec();
        msg.extend_from_slice(query);
        if s.write_all(&msg).is_err() {
            continue;
        }
        if let Some(resp) = read_tcp_msg(&mut s) {
            return Some(resp);
        }
    }
    None
}

fn read_tcp_msg(s: &mut TcpStream) -> Option<Vec<u8>> {
    let mut len = [0u8; 2];
    s.read_exact(&mut len).ok()?;
    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut buf).ok()?;
    Some(buf)
}

impl DnsServer {
    pub fn start(shield: Arc<Shield>, cfg: DnsConfig) -> std::io::Result<DnsServer> {
        let udp = UdpSocket::bind(cfg.listen)?;
        let local_addr = udp.local_addr()?;
        let tcp = TcpListener::bind(local_addr)?;
        udp.set_read_timeout(Some(Duration::from_millis(500)))?;
        tcp.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let upstreams = Arc::new(cfg.upstreams);
        let inflight = Arc::new(AtomicUsize::new(0));
        let mut threads = Vec::new();

        {
            let (shield, stop, upstreams, inflight) =
                (shield.clone(), stop.clone(), upstreams.clone(), inflight.clone());
            let udp = Arc::new(udp);
            threads.push(thread::Builder::new().name("dns-udp".into()).spawn(move || {
                let mut buf = [0u8; 4096];
                while !stop.load(Ordering::Relaxed) {
                    let Ok((n, peer)) = udp.recv_from(&mut buf) else { continue };
                    if n < 2 {
                        continue; // too short for a DNS header
                    }
                    let query = buf[..n].to_vec();
                    if let Some(answer) = decide(&shield, &query) {
                        let _ = udp.send_to(&answer, peer);
                        continue;
                    }
                    if inflight.load(Ordering::Relaxed) >= MAX_INFLIGHT {
                        continue; // Shed load. The client will retry
                    }
                    inflight.fetch_add(1, Ordering::Relaxed);
                    let (udp, upstreams, inflight) = (udp.clone(), upstreams.clone(), inflight.clone());
                    thread::spawn(move || {
                        let resp = forward_udp_with(&query, &upstreams, capture_active())
                            .or_else(|| parse_query(&query).map(|q| servfail(&query, &q)));
                        if let Some(r) = resp {
                            let _ = udp.send_to(&r, peer);
                        }
                        inflight.fetch_sub(1, Ordering::Relaxed);
                    });
                }
            })?);
        }
        {
            let (stop, upstreams) = (stop.clone(), upstreams.clone());
            threads.push(thread::Builder::new().name("dns-tcp".into()).spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    match tcp.accept() {
                        Ok((mut s, _)) => {
                            let (shield, upstreams) = (shield.clone(), upstreams.clone());
                            thread::spawn(move || {
                                let _ = s.set_nonblocking(false);
                                let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
                                while let Some(q) = read_tcp_msg(&mut s) {
                                    // Same answer as UDP when every upstream fails: SERVFAIL, not a dropped connection.
                                    let resp = decide(&shield, &q)
                                        .or_else(|| forward_tcp(&q, &upstreams, capture_active()))
                                        .or_else(|| parse_query(&q).map(|pq| servfail(&q, &pq)));
                                    let Some(r) = resp else { break };
                                    let mut msg = (r.len() as u16).to_be_bytes().to_vec();
                                    msg.extend_from_slice(&r);
                                    if s.write_all(&msg).is_err() {
                                        break;
                                    }
                                }
                            });
                        }
                        Err(_) => thread::sleep(Duration::from_millis(100)),
                    }
                }
            })?);
        }
        log::info!("DNS filter listening on {local_addr} (udp+tcp)");
        Ok(DnsServer { stop, threads, local_addr })
    }

    pub fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        for t in self.threads {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::wire::{build_query, TYPE_A};
    use crate::rules::EmbeddedRules;
    use privacyshield_core::SystemClock;

    #[test]
    fn short_query_does_not_panic() {
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        let up_addr = upstream.local_addr().unwrap();
        upstream.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        let h = thread::spawn(move || {
            let mut buf = [0u8; 64];
            if let Ok((_, peer)) = upstream.recv_from(&mut buf) {
                let _ = upstream.send_to(&[1, 2, 3, 4], peer);
            }
        });
        assert_eq!(forward_udp(&[0xaa], &[up_addr]), None);
        h.join().unwrap();
    }

    #[test]
    fn tcp_upstream_failure_answers_servfail() {
        // Regression: DNS over TCP dropped the connection when the upstream failed.
        // Upstream: a port nothing listens on, so connecting is refused at once.
        let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
        let shield = Arc::new(Shield::builder(Arc::new(SystemClock)).source(EmbeddedRules).build());
        let srv = DnsServer::start(shield, DnsConfig { listen: "127.0.0.1:0".parse().unwrap(), upstreams: vec![dead] })
            .unwrap();
        let mut s = TcpStream::connect(srv.local_addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let q = build_query(21, "example.org", TYPE_A);
        let mut msg = (q.len() as u16).to_be_bytes().to_vec();
        msg.extend_from_slice(&q);
        s.write_all(&msg).unwrap();
        let r = read_tcp_msg(&mut s).expect("a response, not a closed connection");
        assert_eq!(r[..2], [0, 21], "same query id");
        assert_eq!(r[3] & 0x0f, 2, "RCODE SERVFAIL");
        srv.stop();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unmarked_upstream_fails_only_while_capture_is_active() {
        // Only meaningful where the mark is applied (Linux). Elsewhere the mark is a no-op.
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        let up_addr = upstream.local_addr().unwrap();
        upstream.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
        let q = build_query(5, "example.org", TYPE_A);
        let h = thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = upstream.recv_from(&mut buf) {
                let mut r = buf[..n].to_vec();
                r[2] |= 0x80;
                let _ = upstream.send_to(&r, peer);
            }
        });
        if !mark_would_fail() {
            h.join().unwrap();
            return; // running with CAP_NET_ADMIN: the strict path cannot be exercised
        }
        assert!(forward_udp_with(&q, &[up_addr], true).is_none(), "capture active: no unmarked forwarding");
        assert!(forward_udp_with(&q, &[up_addr], false).is_some(), "capture off: forwarding still works");
        h.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    fn mark_would_fail() -> bool {
        let Ok(s) = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None) else { return true };
        s.set_mark(UPSTREAM_MARK).is_err()
    }

    #[test]
    fn blocks_locally_and_forwards_the_rest() {
        // Fake upstream that answers everything with the query id echoed.
        let upstream = UdpSocket::bind("127.0.0.1:0").unwrap();
        let up_addr = upstream.local_addr().unwrap();
        thread::spawn(move || {
            let mut buf = [0u8; 512];
            while let Ok((n, peer)) = upstream.recv_from(&mut buf) {
                let mut r = buf[..n].to_vec();
                r[2] |= 0x80;
                r[3] = 0x83; // NXDOMAIN marker so we can recognise it
                let _ = upstream.send_to(&r, peer);
            }
        });
        let shield = Arc::new(Shield::builder(Arc::new(SystemClock)).source(EmbeddedRules).build());
        let srv = DnsServer::start(
            shield.clone(),
            DnsConfig { listen: "127.0.0.1:0".parse().unwrap(), upstreams: vec![up_addr] },
        )
        .unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 512];

        client.send_to(&build_query(7, "us.i.posthog.com", TYPE_A), srv.local_addr).unwrap();
        let n = client.recv(&mut buf).unwrap();
        assert_eq!(&buf[n - 4..n], &[0, 0, 0, 0], "blocked → 0.0.0.0");

        client.send_to(&build_query(8, "example.org", TYPE_A), srv.local_addr).unwrap();
        let n = client.recv(&mut buf).unwrap();
        assert_eq!(buf[3], 0x83, "forwarded to upstream");
        assert!(n > 12);

        // TCP path
        let mut s = TcpStream::connect(srv.local_addr).unwrap();
        let q = build_query(9, "webhook.site", TYPE_A);
        let mut msg = (q.len() as u16).to_be_bytes().to_vec();
        msg.extend_from_slice(&q);
        // Balanced level does not include exfil sinks. Switch to strict first.
        use privacyshield_core::{Command, ShieldControl};
        shield.execute(Command::SetLevel { level: privacyshield_core::domain::BlockLevel::Strict });
        s.write_all(&msg).unwrap();
        let r = read_tcp_msg(&mut s).unwrap();
        assert_eq!(&r[r.len() - 4..], &[0, 0, 0, 0]);
        srv.stop();
    }
}
