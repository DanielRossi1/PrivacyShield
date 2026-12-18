//! DNS filtering over a TUN device (Android `VpnService`, or a Linux tun).
//!
//! The VPN routes only the fake resolver address (e.g. 10.111.222.1/32) into
//! the tunnel, so the only packets we see are DNS queries; upstream sockets
//! opened here use the normal network and never loop back into the tunnel.

use super::server::{decide, forward_udp};
use super::wire::{parse_query, servfail};
use privacyshield_core::Shield;
use std::net::{Ipv4Addr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpPacket {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: Vec<u8>,
}

/// Parses an IPv4/UDP packet. Fragments and other protocols return `None`.
pub fn parse_ipv4_udp(pkt: &[u8]) -> Option<UdpPacket> {
    if pkt.len() < 28 || pkt[0] >> 4 != 4 || pkt[9] != 17 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let frag = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3fff;
    if ihl < 20 || total > pkt.len() || total < ihl + 8 || frag != 0 {
        return None;
    }
    let udp = &pkt[ihl..total];
    let ulen = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    if ulen < 8 || ulen > udp.len() {
        return None;
    }
    Some(UdpPacket {
        src: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
        dst: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
        src_port: u16::from_be_bytes([udp[0], udp[1]]),
        dst_port: u16::from_be_bytes([udp[2], udp[3]]),
        payload: udp[8..ulen].to_vec(),
    })
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data.chunks(2).map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32).sum();
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds an IPv4/UDP packet (UDP checksum computed, as some stacks drop zero-checksum packets).
pub fn build_ipv4_udp(p: &UdpPacket) -> Vec<u8> {
    let ulen = 8 + p.payload.len();
    let total = 20 + ulen;
    let mut pkt = Vec::with_capacity(total);
    pkt.extend_from_slice(&[0x45, 0]);
    pkt.extend_from_slice(&(total as u16).to_be_bytes());
    pkt.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]); // id, DF, ttl, proto, csum
    pkt.extend_from_slice(&p.src.octets());
    pkt.extend_from_slice(&p.dst.octets());
    let c = checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&c.to_be_bytes());

    let mut udp = Vec::with_capacity(ulen);
    udp.extend_from_slice(&p.src_port.to_be_bytes());
    udp.extend_from_slice(&p.dst_port.to_be_bytes());
    udp.extend_from_slice(&(ulen as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(&p.payload);
    let mut pseudo = Vec::with_capacity(12 + ulen);
    pseudo.extend_from_slice(&p.src.octets());
    pseudo.extend_from_slice(&p.dst.octets());
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&(ulen as u16).to_be_bytes());
    pseudo.extend_from_slice(&udp);
    let mut uc = checksum(&pseudo);
    if uc == 0 {
        uc = 0xffff;
    }
    udp[6..8].copy_from_slice(&uc.to_be_bytes());
    pkt.extend_from_slice(&udp);
    pkt
}

fn reply_to(req: &UdpPacket, payload: Vec<u8>) -> Vec<u8> {
    build_ipv4_udp(&UdpPacket { src: req.dst, dst: req.src, src_port: req.dst_port, dst_port: req.src_port, payload })
}

pub enum TunAction {
    /// Write this packet back to the tunnel immediately.
    Reply(Vec<u8>),
    /// Must be forwarded upstream (slow path, do it off the read loop).
    Forward(UdpPacket),
    Ignore,
}

/// Fast path, no network I/O.
pub fn handle_packet(shield: &Shield, pkt: &[u8]) -> TunAction {
    let Some(udp) = parse_ipv4_udp(pkt) else { return TunAction::Ignore };
    if udp.dst_port != 53 {
        return TunAction::Ignore;
    }
    match decide(shield, &udp.payload) {
        Some(answer) => TunAction::Reply(reply_to(&udp, answer)),
        None => TunAction::Forward(udp),
    }
}

/// Slow path: resolve upstream and build the reply packet.
pub fn forward_packet(req: &UdpPacket, upstreams: &[SocketAddr]) -> Option<Vec<u8>> {
    let resp = forward_udp(&req.payload, upstreams)
        .or_else(|| parse_query(&req.payload).map(|q| servfail(&req.payload, &q)))?;
    Some(reply_to(req, resp))
}

/// Blocking read loop on a TUN file descriptor until it is closed or `stop` is set.
#[cfg(unix)]
pub fn run_tun_loop(
    shield: std::sync::Arc<Shield>,
    fd: std::os::fd::RawFd,
    upstreams: Vec<SocketAddr>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
) -> std::io::Result<()> {
    use std::io::{Read, Write};
    use std::os::fd::FromRawFd;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    // SAFETY: the caller transfers ownership of a valid, open TUN fd.
    let file = Arc::new(unsafe { std::fs::File::from_raw_fd(fd) });
    let upstreams = Arc::new(upstreams);
    let mut buf = vec![0u8; 32 * 1024];
    while !stop.load(Ordering::Relaxed) {
        let n = match (&*file).read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(20));
                continue;
            }
            Err(e) => return Err(e),
        };
        match handle_packet(&shield, &buf[..n]) {
            TunAction::Reply(p) => {
                let _ = (&*file).write(&p);
            }
            TunAction::Forward(req) => {
                let (file, upstreams) = (file.clone(), upstreams.clone());
                std::thread::spawn(move || {
                    if let Some(p) = forward_packet(&req, &upstreams) {
                        let _ = (&*file).write(&p);
                    }
                });
            }
            TunAction::Ignore => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::wire::{build_query, TYPE_A};
    use crate::rules::EmbeddedRules;
    use privacyshield_core::SystemClock;
    use std::sync::Arc;

    fn query_packet(name: &str) -> Vec<u8> {
        build_ipv4_udp(&UdpPacket {
            src: Ipv4Addr::new(10, 111, 222, 2),
            dst: Ipv4Addr::new(10, 111, 222, 1),
            src_port: 40000,
            dst_port: 53,
            payload: build_query(3, name, TYPE_A),
        })
    }

    #[test]
    fn roundtrip_and_checksums() {
        let pkt = query_packet("a.b");
        assert_eq!(checksum(&pkt[..20]), 0, "valid IPv4 header checksum");
        let p = parse_ipv4_udp(&pkt).unwrap();
        assert_eq!(p.dst_port, 53);
        assert_eq!(build_ipv4_udp(&p), pkt);
    }

    #[test]
    fn blocked_reply_is_swapped() {
        let shield = Shield::builder(Arc::new(SystemClock)).source(EmbeddedRules).build();
        let TunAction::Reply(r) = handle_packet(&shield, &query_packet("sentry.io")) else { panic!("should block") };
        let p = parse_ipv4_udp(&r).unwrap();
        assert_eq!(p.src, Ipv4Addr::new(10, 111, 222, 1));
        assert_eq!(p.dst_port, 40000);
        assert!(matches!(handle_packet(&shield, &query_packet("example.org")), TunAction::Forward(_)));
        assert!(matches!(handle_packet(&shield, &[0u8; 10]), TunAction::Ignore));
    }
}
