//! System-wide DNS capture (Linux, nftables).
//!
//! Instead of asking the user to reconfigure the resolver, the daemon redirects
//! every outgoing DNS packet (port 53, UDP and TCP) to its own filter. The
//! filter's upstream sockets carry [`UPSTREAM_MARK`] and are exempt, so there
//! is no loop. systemd-resolved's local stubs (127.0.0.53/54) are left alone:
//! apps keep talking to resolved, and resolved's own upstream queries are what
//! gets captured. DNS over IPv6 and DNS-over-TLS (853) are rejected so clients
//! fall back to plain IPv4 DNS, which we see.
//!
//! The rules live in their own table so they can be removed atomically. The
//! systemd unit removes them in `ExecStopPost` even if the daemon crashes.

use crate::dns::server::{set_capture_active, UPSTREAM_MARK};
use crate::enforce::run;
use privacyshield_core::ports::{PortError, PortResult};

pub const NFT_TABLE: &str = "privacyshield_dns";

/// nftables script that (re)creates the redirect table.
pub fn nft_script(listen_port: u16) -> String {
    format!(
        "table inet {NFT_TABLE}\n\
         delete table inet {NFT_TABLE}\n\
         table inet {NFT_TABLE} {{\n\
         \x20 chain nat_out {{\n\
         \x20   type nat hook output priority -100; policy accept;\n\
         \x20   meta mark {UPSTREAM_MARK:#x} return\n\
         \x20   ip daddr {{ 127.0.0.53, 127.0.0.54 }} return\n\
         \x20   meta nfproto ipv4 udp dport 53 redirect to :{listen_port}\n\
         \x20   meta nfproto ipv4 tcp dport 53 redirect to :{listen_port}\n\
         \x20 }}\n\
         \x20 chain filter_out {{\n\
         \x20   type filter hook output priority 0; policy accept;\n\
         \x20   meta mark {UPSTREAM_MARK:#x} return\n\
         \x20   meta nfproto ipv6 udp dport 53 ip6 daddr != ::1 reject\n\
         \x20   meta nfproto ipv6 tcp dport 53 ip6 daddr != ::1 reject with tcp reset\n\
         \x20   udp dport 853 reject\n\
         \x20   tcp dport 853 reject with tcp reset\n\
         \x20 }}\n\
         }}\n"
    )
}

fn clear_script() -> String {
    format!("table inet {NFT_TABLE}\ndelete table inet {NFT_TABLE}\n")
}

/// Captures all DNS traffic of the machine into the local filter.
pub struct DnsRedirect;

impl DnsRedirect {
    pub fn supported() -> bool {
        cfg!(target_os = "linux")
    }

    pub fn enable(listen_port: u16) -> PortResult<()> {
        if !Self::supported() {
            return Err(PortError("system-wide DNS capture is only automatic on Linux".into()));
        }
        run("nft", &["-f", "-"], Some(&nft_script(listen_port)))?;
        set_capture_active(true);
        crate::enforce::flush_dns_cache();
        Ok(())
    }

    pub fn disable() -> PortResult<()> {
        if !Self::supported() {
            return Ok(());
        }
        run("nft", &["-f", "-"], Some(&clear_script()))?;
        set_capture_active(false);
        crate::enforce::flush_dns_cache();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn script_exempts_marked_sockets_and_resolved_stub() {
        let s = nft_script(53);
        assert!(s.contains("meta mark 0x50534844 return"));
        assert!(s.contains("127.0.0.53"));
        assert!(s.contains("udp dport 53 redirect to :53"));
        assert!(s.contains("udp dport 853 reject"));
        assert!(s.contains("tcp dport 853 reject with tcp reset"));
        assert!(s.starts_with("table inet privacyshield_dns\ndelete table"));
    }
}
