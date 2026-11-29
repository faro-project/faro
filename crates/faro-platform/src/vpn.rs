//! The part of the VPN context signal (`TamperSignal::VpnActive`) the
//! macOS and Windows agents share. Each OS crate decides which interfaces
//! look like a tunnel; both count one only when it carries an address that
//! routes somewhere.

use std::net::IpAddr;

/// Whether `addr` on a tunnel interface means traffic can be routed through
/// it. An unspecified, loopback or link-local address (IPv4 `169.254/16`,
/// IPv6 `fe80::/10`) doesn't: operating systems give idle tunnels and
/// virtual adapters those on their own.
pub fn is_routable_tunnel_addr(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => !v4.is_unspecified() && !v4.is_loopback() && !v4.is_link_local(),
        IpAddr::V6(v6) => {
            let link_local = (v6.segments()[0] & 0xffc0) == 0xfe80;
            !v6.is_unspecified() && !v6.is_loopback() && !link_local
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_addresses_that_route_count() {
        for a in [
            "10.8.0.2",
            "100.64.0.1",
            "203.0.113.9",
            "fd00::2",
            "2001:db8::1",
        ] {
            assert!(is_routable_tunnel_addr(&a.parse().unwrap()), "{a}");
        }
        for a in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.1",
            "::",
            "::1",
            "fe80::1",
            "febf::1",
        ] {
            assert!(!is_routable_tunnel_addr(&a.parse().unwrap()), "{a}");
        }
        // Just past fe80::/10.
        assert!(is_routable_tunnel_addr(&"fec0::1".parse().unwrap()));
    }
}
