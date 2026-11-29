//! What the encrypted-DNS firewall drops (BLOCKING.md §8.3), in plain Rust:
//! TCP and UDP to ports 443 and 853 on known public resolvers
//! (`faro_dnsfilter::RESOLVER_ADDRS`, which the caller passes in). A
//! browser whose DNS over HTTPS, TLS or QUIC to one of them fails falls
//! back to system DNS, and so to Faro. `super::wfp` turns a
//! [`FirewallSpec`] into WFP filters.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// DNS over HTTPS (TCP, and UDP for HTTP/3) and DNS over TLS / QUIC.
pub const ENCRYPTED_DNS_PORTS: [u16; 2] = [443, 853];
/// TCP and UDP.
pub const PROTOCOLS: [u8; 2] = [PROTO_TCP, PROTO_UDP];
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

/// Connections to drop: to any of the addresses, on any of the ports, over
/// any of the protocols.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FirewallSpec {
    pub v4: Vec<Ipv4Addr>,
    pub v6: Vec<Ipv6Addr>,
    pub ports: Vec<u16>,
    pub protocols: Vec<u8>,
}

impl FirewallSpec {
    /// Drop encrypted DNS (TCP and UDP, 443 and 853) to `addrs`. IPv4-mapped
    /// IPv6 addresses count as IPv4; duplicates go, and so do addresses
    /// that could only ever be this computer or nothing (loopback,
    /// unspecified), so the rules never touch Faro's own resolver.
    pub fn encrypted_dns(addrs: &[IpAddr]) -> Self {
        Self::new(addrs, &ENCRYPTED_DNS_PORTS, &PROTOCOLS)
    }

    /// Drop `protocols` to `ports` on `addrs` (tests use it with a
    /// documentation address).
    pub fn new(addrs: &[IpAddr], ports: &[u16], protocols: &[u8]) -> Self {
        let mut v4: Vec<Ipv4Addr> = Vec::new();
        let mut v6: Vec<Ipv6Addr> = Vec::new();
        for ip in addrs {
            let ip = match ip {
                IpAddr::V6(a) => a.to_ipv4_mapped().map_or(*ip, IpAddr::V4),
                v4 => *v4,
            };
            if ip.is_loopback() || ip.is_unspecified() {
                continue;
            }
            match ip {
                IpAddr::V4(a) if !v4.contains(&a) => v4.push(a),
                IpAddr::V6(a) if !v6.contains(&a) => v6.push(a),
                _ => {}
            }
        }
        let mut ports = ports.to_vec();
        ports.sort_unstable();
        ports.dedup();
        let mut protocols = protocols.to_vec();
        protocols.sort_unstable();
        protocols.dedup();
        Self {
            v4,
            v6,
            ports,
            protocols,
        }
    }

    /// Whether nothing would be dropped.
    pub fn is_empty(&self) -> bool {
        (self.v4.is_empty() && self.v6.is_empty())
            || self.ports.is_empty()
            || self.protocols.is_empty()
    }

    /// Whether a connection to `ip:port` over `protocol` is dropped: the
    /// model the WFP filters implement (conditions on the same field are
    /// OR'ed, different fields AND'ed).
    pub fn drops(&self, ip: IpAddr, port: u16, protocol: u8) -> bool {
        let ip = match ip {
            IpAddr::V6(a) => a.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        let addr = match ip {
            IpAddr::V4(a) => self.v4.contains(&a),
            IpAddr::V6(a) => self.v6.contains(&a),
        };
        addr && self.ports.contains(&port) && self.protocols.contains(&protocol)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn builds_the_list() {
        let addrs = [
            ip("8.8.8.8"),
            ip("2001:4860:4860::8888"),
            ip("::ffff:1.1.1.1"),
            ip("1.1.1.1"),
            ip("8.8.8.8"),
            ip("127.0.0.1"),
            ip("::1"),
            ip("0.0.0.0"),
        ];
        let s = FirewallSpec::encrypted_dns(&addrs);
        assert_eq!(
            s.v4,
            [
                "8.8.8.8".parse::<Ipv4Addr>().unwrap(),
                "1.1.1.1".parse().unwrap()
            ]
        );
        assert_eq!(s.v6, ["2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap()]);
        assert_eq!(s.ports, [443, 853]);
        assert_eq!(s.protocols, [6, 17]);
        assert!(!s.is_empty());
    }

    #[test]
    fn drops_only_encrypted_dns_to_listed_resolvers() {
        let s = FirewallSpec::encrypted_dns(&[ip("8.8.8.8"), ip("2606:4700:4700::1111")]);
        for proto in [PROTO_TCP, PROTO_UDP] {
            for port in [443, 853] {
                assert!(s.drops(ip("8.8.8.8"), port, proto));
                assert!(s.drops(ip("::ffff:8.8.8.8"), port, proto));
                assert!(s.drops(ip("2606:4700:4700::1111"), port, proto));
            }
            // Plain DNS to the same resolver is filtered by Faro, not dropped.
            assert!(!s.drops(ip("8.8.8.8"), 53, proto));
        }
        assert!(!s.drops(ip("8.8.4.4"), 443, PROTO_TCP));
        assert!(!s.drops(ip("8.8.8.8"), 443, 1));
        // Faro's own resolver is never in the list.
        assert!(!s.drops(ip("127.0.0.1"), 853, PROTO_TCP));
    }

    #[test]
    fn empty_lists() {
        assert!(FirewallSpec::encrypted_dns(&[]).is_empty());
        assert!(FirewallSpec::encrypted_dns(&[ip("127.0.0.1")]).is_empty());
        assert!(FirewallSpec::new(&[ip("8.8.8.8")], &[], &PROTOCOLS).is_empty());
    }
}
