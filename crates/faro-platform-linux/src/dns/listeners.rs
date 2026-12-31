//! Which users' programs answer at an address, from the kernel's tables of
//! sockets (`/proc/net/udp` and the like). Pure, on every OS.
//!
//! systemd-resolved's address, `127.0.0.53`, isn't its own by anything but
//! habit: while it is stopped, or told not to listen there, any program can,
//! and `resolv.conf` then sends every lookup to that one. No file changes and
//! nothing is said on the bus. The owner of the socket tells the two apart,
//! since systemd-resolved runs as a user of its own.

use std::net::IpAddr;

/// The kernel's tables, in `/proc/thread-self/net`.
pub const TABLES: [&str; 4] = ["udp", "udp6", "tcp", "tcp6"];

/// One that waits for connections, in the tables of TCP.
const LISTENS: &str = "0A";

/// `C0A80101:0035`: each four bytes as a number of this computer's.
fn address(words: &str) -> Option<(IpAddr, u16)> {
    let (ip, port) = words.split_once(':')?;
    let mut bytes = Vec::new();
    for at in (0..ip.len()).step_by(8) {
        bytes.extend(
            u32::from_str_radix(ip.get(at..at + 8)?, 16)
                .ok()?
                .to_ne_bytes(),
        );
    }
    let ip = match bytes.len() {
        4 => IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?),
        16 => IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?),
        _ => return None,
    };
    Some((ip.to_canonical(), u16::from_str_radix(port, 16).ok()?))
}

/// The users whose programs answer at `port` of any of `at`. `udp`, `tcp`:
/// those tables' text, IPv4 and IPv6 together. A socket for every address
/// counts only where none has the address itself: that one is given the
/// question.
pub fn users(udp: &str, tcp: &str, at: &[IpAddr], port: u16) -> Vec<u32> {
    let mut users = Vec::new();
    for (table, is_tcp) in [(udp, false), (tcp, true)] {
        let all: Vec<(IpAddr, u32)> = table
            .lines()
            .filter_map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                let (ip, its_port) = address(f.get(1)?)?;
                let listens = !is_tcp || *f.get(3)? == LISTENS;
                (listens && its_port == port).then_some((ip, f.get(7)?.parse().ok()?))
            })
            .collect();
        for ip in at {
            // `::` hears IPv4 as well, unless it says otherwise.
            let any = |a: &IpAddr| a.is_unspecified() && (a.is_ipv6() || ip.is_ipv4());
            let own = all.iter().any(|(a, _)| a == ip);
            let those = all
                .iter()
                .filter(|(a, _)| if own { a == ip } else { any(a) });
            users.extend(those.map(|(_, user)| *user));
        }
    }
    users.sort_unstable();
    users.dedup();
    users
}

#[cfg(all(test, target_endian = "little"))]
mod tests {
    use super::*;

    const HEAD: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n";

    fn line(at: &str, state: &str, user: u32) -> String {
        format!("  123: {at} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000 {user:5}        0 4242 2 0000000000000000 0\n")
    }

    #[test]
    fn whose_program_answers() {
        const STUB: &str = "3500007F:0035";
        const MAPPED: &str = "0000000000000000FFFF00003500007F:0035";
        const ALL: &str = "00000000:0035";
        const ALL_V6: &str = "00000000000000000000000000000000:0035";
        type Socket = (&'static str, u32);
        let table: &[(&str, &[Socket], &[u32])] = &[
            ("nobody", &[], &[]),
            ("resolved", &[(STUB, 991)], &[991]),
            (
                "its other address, another port, Faro",
                &[
                    ("3600007F:0035", 1),
                    ("3500007F:14E9", 2),
                    ("0100007F:0035", 0),
                ],
                &[],
            ),
            (
                "one for every address is behind",
                &[(STUB, 991), (ALL, 7)],
                &[991],
            ),
            ("and alone it is asked", &[(ALL, 7)], &[7]),
            ("over IPv6's", &[(ALL_V6, 7)], &[7]),
            ("the address as IPv6 has it", &[(MAPPED, 7)], &[7]),
            ("two at once", &[(STUB, 991), (STUB, 0)], &[0, 991]),
        ];
        let at: [IpAddr; 1] = ["127.0.0.53".parse().unwrap()];
        for (what, sockets, want) in table {
            let udp: String = sockets.iter().map(|(a, u)| line(a, "07", *u)).collect();
            assert_eq!(
                users(&format!("{HEAD}{udp}"), HEAD, &at, 53),
                *want,
                "{what}"
            );
            let tcp = udp.replace(" 07 ", " 0A ");
            assert_eq!(users(HEAD, &tcp, &at, 53), *want, "{what}, over TCP");
        }
        // A connection to it, and what is no table.
        assert_eq!(users("", &line(STUB, "01", 5), &at, 53), Vec::<u32>::new());
        assert_eq!(users("a b c\n1: x:y", ":", &at, 53), Vec::<u32>::new());
    }
}
