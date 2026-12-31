//! Tries the encrypted-DNS firewall (LINUX.md §18, spike L12) on this
//! computer's kernel, and changes nothing on the computer: everything happens
//! in a network of the program's own, which is gone when it ends.
//!
//!     sudo target/debug/examples/nft_probe
//!
//! It prints which kernel this is; whether the kernel ties the table to the
//! program (the "owner flag"); whether another socket can delete it; and for
//! an IPv4 and an IPv6 address whether connections to port 443 were dropped
//! and counted, and those to port 80 were not. It ends with 0 if all is as the
//! design wants it, and with 1 if something isn't.
//!
//! Safe to try beside ufw, firewalld or Docker, whose rules it doesn't see.
//! Whether their reloads leave Faro's table alone is for an installed Faro
//! to show.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("nft_probe: Linux only");
}

#[cfg(target_os = "linux")]
#[path = "../tests/common/net.rs"]
mod net;

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use std::process::ExitCode;
    match imp::own_network().and_then(|()| imp::probe()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("nft_probe: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::net;
    use faro_platform::dns::{DohFirewall as _, DOH_PORTS};
    use faro_platform_linux::nft::{NftFirewall, OWNED};
    use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
    use std::time::Duration;

    /// Leave the computer's network. The first thing done, while this is the
    /// only thread: `unshare` moves no other.
    pub fn own_network() -> Result<(), String> {
        let network = || std::fs::read_link("/proc/thread-self/ns/net");
        let outside = network().map_err(|e| format!("cannot tell which network this is: {e}"))?;
        // SAFETY: a plain system call.
        if unsafe { libc::unshare(libc::CLONE_NEWNET) } != 0 {
            let e = std::io::Error::last_os_error();
            return Err(format!(
                "cannot make a network to try it in (as root?): {e}"
            ));
        }
        match network() {
            Ok(inside) if inside != outside => Ok(()),
            _ => Err("still in the computer's own network; nothing was done".into()),
        }
    }

    fn connects(to: SocketAddr) -> bool {
        TcpStream::connect_timeout(&to, Duration::from_millis(1500)).is_ok()
    }

    fn yes(b: bool) -> &'static str {
        if b {
            "yes"
        } else {
            "NO"
        }
    }

    pub fn probe() -> Result<bool, String> {
        let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        println!("kernel: {}", kernel.trim());
        net::up("lo").map_err(|e| format!("the loopback: {e}"))?;
        let mut servers = Vec::new();
        let mut tried: Vec<IpAddr> = Vec::new();
        for (ip, whole) in [("9.9.9.9", 32), ("2620:fe::fe", 128)] {
            let ip: IpAddr = ip.parse().map_err(|_| "an address")?;
            let ready = net::address("lo", ip, whole).and_then(|()| {
                for port in [443, 80] {
                    servers.push(TcpListener::bind((ip, port))?);
                }
                Ok(())
            });
            match ready {
                Ok(()) => tried.push(ip),
                Err(e) if ip.is_ipv6() => println!("IPv6: not on this kernel ({e})"),
                Err(e) => return Err(format!("a server to connect to: {e}")),
            }
        }
        let open = tried.iter().all(|ip| connects((*ip, 443).into()));
        println!("port 443 reached before the firewall: {}", yes(open));

        let firewall = NftFirewall::new();
        let state = firewall
            .install(faro_dnsfilter::RESOLVER_ADDRS, &DOH_PORTS)
            .map_err(|e| format!("the firewall can't be installed: {e}"))?;
        let owned = state.0 == OWNED;
        println!("the table belongs to this program: {}", yes(owned));

        // Another socket: as good as another program.
        let other = NftFirewall::new().remove(None);
        let stays = firewall.dropped() == Ok(Some(0));
        println!("it stays when another one deletes it: {}", yes(stays));
        if !stays {
            // Expected without the owner flag; the rest is tried all the same.
            println!("  (the other one was told: {other:?})");
            firewall
                .install(faro_dnsfilter::RESOLVER_ADDRS, &DOH_PORTS)
                .map_err(|e| format!("the firewall can't be installed again: {e}"))?;
        }

        let mut good = open && owned && stays;
        for ip in tried {
            let count = || firewall.dropped().ok().flatten().unwrap_or(0);
            let family = if ip.is_ipv4() { "IPv4" } else { "IPv6" };
            let before = count();
            let dropped = !connects((ip, 443).into());
            let counted = count() - before;
            let web = connects((ip, 80).into());
            println!(
                "{family}: port 443 dropped: {}, packets counted: {counted}, port 80 open: {}",
                yes(dropped),
                yes(web)
            );
            good &= dropped && counted > 0 && web;
        }
        firewall
            .remove(Some(&state))
            .map_err(|e| format!("the firewall can't be removed: {e}"))?;
        println!("all as it should be: {}", yes(good));
        Ok(good)
    }
}
