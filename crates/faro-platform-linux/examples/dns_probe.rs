//! Says which program answers name lookups on this computer, and how Faro
//! would point it at its own filter (LINUX.md §18, spike L11). It only reads:
//!
//!     sudo target/debug/examples/dns_probe
//!
//! No address and no name of a network, a server or a website is printed:
//! servers only as "Faro's", "systemd-resolved's" or "the network's (2)". As
//! an ordinary user it works too, but can't see what Faro kept.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("dns_probe: Linux only");
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    use std::path::Path;
    let dns = faro_platform_linux::dns::LinuxSystemDns::of_this_computer(Path::new(
        faro_platform_linux::layout::STATE_DIR,
    ));
    match dns.look() {
        Ok(look) => {
            print!("{look}");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("dns_probe: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
