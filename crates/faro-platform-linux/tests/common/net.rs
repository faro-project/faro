//! A network made by hand, for what is tried in a network namespace of its
//! own: interfaces, addresses and routes over rtnetlink, so that no `ip`
//! program is needed. Also used by `examples/nft_probe.rs`.
//!
//! Everything here acts on the network of the thread that calls it. Whoever
//! calls it makes sure that this isn't the computer's own.

#![allow(dead_code)] // each user has its own part

use std::ffi::CString;
use std::io;
use std::net::IpAddr;
use std::os::fd::{AsRawFd, BorrowedFd};

use faro_platform_linux::netlink::{attribute_bytes, nested_bytes, Socket};

const ACK: u16 = libc::NLM_F_ACK as u16;
const CREATE: u16 = ACK | libc::NLM_F_CREATE as u16 | libc::NLM_F_REPLACE as u16;

fn change(kind: u16, flags: u16, body: &[u8]) -> io::Result<()> {
    Socket::open(libc::NETLINK_ROUTE)?.ask(kind, false, flags, body)?;
    Ok(())
}

fn index(interface: &str) -> io::Result<u32> {
    let name = CString::new(interface)?;
    // SAFETY: a string that ends with 0.
    match unsafe { libc::if_nametoindex(name.as_ptr()) } {
        0 => Err(io::Error::last_os_error()),
        n => Ok(n),
    }
}

/// `struct ifinfomsg`: the interface, and which flags to change to what.
fn interface_header(index: u32, up: bool) -> Vec<u8> {
    let up = if up { libc::IFF_UP as u32 } else { 0 };
    [0, index, up, up].map(u32::to_ne_bytes).concat()
}

fn octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

fn family(ip: IpAddr) -> u8 {
    (if ip.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    }) as u8
}

pub fn up(interface: &str) -> io::Result<()> {
    change(
        libc::RTM_NEWLINK,
        ACK,
        &interface_header(index(interface)?, true),
    )
}

/// Give `interface` an address, usable at once.
pub fn address(interface: &str, ip: IpAddr, prefix: u8) -> io::Result<()> {
    // Not to be looked for on the network first (IPv6).
    let mut body = vec![family(ip), prefix, libc::IFA_F_NODAD as u8, 0];
    body.extend(index(interface)?.to_ne_bytes());
    body.extend(attribute_bytes(libc::IFA_LOCAL, &octets(ip)));
    body.extend(attribute_bytes(libc::IFA_ADDRESS, &octets(ip)));
    change(libc::RTM_NEWADDR, CREATE, &body)
}

/// Send everything of `gateway`'s family to it.
pub fn default_route(gateway: IpAddr) -> io::Result<()> {
    // Table 254 (main), set by an administrator (4), anywhere, unicast.
    let mut body = vec![family(gateway), 0, 0, 0, 254, 4, 0, 1, 0, 0, 0, 0];
    body.extend(attribute_bytes(libc::RTA_GATEWAY, &octets(gateway)));
    change(libc::RTM_NEWROUTE, CREATE, &body)
}

/// A cable from here to the network `there`: `name` at this end, `peer` at
/// the other.
pub fn cable(name: &str, peer: &str, there: BorrowedFd<'_>) -> io::Result<()> {
    let name_of = |n: &str| attribute_bytes(libc::IFLA_IFNAME, &[n.as_bytes(), &[0]].concat());
    let far = [
        interface_header(0, false),
        name_of(peer),
        attribute_bytes(libc::IFLA_NET_NS_FD, &there.as_raw_fd().to_ne_bytes()),
    ]
    .concat();
    let mut body = interface_header(0, false);
    body.extend(name_of(name));
    body.extend(nested_bytes(
        libc::IFLA_LINKINFO,
        &[
            // Its kind, and the far end (VETH_INFO_PEER).
            attribute_bytes(1, b"veth"),
            nested_bytes(2, &[attribute_bytes(1, &far)]),
        ],
    ));
    let new = ACK | libc::NLM_F_CREATE as u16 | libc::NLM_F_EXCL as u16;
    change(libc::RTM_NEWLINK, new, &body)
}
