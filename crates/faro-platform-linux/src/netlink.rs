//! Questions to the kernel over netlink: who is at the other end of a Unix
//! socket (`sock_diag(7)`, for [`crate::session_programs`]), and which
//! interfaces, routes and routing rules there are (`rtnetlink(7)`, for
//! [`crate::tamper`]). Reading only.
//!
//! What the kernel answers is parsed on every OS; asking it is Linux only.

/// The attributes in `bytes`: type and value. Ends at the first that doesn't
/// fit. The flags in the upper bits of a type are taken off.
pub fn attributes(mut bytes: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let len = usize::from(u16_at(bytes, 0)?);
        let kind = u16_at(bytes, 2)? & 0x3fff;
        let value = bytes.get(4..len)?;
        bytes = bytes.get(aligned(len)..).unwrap_or_default();
        Some((kind, value))
    })
}

/// The value of the attribute `kind`.
pub fn attribute(bytes: &[u8], kind: u16) -> Option<&[u8]> {
    attributes(bytes).find(|(k, _)| *k == kind).map(|(_, v)| v)
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

/// The four-byte number at `at`.
pub fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// Everything in a netlink message starts at a multiple of four.
fn aligned(len: usize) -> usize {
    len.next_multiple_of(4)
}

#[cfg(target_os = "linux")]
pub use imp::*;

#[cfg(target_os = "linux")]
mod imp {
    use super::{aligned, attribute, u16_at, u32_at};
    use std::io;
    use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

    /// A header: length, type, flags, sequence number, port.
    const HEADER: usize = 16;

    /// The answers of the kernel's subsystem `protocol` to one question
    /// of type `kind`: the body of each. With `all`, everything it has.
    pub fn ask(protocol: i32, kind: u16, all: bool, body: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        let fail = io::Error::last_os_error;
        // SAFETY: a plain system call with integer arguments.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                protocol,
            )
        };
        if raw < 0 {
            return Err(fail());
        }
        // SAFETY: just opened, and nothing else owns it.
        let socket = unsafe { OwnedFd::from_raw_fd(raw) };
        // The kernel answers at once; a limit all the same.
        let limit = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        // SAFETY: an all-zero address is the kernel's, once it has its
        // family. Connected to it, the socket takes messages from it alone.
        let connected = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const limit).cast(),
                std::mem::size_of_val(&limit) as libc::socklen_t,
            );
            let mut kernel: libc::sockaddr_nl = std::mem::zeroed();
            kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            libc::connect(
                socket.as_raw_fd(),
                (&raw const kernel).cast(),
                std::mem::size_of_val(&kernel) as libc::socklen_t,
            )
        };
        if connected != 0 {
            return Err(fail());
        }
        let mut flags = libc::NLM_F_REQUEST;
        if all {
            flags |= libc::NLM_F_DUMP;
        }
        let mut question = Vec::with_capacity(HEADER + body.len());
        question.extend(
            u32::try_from(HEADER + body.len())
                .unwrap_or(0)
                .to_ne_bytes(),
        );
        question.extend(kind.to_ne_bytes());
        question.extend((flags as u16).to_ne_bytes());
        question.extend(1u32.to_ne_bytes());
        question.extend(0u32.to_ne_bytes());
        question.extend(body);
        // SAFETY: the buffer is valid for its length.
        let sent = unsafe {
            libc::send(
                socket.as_raw_fd(),
                question.as_ptr().cast(),
                question.len(),
                0,
            )
        };
        if sent < 0 {
            return Err(fail());
        }
        let mut out = Vec::new();
        let mut buffer = vec![0u8; 256 * 1024];
        loop {
            // SAFETY: the buffer is writable for its length.
            let got = unsafe {
                libc::recv(
                    socket.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    0,
                )
            };
            let got = usize::try_from(got).map_err(|_| fail())?;
            if got == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let mut left = &buffer[..got];
            while let (Some(len), Some(kind)) = (u32_at(left, 0), u16_at(left, 4)) {
                let Some(message) = left.get(HEADER..len as usize) else {
                    return Err(io::ErrorKind::InvalidData.into());
                };
                match i32::from(kind) {
                    libc::NLMSG_DONE => return Ok(out),
                    libc::NLMSG_ERROR => {
                        let code = u32_at(message, 0).unwrap_or(0) as i32;
                        return Err(io::Error::from_raw_os_error(code.saturating_neg()));
                    }
                    _ => out.push(message.to_vec()),
                }
                left = left.get(aligned(len as usize)..).unwrap_or_default();
            }
            if !all {
                return Ok(out);
            }
        }
    }

    /// The socket at the other end of the connected Unix socket `socket`, by
    /// the number `/proc/<pid>/fd` calls it (`socket:[…]`). 0 while nobody
    /// has accepted the connection, and once the other end is closed.
    pub fn unix_peer(socket: BorrowedFd<'_>) -> io::Result<u64> {
        const SOCK_DIAG_BY_FAMILY: u16 = 20;
        const UDIAG_SHOW_PEER: u32 = 4;
        const UNIX_DIAG_PEER: u16 = 2;
        /// `struct unix_diag_msg`, before the attributes.
        const MESSAGE: usize = 16;

        let link = std::fs::read_link(format!("/proc/self/fd/{}", socket.as_raw_fd()))?;
        let own: u32 = link
            .to_str()
            .and_then(|l| l.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok())
            .ok_or(io::ErrorKind::InvalidInput)?;
        // Family and protocol, all states, the socket, what to show, no cookie.
        let mut body = vec![libc::AF_UNIX as u8, 0, 0, 0];
        for n in [u32::MAX, own, UDIAG_SHOW_PEER, u32::MAX, u32::MAX] {
            body.extend(n.to_ne_bytes());
        }
        let answer = ask(libc::NETLINK_SOCK_DIAG, SOCK_DIAG_BY_FAMILY, false, &body)?;
        answer
            .first()
            .and_then(|m| attribute(m.get(MESSAGE..)?, UNIX_DIAG_PEER))
            .and_then(|v| u32_at(v, 0))
            .map(u64::from)
            .ok_or_else(|| io::ErrorKind::NotConnected.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attributes_are_read_up_to_one_that_is_cut_short() {
        let mut bytes = Vec::new();
        let mut add = |len: u16, kind: u16, value: &[u8]| {
            bytes.extend(len.to_ne_bytes());
            bytes.extend(kind.to_ne_bytes());
            bytes.extend(value);
        };
        add(7, 3, b"wg0\0");
        // A nested one, by its flag.
        add(8, 0x8000 | 18, &7u32.to_ne_bytes());
        add(20, 5, b"short");
        let got: Vec<_> = attributes(&bytes).collect();
        assert_eq!(got.len(), 2);
        assert_eq!(attribute(&bytes, 3), Some(&b"wg0"[..]));
        assert_eq!(attribute(&bytes, 18).and_then(|v| u32_at(v, 0)), Some(7));
        assert_eq!(attribute(&bytes, 5), None);
        // Nothing, and a length that can't be.
        assert_eq!(attributes(&[]).count(), 0);
        assert_eq!(attributes(&[0, 0, 1, 0]).count(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_other_end_of_a_socket() {
        use std::os::fd::{AsFd, AsRawFd};
        use std::os::unix::net::{UnixListener, UnixStream};
        let number = |s: &UnixStream| {
            let link = std::fs::read_link(format!("/proc/self/fd/{}", s.as_raw_fd())).unwrap();
            link.to_str().unwrap().to_owned()
        };
        let (a, b) = UnixStream::pair().unwrap();
        let peer = unix_peer(a.as_fd()).unwrap();
        assert_eq!(format!("socket:[{peer}]"), number(&b));

        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("s")).unwrap();
        let a = UnixStream::connect(dir.path().join("s")).unwrap();
        assert_eq!(unix_peer(a.as_fd()).unwrap(), 0, "nobody accepted it");
        let (b, _) = listener.accept().unwrap();
        let peer = unix_peer(a.as_fd()).unwrap();
        assert_eq!(format!("socket:[{peer}]"), number(&b));
        drop(b);
        assert_eq!(unix_peer(a.as_fd()).unwrap(), 0, "it is closed");
    }
}
