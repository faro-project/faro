//! Questions to the kernel over netlink: who is at the other end of a Unix
//! socket (`sock_diag(7)`, for [`crate::session_programs`]), and which
//! interfaces, routes and routing rules there are (`rtnetlink(7)`, for
//! [`crate::tamper`]). [`crate::nft`] also changes something over it: the
//! one table of the encrypted-DNS firewall.
//!
//! What is sent is put together, and what the kernel answers parsed, on every
//! OS; talking to it is Linux only.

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

/// The bytes of an attribute, filled up to a multiple of four.
///
/// # Panics
///
/// If the value is longer than an attribute can be (65,531 bytes).
pub fn attribute_bytes(kind: u16, value: &[u8]) -> Vec<u8> {
    let len = u16::try_from(4 + value.len()).expect("a value that fits in an attribute");
    let mut out = Vec::with_capacity(aligned(len.into()));
    out.extend(len.to_ne_bytes());
    out.extend(kind.to_ne_bytes());
    out.extend(value);
    out.resize(aligned(out.len()), 0);
    out
}

/// The bytes of an attribute that holds others, with the flag that says so.
pub fn nested_bytes(kind: u16, inner: &[Vec<u8>]) -> Vec<u8> {
    attribute_bytes(NESTED | kind, &inner.concat())
}

const NESTED: u16 = 0x8000;

/// The bytes of a message: its header (length, type, flags, number, and port
/// 0 for the kernel) and `body`.
pub fn message_bytes(kind: u16, flags: u16, number: u32, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(HEADER + body.len()).expect("a message of less than 4 GiB");
    let mut out = Vec::with_capacity(len as usize);
    out.extend(len.to_ne_bytes());
    out.extend(kind.to_ne_bytes());
    out.extend(flags.to_ne_bytes());
    out.extend(number.to_ne_bytes());
    out.extend(0u32.to_ne_bytes());
    out.extend(body);
    out.resize(aligned(out.len()), 0);
    out
}

/// A header: length, type, flags, number, port.
const HEADER: usize = 16;

/// Everything in a netlink message starts at a multiple of four.
fn aligned(len: usize) -> usize {
    len.next_multiple_of(4)
}

#[cfg(target_os = "linux")]
pub use imp::*;

#[cfg(target_os = "linux")]
mod imp {
    use super::{aligned, attribute, message_bytes, u16_at, u32_at, HEADER};
    use std::io;
    use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

    /// What the kernel had to say to one question.
    #[derive(Debug, Default)]
    pub struct Answer {
        /// The body of each message.
        pub messages: Vec<Vec<u8>>,
        /// Something changed while the kernel was listing it all, so the
        /// list may be neither what was nor what is.
        pub changed_meanwhile: bool,
    }

    /// A socket to one of the kernel's subsystems, in the network namespace
    /// of the thread that opens it. The kernel ties what some subsystems make
    /// to it: an owned nftables table is gone when it is closed.
    #[derive(Debug)]
    pub struct Socket {
        fd: OwnedFd,
        /// The number of the last message sent. An answer carries the number
        /// of its question.
        number: u32,
        buffer: Vec<u8>,
    }

    impl Socket {
        pub fn open(protocol: i32) -> io::Result<Socket> {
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
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            // The kernel answers at once; a limit all the same.
            let limit = libc::timeval {
                tv_sec: 5,
                tv_usec: 0,
            };
            // SAFETY: an all-zero address is the kernel's, once it has its
            // family. Connected to it, the socket takes messages from it
            // alone.
            let connected = unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&raw const limit).cast(),
                    std::mem::size_of_val(&limit) as libc::socklen_t,
                );
                let mut kernel: libc::sockaddr_nl = std::mem::zeroed();
                kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
                libc::connect(
                    fd.as_raw_fd(),
                    (&raw const kernel).cast(),
                    std::mem::size_of_val(&kernel) as libc::socklen_t,
                )
            };
            if connected != 0 {
                return Err(fail());
            }
            Ok(Socket {
                fd,
                number: 0,
                buffer: vec![0; 256 * 1024],
            })
        }

        /// The kernel's answer to one question of type `kind`. With `all`,
        /// everything it has. An order that asks for a word when it is done
        /// (`NLM_F_ACK` in `flags`) has an empty answer.
        pub fn ask(&mut self, kind: u16, all: bool, flags: u16, body: &[u8]) -> io::Result<Answer> {
            let mut flags = flags | libc::NLM_F_REQUEST as u16;
            if all {
                flags |= libc::NLM_F_DUMP as u16;
            }
            let number = self.next_number();
            self.send(&message_bytes(kind, flags, number, body))?;
            let mut answer = Answer::default();
            loop {
                let mut done = false;
                self.receive(|m| {
                    // Left over from a question before it.
                    if m.number != number {
                        return Ok(());
                    }
                    answer.changed_meanwhile |= m.flags & libc::NLM_F_DUMP_INTR as u16 != 0;
                    match i32::from(m.kind) {
                        // Either may hold an error's number. 0 is none.
                        libc::NLMSG_DONE | libc::NLMSG_ERROR => {
                            done = true;
                            code(m.body)
                        }
                        _ => {
                            answer.messages.push(m.body.to_vec());
                            done = !all;
                            Ok(())
                        }
                    }
                })?;
                if done {
                    return Ok(answer);
                }
            }
        }

        /// The number for the next message.
        pub fn next_number(&mut self) -> u32 {
            self.number = self.number.wrapping_add(1);
            self.number
        }

        pub fn send(&self, bytes: &[u8]) -> io::Result<()> {
            // SAFETY: the buffer is valid for its length.
            let sent =
                unsafe { libc::send(self.fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len(), 0) };
            if sent < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }

        /// Wait for what the kernel says next, one or more messages at a
        /// time, and give each to `each`, up to the first it calls an error.
        pub fn receive(
            &mut self,
            mut each: impl FnMut(Message<'_>) -> io::Result<()>,
        ) -> io::Result<()> {
            let got = loop {
                // SAFETY: the buffer is writable for its length.
                let got = unsafe {
                    libc::recv(
                        self.fd.as_raw_fd(),
                        self.buffer.as_mut_ptr().cast(),
                        self.buffer.len(),
                        0,
                    )
                };
                match usize::try_from(got) {
                    Ok(got) => break got,
                    Err(_) => {
                        let e = io::Error::last_os_error();
                        if e.kind() != io::ErrorKind::Interrupted {
                            return Err(e);
                        }
                    }
                }
            };
            if got == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            let mut left = &self.buffer[..got];
            while let (Some(len), Some(kind), Some(flags), Some(number)) = (
                u32_at(left, 0),
                u16_at(left, 4),
                u16_at(left, 6),
                u32_at(left, 8),
            ) {
                let Some(body) = left.get(HEADER..len as usize) else {
                    return Err(io::ErrorKind::InvalidData.into());
                };
                each(Message {
                    kind,
                    flags,
                    number,
                    body,
                })?;
                left = left.get(aligned(len as usize)..).unwrap_or_default();
            }
            Ok(())
        }
    }

    /// A message from the kernel.
    #[derive(Debug)]
    pub struct Message<'a> {
        pub kind: u16,
        pub flags: u16,
        /// Of the question it answers.
        pub number: u32,
        pub body: &'a [u8],
    }

    /// The error that the body of an `NLMSG_ERROR` or `NLMSG_DONE` begins
    /// with. 0 says that all is well.
    pub fn code(body: &[u8]) -> io::Result<()> {
        match u32_at(body, 0).unwrap_or(0) as i32 {
            0 => Ok(()),
            code => Err(io::Error::from_raw_os_error(code.saturating_neg())),
        }
    }

    /// The answers of the kernel's subsystem `protocol` to one question
    /// of type `kind`: the body of each. With `all`, everything it has.
    /// Reading only: the socket is closed again.
    pub fn ask(protocol: i32, kind: u16, all: bool, body: &[u8]) -> io::Result<Vec<Vec<u8>>> {
        Ok(Socket::open(protocol)?.ask(kind, all, 0, body)?.messages)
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

    #[test]
    fn attributes_are_written_as_they_are_read() {
        let bytes = [
            attribute_bytes(3, b"wg0\0\0"),
            nested_bytes(18, &[attribute_bytes(1, &[7]), attribute_bytes(2, b"")]),
        ]
        .concat();
        assert_eq!(bytes.len(), 12 + 4 + 8 + 4);
        assert_eq!(attribute(&bytes, 3), Some(&b"wg0\0\0"[..]));
        let inner = attribute(&bytes, 18).unwrap();
        assert_eq!(attribute(inner, 1), Some(&[7][..]));
        assert_eq!(attribute(inner, 2), Some(&[][..]));

        let message = message_bytes(16, 5, 9, b"abc");
        assert_eq!(message.len(), 20);
        assert_eq!(u32_at(&message, 0), Some(19));
        assert_eq!(u16_at(&message, 4), Some(16));
        assert_eq!(u16_at(&message, 6), Some(5));
        assert_eq!(u32_at(&message, 8), Some(9));
    }

    /// An error is told from the word that all is well, and what a question
    /// left unread isn't taken for the next one's answer.
    #[cfg(target_os = "linux")]
    #[test]
    fn one_socket_for_several_questions() {
        let mut socket = Socket::open(libc::NETLINK_ROUTE).unwrap();
        let links = |s: &mut Socket| s.ask(libc::RTM_GETLINK, true, 0, &[0; 16]);
        let several = links(&mut socket).unwrap().messages.len();
        assert!(several > 0);
        // The loopback, asked for by its number, with an acknowledgement
        // that comes after the answer and that nothing here waits for.
        let mut lo = [0; 16];
        lo[4..8].copy_from_slice(&1i32.to_ne_bytes());
        let one = socket.ask(libc::RTM_GETLINK, false, libc::NLM_F_ACK as u16, &lo);
        assert_eq!(one.unwrap().messages.len(), 1);
        lo[4..8].copy_from_slice(&i32::MAX.to_ne_bytes());
        let none = socket.ask(libc::RTM_GETLINK, false, 0, &lo).unwrap_err();
        assert_eq!(none.raw_os_error(), Some(libc::ENODEV));
        assert_eq!(links(&mut socket).unwrap().messages.len(), several);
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
