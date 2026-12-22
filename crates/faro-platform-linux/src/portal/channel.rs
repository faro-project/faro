//! The socket pair between the agent and its screen-share helper: whole
//! packets of at most [`MAX_PACKET`] bytes, one of which carries a
//! descriptor. What the packets say is [`super::wire`]'s.
//!
//! A `SOCK_SEQPACKET` pair, so a packet is a message, and the end of one
//! process is the end of the stream for the other. Nothing here blocks: a
//! packet that can't be sent at once is an error (the other side has
//! stopped reading), and only [`Channel::recv`] waits, without a thread.

use std::io;
use std::mem;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};

use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use zeroize::Zeroizing;

use super::wire::MAX_PACKET;

/// A packet, and the descriptor that came with it.
pub struct Packet {
    pub bytes: Zeroizing<Vec<u8>>,
    pub fd: Option<OwnedFd>,
}

/// One end. Made inside a tokio runtime.
pub struct Channel(AsyncFd<OwnedFd>);

fn check(rc: libc::c_int) -> io::Result<libc::c_int> {
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(rc)
}

/// The two ends, both closed by an `exec`.
pub fn pair() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds: [RawFd; 2] = [-1; 2];
    let kind = libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
    // SAFETY: room for the two descriptors the call writes.
    check(unsafe { libc::socketpair(libc::AF_UNIX, kind, 0, fds.as_mut_ptr()) })?;
    // SAFETY: just made, and owned by nothing else.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

fn socket_option(fd: BorrowedFd<'_>, name: libc::c_int) -> Option<libc::c_int> {
    let mut value: libc::c_int = 0;
    let mut len = mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: one `int`, and its size.
    let rc = unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            name,
            (&raw mut value).cast(),
            &mut len,
        )
    };
    (rc == 0).then_some(value)
}

/// Whether `fd` is a Unix socket of the type `kind`.
pub fn is_unix_socket(fd: BorrowedFd<'_>, kind: libc::c_int) -> bool {
    socket_option(fd, libc::SO_DOMAIN) == Some(libc::AF_UNIX)
        && socket_option(fd, libc::SO_TYPE) == Some(kind)
}

/// The end the agent gave this process as its standard input. `None` when
/// that is something else: the agent didn't start this process.
pub fn from_stdin() -> Option<OwnedFd> {
    let stdin = io::stdin();
    let fd = stdin.as_fd();
    if !is_unix_socket(fd, libc::SOCK_SEQPACKET) {
        return None;
    }
    fd.try_clone_to_owned().ok()
}

/// As many bytes as one descriptor takes in a control message, and as the
/// kernel fills with at most two (it rounds up).
const CONTROL: usize = 32;

/// Aligned as a control message must be.
#[repr(C, align(8))]
struct Control([u8; CONTROL]);

/// A message header for one packet in `data`.
fn header(iov: &mut libc::iovec, control: &mut Control, control_len: usize) -> libc::msghdr {
    // SAFETY: plain numbers and pointers, for which zero is valid.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = iov;
    msg.msg_iovlen = 1;
    if control_len > 0 {
        msg.msg_control = control.0.as_mut_ptr().cast();
        msg.msg_controllen = control_len as _;
    }
    msg
}

impl Channel {
    pub fn new(fd: OwnedFd) -> io::Result<Channel> {
        // SAFETY: a flag on a descriptor this function owns.
        unsafe {
            let flags = check(libc::fcntl(fd.as_raw_fd(), libc::F_GETFL))?;
            check(libc::fcntl(
                fd.as_raw_fd(),
                libc::F_SETFL,
                flags | libc::O_NONBLOCK,
            ))?;
        }
        // SAFETY: an `OwnedFd` is open for as long as it is owned, and is
        // always the same descriptor.
        let fd = unsafe { AsyncFd::register_with_interest(fd, Interest::READABLE) }?;
        Ok(Channel(fd))
    }

    /// Send one packet, with a copy of `fd` if there is one.
    pub fn send(&self, bytes: &[u8], fd: Option<BorrowedFd<'_>>) -> io::Result<()> {
        let mut iov = libc::iovec {
            iov_base: bytes.as_ptr().cast_mut().cast(),
            iov_len: bytes.len(),
        };
        let mut control = Control([0; CONTROL]);
        let size = mem::size_of::<RawFd>() as libc::c_uint;
        // SAFETY: arithmetic only.
        let space = unsafe { libc::CMSG_SPACE(size) } as usize;
        let msg = header(&mut iov, &mut control, fd.map_or(0, |_| space));
        if let Some(fd) = fd {
            // SAFETY: `msg` has room for one control message with one
            // descriptor (`space` is less than `CONTROL`), so the first
            // header and its data are inside `control`.
            unsafe {
                let c = libc::CMSG_FIRSTHDR(&msg);
                (*c).cmsg_level = libc::SOL_SOCKET;
                (*c).cmsg_type = libc::SCM_RIGHTS;
                (*c).cmsg_len = libc::CMSG_LEN(size) as _;
                libc::CMSG_DATA(c)
                    .cast::<RawFd>()
                    .write_unaligned(fd.as_raw_fd());
            }
        }
        // SAFETY: `msg` points at `iov`, `bytes` and `control`, which
        // outlive the call; the kernel only reads them.
        let sent = unsafe { libc::sendmsg(self.0.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) };
        match usize::try_from(sent) {
            Ok(n) if n == bytes.len() => Ok(()),
            Ok(_) => Err(io::ErrorKind::WriteZero.into()),
            Err(_) => Err(io::Error::last_os_error()),
        }
    }

    fn try_recv(fd: BorrowedFd<'_>) -> io::Result<Option<Packet>> {
        let mut bytes = Zeroizing::new(vec![0u8; MAX_PACKET]);
        let mut iov = libc::iovec {
            iov_base: bytes.as_mut_ptr().cast(),
            iov_len: bytes.len(),
        };
        let mut control = Control([0; CONTROL]);
        let mut msg = header(&mut iov, &mut control, CONTROL);
        // SAFETY: `msg` points at `iov`, `bytes` and `control` with their
        // true sizes, and they outlive the call.
        let n = unsafe { libc::recvmsg(fd.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
        let n = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
        // Owned first, whatever is wrong with the packet, so that none is
        // left open.
        let mut fds: Vec<OwnedFd> = Vec::new();
        // SAFETY: the kernel filled `control` with whole control messages
        // and said how much in `msg_controllen`; the macros walk those.
        // Each descriptor in them is new and this process's own.
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(&msg);
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                    let data = libc::CMSG_DATA(c).cast::<RawFd>();
                    let len = ((*c).cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize);
                    for i in 0..len / mem::size_of::<RawFd>() {
                        fds.push(OwnedFd::from_raw_fd(data.add(i).read_unaligned()));
                    }
                }
                c = libc::CMSG_NXTHDR(&msg, c);
            }
        }
        if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 || fds.len() > 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a message that is too long",
            ));
        }
        if n == 0 {
            return Ok(None);
        }
        bytes.truncate(n);
        Ok(Some(Packet {
            bytes,
            fd: fds.pop(),
        }))
    }

    /// The next packet; `None` when the other side is gone. Dropping the
    /// future loses no packet.
    pub async fn recv(&self) -> io::Result<Option<Packet>> {
        self.0
            .async_io(Interest::READABLE, |fd| Self::try_recv(fd.as_fd()))
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(f)
    }

    fn channels() -> (Channel, Channel) {
        let (a, b) = pair().expect("a pair");
        (Channel::new(a).expect("one"), Channel::new(b).expect("two"))
    }

    /// Send `len` bytes and `fds`, as a peer that keeps no rule would.
    fn send_raw(to: &Channel, len: usize, fds: &[RawFd]) {
        let bytes = vec![7u8; len];
        let mut iov = libc::iovec {
            iov_base: bytes.as_ptr().cast_mut().cast(),
            iov_len: len,
        };
        let mut control = [0u64; 64];
        // SAFETY: `control` holds one message with a few descriptors.
        unsafe {
            let size = mem::size_of_val(fds) as libc::c_uint;
            let mut msg: libc::msghdr = mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr().cast();
            msg.msg_controllen = libc::CMSG_SPACE(size) as _;
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(size) as _;
            for (i, fd) in fds.iter().enumerate() {
                libc::CMSG_DATA(c)
                    .cast::<RawFd>()
                    .add(i)
                    .write_unaligned(*fd);
            }
            assert_eq!(
                libc::sendmsg(to.0.as_raw_fd(), &msg, libc::MSG_NOSIGNAL),
                len as isize
            );
        }
    }

    #[test]
    fn a_packet_arrives_whole_with_its_descriptor() {
        run(async {
            let (a, b) = channels();
            let (theirs, _ours) = std::os::unix::net::UnixStream::pair().expect("a pair");
            a.send(b"one", None).expect("send");
            a.send(b"two", Some(theirs.as_fd())).expect("send");
            let one = b.recv().await.expect("one").expect("one");
            assert_eq!((&one.bytes[..], one.fd.is_some()), (&b"one"[..], false));
            let two = b.recv().await.expect("two").expect("two");
            assert_eq!(&two.bytes[..], b"two");
            let fd = two.fd.expect("a descriptor");
            assert!(is_unix_socket(fd.as_fd(), libc::SOCK_STREAM));
            assert!(!is_unix_socket(fd.as_fd(), libc::SOCK_SEQPACKET));
            // SAFETY: a question about an open descriptor.
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
            assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
            drop(a);
            assert!(b.recv().await.expect("the end").is_none());
        });
    }

    #[test]
    fn too_much_is_an_error() {
        run(async {
            let (a, b) = channels();
            send_raw(&a, MAX_PACKET + 1, &[2]);
            assert!(b.recv().await.is_err(), "too many bytes");
            for count in [2, 3, 20] {
                send_raw(&a, 10, &vec![2; count]);
                assert!(b.recv().await.is_err(), "{count} descriptors");
            }
            send_raw(&a, MAX_PACKET, &[2]);
            let packet = b.recv().await.expect("a packet").expect("a packet");
            assert_eq!(packet.bytes.len(), MAX_PACKET);
        });
    }

    #[test]
    fn a_peer_that_does_not_read_is_an_error_not_a_wait() {
        run(async {
            let (a, _b) = channels();
            assert!((0..100_000).any(|_| a.send(&[0; MAX_PACKET], None).is_err()));
        });
    }

    #[test]
    fn a_file_is_not_a_socket() {
        let null = std::fs::File::open("/dev/null").expect("/dev/null");
        assert!(!is_unix_socket(null.as_fd(), libc::SOCK_STREAM));
    }
}
