//! `nscd`, glibc's cache of names, told to forget them: what `nscd -i hosts`
//! says to it, over its socket, so that no program is started for it.

use std::io::{self, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

pub const SOCKET: &str = "/run/nscd/socket";
/// glibc's `nscd-client.h`: the version of its protocol, and `INVALIDATE`.
const VERSION: i32 = 2;
const INVALIDATE: i32 = 10;
const TABLE: &[u8] = b"hosts\0";
const LIMIT: Duration = Duration::from_secs(2);

/// Ok where nscd doesn't run. It listens to root alone.
pub fn flush_names(socket: &Path) -> io::Result<()> {
    use io::ErrorKind::{ConnectionRefused, NotADirectory, NotFound};
    let mut s = match UnixStream::connect(socket) {
        Err(e) if matches!(e.kind(), NotFound | NotADirectory | ConnectionRefused) => return Ok(()),
        s => s?,
    };
    s.set_read_timeout(Some(LIMIT))?;
    s.set_write_timeout(Some(LIMIT))?;
    let mut ask = Vec::new();
    for n in [VERSION, INVALIDATE, TABLE.len() as i32] {
        ask.extend(n.to_ne_bytes());
    }
    ask.extend(TABLE);
    s.write_all(&ask)?;
    let mut answer = [0u8; 4];
    s.read_exact(&mut answer)?;
    match i32::from_ne_bytes(answer) {
        0 => Ok(()),
        n => Err(io::Error::from_raw_os_error(n)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn nscd_is_told_as_its_own_program_does() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("socket");
        assert!(flush_names(&path).is_ok(), "not installed");
        for answer in [0i32, libc::EPERM] {
            let l = UnixListener::bind(&path).unwrap();
            let served = std::thread::spawn(move || {
                let (mut c, _) = l.accept().unwrap();
                let mut asked = [0u8; 18];
                c.read_exact(&mut asked).unwrap();
                c.write_all(&answer.to_ne_bytes()).unwrap();
                asked
            });
            let r = flush_names(&path);
            let asked = served.join().unwrap();
            assert_eq!(asked[..4], 2i32.to_ne_bytes());
            assert_eq!(asked[4..8], 10i32.to_ne_bytes());
            assert_eq!(asked[8..12], 6i32.to_ne_bytes());
            assert_eq!(&asked[12..], b"hosts\0");
            assert_eq!(r.is_ok(), answer == 0, "{r:?}");
            // Its socket is still there and nobody listens. (A process that
            // another test starts at this moment has a copy of the listener
            // until its program begins.)
            let ended = (0..20).any(|_| {
                let ended = flush_names(&path).is_ok();
                if !ended {
                    std::thread::sleep(Duration::from_millis(50));
                }
                ended
            });
            assert!(ended);
            std::fs::remove_file(&path).unwrap();
        }
    }
}
