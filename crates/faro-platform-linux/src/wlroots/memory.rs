//! Memory a compositor draws a picture into: anonymous, sealed against being
//! made smaller, and wiped when it is dropped.

use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::ptr::NonNull;

use zeroize::Zeroize as _;

/// One picture's memory. The compositor maps it for itself; what it still
/// writes there after this is gone, it writes into memory nobody reads and
/// the kernel clears before it is anybody's again.
pub(super) struct Memory {
    fd: OwnedFd,
    at: NonNull<u8>,
    len: usize,
}

impl Memory {
    pub(super) fn new(len: usize) -> std::io::Result<Memory> {
        let failed = std::io::Error::last_os_error;
        let size = libc::off_t::try_from(len).map_err(std::io::Error::other)?;
        // SAFETY: the calls take no memory of this program's but a constant
        // name; the descriptor is new and owned from the first line on; the
        // mapping is a new one of its whole length, and its result is
        // checked.
        unsafe {
            let fd = libc::memfd_create(
                c"faro-picture".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            );
            if fd < 0 {
                return Err(failed());
            }
            let fd = OwnedFd::from_raw_fd(fd);
            // Reading behind the end of a file that was made smaller kills a
            // program.
            let seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
            if libc::ftruncate(fd.as_raw_fd(), size) != 0
                || libc::fcntl(fd.as_raw_fd(), libc::F_ADD_SEALS, seals) != 0
            {
                return Err(failed());
            }
            let at = libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            );
            if at == libc::MAP_FAILED {
                return Err(failed());
            }
            let at = NonNull::new(at.cast()).ok_or_else(failed)?;
            Ok(Memory { fd, at, len })
        }
    }

    /// The picture, once the compositor has said that it is complete.
    pub(super) fn bytes(&self) -> &[u8] {
        // SAFETY: the mapping is `len` bytes for as long as `self` is there,
        // and can't be cut short. The compositor has finished with it; one
        // that writes on spoils its own picture.
        unsafe { std::slice::from_raw_parts(self.at.as_ptr(), self.len) }
    }
}

impl AsFd for Memory {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl Drop for Memory {
    fn drop(&mut self) {
        // SAFETY: as in `bytes`; nothing borrows it any more, and it is
        // unmapped once.
        unsafe {
            std::slice::from_raw_parts_mut(self.at.as_ptr(), self.len).zeroize();
            libc::munmap(self.at.as_ptr().cast(), self.len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn it_cannot_be_made_smaller_and_is_wiped() {
        let m = Memory::new(8192).unwrap();
        assert!(m.bytes().iter().all(|b| *b == 0));
        let other = std::fs::File::from(m.as_fd().try_clone_to_owned().unwrap());
        assert!(other.set_len(10).is_err());
        use std::os::unix::fs::FileExt as _;
        other.write_all_at(&[7; 8192], 0).unwrap();
        assert!(m.bytes().iter().all(|b| *b == 7));
        drop(m);
        let mut left = [1u8; 8192];
        other.read_exact_at(&mut left, 0).unwrap();
        assert!(left.iter().all(|b| *b == 0));
    }
}
