//! Reading the shared screen from PipeWire (docs/LINUX.md §6.2, task
//! T11b).
//!
//! The screen-cast portal answers a share with a PipeWire connection and
//! one node for each monitor ([`crate::portal`]; its helper process passes
//! the connection on, and to PipeWire it stays the portal's). This module keeps one
//! video stream open on each node and hands out the newest picture when a
//! capture is due.
//!
//! * **The stream stays open** (decided, §6.2). Opening one for each
//!   capture would make the desktop's "screen is being shared" indicator
//!   come on at each capture and give the moment away.
//! * **A low rate.** The streams ask for at most one frame a second, and
//!   take whatever rate the compositor has only if it can't do that. A
//!   compositor sends a frame when the screen changes, so a still screen
//!   costs nothing; a frame that isn't captured is never read or copied.
//! * **The newest buffer on demand.** Each stream holds on to the last
//!   buffer the compositor sent, and gives the one before back. Nothing is
//!   copied until a capture asks: the picture is then read once, straight
//!   from the compositor's buffer into a frame at its final size
//!   ([`crate::pixels::downscale`]). A still screen's last buffer is still
//!   the screen, which is why it is kept and not waited for.
//! * **Memory buffers only.** The streams offer packed RGB formats with no
//!   modifier, which compositors answer with shared memory, and ask for
//!   mapped memory. A buffer that isn't mapped memory (a GPU buffer) is a
//!   failed capture of that display, never a black frame.
//! * **Nothing leaves memory.** The buffer is the compositor's; the frame
//!   made from it is wiped when dropped ([`crate::pixels::Scaled`]).
//! * **Each stream fails for itself.** One that is closed, fails, or gives
//!   no picture for [`STALLED_AFTER`] is an error of its own monitor, and
//!   the others are read as before ([`Reader::stalled`]). The reader ends
//!   when the connection is lost or no stream is left that works. The
//!   portal can go on calling a session open after its streams are gone
//!   (seen when GNOME's portal backend was restarted under a running
//!   share), so [`crate::portal`] goes by this, and makes the share again
//!   with the restore token.
//! * **A picture is a picture.** A buffer the compositor marks as damaged,
//!   or an empty one, goes straight back, and the last good one stays. When
//!   only such ones come for [`STALLED_AFTER`], the monitor fails.
//!
//! # Only the monitor's own node
//!
//! Every program of the member's may tell the session manager to link a
//! stream to something else (`pw-metadata <stream> target.object <other>`,
//! run on GNOME 46 with WirePlumber 0.4.17: the stream of one monitor then
//! showed another), and one whose node goes away may be linked to a webcam.
//! So each stream says that it wants this node or none
//! (`node.dont-reconnect`), which that WirePlumber follows. The older 0.4.8
//! (Ubuntu 22.04) ends the stream instead: that monitor fails, the others are
//! read as before, and the share is made again.
//!
//! A program can also make the link itself. The agent therefore watches
//! which links there are, and ends a stream for good that is linked to
//! anything but the node the portal named. The portal's connection can't
//! show it that (it lists the shared nodes and no links), so the reader
//! makes a second one of its own to the same daemon ([`Watch`]). Without
//! that one no picture is taken.
//!
//! # Only the desktop's own picture
//!
//! The same connection says who made a node: PipeWire notes the process
//! behind each of its clients (`pipewire.sec.pid`, from the kernel). That
//! has to be the system's GNOME Shell or KWin ([`Producer`]), or the
//! monitor's captures fail: a program of the member's that answers in the
//! place of the desktop's portal backend can only offer a node of its own
//! (docs/LINUX.md §5.4). Not told apart: a second GNOME Shell or KWin that
//! the member runs with nothing on it.
//!
//! # A frozen picture
//!
//! A still screen sends nothing, and its last picture is the screen. But a
//! stream can also stop without saying so: one command from any program of
//! the member's (`pw-cli c <node> Pause '{}'`) makes GNOME send no more for
//! a monitor while its stream goes on streaming, and GNOME does the same by
//! itself for a monitor that is unplugged (both seen on GNOME 46). So before
//! a picture older than [`FRESH_FOR`] is handed out, the stream is paused
//! and started again, on which the compositor sends the whole picture once
//! more. That starts a paused one again, too. It is this stream alone, and
//! the member sees nothing of it: the share stays open. If nothing comes
//! within [`RENEW_WAIT`] the monitor has failed, but only once the
//! compositor is known to answer in this way ([`Resends`]): one that doesn't
//! must not have a still screen taken for a failure. A single new picture
//! doesn't show it, because the screen may have changed just then. A stream
//! has to answer at once, [`ANSWERS_NEEDED`] times in a row. Until then, the
//! first few captures of a still screen after the agent has started, a
//! picture that was frozen goes unnoticed, and with a compositor that never
//! answers it always does.
//!
//! KWin 5.27 should answer too (read in its source, not run): it draws a
//! screen anew when its stream starts. Each start also leaves one more
//! handler behind in KWin, until the share is closed. They are cheap, and the
//! share is made anew every few hours, so the pictures are asked for all the
//! same.
//!
//! Stopping PipeWire, WirePlumber or the portal (`SIGSTOP`) does not freeze
//! the picture: the buffers go from the compositor to the agent without
//! them. A stopped daemon does keep it quiet about a stream that was closed
//! or linked elsewhere, so it has to answer within [`ANSWER_WAIT`] before
//! each capture, or the capture fails.
//!
//! # The thread
//!
//! Every PipeWire object lives on one thread, which runs PipeWire's loop.
//! A capture is a message to that thread and waits for its answer, at most
//! [`CAPTURE_WAIT`].
//!
//! The agent's PipeWire library reads its configuration from the
//! directory the service set (`PIPEWIRE_CONFIG_DIR`, LINUX.md §5.3), not
//! from the member's home. Tried with PipeWire 1.0.5: with the variable
//! set to a directory holding the packaged `client.conf`, the agent
//! captured as usual and a `client.conf.d` drop-in in the home directory
//! was not read; without the variable the same drop-in was.
//!
//! # A known limit: a second link into a stream
//!
//! PipeWire lets any program of the same user link nodes together. A
//! second link into one of the agent's streams, next to the compositor's,
//! is outside what `pw_stream` handles: in a test that made one by
//! mistake, libpipewire crashed inside its own processing and the held
//! buffer was read after it had been freed. The reader ends such a stream
//! as soon as it sees the link, which was in time on GNOME 46, but nothing
//! makes sure that it always is. Who can do that can also kill the agent,
//! and both end the same way (the service starts the agent again and
//! reports the gap), so it is not a new power.

use crate::pixels::{downscale, PixelLayout, Scaled};

/// The packed pixel formats read, by the order of their bytes in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Packed {
    /// Blue, green, red, one unused or alpha byte (`BGRx`, `BGRA`): what
    /// GNOME and KDE send.
    Bgrx,
    /// `RGBx`, `RGBA`.
    Rgbx,
    /// `xRGB`, `ARGB`.
    Xrgb,
    /// `xBGR`, `ABGR`.
    Xbgr,
    /// Three bytes: red, green, blue.
    Rgb,
    /// Three bytes: blue, green, red.
    Bgr,
}

impl Packed {
    pub fn bytes_per_pixel(self) -> usize {
        match self {
            Packed::Rgb | Packed::Bgr => 3,
            _ => 4,
        }
    }

    /// Where the colours sit, as [`PixelLayout`] wants them: masks over a
    /// pixel read least significant byte first.
    pub fn layout(self) -> PixelLayout {
        let (bits, red, green, blue) = match self {
            Packed::Bgrx => (32, 0x00ff_0000, 0x0000_ff00, 0x0000_00ff),
            Packed::Rgbx => (32, 0x0000_00ff, 0x0000_ff00, 0x00ff_0000),
            Packed::Xrgb => (32, 0x0000_ff00, 0x00ff_0000, 0xff00_0000),
            Packed::Xbgr => (32, 0xff00_0000, 0x00ff_0000, 0x0000_ff00),
            Packed::Rgb => (24, 0x0000_00ff, 0x0000_ff00, 0x00ff_0000),
            Packed::Bgr => (24, 0x00ff_0000, 0x0000_ff00, 0x0000_00ff),
        };
        PixelLayout::new(bits, false, red, green, blue)
            .expect("eight-bit channels on byte boundaries")
    }
}

/// What a stream said its buffers hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoFormat {
    pub packed: Packed,
    pub width: u32,
    pub height: u32,
}

/// The largest picture read, on a side. Larger than any monitor; smaller
/// than what would make the size arithmetic interesting.
pub const MAX_SIDE: u32 = 16_384;

/// A frame at its final size from one buffer. `data` is the buffer's
/// valid bytes and `stride` its row length (0: rows are packed). A negative
/// one, a picture stored bottom up, is refused: no compositor is known to
/// send one, and read as anything else it would be a wrong picture.
/// Refuses a buffer too small for the picture its format promises, so a
/// short or mislabelled buffer is a failed capture and never read past.
pub fn read_frame(
    data: &[u8],
    stride: i32,
    format: VideoFormat,
    max_side: u32,
) -> Result<Scaled, &'static str> {
    let VideoFormat {
        packed,
        width,
        height,
    } = format;
    if width == 0 || height == 0 || width > MAX_SIDE || height > MAX_SIDE {
        return Err("the stream's picture has no usable size");
    }
    let packed_row = width as usize * packed.bytes_per_pixel();
    let row = match usize::try_from(stride) {
        Ok(0) => packed_row,
        Err(_) => return Err("the buffer's rows are stored bottom up"),
        Ok(s) if s < packed_row => return Err("the buffer's rows are shorter than the picture"),
        Ok(s) => s,
    };
    let needed = row
        .checked_mul(height as usize - 1)
        .and_then(|n| n.checked_add(packed_row))
        .ok_or("the picture is too large")?;
    if data.len() < needed {
        return Err("the buffer is smaller than the picture");
    }
    downscale(data, row, width, height, &packed.layout(), max_side)
        .ok_or("the picture could not be read")
}

#[cfg(target_os = "linux")]
pub use imp::{
    Judge, Producer, Reader, Resends, Watch, ANSWERS_NEEDED, ANSWER_WAIT, AT_ONCE, CAPTURE_WAIT,
    FIRST_FRAME_WAIT, FRESH_FOR, RENEW_WAIT, STALLED_AFTER,
};

#[cfg(target_os = "linux")]
mod events;

#[cfg(target_os = "linux")]
mod imp {
    use super::events::{self, Global, Guard};
    use super::{read_frame, Packed, VideoFormat};
    use crate::pixels::Scaled;
    use crate::pixels::Turn;
    use faro_platform::MAX_FRAME_SIDE;
    use pipewire as pw;
    use pw::spa;
    use spa::param::video::VideoFormat as Spa;
    use std::cell::RefCell;
    use std::collections::{HashMap, HashSet};
    use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
    use std::path::PathBuf;
    use std::rc::Rc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc, Mutex, MutexGuard, PoisonError};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    /// How long a capture waits for the PipeWire thread to answer.
    pub const CAPTURE_WAIT: Duration = Duration::from_secs(5);

    /// How long a capture waits for a stream that has only just been
    /// opened to deliver its first picture.
    pub const FIRST_FRAME_WAIT: Duration = Duration::from_secs(3);

    /// The formats offered, the usual one first.
    const OFFERED: [(Spa, Packed); 10] = [
        (Spa::BGRx, Packed::Bgrx),
        (Spa::BGRA, Packed::Bgrx),
        (Spa::RGBx, Packed::Rgbx),
        (Spa::RGBA, Packed::Rgbx),
        (Spa::xRGB, Packed::Xrgb),
        (Spa::ARGB, Packed::Xrgb),
        (Spa::xBGR, Packed::Xbgr),
        (Spa::ABGR, Packed::Xbgr),
        (Spa::RGB, Packed::Rgb),
        (Spa::BGR, Packed::Bgr),
    ];

    fn packed_of(format: Spa) -> Option<Packed> {
        OFFERED.iter().find(|(f, _)| *f == format).map(|(_, p)| *p)
    }

    /// Where the reader sees what its streams are linked to.
    #[derive(Debug)]
    pub enum Watch {
        /// On a connection the agent makes itself, to the PipeWire of the
        /// session.
        Own,
        /// On this one.
        On(OwnedFd),
    }

    /// Who may make the pictures.
    #[derive(Debug, Clone)]
    pub enum Producer {
        /// Anyone (tests).
        Any,
        /// A process that runs one of these files, and only as long as the
        /// links can be watched.
        Runs(Vec<PathBuf>),
        /// A process, by its number, that this lets, and as long as that.
        Judged(Judge),
    }

    /// Whether a process may make the pictures.
    #[derive(Clone)]
    pub struct Judge(pub Arc<dyn Fn(u32) -> bool + Send + Sync>);

    impl std::fmt::Debug for Judge {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Judge")
        }
    }

    /// Who listens at the other end of a PipeWire connection: the
    /// process that made the socket (PipeWire, or the member's systemd).
    fn daemon_of(fd: BorrowedFd<'_>) -> Option<(i32, u32)> {
        let mut who = std::mem::MaybeUninit::<libc::ucred>::zeroed();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: `who` and `len` describe a buffer of that size, and any
        // bytes are a `ucred`.
        unsafe {
            let got = libc::getsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                who.as_mut_ptr().cast(),
                &mut len,
            );
            let who = who.assume_init();
            (got == 0).then_some((who.pid, who.uid))
        }
    }

    /// The agent's own connection to the PipeWire that `other` listens for.
    fn own_connection(other: Option<(i32, u32)>) -> Result<OwnedFd, String> {
        let dir = std::env::var_os("XDG_RUNTIME_DIR").ok_or("no XDG_RUNTIME_DIR")?;
        let socket = std::path::Path::new(&dir).join("pipewire-0");
        let own: OwnedFd = std::os::unix::net::UnixStream::connect(socket)
            .map_err(|e| format!("PipeWire's socket: {e}"))?
            .into();
        if other.is_none() || daemon_of(own.as_fd()) != other {
            return Err("the desktop's PipeWire is not the one at the session's socket".into());
        }
        Ok(own)
    }

    enum Command {
        /// Ask the PipeWire daemon for a sign of life, and answer when it
        /// has given one.
        Alive(mpsc::Sender<()>),
        /// Have the compositor send these streams' pictures again.
        Renew(Vec<usize>),
        /// Stop waiting for these: whatever they are at, they go on.
        Resume,
        /// Answer with the newest picture of each of these streams, in
        /// order, and an error for the others.
        Capture(Vec<bool>, mpsc::Sender<Vec<Result<Scaled, String>>>),
        Quit,
    }

    /// One stream's state, on the PipeWire thread.
    struct Held {
        /// Which of the reader's streams this is.
        index: usize,
        /// The node the portal named for this monitor.
        node: u32,
        format: Option<VideoFormat>,
        /// The newest usable buffer the compositor sent, kept out of its
        /// pool until a newer one comes.
        buffer: *mut pw::sys::pw_buffer,
        /// Why the stream can't be read, when it can't.
        error: Option<String>,
        /// Buffers without a picture have come since the last usable one:
        /// when the first came, when the last, and what was wrong with it.
        unusable: Option<(Instant, Instant, &'static str)>,
        /// It is being paused to have its picture sent again
        /// ([`Command::Renew`]).
        renewing: bool,
    }

    /// A buffer's bytes and row length, or why there is no picture in it.
    ///
    /// # Safety
    /// `buffer` is a buffer of a stream made with `MAP_BUFFERS`, which the
    /// stream has handed out and not freed or got back for as long as the
    /// bytes are used.
    unsafe fn picture<'a>(
        buffer: *mut pw::sys::pw_buffer,
    ) -> Result<(&'a [u8], i32), &'static str> {
        // SAFETY: the `spa_buffer`, its data array and chunk are valid for
        // as long as the buffer, and with `MAP_BUFFERS` a memory buffer's
        // `data` points at `maxsize` mapped bytes. The compositor doesn't
        // write to a buffer the stream holds.
        unsafe {
            let spa_buf = (*buffer).buffer;
            if spa_buf.is_null() || (*spa_buf).n_datas == 0 || (*spa_buf).datas.is_null() {
                return Err("the buffer holds no data");
            }
            let d = &*(*spa_buf).datas;
            if d.data.is_null() || d.chunk.is_null() {
                return Err(
                    "the compositor sent a buffer that isn't mapped memory (a GPU buffer?)",
                );
            }
            let chunk = &*d.chunk;
            if chunk.flags & spa::sys::SPA_CHUNK_FLAG_CORRUPTED as i32 != 0 {
                return Err("the compositor marked the buffer as damaged");
            }
            let max = d.maxsize as usize;
            let offset = chunk.offset as usize;
            let size = chunk.size as usize;
            if size == 0 {
                return Err("the compositor sent an empty buffer");
            }
            if offset >= max || size > max - offset {
                return Err("the buffer's chunk is outside the buffer");
            }
            let bytes = std::slice::from_raw_parts(d.data.cast::<u8>().add(offset), size);
            Ok((bytes, chunk.stride))
        }
    }

    /// `SPA_META_VideoTransform`. The headers of the oldest PipeWire Faro is
    /// built with (0.3.48) may not name it; a daemon that doesn't know it
    /// leaves it out of the buffers.
    const META_VIDEO_TRANSFORM: u32 = 8;

    /// How the picture in a buffer was turned: a compositor may hand over
    /// that of a monitor on its side as it sends it there. A buffer that
    /// says nothing is upright. `None`: a number that isn't a turn.
    ///
    /// # Safety
    /// As for [`picture`].
    unsafe fn turn_of(buffer: *mut pw::sys::pw_buffer) -> Option<Turn> {
        // SAFETY: the `spa_buffer` and its array of metadata are valid for as
        // long as the buffer, and each entry's `data` points at `size` bytes.
        unsafe {
            let spa_buf = (*buffer).buffer;
            if spa_buf.is_null() || (*spa_buf).metas.is_null() {
                return Some(Turn::default());
            }
            let metas = std::slice::from_raw_parts((*spa_buf).metas, (*spa_buf).n_metas as usize);
            let turn = metas.iter().find(|m| {
                m.type_ == META_VIDEO_TRANSFORM && m.size as usize >= 4 && !m.data.is_null()
            });
            match turn {
                Some(m) => Turn::from_number(m.data.cast::<u32>().read_unaligned()),
                None => Some(Turn::default()),
            }
        }
    }

    impl Held {
        /// Give the kept buffer back.
        fn give_back(&mut self, stream: &pw::stream::Stream) {
            let b = std::mem::replace(&mut self.buffer, std::ptr::null_mut());
            if !b.is_null() {
                // SAFETY: `b` came from this stream's `dequeue_raw_buffer`
                // and has not been queued or removed since: `remove_buffer`
                // forgets it before the stream frees it.
                unsafe { stream.queue_raw_buffer(b) };
            }
        }

        /// The kept picture is of no use any more.
        fn release(&mut self, stream: &pw::stream::Stream, status: &Status) {
            self.give_back(stream);
            status.no_picture(self.index);
        }

        /// The stream is over: it gives no picture any more.
        fn close(&mut self, why: String, status: &Status) {
            // Its buffers go with it.
            self.buffer = std::ptr::null_mut();
            if self.error.is_none() || status.is_open(self.index) {
                tracing::warn!(%why, "a screen stream is over");
                self.error = Some(why);
            }
            status.closed(self.index);
        }

        /// The kept buffer as a frame at its final size.
        fn frame(&self) -> Result<Scaled, String> {
            if let Some(e) = &self.error {
                return Err(e.clone());
            }
            let format = self.format.ok_or("the stream has no format yet")?;
            if let Some((first, last, why)) = self.unusable {
                // One that comes now and then doesn't make the picture
                // before it wrong. When nothing else comes, the screen is
                // changing and the picture isn't.
                if self.buffer.is_null() || last.duration_since(first) >= STALLED_AFTER {
                    return Err(why.into());
                }
            }
            if self.buffer.is_null() {
                return Err("the stream has sent no picture yet".into());
            }
            // SAFETY: `self.buffer` is a buffer of this stream that it has
            // not freed (see `give_back`), and stays so for this function:
            // buffers are removed on this thread.
            let (bytes, stride) = unsafe { picture(self.buffer) }?;
            // SAFETY: as above.
            let turn = unsafe { turn_of(self.buffer) }
                .ok_or("the picture was turned in a way Faro doesn't know")?;
            read_frame(bytes, stride, format, MAX_FRAME_SIDE)
                .map(|s| s.upright(turn, false))
                .map_err(str::to_owned)
        }
    }

    /// How long a stream may go without a picture (at the start, after its
    /// monitor's node went away, after its format changed) before it counts
    /// as stalled. A change of resolution costs it a moment; this is far
    /// longer. A still screen's last picture is a picture.
    pub const STALLED_AFTER: Duration = Duration::from_secs(10);

    /// How long the PipeWire daemon may take to answer before a capture.
    pub const ANSWER_WAIT: Duration = Duration::from_secs(2);

    /// A picture older than this is asked for again before it is handed
    /// out: see the module's notes on a frozen picture.
    pub const FRESH_FOR: Duration = Duration::from_secs(10);

    /// How long the compositor may take to send a picture again.
    pub const RENEW_WAIT: Duration = Duration::from_secs(2);

    /// A picture that comes this soon after its stream was started may be
    /// the answer to that. GNOME 46 on the rig took 13
    /// to 27 milliseconds.
    pub const AT_ONCE: Duration = Duration::from_millis(250);

    /// How often in a row a stream has to answer at once before its
    /// compositor is taken for one that sends the picture again. Once can be
    /// chance: a clock moves just then. Each time the picture had not changed
    /// for [`FRESH_FOR`] before, and the captures come at random moments, so
    /// a clock that moves every minute does it three times in a row about
    /// once in ten million tries.
    pub const ANSWERS_NEEDED: u32 = 3;

    /// Whether the desktop's compositor is known to send a picture again when
    /// its stream is started. All its streams and shares have the same one,
    /// so what one reader learned the next one knows.
    #[derive(Debug, Clone, Default)]
    pub struct Resends(Arc<AtomicBool>);

    /// What the reader's owner can see of one stream.
    #[derive(Debug, Clone, Copy)]
    struct Seen {
        /// The stream is over, or was linked to something else.
        closed: bool,
        /// It runs: the compositor may send at any time.
        streaming: bool,
        /// Since when there has been no usable picture.
        none_since: Option<Instant>,
        /// When the newest usable picture came.
        came: Option<Instant>,
        /// For long, buffers have come without a picture, and none with one.
        damaged: bool,
        /// It did not send its picture again when it was asked to, and
        /// nothing has come since.
        silent: bool,
        /// When it was started again for that, until the first picture
        /// after it.
        restarted: Option<Instant>,
        /// How long after the start that picture came.
        answered: Option<Duration>,
        /// How often in a row it has answered like that at once.
        answers: u32,
    }

    impl Seen {
        const NEW: Seen = Seen {
            closed: false,
            streaming: false,
            none_since: None,
            came: None,
            damaged: false,
            silent: false,
            restarted: None,
            answered: None,
            answers: 0,
        };

        fn picture(&mut self) {
            self.none_since = None;
            self.damaged = false;
            self.silent = false;
            self.came = Some(Instant::now());
            if let Some(restarted) = self.restarted.take() {
                self.answered = Some(restarted.elapsed());
            }
        }

        fn no_picture(&mut self) {
            self.none_since.get_or_insert_with(Instant::now);
            self.came = None;
            // The next one comes for another reason.
            self.restarted = None;
        }

        /// It was asked for its picture, and the wait is over. Whether it
        /// has now shown that it sends one when it is started, and not
        /// because the screen happened to change ([`ANSWERS_NEEDED`]).
        fn weigh(&mut self) -> bool {
            match (self.answered.take(), self.restarted.take()) {
                (Some(after), _) if after <= AT_ONCE => self.answers += 1,
                // Late, or not at all.
                (Some(_), _) | (None, Some(_)) => self.answers = 0,
                // It was not started again, or its picture was dropped
                // meanwhile: that says nothing.
                (None, None) => {}
            }
            self.answers >= ANSWERS_NEEDED
        }

        fn stalled(&self) -> bool {
            self.closed
                || self.silent
                || self.damaged
                || self
                    .none_since
                    .is_some_and(|since| since.elapsed() >= STALLED_AFTER)
        }
    }

    #[derive(Default)]
    struct State {
        /// Why the reader can't go on, once it can't.
        ended: Option<String>,
        /// The PipeWire thread has stopped: nothing answers any more.
        stopped: bool,
        streams: Vec<Seen>,
    }

    /// What the reader's owner can see of the PipeWire thread.
    #[derive(Clone)]
    struct Status(Arc<Mutex<State>>);

    impl Status {
        fn new(streams: usize) -> Status {
            let seen = Seen {
                none_since: Some(Instant::now()),
                ..Seen::NEW
            };
            Status(Arc::new(Mutex::new(State {
                streams: vec![seen; streams],
                ..State::default()
            })))
        }

        fn lock(&self) -> MutexGuard<'_, State> {
            self.0.lock().unwrap_or_else(PoisonError::into_inner)
        }

        fn end(&self, why: String) {
            let mut s = self.lock();
            if s.ended.is_none() {
                tracing::warn!(%why, "the screen's PipeWire streams ended");
                s.ended = Some(why);
            }
        }

        fn is_open(&self, index: usize) -> bool {
            !self.lock().streams[index].closed
        }

        fn closed(&self, index: usize) {
            self.lock().streams[index].closed = true;
        }

        fn no_picture(&self, index: usize) {
            self.lock().streams[index].no_picture();
        }

        fn picture(&self, index: usize) {
            self.lock().streams[index].picture();
        }

        fn restarted(&self, index: usize) {
            self.lock().streams[index].restarted = Some(Instant::now());
        }
    }

    /// Open streams on a share's nodes. Dropping it closes them.
    pub struct Reader {
        commands: pw::channel::Sender<Command>,
        status: Status,
        thread: Option<JoinHandle<()>>,
        opened: Instant,
        streams: usize,
        /// See [`FRESH_FOR`].
        fresh_for: Duration,
        resends: Resends,
    }

    impl std::fmt::Debug for Reader {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Reader")
                .field("streams", &self.streams)
                .finish_non_exhaustive()
        }
    }

    impl Reader {
        /// Read `nodes` over the PipeWire connection `remote` (the
        /// portal's `OpenPipeWireRemote`), whoever makes them. Returns once the streams are
        /// asked for; their first pictures come a moment later.
        pub fn open(remote: OwnedFd, nodes: &[u32]) -> Result<Reader, String> {
            Self::open_with(
                remote,
                nodes,
                Watch::Own,
                Producer::Any,
                FRESH_FOR,
                Resends::default(),
            )
        }

        /// [`Self::open`] with who may make the pictures, what earlier readers
        /// learned of the compositor, and, for tests, another connection to watch the links
        /// on and another age in place of [`FRESH_FOR`].
        pub fn open_with(
            remote: OwnedFd,
            nodes: &[u32],
            watch: Watch,
            by: Producer,
            fresh_for: Duration,
            resends: Resends,
        ) -> Result<Reader, String> {
            if nodes.is_empty() {
                return Err("no streams to read".into());
            }
            let (commands, receiver) = pw::channel::channel::<Command>();
            let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
            let status = Status::new(nodes.len());
            let thread_status = status.clone();
            let nodes_owned = nodes.to_vec();
            let thread = std::thread::Builder::new()
                .name("faro-pipewire".into())
                .spawn(move || {
                    run(
                        remote,
                        nodes_owned,
                        watch,
                        by,
                        receiver,
                        ready_tx,
                        thread_status,
                    )
                })
                .map_err(|e| format!("cannot start the PipeWire thread: {e}"))?;
            match ready_rx.recv_timeout(CAPTURE_WAIT) {
                Ok(Ok(())) => Ok(Reader {
                    commands,
                    status,
                    thread: Some(thread),
                    opened: Instant::now(),
                    streams: nodes.len(),
                    fresh_for,
                    resends,
                }),
                Ok(Err(e)) => {
                    let _ = thread.join();
                    Err(e)
                }
                Err(_) => {
                    // Not joined: it is stuck inside PipeWire.
                    let _ = commands.send(Command::Quit);
                    Err("PipeWire did not start in time".into())
                }
            }
        }

        /// Why the reader can't go on, once it can't: the connection was
        /// lost, or none of the streams works ([`Self::stalled`]). The
        /// share then has to be made again.
        pub fn ended(&self) -> Option<String> {
            let state = self.status.lock();
            if state.ended.is_some() {
                return state.ended.clone();
            }
            state
                .streams
                .iter()
                .all(Seen::stalled)
                .then(|| "no screen stream gives a picture".to_owned())
        }

        /// For each stream, in the order of the nodes, whether it is over or
        /// has given no picture for [`STALLED_AFTER`]. Its own captures
        /// fail; the others go on. Only a new share can bring it back.
        pub fn stalled(&self) -> Vec<bool> {
            self.status
                .lock()
                .streams
                .iter()
                .map(Seen::stalled)
                .collect()
        }

        fn send(&self, command: Command) -> Result<(), String> {
            {
                let state = self.status.lock();
                if state.stopped {
                    return Err(state
                        .ended
                        .clone()
                        .unwrap_or_else(|| "the PipeWire thread has stopped".into()));
                }
            }
            self.commands
                .send(command)
                .map_err(|_| "the PipeWire thread is gone".to_owned())
        }

        /// The daemon answers. One that is stopped tells nobody that a
        /// stream was closed or linked to something else, so nothing that
        /// is read meanwhile can be vouched for.
        fn alive(&self) -> Result<(), String> {
            let (tx, rx) = mpsc::channel();
            self.send(Command::Alive(tx))?;
            rx.recv_timeout(ANSWER_WAIT)
                .map_err(|_| "PipeWire does not answer".to_owned())
        }

        /// Have old pictures sent again: afterwards each is new, or its
        /// stream counts as silent.
        fn renew(&self, wanted: &[bool]) -> Result<(), String> {
            let asked = Instant::now();
            let old: Vec<usize> = {
                let mut state = self.status.lock();
                let old = |s: &Seen| {
                    !s.closed && s.came.is_some_and(|came| came.elapsed() >= self.fresh_for)
                };
                let old: Vec<usize> = (0..self.streams)
                    .filter(|&i| wanted[i] && old(&state.streams[i]))
                    .collect();
                for &i in &old {
                    let seen = &mut state.streams[i];
                    (seen.restarted, seen.answered) = (None, None);
                }
                old
            };
            if old.is_empty() {
                return Ok(());
            }
            self.send(Command::Renew(old.clone()))?;
            let is_new = |s: &Seen| s.closed || s.came.is_none_or(|came| came >= asked);
            while asked.elapsed() < RENEW_WAIT {
                std::thread::sleep(Duration::from_millis(10));
                let state = self.status.lock();
                if state.stopped || old.iter().all(|&i| is_new(&state.streams[i])) {
                    break;
                }
            }
            self.send(Command::Resume)?;
            let mut state = self.status.lock();
            for &i in &old {
                let seen = &mut state.streams[i];
                tracing::debug!(stream = i, after = ?seen.answered, "a stream was started again");
                if seen.weigh() && !self.resends.0.swap(true, Ordering::Relaxed) {
                    tracing::info!("the desktop sends the picture of a still screen when asked");
                }
            }
            let known = self.resends.0.load(Ordering::Relaxed);
            for i in old {
                let seen = &mut state.streams[i];
                if is_new(seen) {
                    continue;
                }
                if known || !seen.streaming {
                    seen.silent = true;
                } else {
                    // Whether this compositor does that at all isn't known.
                    // A still screen must not count as a failure.
                    tracing::debug!(stream = i, "a stream did not send its picture again");
                }
            }
            Ok(())
        }

        fn ask(&self, wanted: &[bool]) -> Result<Vec<Result<Scaled, String>>, String> {
            self.alive()?;
            self.renew(wanted)?;
            let (tx, rx) = mpsc::channel();
            self.send(Command::Capture(wanted.to_vec(), tx))?;
            let mut frames = rx
                .recv_timeout(CAPTURE_WAIT)
                .map_err(|_| "the PipeWire thread did not answer".to_owned())?;
            for (frame, seen) in frames.iter_mut().zip(&self.status.lock().streams) {
                if seen.silent && frame.is_ok() {
                    *frame = Err("the compositor no longer sends this monitor's picture".into());
                }
            }
            Ok(frames)
        }

        /// The newest picture of every stream, in the order of the nodes
        /// given to [`Self::open`], each at its final size. A stream that
        /// has nothing to give is an error of its own.
        pub fn frames(&self) -> Vec<Result<Scaled, String>> {
            self.frames_of(&vec![true; self.streams])
        }

        /// [`Self::frames`], reading only the streams that are `wanted`: the
        /// others are an error, and nothing is asked of them. For a monitor
        /// known to be gone, whose stream would be waited for in vain.
        pub fn frames_of(&self, wanted: &[bool]) -> Vec<Result<Scaled, String>> {
            let wanted: Vec<bool> = (0..self.streams)
                .map(|i| wanted.get(i).copied().unwrap_or(true))
                .collect();
            let fail = |e: String| (0..self.streams).map(|_| Err(e.clone())).collect();
            loop {
                let frames = match self.ask(&wanted) {
                    Ok(f) => f,
                    Err(e) => return fail(e),
                };
                // Just opened: give the first pictures a moment to come.
                let missing = frames.iter().zip(&wanted).any(|(f, w)| *w && f.is_err());
                let waiting = missing && self.opened.elapsed() < FIRST_FRAME_WAIT;
                if !waiting || self.ended().is_some() {
                    return frames;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    impl Drop for Reader {
        fn drop(&mut self) {
            let _ = self.commands.send(Command::Quit);
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    /// A serialized format offer: packed RGB of any size. With
    /// `low_rate`, at most one frame a second; without, at whatever rate
    /// the compositor sends.
    fn format_offer(low_rate: bool) -> Result<Vec<u8>, String> {
        use spa::param::format::{FormatProperties, MediaSubtype, MediaType};
        use spa::pod::{self, ChoiceValue, Value};
        use spa::utils::{Choice, ChoiceEnum, ChoiceFlags, Fraction, Id, Rectangle};

        let formats: Vec<Id> = OFFERED.iter().map(|(f, _)| Id(f.as_raw())).collect();
        let mut properties = vec![
            pod::Property::new(
                FormatProperties::MediaType.as_raw(),
                Value::Id(Id(MediaType::Video.as_raw())),
            ),
            pod::Property::new(
                FormatProperties::MediaSubtype.as_raw(),
                Value::Id(Id(MediaSubtype::Raw.as_raw())),
            ),
            pod::Property::new(
                FormatProperties::VideoFormat.as_raw(),
                Value::Choice(ChoiceValue::Id(Choice(
                    ChoiceFlags::empty(),
                    ChoiceEnum::Enum {
                        default: formats[0],
                        alternatives: formats,
                    },
                ))),
            ),
            pod::Property::new(
                FormatProperties::VideoSize.as_raw(),
                Value::Choice(ChoiceValue::Rectangle(Choice(
                    ChoiceFlags::empty(),
                    ChoiceEnum::Range {
                        default: Rectangle {
                            width: 1920,
                            height: 1080,
                        },
                        min: Rectangle {
                            width: 1,
                            height: 1,
                        },
                        max: Rectangle {
                            width: super::MAX_SIDE,
                            height: super::MAX_SIDE,
                        },
                    },
                ))),
            ),
        ];
        if low_rate {
            // A variable rate, capped at one frame a second.
            properties.push(pod::Property::new(
                FormatProperties::VideoFramerate.as_raw(),
                Value::Fraction(Fraction { num: 0, denom: 1 }),
            ));
            properties.push(pod::Property::new(
                FormatProperties::VideoMaxFramerate.as_raw(),
                Value::Choice(ChoiceValue::Fraction(Choice(
                    ChoiceFlags::empty(),
                    ChoiceEnum::Range {
                        default: Fraction { num: 1, denom: 1 },
                        min: Fraction { num: 0, denom: 1 },
                        max: Fraction { num: 1, denom: 1 },
                    },
                ))),
            ));
        }
        serialize(pod::Object {
            type_: spa::utils::SpaTypes::ObjectParamFormat.as_raw(),
            id: spa::param::ParamType::EnumFormat.as_raw(),
            properties,
        })
    }

    /// The serialized buffer request: a few buffers (one is always kept),
    /// of memory the stream can map.
    fn buffer_request() -> Result<Vec<u8>, String> {
        use spa::pod::{self, ChoiceValue, Value};
        use spa::utils::{Choice, ChoiceEnum, ChoiceFlags};

        let memory = (1i32 << spa::sys::SPA_DATA_MemPtr) | (1i32 << spa::sys::SPA_DATA_MemFd);
        let object = pod::Object {
            type_: spa::utils::SpaTypes::ObjectParamBuffers.as_raw(),
            id: spa::param::ParamType::Buffers.as_raw(),
            properties: vec![
                pod::Property::new(
                    spa::sys::SPA_PARAM_BUFFERS_buffers,
                    Value::Choice(ChoiceValue::Int(Choice(
                        ChoiceFlags::empty(),
                        ChoiceEnum::Range {
                            default: 4,
                            min: 3,
                            max: 16,
                        },
                    ))),
                ),
                pod::Property::new(
                    spa::sys::SPA_PARAM_BUFFERS_dataType,
                    Value::Choice(ChoiceValue::Int(Choice(
                        ChoiceFlags::empty(),
                        ChoiceEnum::Flags {
                            default: memory,
                            flags: vec![memory],
                        },
                    ))),
                ),
            ],
        };
        serialize(object)
    }

    /// Asks that each buffer says how its picture was turned.
    fn turn_request() -> Result<Vec<u8>, String> {
        use spa::pod::{self, Value};
        serialize(pod::Object {
            type_: spa::utils::SpaTypes::ObjectParamMeta.as_raw(),
            id: spa::param::ParamType::Meta.as_raw(),
            properties: vec![
                pod::Property::new(
                    spa::sys::SPA_PARAM_META_type,
                    Value::Id(spa::utils::Id(META_VIDEO_TRANSFORM)),
                ),
                pod::Property::new(spa::sys::SPA_PARAM_META_size, Value::Int(4)),
            ],
        })
    }

    fn serialize(object: spa::pod::Object) -> Result<Vec<u8>, String> {
        spa::pod::serialize::PodSerializer::serialize(
            std::io::Cursor::new(Vec::new()),
            &spa::pod::Value::Object(object),
        )
        .map(|(cursor, _)| cursor.into_inner())
        .map_err(|e| format!("cannot write a PipeWire parameter: {e:?}"))
    }

    /// What the reader ends with after a panic on its thread.
    const FAULT: &str = "a fault of Faro's in reading the screen";

    /// The PipeWire thread.
    fn run(
        remote: OwnedFd,
        nodes: Vec<u32>,
        watch: Watch,
        by: Producer,
        receiver: pw::channel::Receiver<Command>,
        ready: mpsc::Sender<Result<(), String>>,
        status: Status,
    ) {
        pw::init();
        let served = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            serve(remote, &nodes, watch, by, receiver, &ready, &status)
        }));
        if let Err(e) = served.unwrap_or_else(|_| Err(FAULT.into())) {
            // Before `ready` was answered this is the open's error; after,
            // nobody is listening and the status says it.
            let _ = ready.send(Err(e.clone()));
            status.end(e);
        }
        status.lock().stopped = true;
    }

    fn serve(
        remote: OwnedFd,
        nodes: &[u32],
        watch: Watch,
        by: Producer,
        receiver: pw::channel::Receiver<Command>,
        ready: &mpsc::Sender<Result<(), String>>,
        status: &Status,
    ) -> Result<(), String> {
        let err = |what: &str| {
            let what = what.to_owned();
            move |e: pw::Error| format!("{what}: {e}")
        };
        let mainloop = pw::main_loop::MainLoopRc::new(None).map_err(err("PipeWire loop"))?;
        let context =
            pw::context::ContextRc::new(&mainloop, None).map_err(err("PipeWire context"))?;
        let remote_peer = daemon_of(remote.as_fd());
        let watch = |remote_peer| match watch {
            Watch::Own => own_connection(remote_peer),
            Watch::On(fd) => Ok(fd),
        };
        let core = context
            .connect_fd_rc(remote, None)
            .map_err(err("connecting to the shared PipeWire"))?;

        // The portal's connection is shown the monitors' nodes and nothing
        // else, so what is linked to what is watched on another one.
        let watch = match watch(remote_peer) {
            Ok(fd) => {
                let core = context.connect_fd_rc(fd, None);
                Some(core.map_err(err("connecting to PipeWire"))?)
            }
            Err(why) => {
                tracing::warn!(%why, "cannot watch what the screen's streams are linked to");
                None
            }
        };

        // PipeWire calls what follows, and a panic must not go back to it.
        let guard = Guard::new({
            let status = status.clone();
            let mainloop = mainloop.downgrade();
            move || {
                status.end(FAULT.into());
                if let Some(l) = mainloop.upgrade() {
                    l.quit();
                }
            }
        });

        // Whoever waits for a sign of life, and the calls that ask for it:
        // one on each connection.
        let waiting: Rc<RefCell<Waiting>> = Rc::default();
        let hear = |core: &pw::core::CoreRc, which: usize| {
            let done = {
                let waiting = waiting.clone();
                // PipeWire 0.3.48 also says this unasked, of other objects.
                move |id, seq| {
                    if id == pw::core::PW_ID_CORE {
                        waiting.borrow_mut().answered(which, seq);
                    }
                }
            };
            // The connection itself failing ends every stream.
            let error = {
                let status = status.clone();
                let mainloop = mainloop.downgrade();
                move |id, res, message: &str| {
                    // "Unknown resource": we spoke to something that the
                    // daemon has just taken away, such as a stream the
                    // session manager ended. The stream says so itself,
                    // and the connection goes on.
                    if id == pw::core::PW_ID_CORE && res != -libc::ENOENT {
                        status.end(format!("the PipeWire connection failed ({res}): {message}"));
                        if let Some(l) = mainloop.upgrade() {
                            l.quit();
                        }
                    }
                }
            };
            events::listen_to_core(core, &guard, done, error)
        };
        let _heard = [Some(hear(&core, 0)), watch.as_ref().map(|w| hear(w, 1))];

        // In order of preference: a compositor that can't do the low rate
        // (it offers one fixed rate, say) still gets a format to agree on.
        let offers = [format_offer(true)?, format_offer(false)?];
        let request = [buffer_request()?, turn_request()?];
        let mut streams = Vec::with_capacity(nodes.len());
        let mut listeners = Vec::with_capacity(nodes.len());
        for (index, &node) in nodes.iter().enumerate() {
            let held = Rc::new(RefCell::new(Held {
                index,
                node,
                format: None,
                buffer: std::ptr::null_mut(),
                error: None,
                unusable: None,
                renewing: false,
            }));
            let stream = pw::stream::StreamRc::new(
                core.clone(),
                "faro-screen",
                pw::properties::properties! {
                    *pw::keys::MEDIA_TYPE => "Video",
                    *pw::keys::MEDIA_CATEGORY => "Capture",
                    *pw::keys::MEDIA_ROLE => "Screen",
                    // This monitor's node or nothing: the session manager
                    // must not link the stream to another one, whether
                    // somebody asks it to or the node goes away.
                    "node.dont-reconnect" => "true",
                    // The same for WirePlumber 0.5 (not tried).
                    "node.dont-move" => "true",
                },
            )
            .map_err(err("PipeWire stream"))?;
            let listener = listen(&stream, &held, status, &guard, &request)?;
            let mut pods = Vec::with_capacity(offers.len());
            for offer in &offers {
                pods.push(spa::pod::Pod::from_bytes(offer).ok_or("the format offer is not a pod")?);
            }
            stream
                .connect(
                    spa::utils::Direction::Input,
                    Some(node),
                    pw::stream::StreamFlags::AUTOCONNECT | pw::stream::StreamFlags::MAP_BUFFERS,
                    &mut pods,
                )
                .map_err(err("connecting a screen stream"))?;
            listeners.push(listener);
            streams.push((stream, held));
        }
        let streams = Rc::new(streams);

        // What is linked to what, and who made what.
        let links: Rc<RefCell<Vec<Link>>> = Rc::default();
        let makers: Rc<RefCell<Makers>> = Rc::new(RefCell::new(Makers {
            by,
            watching: watch.is_some(),
            clients: HashMap::new(),
            nodes: HashMap::new(),
            good: HashSet::new(),
        }));
        let seen_by = watch.as_ref().unwrap_or(&core);
        let registry = seen_by
            .get_registry_rc()
            .map_err(err("PipeWire registry"))?;
        let _registry_listener = events::listen_to_registry(
            registry,
            &guard,
            {
                let (links, streams, status) = (links.clone(), streams.clone(), status.clone());
                let makers = makers.clone();
                move |global: &Global| {
                    makers.borrow_mut().note(global);
                    let Some(link) = Link::of(global) else { return };
                    links.borrow_mut().push(link);
                    only_the_named(&streams, &links.borrow(), &status);
                }
            },
            {
                let (links, streams, status) = (links.clone(), streams.clone(), status.clone());
                let makers = makers.clone();
                move |id| {
                    makers.borrow_mut().forget(id);
                    links.borrow_mut().retain(|l| l.id != id);
                    // A number is used again: what has it next is not the
                    // monitor.
                    for (stream, held) in streams.iter().filter(|s| s.1.borrow().node == id) {
                        shut(stream, held, "the monitor's node is gone", &status);
                    }
                }
            },
        );

        let _receiver = receiver.attach(mainloop.loop_(), {
            let mainloop = mainloop.downgrade();
            let (streams, status) = (streams.clone(), status.clone());
            let act = move |command| match command {
                Command::Alive(reply) => {
                    let calls = events::sync(&core).and_then(|a| {
                        Ok([Some(a), watch.as_deref().map(events::sync).transpose()?])
                    });
                    // Whoever waited before has given up.
                    *waiting.borrow_mut() = match calls {
                        Ok(calls) => Waiting {
                            calls,
                            reply: Some(reply),
                        },
                        // The asker sees that nobody will answer.
                        Err(why) => {
                            tracing::warn!(%why, "no sign of life from PipeWire");
                            Waiting::default()
                        }
                    };
                }
                Command::Renew(which) => {
                    for (stream, held) in which.iter().filter_map(|&i| streams.get(i)) {
                        held.borrow_mut().renewing = true;
                        let _ = stream.set_active(false);
                    }
                }
                Command::Resume => {
                    for (stream, held) in streams.iter() {
                        if std::mem::take(&mut held.borrow_mut().renewing) {
                            let _ = stream.set_active(true);
                        }
                    }
                }
                Command::Capture(wanted, reply) => {
                    only_the_named(&streams, &links.borrow(), &status);
                    // The daemon has just answered on both connections, so
                    // it has said what there is.
                    let unknown = by_the_desktop(&streams, &mut makers.borrow_mut(), &status);
                    let frames = streams
                        .iter()
                        .zip(wanted)
                        .zip(unknown)
                        .map(|(((_, held), wanted), unknown)| match wanted {
                            true => match held.borrow().frame() {
                                Ok(_) if unknown => {
                                    Err("PipeWire doesn't say who makes the picture".into())
                                }
                                frame => frame,
                            },
                            false => Err("not asked for".into()),
                        })
                        .collect();
                    // If the asker gave up, the frames drop here, wiped.
                    let _ = reply.send(frames);
                }
                Command::Quit => {
                    if let Some(l) = mainloop.upgrade() {
                        l.quit();
                    }
                }
            };
            move |command| guard.run(|| act(command))
        });

        let _ = ready.send(Ok(()));
        mainloop.run();

        // Give the kept buffers back before the streams go.
        for (stream, held) in streams.iter() {
            held.borrow_mut().release(stream, status);
        }
        drop(listeners);
        Ok(())
    }

    /// Whoever waits for the daemon's answer.
    #[derive(Default)]
    struct Waiting {
        /// The call on each connection that is still to be answered.
        calls: [Option<i32>; 2],
        reply: Option<mpsc::Sender<()>>,
    }

    impl Waiting {
        fn answered(&mut self, which: usize, seq: i32) {
            if self.calls[which] == Some(seq) {
                self.calls[which] = None;
            }
            if self.calls == [None; 2] {
                if let Some(reply) = self.reply.take() {
                    let _ = reply.send(());
                }
            }
        }
    }

    /// A stream and what is known of it.
    type Open = (pw::stream::StreamRc, Rc<RefCell<Held>>);

    /// One link between two nodes.
    #[derive(Debug, Clone, Copy)]
    struct Link {
        id: u32,
        from: u32,
        to: u32,
    }

    impl Link {
        fn of(global: &Global) -> Option<Link> {
            if !global.is(&pw::types::ObjectType::Link) {
                return None;
            }
            Some(Link {
                id: global.id,
                from: global.number("link.output.node")?,
                to: global.number("link.input.node")?,
            })
        }
    }

    /// End a stream for good.
    fn shut(
        stream: &pw::stream::Stream,
        held: &Rc<RefCell<Held>>,
        why: &'static str,
        status: &Status,
    ) {
        if !status.is_open(held.borrow().index) {
            return;
        }
        {
            let mut h = held.borrow_mut();
            h.release(stream, status);
            h.close(why.into(), status);
        }
        // Not borrowed: the stream says at once that it is unconnected.
        let _ = stream.disconnect();
    }

    /// Who made the nodes there are.
    struct Makers {
        by: Producer,
        /// PipeWire shows this connection its clients.
        watching: bool,
        /// Each client's process.
        clients: HashMap<u32, u32>,
        /// The client each node belongs to.
        nodes: HashMap<u32, u32>,
        /// The clients found to be the desktop.
        good: HashSet<u32>,
    }

    impl Makers {
        fn note(&mut self, global: &Global) {
            if global.is(&pw::types::ObjectType::Client) {
                if let Some(pid) = global.number("pipewire.sec.pid") {
                    self.clients.insert(global.id, pid);
                }
            } else if global.is(&pw::types::ObjectType::Node) {
                if let Some(client) = global.number("client.id") {
                    self.nodes.insert(global.id, client);
                }
            }
        }

        fn forget(&mut self, id: u32) {
            self.clients.remove(&id);
            self.nodes.remove(&id);
            self.good.remove(&id);
        }

        /// Whether the desktop made `node`; `None` when that isn't known.
        fn is_the_desktop_s(&mut self, node: u32) -> Option<bool> {
            if matches!(self.by, Producer::Any) {
                return Some(true);
            }
            if !self.watching {
                return None;
            }
            let client = *self.nodes.get(&node)?;
            if self.good.contains(&client) {
                return Some(true);
            }
            let pid = *self.clients.get(&client)?;
            // One that has ended is no longer shown by the kernel.
            crate::procfs::start_time(pid)?;
            let is = match &self.by {
                Producer::Any => true,
                Producer::Runs(programs) => crate::kde::client::runs_one_of(pid, programs),
                Producer::Judged(judge) => (judge.0)(pid),
            };
            if is {
                self.good.insert(client);
            }
            Some(is)
        }
    }

    /// End every stream that shows something the desktop didn't make. The
    /// answer: of which that isn't known.
    fn by_the_desktop(streams: &[Open], makers: &mut Makers, status: &Status) -> Vec<bool> {
        let judge = |(stream, held): &Open| {
            let node = held.borrow().node;
            let known = makers.is_the_desktop_s(node);
            if known == Some(false) {
                shut(
                    stream,
                    held,
                    "the picture is made by a program that is not the system's desktop",
                    status,
                );
            }
            known.is_none()
        };
        streams.iter().map(judge).collect()
    }

    /// End every stream that something else than its own monitor's node is
    /// linked to: what it shows is not that monitor.
    fn only_the_named(streams: &[Open], links: &[Link], status: &Status) {
        for (stream, held) in streams {
            let me = stream.node_id();
            let node = held.borrow().node;
            if links.iter().any(|l| l.to == me && l.from != node) {
                shut(
                    stream,
                    held,
                    "the stream was linked to something that isn't its monitor",
                    status,
                );
            }
        }
    }

    /// Follow what happens to `stream`.
    fn listen(
        stream: &pw::stream::StreamRc,
        held: &Rc<RefCell<Held>>,
        status: &Status,
        guard: &Guard,
        request: &[Vec<u8>; 2],
    ) -> Result<pw::stream::StreamListener<Rc<RefCell<Held>>>, String> {
        stream
            .add_local_listener_with_user_data(held.clone())
            .state_changed({
                let (guard, status) = (guard.clone(), status.clone());
                move |stream, held, _old, new| {
                    guard.run(|| {
                        use pw::stream::StreamState as S;
                        let streaming = matches!(new, S::Streaming);
                        status.lock().streams[held.borrow().index].streaming = streaming;
                        match new {
                            S::Error(e) => {
                                let why = format!("the stream failed: {e}");
                                held.borrow_mut().close(why, &status);
                            }
                            S::Unconnected => {
                                let why = "the stream was disconnected".into();
                                held.borrow_mut().close(why, &status);
                            }
                            S::Paused => {
                                let mut h = held.borrow_mut();
                                if std::mem::take(&mut h.renewing) {
                                    // Paused on purpose; the picture stays until
                                    // the next comes.
                                    status.restarted(h.index);
                                    drop(h);
                                    let _ = stream.set_active(true);
                                } else {
                                    // Not streaming: the kept picture may be
                                    // old by the time it streams again.
                                    h.release(stream, &status);
                                }
                            }
                            S::Connecting | S::Streaming => {}
                        }
                    })
                }
            })
            .param_changed({
                let (guard, status) = (guard.clone(), status.clone());
                let request = request.clone();
                move |stream, held, id, param| {
                    guard.run(|| {
                        if id != spa::param::ParamType::Format.as_raw() {
                            return;
                        }
                        let mut h = held.borrow_mut();
                        // Buffers of the old format are not this format's.
                        h.release(stream, &status);
                        h.format = None;
                        h.unusable = None;
                        let Some(param) = param else { return };
                        let mut info = spa::param::video::VideoInfoRaw::default();
                        if info.parse(param).is_err() {
                            h.error = Some("the stream's format can't be read".into());
                            return;
                        }
                        let Some(packed) = packed_of(info.format()) else {
                            h.error = Some(format!(
                                "the stream's pixel format ({:?}) is not one Faro reads",
                                info.format()
                            ));
                            return;
                        };
                        h.error = None;
                        h.format = Some(VideoFormat {
                            packed,
                            width: info.size().width,
                            height: info.size().height,
                        });
                        tracing::debug!(
                            width = info.size().width,
                            height = info.size().height,
                            format = ?info.format(),
                            "screen stream format"
                        );
                        let mut pods: Vec<_> = request
                            .iter()
                            .filter_map(|r| spa::pod::Pod::from_bytes(r))
                            .collect();
                        if let Err(e) = stream.update_params(&mut pods) {
                            tracing::debug!(error = %e, "could not ask for memory buffers");
                        }
                    })
                }
            })
            .remove_buffer({
                let (guard, status) = (guard.clone(), status.clone());
                move |_stream, held, buffer| {
                    guard.run(|| {
                        // The stream is freeing it: it must not be given back.
                        let mut h = held.borrow_mut();
                        if h.buffer == buffer {
                            h.buffer = std::ptr::null_mut();
                            status.no_picture(h.index);
                        }
                    })
                }
            })
            .process({
                let (guard, status) = (guard.clone(), status.clone());
                move |stream, held| {
                    guard.run(|| {
                        let mut h = held.borrow_mut();
                        // Keep the newest that has a picture; everything else
                        // goes back.
                        loop {
                            // SAFETY: called on the loop thread, from the
                            // stream's own `process`.
                            let next = unsafe { stream.dequeue_raw_buffer() };
                            if next.is_null() {
                                break;
                            }
                            // SAFETY: just handed out by the stream, and given
                            // back below at the earliest.
                            if let Err(why) = unsafe { picture(next) } {
                                let now = Instant::now();
                                let first = h.unusable.map_or(now, |(first, ..)| first);
                                h.unusable = Some((first, now, why));
                                if now.duration_since(first) >= STALLED_AFTER {
                                    status.lock().streams[h.index].damaged = true;
                                }
                                // SAFETY: as in `give_back`.
                                unsafe { stream.queue_raw_buffer(next) };
                                continue;
                            }
                            h.give_back(stream);
                            h.buffer = next;
                            h.unusable = None;
                            status.picture(h.index);
                        }
                    })
                }
            })
            .register()
            .map_err(|e| format!("PipeWire stream listener: {e}"))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// One round: started again, unless `None`, and a picture this long
        /// after.
        fn round(seen: &mut Seen, after: Option<Duration>) -> bool {
            (seen.restarted, seen.answered) = (Some(Instant::now()), after);
            if after.is_some() {
                seen.restarted = None;
            }
            seen.weigh()
        }

        #[test]
        fn only_answers_at_once_and_in_a_row_show_that_pictures_are_sent_again() {
            let mut seen = Seen::NEW;
            for _ in 1..ANSWERS_NEEDED {
                assert!(!round(&mut seen, Some(AT_ONCE)));
            }
            assert!(round(&mut seen, Some(AT_ONCE)));
            for chance in [Some(AT_ONCE * 2), None] {
                let mut seen = Seen::NEW;
                for _ in 0..3 {
                    for _ in 1..ANSWERS_NEEDED {
                        assert!(!round(&mut seen, Some(AT_ONCE)));
                    }
                    assert!(!round(&mut seen, chance), "{chance:?}");
                }
            }
        }

        #[test]
        fn a_picture_that_was_dropped_is_no_answer() {
            let mut seen = Seen::NEW;
            for _ in 0..ANSWERS_NEEDED * 2 {
                seen.restarted = Some(Instant::now());
                seen.no_picture();
                // What comes afterwards was not asked for.
                seen.picture();
                assert!(!seen.weigh());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn format(packed: Packed, width: u32, height: u32) -> VideoFormat {
        VideoFormat {
            packed,
            width,
            height,
        }
    }

    /// One red, one green, one blue and one white pixel in `packed`.
    fn four_pixels(packed: Packed) -> Vec<u8> {
        let colours = [[255u8, 0, 0], [0, 255, 0], [0, 0, 255], [255, 255, 255]];
        colours
            .iter()
            .flat_map(|&[r, g, b]| match packed {
                Packed::Bgrx => vec![b, g, r, 0x7f],
                Packed::Rgbx => vec![r, g, b, 0x7f],
                Packed::Xrgb => vec![0x7f, r, g, b],
                Packed::Xbgr => vec![0x7f, b, g, r],
                Packed::Rgb => vec![r, g, b],
                Packed::Bgr => vec![b, g, r],
            })
            .collect()
    }

    #[test]
    fn every_packed_format_reads_as_the_same_colours() {
        for packed in [
            Packed::Bgrx,
            Packed::Rgbx,
            Packed::Xrgb,
            Packed::Xbgr,
            Packed::Rgb,
            Packed::Bgr,
        ] {
            let data = four_pixels(packed);
            let frame = read_frame(&data, 0, format(packed, 4, 1), 768).unwrap();
            assert_eq!((frame.width, frame.height), (4, 1));
            assert_eq!(
                &frame.rgba[..],
                &[255, 0, 0, 255, 0, 255, 0, 255, 0, 0, 255, 255, 255, 255, 255, 255],
                "{packed:?}"
            );
        }
    }

    #[test]
    fn padded_rows_are_skipped() {
        // Two rows of two pixels, each row padded to twelve bytes.
        let mut data = Vec::new();
        for row in 0..2u8 {
            data.extend_from_slice(&[row * 10, 0, 200, 0, row * 10, 0, 200, 0]);
            data.extend_from_slice(&[0xee; 4]);
        }
        let frame = read_frame(&data, 12, format(Packed::Bgrx, 2, 2), 768).unwrap();
        assert_eq!(
            &frame.rgba[..],
            &[200, 0, 0, 255, 200, 0, 0, 255, 200, 0, 10, 255, 200, 0, 10, 255]
        );
        // The last row doesn't need its padding.
        let frame = read_frame(&data[..20], 12, format(Packed::Bgrx, 2, 2), 768).unwrap();
        assert_eq!(frame.rgba.len(), 16);
    }

    #[test]
    fn a_large_picture_comes_out_at_the_final_size() {
        let (w, h) = (2560u32, 1440u32);
        let data = vec![0x40u8; (w * h * 4) as usize];
        let frame = read_frame(&data, (w * 4) as i32, format(Packed::Bgrx, w, h), 768).unwrap();
        assert_eq!((frame.width, frame.height), (768, 432));
        assert!(frame.rgba.chunks(4).all(|p| p == [0x40, 0x40, 0x40, 255]));
    }

    #[test]
    fn a_buffer_that_does_not_hold_the_picture_is_refused() {
        let f = format(Packed::Bgrx, 4, 4);
        assert!(read_frame(&[0; 64], 16, f, 768).is_ok());
        assert!(read_frame(&[0; 63], 16, f, 768).is_err(), "one byte short");
        assert!(read_frame(&[0; 64], 8, f, 768).is_err(), "rows too short");
        assert!(read_frame(&[0; 64], 32, f, 768).is_err(), "rows too long");
        assert!(read_frame(&[0; 64], 0, f, 768).is_ok(), "packed");
        // A picture stored bottom up is not read as one that isn't, with
        // its padding taken for pixels.
        assert!(read_frame(&[0; 64], -16, f, 768).is_err());
        let narrow = format(Packed::Bgr, 5, 4);
        assert!(read_frame(&[0; 64], -16, narrow, 768).is_err());
        assert!(read_frame(&[0; 64], i32::MIN, f, 768).is_err());
        for bad in [
            format(Packed::Bgrx, 0, 4),
            format(Packed::Bgrx, 4, 0),
            format(Packed::Bgrx, MAX_SIDE + 1, 1),
            format(Packed::Bgrx, 1, u32::MAX),
        ] {
            assert!(read_frame(&[0; 64], 0, bad, 768).is_err(), "{bad:?}");
        }
    }
}
