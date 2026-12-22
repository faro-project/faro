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
//!
//! * **A stream that stops is an ended share.** The portal can go on
//!   calling a session open after its stream is gone (seen when GNOME's
//!   portal backend was restarted under a running share). A stream that
//!   has not been streaming for [`STALLED_AFTER`] ends the reader, so
//!   [`crate::portal`] makes the share again with the restore token.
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
//! buffer was read after it had been freed. Who can do that can also kill
//! the agent, and both end the same way (the service starts the agent
//! again and reports the gap), so it is not a new power. It is still a
//! crash and not a clean error. Keeping the agent's node out of the
//! session's graph for other clients is the portal's and the session
//! manager's job, and is not checked here.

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
/// valid bytes and `stride` its row length (0 or less: rows are packed).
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
        Ok(0) | Err(_) => packed_row,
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
pub use imp::{Reader, CAPTURE_WAIT, FIRST_FRAME_WAIT, STALLED_AFTER};

#[cfg(target_os = "linux")]
mod imp {
    use super::{read_frame, Packed, VideoFormat};
    use crate::pixels::Scaled;
    use faro_platform::MAX_FRAME_SIDE;
    use pipewire as pw;
    use pw::spa;
    use spa::param::video::VideoFormat as Spa;
    use std::cell::RefCell;
    use std::os::fd::OwnedFd;
    use std::rc::Rc;
    use std::sync::{mpsc, Arc, Mutex, PoisonError};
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

    enum Command {
        /// Answer with the newest picture of every stream, in order.
        Capture(mpsc::Sender<Vec<Result<Scaled, String>>>),
        Quit,
    }

    /// One stream's state, on the PipeWire thread.
    struct Held {
        format: Option<VideoFormat>,
        /// The newest buffer the compositor sent, kept out of its pool
        /// until a newer one comes.
        buffer: *mut pw::sys::pw_buffer,
        /// Why the stream can't be read, when it can't.
        error: Option<String>,
    }

    impl Held {
        /// Give the kept buffer back.
        fn release(&mut self, stream: &pw::stream::Stream) {
            let b = std::mem::replace(&mut self.buffer, std::ptr::null_mut());
            if !b.is_null() {
                // SAFETY: `b` came from this stream's `dequeue_raw_buffer`
                // and has not been queued or removed since: `remove_buffer`
                // forgets it before the stream frees it.
                unsafe { stream.queue_raw_buffer(b) };
            }
        }

        /// The kept buffer as a frame at its final size.
        fn frame(&self) -> Result<Scaled, String> {
            if let Some(e) = &self.error {
                return Err(e.clone());
            }
            let format = self.format.ok_or("the stream has no format yet")?;
            if self.buffer.is_null() {
                return Err("the stream has sent no picture yet".into());
            }
            // SAFETY: `self.buffer` is a buffer of this stream that it has
            // not freed (see `release`). Its `spa_buffer`, data array and
            // chunk are valid for as long, and with `MAP_BUFFERS` a memory
            // buffer's `data` points at `maxsize` mapped bytes. The
            // compositor doesn't write to a buffer the stream holds.
            unsafe {
                let spa_buf = (*self.buffer).buffer;
                if spa_buf.is_null() || (*spa_buf).n_datas == 0 || (*spa_buf).datas.is_null() {
                    return Err("the buffer holds no data".into());
                }
                let d = &*(*spa_buf).datas;
                if d.data.is_null() || d.chunk.is_null() {
                    return Err(
                        "the compositor sent a buffer that isn't mapped memory (a GPU buffer?)"
                            .into(),
                    );
                }
                let chunk = &*d.chunk;
                if chunk.flags & spa::sys::SPA_CHUNK_FLAG_CORRUPTED as i32 != 0 {
                    return Err("the compositor marked the buffer as damaged".into());
                }
                let max = d.maxsize as usize;
                let offset = chunk.offset as usize;
                let size = chunk.size as usize;
                if size == 0 || offset >= max || size > max - offset {
                    return Err("the buffer's chunk is outside the buffer".into());
                }
                let bytes = std::slice::from_raw_parts(d.data.cast::<u8>().add(offset), size);
                read_frame(bytes, chunk.stride, format, MAX_FRAME_SIDE).map_err(str::to_owned)
            }
        }
    }

    /// How long a stream may go without streaming (at the start, or after
    /// its monitor's node went away) before the reader counts as ended.
    /// A change of resolution pauses a stream for a moment; this is far
    /// longer.
    pub const STALLED_AFTER: Duration = Duration::from_secs(10);

    /// What the reader's owner can see of the PipeWire thread.
    #[derive(Default)]
    struct Status {
        /// Why the reader can't go on, once it can't.
        ended: Option<String>,
        /// The PipeWire thread has stopped: nothing answers any more.
        stopped: bool,
        /// For each stream, since when it has not been streaming.
        idle_since: Vec<Option<Instant>>,
    }

    /// Open streams on a share's nodes. Dropping it closes them.
    pub struct Reader {
        commands: pw::channel::Sender<Command>,
        status: Arc<Mutex<Status>>,
        thread: Option<JoinHandle<()>>,
        opened: Instant,
        streams: usize,
    }

    impl std::fmt::Debug for Reader {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Reader")
                .field("streams", &self.streams)
                .finish_non_exhaustive()
        }
    }

    fn end(status: &Arc<Mutex<Status>>, why: String) {
        let mut s = status.lock().unwrap_or_else(PoisonError::into_inner);
        if s.ended.is_none() {
            tracing::warn!(%why, "the screen's PipeWire streams ended");
            s.ended = Some(why);
        }
    }

    impl Reader {
        /// Read `nodes` over the PipeWire connection `remote` (the
        /// portal's `OpenPipeWireRemote`). Returns once the streams are
        /// asked for; their first pictures come a moment later.
        pub fn open(remote: OwnedFd, nodes: &[u32]) -> Result<Reader, String> {
            if nodes.is_empty() {
                return Err("no streams to read".into());
            }
            let (commands, receiver) = pw::channel::channel::<Command>();
            let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
            let status = Arc::new(Mutex::new(Status {
                idle_since: vec![Some(Instant::now()); nodes.len()],
                ..Status::default()
            }));
            let thread_status = status.clone();
            let nodes_owned = nodes.to_vec();
            let thread = std::thread::Builder::new()
                .name("faro-pipewire".into())
                .spawn(move || run(remote, nodes_owned, receiver, ready_tx, thread_status))
                .map_err(|e| format!("cannot start the PipeWire thread: {e}"))?;
            match ready_rx.recv_timeout(CAPTURE_WAIT) {
                Ok(Ok(())) => Ok(Reader {
                    commands,
                    status,
                    thread: Some(thread),
                    opened: Instant::now(),
                    streams: nodes.len(),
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

        /// Why the reader can't go on (the connection was lost, a stream
        /// failed, or one has not been streaming for [`STALLED_AFTER`]:
        /// its monitor's node is gone although nobody said the share
        /// ended), once it can't. The share then has to be made again.
        pub fn ended(&self) -> Option<String> {
            let status = self.status.lock().unwrap_or_else(PoisonError::into_inner);
            if status.ended.is_some() {
                return status.ended.clone();
            }
            status
                .idle_since
                .iter()
                .flatten()
                .any(|since| since.elapsed() >= STALLED_AFTER)
                .then(|| "a screen stream is not streaming".to_owned())
        }

        fn ask(&self) -> Result<Vec<Result<Scaled, String>>, String> {
            {
                let status = self.status.lock().unwrap_or_else(PoisonError::into_inner);
                if status.stopped {
                    return Err(status
                        .ended
                        .clone()
                        .unwrap_or_else(|| "the PipeWire thread has stopped".into()));
                }
            }
            let (tx, rx) = mpsc::channel();
            self.commands
                .send(Command::Capture(tx))
                .map_err(|_| "the PipeWire thread is gone".to_owned())?;
            rx.recv_timeout(CAPTURE_WAIT)
                .map_err(|_| "the PipeWire thread did not answer".to_owned())
        }

        /// The newest picture of every stream, in the order of the nodes
        /// given to [`Self::open`], each at its final size. A stream that
        /// has nothing to give is an error of its own.
        pub fn frames(&self) -> Vec<Result<Scaled, String>> {
            let fail = |e: String| (0..self.streams).map(|_| Err(e.clone())).collect();
            loop {
                let frames = match self.ask() {
                    Ok(f) => f,
                    Err(e) => return fail(e),
                };
                // Just opened: give the first pictures a moment to come.
                let waiting =
                    frames.iter().any(Result::is_err) && self.opened.elapsed() < FIRST_FRAME_WAIT;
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

    fn serialize(object: spa::pod::Object) -> Result<Vec<u8>, String> {
        spa::pod::serialize::PodSerializer::serialize(
            std::io::Cursor::new(Vec::new()),
            &spa::pod::Value::Object(object),
        )
        .map(|(cursor, _)| cursor.into_inner())
        .map_err(|e| format!("cannot write a PipeWire parameter: {e:?}"))
    }

    /// The PipeWire thread.
    fn run(
        remote: OwnedFd,
        nodes: Vec<u32>,
        receiver: pw::channel::Receiver<Command>,
        ready: mpsc::Sender<Result<(), String>>,
        status: Arc<Mutex<Status>>,
    ) {
        pw::init();
        if let Err(e) = serve(remote, &nodes, receiver, &ready, &status) {
            // Before `ready` was answered this is the open's error; after,
            // nobody is listening and the status says it.
            let _ = ready.send(Err(e.clone()));
            end(&status, e);
        }
        status
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .stopped = true;
    }

    fn serve(
        remote: OwnedFd,
        nodes: &[u32],
        receiver: pw::channel::Receiver<Command>,
        ready: &mpsc::Sender<Result<(), String>>,
        status: &Arc<Mutex<Status>>,
    ) -> Result<(), String> {
        let err = |what: &str| {
            let what = what.to_owned();
            move |e: pw::Error| format!("{what}: {e}")
        };
        let mainloop = pw::main_loop::MainLoopRc::new(None).map_err(err("PipeWire loop"))?;
        let context =
            pw::context::ContextRc::new(&mainloop, None).map_err(err("PipeWire context"))?;
        let core = context
            .connect_fd_rc(remote, None)
            .map_err(err("connecting to the shared PipeWire"))?;

        // The connection itself failing ends every stream.
        let _core_listener = core
            .add_listener_local()
            .error({
                let status = status.clone();
                let mainloop = mainloop.downgrade();
                move |id, _seq, res, message| {
                    if id == pw::core::PW_ID_CORE {
                        end(
                            &status,
                            format!("the PipeWire connection failed ({res}): {message}"),
                        );
                        if let Some(l) = mainloop.upgrade() {
                            l.quit();
                        }
                    }
                }
            })
            .register();

        // In order of preference: a compositor that can't do the low rate
        // (it offers one fixed rate, say) still gets a format to agree on.
        let offers = [format_offer(true)?, format_offer(false)?];
        let request = buffer_request()?;
        let mut streams = Vec::with_capacity(nodes.len());
        let mut listeners = Vec::with_capacity(nodes.len());
        let mut held = Vec::with_capacity(nodes.len());
        for (index, &node) in nodes.iter().enumerate() {
            let state = Rc::new(RefCell::new(Held {
                format: None,
                buffer: std::ptr::null_mut(),
                error: None,
            }));
            let stream = pw::stream::StreamBox::new(
                &core,
                "faro-screen",
                pw::properties::properties! {
                    *pw::keys::MEDIA_TYPE => "Video",
                    *pw::keys::MEDIA_CATEGORY => "Capture",
                    *pw::keys::MEDIA_ROLE => "Screen",
                },
            )
            .map_err(err("PipeWire stream"))?;
            let listener = stream
                .add_local_listener_with_user_data(state.clone())
                .state_changed({
                    let status = status.clone();
                    move |stream, held, _old, new| {
                        use pw::stream::StreamState as S;
                        {
                            let mut status = status.lock().unwrap_or_else(PoisonError::into_inner);
                            if let Some(idle) = status.idle_since.get_mut(index) {
                                match new {
                                    S::Streaming => *idle = None,
                                    _ => {
                                        idle.get_or_insert_with(Instant::now);
                                    }
                                }
                            }
                        }
                        match new {
                            S::Error(e) => {
                                let mut h = held.borrow_mut();
                                // Its buffers are gone with it.
                                h.buffer = std::ptr::null_mut();
                                h.error = Some(format!("the stream failed: {e}"));
                                end(&status, format!("a screen stream failed: {e}"));
                            }
                            S::Unconnected => {
                                held.borrow_mut().buffer = std::ptr::null_mut();
                                end(&status, "a screen stream was disconnected".into());
                            }
                            S::Paused => {
                                // Not streaming: the kept picture may be
                                // old by the time it streams again.
                                held.borrow_mut().release(stream);
                            }
                            S::Connecting | S::Streaming => {}
                        }
                    }
                })
                .param_changed({
                    let request = request.clone();
                    move |stream, held, id, param| {
                        if id != spa::param::ParamType::Format.as_raw() {
                            return;
                        }
                        let mut h = held.borrow_mut();
                        // Buffers of the old format are not this format's.
                        h.release(stream);
                        h.format = None;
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
                        if let Some(pod) = spa::pod::Pod::from_bytes(&request) {
                            if let Err(e) = stream.update_params(&mut [pod]) {
                                tracing::debug!(error = %e, "could not ask for memory buffers");
                            }
                        }
                    }
                })
                .remove_buffer(|_stream, held, buffer| {
                    // The stream is freeing it: it must not be given back.
                    let mut h = held.borrow_mut();
                    if h.buffer == buffer {
                        h.buffer = std::ptr::null_mut();
                    }
                })
                .process(|stream, held| {
                    let mut h = held.borrow_mut();
                    // Keep the newest; everything older goes back.
                    loop {
                        // SAFETY: called on the loop thread, from the
                        // stream's own `process`.
                        let next = unsafe { stream.dequeue_raw_buffer() };
                        if next.is_null() {
                            break;
                        }
                        h.release(stream);
                        h.buffer = next;
                    }
                })
                .register()
                .map_err(err("PipeWire stream listener"))?;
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
            streams.push(stream);
            listeners.push(listener);
            held.push(state);
        }

        let _receiver = receiver.attach(mainloop.loop_(), {
            let mainloop = mainloop.downgrade();
            let held = held.clone();
            move |command| match command {
                Command::Capture(reply) => {
                    let frames = held.iter().map(|h| h.borrow().frame()).collect();
                    // If the asker gave up, the frames drop here, wiped.
                    let _ = reply.send(frames);
                }
                Command::Quit => {
                    if let Some(l) = mainloop.upgrade() {
                        l.quit();
                    }
                }
            }
        });

        let _ = ready.send(Ok(()));
        mainloop.run();

        // Give the kept buffers back before the streams go.
        for (stream, held) in streams.iter().zip(&held) {
            held.borrow_mut().release(stream);
        }
        drop(listeners);
        drop(streams);
        Ok(())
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
        // A negative stride (a picture stored bottom up) reads as packed.
        assert!(read_frame(&[0; 64], -16, f, 768).is_ok());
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
