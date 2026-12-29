//! A private PipeWire for a test, and a stand-in for a compositor's
//! monitor stream on it.
//!
//! [`Daemon`] is a `pipewire` daemon in a temporary runtime directory,
//! stopped when the value is dropped. Without `pipewire` installed the
//! tests are skipped with a message, except in CI (`CI` set), where that
//! is a failure.
//!
//! [`Monitor`] is a video source of a size and pixel format the test
//! chooses, painted by a function the test can change, which sends a
//! picture every few milliseconds, as a compositor sends one whenever the
//! screen changes. There is no session manager in the private PipeWire,
//! so the monitor's thread also does the one thing the reader needs of
//! one: it links each stream that names this monitor as its target
//! (`target.object`, or `node.target` from older libraries) to its output.

use std::cell::RefCell;
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use pipewire as pw;
use pw::spa;

pub use spa::param::video::VideoFormat;

pub struct Daemon {
    child: Child,
    dir: tempfile::TempDir,
}

impl Daemon {
    /// `None` when `pipewire` isn't installed and this isn't CI.
    pub fn start() -> Option<Daemon> {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let mut command = Command::new("pipewire");
        super::die_with_the_test(&mut command);
        let spawned = command
            .env("XDG_RUNTIME_DIR", dir.path())
            .env_remove("PIPEWIRE_REMOTE")
            .env_remove("PIPEWIRE_CONFIG_DIR")
            // Cargo's, for the test program.
            .env_remove("LD_LIBRARY_PATH")
            // No session bus to look for: the daemon needs none.
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        let child = match spawned {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                assert!(
                    std::env::var_os("CI").is_none(),
                    "pipewire is not installed, and the PipeWire tests must run in CI"
                );
                eprintln!("skipped: pipewire is not installed (apt install pipewire)");
                return None;
            }
            Err(e) => panic!("cannot start pipewire: {e}"),
        };
        let daemon = Daemon { child, dir };
        let deadline = Instant::now() + Duration::from_secs(10);
        while UnixStream::connect(daemon.socket()).is_err() {
            assert!(Instant::now() < deadline, "pipewire did not start");
            std::thread::sleep(Duration::from_millis(20));
        }
        Some(daemon)
    }

    /// What is `/run/user/<uid>` in a session.
    pub fn runtime(&self) -> &std::path::Path {
        self.dir.path()
    }

    fn socket(&self) -> PathBuf {
        self.dir.path().join("pipewire-0")
    }

    /// A new connection to the daemon, as the portal's
    /// `OpenPipeWireRemote` hands one over.
    pub fn connect(&self) -> OwnedFd {
        UnixStream::connect(self.socket())
            .expect("connect to pipewire")
            .into()
    }

    /// The same through a [`Relay`], which can say more than the daemon.
    pub fn connect_through(&self) -> (OwnedFd, Relay) {
        let (ours, theirs) = UnixStream::pair().expect("a pair of sockets");
        let daemon = UnixStream::connect(self.socket()).expect("connect to pipewire");
        let relay = Relay(Arc::new(Mutex::new(ours.try_clone().expect("a copy"))));
        let (mut from, mut to) = (ours, daemon.try_clone().expect("a copy"));
        std::thread::spawn(move || {
            let _ = std::io::copy(&mut from, &mut to);
            let _ = to.shutdown(std::net::Shutdown::Both);
        });
        let to = relay.clone();
        std::thread::spawn(move || {
            to.pass_on(daemon);
            let _ = to.0.lock().unwrap().shutdown(std::net::Shutdown::Both);
        });
        (theirs.into(), relay)
    }

    /// Send the daemon a signal, such as SIGSTOP.
    pub fn signal(&self, signal: i32) {
        let pid = i32::try_from(self.child.id()).expect("a pid");
        // SAFETY: a signal to this value's own child, not waited for yet.
        assert_eq!(unsafe { libc::kill(pid, signal) }, 0);
    }

    fn at_this<'a>(&self, command: &'a mut Command) -> &'a mut Command {
        command
            .env("XDG_RUNTIME_DIR", self.dir.path())
            .env("HOME", self.dir.path())
            .env_remove("XDG_STATE_HOME")
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("PIPEWIRE_REMOTE")
            .env_remove("PIPEWIRE_CONFIG_DIR")
            .env_remove("DBUS_SESSION_BUS_ADDRESS")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
    }

    /// Start a real WirePlumber on it, which ends without a session bus.
    /// `None` when it isn't installed and this isn't CI.
    pub fn session_manager(&self, bus: &str) -> Option<SessionManager> {
        let mut command = Command::new("wireplumber");
        super::die_with_the_test(&mut command);
        let command = self.at_this(&mut command);
        match command.env("DBUS_SESSION_BUS_ADDRESS", bus).spawn() {
            Ok(child) => Some(SessionManager(child)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                assert!(
                    std::env::var_os("CI").is_none(),
                    "wireplumber is not installed, and its test must run in CI"
                );
                eprintln!("skipped: wireplumber is not installed (apt install wireplumber)");
                None
            }
            Err(e) => panic!("cannot start wireplumber: {e}"),
        }
    }

    /// Run one of PipeWire's own programs on it.
    pub fn tool(&self, program: &str, args: &[&str]) {
        assert!(self.runs(program, args), "{program} failed");
    }

    /// The same, and whether it went well.
    pub fn runs(&self, program: &str, args: &[&str]) -> bool {
        let mut command = Command::new(program);
        let done = self.at_this(command.args(args)).status();
        done.is_ok_and(|s| s.success())
    }

    /// Stop the daemon now, as when PipeWire crashes under a share.
    pub fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Stands between a client and the daemon, and can put in events of its own,
/// as another version of the daemon sends them. It passes no files on, so it
/// is for a connection that has no streams.
#[derive(Clone)]
pub struct Relay(Arc<Mutex<UnixStream>>);

impl Relay {
    /// The daemon's messages, each as a whole.
    fn pass_on(&self, mut daemon: UnixStream) {
        use std::io::{Read as _, Write as _};
        loop {
            let mut message = vec![0; 16];
            if daemon.read_exact(&mut message).is_err() {
                return;
            }
            let what = u32::from_ne_bytes(message[4..8].try_into().unwrap());
            message.resize(16 + (what & 0xff_ffff) as usize, 0);
            if daemon.read_exact(&mut message[16..]).is_err()
                || self.0.lock().unwrap().write_all(&message).is_err()
            {
                return;
            }
        }
    }

    /// An event of the object with this number at the client.
    fn say(&self, object: u32, event: u32, body: &[Vec<u8>]) {
        use std::io::Write as _;
        let body = pod(14, &body.concat());
        let mut message = Vec::new();
        for word in [object, event << 24 | body.len() as u32, 0, 0] {
            message.extend(word.to_ne_bytes());
        }
        message.extend(body);
        let mut client = self.0.lock().unwrap();
        client.write_all(&message).expect("the client is there");
    }

    /// What was asked with this number is done.
    pub fn done(&self, id: i32, seq: i32) {
        self.say(0, 1, &[int(id), int(seq)]);
    }

    pub fn error(&self, id: i32, res: i32, text: &[u8]) {
        self.say(0, 3, &[int(id), int(0), int(res), string(text)]);
    }

    /// There is a new object. The client's list of them is its third object,
    /// after the connection and itself.
    pub fn global(&self, id: i32, kind: &[u8]) {
        let no_properties = pod(14, &int(0));
        let body = [int(id), int(0o700), string(kind), int(3), no_properties];
        self.say(2, 0, &body);
    }
}

/// A value as PipeWire sends it: its size, its type, and itself, filled up
/// to eight bytes.
fn pod(kind: u32, value: &[u8]) -> Vec<u8> {
    let mut pod = Vec::new();
    pod.extend((value.len() as u32).to_ne_bytes());
    pod.extend(kind.to_ne_bytes());
    pod.extend(value);
    pod.resize(pod.len().next_multiple_of(8), 0);
    pod
}

fn int(n: i32) -> Vec<u8> {
    pod(4, &n.to_ne_bytes())
}

fn string(text: &[u8]) -> Vec<u8> {
    pod(8, &[text, b"\0"].concat())
}

/// A WirePlumber, stopped when dropped.
pub struct SessionManager(Child);

impl Drop for SessionManager {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// When a [`Monitor`] sends, and what.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sends {
    /// A picture every 20 milliseconds: a screen that changes.
    Always,
    /// One each time the stream starts, as GNOME does for a still screen.
    AtStart,
    /// Nothing at all, while its stream goes on.
    Nothing,
    /// Every 20 milliseconds a buffer marked as damaged.
    Damaged,
    /// Every 20 milliseconds an empty one.
    Empty,
}

/// The bytes of the pixel at (x, y), as they lie in the buffer. Formats
/// of three bytes use the first three.
pub type Paint = Box<dyn Fn(u32, u32) -> [u8; 4] + Send>;

/// What a [`Monitor`] sends.
#[derive(Clone, Copy)]
pub struct Picture {
    pub format: VideoFormat,
    pub bytes_per_pixel: usize,
    pub width: u32,
    pub height: u32,
    /// Unused bytes at the end of each row.
    pub row_padding: usize,
    /// `false`: any rate from one to sixty frames a second, as GNOME
    /// offers. `true`: sixty and nothing else.
    pub fixed_rate: bool,
    /// The number the picture is said to be turned by, for a reader that
    /// asks (`SPA_META_VideoTransform`).
    pub turn: Option<u32>,
}

/// What a buffer says of that.
#[repr(transparent)]
struct Turned(std::cell::Cell<u32>);

/// `spa_meta_videotransform` is one 32-bit number, and this its type.
impl spa::buffer::meta::Metadata for Turned {
    const META_TYPE: u32 = 8;
}

fn turn_pod() -> Vec<u8> {
    use spa::pod::{Object, Property, Value};
    serialize(Object {
        type_: spa::utils::SpaTypes::ObjectParamMeta.as_raw(),
        id: spa::param::ParamType::Meta.as_raw(),
        properties: vec![
            Property::new(spa::sys::SPA_PARAM_META_type, Value::Id(spa::utils::Id(8))),
            Property::new(spa::sys::SPA_PARAM_META_size, Value::Int(4)),
        ],
    })
}

impl Picture {
    pub fn bgrx(width: u32, height: u32) -> Picture {
        Picture {
            format: VideoFormat::BGRx,
            bytes_per_pixel: 4,
            width,
            height,
            row_padding: 0,
            fixed_rate: false,
            turn: None,
        }
    }

    fn stride(&self) -> usize {
        self.width as usize * self.bytes_per_pixel + self.row_padding
    }
}

pub struct Monitor {
    /// The node to read, as a portal's `Start` names it.
    pub node: u32,
    paint: Arc<Mutex<Paint>>,
    sends: Arc<Mutex<Sends>>,
    linking: Arc<Mutex<Linking>>,
    quit: pw::channel::Sender<()>,
    thread: Option<std::thread::JoinHandle<()>>,
}

/// Which streams a monitor is linked to.
#[derive(Default)]
struct Linking {
    /// Not even those that ask for it: a session manager does that.
    by_others: bool,
    /// Those that asked for it, seen so far.
    readers: Vec<u32>,
    /// One that didn't ask for it.
    also: Option<u32>,
}

impl Monitor {
    pub fn start(daemon: &Daemon, picture: Picture, paint: Paint) -> Monitor {
        Self::start_linked(daemon.connect(), picture, paint, false)
    }

    /// One on the PipeWire of a session.
    pub fn start_on(remote: OwnedFd, picture: Picture, paint: Paint) -> Monitor {
        Self::start_linked(remote, picture, paint, false)
    }

    /// One that somebody else links to its readers.
    pub fn start_unlinked(daemon: &Daemon, picture: Picture, paint: Paint) -> Monitor {
        Self::start_linked(daemon.connect(), picture, paint, true)
    }

    fn start_linked(remote: OwnedFd, picture: Picture, paint: Paint, by_others: bool) -> Monitor {
        let sends = Arc::new(Mutex::new(Sends::Always));
        let linking = Arc::new(Mutex::new(Linking {
            by_others,
            ..Linking::default()
        }));
        let paint = Arc::new(Mutex::new(paint));
        let (quit, quit_rx) = pw::channel::channel::<()>();
        let (node_tx, node_rx) = mpsc::channel::<u32>();
        let thread = std::thread::Builder::new()
            .name("test-monitor".into())
            .spawn({
                let paint = paint.clone();
                let (sends, linking) = (sends.clone(), linking.clone());
                move || run(remote, picture, &paint, (sends, linking), quit_rx, &node_tx)
            })
            .expect("a thread");
        let node = node_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the test monitor's node");
        Monitor {
            node,
            paint,
            sends,
            linking,
            quit,
            thread: Some(thread),
        }
    }

    pub fn sends(&self, what: Sends) {
        *self.sends.lock().unwrap() = what;
    }

    /// The node of the stream that asked for this monitor.
    pub fn reader(&self) -> u32 {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(node) = self.linking.lock().unwrap().readers.last() {
                return *node;
            }
            assert!(Instant::now() < deadline, "nobody reads this monitor");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Link it to a stream that didn't ask for it, as any program of the
    /// member's can.
    pub fn link_to(&self, node: u32) {
        self.linking.lock().unwrap().also = Some(node);
    }

    /// Change what the screen shows from the next picture on.
    pub fn show(&self, paint: Paint) {
        *self.paint.lock().unwrap() = paint;
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        let _ = self.quit.send(());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn serialize(object: spa::pod::Object) -> Vec<u8> {
    spa::pod::serialize::PodSerializer::serialize(
        std::io::Cursor::new(Vec::new()),
        &spa::pod::Value::Object(object),
    )
    .expect("a pod")
    .0
    .into_inner()
}

fn format_pod(picture: Picture) -> Vec<u8> {
    use spa::param::format::{FormatProperties, MediaSubtype, MediaType};
    use spa::pod::{ChoiceValue, Object, Property, Value};
    use spa::utils::{Choice, ChoiceEnum, ChoiceFlags, Fraction, Id, Rectangle};
    let sixty = Fraction { num: 60, denom: 1 };
    let max_rate = if picture.fixed_rate {
        Value::Fraction(sixty)
    } else {
        Value::Choice(ChoiceValue::Fraction(Choice(
            ChoiceFlags::empty(),
            ChoiceEnum::Range {
                default: sixty,
                min: Fraction { num: 1, denom: 1 },
                max: sixty,
            },
        )))
    };
    serialize(Object {
        type_: spa::utils::SpaTypes::ObjectParamFormat.as_raw(),
        id: spa::param::ParamType::EnumFormat.as_raw(),
        properties: vec![
            Property::new(
                FormatProperties::MediaType.as_raw(),
                Value::Id(Id(MediaType::Video.as_raw())),
            ),
            Property::new(
                FormatProperties::MediaSubtype.as_raw(),
                Value::Id(Id(MediaSubtype::Raw.as_raw())),
            ),
            Property::new(
                FormatProperties::VideoFormat.as_raw(),
                Value::Id(Id(picture.format.as_raw())),
            ),
            Property::new(
                FormatProperties::VideoSize.as_raw(),
                Value::Rectangle(Rectangle {
                    width: picture.width,
                    height: picture.height,
                }),
            ),
            Property::new(
                FormatProperties::VideoFramerate.as_raw(),
                Value::Fraction(Fraction { num: 0, denom: 1 }),
            ),
            Property::new(FormatProperties::VideoMaxFramerate.as_raw(), max_rate),
        ],
    })
}

fn buffers_pod(picture: Picture) -> Vec<u8> {
    use spa::pod::{ChoiceValue, Object, Property, Value};
    use spa::utils::{Choice, ChoiceEnum, ChoiceFlags};
    let stride = picture.stride() as i32;
    serialize(Object {
        type_: spa::utils::SpaTypes::ObjectParamBuffers.as_raw(),
        id: spa::param::ParamType::Buffers.as_raw(),
        properties: vec![
            Property::new(
                spa::sys::SPA_PARAM_BUFFERS_buffers,
                Value::Choice(ChoiceValue::Int(Choice(
                    ChoiceFlags::empty(),
                    ChoiceEnum::Range {
                        default: 8,
                        min: 2,
                        max: 16,
                    },
                ))),
            ),
            Property::new(spa::sys::SPA_PARAM_BUFFERS_blocks, Value::Int(1)),
            Property::new(
                spa::sys::SPA_PARAM_BUFFERS_size,
                Value::Int(stride * picture.height as i32),
            ),
            Property::new(spa::sys::SPA_PARAM_BUFFERS_stride, Value::Int(stride)),
        ],
    })
}

/// The ports seen so far, the nodes that asked for this monitor, and the
/// links made.
#[derive(Default)]
struct Linker {
    /// (port, node, is an output).
    ports: Vec<(u32, u32, bool)>,
    /// (node, the target it named).
    targets: Vec<(u32, u32)>,
    linked: Vec<u32>,
    links: Vec<pw::link::Link>,
    /// The nodes being asked what they are, kept so their answers come.
    nodes: Vec<(pw::node::Node, pw::node::NodeListener)>,
}

fn run(
    remote: OwnedFd,
    picture: Picture,
    paint: &Arc<Mutex<Paint>>,
    (sends, linking): (Arc<Mutex<Sends>>, Arc<Mutex<Linking>>),
    quit: pw::channel::Receiver<()>,
    node_tx: &mpsc::Sender<u32>,
) {
    pw::init();
    let mainloop = pw::main_loop::MainLoopRc::new(None).expect("a loop");
    let context = pw::context::ContextRc::new(&mainloop, None).expect("a context");
    let core = context.connect_fd_rc(remote, None).expect("a connection");
    let stream = pw::stream::StreamRc::new(
        core.clone(),
        "test-monitor",
        pw::properties::properties! {
            *pw::keys::MEDIA_CLASS => "Video/Source",
            *pw::keys::MEDIA_TYPE => "Video",
            *pw::keys::MEDIA_ROLE => "Screen",
        },
    )
    .expect("a stream");

    let buffers = buffers_pod(picture);
    let node_tx = node_tx.clone();
    let paint = paint.clone();
    // The stream has started, and nothing was sent since.
    let started = Rc::new(std::cell::Cell::new(false));
    let _listener = stream
        .add_local_listener_with_user_data(false)
        .state_changed({
            let started = started.clone();
            move |stream, told, _old, new| {
                if matches!(new, pw::stream::StreamState::Streaming) {
                    started.set(true);
                }
                if matches!(new, pw::stream::StreamState::Paused) && !std::mem::replace(told, true)
                {
                    let _ = node_tx.send(stream.node_id());
                }
            }
        })
        .param_changed(move |stream, _, id, param| {
            if id == spa::param::ParamType::Format.as_raw() && param.is_some() {
                let turn = picture.turn.map(|_| turn_pod());
                let pods = std::iter::once(&buffers).chain(&turn);
                let mut pods: Vec<_> = pods
                    .map(|p| spa::pod::Pod::from_bytes(p).expect("a pod"))
                    .collect();
                stream.update_params(&mut pods).expect("buffer params");
            }
        })
        .process({
            let (sends, started) = (sends.clone(), started.clone());
            move |stream, _| {
                let Some(mut buffer) = stream.dequeue_buffer() else {
                    return;
                };
                if let (Some(n), Some(said)) = (picture.turn, buffer.find_meta::<Turned>()) {
                    said.0.set(n);
                }
                let stride = picture.stride();
                let size = stride * picture.height as usize;
                let data = &mut buffer.datas_mut()[0];
                let Some(bytes) = data.data() else { return };
                if bytes.len() < size {
                    return;
                }
                let paint = paint.lock().unwrap();
                for y in 0..picture.height {
                    let row = &mut bytes[y as usize * stride..][..stride];
                    for x in 0..picture.width {
                        let px = paint(x, y);
                        let at = x as usize * picture.bytes_per_pixel;
                        row[at..at + picture.bytes_per_pixel]
                            .copy_from_slice(&px[..picture.bytes_per_pixel]);
                    }
                    // What a reader must not take for pixels.
                    row[picture.width as usize * picture.bytes_per_pixel..].fill(0xEE);
                }
                let chunk = data.chunk_mut();
                *chunk.offset_mut() = 0;
                *chunk.size_mut() = size as u32;
                *chunk.stride_mut() = stride as i32;
                let mut flags = spa::buffer::ChunkFlags::empty();
                match *sends.lock().unwrap() {
                    Sends::Damaged => flags = spa::buffer::ChunkFlags::CORRUPTED,
                    Sends::Empty => *chunk.size_mut() = 0,
                    _ => {}
                }
                // SAFETY: `Chunk` is a transparent wrapper of it.
                unsafe {
                    (*std::ptr::from_mut(chunk).cast::<spa::sys::spa_chunk>()).flags = flags.bits()
                };
                started.set(false);
            }
        })
        .register()
        .expect("a listener");

    let format = format_pod(picture);
    stream
        .connect(
            spa::utils::Direction::Output,
            None,
            pw::stream::StreamFlags::DRIVER | pw::stream::StreamFlags::MAP_BUFFERS,
            &mut [spa::pod::Pod::from_bytes(&format).expect("a pod")],
        )
        .expect("connect the stream");

    // The session manager's part: link whatever appears to this monitor.
    let linker = Rc::new(RefCell::new(Linker::default()));
    let registry = core.get_registry_rc().expect("a registry");
    let _registry_listener = registry
        .add_listener_local()
        .global({
            let linker = linker.clone();
            let registry = registry.downgrade();
            move |global| {
                if global.type_ == pw::types::ObjectType::Node {
                    // A stream's target is among its node's properties,
                    // which only the node itself tells.
                    let Some(registry) = registry.upgrade() else {
                        return;
                    };
                    let Ok(node) = registry.bind::<pw::node::Node, _>(global) else {
                        return;
                    };
                    let id = global.id;
                    let listener = node
                        .add_listener_local()
                        .info({
                            let linker = linker.clone();
                            move |info| {
                                let target = info.props().and_then(|p| {
                                    p.get("target.object")
                                        .or_else(|| p.get("node.target"))
                                        .and_then(|t| t.parse::<u32>().ok())
                                });
                                if let Some(target) = target {
                                    let mut l = linker.borrow_mut();
                                    if !l.targets.iter().any(|t| t.0 == id) {
                                        l.targets.push((id, target));
                                    }
                                }
                            }
                        })
                        .register();
                    linker.borrow_mut().nodes.push((node, listener));
                    return;
                }
                if global.type_ != pw::types::ObjectType::Port {
                    return;
                }
                let Some(props) = global.props else { return };
                let node = props.get("node.id").and_then(|n| n.parse().ok());
                let output = props.get("port.direction") == Some("out");
                if let Some(node) = node {
                    linker.borrow_mut().ports.push((global.id, node, output));
                }
            }
        })
        .register();

    let timer = mainloop.loop_().add_timer({
        let stream = stream.clone();
        let core = core.clone();
        let linker = linker.clone();
        move |_| {
            let me = stream.node_id();
            let mut l = linker.borrow_mut();
            let (by_others, also) = {
                let mut linking = linking.lock().unwrap();
                linking.readers = l
                    .targets
                    .iter()
                    .filter(|t| t.1 == me)
                    .map(|t| t.0)
                    .collect();
                (linking.by_others, linking.also)
            };
            let mine = l.ports.iter().find(|p| p.1 == me && p.2).map(|p| p.0);
            if let Some(out_port) = mine {
                let todo: Vec<(u32, u32)> = l
                    .ports
                    .iter()
                    .filter(|p| {
                        !p.2 && !l.linked.contains(&p.0)
                            && (also == Some(p.1) || !by_others && l.targets.contains(&(p.1, me)))
                    })
                    .map(|p| (p.0, p.1))
                    .collect();
                for (in_port, in_node) in todo {
                    let link = core
                        .create_object::<pw::link::Link>(
                            "link-factory",
                            &pw::properties::properties! {
                                "link.output.node" => me.to_string(),
                                "link.output.port" => out_port.to_string(),
                                "link.input.node" => in_node.to_string(),
                                "link.input.port" => in_port.to_string(),
                                "object.linger" => "false",
                            },
                        )
                        .expect("a link");
                    l.linked.push(in_port);
                    l.links.push(link);
                }
            }
            drop(l);
            let send = match *sends.lock().unwrap() {
                Sends::Nothing => false,
                Sends::AtStart => started.get(),
                Sends::Always | Sends::Damaged | Sends::Empty => true,
            };
            if !send {
                return;
            }
            // SAFETY: the stream is alive (this closure holds it) and this
            // is its loop's thread. (The crate's own `trigger_process` is
            // behind a feature the agent's build leaves off.)
            unsafe { pw::sys::pw_stream_trigger_process(stream.as_raw_ptr()) };
        }
    });
    timer
        .update_timer(
            Some(Duration::from_millis(20)),
            Some(Duration::from_millis(20)),
        )
        .into_result()
        .expect("a timer");

    let _quit = quit.attach(mainloop.loop_(), {
        let mainloop = mainloop.downgrade();
        move |()| {
            if let Some(l) = mainloop.upgrade() {
                l.quit();
            }
        }
    });
    mainloop.run();
}
