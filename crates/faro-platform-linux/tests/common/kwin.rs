//! A stand-in for KWin on a test's private session bus: its description
//! of itself, with the list of screens, `ScreenShot2`, and `Scripting`.
//!
//! It answers as KWin 5.27.11 does (docs/LINUX.md §19): it looks up who
//! is calling before anything else, answers with the picture's size and
//! format, and writes the pixels to the pipe afterwards. It can also
//! refuse, say nothing, stop halfway, and lie about sizes.
//!
//! It can't run a script. It reads the file it is given when it is told to
//! run it, as KWin does, finds in it whom Faro's script calls, and then
//! makes the calls the script would make. Scripts get KWin 5's numbers: how
//! many there are already, so that two can clash.

use std::collections::HashMap;
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use faro_platform_linux::kde::front;
use faro_platform_linux::kde::proto::{self, Image};
use zbus::message::Header;
use zbus::zvariant::{OwnedValue, Value};

use super::dbus::Bus;

/// What a screen does when a picture of it is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behaviour {
    /// Gives it.
    Paint,
    /// No answer at all, as for a screen that isn't drawn.
    Silent,
    /// No answer until the screen is drawn again, which a request for a
    /// place not asked for before does; then as `Paint`. How KWin leaves a
    /// still screen that was asked for while it was locked.
    Undrawn,
    /// An answer, and then no pixels.
    Stall,
    /// Fewer pixels than it said.
    Short,
    /// More pixels than it said.
    Long,
    /// These numbers in place of the true ones; the pixels as they are.
    Claim(Image),
    /// The error KWin gives when a screen goes away meanwhile.
    Cancel,
    /// Listed, and no such screen when a picture of it is asked for: a
    /// headset for virtual reality.
    Headset,
}

#[derive(Debug, Clone)]
pub struct FakeScreen {
    pub name: String,
    pub position: (i32, i32),
    pub size: (i32, i32),
    /// Red, green and blue of its left half; the right half is black.
    pub colour: [u8; 3],
    pub behaviour: Behaviour,
}

impl FakeScreen {
    pub fn new(name: &str, position: (i32, i32), size: (i32, i32), colour: [u8; 3]) -> Self {
        FakeScreen {
            name: name.into(),
            position,
            size,
            colour,
            behaviour: Behaviour::Paint,
        }
    }

    fn image(&self) -> Image {
        Image {
            width: self.size.0 as u32,
            height: self.size.1 as u32,
            stride: self.size.0 as u32 * 4,
            format: 5,
        }
    }

    fn pixels(&self) -> Vec<u8> {
        let [r, g, b] = self.colour;
        let half = self.size.0 as usize / 2;
        let mut row = [b, g, r, 255].repeat(half);
        row.extend([0, 0, 0, 255].repeat(self.size.0 as usize - half));
        row.repeat(self.size.1 as usize)
    }
}

pub struct State {
    pub screens: Vec<FakeScreen>,
    /// Whether a desktop file names the caller's program.
    pub allowed: bool,
    /// In place of the description, when set.
    pub support: Option<String>,
    /// The process of each `CaptureScreen` call so far.
    pub callers: Vec<u32>,
    /// The places `CaptureArea` was asked for so far.
    pub areas: Vec<(i32, i32, u32, u32)>,
    /// Pipe ends of pictures that stall, kept open.
    held: Vec<OwnedFd>,
    pub scripts: Vec<FakeScript>,
    /// The file of each `loadScript` that worked so far.
    pub loads: Vec<PathBuf>,
    /// How many scripts were unloaded.
    pub unloads: u32,
    /// So many more `loadScript` calls find the name still taken, as they
    /// do for a moment after an unload.
    pub name_taken: u32,
    /// Scripts are run and say nothing, as one with a mistake in it.
    pub mute: bool,
    /// The window in front: class, desktop file, title, process.
    pub front: [String; 4],
    /// What the script says of its being an X11 window.
    pub x11: String,
    /// The windows kept out of captures, as the script lists them; `None`: a
    /// KWin that can't.
    pub hidden: Option<String>,
    pub version: String,
    /// Calls to an agent that it refused, or that reached none.
    pub refused: u32,
}

#[derive(Debug, Clone)]
pub struct FakeScript {
    pub name: String,
    file: PathBuf,
    /// Once it runs and is Faro's: the agent it calls, and which load.
    calls: Option<(String, String)>,
    told: u64,
    running: bool,
}

/// How often a running script repeats itself.
pub const BEAT: Duration = Duration::from_millis(100);

type Shared = Arc<Mutex<State>>;

struct Kwin {
    state: Shared,
}

#[zbus::interface(name = "org.kde.KWin")]
impl Kwin {
    #[zbus(name = "supportInformation")]
    fn support_information(&self) -> String {
        let s = self.state.lock().unwrap();
        if let Some(text) = &s.support {
            return text.clone();
        }
        let mut text = format!(
            "KWin Support Information:\n\nVersion\n=======\nKWin version: {}\n\nScreens\n=======\nActive screen follows mouse:  yes\n\
             Number of Screens: {}\n\n",
            s.version,
            s.screens.len()
        );
        for (i, m) in s.screens.iter().enumerate() {
            text += &format!(
                "Screen {i}:\n---------\nName: {}\nEnabled: 1\nGeometry: {},{},{}x{}\nScale: 1\n",
                m.name, m.position.0, m.position.1, m.size.0, m.size.1
            );
        }
        text + "\nCompositing\n===========\nCompositing is active\n"
    }
}

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.kde.KWin.ScreenShot2.Error")]
enum ShotError {
    #[zbus(error)]
    ZBus(zbus::Error),
    NoAuthorized(String),
    InvalidScreen(String),
    Cancelled(String),
}

struct ScreenShot2 {
    state: Shared,
}

#[zbus::interface(name = "org.kde.KWin.ScreenShot2")]
impl ScreenShot2 {
    async fn capture_screen(
        &self,
        name: String,
        _options: HashMap<String, OwnedValue>,
        pipe: zbus::zvariant::OwnedFd,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> Result<HashMap<String, Value<'static>>, ShotError> {
        let caller = header.sender().expect("a sender").to_owned();
        let pid = zbus::fdo::DBusProxy::new(conn)
            .await?
            .get_connection_unix_process_id(caller.into())
            .await
            .map_err(|e| ShotError::ZBus(e.into()))?;
        let screen = {
            let mut s = self.state.lock().unwrap();
            s.callers.push(pid);
            if !s.allowed {
                return Err(ShotError::NoAuthorized(
                    "The process is not authorized to take a screenshot".into(),
                ));
            }
            s.screens.iter().find(|m| m.name == name).cloned()
        };
        let Some(screen) = screen else {
            return Err(ShotError::InvalidScreen("Invalid screen requested".into()));
        };
        let pipe = OwnedFd::from(pipe);
        let mut image = screen.image();
        let mut pixels = screen.pixels();
        match screen.behaviour {
            Behaviour::Paint => {}
            Behaviour::Silent => std::future::pending::<()>().await,
            Behaviour::Undrawn => loop {
                tokio::time::sleep(Duration::from_millis(10)).await;
                let s = self.state.lock().unwrap();
                let now = s.screens.iter().find(|m| m.name == name);
                if now.is_none_or(|m| m.behaviour != Behaviour::Undrawn) {
                    break;
                }
            },
            Behaviour::Stall => {
                pixels.clear();
                self.state
                    .lock()
                    .unwrap()
                    .held
                    .push(pipe.try_clone().expect("a descriptor"));
            }
            Behaviour::Short => pixels.truncate(pixels.len() / 2),
            Behaviour::Long => pixels.extend([0; 64]),
            Behaviour::Claim(i) => image = i,
            Behaviour::Cancel => {
                return Err(ShotError::Cancelled("Screenshot got cancelled".into()))
            }
            Behaviour::Headset => {
                return Err(ShotError::InvalidScreen("Invalid screen requested".into()))
            }
        }
        std::thread::spawn(move || {
            // The agent may stop reading: no error of the stand-in's.
            let _ = std::fs::File::from(pipe).write_all(&pixels);
        });
        Ok(HashMap::from([
            ("type".to_owned(), Value::from("raw")),
            ("width".to_owned(), Value::from(image.width)),
            ("height".to_owned(), Value::from(image.height)),
            ("stride".to_owned(), Value::from(image.stride)),
            ("format".to_owned(), Value::from(image.format)),
            ("scale".to_owned(), Value::from(1.0f64)),
            ("screen".to_owned(), Value::from(name)),
        ]))
    }

    /// Never answered: Faro doesn't wait for it.
    #[allow(clippy::too_many_arguments)]
    async fn capture_area(
        &self,
        x: i32,
        y: i32,
        width: u32,
        height: u32,
        _options: HashMap<String, OwnedValue>,
        _pipe: zbus::zvariant::OwnedFd,
    ) -> Result<HashMap<String, Value<'static>>, ShotError> {
        {
            let mut s = self.state.lock().unwrap();
            let area = (x, y, width, height);
            // KWin adds one like it to the one that waits, and draws nothing.
            let new = !s.areas.contains(&area);
            s.areas.push(area);
            for m in s.screens.iter_mut().filter(|_| new) {
                let inside = x >= m.position.0
                    && y >= m.position.1
                    && x + width as i32 <= m.position.0 + m.size.0
                    && y + height as i32 <= m.position.1 + m.size.1;
                if inside && m.behaviour == Behaviour::Undrawn {
                    m.behaviour = Behaviour::Paint;
                }
            }
        }
        std::future::pending().await
    }

    #[zbus(property, name = "Version")]
    fn version(&self) -> u32 {
        4
    }
}

fn blank(text: &str, name: &str) -> Option<String> {
    let start = format!("var {name} = \"");
    let rest = &text[text.find(&start)? + start.len()..];
    Some(rest[..rest.find('"')?].to_owned())
}

/// What the running scripts of Faro's say now, as KWin's connection.
fn say(state: &Shared, conn: &zbus::Connection) {
    let calls: Vec<_> = {
        let mut s = state.lock().unwrap();
        if s.mute {
            return;
        }
        let (front, x11, hidden) = (s.front.clone(), s.x11.clone(), s.hidden.clone());
        s.scripts
            .iter_mut()
            .filter(|f| f.running)
            .filter_map(|f| {
                let (agent, load) = f.calls.clone()?;
                f.told += 1;
                Some((
                    agent,
                    load,
                    f.told.to_string(),
                    front.clone(),
                    x11.clone(),
                    hidden.clone(),
                ))
            })
            .collect()
    };
    for (agent, load, number, [class, desktop, title, pid], x11, hidden) in calls {
        let (state, conn) = (state.clone(), conn.clone());
        tokio::spawn(async move {
            if let Some(list) = hidden {
                let answer = conn
                    .call_method(
                        Some(agent.as_str()),
                        front::AGENT_PATH,
                        Some(front::AGENT_INTERFACE),
                        "WindowsHidden",
                        &(&load, &number, list),
                    )
                    .await;
                if answer.is_err() {
                    state.lock().unwrap().refused += 1;
                }
            }
            let answer = conn
                .call_method(
                    Some(agent.as_str()),
                    front::AGENT_PATH,
                    Some(front::AGENT_INTERFACE),
                    "WindowInFront",
                    &(load, number, class, desktop, title, pid, x11),
                )
                .await;
            if answer.is_err() {
                state.lock().unwrap().refused += 1;
            }
        });
    }
}

#[derive(Debug, zbus::DBusError)]
#[zbus(prefix = "org.kde.kwin.Scripting")]
enum ScriptError {
    #[zbus(error)]
    ZBus(zbus::Error),
    FileError(String),
}

/// Run the script called `name`, unless it runs.
fn run_script(state: &Shared, conn: &zbus::Connection, name: &str) -> Result<(), ScriptError> {
    {
        let mut s = state.lock().unwrap();
        let Some(f) = s.scripts.iter_mut().find(|f| f.name == name && !f.running) else {
            return Ok(());
        };
        let Ok(text) = std::fs::read_to_string(&f.file) else {
            let file = f.file.display().to_string();
            s.scripts.retain(|f| f.name != name);
            return Err(ScriptError::FileError(format!("Could not open {file}")));
        };
        f.running = true;
        f.calls = blank(&text, "AGENT").zip(blank(&text, "LOAD"));
    }
    say(state, conn);
    Ok(())
}

/// The object of one script, at its number.
struct Script {
    state: Shared,
    name: String,
}

#[zbus::interface(name = "org.kde.kwin.Script")]
impl Script {
    #[zbus(name = "run")]
    async fn run(&self, #[zbus(connection)] conn: &zbus::Connection) -> Result<(), ScriptError> {
        run_script(&self.state, conn, &self.name)
    }
}

struct Scripting {
    state: Shared,
}

#[zbus::interface(name = "org.kde.kwin.Scripting")]
impl Scripting {
    #[zbus(name = "loadScript")]
    async fn load_script(
        &self,
        file: String,
        name: String,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> i32 {
        let id = {
            let mut s = self.state.lock().unwrap();
            if s.name_taken > 0 {
                s.name_taken -= 1;
                return -1;
            }
            if s.scripts.iter().any(|f| f.name == name) {
                return -1;
            }
            let id = s.scripts.len();
            s.loads.push(PathBuf::from(&file));
            s.scripts.push(FakeScript {
                name: name.clone(),
                file: file.into(),
                calls: None,
                told: 0,
                running: false,
            });
            id
        };
        // When another script has this number, the object stays that one's.
        let _ = conn
            .object_server()
            .at(
                format!("/{id}"),
                Script {
                    state: self.state.clone(),
                    name,
                },
            )
            .await;
        id as i32
    }

    #[zbus(name = "unloadScript")]
    async fn unload_script(
        &self,
        name: String,
        #[zbus(connection)] conn: &zbus::Connection,
    ) -> bool {
        let known = {
            let mut s = self.state.lock().unwrap();
            let before = s.scripts.len();
            s.scripts.retain(|f| f.name != name);
            let known = s.scripts.len() < before;
            s.unloads += u32::from(known);
            known
        };
        for id in 0..8 {
            let path = format!("/{id}");
            let server = conn.object_server();
            let is_it = match server.interface::<_, Script>(path.as_str()).await {
                Ok(object) => object.get().await.name == name,
                Err(_) => false,
            };
            if is_it {
                let _ = server.remove::<Script, _>(path.as_str()).await;
            }
        }
        known
    }

    #[zbus(name = "isScriptLoaded")]
    fn is_script_loaded(&self, name: String) -> bool {
        let s = self.state.lock().unwrap();
        s.scripts.iter().any(|f| f.name == name)
    }

    #[zbus(name = "start")]
    async fn start(&self, #[zbus(connection)] conn: &zbus::Connection) {
        let names: Vec<String> = {
            let s = self.state.lock().unwrap();
            s.scripts.iter().map(|f| f.name.clone()).collect()
        };
        for name in names {
            let _ = run_script(&self.state, conn, &name);
        }
    }
}

pub struct FakeKwin {
    // Dropping it stops the calls that never answer.
    rt: Option<tokio::runtime::Runtime>,
    conn: zbus::Connection,
    state: Shared,
}

impl FakeKwin {
    /// A KWin on `bus` with `screens`, which lets every caller capture.
    pub fn start(bus: &Bus, screens: Vec<FakeScreen>) -> FakeKwin {
        Self::build(bus, screens, true)
    }

    /// One without the screenshot interface.
    pub fn without_screenshots(bus: &Bus, screens: Vec<FakeScreen>) -> FakeKwin {
        Self::build(bus, screens, false)
    }

    fn build(bus: &Bus, screens: Vec<FakeScreen>, screenshots: bool) -> FakeKwin {
        let state: Shared = Arc::new(Mutex::new(State {
            screens,
            allowed: true,
            support: None,
            callers: Vec::new(),
            areas: Vec::new(),
            held: Vec::new(),
            scripts: Vec::new(),
            loads: Vec::new(),
            unloads: 0,
            name_taken: 0,
            mute: false,
            front: Default::default(),
            x11: String::new(),
            hidden: None,
            version: "5.27.11".into(),
            refused: 0,
        }));
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime");
        let conn = rt
            .block_on(async {
                let mut b = zbus::connection::Builder::address(bus.address.as_str())?
                    .serve_at(
                        proto::KWIN_PATH,
                        Kwin {
                            state: state.clone(),
                        },
                    )?
                    .serve_at(
                        front::SCRIPTING_PATH,
                        Scripting {
                            state: state.clone(),
                        },
                    )?;
                if screenshots {
                    b = b.serve_at(
                        proto::SHOT_PATH,
                        ScreenShot2 {
                            state: state.clone(),
                        },
                    )?;
                }
                b.name(proto::BUS_NAME)?.build().await
            })
            .expect("the stand-in KWin");
        rt.spawn({
            let (state, conn) = (state.clone(), conn.clone());
            async move {
                loop {
                    tokio::time::sleep(BEAT).await;
                    say(&state, &conn);
                }
            }
        });
        FakeKwin {
            rt: Some(rt),
            conn,
            state,
        }
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        f(&mut self.state.lock().unwrap())
    }

    pub fn behave(&self, screen: usize, behaviour: Behaviour) {
        self.with(|s| s.screens[screen].behaviour = behaviour);
    }

    /// Another window comes to the front, or this one changed.
    pub fn front(&self, class: &str, desktop: &str, title: &str, pid: &str) {
        self.with(|s| s.front = [class, desktop, title, pid].map(str::to_owned));
        let _in_runtime = self.rt().enter();
        say(&self.state, &self.conn);
    }

    /// The scripts loaded now.
    pub fn loaded(&self) -> Vec<String> {
        self.with(|s| s.scripts.iter().map(|f| f.name.clone()).collect())
    }

    fn rt(&self) -> &tokio::runtime::Runtime {
        self.rt.as_ref().expect("running")
    }

    /// Leave the bus's name, as a KWin that stopped has.
    pub fn leave(&self) {
        self.rt()
            .block_on(self.conn.release_name(proto::BUS_NAME))
            .expect("release the name");
    }

    pub fn come_back(&self) {
        self.rt()
            .block_on(self.conn.request_name(proto::BUS_NAME))
            .expect("the name");
    }
}

impl Drop for FakeKwin {
    fn drop(&mut self) {
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
    }
}
