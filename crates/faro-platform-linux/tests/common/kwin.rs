//! A stand-in for KWin on a test's private session bus: its description
//! of itself, with the list of screens, and `ScreenShot2`.
//!
//! It answers as KWin 5.27.11 does (docs/LINUX.md §19): it looks up who
//! is calling before anything else, answers with the picture's size and
//! format, and writes the pixels to the pipe afterwards. It can also
//! refuse, say nothing, stop halfway, and lie about sizes.

use std::collections::HashMap;
use std::io::Write as _;
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex};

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
    /// Pipe ends of pictures that stall, kept open.
    held: Vec<OwnedFd>,
}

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
            "KWin Support Information:\n\nScreens\n=======\nActive screen follows mouse:  yes\n\
             Number of Screens: {}\n\n",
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

    #[zbus(property, name = "Version")]
    fn version(&self) -> u32 {
        4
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
            held: Vec::new(),
        }));
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime");
        let conn = rt
            .block_on(async {
                let mut b = zbus::connection::Builder::address(bus.address.as_str())?.serve_at(
                    proto::KWIN_PATH,
                    Kwin {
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
