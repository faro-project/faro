//! The conversation with KWin on the session bus: who holds its name,
//! which screens there are, and one picture (`CaptureScreen`).

use std::collections::HashMap;
use std::io::ErrorKind;
use std::os::fd::BorrowedFd;
use std::path::PathBuf;
use std::time::Duration;

use zbus::names::{BusName, OwnedUniqueName};
use zbus::zvariant::{Fd, OwnedValue, Value};

use super::proto::{self, call_error, Image, KwinError, Screen};
use super::rules::{is_program, Process};

/// Connect to the session bus (`address`: another bus, for tests).
pub async fn connect(address: Option<&str>) -> Result<zbus::Connection, KwinError> {
    let no_bus = |e: zbus::Error| KwinError::Failed(format!("no session bus: {e}"));
    match address {
        None => zbus::connection::Builder::session(),
        Some(a) => zbus::connection::Builder::address(a),
    }
    .map_err(no_bus)?
    .build()
    .await
    .map_err(no_bus)
}

fn error(what: &str, e: &zbus::Error) -> KwinError {
    match e {
        zbus::Error::MethodError(name, _, _) => call_error(what, name.as_str()),
        other => KwinError::Failed(format!("{what}: {other}")),
    }
}

/// What `/proc` shows this program of process `pid`.
fn process(pid: u32) -> Process {
    let read = |file: &str| std::fs::read_to_string(format!("/proc/{pid}/{file}"));
    let exe = std::fs::read_link(format!("/proc/{pid}/exe"));
    Process {
        exe_hidden: exe
            .as_ref()
            .is_err_and(|e| e.kind() == ErrorKind::PermissionDenied),
        exe: exe.ok(),
        comm: read("comm").unwrap_or_default(),
        status: read("status").unwrap_or_default(),
        uid_map: read("uid_map").unwrap_or_default(),
    }
}

/// Another program has KWin's name.
const NOT_KWIN: &str = "its name is held by a program that is not KWin";

/// [`find`], and the log is told when another program has KWin's name.
pub async fn kwin(
    conn: &zbus::Connection,
    programs: &[PathBuf],
) -> Result<OwnedUniqueName, KwinError> {
    let found = find(conn, programs).await;
    if matches!(&found, Err(KwinError::Unusable(why)) if why == NOT_KWIN) {
        tracing::warn!("org.kde.KWin is held by a program that is not the system's KWin");
    }
    found
}

/// The bus connection that holds KWin's name, if it is the system's KWin
/// (LINUX.md §5.4). Everything is asked of that connection, not of the
/// name, which could change hands.
pub async fn find(
    conn: &zbus::Connection,
    programs: &[PathBuf],
) -> Result<OwnedUniqueName, KwinError> {
    find_process(conn, programs).await.map(|(owner, _)| owner)
}

/// [`find`], and the process it is.
pub async fn find_process(
    conn: &zbus::Connection,
    programs: &[PathBuf],
) -> Result<(OwnedUniqueName, u32), KwinError> {
    let bus = zbus::fdo::DBusProxy::new(conn)
        .await
        .map_err(|e| error("session bus", &e))?;
    let name = BusName::try_from(proto::BUS_NAME).map_err(|e| KwinError::Failed(e.to_string()))?;
    let owner = bus
        .get_name_owner(name)
        .await
        .map_err(|_| KwinError::Unusable("KWin isn't on the session bus".into()))?;
    let pid = bus
        .get_connection_unix_process_id(BusName::from(owner.clone()))
        .await
        .map_err(|e| KwinError::Failed(format!("KWin's process: {e}")))?;
    if !is_program(&process(pid), programs) {
        return Err(KwinError::Unusable(NOT_KWIN.into()));
    }
    Ok((owner, pid))
}

/// Whether process `parent` runs one of `wrappers` and started KWin's
/// process `kwin`.
pub fn started_by(kwin: u32, parent: u32, wrappers: &[PathBuf]) -> bool {
    crate::procfs::status(kwin).is_some_and(|s| s.ppid == parent)
        && is_program(&process(parent), wrappers)
}

/// The session's screens, from KWin's description of itself.
pub async fn screens(conn: &zbus::Connection, kwin: &str) -> Result<Vec<Screen>, KwinError> {
    let reply = conn
        .call_method(
            Some(kwin),
            proto::KWIN_PATH,
            Some(proto::KWIN_INTERFACE),
            "supportInformation",
            &(),
        )
        .await
        .map_err(|e| error("supportInformation", &e))?;
    let body = reply.body();
    let text: &str = body
        .deserialize()
        .map_err(|e| KwinError::Unusable(format!("supportInformation: {e}")))?;
    // A list Faro can't read stays unreadable: another version of KWin.
    proto::screens(text).map_err(|e| KwinError::Unusable(e.into()))
}

fn number(results: &HashMap<String, OwnedValue>, key: &str) -> Result<u32, KwinError> {
    match results.get(key).map(|v| &**v) {
        Some(Value::U32(n)) => Ok(*n),
        _ => Err(KwinError::Failed(format!("KWin's answer has no {key}"))),
    }
}

/// Ask for a picture of `screen`, to be written to `pixels`. The answer
/// comes before the bytes do. Called by the helper ([`super::helper`]).
pub async fn capture_screen(
    conn: &zbus::Connection,
    kwin: &str,
    screen: &str,
    pixels: BorrowedFd<'_>,
    limit: Duration,
) -> Result<Image, KwinError> {
    // No options: the pointer isn't drawn, and a scaled screen comes in
    // the desktop's units, which are fewer pixels to throw away.
    let options: HashMap<&str, Value<'_>> = HashMap::new();
    let body = (screen, options, Fd::from(pixels));
    let call = conn.call_method(
        Some(kwin),
        proto::SHOT_PATH,
        Some(proto::SHOT_INTERFACE),
        "CaptureScreen",
        &body,
    );
    let reply = tokio::time::timeout(limit, call)
        .await
        .map_err(|_| KwinError::Failed("no answer in time".into()))?
        .map_err(|e| error("CaptureScreen", &e))?;
    let results: HashMap<String, OwnedValue> = reply
        .body()
        .deserialize()
        .map_err(|e| KwinError::Failed(format!("KWin's answer: {e}")))?;
    match results.get("type").map(|v| &**v) {
        Some(Value::Str(t)) if t.as_str() == "raw" => {}
        _ => return Err(KwinError::Failed("KWin's picture is not raw pixels".into())),
    }
    Ok(Image {
        width: number(&results, "width")?,
        height: number(&results, "height")?,
        stride: number(&results, "stride")?,
        format: number(&results, "format")?,
    })
}
