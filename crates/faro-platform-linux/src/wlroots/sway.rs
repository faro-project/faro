//! Which process the window in front belongs to, from sway.
//!
//! A wlroots compositor tells a program of its windows, but not whose they
//! are. sway says so on a socket of its own, whose protocol is i3's:
//! `i3-ipc`, a length, a type, then JSON (`man sway-ipc`).
//!
//! * **Whom it asks.** The socket's name is made of the account and of the
//!   process that is at the Wayland socket and is believed. The kernel then
//!   has to name that same process at this one.
//! * **What it takes.** The process, and only of a window that goes by the
//!   same app id and title as the one the compositor said is in front. For a
//!   window under Xwayland it is the X server's word (wlroots asks it, as
//!   [`crate::x11`] does), not the window's.
//! * **Titles are sensitive** and never logged; the answer holds those of
//!   every window and is dropped at once.

use std::path::{Path, PathBuf};

use serde_json::Value;

/// `GET_TREE`.
const GET_TREE: u32 = 4;
const MAGIC: &[u8; 6] = b"i3-ipc";
/// Magic, length, type.
const HEADER: usize = 14;
/// The most that is read of an answer: a thousand windows take a megabyte.
const MAX_ANSWER: usize = 16 * 1024 * 1024;

/// Where the sway that is process `pid` listens.
pub fn socket(runtime_dir: &Path, uid: u32, pid: u32) -> PathBuf {
    runtime_dir.join(format!("sway-ipc.{uid}.{pid}.sock"))
}

/// The window that has the keyboard, as sway describes it.
#[derive(Clone, PartialEq, Eq)]
pub struct Focused {
    pub pid: u32,
    /// Its app id; the class of a window under Xwayland.
    pub app_id: String,
    pub title: String,
}

/// Never the title.
impl std::fmt::Debug for Focused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Focused")
            .field("pid", &self.pid)
            .field("app_id", &self.app_id)
            .finish_non_exhaustive()
    }
}

/// The window in front in an answer to `GET_TREE`. `None` when a workspace
/// or nothing at all has the focus.
pub fn focused(tree: &[u8]) -> Option<Focused> {
    // serde_json stops at a depth of 128 by itself.
    let tree: Value = serde_json::from_slice(tree).ok()?;
    let mut open = vec![&tree];
    while let Some(node) = open.pop() {
        if node["focused"] == true {
            let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
            let app_id = match text(&node["app_id"]) {
                id if id.is_empty() => text(&node["window_properties"]["class"]),
                id => id,
            };
            return Some(Focused {
                pid: u32::try_from(node["pid"].as_u64()?).ok()?,
                app_id,
                title: text(&node["name"]),
            });
        }
        for list in ["nodes", "floating_nodes"] {
            open.extend(node[list].as_array().into_iter().flatten());
        }
    }
    None
}

/// Ask the sway that is process `pid` at `socket`. The caller sets a limit.
pub async fn ask(socket: &Path, pid: u32) -> Result<Option<Focused>, String> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let failed = |e: std::io::Error| format!("sway's socket: {e}");
    let mut s = tokio::net::UnixStream::connect(socket)
        .await
        .map_err(failed)?;
    let peer = s.peer_cred().map_err(failed)?.pid();
    if peer.and_then(|p| u32::try_from(p).ok()) != Some(pid) {
        return Err("another program than the session's sway is at its socket".into());
    }
    let mut request = MAGIC.to_vec();
    request.extend(0u32.to_ne_bytes());
    request.extend(GET_TREE.to_ne_bytes());
    s.write_all(&request).await.map_err(failed)?;
    let mut header = [0u8; HEADER];
    s.read_exact(&mut header).await.map_err(failed)?;
    let length = u32::from_ne_bytes([header[6], header[7], header[8], header[9]]) as usize;
    if &header[..6] != MAGIC || length > MAX_ANSWER {
        return Err("sway's answer isn't one".into());
    }
    let mut answer = Vec::new();
    let read = s.take(length as u64).read_to_end(&mut answer).await;
    read.map_err(failed)?;
    Ok(focused(&answer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_in_front_is_found_in_the_tree() {
        let tree = |a: bool, b: bool, c: bool| {
            format!(
                r#"{{"focused":false,"name":"root","nodes":[{{"focused":{c},"name":"1","nodes":[
                {{"focused":{a},"name":"a page","app_id":"foot","pid":71,"nodes":[]}}],
                "floating_nodes":[{{"focused":{b},"name":"x","app_id":null,"pid":72,
                "window_properties":{{"class":"XTerm"}}}}]}}]}}"#
            )
        };
        let of = |t: String| focused(t.as_bytes()).map(|f| (f.pid, f.app_id, f.title));
        let is = |pid, id: &str, title: &str| Some((pid, id.to_owned(), title.to_owned()));
        assert_eq!(of(tree(true, false, false)), is(71, "foot", "a page"));
        assert_eq!(of(tree(false, true, false)), is(72, "XTerm", "x"));
        // An empty workspace.
        assert_eq!(of(tree(false, false, true)), None);
        assert_eq!(of(tree(false, false, false)), None);
        assert_eq!(focused(b"{"), None);
        let f = focused(tree(true, false, false).as_bytes());
        assert!(!format!("{f:?}").contains("a page"));
    }

    #[test]
    fn the_socket_is_named_after_the_process() {
        assert_eq!(
            socket(Path::new("/run/user/1000"), 1000, 77),
            Path::new("/run/user/1000/sway-ipc.1000.77.sock")
        );
    }
}
