//! What the service finds when it looks at the programs an account's session
//! is seen through (LINUX.md §5.4), and at the computer (§8.1), every
//! second. Prints each time it changes. Run as root.
//!
//! ```text
//! sudo target/debug/examples/session_look UID gnome|kde|sway|x11
//! sudo target/debug/examples/session_look context
//! ```
//!
//! `rigs/session-programs.sh` runs it on real desktops with programs of a
//! member's in the place of the system's.

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> Result<(), String> {
    use faro_platform_linux::desktop::SessionKind;
    use faro_platform_linux::session_programs::{look, Role};
    use faro_platform_linux::tamper;
    use std::time::Duration;

    const USAGE: &str = "usage: session_look UID gnome|kde|sway|x11, or session_look context";
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let kind = |t, d| SessionKind::from_vars(Some(t), Some(d)).ok_or("no such session");
    let (uid, kind) = match args[..] {
        ["context"] => {
            println!("{:?}", tamper::observe(Some(&[])).await);
            return Ok(());
        }
        [uid, "gnome"] => (uid, kind("wayland", "GNOME")?),
        [uid, "kde"] => (uid, kind("wayland", "KDE")?),
        [uid, "sway"] => (uid, kind("wayland", "sway")?),
        [uid, "x11"] => (uid, kind("x11", "XFCE")?),
        _ => return Err(USAGE.into()),
    };
    let uid: u32 = uid.parse().map_err(|_| USAGE)?;
    let (mut last, mut looks) = (Default::default(), 0u32);
    loop {
        let began = std::time::Instant::now();
        let l = look(uid, Role::of(&kind)).await;
        looks += 1;
        let took = began.elapsed().as_millis();
        let found: Vec<String> = l.found.iter().map(|f| f.component()).collect();
        let what = match (found.is_empty(), l.unknown.is_empty()) {
            (true, true) => "in order".to_owned(),
            (true, false) => "not known".to_owned(),
            (false, true) => found.join(" | "),
            (false, false) => format!("{} | not all known", found.join(" | ")),
        };
        let now = (what, l.notes);
        if now != last {
            now.1.iter().for_each(|n| println!("for the log: {n}"));
            println!("look {looks} ({took} ms): {}", now.0);
            last = now;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("session_look only runs on Linux");
}
