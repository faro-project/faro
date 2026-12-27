use super::*;

/// Private things a log may hold at `debug`, none of which may reach a
/// report.
const SECRETS: &[&str] = &[
    "Secret Window",
    "Secret Chat",
    "chat.example.net",
    "alex@example.com",
    "https://private.example/path",
    "Alexs-MacBook-Pro.local",
    "192.168.7.20",
    "com.example.Secret",
    "the notice body",
    "ABCD-1234",
];

/// Log lines as `tracing_subscriber`'s formatter writes them (with the
/// shapes of Faro's own `debug!` calls), produced by the formatter itself.
fn formatted_log() -> String {
    use std::sync::{Arc, Mutex};
    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buf = Buf::default();
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let foreground: (Option<String>, Option<String>) = (
            Some("com.example.Secret".into()),
            Some("Secret Window — chat.example.net".into()),
        );
        tracing::debug!(target: "faro_agent::run", app = ?foreground.0, title = ?foreground.1, "foreground");
        let (title, body) = ("Faro is on", "the notice body\nwith a second line");
        tracing::debug!(target: "faro_agent::notice", title, body, "service notice body");
        tracing::info!(target: "faro_service::cli", instance = "https://faro.example.org/", "starting");
        tracing::warn!(
            target: "faro_service::runtime",
            error = "error sending request for url (https://private.example/path?x=1)",
            "upload failed"
        );
        tracing::error!(target: "faro_service::enroll", "mail alex@example.com about Alexs-MacBook-Pro.local");
        tracing::debug!(target: "hyper_util::client::legacy", "connecting to 192.168.7.20:443 for faro://enroll?c=ABCD-1234");
        tracing::trace!(target: "rustls::client", "Secret Chat bytes");
        tracing::debug!(target: "faro_service::runtime::core", seq = 7, kind = "flag", "event committed");
    });
    let bytes = buf.0.lock().unwrap().clone();
    String::from_utf8(bytes).unwrap()
}

#[test]
fn the_formatter_s_output_loses_every_private_value() {
    let raw = formatted_log();
    for s in ["Secret Window", "the notice body", "alex@example.com"] {
        assert!(raw.contains(s), "the fixture should hold {s:?}:\n{raw}");
    }
    let out = Redactor::new(Some("faro.example.org")).log(&raw);
    for s in SECRETS {
        assert!(!out.contains(s), "{s:?} left in:\n{out}");
    }
    assert!(!out.contains("with a second line"), "{out}");
    for keep in [
        "DEBUG faro_agent::run: foreground app=[redacted] title=[redacted]",
        "DEBUG faro_agent::notice: service notice body title=[redacted] body=[redacted]",
        "INFO faro_service::cli: starting instance=\"https://faro.example.org/\"",
        "WARN faro_service::runtime: upload failed error=\"error sending request for url ([url])\"",
        "ERROR faro_service::enroll: mail [email] about [host]",
        "DEBUG hyper_util::client::legacy: [another library's debug output, left out]",
        "TRACE rustls::client: [another library's debug output, left out]",
        "DEBUG faro_service::runtime::core: event committed seq=7 kind=\"flag\"",
    ] {
        assert!(out.contains(keep), "missing {keep:?} in:\n{out}");
    }
    assert_eq!(out.lines().count(), 8, "{out}");
}

fn source(path: PathBuf) -> LogSource {
    LogSource {
        path,
        keep: 3,
        owner: None,
    }
}

#[test]
fn the_tail_reads_back_through_rotated_files() {
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("x.log");
    std::fs::write(dir.path().join("x.log.2"), "1\n2\n").unwrap();
    std::fs::write(dir.path().join("x.log.1"), "3\n4\n5\n").unwrap();
    std::fs::write(&log, "6\n7\n").unwrap();
    assert_eq!(tail_text(&source(log.clone()), 4), "4\n5\n6\n7\n");
    assert_eq!(tail_text(&source(log.clone()), 2), "6\n7\n");
    assert_eq!(
        tail_text(&source(log.clone()), 100),
        "1\n2\n3\n4\n5\n6\n7\n"
    );
    let none = tail_text(&source(dir.path().join("missing.log")), 10);
    assert!(none.contains("no log yet"), "{none}");
}

#[cfg(unix)]
#[test]
fn a_log_is_never_read_through_a_link_or_from_another_owner() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("device.key");
    std::fs::write(&key, "SECRET KEY BYTES\n").unwrap();
    let log = dir.path().join("faro-agent.log");
    std::os::unix::fs::symlink(&key, &log).unwrap();
    let t = tail_text(&source(log.clone()), 10);
    assert!(!t.contains("SECRET"), "{t}");
    assert!(t.contains("symbolic link"), "{t}");

    std::fs::remove_file(&log).unwrap();
    std::fs::write(&log, "mine\n").unwrap();
    let me = std::fs::metadata(&log).unwrap().uid();
    let mut src = source(log.clone());
    src.owner = Some(me);
    assert_eq!(tail_text(&src, 10), "mine\n");
    src.owner = Some(me + 1);
    let t = tail_text(&src, 10);
    assert!(!t.contains("mine") && t.contains("owned by uid"), "{t}");
}

#[test]
fn launchd_output_keeps_the_state_and_drops_the_environment() {
    let print = "system/org.faro-project.service = {\n\
                 \tactive count = 1\n\
                 \tpath = /Library/LaunchDaemons/org.faro-project.service.plist\n\
                 \tstate = running\n\
                 \tprogram = /Library/Faro/bin/faro-service\n\
                 \tenvironment = {\n\
                 \t\tGITHUB_TOKEN => ghp_secret\n\
                 \t}\n\
                 \tinherited environment = {\n\
                 \t\tSSH_AUTH_SOCK => /private/tmp/x\n\
                 \t}\n\
                 \truns = 3\n\
                 \tpid = 412\n\
                 \tlast exit code = (never exited)\n\
                 }\n";
    let kept = launchd_fields(print);
    assert_eq!(
        kept,
        "  active count = 1\n  path = /Library/LaunchDaemons/org.faro-project.service.plist\n  \
         state = running\n  program = /Library/Faro/bin/faro-service\n  runs = 3\n  \
         pid = 412\n  last exit code = (never exited)\n"
    );
}

#[test]
fn times_and_modes() {
    // 2026-11-25 10:15:00 UTC.
    let ms = 1_795_601_700_000;
    assert_eq!(iso_utc(ms), "2026-11-25 10:15:00");
    assert_eq!(compact_utc(ms), "20261125-101500Z");
    assert_eq!(iso_utc(0), "1970-01-01 00:00:00");
    assert_eq!(compact_utc(951_782_400_000), "20000229-000000Z");
    assert_eq!(mode_string(0o750), "rwxr-x---");
    assert_eq!(mode_string(0o600), "rw-------");
}

/// A computer with the service's files in a temporary folder, its logs
/// full of private data.
struct Fixture {
    _dir: tempfile::TempDir,
    config: Config,
    sources: Sources,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let mut config = Config {
        state_dir: dir.path().join("state"),
        ..Config::default()
    };
    config.ipc.socket_path = dir.path().join("run/agent.sock");
    std::fs::create_dir_all(dir.path().join("run")).unwrap();
    std::fs::write(dir.path().join("run/agent.501.sock"), "").unwrap();
    // State files: listed, never read.
    std::fs::create_dir_all(&config.state_dir).unwrap();
    std::fs::write(config.state_dir.join("device.key"), "KEY-MATERIAL-1234").unwrap();
    std::fs::write(config.state_dir.join("outbox.sqlite3"), "EVENT-CONTENT").unwrap();
    std::fs::write(
        config.state_dir.join(crate::update::INSTALL_LOG),
        "installer: Package name is Faro\ninstaller: upgrade successful\n",
    )
    .unwrap();
    let log = formatted_log();
    std::fs::write(dir.path().join("faro-service.log"), &log).unwrap();
    std::fs::write(dir.path().join("faro-agent.log"), &log).unwrap();
    let sources = Sources {
        config_file: dir.path().join("service.toml"),
        service_log: Some(source(dir.path().join("faro-service.log"))),
        agent_logs: vec![("alex".into(), source(dir.path().join("faro-agent.log")))],
        lines: 50,
        listings: vec![config.state_dir.clone(), dir.path().join("run")],
        system: false,
        agent_uid: None,
        agent_log_notes: String::new(),
    };
    Fixture {
        _dir: dir,
        config,
        sources,
    }
}

#[test]
fn a_report_holds_what_helps_and_nothing_private() {
    let f = fixture();
    let report = collect(&f.config, &f.sources, 1_795_601_700_000);
    assert_eq!(report.name, "faro-report-20261125-101500Z");
    let names: Vec<_> = report.files.iter().map(|f| f.name.as_str()).collect();
    // Screen Recording and Accessibility are macOS permissions.
    let mut want = vec!["README.txt", "status.txt", "status.json"];
    if cfg!(not(windows)) {
        want.push("permissions.txt");
    }
    want.extend([
        "system.txt",
        "files.txt",
        "config.txt",
        "logs/faro-service.log",
        "logs/faro-agent.log",
        "logs/update-install.log",
    ]);
    assert_eq!(names, want);
    let all = report.full_text();
    for s in SECRETS.iter().chain(&["KEY-MATERIAL", "EVENT-CONTENT"]) {
        assert!(!all.contains(s), "{s:?} is in the report:\n{all}");
    }
    let status = report.file("status.txt").unwrap().contents();
    assert!(status.starts_with("Not enrolled."), "{status}");
    let files = report.file("files.txt").unwrap().contents();
    for want in ["device.key", "outbox.sqlite3", "agent.501.sock"] {
        assert!(files.contains(want), "missing {want:?} in\n{files}");
    }
    // Permission bits are listed only where there are any.
    #[cfg(unix)]
    assert!(files.contains("drwx------"), "missing modes in\n{files}");
    let agent = report.file("logs/faro-agent.log").unwrap();
    assert_eq!(agent.about, "the last 50 lines of alex's agent log");
    assert!(agent.contents().contains("app=[redacted]"));
    assert!(report
        .file("logs/update-install.log")
        .unwrap()
        .contents()
        .contains("upgrade successful"));
    let summary = report.summary();
    assert!(summary.contains("logs/faro-service.log"), "{summary}");
    assert!(
        summary.contains("Never in the report: keys, tokens"),
        "{summary}"
    );
}

#[test]
fn the_tail_is_limited_to_the_lines_asked_for() {
    let mut f = fixture();
    f.sources.lines = 2;
    let report = collect(&f.config, &f.sources, 0);
    let log = report.file("logs/faro-service.log").unwrap().contents();
    assert_eq!(log.lines().count(), 2, "{log}");
    assert!(log.contains("event committed"), "{log}");
}

#[cfg(target_os = "macos")]
#[test]
fn the_zip_holds_the_files_as_shown_and_never_replaces_one() {
    let f = fixture();
    let report = collect(&f.config, &f.sources, 1_795_601_700_000);
    let out = tempfile::tempdir().unwrap();
    let zip = write_zip(&report, out.path(), None).unwrap();
    assert_eq!(zip, out.path().join("faro-report-20261125-101500Z.zip"));
    let unpacked = tempfile::tempdir().unwrap();
    let st = std::process::Command::new("/usr/bin/ditto")
        .args(["-x", "-k"])
        .arg(&zip)
        .arg(unpacked.path())
        .status()
        .unwrap();
    assert!(st.success());
    let root = unpacked.path().join(&report.name);
    for file in &report.files {
        let got = std::fs::read_to_string(root.join(&file.name)).unwrap();
        assert_eq!(got, file.contents(), "{}", file.name);
    }
    let mut count = 0;
    let mut stack = vec![root.clone()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(d).unwrap().flatten() {
            if e.path().is_dir() {
                stack.push(e.path());
            } else {
                count += 1;
            }
        }
    }
    assert_eq!(count, report.files.len(), "nothing but the report's files");
    let again = write_zip(&report, out.path(), None).unwrap_err();
    assert!(again.to_string().contains("exists"), "{again}");
}

#[cfg(windows)]
#[test]
fn the_zip_is_a_stored_archive_of_the_files_and_never_replaces_one() {
    let f = fixture();
    let report = collect(&f.config, &f.sources, 1_795_601_700_000);
    let out = tempfile::tempdir().unwrap();
    let zip = write_zip(&report, out.path(), None).unwrap();
    assert_eq!(zip, out.path().join("faro-report-20261125-101500Z.zip"));
    let entries = zipw::read_stored(&std::fs::read(&zip).unwrap()).unwrap();
    assert_eq!(
        entries.len(),
        report.files.len(),
        "nothing but the report's files"
    );
    for file in &report.files {
        let name = format!("{}/{}", report.name, file.name);
        let (_, data) = entries.iter().find(|(n, _)| *n == name).unwrap();
        assert_eq!(data.as_slice(), file.contents().as_bytes(), "{name}");
    }
    let before = std::fs::read(&zip).unwrap();
    let again = write_zip(&report, out.path(), None).unwrap_err();
    assert!(again.to_string().contains("exists"), "{again}");
    assert_eq!(std::fs::read(&zip).unwrap(), before, "left as it was");
}

#[cfg(windows)]
#[test]
fn the_zip_is_never_written_through_a_link() {
    let f = fixture();
    let report = collect(&f.config, &f.sources, 0);
    let out = tempfile::tempdir().unwrap();
    let target = out.path().join("precious.txt");
    std::fs::write(&target, "precious").unwrap();
    let dest = out.path().join(format!("{}.zip", report.name));
    // Creating a symbolic link needs a privilege; skip where it is missing.
    if std::os::windows::fs::symlink_file(&target, &dest).is_err() {
        return;
    }
    assert!(write_zip(&report, out.path(), None).is_err());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "precious");
}

#[cfg(windows)]
#[test]
fn a_linked_log_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("device.key");
    std::fs::write(&key, "SECRET KEY BYTES\n").unwrap();
    let log = dir.path().join("faro-agent.log");
    if std::os::windows::fs::symlink_file(&key, &log).is_err() {
        return;
    }
    let t = tail_text(&source(log), 10);
    assert!(!t.contains("SECRET"), "{t}");
    assert!(t.contains("symbolic link"), "{t}");
}

#[test]
fn a_zip_reads_back_with_its_checksums() {
    let big = vec![b'x'; 70_000];
    let entries = [
        zipw::Entry {
            name: "r/a.txt",
            data: b"hello\n",
        },
        zipw::Entry {
            name: "r/logs/b.log",
            data: b"",
        },
        zipw::Entry {
            name: "r/big.txt",
            data: &big,
        },
    ];
    let zip = zipw::stored_zip(&entries, zipw::dos_datetime(1_795_601_700_000)).unwrap();
    let back = zipw::read_stored(&zip).unwrap();
    assert_eq!(back.len(), 3);
    for (e, (n, d)) in entries.iter().zip(&back) {
        assert_eq!((e.name, e.data), (n.as_str(), d.as_slice()));
    }
    // A flipped byte in a file is caught by its CRC.
    let mut bad = zip.clone();
    bad[40] ^= 1;
    assert!(zipw::read_stored(&bad).is_err());
    // 2026-11-25 10:15:00 as DOS date and time.
    assert_eq!(
        zipw::dos_datetime(1_795_601_700_000),
        ((46 << 9) | (11 << 5) | 25, (10 << 11) | (15 << 5))
    );
}

/// Linux has its own rule (`xdg-user-dirs`, else the home): the test
/// after this one.
#[cfg(all(unix, not(target_os = "linux")))]
#[test]
fn the_desktop_must_be_the_member_s_own_folder() {
    use std::os::unix::fs::MetadataExt;
    let home = tempfile::tempdir().unwrap();
    let uid = std::fs::metadata(home.path()).unwrap().uid();
    let m = Member {
        name: "alex".into(),
        uid,
        gid: 20,
        home: home.path().to_path_buf(),
    };
    assert!(desktop(&m).is_err(), "no Desktop yet");
    std::os::unix::fs::symlink("/", home.path().join("Desktop")).unwrap();
    assert!(desktop(&m)
        .unwrap_err()
        .to_string()
        .contains("not a folder"));
    std::fs::remove_file(home.path().join("Desktop")).unwrap();
    std::fs::create_dir(home.path().join("Desktop")).unwrap();
    assert_eq!(desktop(&m).unwrap(), home.path().join("Desktop"));
    let other = Member { uid: uid + 1, ..m };
    assert!(desktop(&other)
        .unwrap_err()
        .to_string()
        .contains("doesn't belong"));
}

/// On Linux the Desktop is the folder `xdg-user-dirs` names, if the
/// account owns it; else the account's home; never a link, and never
/// another account's folder.
#[cfg(target_os = "linux")]
#[test]
fn the_linux_desktop_is_the_named_folder_or_the_home() {
    use std::os::unix::fs::MetadataExt;
    let home = tempfile::tempdir().unwrap();
    let uid = std::fs::metadata(home.path()).unwrap().uid();
    let m = Member {
        name: "alex".into(),
        uid,
        gid: 20,
        home: home.path().to_path_buf(),
    };
    // No settings file: the home.
    assert_eq!(desktop(&m).unwrap(), home.path());
    // The settings name a folder that isn't there: still the home.
    std::fs::create_dir(home.path().join(".config")).unwrap();
    std::fs::write(
        home.path().join(".config/user-dirs.dirs"),
        "XDG_DESKTOP_DIR=\"$HOME/Desktop\"\n",
    )
    .unwrap();
    assert_eq!(desktop(&m).unwrap(), home.path());
    // A link in its place is not followed.
    std::os::unix::fs::symlink("/", home.path().join("Desktop")).unwrap();
    assert_eq!(desktop(&m).unwrap(), home.path());
    // The real folder is used.
    std::fs::remove_file(home.path().join("Desktop")).unwrap();
    std::fs::create_dir(home.path().join("Desktop")).unwrap();
    assert_eq!(desktop(&m).unwrap(), home.path().join("Desktop"));
    // Someone else's home and Desktop: neither.
    let other = Member { uid: uid + 1, ..m };
    assert!(desktop(&other)
        .unwrap_err()
        .to_string()
        .contains("no Desktop folder or home it owns"));
}

/// #255: the Desktop checked before the "Write it?" prompt is swapped for
/// a link to another folder while the prompt waits: nothing is written
/// there.
#[cfg(target_os = "macos")]
#[test]
fn a_desktop_swapped_for_a_link_during_the_prompt_gets_nothing() {
    use std::os::unix::fs::MetadataExt;
    let f = fixture();
    let report = collect(&f.config, &f.sources, 0);
    let home = tempfile::tempdir().unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let uid = std::fs::metadata(home.path()).unwrap().uid();
    let m = Member {
        name: "alex".into(),
        uid,
        gid: 20,
        home: home.path().to_path_buf(),
    };
    std::fs::create_dir(home.path().join("Desktop")).unwrap();
    let dir = desktop(&m).unwrap();
    std::fs::remove_dir(&dir).unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), &dir).unwrap();
    let e = write_zip(&report, &dir, Some((uid, 20))).unwrap_err();
    assert!(e.to_string().contains("symbolic link"), "{e}");
    assert_eq!(std::fs::read_dir(elsewhere.path()).unwrap().count(), 0);
}

/// #255: a listed folder that is a link (an account's own log folder,
/// pointed elsewhere) is not listed through it.
#[cfg(unix)]
#[test]
fn a_linked_folder_is_not_listed_through_the_link() {
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("secret");
    std::fs::create_dir(&secret).unwrap();
    std::fs::write(secret.join("private-name.txt"), "x").unwrap();
    let link = dir.path().join("Faro");
    std::os::unix::fs::symlink(&secret, &link).unwrap();
    let out = listings(&[link, secret.clone()], &dir.path().join("service.toml"));
    let (linked, real) = out.split_once(&format!("{}:", secret.display())).unwrap();
    assert!(
        linked.contains("not listed: it is a symbolic link"),
        "{out}"
    );
    assert!(!linked.contains("private-name.txt"), "{out}");
    assert!(real.contains("private-name.txt"), "{out}");
}

#[test]
fn permissions_have_the_systems_own_names() {
    let text = permission_lines(&faro_ipc::status::PermissionsReport {
        account: Some("alex".into()),
        screen_recording: Some(faro_ipc::WirePermissionState::NotRequired),
        accessibility: Some(false),
    });
    let want = if cfg!(target_os = "linux") {
        "Account:                           alex\n\
         Screen sharing:                    NotRequired\n\
         Browser addresses (accessibility): off\n"
    } else {
        "Account:          alex\n\
         Screen Recording: NotRequired\n\
         Accessibility:    denied\n"
    };
    assert_eq!(text, want);
}
