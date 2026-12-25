//! An X11 display that is switched off and on again (`X11Session`), against
//! a stand-in X server that can do DPMS. Neither Xvfb nor Xorg's dummy
//! driver can, so this is where that half of the backend runs: the requests
//! and answers are the protocol's own, the server is not.
#![cfg(target_os = "linux")]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::Arc;

use faro_platform::{SessionChange, SessionState};
use faro_platform_linux::x11::{Display, X11Session};

/// The number the stand-in gives the DPMS extension.
const DPMS: u8 = 150;

#[derive(Default)]
struct Power {
    /// Power management is on.
    enabled: AtomicBool,
    /// 0 on, 1 standby, 2 suspend, 3 off.
    level: AtomicU16,
}

/// Start the server; the name of its display. It answers one connection
/// after another until the test ends.
fn server(power: Arc<Power>) -> String {
    // X display N is TCP port 6000 + N, so no file in /tmp is needed.
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let port = listener.local_addr().expect("the port").port();
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let _ = serve(client, &power);
        }
    });
    format!("127.0.0.1:{}", port - 6000)
}

fn padded(n: usize) -> usize {
    n.div_ceil(4) * 4
}

/// The answer to a new connection: one screen of 640x480 at depth 24.
fn setup() -> Vec<u8> {
    let mut b = Vec::new();
    let four = |b: &mut Vec<u8>, v: u32| b.extend(v.to_le_bytes());
    for v in [1, 0x0020_0000, 0x001f_ffff, 0] {
        four(&mut b, v); // release, resource ids, no motion buffer
    }
    b.extend([0, 0, 0xff, 0xff, 1, 1, 0, 0, 32, 32, 8, 255, 0, 0, 0, 0]);
    b.extend([24, 32, 32, 0, 0, 0, 0, 0]);
    for v in [0x100, 0x101, 0x00ff_ffff, 0, 0] {
        four(&mut b, v); // root, colour map, white, black, events
    }
    for v in [640u16, 480, 169, 127, 1, 1] {
        b.extend(v.to_le_bytes());
    }
    four(&mut b, 0x102); // the root's visual, not described
    b.extend([0, 0, 24, 0]);
    let mut all = vec![1, 0, 11, 0, 0, 0];
    all.extend(u16::try_from(b.len() / 4).unwrap().to_le_bytes());
    all.extend(b);
    all
}

fn serve(mut client: TcpStream, power: &Power) -> std::io::Result<()> {
    let mut hello = [0; 12];
    client.read_exact(&mut hello)?;
    assert_eq!(hello[0], b'l', "little-endian, as the tests' computers");
    let len = |at: usize| usize::from(u16::from_le_bytes([hello[at], hello[at + 1]]));
    let mut cookie = vec![0; padded(len(6)) + padded(len(8))];
    client.read_exact(&mut cookie)?;
    client.write_all(&setup())?;

    let mut number = 0u16;
    loop {
        let mut head = [0; 4];
        client.read_exact(&mut head)?;
        number = number.wrapping_add(1);
        let words = usize::from(u16::from_le_bytes([head[2], head[3]]));
        let mut body = vec![0; words * 4 - 4];
        client.read_exact(&mut body)?;
        // What the answer says from its ninth byte on.
        let answer: Vec<u8> = match (head[0], head[1]) {
            (16, _) => 0x200u32.to_le_bytes().to_vec(), // InternAtom
            (43, _) => vec![0; 4],                      // GetInputFocus
            (98, _) => {
                // QueryExtension: DPMS and no other.
                let n = usize::from(u16::from_le_bytes([body[0], body[1]]));
                if &body[4..4 + n] == b"DPMS" {
                    vec![1, DPMS, 0, 0]
                } else {
                    vec![0; 4]
                }
            }
            (DPMS, 1) => vec![1], // DPMSCapable
            (DPMS, 7) => {
                let mut b = power.level.load(Ordering::SeqCst).to_le_bytes().to_vec();
                b.push(u8::from(power.enabled.load(Ordering::SeqCst)));
                b
            }
            other => panic!("a request the stand-in doesn't know: {other:?}"),
        };
        let mut reply = [0; 32];
        reply[0] = 1;
        reply[2..4].copy_from_slice(&number.to_le_bytes());
        reply[8..8 + answer.len()].copy_from_slice(&answer);
        client.write_all(&reply)?;
    }
}

#[test]
fn a_display_that_goes_off_and_comes_back_on() {
    let power = Arc::new(Power::default());
    let display = Display::new(Some(server(power.clone())));
    let mut session = X11Session::new(display, None);
    let set = |enabled, level| {
        power.enabled.store(enabled, Ordering::SeqCst);
        power.level.store(level, Ordering::SeqCst);
    };
    set(true, 0);
    assert!(!session.display_asleep());
    assert!(session.poll_changes().is_empty());
    for level in 1..=3 {
        set(true, level);
        assert!(session.display_asleep());
        assert_eq!(session.poll_changes(), vec![SessionChange::DisplaySleep]);
        assert!(session.poll_changes().is_empty(), "once");
        set(true, 0);
        assert!(!session.display_asleep());
        assert_eq!(session.poll_changes(), vec![SessionChange::DisplayWake]);
    }
    // Power management off: the level means nothing.
    set(false, 3);
    assert!(!session.display_asleep());
    assert!(session.poll_changes().is_empty());
}
