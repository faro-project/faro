//! The PipeWire frame reader against a private PipeWire daemon and a
//! stand-in for a compositor's monitor streams (LINUX.md §6.2; task
//! T11b): real streams, real negotiation, real shared-memory buffers.

#![cfg(target_os = "linux")]

mod common;

use std::time::{Duration, Instant};

use common::dbus::Bus;
use common::pw::{Daemon, Monitor, Picture, Sends, VideoFormat};
use faro_platform_linux::pipewire::{
    Judge, Producer, Reader, Resends, Watch, ANSWERS_NEEDED, ANSWER_WAIT, AT_ONCE, FRESH_FOR,
    RENEW_WAIT, STALLED_AFTER,
};
use faro_platform_linux::pixels::Scaled;

/// The reader on `nodes`. It watches the links on a second connection to
/// the same daemon, as in a session.
fn open(daemon: &Daemon, nodes: &[u32], fresh_for: Duration) -> Reader {
    open_knowing(daemon, nodes, fresh_for, &Resends::default())
}

/// The same with what is known of the compositor.
fn open_knowing(daemon: &Daemon, nodes: &[u32], fresh_for: Duration, known: &Resends) -> Reader {
    let watch = Watch::On(daemon.connect());
    Reader::open_with(
        daemon.connect(),
        nodes,
        watch,
        Producer::Any,
        fresh_for,
        known.clone(),
    )
    .expect("open the reader")
}

fn levels(reader: &Reader) -> Vec<Result<u8, String>> {
    reader.frames().iter().map(level).collect()
}

fn grey(daemon: &Daemon, level: u8) -> Monitor {
    Monitor::start(
        daemon,
        Picture::bgrx(64, 64),
        Box::new(move |_, _| [level, level, level, 0]),
    )
}

/// The level of a [`grey`] monitor's picture.
fn level(frame: &Result<Scaled, String>) -> Result<u8, String> {
    frame.as_ref().map(|f| at(f, 5, 5)[0]).map_err(Clone::clone)
}

/// Read until `good` accepts what the streams give.
fn read_until(
    reader: &Reader,
    what: &str,
    limit: Duration,
    mut good: impl FnMut(&[Result<u8, String>]) -> bool,
) {
    let deadline = Instant::now() + limit;
    loop {
        let levels: Vec<_> = reader.frames().iter().map(level).collect();
        if good(&levels) {
            return;
        }
        assert!(Instant::now() < deadline, "{what}: {levels:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The pixel at (x, y) of a frame.
fn at(frame: &Scaled, x: u32, y: u32) -> [u8; 4] {
    let i = ((y * frame.width + x) * 4) as usize;
    frame.rgba[i..i + 4].try_into().unwrap()
}

/// Read until every stream gives a picture `good` accepts.
fn frames_when(reader: &Reader, mut good: impl FnMut(&[Scaled]) -> bool) -> Vec<Scaled> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let frames = reader.frames();
        let errors: Vec<String> = frames
            .iter()
            .filter_map(|f| f.as_ref().err().cloned())
            .collect();
        if errors.is_empty() {
            let frames: Vec<Scaled> = frames.into_iter().map(Result::unwrap).collect();
            if good(&frames) {
                return frames;
            }
        }
        assert!(
            Instant::now() < deadline,
            "no such picture; the streams said {errors:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn a_monitor_s_picture_is_read_with_its_colours_where_they_are() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    // Red on the left, blue on the right, green along the bottom, as the
    // bytes of BGRx.
    let monitor = Monitor::start(
        &daemon,
        Picture::bgrx(320, 200),
        Box::new(|x, y| match (x, y) {
            (_, 150..) => [0, 255, 0, 0],
            (..160, _) => [0, 0, 255, 0],
            _ => [255, 0, 0, 0],
        }),
    );
    let reader = Reader::open(daemon.connect(), &[monitor.node]).expect("open the reader");
    let frames = frames_when(&reader, |_| true);
    assert_eq!(frames.len(), 1);
    let f = &frames[0];
    assert_eq!((f.width, f.height), (320, 200));
    assert_eq!(at(f, 10, 10), [255, 0, 0, 255], "red on the left");
    assert_eq!(at(f, 310, 10), [0, 0, 255, 255], "blue on the right");
    assert_eq!(at(f, 10, 190), [0, 255, 0, 255], "green along the bottom");
    assert_eq!(at(f, 310, 190), [0, 255, 0, 255]);
    assert_eq!(reader.ended(), None);
}

/// A compositor other than GNOME's and KDE's may send the picture of a
/// monitor on its side as it sends it there.
#[test]
fn a_turned_picture_is_set_upright() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    // Turned by a quarter against the clock: what was its right edge is on
    // top.
    let picture = Picture {
        turn: Some(1),
        ..Picture::bgrx(320, 200)
    };
    let monitor = Monitor::start(
        &daemon,
        picture,
        Box::new(|_, y| match y {
            ..100 => [255, 0, 0, 0],
            _ => [0, 0, 255, 0],
        }),
    );
    let reader = Reader::open(daemon.connect(), &[monitor.node]).expect("open the reader");
    let f = &frames_when(&reader, |_| true)[0];
    assert_eq!((f.width, f.height), (200, 320));
    assert_eq!(at(f, 190, 160), [0, 0, 255, 255], "blue on the right");
    assert_eq!(at(f, 10, 160), [255, 0, 0, 255], "red on the left");
}

#[test]
fn the_newest_picture_is_the_one_read() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let monitor = Monitor::start(
        &daemon,
        Picture::bgrx(64, 64),
        Box::new(|_, _| [10, 10, 10, 0]),
    );
    let reader = Reader::open(daemon.connect(), &[monitor.node]).expect("open the reader");
    frames_when(&reader, |f| at(&f[0], 5, 5) == [10, 10, 10, 255]);
    monitor.show(Box::new(|_, _| [200, 100, 50, 0]));
    frames_when(&reader, |f| at(&f[0], 5, 5) == [50, 100, 200, 255]);
    // Reading again without a new picture gives the same one, not nothing.
    for _ in 0..5 {
        let frames = reader.frames();
        assert_eq!(at(frames[0].as_ref().unwrap(), 60, 60), [50, 100, 200, 255]);
    }
}

#[test]
fn a_large_monitor_comes_out_at_the_frame_size_and_padding_is_not_pixels() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    // 2560x1440 with rows padded by 64 bytes, white with a black top half.
    let picture = Picture {
        row_padding: 64,
        ..Picture::bgrx(2560, 1440)
    };
    let monitor = Monitor::start(
        &daemon,
        picture,
        Box::new(|_, y| {
            if y < 720 {
                [0, 0, 0, 0]
            } else {
                [255, 255, 255, 0]
            }
        }),
    );
    let reader = Reader::open(daemon.connect(), &[monitor.node]).expect("open the reader");
    let frames = frames_when(&reader, |_| true);
    let f = &frames[0];
    assert_eq!((f.width, f.height), (768, 432));
    for x in [0, 400, 767] {
        assert_eq!(at(f, x, 10), [0, 0, 0, 255], "top, x {x}");
        assert_eq!(at(f, x, 420), [255, 255, 255, 255], "bottom, x {x}");
    }
}

#[test]
fn other_pixel_formats_read_as_the_same_colours() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    // The same orange (r 250, g 120, b 30) in each format's bytes.
    let cases: [(VideoFormat, usize, [u8; 4]); 5] = [
        (VideoFormat::RGBx, 4, [250, 120, 30, 0]),
        (VideoFormat::BGRA, 4, [30, 120, 250, 99]),
        (VideoFormat::xRGB, 4, [0, 250, 120, 30]),
        (VideoFormat::RGB, 3, [250, 120, 30, 0]),
        (VideoFormat::BGR, 3, [30, 120, 250, 0]),
    ];
    for (format, bytes_per_pixel, bytes) in cases {
        let picture = Picture {
            format,
            bytes_per_pixel,
            width: 60,
            height: 40,
            row_padding: 0,
            fixed_rate: false,
            turn: None,
        };
        let monitor = Monitor::start(&daemon, picture, Box::new(move |_, _| bytes));
        let reader = Reader::open(daemon.connect(), &[monitor.node]).expect("open the reader");
        let frames = frames_when(&reader, |_| true);
        assert_eq!(at(&frames[0], 30, 20), [250, 120, 30, 255], "{format:?}");
    }
}

#[test]
fn a_compositor_with_one_fixed_rate_is_still_read() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    // The reader would rather have one frame a second; this source can
    // only do sixty. They must still agree.
    let picture = Picture {
        fixed_rate: true,
        ..Picture::bgrx(64, 64)
    };
    let monitor = Monitor::start(&daemon, picture, Box::new(|_, _| [7, 8, 9, 0]));
    let reader = Reader::open(daemon.connect(), &[monitor.node]).expect("open the reader");
    let frames = frames_when(&reader, |_| true);
    assert_eq!(at(&frames[0], 1, 1), [9, 8, 7, 255]);
}

#[test]
fn two_monitors_are_read_in_the_order_asked() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let left = Monitor::start(
        &daemon,
        Picture::bgrx(100, 80),
        Box::new(|_, _| [0, 0, 255, 0]),
    );
    let right = Monitor::start(
        &daemon,
        Picture::bgrx(200, 50),
        Box::new(|_, _| [255, 0, 0, 0]),
    );
    let reader = Reader::open(daemon.connect(), &[right.node, left.node]).expect("open the reader");
    let frames = frames_when(&reader, |_| true);
    assert_eq!((frames[0].width, frames[0].height), (200, 50));
    assert_eq!(
        at(&frames[0], 1, 1),
        [0, 0, 255, 255],
        "the right one is blue"
    );
    assert_eq!((frames[1].width, frames[1].height), (100, 80));
    assert_eq!(
        at(&frames[1], 1, 1),
        [255, 0, 0, 255],
        "the left one is red"
    );
}

#[test]
fn a_monitor_that_goes_away_is_an_error_of_its_own_and_the_others_go_on() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let (stays, goes) = (grey(&daemon, 10), grey(&daemon, 20));
    let reader = open(&daemon, &[stays.node, goes.node], FRESH_FOR);
    frames_when(&reader, |_| true);
    assert_eq!(reader.stalled(), [false, false]);
    // The monitor's stream goes, as when the desktop's side of a share
    // dies without the portal saying the share ended.
    drop(goes);
    read_until(&reader, "gone", Duration::from_secs(10), |l| {
        assert_eq!(l[0], Ok(10), "the monitor that stays is still read");
        l[1].is_err()
    });
    let deadline = Instant::now() + STALLED_AFTER + Duration::from_secs(5);
    while reader.stalled() != [false, true] {
        assert!(Instant::now() < deadline, "it never counted as stalled");
        std::thread::sleep(Duration::from_millis(100));
    }
    // It is no reason to end the other one, however long it lasts.
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(level(&reader.frames()[0]), Ok(10));
    assert_eq!(reader.ended(), None);
    // With the last one the reader ends.
    drop(stays);
    let deadline = Instant::now() + STALLED_AFTER + Duration::from_secs(5);
    while reader.ended().is_none() {
        assert!(Instant::now() < deadline, "the reader never gave up");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn a_stream_that_streams_and_sends_nothing_counts_as_stalled() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let (good, dark) = (grey(&daemon, 10), grey(&daemon, 20));
    dark.sends(Sends::Nothing);
    let reader = open(&daemon, &[good.node, dark.node], FRESH_FOR);
    let opened = Instant::now();
    read_until(&reader, "a picture", Duration::from_secs(10), |l| {
        l[0].is_ok()
    });
    assert_eq!(reader.stalled(), [false, false], "not at once");
    while opened.elapsed() < STALLED_AFTER + Duration::from_secs(1) {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(reader.stalled(), [false, true]);
    assert_eq!(reader.ended(), None);
    // A picture makes it a good one again.
    dark.sends(Sends::Always);
    read_until(&reader, "both", Duration::from_secs(5), |l| {
        *l == [Ok(10), Ok(20)]
    });
    assert_eq!(reader.stalled(), [false, false]);
}

#[test]
fn a_buffer_without_a_picture_does_not_replace_the_last_good_one() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let monitor = grey(&daemon, 10);
    let reader = open(&daemon, &[monitor.node], Duration::from_secs(600));
    read_until(&reader, "a picture", Duration::from_secs(5), |l| {
        *l == [Ok(10)]
    });
    for bad in [Sends::Damaged, Sends::Empty] {
        monitor.sends(bad);
        std::thread::sleep(Duration::from_millis(500));
        // The screen is still again.
        monitor.sends(Sends::Nothing);
        std::thread::sleep(STALLED_AFTER + Duration::from_secs(1));
        assert_eq!(level(&reader.frames()[0]), Ok(10), "{bad:?}");
        assert_eq!(reader.stalled(), [false]);
        monitor.sends(Sends::Always);
        std::thread::sleep(Duration::from_millis(200));
    }
    // Nothing else comes for a while: the screen changes, unseen.
    monitor.sends(Sends::Damaged);
    read_until(&reader, "a failure", STALLED_AFTER * 2, |l| l[0].is_err());
    assert_eq!(reader.stalled(), [true]);
    monitor.sends(Sends::Always);
    read_until(&reader, "good again", Duration::from_secs(5), |l| {
        *l == [Ok(10)]
    });
    assert_eq!(reader.stalled(), [false]);
}

#[test]
fn an_old_picture_is_sent_again_before_it_is_handed_out() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let (still, frozen) = (grey(&daemon, 10), grey(&daemon, 20));
    let fresh_for = Duration::from_millis(500);
    let reader = open(&daemon, &[still.node, frozen.node], fresh_for);
    read_until(&reader, "both", Duration::from_secs(5), |l| {
        *l == [Ok(10), Ok(20)]
    });
    // Two still screens: each answers when it is asked, and none fails.
    still.sends(Sends::AtStart);
    frozen.sends(Sends::AtStart);
    for _ in 0..5 {
        std::thread::sleep(fresh_for);
        let levels: Vec<_> = reader.frames().iter().map(level).collect();
        assert_eq!(levels, [Ok(10), Ok(20)]);
    }
    // One no longer answers. Its picture is not handed out any more.
    frozen.sends(Sends::Nothing);
    std::thread::sleep(fresh_for);
    let levels: Vec<_> = reader.frames().iter().map(level).collect();
    assert_eq!(levels[0], Ok(10));
    assert!(levels[1].is_err(), "{levels:?}");
    assert_eq!(reader.stalled(), [false, true]);
    frozen.sends(Sends::Always);
    read_until(&reader, "it is back", Duration::from_secs(5), |l| {
        *l == [Ok(10), Ok(20)]
    });
    assert_eq!(reader.stalled(), [false, false]);
}

#[test]
fn a_monitor_that_never_answered_is_measured_by_the_others() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let (still, frozen) = (grey(&daemon, 10), grey(&daemon, 20));
    let fresh_for = Duration::from_secs(1);
    let reader = open(&daemon, &[still.node, frozen.node], fresh_for);
    read_until(&reader, "both", Duration::from_secs(5), |l| {
        *l == [Ok(10), Ok(20)]
    });
    still.sends(Sends::AtStart);
    frozen.sends(Sends::Nothing);
    // Not until the still one has shown that this compositor answers.
    for _ in 1..ANSWERS_NEEDED {
        std::thread::sleep(fresh_for);
        assert_eq!(levels(&reader), [Ok(10), Ok(20)]);
    }
    std::thread::sleep(fresh_for);
    let seen = levels(&reader);
    assert_eq!(seen[0], Ok(10));
    assert!(seen[1].is_err(), "{seen:?}");
}

#[test]
fn what_one_share_showed_of_the_compositor_the_next_one_knows() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let fresh_for = Duration::from_millis(500);
    let known = Resends::default();
    let first = grey(&daemon, 10);
    let reader = open_knowing(&daemon, &[first.node], fresh_for, &known);
    read_until(&reader, "a picture", Duration::from_secs(5), |l| {
        *l == [Ok(10)]
    });
    first.sends(Sends::AtStart);
    for _ in 0..ANSWERS_NEEDED {
        std::thread::sleep(fresh_for);
        assert_eq!(levels(&reader), [Ok(10)]);
    }
    drop(reader);
    let second = grey(&daemon, 20);
    let reader = open_knowing(&daemon, &[second.node], fresh_for, &known);
    read_until(&reader, "a picture", Duration::from_secs(5), |l| {
        *l == [Ok(20)]
    });
    second.sends(Sends::Nothing);
    std::thread::sleep(fresh_for);
    assert!(levels(&reader)[0].is_err());
}

#[test]
fn a_still_screen_of_a_compositor_that_sends_nothing_again_is_no_failure() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let monitor = grey(&daemon, 10);
    let fresh_for = Duration::from_millis(500);
    let reader = open(&daemon, &[monitor.node], fresh_for);
    read_until(&reader, "a picture", Duration::from_secs(5), |l| {
        *l == [Ok(10)]
    });
    monitor.sends(Sends::Nothing);
    let still = || {
        std::thread::sleep(fresh_for + Duration::from_millis(100));
        assert_eq!(levels(&reader), [Ok(10)]);
        assert_eq!(reader.stalled(), [false]);
        assert_eq!(reader.ended(), None);
    };
    for _ in 0..3 {
        still();
    }
    // The screen changes while a picture is waited for, by chance: just
    // after the start once, later as often as it likes.
    let late = AT_ONCE + (RENEW_WAIT - AT_ONCE) / 2;
    for after in [Duration::from_millis(50), late, late, late, late] {
        std::thread::sleep(fresh_for + Duration::from_millis(100));
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(after);
                monitor.sends(Sends::Always);
                std::thread::sleep(Duration::from_millis(60));
                monitor.sends(Sends::Nothing);
            });
            assert_eq!(levels(&reader), [Ok(10)]);
        });
        still();
    }
}

#[test]
fn a_daemon_that_is_stopped_is_a_failed_capture() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let monitor = grey(&daemon, 10);
    let reader = open(&daemon, &[monitor.node], FRESH_FOR);
    read_until(&reader, "a picture", Duration::from_secs(5), |l| {
        *l == [Ok(10)]
    });
    std::thread::sleep(Duration::from_secs(3));
    daemon.signal(libc::SIGSTOP);
    let asked = Instant::now();
    let frame = reader.frames().remove(0);
    let took = asked.elapsed();
    daemon.signal(libc::SIGCONT);
    assert!(level(&frame).is_err_and(|e| e.contains("does not answer")));
    assert!(took < ANSWER_WAIT + Duration::from_secs(1), "{took:?}");
    read_until(&reader, "good again", Duration::from_secs(5), |l| {
        *l == [Ok(10)]
    });
}

/// PipeWire 0.3.48 (Ubuntu 22.04) says `done` unasked, with a number that no
/// answer has, whenever there is a new object.
#[test]
fn what_the_daemon_says_unasked_is_no_answer_and_no_fault() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let monitor = grey(&daemon, 10);
    let (watch, relay) = daemon.connect_through();
    let reader = Reader::open_with(
        daemon.connect(),
        &[monitor.node],
        Watch::On(watch),
        Producer::Any,
        FRESH_FOR,
        Resends::default(),
    )
    .expect("open the reader");
    read_until(&reader, "a picture", Duration::from_secs(5), |l| {
        *l == [Ok(10)]
    });

    let unasked = || {
        relay.done(57, 0);
        relay.done(0, 0);
    };
    unasked();
    // Nor is text that isn't UTF-8 a fault.
    relay.error(57, -libc::EINVAL, b"\xff\xfe");
    relay.global(58, b"\xff\xfe");
    for _ in 0..10 {
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(levels(&reader), [Ok(10)]);
    }

    daemon.signal(libc::SIGSTOP);
    let frame = std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(ANSWER_WAIT / 2);
            unasked();
        });
        reader.frames().remove(0)
    });
    daemon.signal(libc::SIGCONT);
    assert!(level(&frame).is_err_and(|e| e.contains("does not answer")));
    read_until(&reader, "good again", Duration::from_secs(5), |l| {
        *l == [Ok(10)]
    });

    // An error of the connection itself still ends the reader.
    assert_eq!(reader.ended(), None);
    relay.error(0, -libc::EPIPE, b"gone \xff");
    let deadline = Instant::now() + Duration::from_secs(5);
    while reader.ended().is_none() {
        assert!(Instant::now() < deadline, "the reader did not notice");
        std::thread::sleep(Duration::from_millis(20));
    }
    let why = reader.ended().unwrap();
    assert!(why.contains("(-32): gone"), "{why}");
}

/// PipeWire calls the reader's code from C, where a panic ends the program.
#[test]
fn a_panic_on_the_pipewire_thread_is_a_failed_share_and_no_more() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let monitor = grey(&daemon, 10);
    let judge = Judge(std::sync::Arc::new(|_| panic!("on purpose, by this test")));
    let reader = Reader::open_with(
        daemon.connect(),
        &[monitor.node],
        Watch::On(daemon.connect()),
        Producer::Judged(judge),
        FRESH_FOR,
        Resends::default(),
    )
    .expect("open the reader");
    let deadline = Instant::now() + Duration::from_secs(10);
    while reader.ended().is_none() {
        assert!(levels(&reader)[0].is_err());
        assert!(Instant::now() < deadline, "it goes on");
    }
    let why = reader.ended().unwrap();
    assert!(why.contains("fault of Faro's"), "{why}");
    assert!(levels(&reader)[0].is_err());

    // The next share works.
    drop(reader);
    let monitor = grey(&daemon, 20);
    let reader = open(&daemon, &[monitor.node], FRESH_FOR);
    read_until(&reader, "a picture", Duration::from_secs(5), |l| {
        *l == [Ok(20)]
    });
}

#[test]
fn a_stream_linked_to_something_else_is_ended() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let (left, right) = (grey(&daemon, 10), grey(&daemon, 20));
    // A program links the left one to the right one's stream, before its own
    // monitor is: that stream would show the left one.
    let other = Monitor::start_unlinked(
        &daemon,
        Picture::bgrx(64, 64),
        Box::new(|_, _| [30, 30, 30, 0]),
    );
    let reader = open(&daemon, &[right.node, other.node], FRESH_FOR);
    left.link_to(other.reader());
    read_until(
        &reader,
        "the right one alone",
        Duration::from_secs(10),
        |l| {
            assert_ne!(l[1], Ok(10), "the left one passed for another");
            l[0] == Ok(20)
                && l[1]
                    .as_ref()
                    .is_err_and(|e| e.contains("isn't its monitor"))
        },
    );
    assert_eq!(reader.stalled(), [false, true]);
}

/// With a real session manager, which moves a stream when any program of
/// the member's asks it to.
#[test]
fn a_session_manager_does_not_move_a_stream_to_another_monitor() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let Some(bus) = Bus::start() else { return };
    let Some(_manager) = daemon.session_manager(&bus.address) else {
        return;
    };
    let unlinked = |level: u8| {
        Monitor::start_unlinked(
            &daemon,
            Picture::bgrx(64, 64),
            Box::new(move |_, _| [level, level, level, 0]),
        )
    };
    let (left, right) = (unlinked(10), unlinked(20));
    let reader = open(&daemon, &[left.node, right.node], FRESH_FOR);
    read_until(&reader, "both", Duration::from_secs(20), |l| {
        *l == [Ok(10), Ok(20)]
    });
    let (stream, to) = (left.reader().to_string(), right.node.to_string());
    daemon.tool("pw-metadata", &[&stream, "target.node", &to]);
    // WirePlumber 0.4.8 (Ubuntu 22.04) ends such a stream; later ones, which
    // can also say their version, leave it where it is.
    let ends = !daemon.runs("wireplumber", &["--version"]);
    for _ in 0..30 {
        std::thread::sleep(Duration::from_millis(100));
        let levels = levels(&reader);
        assert_eq!(levels[1], Ok(20), "the other monitor is read as before");
        assert!(
            levels[0] == Ok(10) || (ends && levels[0].is_err()),
            "{levels:?}"
        );
    }
    // Its monitor goes: it isn't given the other one either.
    drop(left);
    read_until(&reader, "gone", Duration::from_secs(10), |l| l[0].is_err());
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(100));
        assert!(reader.frames()[0].is_err());
    }
    assert_eq!(reader.stalled(), [true, false]);
}

#[test]
fn losing_pipewire_ends_the_reader() {
    let Some(mut daemon) = Daemon::start() else {
        return;
    };
    let monitor = Monitor::start(
        &daemon,
        Picture::bgrx(64, 64),
        Box::new(|_, _| [1, 2, 3, 0]),
    );
    let reader = Reader::open(daemon.connect(), &[monitor.node]).expect("open the reader");
    frames_when(&reader, |_| true);
    daemon.kill();
    let deadline = Instant::now() + Duration::from_secs(10);
    while reader.ended().is_none() {
        assert!(Instant::now() < deadline, "the reader did not notice");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(reader.frames()[0].is_err());
}

#[test]
fn a_node_that_is_not_there_gives_an_error_not_a_hang_and_ends_the_reader() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let reader = Reader::open(daemon.connect(), &[4_000_000]).expect("open the reader");
    let started = Instant::now();
    assert!(reader.frames()[0].is_err());
    assert!(started.elapsed() < Duration::from_secs(8));
    let deadline = started + STALLED_AFTER + Duration::from_secs(5);
    while reader.ended().is_none() {
        assert!(Instant::now() < deadline, "the reader never gave up");
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
fn a_picture_that_the_desktop_did_not_make_is_not_taken() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let monitor = grey(&daemon, 90);
    let open_by = |program: std::path::PathBuf, watch| {
        let by = Producer::Runs(vec![program]);
        let (nodes, known) = ([monitor.node], Resends::default());
        Reader::open_with(daemon.connect(), &nodes, watch, by, FRESH_FOR, known)
            .expect("open the reader")
    };
    // The stand-in's streams are this program's own.
    let me = std::env::current_exe().expect("this program");
    let reader = open_by(me.clone(), Watch::On(daemon.connect()));
    read_until(&reader, "its own", Duration::from_secs(10), |l| {
        l == [Ok(90)]
    });

    let reader = open_by("/usr/bin/gnome-shell".into(), Watch::On(daemon.connect()));
    let deadline = Instant::now() + Duration::from_secs(10);
    while reader.ended().is_none() {
        let levels = levels(&reader);
        assert!(levels[0].is_err(), "{levels:?}");
        assert!(Instant::now() < deadline, "it goes on");
    }
    let why = levels(&reader)[0].clone().unwrap_err();
    assert!(why.contains("not the system's desktop"), "{why}");

    // Nobody says who makes them: this isn't the session's PipeWire.
    let reader = open_by(me, Watch::Own);
    let why = levels(&reader)[0].clone().unwrap_err();
    assert!(why.contains("doesn't say who"), "{why}");
}

/// Not a test: a grey "monitor" of a member's own on the session's PipeWire,
/// for `rigs/session-programs.sh`. Prints its node's number.
#[test]
#[ignore = "started by rigs/session-programs.sh"]
fn a_monitor_of_the_member_s_own() {
    let dir = std::env::var("XDG_RUNTIME_DIR").expect("a session");
    let remote = std::os::unix::net::UnixStream::connect(format!("{dir}/pipewire-0"));
    let monitor = Monitor::start_on(
        remote.expect("PipeWire").into(),
        Picture::bgrx(640, 480),
        Box::new(|_, _| [90, 90, 90, 0]),
    );
    println!("node {}", monitor.node);
    std::thread::sleep(Duration::from_secs(600));
}
