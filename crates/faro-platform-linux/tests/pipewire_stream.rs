//! The PipeWire frame reader against a private PipeWire daemon and a
//! stand-in for a compositor's monitor streams (LINUX.md §6.2; task
//! T11b): real streams, real negotiation, real shared-memory buffers.

#![cfg(target_os = "linux")]

mod common;

use std::time::{Duration, Instant};

use common::pw::{Daemon, Monitor, Picture, VideoFormat};
use faro_platform_linux::pipewire::{Reader, STALLED_AFTER};
use faro_platform_linux::pixels::Scaled;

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
fn a_monitor_that_goes_away_is_an_error_of_its_own_and_then_ends_the_reader() {
    let Some(daemon) = Daemon::start() else {
        return;
    };
    let stays = Monitor::start(
        &daemon,
        Picture::bgrx(64, 64),
        Box::new(|_, _| [1, 2, 3, 0]),
    );
    let goes = Monitor::start(
        &daemon,
        Picture::bgrx(64, 64),
        Box::new(|_, _| [4, 5, 6, 0]),
    );
    let reader = Reader::open(daemon.connect(), &[stays.node, goes.node]).expect("open");
    frames_when(&reader, |_| true);
    assert_eq!(reader.ended(), None);
    // The monitor's stream goes, as when the desktop's side of a share
    // dies without the portal saying the share ended.
    drop(goes);
    let gone = Instant::now();
    let deadline = gone + Duration::from_secs(10);
    loop {
        let frames = reader.frames();
        assert!(frames[0].is_ok(), "the monitor that stays is still read");
        if frames[1].is_err() {
            break;
        }
        assert!(Instant::now() < deadline, "the gone monitor is still read");
        std::thread::sleep(Duration::from_millis(50));
    }
    // Not at once (a change of resolution also stops a stream for a
    // moment), but before long the share has to be made again.
    assert_eq!(reader.ended(), None);
    let deadline = gone + STALLED_AFTER + Duration::from_secs(5);
    while reader.ended().is_none() {
        assert!(Instant::now() < deadline, "the reader never gave up");
        assert!(
            reader.frames()[0].is_ok(),
            "the other monitor is read meanwhile"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(gone.elapsed() >= STALLED_AFTER - Duration::from_secs(1));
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
