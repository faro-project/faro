//! Draws the block screen over a window, for checking it by eye
//! (docs/BLOCKING.md §9, spikes K6 and K8):
//!
//! ```text
//! cargo run -p faro-platform-macos --example block_screen_probe -- [fake|front] [SECONDS] [--whole-screen]
//!     [--passage TEXT | --long-passage] [--reference TEXT] [--source TEXT] [--art SET]
//! ```
//!
//! * `fake` (default): opens a plain window of the probe's own, titled
//!   "Fake browser", and covers it. After 3 seconds the fake window is
//!   moved and resized, to see the block screen follow it. Nothing else on
//!   the Mac is touched.
//! * `front`: covers the window of the browser in front (Safari, Chrome,
//!   Edge, Brave, Arc or one of the Firefox family), read through
//!   Accessibility, which needs the
//!   terminal app to have that permission. Start it, then click the
//!   browser.
//!
//! **Go back** sends ⌘[ to the window's process and prints a count. The
//! probe exits after SECONDS (default 12). It sends nothing to any service
//! and reads no block list: the host shown is `example.com`.
//!
//! Every second it also runs the hidden-window check on its own windows,
//! to show the block screen is ordinary and shareable.
//!
//! The words and the picture a member can choose (docs/BLOCKING.md §9.1):
//! `--passage` and `--reference` and `--source` put words on the screen,
//! `--long-passage` a passage of the longest length allowed (600
//! characters), and `--art engravings` or `--art engravings_no_christ` the
//! day's picture of that set. For example:
//!
//! ```text
//! cargo run -p faro-platform-macos --example block_screen_probe -- fake 60 \
//!     --passage "No temptation has seized you except what is common to man." \
//!     --reference "1 Corinthians 10:13" --source BSB --art engravings
//! ```

#[cfg(target_os = "macos")]
fn main() {
    use std::cell::RefCell;
    use std::time::Duration;

    use dispatch2::DispatchQueue;
    use faro_platform::{
        Art, BlockScreen, BrowserWindow, Chosen, ForegroundInfo, Placement, ScreenRect, Words,
    };
    use faro_platform_macos::block_screen::MacBlockScreen;
    use faro_platform_macos::hidden_windows::{on_screen_windows, read, resolve_process};
    use faro_platform_macos::MacForeground;
    use faro_proto::screen::ArtSet;
    use objc2::rc::{autoreleasepool, Retained};
    use objc2::MainThreadMarker;
    use objc2_app_kit::{
        NSApplication, NSApplicationActivationPolicy, NSBackingStoreType, NSScreen, NSWindow,
        NSWindowStyleMask,
    };
    use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};

    thread_local! {
        static FAKE: RefCell<Option<Retained<NSWindow>>> = const { RefCell::new(None) };
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
            .unwrap_or_default()
    };
    let front = args.iter().any(|a| a == "front");
    let whole = args.iter().any(|a| a == "--whole-screen");
    // The first number that isn't a flag's value.
    let valued = ["--passage", "--reference", "--source", "--art"];
    let secs: u64 = args
        .iter()
        .enumerate()
        .filter(|(i, _)| *i == 0 || !valued.contains(&args[i - 1].as_str()))
        .find_map(|(_, a)| a.parse().ok())
        .unwrap_or(12);
    let mut passage = flag("--passage");
    if args.iter().any(|a| a == "--long-passage") {
        let sentence = "Words of my own, long enough to fill the card & then some. ";
        passage = sentence.repeat(11).chars().take(600).collect::<String>();
        passage = passage.trim_end().to_owned();
    }
    let art = flag("--art");
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64);
    let chosen = Chosen {
        words: Words::new(&passage, &flag("--reference"), &flag("--source")),
        art: faro_art::work_for_day(ArtSet::from_name(&art), faro_art::day_of(now_ms)).map(|w| {
            Art {
                jpeg: w.jpeg,
                caption: w.caption(),
                alt: w.alt.clone(),
            }
        }),
    };

    let mtm = MainThreadMarker::new().expect("main runs on the main thread");
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
    if !front {
        let rect = NSRect::new(NSPoint::new(200.0, 300.0), NSSize::new(900.0, 560.0));
        // SAFETY: on the main thread, with a valid rect and style.
        let w = unsafe {
            NSWindow::initWithContentRect_styleMask_backing_defer(
                mtm.alloc(),
                rect,
                NSWindowStyleMask::Titled
                    | NSWindowStyleMask::Closable
                    | NSWindowStyleMask::Resizable,
                NSBackingStoreType::Buffered,
                false,
            )
        };
        // SAFETY: we keep our own reference.
        unsafe { w.setReleasedWhenClosed(false) };
        w.setTitle(&NSString::from_str("Fake browser"));
        w.orderFrontRegardless();
        FAKE.with(|f| *f.borrow_mut() = Some(w));
    }

    let driver = std::thread::spawn(move || {
        let mut screen = MacBlockScreen::new(if whole {
            Placement::WholeScreen
        } else {
            Placement::FollowWindow
        });
        let foreground = MacForeground::new();
        let own = std::process::id();
        let started = std::time::Instant::now();
        let mut last_hidden_check = std::time::Instant::now();
        let mut went_back = 0;
        while started.elapsed() < Duration::from_secs(secs) {
            if !front && started.elapsed() > Duration::from_secs(3) {
                // Move and resize the fake window once.
                DispatchQueue::main().exec_sync(|| {
                    FAKE.with(|f| {
                        if let Some(w) = f.borrow().as_ref() {
                            let r =
                                NSRect::new(NSPoint::new(450.0, 200.0), NSSize::new(700.0, 420.0));
                            if w.frame() != r {
                                w.setFrame_display(r, true);
                            }
                        }
                    });
                });
            }
            let window = if front {
                foreground.browser_window()
            } else {
                // The fake window's frame, as Accessibility would give it.
                let mut frame = None;
                DispatchQueue::main().exec_sync(|| {
                    let Some(mtm) = MainThreadMarker::new() else {
                        return;
                    };
                    let ph = NSScreen::screens(mtm)
                        .iter()
                        .next()
                        .map_or(0.0, |s| s.frame().size.height);
                    FAKE.with(|f| {
                        if let Some(w) = f.borrow().as_ref() {
                            let r = w.frame();
                            frame = Some(ScreenRect::new(
                                r.origin.x,
                                ph - (r.origin.y + r.size.height),
                                r.size.width,
                                r.size.height,
                            ));
                        }
                    });
                });
                frame.map(|frame| BrowserWindow {
                    pid: own,
                    handle: 0,
                    frame,
                })
            };
            match window {
                Some(w) => {
                    if let Err(e) = screen.show("example.com", &w, &chosen) {
                        eprintln!("show: {e}");
                    }
                }
                None => screen.hide(),
            }
            let n = screen.take_went_back();
            if n > 0 {
                went_back += n;
                println!("Go back pressed ({went_back} so far)");
            }
            if last_hidden_check.elapsed() >= Duration::from_secs(1) {
                last_hidden_check = std::time::Instant::now();
                autoreleasepool(|_| {
                    let windows = on_screen_windows();
                    let mine: Vec<_> = windows
                        .iter()
                        .filter(|w| w.pid as u32 == own)
                        .cloned()
                        .collect();
                    let reading = read(&mine, 0, resolve_process);
                    let windows: Vec<String> = mine
                        .iter()
                        .map(|w| {
                            format!(
                                "{:.0}x{:.0} layer {} sharing {}",
                                w.width, w.height, w.layer, w.sharing
                            )
                        })
                        .collect();
                    println!(
                        "own windows on screen: {windows:?}; hidden-window reading: {reading:?}"
                    );
                });
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        println!("done; Go back was pressed {went_back} times");
        std::process::exit(0);
    });
    app.finishLaunching();
    app.run();
    let _ = driver.join();
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("block_screen_probe is macOS-only");
}
