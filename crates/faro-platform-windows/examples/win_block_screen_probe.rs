//! Draws the block screen over a part of the screen, for checking it by eye
//! (docs/BLOCKING.md §9):
//!
//! ```text
//! cargo run -p faro-platform-windows --example win_block_screen_probe -- [X Y WIDTH HEIGHT] [--seconds N]
//!     [--passage TEXT | --long-passage] [--reference TEXT] [--source TEXT] [--art SET]
//! ```
//!
//! Covers the given rectangle, in physical pixels (default 200,150 900x600),
//! as if a browser window were there, and prints a line each time **Go back** or
//! **Reach out** is pressed. No browser is touched (Go back has no window
//! to send Alt+Left to), nothing is sent to any service, and the host shown
//! is `example.com`. Exits after N seconds (default 15).
//!
//! The words and the picture a member can choose (docs/BLOCKING.md §9.1):
//! `--passage`, `--reference` and `--source` put words on the screen,
//! `--long-passage` a passage of the longest length allowed (600
//! characters), and `--art engravings` or `--art engravings_no_christ` the
//! day's picture of that set, which needs a rectangle at least 872 by 458
//! (at 100%). For example:
//!
//! ```text
//! cargo run -p faro-platform-windows --example win_block_screen_probe -- 100 80 1100 760 --seconds 60 ^
//!     --passage "No temptation has seized you except what is common to man." ^
//!     --reference "1 Corinthians 10:13" --source BSB --art engravings
//! ```

#[cfg(windows)]
fn main() {
    use std::time::{Duration, Instant};

    use faro_platform::{Art, BlockScreen, BrowserWindow, Chosen, Placement, ScreenRect, Words};
    use faro_platform_windows::block_screen::WinBlockScreen;
    use faro_proto::screen::ArtSet;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut secs = 15u64;
    let mut nums = Vec::new();
    let (mut passage, mut reference, mut source, mut art) =
        (String::new(), String::new(), String::new(), String::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--seconds" => secs = it.next().and_then(|s| s.parse().ok()).unwrap_or(secs),
            "--passage" => passage = it.next().cloned().unwrap_or_default(),
            "--reference" => reference = it.next().cloned().unwrap_or_default(),
            "--source" => source = it.next().cloned().unwrap_or_default(),
            "--art" => art = it.next().cloned().unwrap_or_default(),
            "--long-passage" => {
                let sentence = "Words of my own, long enough to fill the card & then some. ";
                passage = sentence.repeat(11).chars().take(600).collect::<String>();
                passage = passage.trim_end().to_owned();
            }
            _ => {
                if let Ok(n) = a.parse::<f64>() {
                    nums.push(n);
                }
            }
        }
    }
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64);
    let chosen = Chosen {
        words: Words::new(&passage, &reference, &source),
        art: faro_art::work_for_day(ArtSet::from_name(&art), faro_art::day_of(now_ms)).map(|w| {
            Art {
                jpeg: w.jpeg,
                caption: w.caption(),
                alt: w.alt.clone(),
            }
        }),
    };
    let frame = match nums.as_slice() {
        [x, y, w, h] => ScreenRect::new(*x, *y, *w, *h),
        _ => ScreenRect::new(200.0, 150.0, 900.0, 600.0),
    };

    let mut screen = WinBlockScreen::new(Placement::FollowWindow).expect("block screen");
    let over = BrowserWindow {
        pid: std::process::id(),
        handle: 0,
        frame,
    };
    screen.show("example.com", &over, &chosen).expect("show");
    println!("showing over {frame:?} for {secs}s");

    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        std::thread::sleep(Duration::from_millis(200));
        // Show again now and then, as the agent does on each check.
        let _ = screen.show("example.com", &over, &chosen);
        for _ in 0..screen.take_went_back() {
            println!("go back");
        }
        for _ in 0..screen.take_reach_out() {
            println!("reach out");
        }
    }
    screen.hide();
}

#[cfg(not(windows))]
fn main() {
    eprintln!("win_block_screen_probe runs on Windows only");
}
