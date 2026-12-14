//! Draws the block screen over a part of the screen, for checking it by eye
//! (docs/BLOCKING.md §9):
//!
//! ```text
//! cargo run -p faro-platform-windows --example win_block_screen_probe -- [X Y WIDTH HEIGHT] [--seconds N]
//! ```
//!
//! Covers the given rectangle, in physical pixels (default 200,150 900x600),
//! as if a browser window were there, and prints a line each time **Go back** or
//! **Reach out** is pressed. No browser is touched (Go back has no window
//! to send Alt+Left to), nothing is sent to any service, and the host shown
//! is `example.com`. Exits after N seconds (default 15).

#[cfg(windows)]
fn main() {
    use std::time::{Duration, Instant};

    use faro_platform::{BlockScreen, BrowserWindow, Placement, ScreenRect};
    use faro_platform_windows::block_screen::WinBlockScreen;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut secs = 15u64;
    let mut nums = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--seconds" {
            secs = it.next().and_then(|s| s.parse().ok()).unwrap_or(secs);
        } else if let Ok(n) = a.parse::<f64>() {
            nums.push(n);
        }
    }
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
    screen
        .show("example.com", &over, &Default::default())
        .expect("show");
    println!("showing over {frame:?} for {secs}s");

    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        std::thread::sleep(Duration::from_millis(200));
        // Show again now and then, as the agent does on each check.
        let _ = screen.show("example.com", &over, &Default::default());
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
