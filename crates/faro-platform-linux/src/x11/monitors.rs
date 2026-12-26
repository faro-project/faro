//! Which rectangles of the X screen to capture, one frame each.
//!
//! An X screen is one large root window that every monitor shows a part
//! of. RandR says which part, in two ways:
//!
//! * its **CRTCs**, the parts of the graphics card that each send one
//!   picture to a monitor. What a CRTC shows is what a person can see, and a
//!   program can change it only by really changing the picture on the
//!   monitor;
//! * the **monitor list** of RandR 1.5, which is what programs lay their
//!   windows out by. Any X client may define monitors as it likes: `xrandr
//!   --setmonitor x 10/10x10/10+0+0 eDP-1` replaces the laptop's screen by
//!   one of ten by ten pixels, and nothing changes on the screen.
//!
//! So the CRTCs say what is captured, and the monitor list only names it and
//! may add to it, never take away. [`plan`] turns the two into frames
//! (LINUX.md §6.1), each monitor a frame of its own, so that one failing is
//! told apart from the others, as on a Mac:
//!
//! * each active CRTC's rectangle is one frame, whole. A listed monitor
//!   that shows part of one (someone split a wide screen in two, or into
//!   thin strips) or that joins several is no frame of its own. A monitor
//!   made of two CRTCs (some 5K and 8K ones) is two frames for the same
//!   reason: a client could join ordinary monitors in the same way, and
//!   each would be captured with less detail;
//! * a listed monitor that reaches outside every CRTC is one more frame:
//!   nothing on this computer shows that area, but something like VNC can;
//! * each rectangle is cut to the root window (a monitor being rearranged
//!   can hang over its edge for a moment, and `GetImage` refuses a
//!   rectangle that does);
//! * what another frame already shows (mirrored displays, a projector
//!   cloning the laptop's panel) is left out, so the same picture isn't
//!   classified twice;
//! * when no CRTC is known (they couldn't be read, or none is active), the
//!   whole root window is one display, id 0.
//!
//! A frame's `display_id` is the name atom (`eDP-1`, `HDMI-1`) of the
//! listed monitor with the same rectangle, which the server keeps for as
//! long as it runs, so a monitor keeps its id when others come and go.
//! Without one it is made from the CRTC's own number ([`crtc_id`]).

/// A rectangle in root-window pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl Rect {
    fn right(&self) -> i64 {
        i64::from(self.x) + i64::from(self.width)
    }

    fn bottom(&self) -> i64 {
        i64::from(self.y) + i64::from(self.height)
    }

    /// The part of `self` inside `other`; `None` when they don't overlap.
    pub fn intersect(&self, other: &Rect) -> Option<Rect> {
        let x0 = i64::from(self.x.max(other.x));
        let y0 = i64::from(self.y.max(other.y));
        let x1 = self.right().min(other.right());
        let y1 = self.bottom().min(other.bottom());
        (x1 > x0 && y1 > y0).then(|| Rect {
            x: x0 as i32,
            y: y0 as i32,
            width: (x1 - x0) as u32,
            height: (y1 - y0) as u32,
        })
    }

    /// Whether all of `other` lies inside `self`.
    pub fn contains(&self, other: &Rect) -> bool {
        self.x <= other.x
            && self.y <= other.y
            && self.right() >= other.right()
            && self.bottom() >= other.bottom()
    }

    fn area(&self) -> u64 {
        u64::from(self.width) * u64::from(self.height)
    }
}

/// One monitor: the id its frames carry, and where it is on the root window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Monitor {
    pub id: u32,
    pub rect: Rect,
}

/// The id of the whole root window, when no CRTC is known.
pub const WHOLE_SCREEN: u32 = 0;

/// The most monitors captured in one round, the CRTCs before what else is
/// listed (a client can define any number). The rest count as failed.
pub const MAX_MONITORS: usize = 16;

/// The id of CRTC `xid` when no listed monitor has its rectangle. X
/// resource ids have 29 bits, and atoms count up from 1, so the highest bit
/// keeps the two apart.
pub fn crtc_id(xid: u32) -> u32 {
    xid | 1 << 31
}

/// What to capture in one round.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// One frame each. Never empty unless the root window has no size.
    pub captured: Vec<Monitor>,
    /// What was left out only because of [`MAX_MONITORS`].
    pub dropped: Vec<u32>,
    /// A CRTC shows what no listed monitor has. Either a program redefined
    /// the list, or a monitor is made of two CRTCs: they look the same here.
    pub unlisted: bool,
}

/// What of `rects` is still there after taking `hole` away.
fn without(rects: Vec<Rect>, hole: &Rect) -> Vec<Rect> {
    let mut left = Vec::new();
    for r in rects {
        let Some(cut) = r.intersect(hole) else {
            left.push(r);
            continue;
        };
        let part = |x0: i64, y0: i64, x1: i64, y1: i64| {
            (x1 > x0 && y1 > y0).then(|| Rect {
                x: x0 as i32,
                y: y0 as i32,
                width: (x1 - x0) as u32,
                height: (y1 - y0) as u32,
            })
        };
        let (rx, ry) = (i64::from(r.x), i64::from(r.y));
        let (cx, cy) = (i64::from(cut.x), i64::from(cut.y));
        left.extend(
            [
                part(rx, ry, r.right(), cy),
                part(rx, cut.bottom(), r.right(), r.bottom()),
                part(rx, cy, cx, cut.bottom()),
                part(cut.right(), cy, r.right(), cut.bottom()),
            ]
            .into_iter()
            .flatten(),
        );
    }
    left
}

/// What to capture, from the root window's size, the active CRTCs (their
/// ids are X resource ids) and the server's monitor list (module docs).
pub fn plan(root_width: u32, root_height: u32, crtcs: &[Monitor], listed: &[Monitor]) -> Plan {
    let root = Rect {
        x: 0,
        y: 0,
        width: root_width,
        height: root_height,
    };
    if root.area() == 0 {
        return Plan::default();
    }
    let on_root = |all: &[Monitor]| -> Vec<Monitor> {
        all.iter()
            .filter_map(|m| {
                Some(Monitor {
                    id: m.id,
                    rect: m.rect.intersect(&root)?,
                })
            })
            .collect()
    };
    let mut unlisted = false;
    let shown: Vec<Monitor> = on_root(crtcs)
        .into_iter()
        .map(|c| {
            // By what the server said, before the cut: two that hang over
            // the edge can look alike after it.
            let full = crtcs.iter().find(|m| m.id == c.id).map(|m| m.rect);
            let name = listed.iter().find(|m| Some(m.rect) == full);
            unlisted |= name.is_none() && !listed.is_empty();
            Monitor {
                id: name.map_or(crtc_id(c.id), |m| m.id),
                rect: c.rect,
            }
        })
        .collect();
    if shown.is_empty() {
        return Plan {
            captured: vec![Monitor {
                id: WHOLE_SCREEN,
                rect: root,
            }],
            ..Plan::default()
        };
    }
    let beyond = on_root(listed).into_iter().filter(|m| {
        let whole = vec![m.rect];
        !shown
            .iter()
            .fold(whole, |left, c| without(left, &c.rect))
            .is_empty()
    });
    let mut captured: Vec<Monitor> = Vec::new();
    let mut dropped = Vec::new();
    for list in [shown.clone(), beyond.collect()] {
        for (i, m) in list.iter().enumerate() {
            let shown_by_another = captured.iter().any(|c| c.rect.contains(&m.rect))
                || list.iter().enumerate().any(|(j, other)| {
                    j != i
                        && other.rect.contains(&m.rect)
                        // Of two with the same rectangle, the first is kept.
                        && (other.rect.area() > m.rect.area() || j < i)
                });
            if shown_by_another {
                continue;
            }
            if captured.len() < MAX_MONITORS {
                captured.push(*m);
            } else {
                dropped.push(m.id);
            }
        }
    }
    Plan {
        captured,
        dropped,
        unlisted,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mon(id: u32, x: i32, y: i32, width: u32, height: u32) -> Monitor {
        Monitor {
            id,
            rect: Rect {
                x,
                y,
                width,
                height,
            },
        }
    }

    /// A server nobody interfered with: the listed monitors are the CRTCs.
    fn plain(w: u32, h: u32, monitors: &[Monitor]) -> Vec<Monitor> {
        let crtcs: Vec<Monitor> = monitors
            .iter()
            .map(|m| Monitor {
                id: m.id + 1000,
                ..*m
            })
            .collect();
        let p = plan(w, h, &crtcs, monitors);
        assert!(!p.unlisted && p.dropped.is_empty());
        p.captured
    }

    #[test]
    fn without_crtcs_the_whole_screen_is_one_display() {
        let whole = Plan {
            captured: vec![mon(WHOLE_SCREEN, 0, 0, 1920, 1080)],
            ..Plan::default()
        };
        assert_eq!(plan(1920, 1080, &[], &[]), whole);
        // The list alone is not believed.
        assert_eq!(plan(1920, 1080, &[], &[mon(70, 0, 0, 10, 10)]), whole);
        assert_eq!(plan(0, 1080, &[], &[]), Plan::default());
    }

    #[test]
    fn side_by_side_monitors_are_a_frame_each() {
        let both = [mon(70, 0, 0, 1920, 1080), mon(71, 1920, 0, 2560, 1440)];
        assert_eq!(plain(4480, 1440, &both), both.to_vec());
        // A server that has no monitor list (RandR 1.4) has none unlisted.
        let p = plan(4480, 1440, &both, &[]);
        assert!(!p.unlisted);
        assert_eq!(
            p.captured.iter().map(|m| m.id).collect::<Vec<_>>(),
            [crtc_id(70), crtc_id(71)]
        );
    }

    #[test]
    fn a_monitor_on_two_crtcs_is_two_frames() {
        let halves = [mon(61, 0, 0, 2560, 2880), mon(62, 2560, 0, 2560, 2880)];
        let p = plan(5120, 2880, &halves, &[mon(70, 0, 0, 5120, 2880)]);
        let id = |i: usize| crtc_id(halves[i].id);
        assert_eq!(
            p.captured,
            [
                mon(id(0), 0, 0, 2560, 2880),
                mon(id(1), 2560, 0, 2560, 2880)
            ]
        );
        // No program did this, and it can't be told from one that did.
        assert!(p.unlisted && p.dropped.is_empty());
    }

    #[test]
    fn a_defined_monitor_takes_nothing_away() {
        let crtcs = [mon(61, 0, 0, 1920, 1080), mon(62, 1920, 0, 2560, 1440)];
        let second = mon(71, 1920, 0, 2560, 1440);
        let first = mon(crtc_id(61), 0, 0, 1920, 1080);
        for (what, defined) in [
            ("tiny", vec![mon(90, 0, 0, 10, 10)]),
            ("off the screen", vec![mon(90, 9000, 0, 10, 10)]),
            (
                "halves",
                vec![mon(90, 0, 0, 960, 1080), mon(91, 960, 0, 960, 1080)],
            ),
            (
                "strips",
                (0..108)
                    .map(|i| mon(90 + i, 0, i as i32 * 10, 1920, 10))
                    .collect(),
            ),
            (
                "both joined",
                vec![mon(90, 0, 0, 1920, 1080), mon(91, 0, 0, 4480, 1440)],
            ),
        ] {
            let mut listed = defined.clone();
            listed.push(second);
            let p = plan(4480, 1440, &crtcs, &listed);
            if what == "both joined" {
                // More than the two show: the corner below the first. It
                // comes on top of them.
                assert_eq!(p.captured, [mon(90, 0, 0, 1920, 1080), second, defined[1]]);
                assert!(!p.unlisted);
                continue;
            }
            assert_eq!(p.captured, [first, second], "{what}");
            assert!(p.unlisted, "{what}");
            assert!(p.dropped.is_empty(), "{what}");
        }
    }

    #[test]
    fn a_listed_monitor_that_no_crtc_shows_is_captured_too() {
        let screen = mon(70, 0, 0, 1000, 800);
        let vnc = mon(80, 1000, 0, 500, 800);
        let p = plan(1500, 800, &[mon(61, 0, 0, 1000, 800)], &[screen, vnc]);
        assert_eq!(p.captured, [screen, vnc]);
        assert!(!p.unlisted);
    }

    #[test]
    fn a_monitor_is_cut_to_the_root_window() {
        let hanging = [mon(70, -100, 0, 500, 500), mon(71, 1800, 900, 400, 400)];
        assert_eq!(
            plain(1920, 1080, &hanging),
            vec![mon(70, 0, 0, 400, 500), mon(71, 1800, 900, 120, 180)]
        );
        // Wholly off the root window: not a display. With nothing left,
        // the whole screen is captured.
        assert_eq!(
            plain(1920, 1080, &[mon(70, 5000, 0, 100, 100)]),
            vec![mon(WHOLE_SCREEN, 0, 0, 1920, 1080)]
        );
    }

    #[test]
    fn mirrored_monitors_are_captured_once() {
        // Two with the same rectangle: the first stays.
        let same = [mon(70, 0, 0, 1920, 1080), mon(71, 0, 0, 1920, 1080)];
        assert_eq!(plain(1920, 1080, &same), vec![same[0]]);
        // A projector showing the top-left of the laptop's panel.
        let inside = [mon(70, 0, 0, 1024, 768), mon(71, 0, 0, 1920, 1080)];
        assert_eq!(plain(1920, 1080, &inside), vec![inside[1]]);
        // Overlapping but neither inside the other: both.
        let overlap = [mon(70, 0, 0, 1000, 1000), mon(71, 500, 0, 1000, 1000)];
        assert_eq!(plain(1500, 1000, &overlap), overlap.to_vec());
    }

    #[test]
    fn what_the_limit_leaves_out_is_named_and_the_screens_come_first() {
        let many: Vec<Monitor> = (0..40)
            .map(|i| mon(100 + i, 10 + i as i32 * 10, 0, 10, 10))
            .collect();
        let screen = mon(61, 0, 0, 10, 10);
        let p = plan(410, 10, &[screen], &many);
        assert_eq!(p.captured.len(), MAX_MONITORS);
        assert_eq!(p.captured[0], mon(crtc_id(61), 0, 0, 10, 10));
        assert_eq!(p.captured[1].id, 100);
        assert_eq!(p.dropped, (115..140).collect::<Vec<u32>>());
    }

    #[test]
    fn rectangles_at_the_edge_of_the_numbers_do_not_overflow() {
        let far = mon(1, i32::MAX - 10, i32::MAX - 10, u32::MAX, u32::MAX);
        assert_eq!(
            plain(100, 100, &[far]),
            vec![mon(WHOLE_SCREEN, 0, 0, 100, 100)]
        );
        // From as far left and up as a rectangle can start, it still
        // reaches over the root window.
        let before = mon(2, i32::MIN, i32::MIN, u32::MAX, u32::MAX);
        assert_eq!(plain(100, 100, &[before]), vec![mon(2, 0, 0, 100, 100)]);
    }
}
