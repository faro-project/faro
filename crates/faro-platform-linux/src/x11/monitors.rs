//! Which rectangles of the X screen to capture, one frame each.
//!
//! An X screen is one large root window that every monitor shows a part
//! of. RandR 1.5's monitor list says which part (LINUX.md §6.1), so each
//! monitor becomes a frame of its own and one monitor failing is told apart
//! from the others, as on a Mac. [`plan`] turns the server's list into what
//! is captured:
//!
//! * each rectangle is cut to the root window (a monitor being rearranged
//!   can hang over its edge for a moment, and `GetImage` refuses a
//!   rectangle that does);
//! * a monitor that shows what another already shows (mirrored displays, a
//!   projector cloning the laptop's panel) is left out, so the same picture
//!   isn't classified twice;
//! * with no monitor list (a server without RandR 1.5, or one that lists
//!   none), the whole root window is one display, id 0.
//!
//! A frame's `display_id` is the monitor's name atom (`eDP-1`, `HDMI-1`),
//! which the server keeps for as long as it runs, so a monitor keeps its
//! id when others come and go.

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

/// The id of the whole root window, when there is no monitor list.
pub const WHOLE_SCREEN: u32 = 0;

/// The most monitors captured in one round. A server may list more (a
/// client can define monitors freely); the rest are not captured.
pub const MAX_MONITORS: usize = 16;

/// What to capture, from the root window's size and the server's monitors
/// (module docs). Never empty unless the root window itself has no size.
pub fn plan(root_width: u32, root_height: u32, monitors: &[Monitor]) -> Vec<Monitor> {
    let root = Rect {
        x: 0,
        y: 0,
        width: root_width,
        height: root_height,
    };
    if root.area() == 0 {
        return Vec::new();
    }
    let clipped: Vec<Monitor> = monitors
        .iter()
        .filter_map(|m| {
            Some(Monitor {
                id: m.id,
                rect: m.rect.intersect(&root)?,
            })
        })
        .collect();
    let shown_by_another = |i: usize| {
        let me = &clipped[i].rect;
        clipped.iter().enumerate().any(|(j, other)| {
            j != i
                && other.rect.contains(me)
                // Of two with the same rectangle, the first is kept.
                && (other.rect.area() > me.area() || j < i)
        })
    };
    let mut out: Vec<Monitor> = (0..clipped.len())
        .filter(|&i| !shown_by_another(i))
        .map(|i| clipped[i])
        .take(MAX_MONITORS)
        .collect();
    if out.is_empty() {
        out.push(Monitor {
            id: WHOLE_SCREEN,
            rect: root,
        });
    }
    out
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

    #[test]
    fn without_a_monitor_list_the_whole_screen_is_one_display() {
        assert_eq!(
            plan(1920, 1080, &[]),
            vec![mon(WHOLE_SCREEN, 0, 0, 1920, 1080)]
        );
        assert!(plan(0, 1080, &[]).is_empty());
    }

    #[test]
    fn side_by_side_monitors_are_a_frame_each() {
        let both = [mon(70, 0, 0, 1920, 1080), mon(71, 1920, 0, 2560, 1440)];
        assert_eq!(plan(4480, 1440, &both), both.to_vec());
    }

    #[test]
    fn a_monitor_is_cut_to_the_root_window() {
        let hanging = [mon(70, -100, 0, 500, 500), mon(71, 1800, 900, 400, 400)];
        assert_eq!(
            plan(1920, 1080, &hanging),
            vec![mon(70, 0, 0, 400, 500), mon(71, 1800, 900, 120, 180)]
        );
        // Wholly off the root window: not a display. With nothing left,
        // the whole screen is captured.
        assert_eq!(
            plan(1920, 1080, &[mon(70, 5000, 0, 100, 100)]),
            vec![mon(WHOLE_SCREEN, 0, 0, 1920, 1080)]
        );
    }

    #[test]
    fn mirrored_monitors_are_captured_once() {
        // Two with the same rectangle: the first stays.
        let same = [mon(70, 0, 0, 1920, 1080), mon(71, 0, 0, 1920, 1080)];
        assert_eq!(plan(1920, 1080, &same), vec![same[0]]);
        // A projector showing the top-left of the laptop's panel.
        let inside = [mon(70, 0, 0, 1024, 768), mon(71, 0, 0, 1920, 1080)];
        assert_eq!(plan(1920, 1080, &inside), vec![inside[1]]);
        // Overlapping but neither inside the other: both.
        let overlap = [mon(70, 0, 0, 1000, 1000), mon(71, 500, 0, 1000, 1000)];
        assert_eq!(plan(1500, 1000, &overlap), overlap.to_vec());
    }

    #[test]
    fn no_more_than_the_limit_are_captured() {
        let many: Vec<Monitor> = (0..40)
            .map(|i| mon(100 + i, i as i32 * 10, 0, 10, 10))
            .collect();
        let planned = plan(400, 10, &many);
        assert_eq!(planned.len(), MAX_MONITORS);
        assert_eq!(planned[0].id, 100);
    }

    #[test]
    fn rectangles_at_the_edge_of_the_numbers_do_not_overflow() {
        let far = mon(1, i32::MAX - 10, i32::MAX - 10, u32::MAX, u32::MAX);
        assert_eq!(
            plan(100, 100, &[far]),
            vec![mon(WHOLE_SCREEN, 0, 0, 100, 100)]
        );
        // From as far left and up as a rectangle can start, it still
        // reaches over the root window.
        let before = mon(2, i32::MIN, i32::MIN, u32::MAX, u32::MAX);
        assert_eq!(plan(100, 100, &[before]), vec![mon(2, 0, 0, 100, 100)]);
    }
}
