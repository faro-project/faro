//! The screen-cast portal's names and numbers, and what a `Start` answer
//! says about each stream (`org.freedesktop.portal.ScreenCast`).

/// The portal's bus name on the session bus.
pub const BUS_NAME: &str = "org.freedesktop.portal.Desktop";
/// The portal's object.
pub const OBJECT_PATH: &str = "/org/freedesktop/portal/desktop";
pub const SCREEN_CAST: &str = "org.freedesktop.portal.ScreenCast";
pub const REQUEST: &str = "org.freedesktop.portal.Request";
pub const SESSION: &str = "org.freedesktop.portal.Session";

/// `SelectSources` `types`: whole monitors, never single windows.
pub const SOURCE_MONITOR: u32 = 1;
/// `SelectSources` `cursor_mode`: the pointer isn't drawn into the frames.
pub const CURSOR_HIDDEN: u32 = 1;
/// `SelectSources` `persist_mode`: "until explicitly revoked".
pub const PERSIST_UNTIL_REVOKED: u32 = 2;
/// The interface version that has restore tokens. An older portal shares
/// the screen but asks at every start.
pub const VERSION_WITH_RESTORE: u32 = 4;

/// The most streams one share is read from: as many as the monitors an
/// X11 capture reads ([`crate::x11::monitors::MAX_MONITORS`]).
pub const MAX_STREAMS: usize = 16;

/// How a request ended (`Request::Response`'s first value).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Response {
    /// The request was carried out.
    Success,
    /// The person cancelled: declined the dialog or closed it.
    Cancelled,
    /// It ended some other way (the portal's "2"), or with a number the
    /// documentation doesn't have.
    Other(u32),
}

impl Response {
    pub fn from_code(code: u32) -> Response {
        match code {
            0 => Response::Success,
            1 => Response::Cancelled,
            n => Response::Other(n),
        }
    }
}

/// The token part of a request or session path the agent chooses:
/// `faro_<pid>_<n>`, which holds only what an object path element may.
pub fn handle_token(pid: u32, n: u32) -> String {
    format!("faro_{pid}_{n}")
}

/// A caller's unique bus name as the portal writes it into a path: without
/// the leading colon, dots as underscores (`:1.42` is `1_42`). `None` for
/// a name that isn't a unique name.
fn sender_element(unique_name: &str) -> Option<String> {
    let rest = unique_name.strip_prefix(':')?;
    let ok = !rest.is_empty()
        && rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-');
    // A hyphen can't be in an object path; the bus never puts one in a
    // unique name, and the portal has no rule for it.
    (ok && !rest.contains('-')).then(|| rest.replace('.', "_"))
}

/// The path of the request a call with `token` makes, known before the
/// call so its `Response` can be subscribed to first: a response sent
/// before the subscription would be missed.
pub fn request_path(unique_name: &str, token: &str) -> Option<String> {
    Some(format!(
        "{OBJECT_PATH}/request/{}/{token}",
        sender_element(unique_name)?
    ))
}

/// The path of the session `CreateSession` makes for `token`.
pub fn session_path(unique_name: &str, token: &str) -> Option<String> {
    Some(format!(
        "{OBJECT_PATH}/session/{}/{token}",
        sender_element(unique_name)?
    ))
}

/// One stream of a share: one monitor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stream {
    /// The PipeWire node to read it from.
    pub node: u32,
    /// Where the monitor is in the desktop, in the compositor's units.
    pub position: Option<(i32, i32)>,
    /// Its size there (not the size of the frames, which the stream's
    /// format gives).
    pub size: Option<(i32, i32)>,
    /// `1` for a monitor. A portal that doesn't say is taken at its word
    /// that it gave what was asked for.
    pub source_type: Option<u32>,
}

impl Stream {
    /// Whether this is a whole monitor, which is all the agent asked for.
    pub fn is_monitor(&self) -> bool {
        self.source_type.is_none_or(|t| t == SOURCE_MONITOR)
    }

    /// The display id of this stream's frames, the same at every restore
    /// while the monitor stays where it is: from its position, or from
    /// its place in the answer (`index`) when the portal gives none. That
    /// one holds for one share only: at the next it can be another
    /// monitor's ([`faro_platform::Round::by_order`]). Never 0.
    pub fn display_id(&self, index: usize) -> u32 {
        match self.position {
            Some(position) => position_id(position),
            None => u32::try_from(index)
                .unwrap_or(u32::MAX - 1)
                .saturating_add(1),
        }
    }
}

/// The display id of a monitor at `position` in the desktop's layout.
/// FNV-1a over the two numbers: any position gives an id, and two
/// monitors that land on one are told apart by [`display_ids`]. Never 0.
pub fn position_id((x, y): (i32, i32)) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for byte in x.to_le_bytes().into_iter().chain(y.to_le_bytes()) {
        h = (h ^ u32::from(byte)).wrapping_mul(0x0100_0193);
    }
    h.max(1)
}

/// One part of the desktop's layout: what one monitor shows, or several
/// that mirror each other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// Where it is, as in [`Stream::position`].
    pub position: (i32, i32),
    /// Its size there; `None` where the portal always says where a stream is
    /// (GNOME), and nobody needs it.
    pub size: Option<(i32, i32)>,
    /// Which monitors show it: a number for each one's maker, model and
    /// serial number.
    pub monitors: Vec<u64>,
}

/// What a stream of an open share shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shown {
    /// Where the portal said it is.
    pub position: Option<(i32, i32)>,
    /// What the portal said of its size.
    pub size: Option<(i32, i32)>,
    /// The monitors that were there when the share was opened; `None` when
    /// that isn't known.
    pub monitors: Option<Vec<u64>>,
}

impl Shown {
    /// What each of `streams` shows, by the layout of the same moment.
    pub fn of(streams: &[Stream], outputs: Option<&[Output]>) -> Vec<Shown> {
        let at = |position| outputs?.iter().find(|o| Some(o.position) == position);
        streams
            .iter()
            .map(|s| Shown {
                position: s.position,
                size: s.size,
                monitors: at(s.position).map(|o| o.monitors.clone()),
            })
            .collect()
    }
}

/// How a share compares with the monitors there are now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Compared {
    /// For each stream, whether its monitor is no longer in use. GNOME
    /// leaves such a stream open, with its last picture.
    pub gone: Vec<bool>,
    /// The monitors no stream shows (LINUX.md §6.6), as display ids: the
    /// dialog lets the member choose only some, and a monitor plugged in
    /// later is in no stream.
    pub left_out: Vec<u32>,
}

/// Compare the share's streams with the monitors there are now.
///
/// A monitor is known by what it is, not by where it stands: another one
/// in its place isn't in the share. Two of one maker, model and serial
/// number (some have none) are told apart by where they were. A stream
/// whose monitor was never known is taken for whatever is at its place.
///
/// A portal that gives no positions, as KDE's before Plasma 6, is compared by
/// the sizes ([`left_out_by_size`]). Where those aren't known either the
/// streams can only be counted: more outputs than streams leaves the surplus
/// unshared, without saying which. Then no stream counts as gone.
pub fn compare(outputs: &[Output], shown: &[Shown]) -> Compared {
    let mut distinct: Vec<&Output> = Vec::new();
    for o in outputs {
        if !distinct.iter().any(|d| d.position == o.position) {
            distinct.push(o);
        }
    }
    if shown.iter().any(|s| s.position.is_none()) {
        let left_out = match distinct.iter().map(|o| o.size).collect::<Option<Vec<_>>>() {
            Some(sizes) => left_out_by_size(&distinct, &sizes, shown),
            None => distinct.split_off(shown.len().min(distinct.len())),
        };
        return Compared {
            gone: vec![false; shown.len()],
            left_out: left_out.iter().map(|o| position_id(o.position)).collect(),
        };
    }
    let mut gone = vec![true; shown.len()];
    let mut taken = vec![false; distinct.len()];
    let same_place = |s: &Shown, o: &Output| s.position == Some(o.position);
    let same_monitor = |s: &Shown, o: &Output| match &s.monitors {
        None => same_place(s, o),
        Some(m) => m.iter().any(|m| o.monitors.contains(m)),
    };
    for in_place in [true, false] {
        for (s, gone) in shown.iter().zip(&mut gone).filter(|(_, gone)| **gone) {
            let found = distinct.iter().zip(&taken).position(|(o, taken)| {
                !taken && same_monitor(s, o) && (!in_place || same_place(s, o))
            });
            if let Some(i) = found {
                taken[i] = true;
                *gone = false;
            }
        }
    }
    // One picture is all of a place, also when several streams show it.
    for (s, gone) in shown.iter().zip(&mut gone) {
        *gone &= !distinct
            .iter()
            .any(|o| same_place(s, o) && same_monitor(s, o));
    }
    let left_out = distinct
        .iter()
        .zip(&taken)
        .filter(|(_, taken)| !**taken)
        .map(|(o, _)| position_id(o.position))
        .collect();
    Compared { gone, left_out }
}

/// The outputs that no stream shows, when a stream may come without its place.
///
/// Of KDE's portal (from the source of 5.27.11 and 6.7.5): before Plasma 6 it
/// gives each stream's size only. There, and in Plasma 6 for these two alone,
/// one entry of its dialog is the whole desktop as one stream, and in Plasma 6
/// another is a part of it that the person draws. All call themselves
/// monitors. So a stream with no place shows every output when it is as large
/// as all of them together, else one output of its size, else (a part) none:
/// a monitor of which only a corner is shared is left out.
///
/// Of several outputs of one size it can't tell which is missing, only that
/// one is.
fn left_out_by_size<'a>(
    outputs: &[&'a Output],
    sizes: &[(i32, i32)],
    shown: &[Shown],
) -> Vec<&'a Output> {
    let edge = |of: &dyn Fn(&Output, (i32, i32)) -> i32, far: bool| {
        let edges = outputs.iter().zip(sizes).map(|(o, s)| of(o, *s));
        if far { edges.max() } else { edges.min() }.unwrap_or(0)
    };
    let whole = (
        edge(&|o, s| o.position.0.saturating_add(s.0), true)
            .saturating_sub(edge(&|o, _| o.position.0, false)),
        edge(&|o, s| o.position.1.saturating_add(s.1), true)
            .saturating_sub(edge(&|o, _| o.position.1, false)),
    );
    let mut taken: Vec<bool> = outputs
        .iter()
        .map(|o| shown.iter().any(|s| s.position == Some(o.position)))
        .collect();
    for s in shown.iter().filter(|s| s.position.is_none()) {
        if s.size == Some(whole) {
            return Vec::new();
        }
        let free = (0..taken.len()).find(|i| !taken[*i] && s.size.is_none_or(|w| w == sizes[*i]));
        if let Some(i) = free {
            taken[i] = true;
        }
    }
    let left = outputs.iter().zip(&taken).filter(|(_, taken)| !**taken);
    left.map(|(o, _)| *o).collect()
}

/// The streams of an answer the agent reads: the monitors, at most
/// [`MAX_STREAMS`], each node once.
pub fn usable(streams: &[Stream]) -> Vec<Stream> {
    let mut out: Vec<Stream> = Vec::new();
    for s in streams {
        if s.is_monitor() && !out.iter().any(|o| o.node == s.node) && out.len() < MAX_STREAMS {
            out.push(*s);
        }
    }
    out
}

/// Distinct display ids for `streams`, in order: two monitors at the same
/// position (mirrored) still get an id each.
pub fn display_ids(streams: &[Stream]) -> Vec<u32> {
    let mut ids: Vec<u32> = Vec::with_capacity(streams.len());
    for (i, s) in streams.iter().enumerate() {
        let mut id = s.display_id(i);
        while ids.contains(&id) {
            id = id.wrapping_add(1).max(1);
        }
        ids.push(id);
    }
    ids
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output(position: (i32, i32), monitor: u64) -> Output {
        Output {
            position,
            size: None,
            monitors: vec![monitor],
        }
    }

    #[test]
    fn without_places_the_sizes_say_what_is_left_out() {
        let screen = |x, w, h| Output {
            size: Some((w, h)),
            ..output((x, 0), x as u64)
        };
        let of = |sizes: &[(i32, i32)]| -> Vec<Stream> {
            let sized = |(i, s): (usize, &(i32, i32))| Stream {
                size: Some(*s),
                ..stream(i as u32, None)
            };
            sizes.iter().enumerate().map(sized).collect()
        };
        let outputs = [
            screen(0, 1600, 900),
            screen(1600, 1280, 1024),
            screen(2880, 1280, 1024),
        ];
        let left = |streams: &[Stream]| {
            let c = compare(&outputs, &Shown::of(streams, Some(&outputs)));
            assert!(!c.gone.contains(&true));
            c.left_out
        };
        let id = |i: usize| position_id(outputs[i].position);
        let (a, b) = ((1600, 900), (1280, 1024));
        assert_eq!(left(&of(&[a, b, b])), Vec::<u32>::new());
        // The one that is missing, not the last.
        assert_eq!(left(&of(&[b, b])), [id(0)]);
        // One of two alike.
        assert_eq!(left(&of(&[a, b])), [id(2)]);
        // The whole desktop as one stream.
        assert_eq!(left(&of(&[(4160, 1024)])), Vec::<u32>::new());
        // A corner of it, as many as there are screens.
        assert_eq!(left(&of(&[a, b, (300, 200)])), [id(2)]);
        // Plasma 6: places for the monitors, none for a part.
        let mut mixed = of(&[b, (300, 200)]);
        mixed[0].position = Some((2880, 0));
        assert_eq!(left(&mixed), [id(0), id(1)]);
        // A stream that says nothing of itself counts for one.
        let mut unsaid = of(&[a, b, b]);
        unsaid[2].size = None;
        assert_eq!(left(&unsaid), Vec::<u32>::new());
        // One screen, and no screens.
        let one = &outputs[..1];
        assert_eq!(
            compare(one, &Shown::of(&of(&[a]), None)).left_out,
            Vec::<u32>::new()
        );
        assert_eq!(
            compare(&[], &Shown::of(&of(&[a]), None)).left_out,
            Vec::<u32>::new()
        );
    }

    #[test]
    fn a_monitor_no_stream_shows_is_left_out() {
        let both = [output((0, 0), 7), output((1920, 0), 8)];
        let left = stream(1, Some((0, 0)));
        let right = stream(2, Some((1920, 0)));
        let now = |outputs: &[Output], streams: &[Stream]| {
            compare(outputs, &Shown::of(streams, Some(&both)))
        };
        let all = now(&both, &[left, right]);
        assert_eq!((all.gone, all.left_out), (vec![false; 2], vec![]));
        // Only the left one was chosen in the dialog: the right one's id
        // is the one its stream would have had.
        assert_eq!(now(&both, &[left]).left_out, vec![right.display_id(0)]);
        // Mirrored monitors are one output, and one stream is all of it.
        let mirrored = Output {
            position: (0, 0),
            size: None,
            monitors: vec![7, 8],
        };
        let one = now(std::slice::from_ref(&mirrored), &[left]);
        assert_eq!((one.gone, one.left_out), (vec![false], vec![]));
        // No positions from the portal: only the count can be compared.
        let unplaced = [stream(1, None), stream(2, None)];
        assert!(now(&both, &unplaced).left_out.is_empty());
        assert_eq!(now(&both, &unplaced[..1]).left_out.len(), 1);
        // The compositor lists none.
        assert!(now(&[], &unplaced).left_out.is_empty());
    }

    #[test]
    fn a_monitor_is_known_by_what_it_is() {
        let left = stream(1, Some((0, 0)));
        let right = stream(2, Some((1920, 0)));
        let both = [output((0, 0), 7), output((1920, 0), 8)];
        let shown = Shown::of(&[left, right], Some(&both));
        // The right one is unplugged, and comes back.
        assert_eq!(compare(&both[..1], &shown).gone, vec![false, true]);
        assert_eq!(compare(&both, &shown).gone, vec![false, false]);
        // The left one is, and the right one moves to its place.
        let moved = compare(&[output((0, 0), 8)], &shown);
        assert_eq!((moved.gone, moved.left_out), (vec![true, false], vec![]));
        // Another one in the right one's place is not in the share.
        let swapped = compare(&[both[0].clone(), output((1920, 0), 9)], &shown);
        assert_eq!(swapped.gone, vec![false, true]);
        assert_eq!(swapped.left_out, vec![right.display_id(0)]);
        // The two trade places: nobody is missing.
        let traded = compare(&[output((0, 0), 8), output((1280, 0), 7)], &shown);
        assert_eq!((traded.gone, traded.left_out), (vec![false; 2], vec![]));
        // Two that can't be told apart are, by where they were.
        let twins = [output((0, 0), 7), output((1920, 0), 7)];
        let shown = Shown::of(&[left, right], Some(&twins));
        assert_eq!(compare(&twins[1..], &shown).gone, vec![true, false]);
        // The layout wasn't known when the share was made: by place alone.
        let shown = Shown::of(&[left, right], None);
        let now = compare(&[output((0, 0), 9)], &shown);
        assert_eq!((now.gone, now.left_out), (vec![false, true], vec![]));
    }

    fn stream(node: u32, position: Option<(i32, i32)>) -> Stream {
        Stream {
            node,
            position,
            size: Some((1920, 1080)),
            source_type: Some(SOURCE_MONITOR),
        }
    }

    #[test]
    fn paths_are_the_portal_s() {
        assert_eq!(
            request_path(":1.42", "faro_7_1").as_deref(),
            Some("/org/freedesktop/portal/desktop/request/1_42/faro_7_1")
        );
        assert_eq!(
            session_path(":1.42", &handle_token(7, 2)).as_deref(),
            Some("/org/freedesktop/portal/desktop/session/1_42/faro_7_2")
        );
        for bad in ["", ":", "1.42", "org.example.Name", ":1/2", ":1-2"] {
            assert_eq!(request_path(bad, "t"), None, "{bad:?}");
        }
    }

    #[test]
    fn response_codes() {
        assert_eq!(Response::from_code(0), Response::Success);
        assert_eq!(Response::from_code(1), Response::Cancelled);
        assert_eq!(Response::from_code(2), Response::Other(2));
        assert_eq!(Response::from_code(9), Response::Other(9));
    }

    #[test]
    fn a_monitor_keeps_its_id_while_it_stays_put() {
        let left = stream(40, Some((0, 0)));
        let right = stream(41, Some((1920, 0)));
        // Another share, other nodes, the other order.
        let again = [stream(77, Some((1920, 0))), stream(78, Some((0, 0)))];
        assert_eq!(right.display_id(1), again[0].display_id(0));
        assert_eq!(left.display_id(0), again[1].display_id(1));
        assert_ne!(left.display_id(0), right.display_id(1));
        // Above, left of, and far from the first monitor.
        let ids: Vec<u32> = [
            (0, 0),
            (0, -1080),
            (-1920, 0),
            (0, 1080),
            (3840, 2160),
            (1, 0),
            (0, 1),
        ]
        .into_iter()
        .map(|p| stream(1, Some(p)).display_id(0))
        .collect();
        for (i, a) in ids.iter().enumerate() {
            assert_ne!(*a, 0);
            for b in &ids[i + 1..] {
                assert_ne!(a, b, "{ids:?}");
            }
        }
    }

    #[test]
    fn without_positions_the_order_is_the_id() {
        assert_eq!(stream(40, None).display_id(0), 1);
        assert_eq!(stream(41, None).display_id(1), 2);
        assert_eq!(
            display_ids(&[stream(40, None), stream(41, None)]),
            vec![1, 2]
        );
    }

    #[test]
    fn mirrored_monitors_still_get_an_id_each() {
        let ids = display_ids(&[stream(40, Some((0, 0))), stream(41, Some((0, 0)))]);
        assert_ne!(ids[0], ids[1]);
        assert_eq!(ids[0], stream(40, Some((0, 0))).display_id(0));
    }

    #[test]
    fn only_monitors_are_read_each_once_up_to_the_limit() {
        let window = Stream {
            source_type: Some(2),
            ..stream(50, Some((0, 0)))
        };
        let unsaid = Stream {
            source_type: None,
            ..stream(51, Some((10, 0)))
        };
        let got = usable(&[stream(40, None), window, stream(40, None), unsaid]);
        assert_eq!(got.iter().map(|s| s.node).collect::<Vec<_>>(), vec![40, 51]);
        let many: Vec<Stream> = (0..40).map(|n| stream(n, None)).collect();
        assert_eq!(usable(&many).len(), MAX_STREAMS);
    }
}
