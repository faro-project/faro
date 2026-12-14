//! The pictures a member can choose for their block screen
//! (docs/BLOCKING.md §9.1, assets/art/README.md), and which one a day shows.
//!
//! The twenty-four engravings of `assets/art/engravings` are compiled in, with
//! their manifest, so a device shows them without a file to install or
//! anything to fetch. Nothing here is shown unless the member chose an art
//! set in their own, member-signed `BlockScreen`.

use faro_proto::screen::ArtSet;
use serde::Deserialize;
use std::sync::OnceLock;

const MANIFEST: &str = include_str!("../../../assets/art/engravings/manifest.json");

/// Every picture is this many pixels wide.
pub const WIDTH: u32 = 720;
/// Every picture is this many pixels high.
pub const HEIGHT: u32 = 960;

/// One picture, with what a caption and a screen reader say about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Work {
    /// A stable name: `durer-prodigal-son`.
    pub id: String,
    pub title: String,
    pub artist: String,
    /// As a label prints it: `1513`, `about 1496`.
    pub date: String,
    /// Whether it depicts Christ, God the Father or the Holy Spirit, however
    /// small (read strictly: assets/art/README.md).
    pub depicts_christ: bool,
    /// What is in the picture, for someone who can't see it.
    pub alt: String,
    /// The picture: an opaque JPEG, [`WIDTH`] × [`HEIGHT`], amber on graphite.
    pub jpeg: &'static [u8],
}

impl Work {
    /// The caption under the picture, in the manner of a museum label:
    /// `Knight, Death, and the Devil · Albrecht Dürer, 1513`.
    pub fn caption(&self) -> String {
        format!("{} · {}, {}", self.title, self.artist, self.date)
    }
}

#[derive(Deserialize)]
struct Manifest {
    width: u32,
    height: u32,
    works: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    id: String,
    file: String,
    title: String,
    artist: String,
    date: String,
    depicts_christ: bool,
    alt: String,
}

fn jpeg(file: &str) -> Option<&'static [u8]> {
    match file {
        "durer-prodigal-son.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/durer-prodigal-son.jpg"
        )),
        "rembrandt-return-of-the-prodigal-son.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/rembrandt-return-of-the-prodigal-son.jpg"
        )),
        "durer-knight-death-and-the-devil.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/durer-knight-death-and-the-devil.jpg"
        )),
        "rembrandt-david-in-prayer.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/rembrandt-david-in-prayer.jpg"
        )),
        "rembrandt-saint-jerome-reading.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/rembrandt-saint-jerome-reading.jpg"
        )),
        "rembrandt-peter-and-john-at-the-gate.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/rembrandt-peter-and-john-at-the-gate.jpg"
        )),
        "durer-saint-jerome-in-his-study.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/durer-saint-jerome-in-his-study.jpg"
        )),
        "rembrandt-christ-at-emmaus.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/rembrandt-christ-at-emmaus.jpg"
        )),
        "rembrandt-hundred-guilder-print.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/rembrandt-hundred-guilder-print.jpg"
        )),
        "rembrandt-three-crosses.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/rembrandt-three-crosses.jpg"
        )),
        "durer-nativity.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/durer-nativity.jpg"
        )),
        "rembrandt-angel-appearing-to-the-shepherds.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/rembrandt-angel-appearing-to-the-shepherds.jpg"
        )),
        "rembrandt-blindness-of-tobit.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/rembrandt-blindness-of-tobit.jpg"
        )),
        "rembrandt-joseph-telling-his-dreams.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/rembrandt-joseph-telling-his-dreams.jpg"
        )),
        "rembrandt-abraham-and-isaac.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/rembrandt-abraham-and-isaac.jpg"
        )),
        "rembrandt-triumph-of-mordecai.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/rembrandt-triumph-of-mordecai.jpg"
        )),
        "durer-saint-paul.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/durer-saint-paul.jpg"
        )),
        "durer-saint-anthony-reading.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/durer-saint-anthony-reading.jpg"
        )),
        "rembrandt-christ-preaching.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/rembrandt-christ-preaching.jpg"
        )),
        "rembrandt-raising-of-lazarus.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/rembrandt-raising-of-lazarus.jpg"
        )),
        "rembrandt-agony-in-the-garden.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/rembrandt-agony-in-the-garden.jpg"
        )),
        "rembrandt-christ-and-the-woman-of-samaria.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/rembrandt-christ-and-the-woman-of-samaria.jpg"
        )),
        "durer-resurrection.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/durer-resurrection.jpg"
        )),
        "rembrandt-abrahams-sacrifice.jpg" => Some(include_bytes!(
            "../../../assets/art/engravings/rembrandt-abrahams-sacrifice.jpg"
        )),
        _ => None,
    }
}

/// Every picture, in manifest order.
pub fn works() -> &'static [Work] {
    static WORKS: OnceLock<Vec<Work>> = OnceLock::new();
    WORKS.get_or_init(|| {
        // The manifest is compiled in and the tests read all of it, so a
        // build that passes them never takes these fallbacks.
        let Ok(manifest) = serde_json::from_str::<Manifest>(MANIFEST) else {
            return Vec::new();
        };
        if (manifest.width, manifest.height) != (WIDTH, HEIGHT) {
            return Vec::new();
        }
        manifest
            .works
            .into_iter()
            .filter_map(|e| {
                Some(Work {
                    jpeg: jpeg(&e.file)?,
                    id: e.id,
                    title: e.title,
                    artist: e.artist,
                    date: e.date,
                    depicts_christ: e.depicts_christ,
                    alt: e.alt,
                })
            })
            .collect()
    })
}

/// The pictures of `set`, in manifest order. [`ArtSet::None`] has none.
pub fn set(set: ArtSet) -> Vec<&'static Work> {
    works()
        .iter()
        .filter(|w| match set {
            ArtSet::None => false,
            ArtSet::Engravings => true,
            ArtSet::EngravingsNoChrist => !w.depicts_christ,
        })
        .collect()
}

/// The day number of a time: whole days since 1 January 1970, UTC. A time
/// before then is day 0.
pub fn day_of(unix_ms: i64) -> u64 {
    u64::try_from(unix_ms.div_euclid(86_400_000)).unwrap_or(0)
}

/// The picture `set` shows on `day` ([`day_of`]): the day number modulo the
/// number of pictures in the set, in manifest order. The same on every
/// device, with nothing to keep or agree on.
pub fn work_for_day(art: ArtSet, day: u64) -> Option<&'static Work> {
    let works = set(art);
    let n = u64::try_from(works.len()).ok().filter(|n| *n > 0)?;
    works.get(usize::try_from(day % n).ok()?).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The width and height in a JPEG's frame header.
    fn jpeg_size(b: &[u8]) -> Option<(u32, u32)> {
        if b.get(..2)? != [0xFF, 0xD8] {
            return None;
        }
        let mut i = 2;
        loop {
            if *b.get(i)? != 0xFF {
                return None;
            }
            let marker = *b.get(i + 1)?;
            let len = usize::from(u16::from_be_bytes([*b.get(i + 2)?, *b.get(i + 3)?]));
            // Start of frame, except the tables that share the range.
            if (0xC0..=0xCF).contains(&marker) && ![0xC4, 0xC8, 0xCC].contains(&marker) {
                let h = u16::from_be_bytes([*b.get(i + 5)?, *b.get(i + 6)?]);
                let w = u16::from_be_bytes([*b.get(i + 7)?, *b.get(i + 8)?]);
                return Some((u32::from(w), u32::from(h)));
            }
            i += 2 + len;
        }
    }

    #[test]
    fn every_work_in_the_manifest_is_compiled_in() {
        let manifest: Manifest = serde_json::from_str(MANIFEST).unwrap();
        assert_eq!((manifest.width, manifest.height), (WIDTH, HEIGHT));
        assert_eq!(works().len(), manifest.works.len());
        assert_eq!(works().len(), 24);
        let mut ids: Vec<&str> = works().iter().map(|w| w.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), 24, "ids are unique");
        for (w, e) in works().iter().zip(&manifest.works) {
            assert_eq!(e.file, format!("{}.jpg", w.id));
            assert_eq!(jpeg_size(w.jpeg), Some((WIDTH, HEIGHT)), "{}", w.id);
            for text in [&w.title, &w.artist, &w.date, &w.alt] {
                assert!(faro_proto::screen::is_plain_line(text) && !text.is_empty());
            }
            assert!(w.alt.ends_with('.'), "{}: alt text is a sentence", w.id);
        }
    }

    #[test]
    fn the_smaller_set_has_no_work_that_depicts_christ() {
        assert!(set(ArtSet::None).is_empty());
        assert_eq!(set(ArtSet::Engravings).len(), 24);
        let small = set(ArtSet::EngravingsNoChrist);
        assert_eq!(small.len(), 12);
        assert!(small.iter().all(|w| !w.depicts_christ));
        // By name, so that marking one by mistake fails here: these are the
        // ones found to depict Christ, a crucifix, the dove or the angel of
        // the LORD.
        for id in [
            "durer-saint-jerome-in-his-study",
            "rembrandt-christ-at-emmaus",
            "rembrandt-hundred-guilder-print",
            "rembrandt-three-crosses",
            "durer-nativity",
            "rembrandt-angel-appearing-to-the-shepherds",
            "rembrandt-christ-preaching",
            "rembrandt-raising-of-lazarus",
            "rembrandt-agony-in-the-garden",
            "rembrandt-christ-and-the-woman-of-samaria",
            "durer-resurrection",
            "rembrandt-abrahams-sacrifice",
        ] {
            assert!(small.iter().all(|w| w.id != id), "{id}");
            assert!(works().iter().any(|w| w.id == id && w.depicts_christ));
        }
    }

    #[test]
    fn a_day_shows_one_picture_and_the_days_go_round() {
        assert_eq!(day_of(0), 0);
        assert_eq!(day_of(86_399_999), 0);
        assert_eq!(day_of(86_400_000), 1);
        assert_eq!(day_of(-1), 0);
        assert_eq!(work_for_day(ArtSet::None, 3), None);
        for art in [ArtSet::Engravings, ArtSet::EngravingsNoChrist] {
            let works = set(art);
            let n = works.len() as u64;
            for day in 0..n * 2 {
                assert_eq!(
                    work_for_day(art, day).unwrap().id,
                    works[(day % n) as usize].id
                );
            }
        }
        assert!(
            !work_for_day(ArtSet::EngravingsNoChrist, 20_800)
                .unwrap()
                .depicts_christ
        );
    }

    #[test]
    fn a_caption_reads_like_a_label() {
        let w = works()
            .iter()
            .find(|w| w.id == "durer-knight-death-and-the-devil")
            .unwrap();
        assert_eq!(
            w.caption(),
            "Knight, Death, and the Devil · Albrecht Dürer, 1513"
        );
    }
}
