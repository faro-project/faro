//! Which of the compositor's screens are dark.

use std::collections::BTreeMap;

/// Says which screen, as its owner calls it and by its place.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Screen {
    /// Its connector, `eDP-1`; from version 4 of `wl_output`.
    pub name: Option<String>,
    /// Its place in the desktop's layout.
    pub position: Option<(i32, i32)>,
}

impl Screen {
    /// Whether this is the screen called `name` at `position`. The name
    /// decides where it is known.
    pub fn is(&self, name: &str, position: (i32, i32)) -> bool {
        match &self.name {
            Some(n) => n == name,
            None => self.position == Some(position),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct Display {
    screen: Screen,
    supported: bool,
    off: bool,
    /// `supported` and `off`, as of the last complete statement.
    dark: bool,
}

/// The screens there are, by the number the compositor gives each.
#[derive(Debug, Clone, Default)]
pub struct Displays(BTreeMap<u32, Display>);

impl Displays {
    pub fn added(&mut self, id: u32) {
        self.0.entry(id).or_default();
    }

    pub fn removed(&mut self, id: u32) {
        self.0.remove(&id);
    }

    fn change(&mut self, id: u32, f: impl FnOnce(&mut Display)) {
        if let Some(d) = self.0.get_mut(&id) {
            f(d);
        }
    }

    pub fn named(&mut self, id: u32, name: String) {
        self.change(id, |d| d.screen.name = Some(name));
    }

    pub fn placed(&mut self, id: u32, position: (i32, i32)) {
        self.change(id, |d| d.screen.position = Some(position));
    }

    /// Whether it can be switched off at all.
    pub fn supported(&mut self, id: u32, supported: bool) {
        self.change(id, |d| d.supported = supported);
    }

    /// The mode it is in: 0 is on, 1 standby, 2 suspend, 3 off. A number
    /// that isn't one of these counts as on.
    pub fn mode(&mut self, id: u32, mode: u32) {
        self.change(id, |d| d.off = (1..=3).contains(&mode));
    }

    /// Everything that changed has been said.
    pub fn done(&mut self, id: u32) {
        self.change(id, |d| d.dark = d.supported && d.off);
    }

    /// The screens that are off.
    pub fn dark(&self) -> Vec<Screen> {
        self.0
            .values()
            .filter(|d| d.dark)
            .map(|d| d.screen.clone())
            .collect()
    }

    /// Whether this one is off.
    pub fn is_dark(&self, id: u32) -> bool {
        self.0.get(&id).is_some_and(|d| d.dark)
    }

    /// Nobody can see the desktop: every screen is off, or there is none (all
    /// are unplugged, or a monitor that was switched off has left its
    /// connector). A screen that can't be switched off is on: someone may be
    /// looking at it.
    pub fn all_dark(&self) -> bool {
        self.0.values().all(|d| d.dark)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dark_is_when_every_screen_is_off() {
        let mut d = Displays::default();
        assert!(d.all_dark(), "no screens");
        for (id, name) in [(7, "eDP-1"), (9, "HDMI-A-1")] {
            d.added(id);
            d.named(id, name.into());
            d.supported(id, true);
            d.mode(id, 0);
            d.done(id);
        }
        assert!(!d.all_dark());
        d.mode(9, 3);
        assert!(d.dark().is_empty(), "not said completely");
        d.done(9);
        assert!(!d.all_dark());
        assert_eq!(d.dark().len(), 1);
        assert!(d.dark()[0].is("HDMI-A-1", (0, 0)));
        d.mode(7, 1);
        d.done(7);
        assert!(d.all_dark());
        // A new one, of which nothing is known yet.
        d.added(11);
        assert!(!d.all_dark());
        d.removed(11);
        assert!(d.all_dark());
        assert_eq!(d.dark().len(), 2);
        d.mode(7, 77);
        d.done(7);
        assert!(!d.all_dark());
    }

    #[test]
    fn a_screen_that_cannot_be_off_is_on() {
        let mut d = Displays::default();
        d.added(1);
        d.supported(1, true);
        d.mode(1, 3);
        d.done(1);
        d.added(2);
        d.supported(2, false);
        d.mode(2, 3);
        d.done(2);
        assert!(!d.all_dark());
        assert_eq!(d.dark().len(), 1);
    }

    #[test]
    fn a_name_outweighs_a_place() {
        let mut s = Screen {
            name: None,
            position: Some((1280, 0)),
        };
        assert!(s.is("anything", (1280, 0)));
        assert!(!s.is("anything", (0, 0)));
        s.name = Some("DP-2".into());
        assert!(s.is("DP-2", (0, 0)));
        assert!(!s.is("DP-1", (1280, 0)));
        assert!(!Screen::default().is("", (0, 0)));
    }
}
