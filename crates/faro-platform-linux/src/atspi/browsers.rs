//! Which programs are browsers whose address is read, and how each one
//! shows it on the accessibility bus.
//!
//! A browser is known by the file name of its program, as in a Snap's and a
//! Flatpak's folder too (`/snap/firefox/…/firefox`, `/app/extra/chrome`),
//! and else by the word its window goes by. The word alone can only add a
//! browser: what is read is then that same program's.
//!
//! Tor Browser is not here, and [`Browser::of`] is not asked about it: it
//! has a finding of its own ([`crate::front::TOR_BROWSER`]).

/// The engine, which decides what the window looks like on the bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Engine {
    /// Chrome, Chromium and what is made of it. It builds its tree only when
    /// an assistive program asks for more than names and roles
    /// ([`super`], "Chromium").
    Chromium,
    /// The Firefox family.
    Firefox,
    /// GNOME's Web (Epiphany): the page is another process's.
    WebKitGtk,
}

/// A browser whose address is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Browser {
    pub engine: Engine,
    /// What it is called where no desktop file says so. Also what one
    /// browser is told from another by, in what is reported once for each.
    pub name: &'static str,
}

struct Known {
    engine: Engine,
    name: &'static str,
    /// The file names of its program.
    programs: &'static [&'static str],
    /// The words its windows go by: app ids and classes, in small letters.
    words: &'static [&'static str],
}

/// What was run is said in LINUX.md §19. Every other name here is the one the
/// project or its packages are known to use, **not confirmed** on a computer:
/// `brave`, `msedge`, `vivaldi-bin`, `opera`, `firefox-bin`, `firefox-esr`,
/// `librewolf`, `waterfox`, `zen`, `floorp` and their words. A name that is
/// wrong costs that browser its address, and nothing says so but the lack of
/// one: it isn't recognised as a browser at all.
const KNOWN: &[Known] = &[
    // Google Chrome and Chromium both run a program called `chrome`.
    Known {
        engine: Engine::Chromium,
        name: "Google Chrome",
        programs: &["chrome"],
        words: &[
            "google-chrome",
            "google-chrome-beta",
            "google-chrome-unstable",
            "com.google.chrome",
        ],
    },
    Known {
        engine: Engine::Chromium,
        name: "Chromium",
        programs: &["chromium", "chromium-browser"],
        words: &[
            "chromium",
            "chromium-browser",
            "chromium_chromium",
            "org.chromium.chromium",
        ],
    },
    Known {
        engine: Engine::Chromium,
        name: "Brave",
        programs: &["brave", "brave-browser"],
        words: &["brave-browser", "com.brave.browser"],
    },
    Known {
        engine: Engine::Chromium,
        name: "Microsoft Edge",
        programs: &["msedge"],
        words: &[
            "microsoft-edge",
            "microsoft-edge-beta",
            "microsoft-edge-dev",
            "com.microsoft.edge",
        ],
    },
    Known {
        engine: Engine::Chromium,
        name: "Vivaldi",
        programs: &["vivaldi-bin", "vivaldi"],
        words: &["vivaldi-stable", "vivaldi-snapshot", "com.vivaldi.vivaldi"],
    },
    Known {
        engine: Engine::Chromium,
        name: "Opera",
        programs: &["opera"],
        words: &["opera", "com.opera.opera"],
    },
    Known {
        engine: Engine::Firefox,
        name: "Firefox",
        programs: &["firefox", "firefox-bin", "firefox-esr"],
        words: &[
            "firefox",
            "firefox-esr",
            "firefox_firefox",
            "org.mozilla.firefox",
        ],
    },
    Known {
        engine: Engine::Firefox,
        name: "LibreWolf",
        programs: &["librewolf"],
        words: &["librewolf", "io.gitlab.librewolf-community"],
    },
    Known {
        engine: Engine::Firefox,
        name: "Waterfox",
        programs: &["waterfox", "waterfox-bin"],
        words: &["waterfox", "net.waterfox.waterfox"],
    },
    Known {
        engine: Engine::Firefox,
        name: "Zen",
        programs: &["zen", "zen-bin"],
        words: &["zen", "app.zen_browser.zen"],
    },
    Known {
        engine: Engine::Firefox,
        name: "Floorp",
        programs: &["floorp", "floorp-bin"],
        words: &["floorp", "one.ablaze.floorp"],
    },
    Known {
        engine: Engine::WebKitGtk,
        name: "Web (Epiphany)",
        // On Ubuntu /usr/bin/epiphany is a link to the second.
        programs: &["epiphany", "epiphany-browser"],
        words: &["epiphany", "org.gnome.epiphany"],
    },
];

impl Browser {
    /// The browser that runs the program called `program` (`None` when it
    /// couldn't be read) in a window that goes by one of `words`.
    pub fn of(program: Option<&str>, words: &[&str]) -> Option<Browser> {
        let find = |is: &dyn Fn(&Known) -> bool| {
            KNOWN.iter().find(|k| is(k)).map(|k| Browser {
                engine: k.engine,
                name: k.name,
            })
        };
        let by_word = || {
            words
                .iter()
                .map(|w| w.trim().to_ascii_lowercase())
                .filter(|w| !w.is_empty())
                .find_map(|w| find(&|k| k.words.contains(&w.as_str())))
        };
        let by_program = program.and_then(|p| {
            let p = p.to_ascii_lowercase();
            find(&|k| k.programs.contains(&p.as_str()))
        });
        // The word tells Chromium from Chrome, whose programs have one name.
        match by_program {
            Some(b) => by_word().filter(|w| w.engine == b.engine).or(Some(b)),
            None => by_word(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(program: &str, words: &[&str]) -> Option<&'static str> {
        let program = (!program.is_empty()).then_some(program);
        Browser::of(program, words).map(|b| b.name)
    }

    #[test]
    fn browsers_are_known_by_their_program() {
        for (program, want) in [
            ("chrome", Some("Google Chrome")),
            ("chromium", Some("Chromium")),
            ("brave", Some("Brave")),
            ("msedge", Some("Microsoft Edge")),
            ("vivaldi-bin", Some("Vivaldi")),
            ("opera", Some("Opera")),
            ("firefox", Some("Firefox")),
            ("firefox-bin", Some("Firefox")),
            ("firefox-esr", Some("Firefox")),
            ("librewolf", Some("LibreWolf")),
            ("waterfox", Some("Waterfox")),
            ("zen", Some("Zen")),
            ("floorp", Some("Floorp")),
            ("epiphany", Some("Web (Epiphany)")),
            ("epiphany-browser", Some("Web (Epiphany)")),
            ("FireFox", Some("Firefox")),
            ("chrome_crashpad_handler", None),
            ("code", None),
            ("", None),
        ] {
            assert_eq!(name(program, &[]), want, "{program}");
        }
    }

    #[test]
    fn the_word_names_one_whose_program_says_nothing() {
        // A process that can't be read, and a program of another name.
        assert_eq!(name("", &["", "org.mozilla.firefox"]), Some("Firefox"));
        assert_eq!(name("x", &["Google-chrome"]), Some("Google Chrome"));
        assert_eq!(name("x", &["gedit"]), None);
        // Chromium's program is called like Chrome's.
        assert_eq!(name("chrome", &["chromium_chromium"]), Some("Chromium"));
        // A word can't make another engine of it.
        assert_eq!(name("firefox", &["google-chrome"]), Some("Firefox"));
        // A web app's window has a word of its own.
        assert_eq!(name("chrome", &["crx_abcdef"]), Some("Google Chrome"));
    }

    #[test]
    fn every_name_stands_once() {
        let all = |of: fn(&Known) -> &'static [&'static str]| {
            let names: Vec<_> = KNOWN.iter().flat_map(|k| of(k).iter()).collect();
            for n in &names {
                assert_eq!(**n, n.to_ascii_lowercase(), "{n}");
                assert_eq!(names.iter().filter(|m| m == &n).count(), 1, "{n}");
            }
        };
        all(|k| k.programs);
        all(|k| k.words);
    }
}
