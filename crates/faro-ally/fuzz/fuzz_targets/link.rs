#![no_main]
//! Every link the app accepts, from a window's pasted text or a system's
//! hand-over: the parser must never panic, and what it accepts must be what
//! the strict shapes allow (crates/faro-ally/src/link.rs).

use faro_ally::link::{self, Link};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    for dev in [false, true] {
        if let Ok(parsed) = link::parse(s, dev) {
            // Whatever is accepted names an instance the app would use.
            let instance = parsed.instance();
            assert!(instance.path().ends_with('/'));
            assert!(instance.username().is_empty() && instance.password().is_none());
            assert!(instance.fragment().is_none() && instance.query().is_none());
            assert!(dev || instance.scheme() == "https");
            match parsed {
                Link::SignIn { token, .. } | Link::Invite { token, .. } => {
                    assert!(link::is_token_shaped(&token));
                }
                Link::Open { member, nonce, .. } => {
                    assert!(link::is_member_id(&member));
                    assert!(nonce.as_deref().is_none_or(link::is_nonce));
                }
            }
        }
        // What may leave the app is only what the pages' own links look like.
        let _ = link::external_url(s);
    }
});
