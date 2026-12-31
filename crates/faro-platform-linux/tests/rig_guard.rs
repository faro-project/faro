//! The guard that keeps tests away from this computer's own DNS
//! (`common/guard.rs`): what it takes for the rigs' sandbox. `rigs/test.sh`
//! asks the last test here in each place that only looks like it.
#![cfg(target_os = "linux")]

#[path = "common/guard.rs"]
mod guard;

use guard::Place;

fn sandbox() -> Place {
    let pair = |a: &str, b: &str| (Some(a.to_owned()), Some(b.to_owned()));
    Place {
        sandbox: Some("1".into()),
        net: pair("net:[1]", "net:[2]"),
        mounts: pair("mnt:[1]", "mnt:[2]"),
        resolv: pair("65024:7", "60:9"),
        mountinfo: "\
30 1 254:0 / / rw,relatime - ext4 /dev/vda rw
31 30 0:20 / /proc rw - proc proc rw
40 30 0:60 / /etc rw,relatime shared:5 master:2 - overlay overlay rw,lowerdir=/etc
41 30 0:61 / /etcetera rw - ext4 /dev/vdb rw
"
        .into(),
    }
}

fn refused(change: impl FnOnce(&mut Place)) -> String {
    let mut place = sandbox();
    change(&mut place);
    place.check().unwrap_err()
}

#[test]
fn only_the_sandbox_passes() {
    assert_eq!(sandbox().check(), Ok(()));
    assert_eq!(refused(|p| p.sandbox = None), "FARO_RIG_SANDBOX isn't set");
    assert!(refused(|p| p.sandbox = Some(String::new())).contains("isn't set"));
    // A bare new network, a chroot, `--here`.
    assert_eq!(
        refused(|p| p.net.1 = p.net.0.clone()),
        "the network is the computer's own"
    );
    assert_eq!(
        refused(|p| p.mounts.1 = p.mounts.0.clone()),
        "the set of mounts is the computer's own"
    );
    assert_eq!(
        refused(|p| p.resolv.1 = p.resolv.0.clone()),
        "/etc/resolv.conf is the computer's own"
    );
    for plain in ["", "40 30 0:60 / /etc rw - ext4 /dev/vda rw\n"] {
        assert_eq!(refused(|p| p.mountinfo = plain.into()), "/etc isn't a copy");
    }
    // A mount over the copy hides it.
    assert_eq!(
        refused(|p| p.mountinfo += "42 40 0:60 / /etc rw - ext4 /dev/vda rw\n"),
        "/etc isn't a copy"
    );
}

/// What isn't known is never taken for "another one".
#[test]
fn a_value_that_is_missing_is_a_no() {
    for empty in [None, Some(String::new())] {
        for (change, what) in [
            (
                (|p: &mut Place, v| p.net.0 = v) as fn(&mut Place, Option<String>),
                "nothing says what the network is outside",
            ),
            (|p, v| p.net.1 = v, "the network can't be read here"),
            (
                |p, v| p.mounts.0 = v,
                "nothing says what the set of mounts is outside",
            ),
            (
                |p, v| p.mounts.1 = v,
                "the set of mounts can't be read here",
            ),
            (
                |p, v| p.resolv.0 = v,
                "nothing says what /etc/resolv.conf is outside",
            ),
            (|p, v| p.resolv.1 = v, "/etc/resolv.conf can't be read here"),
        ] {
            assert_eq!(refused(|p| change(p, empty.clone())), what);
        }
    }
}

/// Prints whether this place is the sandbox, and fails if it isn't.
#[test]
#[ignore = "for rigs/test.sh, which runs it in several places"]
fn is_this_the_sandbox() {
    if let Err(why) = Place::here().check() {
        panic!("refused: {why}");
    }
}
