//! Group messages and the roster log (`SealedGroupMessage`,
//! `Signed<RosterEntry>`, `Signed<RosterSnapshot>`), as the server reads
//! them from browsers. The first byte picks the type (see
//! `faro_proto_fuzz::GROUP_TYPES`), the rest is JSON. Must never panic,
//! every decoder must round-trip, and what validates must keep the
//! promises the checks in `faro_proto_fuzz::group` spell out.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    faro_proto_fuzz::group(data);
});
