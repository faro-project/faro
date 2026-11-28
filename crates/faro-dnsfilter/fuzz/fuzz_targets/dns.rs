//! One bare DNS message, as a computer's resolver reads it, through
//! `Engine::handle_dns` and a `MessageSession`: never panics, decides and
//! counts exactly as the same message in a packet, forwards an allowed
//! query unchanged and never counts it, and sends every reply back to the
//! client that asked (`faro_dnsfilter_fuzz::dns`).
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    faro_dnsfilter_fuzz::dns(data);
});
