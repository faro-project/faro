//! `DomainCategorizer::from_bytes`: a bundle file from disk or from the
//! update channel. Must never panic, and a bundle that loads must answer
//! lookups and write back out.
#![no_main]

use faro_detect::DomainCategorizer;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(d) = DomainCategorizer::from_bytes(data) {
        let _ = d.categorize_url("https://a.b.example.test/path?q=1");
        let _ = d.categorize_url("xn--bcher-kva.example");
        let _ = d.len();
        let _ = d.to_bytes();
    }
});
