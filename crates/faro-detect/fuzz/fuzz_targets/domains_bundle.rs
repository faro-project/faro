//! `DomainCategorizer::from_bytes`: a bundle file from disk or from the
//! update channel. Must never panic, and a bundle that loads must answer
//! lookups, write back out, and hold an index that can be read to the end.
//!
//! Most mutated inputs get a right checksum again (`seal`), so that what
//! comes after it is fuzzed: anyone who writes a bundle can do the same.
#![no_main]

use libfuzzer_sys::{fuzz_mutator, fuzz_target, fuzzer_mutate};

fuzz_target!(|data: &[u8]| faro_detect_fuzz::bundle(data));

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    let size = fuzzer_mutate(data, size, max_size);
    match seed % 8 {
        0 => {}
        4 => faro_detect_fuzz::seal(&mut data[..size], false),
        _ => faro_detect_fuzz::seal(&mut data[..size], true),
    }
    size
});
