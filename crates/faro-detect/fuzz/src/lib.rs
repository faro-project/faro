//! The check behind the `domains_bundle` fuzz target, its mutator's last
//! step and its seed corpus, kept here so that they can be tested on a
//! stable toolchain.

use faro_detect::{Category, DomainCategorizer, DomainCategorizerBuilder};
use fst::Streamer;

const MAGIC: &[u8] = b"FARODOM\x01";
/// The index's version and type.
const HEADER: usize = 16;
/// The index's number of keys, root address and checksum.
const FOOTER: usize = 20;
/// Entries of the index the walk looks at.
const WALK: usize = 20_000;

/// Where the length of the index is in `bundle`: after the magic and the
/// custom names. The index follows it.
fn length_at(bundle: &[u8]) -> Option<usize> {
    let rest = bundle.strip_prefix(MAGIC)?;
    let count = u16::from_le_bytes(rest.get(..2)?.try_into().ok()?);
    let mut at = MAGIC.len() + 2;
    for _ in 0..count {
        let len = bundle.get(at + 1..at + 3)?;
        at += 3 + usize::from(u16::from_le_bytes(len.try_into().ok()?));
    }
    Some(at)
}

/// Load `data` as a bundle. One that loads must answer lookups, write back
/// out as it is, and hold an index that can be read to the end and has the
/// number of domains it says.
pub fn bundle(data: &[u8]) {
    let Ok(d) = DomainCategorizer::from_bytes(data) else {
        return;
    };
    let _ = d.categorize_url("https://a.b.example.test/path?q=1");
    let _ = d.categorize_url("xn--bcher-kva.example");
    let out = d.to_bytes();
    let again = DomainCategorizer::from_bytes(&out).expect("its own bytes load");
    assert_eq!(again.len(), d.len());
    assert_eq!(again.to_bytes(), out);

    let index = &out[length_at(&out).expect("its own bytes are a bundle") + 8..];
    let map = fst::Map::new(index).expect("an index");
    let mut walk = map.stream();
    let mut seen = 0;
    while let Some((key, value)) = walk.next() {
        seen += 1;
        assert!(seen <= d.len());
        assert_eq!(map.get(key), Some(value));
        if let Ok(name) = std::str::from_utf8(key) {
            let host: Vec<&str> = name.rsplit('.').collect();
            let _ = d.categorize_url(&host.join("."));
        }
        if seen == WALK {
            return;
        }
    }
    assert_eq!(seen, d.len());
}

/// Make what surrounds the index's nodes right: the length and the
/// checksum, and with `root` the version and the root's address too. A
/// mutated bundle hardly ever has them, and without them nothing after the
/// checksum is reached.
pub fn seal(bundle: &mut [u8], root: bool) {
    let Some(at) = length_at(bundle) else { return };
    let Some(len) = bundle.len().checked_sub(at + 8) else {
        return;
    };
    let (head, index) = bundle.split_at_mut(at + 8);
    head[at..].copy_from_slice(&(len as u64).to_le_bytes());
    if len < HEADER + FOOTER {
        return;
    }
    if root {
        index[..8].copy_from_slice(&3u64.to_le_bytes());
        let last = (len - FOOTER - 1) as u64;
        index[len - 12..len - 4].copy_from_slice(&last.to_le_bytes());
    }
    let sum = checksum(&index[..len - 4]);
    index[len - 4..].copy_from_slice(&sum.to_le_bytes());
}

/// The index's checksum: CRC32C, masked as in the Snappy frame format.
fn checksum(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for b in bytes {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & (crc & 1).wrapping_neg());
        }
    }
    (!crc).rotate_right(15).wrapping_add(0xa282_ead8)
}

fn build(names: &[(u8, &str)], entries: &[(String, Category)]) -> Vec<u8> {
    let mut b = DomainCategorizerBuilder::new();
    for (i, name) in names {
        b.set_custom_name(*i, name).expect("a name");
    }
    for (domain, category) in entries {
        b.add_domain(domain, *category).expect("a domain");
    }
    b.build().expect("a bundle").to_bytes()
}

/// `(target, name, bytes)`: bundles with every kind of index node, and what
/// the fuzzer found.
pub fn seeds() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let e = |d: &str, c| (d.to_owned(), c);
    let small = [
        e("example.test", Category::Adult),
        e("b.example.test", Category::Gambling),
        e("examples.test", Category::Violence),
        e("b\u{fc}cher.example", Category::ProxyVpn),
        e("xxx", Category::Custom(58)),
    ];
    // More than 32 transitions from one node, which then has a table.
    let wide: Vec<_> = ('a'..='z')
        .chain('0'..='9')
        .map(|c| e(&format!("{c}{c}.test"), Category::Adult))
        .collect();
    // A root at 84 in an index of 38 bytes, with a right checksum: it
    // loaded, and the first lookup panicked.
    let mut past_the_end = MAGIC.to_vec();
    past_the_end.extend_from_slice(&[0, 0]);
    past_the_end.extend_from_slice(&38u64.to_le_bytes());
    past_the_end.extend_from_slice(&3u64.to_le_bytes());
    past_the_end.extend_from_slice(&[0; 18]);
    past_the_end.extend_from_slice(&84u64.to_le_bytes());
    past_the_end.extend_from_slice(&[0; 4]);
    seal(&mut past_the_end, false);
    vec![
        ("domains_bundle", "empty", build(&[], &[])),
        ("domains_bundle", "one", build(&[], &small[..1])),
        (
            "domains_bundle",
            "small",
            build(&[(58, "dating"), (0, "x")], &small),
        ),
        ("domains_bundle", "wide", build(&[], &wide)),
        ("domains_bundle", "root-past-the-end", past_the_end),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_seeds_load_but_for_the_malformed_one() {
        for (_, name, bytes) in seeds() {
            bundle(&bytes);
            let loads = DomainCategorizer::from_bytes(&bytes).is_ok();
            assert_eq!(loads, name != "root-past-the-end", "{name}");
        }
    }

    #[test]
    fn sealing_a_good_bundle_changes_nothing() {
        for (_, name, bytes) in seeds() {
            let mut sealed = bytes.clone();
            seal(&mut sealed, name != "root-past-the-end");
            assert_eq!(sealed, bytes, "{name}");
        }
        for n in 0..60 {
            seal(&mut seeds()[1].2[..n].to_vec(), true);
        }
    }
}
