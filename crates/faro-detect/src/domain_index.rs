//! The structure of a bundle's index, checked before anything reads it.
//!
//! The `fst` crate trusts the bytes it is given: [`fst::Map::new`] looks at
//! the header and the checksum says only that the bytes are the ones that
//! were written. A lookup in an index that is not well-formed panics, and
//! a walk over one can go on without end. [`check`] refuses every index the
//! crate could not read safely, in one pass over the bytes from the end to
//! the start and one over the nodes back up. It never recurses and never
//! follows a path, so its time is linear in the length of the index (times
//! a binary search per transition), whatever the bytes are.
//!
//! ## The format (`fst` 0.4, version 3; all integers little-endian)
//!
//! ```text
//! u64 version · u64 type · nodes · u64 number of keys · u64 root address · u32 CRC32C
//! ```
//!
//! A node's address is that of its **last** byte, which says how to read the
//! bytes before it. A node is written after every node it leads to, and the
//! root is the last. So the nodes fill the space between the header and the
//! footer without a gap, each one's first byte ends the one before, and
//! every transition leads to a lower address: there are no cycles. Address 0
//! stands for the node that ends a key and leads nowhere, which is not
//! written.

use faro_proto::block::MAX_HOST_LEN;

/// The only format version with a checksum.
const VERSION: u64 = 3;
/// The version and the type: the first node starts here.
const HEADER_LEN: usize = 16;
/// The number of keys, the root's address and the checksum.
const FOOTER_LEN: usize = 20;
/// The address that stands for "the key ends here, and nothing follows".
const LEAF: usize = 0;
/// A node with more transitions than this has a table from input byte to
/// transition.
const TABLE_THRESHOLD: usize = 32;
const TABLE_LEN: usize = 256;

/// Most domains an index may hold: over 200 times what the packaged list
/// has. The nodes are shared between keys, so a small index can hold more
/// keys than anyone could walk; this is what bounds a walk.
pub(crate) const MAX_DOMAINS: u64 = 1 << 24;

type Refused = &'static str;

/// What is reached from a node, over all paths.
#[derive(Clone, Copy)]
struct Below {
    /// Number of keys that end at the node or below it.
    keys: u32,
    /// Bytes of the longest one, counted from the node.
    longest: u32,
    /// The largest sum of outputs on a path down to the end of a key.
    output: u64,
}

const LEAF_BELOW: Below = Below {
    keys: 1,
    longest: 0,
    output: 0,
};

/// One bit for each byte of the index.
struct Bits(Vec<u64>);

impl Bits {
    fn new(len: usize) -> Self {
        Bits(vec![0; len.div_ceil(64)])
    }
    fn set(&mut self, i: usize) {
        if let Some(w) = self.0.get_mut(i / 64) {
            *w |= 1 << (i % 64);
        }
    }
    fn get(&self, i: usize) -> bool {
        self.0.get(i / 64).is_some_and(|w| w & (1 << (i % 64)) != 0)
    }
    /// The bits that are set, from the lowest.
    fn iter(&self) -> impl Iterator<Item = usize> + '_ {
        self.0.iter().enumerate().flat_map(|(i, &w)| {
            std::iter::successors((w != 0).then_some(w), |w| {
                let w = w & (w - 1);
                (w != 0).then_some(w)
            })
            .map(move |w| i * 64 + w.trailing_zeros() as usize)
        })
    }
}

/// Refuse `index` unless the `fst` crate can read all of it: every lookup
/// ends in at most one step per byte of the key, no sum of outputs
/// overflows, and a walk gives exactly the number of keys the index says,
/// at most [`MAX_DOMAINS`], each of 1 to [`MAX_HOST_LEN`] bytes.
pub(crate) fn check(index: &[u8]) -> Result<(), Refused> {
    let footer = index
        .len()
        .checked_sub(FOOTER_LEN)
        .filter(|f| *f >= HEADER_LEN)
        .ok_or("truncated index")?;
    if uint(index, 0, 8) != Some(VERSION) {
        return Err("unknown index version");
    }
    let keys = uint(index, footer, 8).ok_or("truncated index")?;
    let root = footer - 1;
    if uint(index, footer + 8, 8) != Some(root as u64) || root < HEADER_LEN {
        return Err("the index's root is not its last node");
    }

    // Down from the root. Every node but the root is led to from a node
    // above it, so whether anything leads to it is known when it is read.
    let mut nodes = Bits::new(footer);
    let mut led_to = Bits::new(footer);
    // The nodes another one names by address. The rest are led to only by
    // the node right after them, which most are.
    let mut named = Bits::new(footer);
    let mut at = root;
    loop {
        let node = Node::read(index, at)?;
        if at != root && !led_to.get(at) {
            return Err("an index node that nothing leads to");
        }
        nodes.set(at);
        for i in 0..node.transitions {
            let to = node.target(index, i)?;
            if to != LEAF {
                led_to.set(to);
                if !node.next {
                    named.set(to);
                }
            }
        }
        if node.start == HEADER_LEN {
            break;
        }
        at = node.start - 1;
    }
    if led_to.0.iter().zip(&nodes.0).any(|(l, n)| l & !n != 0) {
        return Err("an index transition into the middle of a node");
    }

    // And up again: what a node leads to is known when it is reached.
    let count = named.0.iter().map(|w| w.count_ones() as usize).sum();
    if count as u64 > MAX_DOMAINS {
        return Err("too many index nodes");
    }
    let mut below: Vec<(usize, Below)> = Vec::with_capacity(count);
    let mut last = LEAF_BELOW;
    for at in nodes.iter() {
        let node = Node::read(index, at)?;
        let mut sum = Below {
            keys: u32::from(node.is_final),
            longest: 0,
            output: node.final_output(index)?,
        };
        for i in 0..node.transitions {
            let to = node.target(index, i)?;
            let b = if to == LEAF {
                LEAF_BELOW
            } else if node.next {
                last
            } else {
                below
                    .binary_search_by_key(&to, |(at, _)| *at)
                    .ok()
                    .and_then(|i| below.get(i))
                    .ok_or("an index transition into the middle of a node")?
                    .1
            };
            sum.keys = sum
                .keys
                .checked_add(b.keys)
                .filter(|k| u64::from(*k) <= MAX_DOMAINS)
                .ok_or("too many domains")?;
            sum.longest = sum.longest.max(b.longest + 1);
            sum.output = node
                .output(index, i)?
                .checked_add(b.output)
                .ok_or("an index value that is too large")?
                .max(sum.output);
        }
        if sum.longest as usize > MAX_HOST_LEN {
            return Err("an index entry longer than a host name");
        }
        // Only the root of an index without a domain leads to no key.
        if sum.keys == 0 && at != root {
            return Err("an index node that ends no entry");
        }
        if at == root {
            if node.is_final {
                return Err("an index entry without a name");
            }
            if u64::from(sum.keys) != keys {
                return Err("the index has another number of domains than it says");
            }
        }
        if named.get(at) {
            below.push((at, sum));
        }
        last = sum;
    }
    Ok(())
}

/// Where the parts of one node are. [`Node::read`] checks that all of them
/// lie between the header and the node's address.
#[derive(Debug)]
struct Node {
    /// Address of the first byte.
    start: usize,
    is_final: bool,
    transitions: usize,
    /// The node has one transition, to the node that ends just before it.
    next: bool,
    /// Addresses just past the packed targets and outputs, which are stored
    /// in reverse, and the bytes of each one.
    targets_end: usize,
    target_len: usize,
    outputs_end: usize,
    output_len: usize,
}

impl Node {
    fn read(index: &[u8], at: usize) -> Result<Node, Refused> {
        const TRUNCATED: Refused = "a truncated index node";
        // Everything is read backwards from `at`, down to the header.
        let mut start = at;
        let mut back = |n: usize| {
            start = start
                .checked_sub(n)
                .filter(|s| *s >= HEADER_LEN)
                .ok_or(TRUNCATED)?;
            Ok::<usize, Refused>(start)
        };
        let byte = |i: usize| index.get(i).copied().ok_or(TRUNCATED);

        let state = byte(at)?;
        let low = usize::from(state & 0b11_1111);
        let single = state & 0b1000_0000 != 0;
        let next = single && state & 0b0100_0000 != 0;
        let is_final = !single && state & 0b0100_0000 != 0;
        let mut transitions = 1;
        if single {
            // The low bits are the input byte, by its number in a table of
            // common ones, or 0 when it has a byte of its own.
            if low == 0 {
                back(1)?;
            }
        } else if low == 0 {
            // More than 63 transitions, or none. A node with one is a
            // single one, so 1 stands for 256, which a byte can't hold.
            transitions = match usize::from(byte(back(1)?)?) {
                1 => 256,
                n => n,
            };
        } else {
            transitions = low;
        }
        if next {
            // Its target ends one byte before it, and has to exist.
            if start <= HEADER_LEN {
                return Err(TRUNCATED);
            }
            return Ok(Node {
                start,
                is_final,
                transitions,
                next,
                targets_end: start,
                target_len: 0,
                outputs_end: start,
                output_len: 0,
            });
        }

        let sizes = byte(back(1)?)?;
        let target_len = usize::from(sizes >> 4);
        let output_len = usize::from(sizes & 0b1111);
        if target_len > 8 || output_len > 8 || (target_len == 0 && transitions > 0) {
            return Err("an index node with impossible sizes");
        }
        if !single {
            let table = if transitions > TABLE_THRESHOLD {
                let t = back(TABLE_LEN)?;
                Some(index.get(t..t + TABLE_LEN).ok_or(TRUNCATED)?)
            } else {
                None
            };
            let i = back(transitions)?;
            check_inputs(index.get(i..i + transitions).ok_or(TRUNCATED)?, table)?;
        }
        // At most 256 of 8 bytes: these can't overflow.
        let targets_end = back(0)?;
        let outputs_end = back(transitions * target_len)?;
        back(transitions * output_len)?;
        if is_final {
            back(output_len)?;
        }
        Ok(Node {
            start,
            is_final,
            transitions,
            next,
            targets_end,
            target_len,
            outputs_end,
            output_len,
        })
    }

    /// The address transition `i` leads to: [`LEAF`], or one below this node.
    fn target(&self, index: &[u8], i: usize) -> Result<usize, Refused> {
        const OUTSIDE: Refused = "an index transition out of the index";
        if self.next {
            return Ok(self.start - 1);
        }
        let at = self.targets_end - (i + 1) * self.target_len;
        let delta = uint(index, at, self.target_len).ok_or(OUTSIDE)?;
        if delta == 0 {
            return Ok(LEAF);
        }
        usize::try_from(delta)
            .ok()
            .and_then(|d| self.start.checked_sub(d))
            .filter(|to| *to >= HEADER_LEN)
            .ok_or(OUTSIDE)
    }

    /// What transition `i` adds to the value.
    fn output(&self, index: &[u8], i: usize) -> Result<u64, Refused> {
        let at = self.outputs_end - (i + 1) * self.output_len;
        uint(index, at, self.output_len).ok_or("a truncated index node")
    }

    /// What ending a key here adds to the value.
    fn final_output(&self, index: &[u8]) -> Result<u64, Refused> {
        if !self.is_final {
            return Ok(0);
        }
        uint(index, self.start, self.output_len).ok_or("a truncated index node")
    }
}

/// The input bytes of a node's transitions, stored in reverse, must
/// ascend, and the table must find each of them and nothing else.
fn check_inputs(reversed: &[u8], table: Option<&[u8]>) -> Result<(), Refused> {
    if reversed.windows(2).any(|w| w[0] <= w[1]) {
        return Err("index transitions out of order");
    }
    let Some(table) = table else { return Ok(()) };
    let n = reversed.len();
    let found = table.iter().filter(|i| usize::from(**i) < n).count();
    let right = reversed.iter().rev().enumerate().all(|(i, input)| {
        table
            .get(usize::from(*input))
            .is_some_and(|t| usize::from(*t) == i)
    });
    if found != n || !right {
        return Err("an index table that doesn't match its transitions");
    }
    Ok(())
}

/// The `len` bytes at `at` as an integer (`len` is at most 8; 0 of them are
/// 0), if the index has them.
fn uint(index: &[u8], at: usize, len: usize) -> Option<u64> {
    let bytes = index.get(at..at.checked_add(len)?)?;
    Some(bytes.iter().rev().fold(0, |n, b| (n << 8) | u64::from(*b)))
}

/// Put the right checksum on an index a test made or changed, as anyone who
/// writes a bundle can: the CRC32C of what comes before it, masked.
#[cfg(test)]
pub(crate) fn seal(index: &mut [u8]) {
    let Some(end) = index.len().checked_sub(4) else {
        return;
    };
    let mut crc = !0u32;
    for b in &index[..end] {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0x82f6_3b78 & (crc & 1).wrapping_neg());
        }
    }
    let masked = (!crc).rotate_right(15).wrapping_add(0xa282_ead8);
    index[end..].copy_from_slice(&masked.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use fst::Streamer;
    use proptest::prelude::*;
    use std::collections::BTreeMap;

    type Entries = BTreeMap<Vec<u8>, u64>;

    fn build(entries: &Entries) -> Vec<u8> {
        let mut b = fst::MapBuilder::memory();
        for (k, v) in entries {
            b.insert(k, *v).unwrap();
        }
        b.into_inner().unwrap()
    }

    /// An index with every kind of node: single ones with a common and a
    /// rare input byte, with and without an output, several transitions,
    /// final ones, and one with a table.
    fn sample() -> Vec<u8> {
        let mut e = Entries::new();
        for (i, k) in [
            "com.example",
            "com.example.a",
            "com.exbmple",
            "net.b\u{fc}cher",
            "org.example",
            "xxx",
        ]
        .iter()
        .enumerate()
        {
            e.insert(k.as_bytes().to_vec(), 1 << (i * 9));
        }
        for c in b'0'..=b'z' {
            e.insert(vec![b't', c, c], u64::from(c % 3));
        }
        build(&e)
    }

    /// Everything the `fst` crate can be asked of `index` when `check`
    /// passes it. The test build panics on an overflow as well.
    fn read_all(index: &[u8]) -> Entries {
        let map = fst::Map::new(index).unwrap();
        map.as_fst().verify().unwrap();
        let mut all = Entries::new();
        let mut walk = map.stream();
        while let Some((k, v)) = walk.next() {
            assert!((1..=MAX_HOST_LEN).contains(&k.len()));
            assert!(all.insert(k.to_vec(), v).is_none());
            assert!(all.len() <= map.len());
        }
        assert_eq!(all.len(), map.len());
        for (k, v) in &all {
            assert_eq!(map.get(k), Some(*v));
            assert_eq!(
                map.get(&k[..k.len() - 1]),
                all.get(&k[..k.len() - 1]).copied()
            );
        }
        // The root's transitions for every byte, there or not.
        for b in 0..=u8::MAX {
            assert_eq!(map.get([b]), all.get(&vec![b]).copied());
        }
        all
    }

    fn put(index: &mut [u8], at: usize, v: u64) {
        index[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }

    /// An index of these node bytes, with a right header, footer and
    /// checksum.
    fn framed(nodes: &[u8], keys: u64) -> Vec<u8> {
        let mut x = vec![0; HEADER_LEN];
        put(&mut x, 0, VERSION);
        x.extend_from_slice(nodes);
        let root = x.len() as u64 - 1;
        x.extend_from_slice(&keys.to_le_bytes());
        x.extend_from_slice(&root.to_le_bytes());
        x.extend_from_slice(&[0; 4]);
        seal(&mut x);
        x
    }

    #[test]
    fn what_the_builder_writes_passes() {
        assert_eq!(check(&sample()), Ok(()));
        assert_eq!(read_all(&sample()).len(), 6 + 75);
        // No domain at all.
        assert_eq!(check(&build(&Entries::new())), Ok(()));
        // Every number of transitions: 32 is the last without a table, 63
        // the last in the state byte, and 256 is written as 1.
        for n in 1..=256u32 {
            let e: Entries = (0..n)
                .map(|b| (vec![b as u8, b'a'], u64::from(b)))
                .collect();
            let x = build(&e);
            assert_eq!(check(&x), Ok(()), "{n}");
            assert_eq!(read_all(&x), e, "{n}");
        }
        // The largest value, and the longest name.
        let longest = vec![b'a'; MAX_HOST_LEN];
        let e: Entries = [(longest, u64::MAX), (b"b".to_vec(), u64::MAX)].into();
        assert_eq!(check(&build(&e)), Ok(()));
        assert_eq!(read_all(&build(&e)), e);
    }

    #[test]
    fn the_seal_is_the_crates_checksum() {
        let x = sample();
        let mut y = x.clone();
        let end = y.len() - 4;
        y[end..].fill(0);
        seal(&mut y);
        assert_eq!(x, y);
    }

    /// Every byte of a well-formed index changed, with a right checksum:
    /// each is refused or can be read to the end.
    #[test]
    fn no_changed_byte_misleads_a_reader() {
        let good = sample();
        let mut x = good.clone();
        let (mut passed, mut refused) = (0u32, 0u32);
        for i in 0..good.len() - 4 {
            let bits = (0..8).map(|b| good[i] ^ (1 << b));
            for v in bits.chain([0, 1, u8::MAX]) {
                x[i] = v;
                if check(&x).is_ok() {
                    seal(&mut x);
                    read_all(&x);
                    passed += 1;
                } else {
                    refused += 1;
                }
            }
            x[i] = good[i];
        }
        // Changed names and values pass; the test is worth nothing if only
        // one of the two happens.
        assert!(passed > 100 && refused > 100, "{passed} {refused}");
    }

    #[test]
    fn malformed_indexes_are_refused() {
        let good = sample();
        for n in 0..good.len() {
            assert!(check(&good[..n]).is_err(), "{n} bytes");
        }
        let footer = good.len() - FOOTER_LEN;
        for (at, v) in [
            (0, 0),
            (0, 2), // without a checksum
            (0, 4),
            (footer, 0),
            (footer, 1),
            (footer, u64::MAX),
            (footer + 8, 0), // the leaf, for an index without nodes only
            (footer + 8, 15),
            (footer + 8, 84),
            (footer + 8, footer as u64),
            (footer + 8, u64::MAX),
        ] {
            let mut x = good.clone();
            put(&mut x, at, v);
            assert!(check(&x).is_err(), "{v} at {at}");
        }

        // `a`, by number in the common inputs, and the state bits.
        const NEXT_A: u8 = 0b1100_0000 | 5;
        const ONE_A: u8 = 0b1000_0000 | 5;
        const MANY: u8 = 0;
        const FINAL: u8 = 0b0100_0000;
        // One key, "a": a target of 0, the leaf.
        let a = [0, 0x10, ONE_A];
        assert_eq!(check(&framed(&a, 1)), Ok(()));
        assert_eq!(read_all(&framed(&a, 1)).len(), 1);

        let refuse = |why: &str, nodes: &[u8], keys: u64| {
            let e = check(&framed(nodes, keys)).unwrap_err();
            assert!(e.contains(why), "{e:?}, not {why:?}");
        };
        refuse("another number", &a, 2);
        // No nodes: only the empty name.
        refuse("not its last node", &[], 1);
        // Nothing before the first node.
        refuse("truncated", &[NEXT_A], 1);
        // To itself, up, before the first node, and by more than 32 bits.
        refuse("out of the index", &[1, 0x10, ONE_A], 1);
        refuse("out of the index", &[255, 0x10, ONE_A], 1);
        refuse(
            "out of the index",
            &[255, 255, 255, 255, 255, 0x50, ONE_A],
            1,
        );
        // Into the middle of a node.
        refuse("middle", &[0, 0x10, ONE_A, 2, 1, b'b', b'a', 0x10, 2], 2);
        // A target of no bytes, one of 9, an output of 9.
        refuse("impossible", &[0, 0x00, ONE_A], 1);
        refuse("impossible", &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0x90, ONE_A], 1);
        refuse(
            "impossible",
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x19, ONE_A],
            1,
        );
        // A node over the first one, that nothing leads to.
        refuse("nothing leads to", &[a, a].concat(), 1);
        // A node that is neither the end of a name nor leads anywhere.
        refuse("ends no entry", &[0, 0, MANY, NEXT_A], 0);
        // The empty name.
        refuse("without a name", &[0, 0, FINAL], 1);
        // The same byte twice, and in the wrong order.
        refuse("out of order", &[0, 0, b'a', b'a', 0x10, 2], 2);
        refuse("out of order", &[0, 0, b'a', b'b', 0x10, 2], 2);
        assert_eq!(check(&framed(&[0, 0, b'b', b'a', 0x10, 2], 2)), Ok(()));
        // A name one byte longer than a host.
        let mut long = a.to_vec();
        long.resize(a.len() + MAX_HOST_LEN - 1, NEXT_A);
        assert_eq!(check(&framed(&long, 1)), Ok(()));
        assert_eq!(read_all(&framed(&long, 1)).len(), 1);
        long.push(NEXT_A);
        refuse("longer than a host name", &long, 1);
        // Outputs that add up to more than a value holds.
        let mut over = vec![1, 0, 0x11, ONE_A];
        over.extend_from_slice(&[255; 8]);
        over.extend_from_slice(&[1, 0x18, ONE_A]);
        refuse("too large", &over, 1);
    }

    /// 60 nodes that each lead to the next by two bytes hold 2^60 names in
    /// 360 bytes. A walk over them would never end.
    #[test]
    fn a_small_index_with_endless_names_is_refused() {
        let doubling = |n: u32| {
            let mut nodes = vec![0, 0, b'b', b'a', 0x10, 2];
            for _ in 1..n {
                nodes.extend_from_slice(&[1, 1, b'b', b'a', 0x10, 2]);
            }
            framed(&nodes, 1 << n)
        };
        assert_eq!(check(&doubling(10)), Ok(()));
        assert_eq!(read_all(&doubling(10)).len(), 1024);
        assert_eq!(check(&doubling(24)), Ok(()));
        for n in [25, 32, 33, 60] {
            assert_eq!(check(&doubling(n)), Err("too many domains"), "{n}");
        }
    }

    /// The table of a node with many transitions has to agree with them:
    /// a lookup reads the table, a walk the transitions.
    #[test]
    fn a_table_that_disagrees_is_refused() {
        let e: Entries = (0..40u8).map(|b| (vec![b], 0)).collect();
        let good = build(&e);
        assert_eq!(check(&good), Ok(()));
        // The state byte has the number (40), then the sizes, then the table.
        let table = good.len() - FOOTER_LEN - 2 - TABLE_LEN;
        assert_eq!(good[table..table + 3], [0, 1, 2]);
        for (at, v) in [(0, 1), (0, 255), (3, 39), (200, 0), (200, 39)] {
            let mut x = good.clone();
            x[table + at] = v;
            let e = check(&x).unwrap_err();
            assert!(e.contains("table"), "{e}");
        }
    }

    fn entries() -> impl Strategy<Value = Entries> {
        proptest::collection::btree_map(
            prop_oneof![
                proptest::collection::vec(any::<u8>(), 1..6),
                "[a-c]{1,3}(\\.[a-c]{1,3}){0,3}".prop_map(String::into_bytes),
            ],
            prop_oneof![0u64..4, any::<u64>()],
            0..60,
        )
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1000))]

        #[test]
        fn anything_the_builder_writes_passes(e in entries()) {
            let x = build(&e);
            prop_assert_eq!(check(&x), Ok(()));
            prop_assert_eq!(read_all(&x), e);
        }

        #[test]
        fn what_passes_can_be_read(
            e in entries(),
            changes in proptest::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..6),
        ) {
            let mut x = build(&e);
            let n = x.len() - 4;
            for (i, v) in changes {
                x[i.index(n)] = v;
            }
            seal(&mut x);
            if check(&x).is_ok() {
                read_all(&x);
            }
        }

        #[test]
        fn arbitrary_nodes_never_mislead(
            nodes in proptest::collection::vec(prop_oneof![0u8..4, any::<u8>()], 0..40),
            keys in 0u64..5,
        ) {
            let x = framed(&nodes, keys);
            if check(&x).is_ok() {
                read_all(&x);
            }
        }
    }
}
