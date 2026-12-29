//! What the probes print of a picture: enough to tell a real one from an
//! empty one, and one that lies on its side.

use faro_platform::Frame;

/// How much of a frame isn't black, and the average colour of each
/// quarter: top left, top right, bottom left, bottom right.
pub fn measure(frame: &Frame) -> (f64, [[u64; 3]; 4]) {
    let (w, h) = (frame.width() as usize, frame.height() as usize);
    let (mut lit, mut count, mut sum) = (0u64, [0u64; 4], [[0u64; 3]; 4]);
    for (i, p) in frame.pixels().as_chunks::<4>().0.iter().enumerate() {
        let quarter = usize::from(i % w >= w / 2) + 2 * usize::from(i / w >= h / 2);
        lit += u64::from(p[..3] != [0, 0, 0]);
        count[quarter] += 1;
        for (s, c) in sum[quarter].iter_mut().zip(p) {
            *s += u64::from(*c);
        }
    }
    let share = 100.0 * lit as f64 / count.iter().sum::<u64>().max(1) as f64;
    for (sum, n) in sum.iter_mut().zip(count) {
        *sum = sum.map(|s| s / n.max(1));
    }
    (share, sum)
}
