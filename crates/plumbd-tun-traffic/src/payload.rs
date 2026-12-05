//! Position-dependent payload generator and SIMD verifier catching corruption,
//! cross-flow delivery, and block reuse without allocating an expected buffer.
use fearless_simd::{Level, Simd, dispatch, prelude::*};
use std::sync::LazyLock;

static LEVEL: LazyLock<Level> = LazyLock::new(Level::new);

const M1: u64 = 0xbf58476d1ce4e5b9;
const M2: u64 = 0x94d049bb133111eb;

#[inline(always)]
fn word(mut value: u64) -> u64 {
    value = (value ^ (value >> 30)).wrapping_mul(M1);
    value = (value ^ (value >> 27)).wrapping_mul(M2);
    value ^ (value >> 31)
}

#[inline(always)]
fn words_le<S: Simd>(simd: S, mut value: S::u64s) -> S::u8s {
    let m1 = S::u64s::splat(simd, M1);
    let m2 = S::u64s::splat(simd, M2);
    value = (value ^ (value >> 30)) * m1;
    value = (value ^ (value >> 27)) * m2;
    value ^= value >> 31;
    #[cfg(target_endian = "big")]
    let value = value.swap_bytes();
    value.bitcast()
}

#[inline(always)]
fn stream_key(seed: u64, flow: u64, sequence: u64, direction: u64) -> u64 {
    word(seed ^ 0xa0761d6478bd642f)
        ^ word(flow ^ 0xe7037ed1a0b428db)
        ^ word(sequence ^ 0x8ebc6af09c88c6e3)
        ^ word(direction ^ 0x589965cc75374cc3)
}

#[inline(always)]
fn lane_counters<S: Simd>(simd: S, base: u64) -> S::u64s {
    let mut counter = S::u64s::splat(simd, base);
    for (lane, value) in counter.as_mut_slice().iter_mut().enumerate() {
        *value = value.wrapping_add(lane as u64);
    }
    counter
}

pub fn fill(bytes: &mut [u8], seed: u64, flow: u64, sequence: u64, direction: u64, offset: usize) {
    // TCP uses 64 KiB blocks and UDP starts at offset 0 or 16.
    debug_assert!(offset.is_multiple_of(8));
    let base = stream_key(seed, flow, sequence, direction).wrapping_add((offset / 8) as u64);
    if bytes.len() < 32 {
        fill_tail(bytes, base);
        return;
    }
    dispatch!(*LEVEL, simd => fill_simd(simd, bytes, base));
}

/// Verify bytes against the position-dependent stream in a single pass without
/// materializing an expected buffer.
pub fn verify(
    bytes: &[u8],
    seed: u64,
    flow: u64,
    sequence: u64,
    direction: u64,
    offset: usize,
) -> bool {
    debug_assert!(offset.is_multiple_of(8));
    let base = stream_key(seed, flow, sequence, direction).wrapping_add((offset / 8) as u64);
    if bytes.len() < 32 {
        return verify_tail(bytes, base);
    }
    dispatch!(*LEVEL, simd => verify_simd(simd, bytes, base))
}

fn fill_simd<S: Simd>(simd: S, bytes: &mut [u8], base: u64) {
    simd.vectorize(
        #[inline(always)]
        || {
            let width = S::u8s::LEN;
            let lanes = S::u64s::LEN as u64;
            let mut counter0 = lane_counters(simd, base);
            let mut counter1 = counter0 + lanes;
            let step2 = S::u64s::splat(simd, lanes * 2);
            let mut words_done = 0u64;

            let mut chunks = bytes.chunks_exact_mut(width * 2);
            for chunk in &mut chunks {
                let (a, b) = chunk.split_at_mut(width);
                words_le(simd, counter0).store_slice(a);
                words_le(simd, counter1).store_slice(b);
                counter0 += step2;
                counter1 += step2;
                words_done += lanes * 2;
            }

            let rem = chunks.into_remainder();
            let rem = if rem.len() >= width {
                let (head, tail) = rem.split_at_mut(width);
                words_le(simd, counter0).store_slice(head);
                words_done += lanes;
                tail
            } else {
                rem
            };
            fill_tail(rem, base.wrapping_add(words_done));
        },
    );
}

fn verify_simd<S: Simd>(simd: S, bytes: &[u8], base: u64) -> bool {
    simd.vectorize(
        #[inline(always)]
        || {
            let width = S::u8s::LEN;
            let lanes = S::u64s::LEN as u64;
            let mut counter0 = lane_counters(simd, base);
            let mut counter1 = counter0 + lanes;
            let step2 = S::u64s::splat(simd, lanes * 2);
            let mut diff0 = S::u8s::splat(simd, 0);
            let mut diff1 = S::u8s::splat(simd, 0);
            let mut words_done = 0u64;

            let mut chunks = bytes.chunks_exact(width * 2);
            for chunk in &mut chunks {
                let (a, b) = chunk.split_at(width);
                diff0 |= S::u8s::from_slice(simd, a) ^ words_le(simd, counter0);
                diff1 |= S::u8s::from_slice(simd, b) ^ words_le(simd, counter1);
                counter0 += step2;
                counter1 += step2;
                words_done += lanes * 2;
            }

            let mut rem = chunks.remainder();
            if let Some((head, tail)) = rem.split_at_checked(width) {
                diff0 |= S::u8s::from_slice(simd, head) ^ words_le(simd, counter0);
                words_done += lanes;
                rem = tail;
            }

            let diff = (diff0 | diff1).bitcast::<S::u64s>();
            diff.as_slice().iter().all(|&lane| lane == 0)
                && verify_tail(rem, base.wrapping_add(words_done))
        },
    )
}

#[inline(always)]
fn fill_tail(bytes: &mut [u8], base: u64) {
    let (chunks, tail) = bytes.as_chunks_mut::<8>();
    for (index, chunk) in chunks.iter_mut().enumerate() {
        *chunk = word(base.wrapping_add(index as u64)).to_le_bytes();
    }
    if !tail.is_empty() {
        let value = word(base.wrapping_add(chunks.len() as u64)).to_le_bytes();
        tail.copy_from_slice(&value[..tail.len()]);
    }
}

#[inline(always)]
fn verify_tail(bytes: &[u8], base: u64) -> bool {
    let (chunks, tail) = bytes.as_chunks::<8>();
    for (index, chunk) in chunks.iter().enumerate() {
        if *chunk != word(base.wrapping_add(index as u64)).to_le_bytes() {
            return false;
        }
    }
    if !tail.is_empty() {
        let value = word(base.wrapping_add(chunks.len() as u64)).to_le_bytes();
        if tail != &value[..tail.len()] {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_pattern_preserves_partial_words_and_block_offsets() {
        for (offset, expected) in [
            (
                0,
                [
                    121, 61, 70, 109, 170, 120, 55, 84, 72, 213, 155, 184, 167, 0, 131, 75, 115,
                    154, 83, 53, 8, 230, 141, 56, 242, 243, 61, 237, 219, 233, 232, 118, 63,
                ],
            ),
            (
                65536,
                [
                    214, 97, 79, 166, 86, 202, 132, 165, 229, 1, 63, 118, 179, 236, 168, 115, 92,
                    167, 247, 164, 220, 204, 207, 191, 208, 4, 103, 193, 176, 85, 165, 149, 188,
                ],
            ),
        ] {
            for length in 0..=expected.len() {
                let mut bytes = vec![0; length];
                fill(&mut bytes, 1, 2, 3, 4, offset);
                assert_eq!(
                    bytes,
                    expected[..length],
                    "offset {offset}, length {length}"
                );
                assert!(verify(&bytes, 1, 2, 3, 4, offset));
                if let Some(last) = bytes.last_mut() {
                    *last ^= 1;
                    assert!(!verify(&bytes, 1, 2, 3, 4, offset));
                }
            }
        }
    }

    #[test]
    fn simd_fill_and_verify_handle_multi_vector_sizes_and_single_bit_flips() {
        for length in [31, 32, 63, 64, 127, 128, 129, 255, 1400, 65536] {
            let mut bytes = vec![0; length];
            fill(&mut bytes, 1, 2, 3, 4, 65536);
            assert!(verify(&bytes, 1, 2, 3, 4, 65536), "length={length}");
            for position in [0, length / 2, length - 1] {
                bytes[position] ^= 0x80;
                assert!(
                    !verify(&bytes, 1, 2, 3, 4, 65536),
                    "length={length}, position={position}"
                );
                bytes[position] ^= 0x80;
            }
        }
    }
}
