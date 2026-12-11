//! Invertible permutations (bijections) over fixed-width byte keys (`K >= 4`).
//!
//! Applying a fast lossless bijection `P` to every `K`-byte key gives us:
//! 1. Provably uniform distribution across all 65,536 shards (using the last 2 bytes of `P(k)`),
//!    even when input keys share common prefixes or suffixes.
//! 2. 2 bytes saved per hash-table slot: each shard stores only the first `K - 2` bytes and
//!    recovers the exact original `K`-byte key via `inv_permute_bytes`.
//! 3. Full-avalanche hash bits (`h1`, `h2`) with zero extra hashing for keys `>= 11` bytes.

const K0: u64 = 0x9e37_79b9_7f4a_7c15;
const K1: u64 = 0xbf58_476d_1ce4_e5b9;
const K2: u64 = 0x94d0_49bb_1331_11eb;
const K3: u64 = 0xd6e8_feb8_6659_fd93;
const K4: u64 = 0xa076_1d64_78bd_642f;
const K5: u64 = 0xe703_7ed1_a0b4_28db;
const K6: u64 = 0x8ebc_6af0_9c88_c6e3;
const K7: u64 = 0x5899_65cc_7537_4cc3;

const FEISTEL_KEYS: [u64; 4] = [K0, K1, K2, K3];

#[inline(always)]
pub fn mix64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x
}

/// Specialized 2-round (8-step) invertible Feistel-ADD permutation for 32-byte (64-hex) keys.
#[inline(always)]
pub fn permute_32(buf: &mut [u8; 32]) {
    let mut a = u64::from_le_bytes(buf[0..8].try_into().unwrap());
    let mut b = u64::from_le_bytes(buf[8..16].try_into().unwrap());
    let mut c = u64::from_le_bytes(buf[16..24].try_into().unwrap());
    let mut d = u64::from_le_bytes(buf[24..32].try_into().unwrap());

    a = a.wrapping_add(mix64(b ^ c.rotate_left(21) ^ d.rotate_left(43) ^ K0));
    b = b.wrapping_add(mix64(c ^ d.rotate_left(21) ^ a.rotate_left(43) ^ K1));
    c = c.wrapping_add(mix64(d ^ a.rotate_left(21) ^ b.rotate_left(43) ^ K2));
    d = d.wrapping_add(mix64(a ^ b.rotate_left(21) ^ c.rotate_left(43) ^ K3));

    a = a.wrapping_add(mix64(b ^ c.rotate_left(17) ^ d.rotate_left(37) ^ K4));
    b = b.wrapping_add(mix64(c ^ d.rotate_left(17) ^ a.rotate_left(37) ^ K5));
    c = c.wrapping_add(mix64(d ^ a.rotate_left(17) ^ b.rotate_left(37) ^ K6));
    d = d.wrapping_add(mix64(a ^ b.rotate_left(17) ^ c.rotate_left(37) ^ K7));

    buf[0..8].copy_from_slice(&a.to_le_bytes());
    buf[8..16].copy_from_slice(&b.to_le_bytes());
    buf[16..24].copy_from_slice(&c.to_le_bytes());
    buf[24..32].copy_from_slice(&d.to_le_bytes());
}

/// Exact inverse of [`permute_32`].
#[inline(always)]
pub fn inv_permute_32(buf: &mut [u8; 32]) {
    let mut a = u64::from_le_bytes(buf[0..8].try_into().unwrap());
    let mut b = u64::from_le_bytes(buf[8..16].try_into().unwrap());
    let mut c = u64::from_le_bytes(buf[16..24].try_into().unwrap());
    let mut d = u64::from_le_bytes(buf[24..32].try_into().unwrap());

    d = d.wrapping_sub(mix64(a ^ b.rotate_left(17) ^ c.rotate_left(37) ^ K7));
    c = c.wrapping_sub(mix64(d ^ a.rotate_left(17) ^ b.rotate_left(37) ^ K6));
    b = b.wrapping_sub(mix64(c ^ d.rotate_left(17) ^ a.rotate_left(37) ^ K5));
    a = a.wrapping_sub(mix64(b ^ c.rotate_left(17) ^ d.rotate_left(37) ^ K4));

    d = d.wrapping_sub(mix64(a ^ b.rotate_left(21) ^ c.rotate_left(43) ^ K3));
    c = c.wrapping_sub(mix64(d ^ a.rotate_left(21) ^ b.rotate_left(43) ^ K2));
    b = b.wrapping_sub(mix64(c ^ d.rotate_left(21) ^ a.rotate_left(43) ^ K1));
    a = a.wrapping_sub(mix64(b ^ c.rotate_left(21) ^ d.rotate_left(43) ^ K0));

    buf[0..8].copy_from_slice(&a.to_le_bytes());
    buf[8..16].copy_from_slice(&b.to_le_bytes());
    buf[16..24].copy_from_slice(&c.to_le_bytes());
    buf[24..32].copy_from_slice(&d.to_le_bytes());
}

/// Absorb an arbitrary byte slice into a 64-bit pseudorandom state for Feistel rounds.
#[inline(always)]
fn absorb_bytes(src: &[u8], seed: u64) -> u64 {
    let mut acc = seed ^ (src.len() as u64).wrapping_mul(K0);
    let mut i = 0;
    while i + 8 <= src.len() {
        let w = u64::from_le_bytes(src[i..i + 8].try_into().unwrap());
        acc = mix64(acc ^ w);
        i += 8;
    }
    if i < src.len() {
        let mut tail = 0u64;
        let mut shift = 0;
        while i < src.len() {
            tail |= (src[i] as u64) << shift;
            shift += 8;
            i += 1;
        }
        acc = mix64(acc ^ tail);
    }
    acc
}

/// XOR a pseudorandom keystream derived from `src` and `round_key` into `dst`.
#[inline(always)]
fn feistel_xor(dst: &mut [u8], src: &[u8], round_key: u64) {
    let mut state = absorb_bytes(src, round_key);
    let mut i = 0;
    while i + 8 <= dst.len() {
        let ks = state.to_le_bytes();
        for j in 0..8 {
            dst[i + j] ^= ks[j];
        }
        i += 8;
        if i < dst.len() {
            state = mix64(state.wrapping_add(K4));
        }
    }
    if i < dst.len() {
        let ks = state.to_le_bytes();
        let rem = dst.len() - i;
        for j in 0..rem {
            dst[i + j] ^= ks[j];
        }
    }
}

/// In-place invertible permutation for any byte slice of length `>= 2`.
/// Uses the specialized 256-bit path for 32-byte keys and a 4-round XOR-Feistel
/// network (Luby-Rackoff strong PRP) for all other lengths.
#[inline(always)]
pub fn permute_bytes(buf: &mut [u8]) {
    if buf.len() == 32 {
        let arr: &mut [u8; 32] = buf.try_into().unwrap();
        permute_32(arr);
        return;
    }
    debug_assert!(buf.len() >= 2);
    let mid = buf.len() / 2;
    let (left, right) = buf.split_at_mut(mid);
    feistel_xor(left, right, FEISTEL_KEYS[0]);
    feistel_xor(right, left, FEISTEL_KEYS[1]);
    feistel_xor(left, right, FEISTEL_KEYS[2]);
    feistel_xor(right, left, FEISTEL_KEYS[3]);
}

/// Exact inverse of [`permute_bytes`].
#[inline(always)]
pub fn inv_permute_bytes(buf: &mut [u8]) {
    if buf.len() == 32 {
        let arr: &mut [u8; 32] = buf.try_into().unwrap();
        inv_permute_32(arr);
        return;
    }
    debug_assert!(buf.len() >= 2);
    let mid = buf.len() / 2;
    let (left, right) = buf.split_at_mut(mid);
    feistel_xor(right, left, FEISTEL_KEYS[3]);
    feistel_xor(left, right, FEISTEL_KEYS[2]);
    feistel_xor(right, left, FEISTEL_KEYS[1]);
    feistel_xor(left, right, FEISTEL_KEYS[0]);
}

/// Extract the 16-bit shard index (`0..65536`) from the last 2 bytes of a permuted key.
#[inline(always)]
pub fn shard_id_of(permuted: &[u8]) -> usize {
    let n = permuted.len();
    u16::from_le_bytes([permuted[n - 2], permuted[n - 1]]) as usize
}

/// Extract independent SwissTable `(h1, h2)` hash components from the first `K - 2` suffix bytes
/// of a permuted key (`h2` is guaranteed in `0x00..=0x7F` and orthogonal to `fast_range(h1)`).
#[inline(always)]
pub fn hash_suffix(suffix: &[u8]) -> (u64, u8) {
    let n = suffix.len();
    if n >= 24 {
        let h1 = u64::from_le_bytes(suffix[16..24].try_into().unwrap());
        let h2 = suffix[8] & 0x7F;
        (h1, h2)
    } else if n >= 9 {
        let h1 = u64::from_le_bytes(suffix[0..8].try_into().unwrap());
        let h2 = suffix[8] & 0x7F;
        (h1, h2)
    } else {
        // fast_range uses the TOP bits of h1; derive h2 from the LOW bits so they are independent.
        let m = absorb_bytes(suffix, K5);
        (m, (m as u8) & 0x7F)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_roundtrip_all_key_sizes() {
        for len in [4usize, 5, 8, 12, 16, 20, 24, 32, 48, 64, 128] {
            for seed in 0..200u64 {
                let mut orig = vec![0u8; len];
                let mut s = mix64(seed ^ (len as u64));
                for (i, b) in orig.iter_mut().enumerate() {
                    if i % 8 == 0 {
                        s = mix64(s.wrapping_add(i as u64));
                    }
                    *b = (s >> ((i % 8) * 8)) as u8;
                }
                let mut buf = orig.clone();
                permute_bytes(&mut buf);
                inv_permute_bytes(&mut buf);
                assert_eq!(buf, orig, "roundtrip failed for len={len}, seed={seed}");
            }
        }
    }

    #[test]
    fn test_shard_uniformity_for_20b_and_32b() {
        for len in [16usize, 20, 32, 64] {
            let mut buckets = [0u32; 256];
            let mut buf = vec![0u8; len];
            for i in 0..128_000u64 {
                buf.fill(0);
                buf[0..8].copy_from_slice(&i.to_le_bytes());
                permute_bytes(&mut buf);
                let top = (shard_id_of(&buf) >> 8) & 0xFF;
                buckets[top] += 1;
            }
            let min = *buckets.iter().min().unwrap();
            let max = *buckets.iter().max().unwrap();
            assert!(
                min > 380 && max < 620,
                "skew detected for len={len}: min={min}, max={max}"
            );
        }
    }

    #[test]
    fn test_short_key_h2_orthogonal_to_fast_range_group() {
        // Regression test for H1: for key_bytes=8 (suffix=6 < 9), keys mapping to the
        // same SwissTable group must have diverse h2 tags across 0..128.
        let num_groups: usize = 1024;
        let mut h2_seen_in_group0 = [false; 128];
        let mut buf = [0u8; 8];
        for i in 0..200_000u64 {
            buf.copy_from_slice(&i.to_le_bytes());
            permute_bytes(&mut buf);
            let (h1, h2) = hash_suffix(&buf[..6]);
            let g = (((h1 as u128) * (num_groups as u128)) >> 64) as usize;
            if g == 0 {
                h2_seen_in_group0[h2 as usize] = true;
            }
        }
        let distinct = h2_seen_in_group0.iter().filter(|&&b| b).count();
        assert!(
            distinct > 80,
            "h2 collapsed within group 0: only {distinct} distinct tags"
        );
    }
}
