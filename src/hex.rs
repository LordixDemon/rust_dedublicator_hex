//! Fast arbitrary-width ASCII hex decoding, encoding, and line scanning.

use crate::config::MAX_HEX_LEN;

const HEX_HI: [u8; 256] = {
    let mut t = [0xFFu8; 256];
    let mut i = 0;
    while i < 10 {
        t[(b'0' as usize) + i] = (i as u8) << 4;
        i += 1;
    }
    let mut i = 0;
    while i < 6 {
        t[(b'a' as usize) + i] = ((10 + i) as u8) << 4;
        t[(b'A' as usize) + i] = ((10 + i) as u8) << 4;
        i += 1;
    }
    t
};

const HEX_LO: [u8; 256] = {
    let mut t = [0xFFu8; 256];
    let mut i = 0;
    while i < 10 {
        t[(b'0' as usize) + i] = i as u8;
        i += 1;
    }
    let mut i = 0;
    while i < 6 {
        t[(b'a' as usize) + i] = (10 + i) as u8;
        t[(b'A' as usize) + i] = (10 + i) as u8;
        i += 1;
    }
    t
};

const HEX_PAIR_LOWER: [[u8; 2]; 256] = build_hex_pairs(b"0123456789abcdef");
const HEX_PAIR_UPPER: [[u8; 2]; 256] = build_hex_pairs(b"0123456789ABCDEF");

const fn build_hex_pairs(digits: &[u8; 16]) -> [[u8; 2]; 256] {
    let mut t = [[0u8; 2]; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = [digits[i >> 4], digits[i & 0x0F]];
        i += 1;
    }
    t
}

/// Returns true iff every byte in `slice` is an ASCII hex digit (`0-9`, `a-f`, `A-F`).
#[inline]
pub fn is_valid_hex(slice: &[u8]) -> bool {
    let mut invalid = 0u8;
    for &b in slice {
        invalid |= HEX_LO[b as usize] & 0xF0;
    }
    invalid == 0
}

/// Single-pass scan over a fixed-width candidate slice:
/// returns `(count of '0' bytes, has '\n' or '\r', all bytes valid ASCII hex)`.
#[inline(always)]
pub fn scan_hex_zeros_and_eol(slice: &[u8]) -> (u32, bool, bool) {
    let mut zeros = 0u32;
    let mut has_eol = 0u8;
    let mut invalid_hex = 0u8;
    for &b in slice {
        zeros += (b == b'0') as u32;
        has_eol |= ((b == b'\n') | (b == b'\r')) as u8;
        invalid_hex |= HEX_LO[b as usize] & 0xF0;
    }
    (zeros, has_eol != 0, invalid_hex == 0)
}

/// Count ASCII `'0'` characters in a slice.
#[inline(always)]
pub fn count_zeros(slice: &[u8]) -> u32 {
    let mut zeros = 0u32;
    for &b in slice {
        zeros += (b == b'0') as u32;
    }
    zeros
}

/// Decode `2 * out.len()` ASCII hex bytes (case-insensitive) into `out`.
/// Returns `false` if any character is not valid hex or lengths do not match.
#[inline(always)]
pub fn decode_hex_into(src: &[u8], out: &mut [u8]) -> bool {
    if src.len() != out.len() * 2 {
        return false;
    }
    let mut invalid = 0u8;
    let mut i = 0;
    while i < out.len() {
        let hi = HEX_HI[src[i * 2] as usize];
        let lo = HEX_LO[src[i * 2 + 1] as usize];
        invalid |= (hi & 0x0F) | (lo & 0xF0);
        out[i] = hi | lo;
        i += 1;
    }
    invalid == 0
}

/// Encode `raw` bytes as ASCII hex + trailing `'\n'` (with optional `0x` prefix and casing)
/// directly into `dst`, using a stack buffer to avoid redundant zero-fill overhead.
#[inline(always)]
pub fn encode_hex_line_into(raw: &[u8], uppercase: bool, prefix_0x: bool, dst: &mut Vec<u8>) {
    let table = if uppercase {
        &HEX_PAIR_UPPER
    } else {
        &HEX_PAIR_LOWER
    };
    let hex_len = raw.len() * 2;
    let prefix_len = if prefix_0x { 2 } else { 0 };
    let total_len = prefix_len + hex_len + 1;

    if total_len <= MAX_HEX_LEN + 3 {
        let mut stack = [0u8; MAX_HEX_LEN + 3];
        if prefix_0x {
            stack[0] = b'0';
            stack[1] = b'x';
        }
        let mut i = 0;
        while i < raw.len() {
            let pair = table[raw[i] as usize];
            let pos = prefix_len + i * 2;
            stack[pos] = pair[0];
            stack[pos + 1] = pair[1];
            i += 1;
        }
        stack[prefix_len + hex_len] = b'\n';
        dst.extend_from_slice(&stack[..total_len]);
    } else {
        if prefix_0x {
            dst.extend_from_slice(b"0x");
        }
        dst.reserve(hex_len + 1);
        for &b in raw {
            let pair = table[b as usize];
            dst.push(pair[0]);
            dst.push(pair[1]);
        }
        dst.push(b'\n');
    }
}

/// Encoded output line byte length for a given raw key byte length.
#[inline(always)]
pub const fn encoded_line_len(key_bytes: usize, prefix_0x: bool) -> usize {
    key_bytes * 2 + if prefix_0x { 2 } else { 0 } + 1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_decode_encode_various_widths() {
        for hex_str in [
            "deadbeef",
            "0123456789abcdef0123456789abcdef",
            "d8dA6BF26964aF9D7eEd9e03E53415D37aA96045",
            "02e3f56445611111a1327670abf88b0270ef5dfef9756ce35175735400000000",
        ] {
            let mut raw = vec![0u8; hex_str.len() / 2];
            assert!(decode_hex_into(hex_str.as_bytes(), &mut raw));

            let mut lower = Vec::new();
            encode_hex_line_into(&raw, false, false, &mut lower);
            assert_eq!(
                std::str::from_utf8(&lower).unwrap(),
                format!("{}\n", hex_str.to_lowercase())
            );

            let mut upper_0x = Vec::new();
            encode_hex_line_into(&raw, true, true, &mut upper_0x);
            assert_eq!(
                std::str::from_utf8(&upper_0x).unwrap(),
                format!("0x{}\n", hex_str.to_uppercase())
            );
        }
    }

    #[test]
    fn test_invalid_hex_rejected() {
        let mut raw = [0u8; 4];
        assert!(!decode_hex_into(b"deadbeeg", &mut raw));
        assert!(!decode_hex_into(b"deadbee\n", &mut raw));
        assert!(!decode_hex_into(b"deadbe", &mut raw));
        assert!(!is_valid_hex(b"0123g567"));
        assert!(is_valid_hex(b"0123aBcDeF"));
        assert_eq!(scan_hex_zeros_and_eol(b"0000zzzz"), (4, false, false));
        assert_eq!(scan_hex_zeros_and_eol(b"0000abcd"), (4, false, true));
    }
}
