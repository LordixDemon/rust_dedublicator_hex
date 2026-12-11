//! Optional composable line preprocessing and filtering rules.
//!
//! Hex character validation ALWAYS precedes zero-count filtering so non-hex garbage
//! (e.g. `0000zzzz`) is accurately reported as malformed and caught under `--strict`.

use crate::config::FilterConfig;
use crate::hex::{count_zeros, is_valid_hex, scan_hex_zeros_and_eol};

/// Outcome of applying [`FilterConfig`] to one raw input line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FilterVerdict<'a> {
    /// Line passed length, hex validity, and zero-count checks; contains pure hex digits.
    Accept(&'a [u8]),
    /// Line was empty after optional trimming (not counted as malformed).
    Empty,
    /// Valid hex line filtered out by `--min-zeros` or `--max-zeros`.
    FilteredZeros,
    /// Line did not match the expected hex width (after optional `0x` stripping).
    MalformedLength,
    /// Line had the expected length but contained non-hex characters.
    MalformedHex,
}

impl FilterConfig {
    /// Whether any zero-count filter is active.
    #[inline(always)]
    pub fn has_zero_filter(&self) -> bool {
        self.max_zeros.is_some() || self.min_zeros.is_some()
    }

    /// Whether the O(1) fixed-offset fast path is safe to use (works with or without `--strip-0x`).
    #[inline(always)]
    pub fn allows_fast_path(&self) -> bool {
        !self.trim_whitespace
    }

    /// Check whether a precomputed `'0'` count passes optional `--min-zeros` / `--max-zeros`.
    #[inline(always)]
    pub fn check_zero_count(&self, zeros: u32) -> bool {
        if let Some(max_z) = self.max_zeros {
            if zeros > max_z {
                return false;
            }
        }
        if let Some(min_z) = self.min_zeros {
            if zeros < min_z {
                return false;
            }
        }
        true
    }

    /// Fast-path evaluation for an exact `hex_len`-byte candidate slice preceding `'\n'`.
    /// Returns `None` if an embedded `'\n'` or `'\r'` is found (caller must fall back).
    #[inline(always)]
    pub fn eval_fast<'a>(&self, candidate: &'a [u8]) -> Option<FilterVerdict<'a>> {
        let (zeros, has_eol, valid_hex) = scan_hex_zeros_and_eol(candidate);
        if has_eol {
            return None;
        }
        if !valid_hex {
            return Some(FilterVerdict::MalformedHex);
        }
        if self.has_zero_filter() && !self.check_zero_count(zeros) {
            return Some(FilterVerdict::FilteredZeros);
        }
        Some(FilterVerdict::Accept(candidate))
    }

    /// General-purpose line evaluation (handles `\r\n`, optional whitespace trim,
    /// optional `0x`/`0X` prefix stripping, length check, hex check, and zero-count filters).
    #[inline]
    pub fn eval_line<'a>(&self, mut line: &'a [u8], expected_hex_len: usize) -> FilterVerdict<'a> {
        if line.last() == Some(&b'\r') {
            line = &line[..line.len() - 1];
        }
        if self.trim_whitespace {
            line = trim_ascii_whitespace(line);
        }
        if line.is_empty() {
            return FilterVerdict::Empty;
        }
        if self.strip_0x
            && line.len() >= 2
            && line[0] == b'0'
            && (line[1] == b'x' || line[1] == b'X')
        {
            line = &line[2..];
        }
        if line.len() != expected_hex_len {
            return FilterVerdict::MalformedLength;
        }
        if !is_valid_hex(line) {
            return FilterVerdict::MalformedHex;
        }
        if self.has_zero_filter() {
            let zeros = count_zeros(line);
            if !self.check_zero_count(zeros) {
                return FilterVerdict::FilteredZeros;
            }
        }
        FilterVerdict::Accept(line)
    }

    /// Preprocess a raw line for `--hex-len auto` width detection.
    pub fn strip_for_autodetect<'a>(&self, mut line: &'a [u8]) -> &'a [u8] {
        if line.last() == Some(&b'\r') {
            line = &line[..line.len() - 1];
        }
        if self.trim_whitespace {
            line = trim_ascii_whitespace(line);
        }
        if self.strip_0x
            && line.len() >= 2
            && line[0] == b'0'
            && (line[1] == b'x' || line[1] == b'X')
        {
            line = &line[2..];
        }
        line
    }
}

#[inline]
fn trim_ascii_whitespace(mut s: &[u8]) -> &[u8] {
    while let Some(&first) = s.first() {
        if first.is_ascii_whitespace() {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = s.last() {
        if last.is_ascii_whitespace() {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_optional_filters() {
        let cfg = FilterConfig {
            max_zeros: Some(4),
            min_zeros: Some(1),
            strip_0x: true,
            trim_whitespace: true,
            strict: false,
        };
        assert_eq!(
            cfg.eval_line(b"  0x0000aaaa  \r", 8),
            FilterVerdict::Accept(b"0000aaaa")
        );
        assert_eq!(
            cfg.eval_line(b"0x00000aaa", 8),
            FilterVerdict::FilteredZeros
        );
        assert_eq!(
            cfg.eval_line(b"0xaaaaaaaa", 8),
            FilterVerdict::FilteredZeros
        );
        assert_eq!(cfg.eval_line(b"   \r", 8), FilterVerdict::Empty);
        assert_eq!(cfg.eval_line(b"0x1234", 8), FilterVerdict::MalformedLength);
        // Regression test for M1: invalid hex MUST NOT be misclassified as FilteredZeros!
        assert_eq!(cfg.eval_line(b"0x00000zzz", 8), FilterVerdict::MalformedHex);
        assert_eq!(cfg.eval_line(b"0xzzzzzzzz", 8), FilterVerdict::MalformedHex);
        assert_eq!(
            cfg.eval_fast(b"00000zzz"),
            Some(FilterVerdict::MalformedHex)
        );
        // Regression test for M1: invalid hex MUST NOT be misclassified as FilteredZeros!
        assert_eq!(cfg.eval_line(b"0x00000zzz", 8), FilterVerdict::MalformedHex);
        assert_eq!(cfg.eval_line(b"0xzzzzzzzz", 8), FilterVerdict::MalformedHex);
        assert_eq!(
            cfg.eval_fast(b"00000zzz"),
            Some(FilterVerdict::MalformedHex)
        );
    }

    #[test]
    fn test_default_filter_keeps_all_zeros() {
        let cfg = FilterConfig::default();
        assert_eq!(
            cfg.eval_line(b"00000000", 8),
            FilterVerdict::Accept(b"00000000")
        );
    }
}
