//! Streaming line-aligned input file reader with optional `posix_fadvise`,
//! non-seeking `--hex-len auto` detection (works on pipes/FIFOs), and safe
//! handling of overlong lines (`> read_chunk_bytes`).

use std::fs::File;
use std::io::Read;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, SyncSender};

use crate::config::{FilterConfig, MAX_HEX_LEN, MIN_HEX_LEN};
use crate::hex::is_valid_hex;
use crate::pipeline::SharedStats;
use crate::sys::fadvise_dontneed;

const FADVISE_WINDOW_BYTES: u64 = 256 * 1024 * 1024;
const AUTODETECT_PEEK_BYTES: usize = 1024 * 1024;

/// Result of non-seeking prefix inspection for `--hex-len auto`.
pub struct PrefetchedInput {
    pub hex_len: Option<usize>,
    pub prefix: Vec<u8>,
    pub eof: bool,
}

/// Inspect up to the first 1 MiB of `file` without calling `seek()` (so pipes/FIFOs work),
/// never inspecting an incomplete line truncated at the 1 MiB peek boundary.
pub fn autodetect_hex_len(
    file: &mut File,
    filter: FilterConfig,
) -> Result<PrefetchedInput, String> {
    let mut prefix = vec![0u8; AUTODETECT_PEEK_BYTES];
    let mut read_total = 0usize;
    let mut eof = false;

    while read_total < prefix.len() {
        match file.read(&mut prefix[read_total..]) {
            Ok(0) => {
                eof = true;
                break;
            }
            Ok(n) => read_total += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(format!("failed reading input for --hex-len auto: {e}")),
        }
    }
    prefix.truncate(read_total);

    if read_total == 0 {
        return Ok(PrefetchedInput {
            hex_len: None,
            prefix,
            eof: true,
        });
    }

    // If not at EOF, only scan complete lines ending in '\n' so a line cut at 1 MiB
    // cannot produce a false width.
    let scan_slice = if eof {
        &prefix[..]
    } else if let Some(last_nl) = prefix.iter().rposition(|&b| b == b'\n') {
        &prefix[..last_nl]
    } else {
        &[]
    };

    let mut saw_0x_prefix = false;
    for raw_line in scan_slice.split(|&b| b == b'\n') {
        let cleaned = filter.strip_for_autodetect(raw_line);
        if cleaned.is_empty() {
            continue;
        }
        if !filter.strip_0x
            && cleaned.len() >= 2
            && cleaned[0] == b'0'
            && (cleaned[1] == b'x' || cleaned[1] == b'X')
        {
            saw_0x_prefix = true;
        }
        let len = cleaned.len();
        if (MIN_HEX_LEN..=MAX_HEX_LEN).contains(&len)
            && len.is_multiple_of(2)
            && is_valid_hex(cleaned)
        {
            return Ok(PrefetchedInput {
                hex_len: Some(len),
                prefix,
                eof,
            });
        }
    }

    if saw_0x_prefix {
        return Err(
            "could not auto-detect hex width: input lines start with '0x'/'0X' — pass --strip-0x (or --input-0x)"
                .into(),
        );
    }

    Err(format!(
        "could not auto-detect an even hex width ({MIN_HEX_LEN}..={MAX_HEX_LEN} chars) in the first 1 MiB; pass --hex-len <N> (and --strip-0x / --trim if needed)"
    ))
}

#[derive(Clone, Copy)]
pub struct ReaderSpec {
    pub chunk_bytes: usize,
    pub use_fadvise: bool,
    pub strict: bool,
}

/// Stream `file` (prepending any `initial_prefix` from autodetect) in line-aligned chunks
/// to a single shared parser queue (`chunk_tx`). Overlong lines without `'\n'` within
/// `chunk_bytes` are discarded atomically up to their terminating `'\n'` so their tail can
/// never be misinterpreted as a valid hex key.
pub fn run_reader(
    mut file: File,
    mut initial_prefix: Vec<u8>,
    initial_eof: bool,
    spec: ReaderSpec,
    chunk_tx: &SyncSender<Vec<u8>>,
    recycle_rx: &Receiver<Vec<u8>>,
    stats: &SharedStats,
) -> Result<(), String> {
    let mut prefix_pos = 0usize;
    let mut file_eof = initial_eof;
    let mut carry: Vec<u8> = Vec::with_capacity(512);
    let mut discarding_overlong = false;
    let mut total_read = 0u64;
    let mut advised_offset = 0u64;

    loop {
        if stats.stop_early.load(Ordering::Acquire) {
            break;
        }

        let mut buf = recycle_rx
            .try_recv()
            .unwrap_or_else(|_| Vec::with_capacity(spec.chunk_bytes));
        buf.clear();
        if !carry.is_empty() {
            buf.extend_from_slice(&carry);
            carry.clear();
        }

        let mut filled = buf.len();
        // First drain any prefetched bytes from autodetect_hex_len.
        if prefix_pos < initial_prefix.len() && filled < spec.chunk_bytes {
            let take = (spec.chunk_bytes - filled).min(initial_prefix.len() - prefix_pos);
            buf.extend_from_slice(&initial_prefix[prefix_pos..prefix_pos + take]);
            prefix_pos += take;
            filled += take;
            total_read += take as u64;
            stats.bytes_read.store(total_read, Ordering::Relaxed);
            if prefix_pos == initial_prefix.len() {
                initial_prefix = Vec::new();
                prefix_pos = 0;
            }
        }

        // Fill remainder of chunk from file.
        if filled < spec.chunk_bytes && !file_eof {
            buf.resize(spec.chunk_bytes, 0);
            while filled < spec.chunk_bytes {
                match file.read(&mut buf[filled..]) {
                    Ok(0) => {
                        file_eof = true;
                        break;
                    }
                    Ok(n) => {
                        filled += n;
                        total_read += n as u64;
                        stats.bytes_read.store(total_read, Ordering::Relaxed);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        stats.abort_dump.store(true, Ordering::Release);
                        stats.stop_early.store(true, Ordering::Release);
                        return Err(format!("read error on input file: {e}"));
                    }
                }
            }
            buf.truncate(filled);
        }

        let eof = file_eof && prefix_pos >= initial_prefix.len();

        if spec.use_fadvise && total_read > advised_offset + FADVISE_WINDOW_BYTES * 2 {
            let drop_to = total_read - FADVISE_WINDOW_BYTES;
            fadvise_dontneed(&file, advised_offset, drop_to - advised_offset);
            advised_offset = drop_to;
        }

        // If we are discarding the tail of an overlong line (> chunk_bytes), skip through its '\n'.
        if discarding_overlong {
            if let Some(nl) = buf.iter().position(|&b| b == b'\n') {
                buf.drain(..=nl);
                discarding_overlong = false;
            } else {
                buf.clear();
                if eof {
                    break;
                }
                continue;
            }
        }

        if !eof && !buf.is_empty() {
            if let Some(nl) = buf.iter().rposition(|&b| b == b'\n') {
                if nl + 1 < buf.len() {
                    carry.extend_from_slice(&buf[nl + 1..]);
                    buf.truncate(nl + 1);
                }
            } else {
                // Entire chunk (>= 1 MiB) contained no '\n': single malformed overlong line.
                stats.total_lines.fetch_add(1, Ordering::Relaxed);
                stats.bad_lines.fetch_add(1, Ordering::Relaxed);
                if spec.strict {
                    stats.abort_dump.store(true, Ordering::Release);
                    stats.stop_early.store(true, Ordering::Release);
                    return Err(format!(
                        "strict mode: input line exceeds read chunk size ({} bytes)",
                        spec.chunk_bytes
                    ));
                }
                discarding_overlong = true;
                buf.clear();
                continue;
            }
        }

        if !buf.is_empty() && chunk_tx.send(buf).is_err() {
            if stats.stop_early.load(Ordering::Acquire) {
                break;
            }
            return Err("parser channel closed unexpectedly".to_string());
        }

        if eof {
            break;
        }
    }

    if spec.use_fadvise && total_read > advised_offset {
        fadvise_dontneed(&file, advised_offset, total_read - advised_offset);
    }
    Ok(())
}
