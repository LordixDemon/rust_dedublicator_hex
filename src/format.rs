//! Human-readable formatting helpers and dependency-free JSON summary serialization.

use crate::pipeline::RunSummary;

/// Format an integer with underscore thousand separators (`15_092_942_605`).
pub fn fmt_num(n: u64) -> String {
    let s = n.to_string();
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 && (bytes.len() - i).is_multiple_of(3) {
            out.push('_');
        }
        out.push(b as char);
    }
    out
}

/// Format seconds into `XhYYmZZs` / `YmZZs` / `Zs`.
pub fn fmt_duration(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h}h{m:02}m{s:02}s")
    } else if m > 0 {
        format!("{m}m{s:02}s")
    } else {
        format!("{s}s")
    }
}

/// Serialize a [`RunSummary`] as compact JSON without external crates.
pub fn summary_to_json(s: &RunSummary) -> String {
    format!(
        concat!(
            "{{",
            "\"hex_len\":{},",
            "\"key_bytes\":{},",
            "\"input_bytes\":{},",
            "\"bytes_read\":{},",
            "\"total_lines\":{},",
            "\"filtered_zeros\":{},",
            "\"malformed_lines\":{},",
            "\"unique_in_set\":{},",
            "\"duplicates_dropped\":{},",
            "\"overflow_lines\":{},",
            "\"overflow_bytes\":{},",
            "\"unique_dumped\":{},",
            "\"unique_bytes\":{},",
            "\"froze\":{},",
            "\"stopped_early\":{},",
            "\"alloc_secs\":{:.3},",
            "\"stream_secs\":{:.3},",
            "\"dump_secs\":{:.3},",
            "\"total_secs\":{:.3}",
            "}}"
        ),
        s.hex_len,
        s.key_bytes,
        s.input_bytes,
        s.bytes_read,
        s.total_lines,
        s.skipped_zeros,
        s.bad_lines,
        s.unique_in_set,
        s.duplicates_dropped,
        s.overflow_written,
        s.overflow_bytes,
        s.unique_dumped,
        s.unique_bytes,
        s.froze,
        s.stopped_early,
        s.alloc_secs,
        s.stream_secs,
        s.dump_secs,
        s.total_secs,
    )
}
