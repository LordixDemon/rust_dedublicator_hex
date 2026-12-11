//! Typed, decoupled configuration structs for `rust_dedublicator_hex`.

use std::path::PathBuf;

pub const MIN_HEX_LEN: usize = 8;
pub const MAX_HEX_LEN: usize = 512;
pub const MAX_WORKERS: usize = 1024;
pub const MAX_PARSERS: usize = 256;

/// Hex width specification (number of ASCII hex characters per record, excluding optional `0x`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HexWidth {
    /// Detect width automatically from the first valid hex line in the input.
    Auto,
    /// Fixed even number of hex characters (`MIN_HEX_LEN..=MAX_HEX_LEN`).
    Fixed(usize),
}

/// Action taken if the in-RAM set reaches its configured capacity limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnFullPolicy {
    /// Freeze the set read-only and spill non-matching records to `overflow_path`.
    Spill,
    /// Freeze the set read-only, count non-matching records, and discard them.
    Drop,
    /// Stop reading immediately upon reaching capacity and dump what is in RAM.
    Stop,
    /// Abort with an error if the dataset exceeds RAM capacity.
    Error,
}

/// Optional input filtering and normalization rules.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FilterConfig {
    /// Skip records containing strictly MORE than `N` `'0'` hex characters.
    pub max_zeros: Option<u32>,
    /// Skip records containing strictly FEWER than `N` `'0'` hex characters.
    pub min_zeros: Option<u32>,
    /// Strip optional leading `0x` / `0X` prefix before validating hex width.
    pub strip_0x: bool,
    /// Trim leading and trailing ASCII whitespace on each line.
    pub trim_whitespace: bool,
    /// Fail immediately on the first malformed line instead of skipping it.
    pub strict: bool,
}

/// Optional output formatting options.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OutputFormatConfig {
    /// Emit uppercase hex (`A-F`) instead of lowercase (`a-f`).
    pub uppercase: bool,
    /// Prepend `0x` to every emitted line.
    pub prefix_0x: bool,
    /// Append to `--unique` instead of truncating it.
    pub append_unique: bool,
    /// Append to `--overflow` instead of truncating it.
    pub append_overflow: bool,
}

/// Memory budget and Linux allocator tuning knobs.
#[derive(Clone, Copy, Debug)]
pub struct MemoryConfig {
    /// Explicit RAM budget in binary GiB (`None` = auto-detect fraction of available RAM).
    pub ram_gib: Option<f64>,
    /// Fraction of available RAM used when `ram_gib` is `None` (default `0.50`).
    pub auto_ram_fraction: f64,
    /// Explicit GiB reserved inside the RAM budget for streaming I/O buffers.
    /// `None` uses a smooth default `min(2.0, ram_gib * 0.10)`.
    pub buffer_reserve_gib: Option<f64>,
    /// Target SwissTable load factor (`0.10..=0.90`) at which the set freezes.
    pub load_factor: f64,
    /// Optional explicit freeze threshold in unique items.
    pub max_items_override: Option<u64>,
    /// Request 2 MiB Transparent Huge Pages (`MADV_HUGEPAGE`) on large mappings.
    pub use_thp: bool,
    /// Apply `mbind(MPOL_INTERLEAVE)` across allowed NUMA nodes on multi-node hosts.
    pub numa_interleave: bool,
    /// Touch key pages upfront so physical RAM is committed before streaming.
    pub prefault: bool,
}

impl Default for MemoryConfig {
    fn default() -> Self {
        Self {
            ram_gib: None,
            auto_ram_fraction: 0.50,
            buffer_reserve_gib: None,
            load_factor: 0.875,
            max_items_override: None,
            use_thp: true,
            numa_interleave: true,
            prefault: true,
        }
    }
}

/// Streaming I/O, threading, and reporting knobs.
#[derive(Clone, Copy, Debug)]
pub struct RuntimeConfig {
    pub num_workers: usize,
    pub num_parsers: usize,
    pub read_chunk_bytes: usize,
    pub batch_size: usize,
    pub use_fadvise: bool,
    pub progress_secs: u64,
    pub quiet: bool,
    pub json_summary: bool,
    pub dry_run: bool,
}

/// Complete deduplication job specification.
#[derive(Clone, Debug)]
pub struct PipelineConfig {
    pub input_path: PathBuf,
    pub overflow_path: Option<PathBuf>,
    pub unique_path: Option<PathBuf>,
    pub hex_width: HexWidth,
    pub on_full: OnFullPolicy,
    pub filter: FilterConfig,
    pub output_format: OutputFormatConfig,
    pub memory: MemoryConfig,
    pub runtime: RuntimeConfig,
}
