//! Command-line argument parsing (OsString-safe, supports `--flag=value` and `--`),
//! validation, defaults, and English `--help`.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use crate::config::{
    FilterConfig, HexWidth, MemoryConfig, OnFullPolicy, OutputFormatConfig, PipelineConfig,
    RuntimeConfig, MAX_HEX_LEN, MAX_PARSERS, MAX_WORKERS, MIN_HEX_LEN,
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const DEFAULT_READ_CHUNK_MIB: usize = 16;
const DEFAULT_BATCH_SIZE: usize = 4096;
const DEFAULT_PROGRESS_SECS: u64 = 5;

pub enum CliAction {
    Run(Box<PipelineConfig>),
    ExitOk,
}

pub fn print_help() {
    print!(
        r#"rust_dedublicator_hex {VERSION}
Universal high-throughput bounded-RAM streaming deduplicator for fixed-width hex datasets.

ARCHITECTURE
    Phase 1 (FILL):   Stream input in large chunks, validate hex & apply optional filters,
                      decode fixed-width hex into K raw bytes, apply a lossless bijection,
                      and deduplicate inside a fixed-budget 65,536-shard SwissTable
                      ((K - 1) B/slot, 2 MiB THP, multi-NUMA interleaved).
    Phase 2 (FULL):   When the in-RAM set reaches capacity, execute --on-full:
                        spill -> freeze read-only and write non-matching lines to --overflow
                        drop  -> freeze read-only and discard/count non-matching lines
                        stop  -> stop reading immediately and proceed to Phase 3
                        error -> abort with non-zero exit status (no partial --unique written)
    Phase 3 (DUMP):   If --unique is set, dump all deduplicated items from RAM to --unique.

USAGE
    rust_dedublicator_hex -i <INPUT> [OPTIONS]
    rust_dedublicator_hex [OPTIONS] [--] <INPUT>

INPUT / OUTPUT
    <INPUT>, -i, --input <PATH> Input file or pipe/FIFO (newline-delimited fixed-width hex)
    -2, --unique <PATH>         Phase 3 deduplicated output (omit for stats-only mode)
    -1, --overflow <PATH>       Phase 2 non-matching spill output (strictly disjoint from unique)
        --on-full <MODE>        Policy when RAM set fills: spill|drop|stop|error
                                [default: spill if --overflow is set, else error]
        --append-unique         Append to --unique instead of truncating
        --append-overflow       Append to --overflow instead of truncating

HEX FORMAT & OPTIONAL FILTERS
    -l, --hex-len <auto|INT>    Hex width in chars (even {MIN_HEX_LEN}..={MAX_HEX_LEN}, e.g. 32, 40, 64, 128)
                                [default: auto]
        --strip-0x, --input-0x  Accept and strip optional leading 0x / 0X on input (bare hex also accepted)
        --prefix-0x, --output-0x Prepend 0x prefix to every written output line (unique & overflow)
        --uppercase             Emit uppercase hex (A-F) instead of lowercase (a-f)
        --trim                  Trim leading and trailing ASCII whitespace on each line
        --max-zeros <INT>       Skip valid hex lines with MORE than N '0' chars [default: off]
        --min-zeros <INT>       Skip valid hex lines with FEWER than N '0' chars [default: off]
        --strict                Abort on first malformed line instead of skipping it

MEMORY & HASH TABLE
    -m, --ram-gib <FLOAT>       Total RAM budget in binary GiB (1024^3) [default: auto 50% RAM]
        --ram-gb <FLOAT>        Total RAM budget in decimal GB (10^9) (last of --ram-gib/--ram-gb wins)
        --auto-ram-pct <FLOAT>  Percent of available RAM when budget omitted (1..=95) [default: 50]
        --reserve-gib <FLOAT>   RAM reserved for I/O buffers inside budget [default: min(2.0, 10% RAM)]
        --load-factor <FLOAT>   Freeze hash table at load factor 0.10..=0.90 [default: 0.875]
        --max-items <INT>       Override freeze threshold with an exact unique item count
        --no-thp                Disable 2 MiB Transparent Huge Pages (MADV_HUGEPAGE)
        --no-numa-interleave    Disable multi-NUMA page interleaving (MPOL_INTERLEAVE)
        --no-prefault           Skip upfront page prefaulting of key slabs

RUNTIME & REPORTING
    -w, --workers <INT>         Shard worker threads (power of 2, 1..={MAX_WORKERS}) [default: auto]
    -p, --parsers <INT>         Input parser threads (1..={MAX_PARSERS}) [default: auto]
        --read-chunk-mib <INT>  Sequential reader chunk size in MiB (1..=512) [default: {DEFAULT_READ_CHUNK_MIB}]
        --batch-size <INT>      Keys per parser-to-worker batch (64..=65536) [default: {DEFAULT_BATCH_SIZE}]
        --no-fadvise            Disable posix_fadvise sequential / page-cache hints
        --progress-secs <INT>   Progress log interval in seconds (0 disables) [default: {DEFAULT_PROGRESS_SECS}]
        --json                  Print final summary as JSON to stdout
        --dry-run               Detect width, print memory/capacity plan, and exit without running
    -q, --quiet                 Suppress banner, progress logs, and human summary on stderr
    -V, --version               Print version information and exit
    -h, --help                  Print this help message and exit

EXAMPLES
    # 1) Deduplicate a terabyte 64-hex dataset with 500 GiB RAM, spilling overflow & filtering zeros:
    rust_dedublicator_hex -i addresses.txt -1 overflow.txt -2 unique.txt --ram-gib 500 --max-zeros 40

    # 2) Second pass on overflow directly appending into unique.txt:
    rust_dedublicator_hex -i overflow.txt -2 unique.txt --append-unique --ram-gib 60

    # 3) Deduplicate 0x-prefixed 40-hex EVM addresses with auto width and uppercase output:
    rust_dedublicator_hex evm.txt -2 evm_unique.txt --strip-0x --trim --prefix-0x --uppercase

    # 4) Count unique SHA-256 hashes from a compressed stream (stats-only JSON):
    rust_dedublicator_hex <(zcat hashes.txt.gz) --ram-gib 32 --json --quiet

    # 5) Preview capacity and memory plan without allocating RAM:
    rust_dedublicator_hex addresses.txt --ram-gib 500 --dry-run
"#
    );
}

pub fn default_parallelism() -> (usize, usize) {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(16);
    let workers = if cpus >= 32 {
        32
    } else if cpus >= 16 {
        16
    } else {
        let mut p = 1usize;
        while p * 2 <= cpus {
            p *= 2;
        }
        p
    };
    let parsers = if cpus >= 32 {
        8
    } else if cpus >= 8 {
        4
    } else {
        2.min(cpus.max(1))
    };
    (workers, parsers)
}

pub fn parse_args() -> Result<CliAction, String> {
    parse_args_from(std::env::args_os().skip(1))
}

pub fn parse_args_from<I, S>(iter: I) -> Result<CliAction, String>
where
    I: IntoIterator<Item = S>,
    S: Into<OsString>,
{
    let (default_workers, default_parsers) = default_parallelism();

    let mut input_path: Option<PathBuf> = None;
    let mut overflow_path: Option<PathBuf> = None;
    let mut unique_path: Option<PathBuf> = None;
    let mut hex_width = HexWidth::Auto;
    let mut on_full_explicit: Option<OnFullPolicy> = None;

    let mut filter = FilterConfig::default();
    let mut output_format = OutputFormatConfig::default();
    let mut memory = MemoryConfig::default();
    let mut runtime = RuntimeConfig {
        num_workers: default_workers,
        num_parsers: default_parsers,
        read_chunk_bytes: DEFAULT_READ_CHUNK_MIB * 1024 * 1024,
        batch_size: DEFAULT_BATCH_SIZE,
        use_fadvise: true,
        progress_secs: DEFAULT_PROGRESS_SECS,
        quiet: false,
        json_summary: false,
        dry_run: false,
    };

    let mut args = iter.into_iter().map(Into::into);
    let mut positional_only = false;

    while let Some(raw_arg) = args.next() {
        if positional_only {
            if input_path.is_none() {
                input_path = Some(PathBuf::from(raw_arg));
                continue;
            }
            return Err(format!(
                "unexpected positional argument: {:?} (try --help)",
                raw_arg
            ));
        }

        if raw_arg == OsStr::new("--") {
            positional_only = true;
            continue;
        }

        // Split `--flag=value` while preserving non-UTF-8 paths in `value`.
        let (flag_str, inline_val): (String, Option<OsString>) = if let Some(s) = raw_arg.to_str() {
            if s.starts_with("--") {
                if let Some((k, v)) = s.split_once('=') {
                    (k.to_string(), Some(OsString::from(v)))
                } else {
                    (s.to_string(), None)
                }
            } else {
                (s.to_string(), None)
            }
        } else {
            // Non-UTF-8 OsString: either `--flag=<non-utf8-path>` or a positional path.
            if let Some((k, v)) = split_os_long_eq(&raw_arg) {
                (k, Some(v))
            } else if input_path.is_none() && !os_starts_with_dash(&raw_arg) {
                input_path = Some(PathBuf::from(raw_arg));
                continue;
            } else {
                return Err(format!("unknown argument: {:?} (try --help)", raw_arg));
            }
        };

        match flag_str.as_str() {
            "-h" | "--help" => {
                reject_inline(&flag_str, &inline_val)?;
                print_help();
                return Ok(CliAction::ExitOk);
            }
            "-V" | "--version" => {
                reject_inline(&flag_str, &inline_val)?;
                println!("rust_dedublicator_hex {VERSION}");
                return Ok(CliAction::ExitOk);
            }
            "-i" | "--input" => {
                input_path = Some(PathBuf::from(take_os_val(
                    &mut args, &flag_str, inline_val,
                )?));
            }
            "-1" | "--overflow" => {
                overflow_path = Some(PathBuf::from(take_os_val(
                    &mut args, &flag_str, inline_val,
                )?));
            }
            "-2" | "--unique" => {
                unique_path = Some(PathBuf::from(take_os_val(
                    &mut args, &flag_str, inline_val,
                )?));
            }
            "--on-full" => {
                let raw = take_str_val(&mut args, &flag_str, inline_val)?;
                on_full_explicit = Some(match raw.as_str() {
                    "spill" => OnFullPolicy::Spill,
                    "drop" => OnFullPolicy::Drop,
                    "stop" => OnFullPolicy::Stop,
                    "error" => OnFullPolicy::Error,
                    other => {
                        return Err(format!(
                            "invalid --on-full value '{other}' (expected spill|drop|stop|error)"
                        ))
                    }
                });
            }
            "--append-unique" => {
                reject_inline(&flag_str, &inline_val)?;
                output_format.append_unique = true;
            }
            "--append-overflow" => {
                reject_inline(&flag_str, &inline_val)?;
                output_format.append_overflow = true;
            }

            "-l" | "--hex-len" => {
                let raw = take_str_val(&mut args, &flag_str, inline_val)?;
                if raw.eq_ignore_ascii_case("auto") {
                    hex_width = HexWidth::Auto;
                } else {
                    let n: usize = raw.parse().map_err(|_| {
                        format!("invalid --hex-len '{raw}' (expected auto or even int)")
                    })?;
                    if !(MIN_HEX_LEN..=MAX_HEX_LEN).contains(&n) || !n.is_multiple_of(2) {
                        return Err(format!(
                            "--hex-len must be an even integer in {MIN_HEX_LEN}..={MAX_HEX_LEN}"
                        ));
                    }
                    hex_width = HexWidth::Fixed(n);
                }
            }
            "--strip-0x" | "--input-0x" => {
                reject_inline(&flag_str, &inline_val)?;
                filter.strip_0x = true;
            }
            "--trim" => {
                reject_inline(&flag_str, &inline_val)?;
                filter.trim_whitespace = true;
            }
            "--max-zeros" => {
                filter.max_zeros = Some(parse_u32(&mut args, &flag_str, inline_val)?);
            }
            "--min-zeros" => {
                filter.min_zeros = Some(parse_u32(&mut args, &flag_str, inline_val)?);
            }
            "--strict" => {
                reject_inline(&flag_str, &inline_val)?;
                filter.strict = true;
            }
            "--prefix-0x" | "--output-0x" | "--add-0x" => {
                reject_inline(&flag_str, &inline_val)?;
                output_format.prefix_0x = true;
            }
            "--uppercase" => {
                reject_inline(&flag_str, &inline_val)?;
                output_format.uppercase = true;
            }

            "-m" | "--ram-gib" => {
                let v = parse_pos_f64(&mut args, &flag_str, inline_val)?;
                memory.ram_gib = Some(v);
            }
            "--ram-gb" => {
                let v = parse_pos_f64(&mut args, &flag_str, inline_val)?;
                memory.ram_gib = Some(v * 1e9 / (1024.0 * 1024.0 * 1024.0));
            }
            "--auto-ram-pct" => {
                let v = parse_pos_f64(&mut args, &flag_str, inline_val)?;
                if !(1.0..=95.0).contains(&v) {
                    return Err("--auto-ram-pct must be between 1 and 95".into());
                }
                memory.auto_ram_fraction = v / 100.0;
            }
            "--reserve-gib" => {
                let raw = take_str_val(&mut args, &flag_str, inline_val)?;
                let v: f64 = raw
                    .parse()
                    .map_err(|_| format!("invalid float for {flag_str}"))?;
                if !v.is_finite() || v < 0.0 {
                    return Err("--reserve-gib must be >= 0".into());
                }
                memory.buffer_reserve_gib = Some(v);
            }
            "--load-factor" => {
                let v = parse_pos_f64(&mut args, &flag_str, inline_val)?;
                if !(0.10..=0.90).contains(&v) {
                    return Err("--load-factor must be between 0.10 and 0.90".into());
                }
                memory.load_factor = v;
            }
            "--max-items" => {
                let raw = take_str_val(&mut args, &flag_str, inline_val)?;
                let v: u64 = raw
                    .parse()
                    .map_err(|_| format!("invalid integer for {flag_str}"))?;
                if v == 0 {
                    return Err("--max-items must be >= 1".into());
                }
                memory.max_items_override = Some(v);
            }
            "--no-thp" => {
                reject_inline(&flag_str, &inline_val)?;
                memory.use_thp = false;
            }
            "--no-numa-interleave" => {
                reject_inline(&flag_str, &inline_val)?;
                memory.numa_interleave = false;
            }
            "--no-prefault" => {
                reject_inline(&flag_str, &inline_val)?;
                memory.prefault = false;
            }

            "-w" | "--workers" => {
                let v = parse_usize(&mut args, &flag_str, inline_val)?;
                if !v.is_power_of_two() || v > MAX_WORKERS {
                    return Err(format!(
                        "--workers must be a power of 2 in 1..={MAX_WORKERS}"
                    ));
                }
                runtime.num_workers = v;
            }
            "-p" | "--parsers" => {
                let v = parse_usize(&mut args, &flag_str, inline_val)?;
                if !(1..=MAX_PARSERS).contains(&v) {
                    return Err(format!("--parsers must be in 1..={MAX_PARSERS}"));
                }
                runtime.num_parsers = v;
            }
            "--read-chunk-mib" => {
                let v = parse_usize(&mut args, &flag_str, inline_val)?;
                if !(1..=512).contains(&v) {
                    return Err("--read-chunk-mib must be in 1..=512".into());
                }
                runtime.read_chunk_bytes = v * 1024 * 1024;
            }
            "--batch-size" => {
                let v = parse_usize(&mut args, &flag_str, inline_val)?;
                if !(64..=65_536).contains(&v) {
                    return Err("--batch-size must be in 64..=65536".into());
                }
                runtime.batch_size = v;
            }
            "--no-fadvise" => {
                reject_inline(&flag_str, &inline_val)?;
                runtime.use_fadvise = false;
            }
            "--progress-secs" => {
                let raw = take_str_val(&mut args, &flag_str, inline_val)?;
                runtime.progress_secs = raw
                    .parse()
                    .map_err(|_| format!("invalid integer for {flag_str}"))?;
            }
            "--json" => {
                reject_inline(&flag_str, &inline_val)?;
                runtime.json_summary = true;
            }
            "--dry-run" => {
                reject_inline(&flag_str, &inline_val)?;
                runtime.dry_run = true;
            }
            "-q" | "--quiet" => {
                reject_inline(&flag_str, &inline_val)?;
                runtime.quiet = true;
            }

            other if !other.starts_with('-') && input_path.is_none() => {
                input_path = Some(PathBuf::from(raw_arg));
            }
            other => {
                return Err(format!("unknown argument: {other} (try --help)"));
            }
        }
    }

    let Some(input_path) = input_path else {
        return Err("missing required input file (pass <INPUT> or -i <PATH>; try --help)".into());
    };

    if let (Some(min_z), Some(max_z)) = (filter.min_zeros, filter.max_zeros) {
        if min_z > max_z {
            return Err(format!(
                "--min-zeros ({min_z}) cannot exceed --max-zeros ({max_z})"
            ));
        }
    }

    let on_full = match on_full_explicit {
        Some(p) => p,
        None if overflow_path.is_some() => OnFullPolicy::Spill,
        None => OnFullPolicy::Error,
    };

    if on_full == OnFullPolicy::Spill && overflow_path.is_none() {
        return Err("--on-full spill requires -1/--overflow <PATH>".into());
    }
    if on_full != OnFullPolicy::Spill && overflow_path.is_some() {
        return Err(format!(
            "-1/--overflow cannot be used with --on-full {on_full:?} (omit -1 or use --on-full spill)"
        ));
    }

    Ok(CliAction::Run(Box::new(PipelineConfig {
        input_path,
        overflow_path,
        unique_path,
        hex_width,
        on_full,
        filter,
        output_format,
        memory,
        runtime,
    })))
}

fn split_os_long_eq(raw: &OsStr) -> Option<(String, OsString)> {
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    let bytes = raw.as_bytes();
    if !bytes.starts_with(b"--") {
        return None;
    }
    let eq = bytes.iter().position(|&b| b == b'=')?;
    let key = std::str::from_utf8(&bytes[..eq]).ok()?.to_string();
    let val = OsString::from_vec(bytes[eq + 1..].to_vec());
    Some((key, val))
}

fn os_starts_with_dash(raw: &OsStr) -> bool {
    use std::os::unix::ffi::OsStrExt;
    raw.as_bytes().starts_with(b"-")
}

fn reject_inline(flag: &str, inline: &Option<OsString>) -> Result<(), String> {
    if inline.is_some() {
        return Err(format!("flag {flag} does not accept a value"));
    }
    Ok(())
}

fn take_os_val(
    args: &mut impl Iterator<Item = OsString>,
    flag: &str,
    inline: Option<OsString>,
) -> Result<OsString, String> {
    match inline {
        Some(v) => Ok(v),
        None => args
            .next()
            .ok_or_else(|| format!("missing value for {flag}")),
    }
}

fn take_str_val(
    args: &mut impl Iterator<Item = OsString>,
    flag: &str,
    inline: Option<OsString>,
) -> Result<String, String> {
    let os = take_os_val(args, flag, inline)?;
    os.into_string()
        .map_err(|_| format!("non-UTF-8 value for {flag}"))
}

fn parse_pos_f64(
    args: &mut impl Iterator<Item = OsString>,
    flag: &str,
    inline: Option<OsString>,
) -> Result<f64, String> {
    let raw = take_str_val(args, flag, inline)?;
    let v: f64 = raw
        .parse()
        .map_err(|_| format!("invalid float for {flag}"))?;
    if !v.is_finite() || v <= 0.0 {
        return Err(format!("{flag} must be a positive number"));
    }
    Ok(v)
}

fn parse_usize(
    args: &mut impl Iterator<Item = OsString>,
    flag: &str,
    inline: Option<OsString>,
) -> Result<usize, String> {
    take_str_val(args, flag, inline)?
        .parse()
        .map_err(|_| format!("invalid integer for {flag}"))
}

fn parse_u32(
    args: &mut impl Iterator<Item = OsString>,
    flag: &str,
    inline: Option<OsString>,
) -> Result<u32, String> {
    take_str_val(args, flag, inline)?
        .parse()
        .map_err(|_| format!("invalid integer for {flag}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_requires_input_and_spill_validation() {
        assert!(parse_args_from::<_, &str>([]).is_err());
        assert!(parse_args_from(["in.txt", "--on-full", "spill"]).is_err());
        // Regression M3: reject -1 with non-spill policy
        assert!(parse_args_from(["in.txt", "-1", "ovf.txt", "--on-full=drop"]).is_err());
    }

    #[test]
    fn test_universal_optional_flags_and_equals_syntax() {
        let act = parse_args_from([
            "--unique=uniq.txt",
            "--append-unique",
            "--hex-len=40",
            "--strip-0x",
            "--trim",
            "--prefix-0x",
            "--uppercase",
            "--max-zeros=20",
            "--min-zeros=2",
            "--ram-gb=500",
            "--no-thp",
            "--no-numa-interleave",
            "--no-prefault",
            "--no-fadvise",
            "--on-full=stop",
            "--json",
            "--dry-run",
            "-q",
            "--",
            "-leading-dash-file.txt",
        ])
        .expect("valid args");

        match act {
            CliAction::Run(cfg) => {
                assert_eq!(cfg.input_path, PathBuf::from("-leading-dash-file.txt"));
                assert_eq!(cfg.overflow_path, None);
                assert_eq!(cfg.unique_path, Some(PathBuf::from("uniq.txt")));
                assert_eq!(cfg.hex_width, HexWidth::Fixed(40));
                assert_eq!(cfg.on_full, OnFullPolicy::Stop);
                assert_eq!(cfg.filter.min_zeros, Some(2));
                assert_eq!(cfg.filter.max_zeros, Some(20));
                assert!(cfg.filter.strip_0x);
                assert!(cfg.filter.trim_whitespace);
                assert!(cfg.output_format.prefix_0x);
                assert!(cfg.output_format.uppercase);
                assert!(cfg.output_format.append_unique);
                assert!(!cfg.memory.use_thp);
                assert!(!cfg.memory.numa_interleave);
                assert!(!cfg.memory.prefault);
                assert!(!cfg.runtime.use_fadvise);
                assert!(cfg.runtime.json_summary);
                assert!(cfg.runtime.dry_run);
                assert!(cfg.runtime.quiet);
            }
            CliAction::ExitOk => panic!("expected Run"),
        }
    }

    #[test]
    fn test_invalid_arguments_rejected() {
        assert!(parse_args_from(["in.txt", "-l", "63"]).is_err());
        assert!(parse_args_from(["in.txt", "-l", "4"]).is_err());
        assert!(parse_args_from(["in.txt", "--min-zeros", "10", "--max-zeros", "5"]).is_err());
        assert!(parse_args_from(["in.txt", "-w", "12"]).is_err());
        assert!(parse_args_from(["in.txt", "-w", "2048"]).is_err());
        assert!(parse_args_from(["in.txt", "--load-factor", "0.95"]).is_err());
        assert!(parse_args_from(["in.txt", "--quiet=true"]).is_err());
    }
}
