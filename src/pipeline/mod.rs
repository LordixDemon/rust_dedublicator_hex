//! High-level 3-phase streaming deduplication orchestrator with cancelable phase gates,
//! root-cause error preservation, file aliasing protection, and clean teardown on all paths.

mod parser;
mod progress;
mod reader;
mod worker;
mod writer;

use std::fs::File;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::config::{HexWidth, OnFullPolicy, PipelineConfig};
use crate::format::{fmt_num, summary_to_json};
use crate::pipeline::parser::{spawn_parsers, BatchRecyclePool, ParserSpec, SharedChunkRx};
use crate::pipeline::progress::spawn_progress_reporter;
use crate::pipeline::reader::{autodetect_hex_len, run_reader, ReaderSpec};
use crate::pipeline::worker::{spawn_workers, WorkerChannels, WorkerSpec};
use crate::pipeline::writer::{
    open_output_file, spawn_overflow_writer, spawn_unique_writer, BufRecyclePool,
};
use crate::sys::{
    detect_available_ram_bytes, detect_numa_nodemask, fadvise_sequential, file_identity,
    numa_interleave_supported, path_aliases_identity, paths_alias, AllocPolicy,
};
use crate::table::{KeyBatch, TableLayout};

pub(crate) const PHASE_ALLOC: u8 = 0;
pub(crate) const PHASE_FILL: u8 = 1;
pub(crate) const PHASE_SPILL: u8 = 2;
pub(crate) const PHASE_DUMP: u8 = 3;
pub(crate) const PHASE_DONE: u8 = 4;

/// Distinguishes primary root-cause errors (I/O, strict parse, capacity) from secondary
/// channel-closure symptoms so downstream disk errors (`ENOSPC`) are never masked.
#[derive(Debug)]
pub(crate) enum StageError {
    Root(String),
    Cascade(String),
}

impl StageError {
    fn into_message(self) -> String {
        match self {
            StageError::Root(m) | StageError::Cascade(m) => m,
        }
    }
}

/// Cancelable reusable barrier: calling `cancel()` wakes all waiting threads immediately
/// so allocation/spawn failures or panics can never deadlock or leak `mmap` slabs.
pub(crate) struct CancelableGate {
    total: usize,
    state: Mutex<GateState>,
    cvar: Condvar,
}

struct GateState {
    arrived: usize,
    generation: usize,
    canceled: bool,
}

impl CancelableGate {
    pub fn new(total: usize) -> Self {
        Self {
            total,
            state: Mutex::new(GateState {
                arrived: 0,
                generation: 0,
                canceled: false,
            }),
            cvar: Condvar::new(),
        }
    }

    pub fn wait(&self) -> bool {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.canceled {
            return false;
        }
        let gen = st.generation;
        st.arrived += 1;
        if st.arrived >= self.total {
            st.arrived = 0;
            st.generation += 1;
            self.cvar.notify_all();
            return true;
        }
        while !st.canceled && st.generation == gen {
            st = self.cvar.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        !st.canceled
    }

    pub fn cancel(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.canceled = true;
        self.cvar.notify_all();
    }
}

#[derive(Debug, Default)]
pub struct RunSummary {
    pub hex_len: usize,
    pub key_bytes: usize,
    pub input_bytes: u64,
    pub bytes_read: u64,
    pub total_lines: u64,
    pub skipped_zeros: u64,
    pub bad_lines: u64,
    pub unique_in_set: u64,
    pub duplicates_dropped: u64,
    pub overflow_written: u64,
    pub overflow_bytes: u64,
    pub unique_dumped: u64,
    pub unique_bytes: u64,
    pub froze: bool,
    pub stopped_early: bool,
    pub alloc_secs: f64,
    pub stream_secs: f64,
    pub dump_secs: f64,
    pub total_secs: f64,
}

pub(crate) struct SharedStats {
    pub phase: AtomicU8,
    pub frozen: AtomicBool,
    pub stop_early: AtomicBool,
    pub abort_dump: AtomicBool,
    pub bytes_read: AtomicU64,
    pub total_lines: AtomicU64,
    pub skipped_zeros: AtomicU64,
    pub bad_lines: AtomicU64,
    pub global_inserted: AtomicU64,
    pub duplicates_dropped: AtomicU64,
    pub overflow_lines: AtomicU64,
    pub overflow_bytes: AtomicU64,
    pub dumped_lines: AtomicU64,
    pub dumped_bytes: AtomicU64,
    pub freeze_announced: AtomicBool,
}

impl SharedStats {
    fn new() -> Self {
        Self {
            phase: AtomicU8::new(PHASE_ALLOC),
            frozen: AtomicBool::new(false),
            stop_early: AtomicBool::new(false),
            abort_dump: AtomicBool::new(false),
            bytes_read: AtomicU64::new(0),
            total_lines: AtomicU64::new(0),
            skipped_zeros: AtomicU64::new(0),
            bad_lines: AtomicU64::new(0),
            global_inserted: AtomicU64::new(0),
            duplicates_dropped: AtomicU64::new(0),
            overflow_lines: AtomicU64::new(0),
            overflow_bytes: AtomicU64::new(0),
            dumped_lines: AtomicU64::new(0),
            dumped_bytes: AtomicU64::new(0),
            freeze_announced: AtomicBool::new(false),
        }
    }
}

/// Resolve the effective RAM budget in GiB (explicit value or auto-detected fraction of host RAM).
pub fn resolve_ram_gib(cfg: &PipelineConfig) -> (f64, bool) {
    if let Some(explicit) = cfg.memory.ram_gib {
        return (explicit, false);
    }
    let avail_gib = detect_available_ram_bytes()
        .map(|b| b as f64 / (1024.0 * 1024.0 * 1024.0))
        .unwrap_or(8.0);
    let auto_gib = (avail_gib * cfg.memory.auto_ram_fraction).max(0.125);
    (auto_gib, true)
}

/// Resolve buffer reserve in GiB (smooth monotonic default or validated explicit value).
fn resolve_reserve_gib(cfg: &PipelineConfig, ram_gib: f64) -> Result<f64, String> {
    match cfg.memory.buffer_reserve_gib {
        Some(explicit) => {
            if explicit >= ram_gib {
                return Err(format!(
                    "--reserve-gib ({explicit:.2} GiB) must be strictly less than RAM budget ({ram_gib:.2} GiB)"
                ));
            }
            Ok(explicit)
        }
        None => Ok((ram_gib * 0.10).min(2.0)),
    }
}

pub fn run(cfg: &PipelineConfig) -> Result<RunSummary, String> {
    let t_start = Instant::now();

    if cfg.on_full == OnFullPolicy::Spill && cfg.overflow_path.is_none() {
        return Err("--on-full spill requires -1/--overflow <PATH>".into());
    }
    if cfg.on_full != OnFullPolicy::Spill && cfg.overflow_path.is_some() {
        return Err(format!(
            "-1/--overflow cannot be combined with --on-full {:?}",
            cfg.on_full
        ));
    }

    let mut input_file = File::open(&cfg.input_path)
        .map_err(|e| format!("failed to open input {:?}: {e}", cfg.input_path))?;
    let input_meta = input_file
        .metadata()
        .map_err(|e| format!("failed to stat input {:?}: {e}", cfg.input_path))?;
    let is_regular = input_meta.is_file();
    let input_size = if is_regular { input_meta.len() } else { 0 };
    let input_id = file_identity(&input_meta);

    // Reject aliased input/output paths BEFORE touching/truncating any file (prevents C3).
    if let Some(p) = &cfg.overflow_path {
        if path_aliases_identity(p, input_id) || paths_alias(&cfg.input_path, p) {
            return Err(format!(
                "overflow output {:?} resolves to the same file as input {:?}",
                p, cfg.input_path
            ));
        }
    }
    if let Some(p) = &cfg.unique_path {
        if path_aliases_identity(p, input_id) || paths_alias(&cfg.input_path, p) {
            return Err(format!(
                "unique output {:?} resolves to the same file as input {:?}",
                p, cfg.input_path
            ));
        }
    }
    if let (Some(p1), Some(p2)) = (&cfg.overflow_path, &cfg.unique_path) {
        if paths_alias(p1, p2) {
            return Err(format!(
                "overflow output {:?} and unique output {:?} resolve to the same file",
                p1, p2
            ));
        }
    }

    // Fast path for empty regular files (both `--hex-len auto` and explicit `-l N`).
    if is_regular && input_size == 0 {
        let hex_len = match cfg.hex_width {
            HexWidth::Fixed(n) => n,
            HexWidth::Auto => 0,
        };
        if !cfg.runtime.dry_run {
            if let Some(p) = &cfg.overflow_path {
                let _ = open_output_file(p, cfg.output_format.append_overflow, "overflow")?;
            }
            if let Some(p) = &cfg.unique_path {
                let _ = open_output_file(p, cfg.output_format.append_unique, "unique")?;
            }
        }
        let summary = RunSummary {
            hex_len,
            key_bytes: hex_len / 2,
            total_secs: t_start.elapsed().as_secs_f64(),
            ..Default::default()
        };
        if !cfg.runtime.quiet {
            print_summary(cfg, &summary);
        }
        if cfg.runtime.json_summary {
            println!("{}", summary_to_json(&summary));
        }
        return Ok(summary);
    }

    // Resolve hex width without calling seek() so pipes/FIFOs/stdin work cleanly.
    let (hex_len, auto_hex, initial_prefix, initial_eof) = match cfg.hex_width {
        HexWidth::Fixed(n) => (n, false, Vec::new(), false),
        HexWidth::Auto => {
            let prefetched = autodetect_hex_len(&mut input_file, cfg.filter)?;
            match prefetched.hex_len {
                Some(n) => (n, true, prefetched.prefix, prefetched.eof),
                None => {
                    if !cfg.runtime.dry_run {
                        if let Some(p) = &cfg.overflow_path {
                            let _ =
                                open_output_file(p, cfg.output_format.append_overflow, "overflow")?;
                        }
                        if let Some(p) = &cfg.unique_path {
                            let _ = open_output_file(p, cfg.output_format.append_unique, "unique")?;
                        }
                    }
                    let summary = RunSummary {
                        total_secs: t_start.elapsed().as_secs_f64(),
                        ..Default::default()
                    };
                    if !cfg.runtime.quiet {
                        print_summary(cfg, &summary);
                    }
                    if cfg.runtime.json_summary {
                        println!("{}", summary_to_json(&summary));
                    }
                    return Ok(summary);
                }
            }
        }
    };
    let key_bytes = hex_len / 2;

    if cfg.runtime.use_fadvise && is_regular {
        fadvise_sequential(&input_file);
    }

    let (ram_gib, auto_ram) = resolve_ram_gib(cfg);
    let reserve_gib = resolve_reserve_gib(cfg, ram_gib)?;
    let table_gib = (ram_gib - reserve_gib).max(0.032);
    let target_table_bytes = (table_gib * 1024.0 * 1024.0 * 1024.0) as u64;

    let layout = TableLayout::compute(
        key_bytes,
        target_table_bytes,
        cfg.runtime.num_workers,
        cfg.memory.load_factor,
        cfg.memory.max_items_override,
    )?;
    let numa_mask = detect_numa_nodemask();
    let effective_numa_interleave =
        cfg.memory.numa_interleave && numa_interleave_supported() && numa_mask.count_ones() > 1;
    let alloc_policy = AllocPolicy {
        use_thp: cfg.memory.use_thp,
        numa_nodemask: numa_mask,
        numa_interleave: effective_numa_interleave,
    };

    if !cfg.runtime.quiet {
        print_banner(
            cfg,
            input_size,
            hex_len,
            auto_hex,
            ram_gib,
            auto_ram,
            layout,
            numa_mask,
            effective_numa_interleave,
        );
    }

    if cfg.runtime.dry_run {
        if !cfg.runtime.quiet {
            eprintln!("Dry-run complete (no memory allocated, no files written).");
        }
        let summary = RunSummary {
            hex_len,
            key_bytes,
            input_bytes: input_size,
            total_secs: t_start.elapsed().as_secs_f64(),
            ..Default::default()
        };
        if cfg.runtime.json_summary {
            println!("{}", summary_to_json(&summary));
        }
        return Ok(summary);
    }

    // Open output files upfront after aliasing checks.
    let overflow_file = match &cfg.overflow_path {
        Some(p) => Some(open_output_file(
            p,
            cfg.output_format.append_overflow,
            "overflow",
        )?),
        None => None,
    };
    let unique_file = match &cfg.unique_path {
        Some(p) => Some(open_output_file(
            p,
            cfg.output_format.append_unique,
            "unique",
        )?),
        None => None,
    };

    // Double-check opened output inodes against each other (catches newly-created symlink races).
    if let (Some(f1), Some(f2)) = (&overflow_file, &unique_file) {
        if let (Ok(m1), Ok(m2)) = (f1.metadata(), f2.metadata()) {
            if file_identity(&m1) == file_identity(&m2) {
                return Err("overflow and unique outputs resolved to the same inode".into());
            }
        }
    }

    let stats = Arc::new(SharedStats::new());

    // Spawn optional overflow writer (Phase 2)
    let (overflow_tx, ovf_rec_pool, writer1_handle) = match overflow_file {
        Some(f) => {
            let (tx, rx) = mpsc::sync_channel::<Vec<u8>>(64);
            let (rtx, rrx) = mpsc::sync_channel::<Vec<u8>>(64);
            let pool: BufRecyclePool = Arc::new(Mutex::new(rrx));
            let h = spawn_overflow_writer(f, cfg.runtime.use_fadvise, rx, rtx, Arc::clone(&stats))?;
            (Some(tx), Some(pool), Some(h))
        }
        None => (None, None, None),
    };

    // Spawn optional unique writer (Phase 3)
    let (unique_tx, uniq_rec_pool, writer2_handle) = match unique_file {
        Some(f) => {
            let (tx, rx) = mpsc::sync_channel::<(Vec<u8>, u64)>(32);
            let (rtx, rrx) = mpsc::sync_channel::<Vec<u8>>(32);
            let pool: BufRecyclePool = Arc::new(Mutex::new(rrx));
            let h = spawn_unique_writer(f, cfg.runtime.use_fadvise, rx, rtx, Arc::clone(&stats))?;
            (Some(tx), Some(pool), Some(h))
        }
        None => (None, None, None),
    };

    // Parser -> Worker batch channels + recycle pools
    let mut worker_txs = Vec::with_capacity(cfg.runtime.num_workers);
    let mut worker_rxs = Vec::with_capacity(cfg.runtime.num_workers);
    let mut batch_recycle_txs = Vec::with_capacity(cfg.runtime.num_workers);
    let mut batch_recycle_rxs = Vec::with_capacity(cfg.runtime.num_workers);
    for _ in 0..cfg.runtime.num_workers {
        let (tx, rx) = mpsc::sync_channel::<KeyBatch>(16);
        let (rtx, rrx) = mpsc::sync_channel::<KeyBatch>(24);
        worker_txs.push(tx);
        worker_rxs.push(rx);
        batch_recycle_txs.push(rtx);
        batch_recycle_rxs.push(rrx);
    }

    let (init_tx, init_rx) = mpsc::channel::<Result<(), String>>();
    let init_gate = Arc::new(CancelableGate::new(cfg.runtime.num_workers + 1));
    let phase3_gate = Arc::new(CancelableGate::new(cfg.runtime.num_workers + 1));
    let dump_start_gate = Arc::new(CancelableGate::new(cfg.runtime.num_workers + 1));

    let worker_handles = match spawn_workers(
        WorkerSpec {
            num_workers: cfg.runtime.num_workers,
            layout,
            alloc_policy,
            prefault: cfg.memory.prefault,
            on_full: cfg.on_full,
            output_format: cfg.output_format,
            dump_unique: cfg.unique_path.is_some(),
            quiet: cfg.runtime.quiet,
        },
        WorkerChannels {
            worker_rxs,
            batch_recycle_txs,
            overflow_tx,
            ovf_rec_pool,
            unique_tx,
            uniq_rec_pool,
            init_tx,
            init_gate: Arc::clone(&init_gate),
            phase3_gate: Arc::clone(&phase3_gate),
            dump_start_gate: Arc::clone(&dump_start_gate),
        },
        Arc::clone(&stats),
    ) {
        Ok(handles) => handles,
        Err((err_msg, partial_handles)) => {
            init_gate.cancel();
            phase3_gate.cancel();
            dump_start_gate.cancel();
            drop(worker_txs);
            for h in partial_handles {
                let _ = h.join();
            }
            if let Some(h) = writer1_handle {
                let _ = h.join();
            }
            if let Some(h) = writer2_handle {
                let _ = h.join();
            }
            return Err(err_msg);
        }
    };

    // Wait for all workers to finish parallel mmap + THP allocation.
    let mut init_err: Option<String> = None;
    for res in init_rx {
        if let Err(e) = res {
            if init_err.is_none() {
                init_err = Some(e);
            }
        }
    }
    if let Some(e) = init_err {
        init_gate.cancel();
        phase3_gate.cancel();
        dump_start_gate.cancel();
        drop(worker_txs);
        for h in worker_handles {
            let _ = h.join();
        }
        if let Some(h) = writer1_handle {
            let _ = h.join();
        }
        if let Some(h) = writer2_handle {
            let _ = h.join();
        }
        return Err(e);
    }

    let alloc_secs = t_start.elapsed().as_secs_f64();
    if !cfg.runtime.quiet {
        eprintln!(
            "Table ready in {:.2}s. Starting Phase 1 (streaming read)...",
            alloc_secs
        );
    }

    // Spawn shared-queue parsers BEFORE releasing workers from init_gate so startup failure
    // cleanly tears down every worker without entering streaming.
    let (chunk_tx, chunk_rx) = mpsc::sync_channel::<Vec<u8>>(cfg.runtime.num_parsers * 2);
    let shared_chunk_rx: SharedChunkRx = Arc::new(Mutex::new(chunk_rx));
    let (chunk_recycle_tx, chunk_recycle_rx) =
        mpsc::sync_channel::<Vec<u8>>(cfg.runtime.num_parsers * 3);
    let batch_recycle_pool: BatchRecyclePool =
        Arc::new(batch_recycle_rxs.into_iter().map(Mutex::new).collect());

    let parser_handles = match spawn_parsers(
        ParserSpec {
            num_parsers: cfg.runtime.num_parsers,
            num_workers: cfg.runtime.num_workers,
            key_bytes,
            batch_size: cfg.runtime.batch_size,
            filter: cfg.filter,
        },
        shared_chunk_rx,
        worker_txs,
        batch_recycle_pool,
        chunk_recycle_tx,
        Arc::clone(&stats),
    ) {
        Ok(handles) => handles,
        Err(e) => {
            init_gate.cancel();
            phase3_gate.cancel();
            dump_start_gate.cancel();
            drop(chunk_tx);
            for h in worker_handles {
                let _ = h.join();
            }
            if let Some(h) = writer1_handle {
                let _ = h.join();
            }
            if let Some(h) = writer2_handle {
                let _ = h.join();
            }
            return Err(e);
        }
    };

    let t_stream_start = Instant::now();
    stats.phase.store(PHASE_FILL, Ordering::Release);
    let progress_handle = if !cfg.runtime.quiet && cfg.runtime.progress_secs > 0 {
        match spawn_progress_reporter(
            Arc::clone(&stats),
            Duration::from_secs(cfg.runtime.progress_secs),
            input_size,
            layout.global_cap,
            cfg.on_full,
            t_stream_start,
        ) {
            Ok(h) => Some(h),
            Err(e) => {
                stats.stop_early.store(true, Ordering::Release);
                init_gate.cancel();
                phase3_gate.cancel();
                dump_start_gate.cancel();
                drop(chunk_tx);
                for h in parser_handles {
                    let _ = h.join();
                }
                for h in worker_handles {
                    let _ = h.join();
                }
                if let Some(h) = writer1_handle {
                    let _ = h.join();
                }
                if let Some(h) = writer2_handle {
                    let _ = h.join();
                }
                return Err(e);
            }
        }
    } else {
        None
    };

    // Release all workers into Phase 1 simultaneously.
    init_gate.wait();

    // Stream input file on main thread.
    let mut err_slot: Option<StageError> = None;
    if let Err(msg) = run_reader(
        input_file,
        initial_prefix,
        initial_eof,
        ReaderSpec {
            chunk_bytes: cfg.runtime.read_chunk_bytes,
            use_fadvise: cfg.runtime.use_fadvise && is_regular,
            strict: cfg.filter.strict,
        },
        &chunk_tx,
        &chunk_recycle_rx,
        &stats,
    ) {
        let err = if msg.contains("channel closed") {
            StageError::Cascade(msg)
        } else {
            StageError::Root(msg)
        };
        record_err(&mut err_slot, err);
    }

    drop(chunk_tx);
    for h in parser_handles {
        match h.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => record_err(&mut err_slot, e),
            Err(_) => {
                stats.abort_dump.store(true, Ordering::Release);
                stats.stop_early.store(true, Ordering::Release);
                record_err(
                    &mut err_slot,
                    StageError::Root("parser thread panicked".into()),
                );
            }
        }
    }

    // Wait for all workers to finish Phase 1+2 and close overflow sender.
    phase3_gate.wait();
    let overflow_bytes = match writer1_handle {
        Some(h) => match join_stage_value(h, "writer-overflow") {
            Ok(b) => b,
            Err(e) => {
                record_err(&mut err_slot, e);
                0
            }
        },
        None => 0,
    };
    let stream_secs = t_stream_start.elapsed().as_secs_f64();

    // If any fatal error occurred in Phase 1/2, abort Phase 3 so `--unique` is NOT polluted (C1).
    let abort_phase3 = err_slot.is_some() || stats.abort_dump.load(Ordering::Acquire);
    let t_dump_start = Instant::now();
    if abort_phase3 {
        stats.abort_dump.store(true, Ordering::Release);
        dump_start_gate.cancel();
    } else {
        if cfg.unique_path.is_some() {
            stats.phase.store(PHASE_DUMP, Ordering::Release);
            if !cfg.runtime.quiet {
                let ins = stats.global_inserted.load(Ordering::Relaxed);
                let ovf = stats.overflow_lines.load(Ordering::Relaxed);
                let br = stats.bytes_read.load(Ordering::Relaxed);
                eprintln!(
                    "\nPhase 1+2 finished in {:.2}s ({:.2} GB/s avg). Overflow: {} lines ({:.2} GB).\nStarting Phase 3: dumping {} unique items to {}...",
                    stream_secs,
                    (br as f64 / stream_secs.max(0.001)) / 1e9,
                    fmt_num(ovf),
                    overflow_bytes as f64 / 1e9,
                    fmt_num(ins),
                    cfg.unique_path.as_ref().unwrap().display(),
                );
            }
        }
        dump_start_gate.wait();
    }

    let mut total_dumped = 0u64;
    for h in worker_handles {
        match join_stage_value(h, "worker thread") {
            Ok(d) => total_dumped += d,
            Err(e) => record_err(&mut err_slot, e),
        }
    }

    let unique_bytes = match writer2_handle {
        Some(h) => match join_stage_value(h, "writer-unique") {
            Ok(b) => b,
            Err(e) => {
                record_err(&mut err_slot, e);
                0
            }
        },
        None => 0,
    };
    let dump_secs = if abort_phase3 {
        0.0
    } else {
        t_dump_start.elapsed().as_secs_f64()
    };

    stats.phase.store(PHASE_DONE, Ordering::Release);
    if let Some(h) = progress_handle {
        h.stop_and_join();
    }

    if let Some(err) = err_slot {
        return Err(err.into_message());
    }

    let summary = RunSummary {
        hex_len,
        key_bytes,
        input_bytes: input_size,
        bytes_read: stats.bytes_read.load(Ordering::Relaxed),
        total_lines: stats.total_lines.load(Ordering::Relaxed),
        skipped_zeros: stats.skipped_zeros.load(Ordering::Relaxed),
        bad_lines: stats.bad_lines.load(Ordering::Relaxed),
        unique_in_set: stats.global_inserted.load(Ordering::Relaxed),
        duplicates_dropped: stats.duplicates_dropped.load(Ordering::Relaxed),
        overflow_written: stats.overflow_lines.load(Ordering::Relaxed),
        overflow_bytes,
        unique_dumped: total_dumped,
        unique_bytes,
        froze: stats.frozen.load(Ordering::Relaxed),
        stopped_early: stats.stop_early.load(Ordering::Relaxed),
        alloc_secs,
        stream_secs,
        dump_secs,
        total_secs: t_start.elapsed().as_secs_f64(),
    };

    if !cfg.runtime.quiet {
        print_summary(cfg, &summary);
    }
    if cfg.runtime.json_summary {
        println!("{}", summary_to_json(&summary));
    }

    Ok(summary)
}

/// Preserve primary `Root` errors over secondary `Cascade` channel-closure errors (H3).
fn record_err(slot: &mut Option<StageError>, err: StageError) {
    match (&*slot, &err) {
        (None, _) => *slot = Some(err),
        (Some(StageError::Cascade(_)), StageError::Root(_)) => *slot = Some(err),
        _ => {}
    }
}

fn join_stage_value<T>(h: JoinHandle<Result<T, StageError>>, label: &str) -> Result<T, StageError> {
    match h.join() {
        Ok(res) => res,
        Err(_) => Err(StageError::Root(format!("{label} panicked"))),
    }
}

#[allow(clippy::too_many_arguments)]
fn print_banner(
    cfg: &PipelineConfig,
    input_size: u64,
    hex_len: usize,
    auto_hex: bool,
    ram_gib: f64,
    auto_ram: bool,
    layout: TableLayout,
    numa_mask: u64,
    effective_numa_interleave: bool,
) {
    eprintln!("=== rust_dedublicator_hex {} ===", crate::cli::VERSION);
    if input_size > 0 {
        eprintln!(
            "Input:        {} ({:.2} GiB / {} bytes)",
            cfg.input_path.display(),
            input_size as f64 / (1024.0 * 1024.0 * 1024.0),
            input_size
        );
    } else {
        eprintln!("Input:        {} (stream/pipe)", cfg.input_path.display());
    }
    eprintln!(
        "Key format:   {} hex chars ({} raw bytes, {} B/slot){}",
        hex_len,
        layout.key_bytes,
        layout.bytes_per_slot,
        if auto_hex { " [auto-detected]" } else { "" }
    );
    eprintln!(
        "Overflow (1): {}{} (on-full: {:?})",
        cfg.overflow_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<disabled>".into()),
        if cfg.overflow_path.is_some() && cfg.output_format.append_overflow {
            " [append]"
        } else {
            ""
        },
        cfg.on_full
    );
    eprintln!(
        "Unique   (2): {}{}",
        cfg.unique_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "<disabled>".into()),
        if cfg.unique_path.is_some() && cfg.output_format.append_unique {
            " [append]"
        } else {
            ""
        }
    );
    let auto_tag = if auto_ram {
        format!(" [auto {:.0}%]", cfg.memory.auto_ram_fraction * 100.0)
    } else {
        String::new()
    };
    eprintln!(
        "RAM budget:   {:.2} GiB{} | {:.3} GiB table (ctrl {:.2} GiB + keys {:.2} GiB)",
        ram_gib,
        auto_tag,
        layout.actual_table_bytes as f64 / (1024.0 * 1024.0 * 1024.0),
        layout.ctrl_bytes_total as f64 / (1024.0 * 1024.0 * 1024.0),
        layout.keys_bytes_total as f64 / (1024.0 * 1024.0 * 1024.0),
    );
    if layout.exceeded_budget {
        eprintln!(
            "WARNING:      minimum 65,536-shard table for {} hex chars is {:.1} MiB (exceeds requested budget)",
            hex_len,
            layout.min_table_bytes as f64 / (1024.0 * 1024.0)
        );
    } else if layout.groups_per_shard < 4 {
        eprintln!(
            "WARNING:      only {} group(s)/shard ({} slots/shard); table may freeze early due to shard variance",
            layout.groups_per_shard, layout.slots_per_shard
        );
    }
    eprintln!(
        "Capacity:     {} slots ({} groups/shard, {} slots/shard) | freeze at {} unique ({:.1}% load)",
        fmt_num(layout.total_slots),
        layout.groups_per_shard,
        layout.slots_per_shard,
        fmt_num(layout.global_cap),
        (layout.global_cap as f64 / layout.total_slots as f64) * 100.0
    );
    eprintln!(
        "Filters:      min_zeros={:?}, max_zeros={:?}, strip_0x={}, trim={}, strict={}",
        cfg.filter.min_zeros,
        cfg.filter.max_zeros,
        cfg.filter.strip_0x,
        cfg.filter.trim_whitespace,
        cfg.filter.strict
    );
    eprintln!(
        "Parallelism:  {} parsers, {} shard workers | THP={}, NUMA_interleave={} (mask 0x{:x}), prefault={}",
        cfg.runtime.num_parsers,
        cfg.runtime.num_workers,
        cfg.memory.use_thp,
        effective_numa_interleave,
        numa_mask,
        cfg.memory.prefault
    );
    if !cfg.runtime.dry_run {
        eprintln!("Allocating & initializing hash table memory...");
    }
}

fn print_summary(cfg: &PipelineConfig, summary: &RunSummary) {
    let avg_stream_gbs = (summary.bytes_read as f64 / summary.stream_secs.max(0.001)) / 1e9;
    eprintln!("\n=== DONE ===");
    eprintln!(
        "Total time:         {:.2}s (alloc {:.2}s, stream {:.2}s @ {:.2} GB/s, dump {:.2}s)",
        summary.total_secs,
        summary.alloc_secs,
        summary.stream_secs,
        avg_stream_gbs,
        summary.dump_secs
    );
    eprintln!(
        "Set frozen:         {}",
        if summary.froze {
            format!(
                "YES (policy: {:?}{})",
                cfg.on_full,
                if summary.stopped_early {
                    ", stopped early"
                } else {
                    ""
                }
            )
        } else {
            "NO (all unique fit in RAM)".into()
        }
    );
    eprintln!(
        "Bytes read:         {} ({:.2} GB)",
        fmt_num(summary.bytes_read),
        summary.bytes_read as f64 / 1e9
    );
    eprintln!("Lines read:         {}", fmt_num(summary.total_lines));
    eprintln!("Filtered (zeros):   {}", fmt_num(summary.skipped_zeros));
    eprintln!("Malformed skipped:  {}", fmt_num(summary.bad_lines));
    eprintln!(
        "Duplicates dropped: {}",
        fmt_num(summary.duplicates_dropped)
    );
    eprintln!("Unique in RAM set:  {}", fmt_num(summary.unique_in_set));
    if let Some(p) = &cfg.unique_path {
        eprintln!(
            "Unique output:      {} lines ({:.2} GB) -> {}",
            fmt_num(summary.unique_dumped),
            summary.unique_bytes as f64 / 1e9,
            p.display()
        );
    }
    if let Some(p) = &cfg.overflow_path {
        eprintln!(
            "Overflow output:    {} lines ({:.2} GB) -> {}",
            fmt_num(summary.overflow_written),
            summary.overflow_bytes as f64 / 1e9,
            p.display()
        );
    } else if summary.overflow_written > 0 {
        eprintln!(
            "Overflow dropped:   {} lines",
            fmt_num(summary.overflow_written)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{FilterConfig, MemoryConfig, OutputFormatConfig, RuntimeConfig};
    use std::collections::HashSet;
    use std::io::{BufRead, BufReader, BufWriter, Write};

    fn make_temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rust_dedublicator_hex_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn base_test_cfg(
        input_path: std::path::PathBuf,
        overflow_path: Option<std::path::PathBuf>,
        unique_path: Option<std::path::PathBuf>,
    ) -> PipelineConfig {
        let on_full = if overflow_path.is_some() {
            OnFullPolicy::Spill
        } else {
            OnFullPolicy::Error
        };
        PipelineConfig {
            input_path,
            overflow_path,
            unique_path,
            hex_width: HexWidth::Auto,
            on_full,
            filter: FilterConfig::default(),
            output_format: OutputFormatConfig::default(),
            memory: MemoryConfig {
                ram_gib: Some(0.1),
                buffer_reserve_gib: Some(0.0),
                prefault: false,
                use_thp: false,
                numa_interleave: false,
                ..Default::default()
            },
            runtime: RuntimeConfig {
                num_workers: 4,
                num_parsers: 2,
                read_chunk_bytes: 256 * 1024,
                batch_size: 512,
                use_fadvise: false,
                progress_secs: 0,
                quiet: true,
                json_summary: false,
                dry_run: false,
            },
        }
    }

    #[test]
    fn test_end_to_end_64hex_with_zero_filter_and_exact_cap_spill() {
        let dir = make_temp_dir("64hex");
        let input_path = dir.join("addresses.txt");
        let overflow_path = dir.join("1.txt");
        let unique_path = dir.join("2.txt");

        let mut expected_valid: HashSet<String> = HashSet::new();
        {
            let mut f = BufWriter::new(File::create(&input_path).unwrap());

            for i in 0..500u64 {
                let mut bytes = [b'a'; 64];
                for b in &mut bytes[0..40] {
                    *b = b'0';
                }
                let tag = format!("{:08x}", i + 0x1111_1111).replace('0', "f");
                bytes[56..64].copy_from_slice(tag.as_bytes());
                let line = std::str::from_utf8(&bytes).unwrap().to_string();
                expected_valid.insert(line.clone());
                writeln!(f, "{line}").unwrap();
            }

            for i in 0..500u64 {
                let mut bytes = [b'b'; 64];
                for b in &mut bytes[0..41] {
                    *b = b'0';
                }
                let tag = format!("{:08x}", i + 0x2222_2222).replace('0', "e");
                bytes[56..64].copy_from_slice(tag.as_bytes());
                writeln!(f, "{}", std::str::from_utf8(&bytes).unwrap()).unwrap();
            }
            for _ in 0..10 {
                writeln!(f, "{}", "0".repeat(64)).unwrap();
            }

            let mut all_generated = Vec::with_capacity(60_000);
            for i in 0..60_000u64 {
                let w0 = i.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x1234_5678_9abc_def1;
                let w1 = i.wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ 0xfedc_ba98_7654_3211;
                let w2 = w0.rotate_left(17) ^ 0x1122_3344_5566_7788;
                let w3 = w1.rotate_right(13) ^ 0x8877_6655_4433_2211;
                let line = format!("{w0:016x}{w1:016x}{w2:016x}{w3:016x}");
                expected_valid.insert(line.clone());
                all_generated.push(line);
                if i % 1000 == 0 {
                    write!(f, "{}\r\n", all_generated.last().unwrap()).unwrap();
                } else {
                    writeln!(f, "{}", all_generated.last().unwrap()).unwrap();
                }
            }

            writeln!(f, "deadbeef").unwrap();
            writeln!(f, "{}z", "a".repeat(63)).unwrap();
            writeln!(f, "{}", "c".repeat(65)).unwrap();

            for (idx, line) in all_generated.iter().step_by(4).enumerate() {
                if idx % 2 == 0 {
                    writeln!(f, "{}", line.to_uppercase()).unwrap();
                } else {
                    writeln!(f, "{line}").unwrap();
                }
            }
            f.flush().unwrap();
        }

        let mut cfg = base_test_cfg(
            input_path,
            Some(overflow_path.clone()),
            Some(unique_path.clone()),
        );
        cfg.filter.max_zeros = Some(40);
        cfg.memory.max_items_override = Some(30_000);

        let summary = run(&cfg).expect("pipeline succeeded");
        assert_eq!(summary.hex_len, 64);
        assert!(summary.froze);
        assert_eq!(summary.skipped_zeros, 510);
        assert_eq!(summary.bad_lines, 3);
        // Exact cap enforcement across 4 workers (regression for H2)
        assert_eq!(summary.unique_in_set, 30_000);
        assert_eq!(summary.unique_dumped, 30_000);

        let mut set_2 = HashSet::new();
        for line in BufReader::new(File::open(&unique_path).unwrap()).lines() {
            let l = line.unwrap();
            assert_eq!(l.len(), 64);
            assert!(l.bytes().filter(|&b| b == b'0').count() <= 40);
            assert!(set_2.insert(l));
        }
        assert_eq!(set_2.len(), 30_000);

        let mut set_1 = HashSet::new();
        for line in BufReader::new(File::open(&overflow_path).unwrap()).lines() {
            let l = line.unwrap();
            assert_eq!(l.len(), 64);
            assert!(!set_2.contains(&l));
            set_1.insert(l);
        }

        let union: HashSet<String> = set_1.union(&set_2).cloned().collect();
        assert_eq!(union, expected_valid);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_end_to_end_40hex_evm_with_0x_prefix_and_uppercase() {
        let dir = make_temp_dir("40hex_evm");
        let input_path = dir.join("evm.txt");
        let unique_path = dir.join("evm_unique.txt");

        let mut expected = HashSet::new();
        {
            let mut f = BufWriter::new(File::create(&input_path).unwrap());
            for i in 0..10_000u64 {
                let w0 = i.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x1111_2222_3333_4444;
                let w1 = i.wrapping_mul(0xbf58_476d_1ce4_e5b9) ^ 0x5555_6666_7777_8888;
                let w2 = (i as u32).wrapping_mul(0x1234_5679);
                let hex40 = format!("{w0:016x}{w1:016x}{w2:08x}");
                expected.insert(format!("0x{}", hex40.to_uppercase()));
                writeln!(f, "  0x{hex40}  ").unwrap();
                if i % 3 == 0 {
                    writeln!(f, "{}", hex40.to_uppercase()).unwrap();
                }
            }
            f.flush().unwrap();
        }

        let mut cfg = base_test_cfg(input_path, None, Some(unique_path.clone()));
        cfg.filter.strip_0x = true;
        cfg.filter.trim_whitespace = true;
        cfg.output_format.uppercase = true;
        cfg.output_format.prefix_0x = true;

        let summary = run(&cfg).expect("40-hex pipeline succeeded");
        assert_eq!(summary.hex_len, 40);
        assert_eq!(summary.key_bytes, 20);
        assert!(!summary.froze);
        assert_eq!(summary.unique_dumped, 10_000);
        assert_eq!(summary.duplicates_dropped, 3_334);

        let actual: HashSet<String> = BufReader::new(File::open(&unique_path).unwrap())
            .lines()
            .map(|l| l.unwrap())
            .collect();
        assert_eq!(actual, expected);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_regression_c1_h2_on_full_error_aborts_and_leaves_unique_empty() {
        let dir = make_temp_dir("on_full_error");
        let input_path = dir.join("in.txt");
        let unique_path = dir.join("unique.txt");

        {
            let mut f = BufWriter::new(File::create(&input_path).unwrap());
            for i in 0..100u64 {
                writeln!(f, "{i:016x}abcdef0123456789").unwrap();
            }
        }

        let mut cfg = base_test_cfg(input_path, None, Some(unique_path.clone()));
        cfg.on_full = OnFullPolicy::Error;
        cfg.memory.max_items_override = Some(10);
        cfg.runtime.num_workers = 8;

        let res = run(&cfg);
        assert!(
            res.is_err(),
            "expected --on-full error to fail on 100 > 10 items"
        );
        // Regression C1: unique.txt MUST NOT contain partial dumped data!
        assert_eq!(std::fs::metadata(&unique_path).unwrap().len(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_regression_c1_m1_strict_catches_invalid_hex_even_with_max_zeros() {
        let dir = make_temp_dir("strict_m1");
        let input_path = dir.join("in.txt");
        let unique_path = dir.join("unique.txt");

        {
            let mut f = BufWriter::new(File::create(&input_path).unwrap());
            for i in 0..500u64 {
                writeln!(f, "{i:08x}deadbeef").unwrap();
            }
            // 8 zeros + invalid hex 'z': MUST trigger --strict, NOT FilteredZeros!
            writeln!(f, "00000000zzzzzzzz").unwrap();
        }

        let mut cfg = base_test_cfg(input_path, None, Some(unique_path.clone()));
        cfg.filter.max_zeros = Some(4);
        cfg.filter.strict = true;

        let res = run(&cfg);
        assert!(
            res.is_err(),
            "expected --strict to fail on 00000000zzzzzzzz"
        );
        assert_eq!(std::fs::metadata(&unique_path).unwrap().len(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_regression_c3_input_output_aliasing_rejected_without_truncating() {
        let dir = make_temp_dir("alias");
        let input_path = dir.join("data.txt");
        let link_path = dir.join("data_link.txt");
        let content = "0123456789abcdef0123456789abcdef\n";
        std::fs::write(&input_path, content).unwrap();
        std::os::unix::fs::symlink(&input_path, &link_path).unwrap();

        let cfg = base_test_cfg(input_path.clone(), None, Some(link_path));
        assert!(run(&cfg).is_err());
        // Original file MUST remain completely untouched!
        assert_eq!(std::fs::read_to_string(&input_path).unwrap(), content);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_regression_h4_overlong_line_never_manufactures_fake_hex() {
        let dir = make_temp_dir("overlong");
        let input_path = dir.join("in.txt");
        let unique_path = dir.join("unique.txt");

        {
            let mut f = BufWriter::new(File::create(&input_path).unwrap());
            // Line longer than read_chunk_bytes (64 KiB) whose tail after 64 KiB is valid 16-hex!
            let chunk_size = 64 * 1024;
            let noise = vec![b'a'; chunk_size];
            f.write_all(&noise).unwrap();
            writeln!(f, "0123456789abcdef").unwrap();
            // Followed by 1 genuine valid line
            writeln!(f, "fedcba9876543210").unwrap();
        }

        let mut cfg = base_test_cfg(input_path, None, Some(unique_path.clone()));
        cfg.hex_width = HexWidth::Fixed(16);
        cfg.runtime.read_chunk_bytes = 64 * 1024;

        let summary = run(&cfg).expect("succeeded");
        assert_eq!(summary.bad_lines, 1);
        assert_eq!(summary.unique_dumped, 1);
        assert_eq!(
            std::fs::read_to_string(&unique_path).unwrap(),
            "fedcba9876543210\n"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_regression_h5_autodetect_ignores_1mib_truncated_line() {
        let dir = make_temp_dir("autodetect_1mib");
        let input_path = dir.join("in.txt");
        let unique_path = dir.join("unique.txt");

        {
            let mut f = BufWriter::new(File::create(&input_path).unwrap());
            // 1 MiB - 20 bytes of newlines, then a 64-hex line straddling the 1 MiB boundary.
            let pad = vec![b'\n'; 1024 * 1024 - 20];
            f.write_all(&pad).unwrap();
            writeln!(f, "{}", "a".repeat(64)).unwrap();
        }

        let cfg = base_test_cfg(input_path, None, Some(unique_path));
        // Must NOT falsely detect hex_len=20 from the truncated line!
        assert!(run(&cfg).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_optional_0x_read_fastpath_mixed_and_write_modes() {
        let dir = make_temp_dir("opt_0x");
        let input_path = dir.join("mixed_0x.txt");
        let overflow_path = dir.join("ovf.txt");
        let unique_path = dir.join("uniq.txt");

        // Mix 0x, 0X, and bare hex lines on fast path (trim_whitespace = false!)
        {
            let mut f = BufWriter::new(File::create(&input_path).unwrap());
            // Key A appears in 3 forms: 0x lower, 0X upper, bare lower -> 1 unique, 2 dups!
            writeln!(f, "0x1111111111111111111111111111111111111111").unwrap();
            writeln!(f, "0X1111111111111111111111111111111111111111").unwrap();
            writeln!(f, "1111111111111111111111111111111111111111").unwrap();
            // Key B bare + 0x
            writeln!(f, "2222222222222222222222222222222222222222").unwrap();
            writeln!(f, "0x2222222222222222222222222222222222222222").unwrap();
            // Key C 0x -> will spill when max_items = 2!
            writeln!(f, "0x3333333333333333333333333333333333333333").unwrap();
            // Malformed short 0x line (38 hex chars after 0x) -> bad_lines = 1
            writeln!(f, "0x44444444444444444444444444444444444444").unwrap();
        }

        // Case 1: strip 0x on read, write bare (no 0x)
        let mut cfg1 = base_test_cfg(
            input_path.clone(),
            Some(overflow_path.clone()),
            Some(unique_path.clone()),
        );
        cfg1.filter.strip_0x = true;
        cfg1.output_format.prefix_0x = false;
        cfg1.memory.max_items_override = Some(2);
        cfg1.runtime.num_workers = 1;
        cfg1.runtime.num_parsers = 1;

        let s1 = run(&cfg1).expect("read 0x -> write bare");
        assert_eq!(s1.hex_len, 40);
        assert_eq!(s1.unique_dumped, 2);
        assert_eq!(s1.overflow_written, 1);
        assert_eq!(s1.duplicates_dropped, 3);
        assert_eq!(s1.bad_lines, 1);
        for line in BufReader::new(File::open(&unique_path).unwrap()).lines() {
            let l = line.unwrap();
            assert!(!l.starts_with("0x"));
            assert_eq!(l.len(), 40);
        }
        assert_eq!(
            std::fs::read_to_string(&overflow_path).unwrap(),
            "3333333333333333333333333333333333333333\n"
        );

        // Case 2: strip 0x on read, add 0x on write (both unique and overflow!)
        cfg1.output_format.prefix_0x = true;
        let s2 = run(&cfg1).expect("read 0x -> write 0x");
        assert_eq!(s2.unique_dumped, 2);
        assert_eq!(s2.overflow_written, 1);
        for line in BufReader::new(File::open(&unique_path).unwrap()).lines() {
            let l = line.unwrap();
            assert!(l.starts_with("0x"));
            assert_eq!(l.len(), 42);
        }
        assert_eq!(
            std::fs::read_to_string(&overflow_path).unwrap(),
            "0x3333333333333333333333333333333333333333\n"
        );

        // Case 3a: without --strip-0x on mixed file, only bare lines are accepted (0x lines are malformed)
        let cfg3a = base_test_cfg(input_path, None, Some(unique_path.clone()));
        let s3a = run(&cfg3a).expect("bare lines still accepted");
        assert_eq!(s3a.unique_dumped, 2);
        assert_eq!(s3a.bad_lines, 5);

        // Case 3b: without --strip-0x on a pure 0x file, autodetect gives a clear --strip-0x hint
        let only_0x = dir.join("only_0x.txt");
        std::fs::write(&only_0x, "0x1111111111111111111111111111111111111111\n").unwrap();
        let cfg3b = base_test_cfg(only_0x, None, Some(unique_path));
        let err = run(&cfg3b).unwrap_err();
        assert!(err.contains("--strip-0x"), "unexpected err: {err}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
