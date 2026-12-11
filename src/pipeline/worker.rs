//! Shard-owner worker threads executing Phase 1 (fill), Phase 2 (freeze/policy),
//! and optional Phase 3 (parallel dump of unique keys), synchronized via cancelable gates
//! so allocation or I/O errors can never deadlock or produce partial corrupt unique output.

use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use crate::config::{OnFullPolicy, OutputFormatConfig};
use crate::format::fmt_num;
use crate::hex::encoded_line_len;
use crate::pipeline::writer::{take_recycled_buf, BufRecyclePool};
use crate::pipeline::{CancelableGate, SharedStats, StageError, PHASE_SPILL};
use crate::sys::AllocPolicy;
use crate::table::{BatchContext, KeyBatch, TableLayout, WorkerShards};

const OVERFLOW_FLUSH_BYTES: usize = 1024 * 1024;
const DUMP_CHUNK_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Copy)]
pub struct WorkerSpec {
    pub num_workers: usize,
    pub layout: TableLayout,
    pub alloc_policy: AllocPolicy,
    pub prefault: bool,
    pub on_full: OnFullPolicy,
    pub output_format: OutputFormatConfig,
    pub dump_unique: bool,
    pub quiet: bool,
}

pub struct WorkerChannels {
    pub worker_rxs: Vec<Receiver<KeyBatch>>,
    pub batch_recycle_txs: Vec<SyncSender<KeyBatch>>,
    pub overflow_tx: Option<SyncSender<Vec<u8>>>,
    pub ovf_rec_pool: Option<BufRecyclePool>,
    pub unique_tx: Option<SyncSender<(Vec<u8>, u64)>>,
    pub uniq_rec_pool: Option<BufRecyclePool>,
    pub init_tx: mpsc::Sender<Result<(), String>>,
    pub init_gate: Arc<CancelableGate>,
    pub phase3_gate: Arc<CancelableGate>,
    pub dump_start_gate: Arc<CancelableGate>,
}

pub type WorkerHandles = Vec<JoinHandle<Result<u64, StageError>>>;

pub fn spawn_workers(
    spec: WorkerSpec,
    ch: WorkerChannels,
    stats: Arc<SharedStats>,
) -> Result<WorkerHandles, (String, WorkerHandles)> {
    let mut handles = Vec::with_capacity(spec.num_workers);

    for (wid, (rx, recycle_tx)) in ch
        .worker_rxs
        .into_iter()
        .zip(ch.batch_recycle_txs)
        .enumerate()
    {
        let otx = ch.overflow_tx.clone();
        let orec = ch.ovf_rec_pool.clone();
        let utx = ch.unique_tx.clone();
        let urec = ch.uniq_rec_pool.clone();
        let itx = ch.init_tx.clone();
        let stats_w = Arc::clone(&stats);
        let g_init = Arc::clone(&ch.init_gate);
        let g_phase3 = Arc::clone(&ch.phase3_gate);
        let g_dump = Arc::clone(&ch.dump_start_gate);

        let spawned = thread::Builder::new().name(format!("worker-{wid}")).spawn(
            move || -> Result<u64, StageError> {
                let mut shards = match WorkerShards::allocate(
                    wid,
                    spec.layout,
                    spec.alloc_policy,
                    spec.prefault,
                ) {
                    Ok(s) => {
                        let _ = itx.send(Ok(()));
                        s
                    }
                    Err(e) => {
                        let _ = itx.send(Err(e.clone()));
                        g_init.cancel();
                        return Err(StageError::Root(e));
                    }
                };
                drop(itx);

                // Wait until all workers succeeded allocation & pipeline startup completed.
                if !g_init.wait() {
                    return Ok(0);
                }

                // Phase 1 & 2: process incoming batches, then drop overflow sender before phase3_gate.
                let stream_res =
                    run_stream_phase(&mut shards, rx, recycle_tx, otx, orec, &stats_w, spec);

                if !g_phase3.wait() {
                    return stream_res.map(|_| 0);
                }
                if !g_dump.wait() || stats_w.abort_dump.load(Ordering::Acquire) {
                    return stream_res.map(|_| 0);
                }
                stream_res?;

                if !spec.dump_unique {
                    return Ok(0);
                }
                let Some(utx) = utx else {
                    return Ok(0);
                };
                let line_len =
                    encoded_line_len(spec.layout.key_bytes, spec.output_format.prefix_0x);
                let mut dump_failed = false;
                let dumped = shards.dump_all(
                    DUMP_CHUNK_BYTES,
                    spec.output_format,
                    || match &urec {
                        Some(pool) => take_recycled_buf(pool, DUMP_CHUNK_BYTES + line_len),
                        None => Vec::with_capacity(DUMP_CHUNK_BYTES + line_len),
                    },
                    |chunk, lines| {
                        if stats_w.abort_dump.load(Ordering::Acquire) {
                            return false;
                        }
                        if utx.send((chunk, lines)).is_err() {
                            dump_failed = true;
                            stats_w.abort_dump.store(true, Ordering::Release);
                            return false;
                        }
                        true
                    },
                );
                drop(utx);
                if dump_failed {
                    return Err(StageError::Cascade(
                        "unique writer channel closed unexpectedly".into(),
                    ));
                }
                Ok(dumped)
            },
        );

        match spawned {
            Ok(h) => handles.push(h),
            Err(e) => return Err((format!("failed to spawn worker-{wid}: {e}"), handles)),
        }
    }

    Ok(handles)
}

fn run_stream_phase(
    shards: &mut WorkerShards,
    rx: Receiver<KeyBatch>,
    recycle_tx: SyncSender<KeyBatch>,
    otx: Option<SyncSender<Vec<u8>>>,
    orec: Option<BufRecyclePool>,
    stats: &SharedStats,
    spec: WorkerSpec,
) -> Result<(), StageError> {
    let ctx = BatchContext {
        frozen: &stats.frozen,
        stop_early: &stats.stop_early,
        abort_dump: &stats.abort_dump,
        global_inserted: &stats.global_inserted,
        global_cap: spec.layout.global_cap,
        num_workers: spec.num_workers,
        on_full: spec.on_full,
        output_format: spec.output_format,
        overflow_flush_threshold: OVERFLOW_FLUSH_BYTES,
    };

    let line_len = encoded_line_len(spec.layout.key_bytes, spec.output_format.prefix_0x);
    let mut overflow_buf = if otx.is_some() {
        Vec::with_capacity(OVERFLOW_FLUSH_BYTES + line_len)
    } else {
        Vec::new()
    };
    let mut write_failed = false;
    let mut full_error = false;

    while let Ok(mut batch) = rx.recv() {
        if stats.stop_early.load(Ordering::Acquire) {
            batch.clear();
            let _ = recycle_tx.try_send(batch);
            continue;
        }

        let bstats = shards.process_batch(&batch, &ctx, &mut overflow_buf, |buf| {
            if let Some(tx) = &otx {
                let next = match &orec {
                    Some(pool) => take_recycled_buf(pool, OVERFLOW_FLUSH_BYTES + line_len),
                    None => Vec::with_capacity(OVERFLOW_FLUSH_BYTES + line_len),
                };
                let out = std::mem::replace(buf, next);
                if tx.send(out).is_err() {
                    write_failed = true;
                    stats.abort_dump.store(true, Ordering::Release);
                    stats.stop_early.store(true, Ordering::Release);
                }
            } else {
                buf.clear();
            }
        });

        if bstats.duplicates > 0 {
            stats
                .duplicates_dropped
                .fetch_add(bstats.duplicates, Ordering::Relaxed);
        }
        if bstats.overflow > 0 {
            stats
                .overflow_lines
                .fetch_add(bstats.overflow, Ordering::Relaxed);
        }
        if bstats.error_on_full {
            full_error = true;
        }
        if bstats.triggered_freeze && !stats.freeze_announced.swap(true, Ordering::AcqRel) {
            stats.phase.store(PHASE_SPILL, Ordering::Release);
            if !spec.quiet {
                let ins = stats.global_inserted.load(Ordering::Relaxed);
                let br = stats.bytes_read.load(Ordering::Relaxed);
                let action = match spec.on_full {
                    OnFullPolicy::Spill => "switching to Phase 2 (check & spill overflow)",
                    OnFullPolicy::Drop => "switching to Phase 2 (check & drop overflow)",
                    OnFullPolicy::Stop => "stopping input read early",
                    OnFullPolicy::Error => "aborting (--on-full error)",
                };
                eprintln!(
                    "\n>>> RAM SET FULL ({} unique items, {:.2} GiB read): FROZEN — {action}",
                    fmt_num(ins),
                    br as f64 / (1024.0 * 1024.0 * 1024.0)
                );
            }
        }

        batch.clear();
        let _ = recycle_tx.try_send(batch);
        if write_failed {
            return Err(StageError::Cascade(
                "overflow writer channel closed unexpectedly".into(),
            ));
        }
    }

    if !overflow_buf.is_empty() && !stats.abort_dump.load(Ordering::Acquire) {
        if let Some(tx) = &otx {
            if tx.send(overflow_buf).is_err() {
                stats.abort_dump.store(true, Ordering::Release);
                stats.stop_early.store(true, Ordering::Release);
                return Err(StageError::Cascade(
                    "overflow writer channel closed while flushing tail".into(),
                ));
            }
        }
    }

    if full_error {
        return Err(StageError::Root(
            "RAM set capacity exceeded and --on-full error (pass -1 <OVERFLOW> or --on-full stop|drop)"
                .into(),
        ));
    }

    Ok(())
}
