//! Multi-threaded line parser pulling from a shared chunk queue (no head-of-line blocking),
//! applying hex validation + optional filters, bijection, and shard routing.

use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use crate::bijection::{permute_bytes, shard_id_of};
use crate::config::FilterConfig;
use crate::filter::FilterVerdict;
use crate::hex::decode_hex_into;
use crate::pipeline::{SharedStats, StageError};
use crate::table::KeyBatch;

pub type BatchRecyclePool = Arc<Vec<Mutex<Receiver<KeyBatch>>>>;
pub type SharedChunkRx = Arc<Mutex<Receiver<Vec<u8>>>>;

#[derive(Clone, Copy)]
pub struct ParserSpec {
    pub num_parsers: usize,
    pub num_workers: usize,
    pub key_bytes: usize,
    pub batch_size: usize,
    pub filter: FilterConfig,
}

pub fn spawn_parsers(
    spec: ParserSpec,
    chunk_rx: SharedChunkRx,
    worker_txs: Vec<SyncSender<KeyBatch>>,
    batch_recycle_pool: BatchRecyclePool,
    chunk_recycle_tx: SyncSender<Vec<u8>>,
    stats: Arc<SharedStats>,
) -> Result<Vec<JoinHandle<Result<(), StageError>>>, String> {
    let worker_bits = spec.num_workers.trailing_zeros() as usize;
    let worker_shift = 16 - worker_bits;

    let mut parser_handles = Vec::with_capacity(spec.num_parsers);

    for pid in 0..spec.num_parsers {
        let crx = Arc::clone(&chunk_rx);
        let wtxs = worker_txs.clone();
        let brec = Arc::clone(&batch_recycle_pool);
        let crec = chunk_recycle_tx.clone();
        let stats_p = Arc::clone(&stats);

        let handle = thread::Builder::new()
            .name(format!("parser-{pid}"))
            .spawn(move || -> Result<(), StageError> {
                let mut batches: Vec<KeyBatch> = (0..spec.num_workers)
                    .map(|_| KeyBatch::with_capacity(spec.batch_size, spec.key_bytes))
                    .collect();
                let mut key_scratch = vec![0u8; spec.key_bytes];

                loop {
                    let next_buf = {
                        let guard = crx.lock().unwrap_or_else(|e| e.into_inner());
                        guard.recv()
                    };
                    let Ok(mut buf) = next_buf else {
                        break;
                    };

                    if stats_p.stop_early.load(Ordering::Acquire) {
                        buf.clear();
                        let _ = crec.try_send(buf);
                        break;
                    }

                    let res = parse_chunk(
                        &buf,
                        spec,
                        worker_shift,
                        &mut key_scratch,
                        &mut batches,
                        &wtxs,
                        &brec,
                        &stats_p,
                    );

                    buf.clear();
                    let _ = crec.try_send(buf);

                    let (lines, zeros, bad) = res?;
                    stats_p.total_lines.fetch_add(lines, Ordering::Relaxed);
                    if zeros > 0 {
                        stats_p.skipped_zeros.fetch_add(zeros, Ordering::Relaxed);
                    }
                    if bad > 0 {
                        stats_p.bad_lines.fetch_add(bad, Ordering::Relaxed);
                    }
                }

                if !stats_p.stop_early.load(Ordering::Acquire) {
                    for (wid, batch) in batches.into_iter().enumerate() {
                        if !batch.is_empty() && wtxs[wid].send(batch).is_err() {
                            if stats_p.stop_early.load(Ordering::Acquire) {
                                break;
                            }
                            return Err(StageError::Cascade(format!(
                                "worker-{wid} channel closed during flush"
                            )));
                        }
                    }
                }
                Ok(())
            })
            .map_err(|e| format!("failed to spawn parser-{pid}: {e}"))?;
        parser_handles.push(handle);
    }

    Ok(parser_handles)
}

#[allow(clippy::too_many_arguments)]
fn parse_chunk(
    buf: &[u8],
    spec: ParserSpec,
    worker_shift: usize,
    key_scratch: &mut [u8],
    batches: &mut [KeyBatch],
    wtxs: &[SyncSender<KeyBatch>],
    brec: &BatchRecyclePool,
    stats: &SharedStats,
) -> Result<(u64, u64, u64), StageError> {
    let hex_len = spec.key_bytes * 2;
    let fast_step = hex_len + 1;
    let fast_step_0x = hex_len + 3;
    let use_fast = spec.filter.allows_fast_path();
    let strip_0x = spec.filter.strip_0x;

    let mut local_lines = 0u64;
    let mut local_zeros = 0u64;
    let mut local_bad = 0u64;
    let len = buf.len();
    let mut pos = 0usize;

    while pos < len {
        if use_fast {
            let starts_0x = strip_0x
                && pos + 2 <= len
                && buf[pos] == b'0'
                && (buf[pos + 1] == b'x' || buf[pos + 1] == b'X');

            let fast_candidate = if starts_0x {
                if pos + fast_step_0x <= len && buf[pos + hex_len + 2] == b'\n' {
                    Some((&buf[pos + 2..pos + 2 + hex_len], fast_step_0x))
                } else {
                    None
                }
            } else if pos + fast_step <= len && buf[pos + hex_len] == b'\n' {
                Some((&buf[pos..pos + hex_len], fast_step))
            } else {
                None
            };

            if let Some((candidate, step)) = fast_candidate {
                if let Some(verdict) = spec.filter.eval_fast(candidate) {
                    pos += step;
                    local_lines += 1;
                    match verdict {
                        FilterVerdict::Accept(hex_slice) => {
                            let ok = decode_hex_into(hex_slice, key_scratch);
                            debug_assert!(ok);
                            push_routed(
                                key_scratch,
                                worker_shift,
                                spec.batch_size,
                                batches,
                                wtxs,
                                brec,
                                stats,
                            )?;
                        }
                        FilterVerdict::FilteredZeros => local_zeros += 1,
                        FilterVerdict::MalformedHex => {
                            if spec.filter.strict {
                                stats.abort_dump.store(true, Ordering::Release);
                                stats.stop_early.store(true, Ordering::Release);
                                return Err(StageError::Root(format!(
                                    "strict mode: invalid hex characters in line: {:?}",
                                    String::from_utf8_lossy(candidate)
                                )));
                            }
                            local_bad += 1;
                        }
                        FilterVerdict::Empty | FilterVerdict::MalformedLength => {}
                    }
                    continue;
                }
            }
        }

        let end = match buf[pos..].iter().position(|&b| b == b'\n') {
            Some(rel) => pos + rel,
            None => len,
        };
        let raw_line = &buf[pos..end];
        pos = if end < len { end + 1 } else { len };

        match spec.filter.eval_line(raw_line, hex_len) {
            FilterVerdict::Empty => {}
            FilterVerdict::MalformedLength => {
                local_lines += 1;
                if spec.filter.strict {
                    stats.abort_dump.store(true, Ordering::Release);
                    stats.stop_early.store(true, Ordering::Release);
                    return Err(StageError::Root(format!(
                        "strict mode: expected {hex_len} hex chars, got line: {:?}",
                        String::from_utf8_lossy(raw_line)
                    )));
                }
                local_bad += 1;
            }
            FilterVerdict::MalformedHex => {
                local_lines += 1;
                if spec.filter.strict {
                    stats.abort_dump.store(true, Ordering::Release);
                    stats.stop_early.store(true, Ordering::Release);
                    return Err(StageError::Root(format!(
                        "strict mode: invalid hex characters in line: {:?}",
                        String::from_utf8_lossy(raw_line)
                    )));
                }
                local_bad += 1;
            }
            FilterVerdict::FilteredZeros => {
                local_lines += 1;
                local_zeros += 1;
            }
            FilterVerdict::Accept(hex_slice) => {
                local_lines += 1;
                let ok = decode_hex_into(hex_slice, key_scratch);
                debug_assert!(ok);
                push_routed(
                    key_scratch,
                    worker_shift,
                    spec.batch_size,
                    batches,
                    wtxs,
                    brec,
                    stats,
                )?;
            }
        }
    }

    Ok((local_lines, local_zeros, local_bad))
}

#[inline(always)]
fn push_routed(
    key: &mut [u8],
    worker_shift: usize,
    batch_size: usize,
    batches: &mut [KeyBatch],
    wtxs: &[SyncSender<KeyBatch>],
    brec: &BatchRecyclePool,
    stats: &SharedStats,
) -> Result<(), StageError> {
    permute_bytes(key);
    let wid = shard_id_of(key) >> worker_shift;
    let batch = &mut batches[wid];
    batch.push_key(key);
    if batch.len() >= batch_size {
        let key_bytes = key.len();
        let recycled = brec[wid]
            .try_lock()
            .ok()
            .and_then(|g| g.try_recv().ok())
            .unwrap_or_else(|| KeyBatch::with_capacity(batch_size, key_bytes));
        let out = std::mem::replace(batch, recycled);
        if wtxs[wid].send(out).is_err() && !stats.stop_early.load(Ordering::Acquire) {
            return Err(StageError::Cascade(format!(
                "worker-{wid} channel closed unexpectedly"
            )));
        }
    }
    Ok(())
}
