//! Dedicated buffered writer threads with buffer recycling, immediate error signaling,
//! and optional write-side `posix_fadvise(POSIX_FADV_DONTNEED)`.

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use crate::pipeline::{SharedStats, StageError};
use crate::sys::fadvise_dontneed;

const WRITER_BUF_BYTES: usize = 8 * 1024 * 1024;
const WRITE_FADVISE_WINDOW: u64 = 256 * 1024 * 1024;

pub type BufRecyclePool = Arc<Mutex<Receiver<Vec<u8>>>>;

pub fn open_output_file(path: &Path, append: bool, label: &str) -> Result<File, String> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true);
    if append {
        opts.append(true);
    } else {
        opts.truncate(true);
    }
    opts.open(path)
        .map_err(|e| format!("failed to open {label} output {:?}: {e}", path))
}

#[inline]
pub fn take_recycled_buf(pool: &BufRecyclePool, capacity: usize) -> Vec<u8> {
    pool.try_lock()
        .ok()
        .and_then(|g| g.try_recv().ok())
        .unwrap_or_else(|| Vec::with_capacity(capacity))
}

pub fn spawn_overflow_writer(
    overflow_file: File,
    use_fadvise: bool,
    overflow_rx: Receiver<Vec<u8>>,
    ovf_rec_tx: SyncSender<Vec<u8>>,
    stats: Arc<SharedStats>,
) -> Result<JoinHandle<Result<u64, StageError>>, String> {
    thread::Builder::new()
        .name("writer-overflow".into())
        .spawn(move || {
            let start_off = overflow_file.metadata().map(|m| m.len()).unwrap_or(0);
            let mut w = BufWriter::with_capacity(WRITER_BUF_BYTES, overflow_file);
            let mut total_bytes = 0u64;
            let mut advised = 0u64;
            while let Ok(mut buf) = overflow_rx.recv() {
                if let Err(e) = w.write_all(&buf) {
                    stats.abort_dump.store(true, Ordering::Release);
                    stats.stop_early.store(true, Ordering::Release);
                    return Err(StageError::Root(format!(
                        "write error on overflow file: {e}"
                    )));
                }
                let n = buf.len() as u64;
                total_bytes += n;
                stats.overflow_bytes.fetch_add(n, Ordering::Relaxed);
                buf.clear();
                let _ = ovf_rec_tx.try_send(buf);

                if use_fadvise && total_bytes > advised + WRITE_FADVISE_WINDOW * 2 {
                    let drop_to = total_bytes - WRITE_FADVISE_WINDOW;
                    fadvise_dontneed(w.get_ref(), start_off + advised, drop_to - advised);
                    advised = drop_to;
                }
            }
            if let Err(e) = w.flush() {
                stats.abort_dump.store(true, Ordering::Release);
                stats.stop_early.store(true, Ordering::Release);
                return Err(StageError::Root(format!(
                    "flush error on overflow file: {e}"
                )));
            }
            Ok(total_bytes)
        })
        .map_err(|e| format!("failed to spawn writer-overflow: {e}"))
}

pub fn spawn_unique_writer(
    mut unique_file: File,
    use_fadvise: bool,
    unique_rx: Receiver<(Vec<u8>, u64)>,
    uniq_rec_tx: SyncSender<Vec<u8>>,
    stats: Arc<SharedStats>,
) -> Result<JoinHandle<Result<u64, StageError>>, String> {
    thread::Builder::new()
        .name("writer-unique".into())
        .spawn(move || {
            let start_off = unique_file.metadata().map(|m| m.len()).unwrap_or(0);
            let mut total_bytes = 0u64;
            let mut advised = 0u64;
            while let Ok((mut buf, lines)) = unique_rx.recv() {
                if let Err(e) = unique_file.write_all(&buf) {
                    stats.abort_dump.store(true, Ordering::Release);
                    return Err(StageError::Root(format!("write error on unique file: {e}")));
                }
                let n = buf.len() as u64;
                total_bytes += n;
                stats.dumped_bytes.fetch_add(n, Ordering::Relaxed);
                stats.dumped_lines.fetch_add(lines, Ordering::Relaxed);
                buf.clear();
                let _ = uniq_rec_tx.try_send(buf);

                if use_fadvise && total_bytes > advised + WRITE_FADVISE_WINDOW * 2 {
                    let drop_to = total_bytes - WRITE_FADVISE_WINDOW;
                    fadvise_dontneed(&unique_file, start_off + advised, drop_to - advised);
                    advised = drop_to;
                }
            }
            if let Err(e) = unique_file.flush() {
                stats.abort_dump.store(true, Ordering::Release);
                return Err(StageError::Root(format!("flush error on unique file: {e}")));
            }
            Ok(total_bytes)
        })
        .map_err(|e| format!("failed to spawn writer-unique: {e}"))
}
