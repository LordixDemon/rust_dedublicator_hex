//! Periodic progress and ETA reporter thread using `Condvar::wait_timeout` for
//! instantaneous shutdown on completion or error.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::config::OnFullPolicy;
use crate::format::{fmt_duration, fmt_num};
use crate::pipeline::{SharedStats, PHASE_DUMP, PHASE_FILL, PHASE_SPILL};

pub struct ProgressHandle {
    stop: Arc<(Mutex<bool>, Condvar)>,
    handle: JoinHandle<()>,
}

impl ProgressHandle {
    pub fn stop_and_join(self) {
        let (lock, cvar) = &*self.stop;
        {
            let mut stopped = lock.lock().unwrap_or_else(|e| e.into_inner());
            *stopped = true;
            cvar.notify_all();
        }
        let _ = self.handle.join();
    }
}

pub fn spawn_progress_reporter(
    stats: Arc<SharedStats>,
    interval: Duration,
    input_size: u64,
    global_cap: u64,
    on_full: OnFullPolicy,
    t_stream_start: Instant,
) -> Result<ProgressHandle, String> {
    let stop = Arc::new((Mutex::new(false), Condvar::new()));
    let stop_bg = Arc::clone(&stop);

    let handle = thread::Builder::new()
        .name("progress".into())
        .spawn(move || {
            let mut last_time = Instant::now();
            let mut last_read = 0u64;
            let mut last_dump = 0u64;

            let (lock, cvar) = &*stop_bg;
            let mut stopped = lock.lock().unwrap_or_else(|e| e.into_inner());
            while !*stopped {
                let (guard, _) = cvar
                    .wait_timeout(stopped, interval)
                    .unwrap_or_else(|e| e.into_inner());
                stopped = guard;
                if *stopped {
                    break;
                }

                let dt = last_time.elapsed().as_secs_f64().max(0.001);
                last_time = Instant::now();
                let phase = stats.phase.load(Ordering::Acquire);
                match phase {
                    PHASE_FILL | PHASE_SPILL => {
                        let br = stats.bytes_read.load(Ordering::Relaxed);
                        let dbr = br.saturating_sub(last_read);
                        last_read = br;
                        let gbs = (dbr as f64 / dt) / 1e9;
                        let ins = stats.global_inserted.load(Ordering::Relaxed);
                        let dups = stats.duplicates_dropped.load(Ordering::Relaxed);
                        let zskip = stats.skipped_zeros.load(Ordering::Relaxed);
                        let ovf = stats.overflow_lines.load(Ordering::Relaxed);
                        let tag = if phase == PHASE_FILL {
                            "PHASE 1 FILL "
                        } else {
                            match on_full {
                                OnFullPolicy::Spill => "PHASE 2 SPILL",
                                OnFullPolicy::Drop => "PHASE 2 DROP ",
                                OnFullPolicy::Stop => "PHASE 2 STOP ",
                                OnFullPolicy::Error => "PHASE 2 FULL ",
                            }
                        };
                        if input_size > 0 {
                            let pct = (br as f64 / input_size as f64) * 100.0;
                            let elapsed = t_stream_start.elapsed().as_secs_f64().max(0.001);
                            let avg_bps = br as f64 / elapsed;
                            let eta_s = if avg_bps > 1.0 && input_size > br {
                                ((input_size - br) as f64 / avg_bps) as u64
                            } else {
                                0
                            };
                            eprintln!(
                                "[{tag}] {pct:5.1}% | {:.2}/{:.2} GB ({gbs:.2} GB/s, ETA {}) | set: {} ({:.1}%) | dup: {} | filtered: {} | overflow: {}",
                                br as f64 / 1e9,
                                input_size as f64 / 1e9,
                                fmt_duration(eta_s),
                                fmt_num(ins),
                                (ins as f64 / global_cap as f64) * 100.0,
                                fmt_num(dups),
                                fmt_num(zskip),
                                fmt_num(ovf),
                            );
                        } else {
                            eprintln!(
                                "[{tag}] {:.2} GB read ({gbs:.2} GB/s) | set: {} ({:.1}%) | dup: {} | filtered: {} | overflow: {}",
                                br as f64 / 1e9,
                                fmt_num(ins),
                                (ins as f64 / global_cap as f64) * 100.0,
                                fmt_num(dups),
                                fmt_num(zskip),
                                fmt_num(ovf),
                            );
                        }
                    }
                    PHASE_DUMP => {
                        let dl = stats.dumped_lines.load(Ordering::Relaxed);
                        let db = stats.dumped_bytes.load(Ordering::Relaxed);
                        let ddb = db.saturating_sub(last_dump);
                        last_dump = db;
                        let gbs = (ddb as f64 / dt) / 1e9;
                        let total_u = stats.global_inserted.load(Ordering::Relaxed);
                        let pct = if total_u > 0 {
                            (dl as f64 / total_u as f64) * 100.0
                        } else {
                            100.0
                        };
                        eprintln!(
                            "[PHASE 3 DUMP ] {pct:5.1}% | {} / {} unique | {:.2} GB written ({gbs:.2} GB/s)",
                            fmt_num(dl),
                            fmt_num(total_u),
                            db as f64 / 1e9,
                        );
                    }
                    _ => {}
                }
            }
        })
        .map_err(|e| format!("failed to spawn progress thread: {e}"))?;

    Ok(ProgressHandle { stop, handle })
}
