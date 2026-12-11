//! Lock-free, shard-partitioned SwissTable implementation.
//!
//! Monomorphizes hot inner loops for common key widths (16, 20, 32, 64 raw bytes =
//! 32, 40, 64, 128 hex chars) and seamlessly supports any other width `>= 4` bytes via
//! the dynamic path with zero code duplication.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::bijection::{hash_suffix, inv_permute_bytes, shard_id_of};
use crate::config::{OnFullPolicy, OutputFormatConfig};
use crate::hex::{encode_hex_line_into, encoded_line_len};
use crate::sys::{AllocPolicy, MmapBuf};
use crate::table::{TableLayout, GROUP_SIZE};

const EMPTY: u8 = 0x80;
const PREFETCH_DIST: usize = 16;

/// Contiguous, allocation-free batch of fixed-width permuted keys (`count * key_bytes`).
#[derive(Debug)]
pub struct KeyBatch {
    pub data: Vec<u8>,
    pub key_bytes: usize,
}

impl KeyBatch {
    pub fn with_capacity(max_keys: usize, key_bytes: usize) -> Self {
        Self {
            data: Vec::with_capacity(max_keys * key_bytes),
            key_bytes,
        }
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.data.len() / self.key_bytes
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    #[inline(always)]
    pub fn push_key(&mut self, key: &[u8]) {
        debug_assert_eq!(key.len(), self.key_bytes);
        self.data.extend_from_slice(key);
    }

    #[inline(always)]
    pub fn clear(&mut self) {
        self.data.clear();
    }
}

/// Shared freeze coordination and output policy passed to [`WorkerShards::process_batch`].
pub struct BatchContext<'a> {
    pub frozen: &'a AtomicBool,
    pub stop_early: &'a AtomicBool,
    pub abort_dump: &'a AtomicBool,
    pub global_inserted: &'a AtomicU64,
    pub global_cap: u64,
    pub num_workers: usize,
    pub on_full: OnFullPolicy,
    pub output_format: OutputFormatConfig,
    pub overflow_flush_threshold: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    Inserted,
    Duplicate,
    NotFoundFrozenOrFull,
}

#[derive(Default, Clone, Copy, Debug)]
pub struct BatchStats {
    pub inserted: u64,
    pub duplicates: u64,
    pub overflow: u64,
    pub triggered_freeze: bool,
    pub error_on_full: bool,
}

#[inline(always)]
fn fast_range(hash: u64, n: usize) -> usize {
    (((hash as u128) * (n as u128)) >> 64) as usize
}

/// Atomically reserve 1 slot against `global_cap` without ever overshooting.
#[inline(always)]
fn try_reserve_global(global_inserted: &AtomicU64, global_cap: u64) -> bool {
    let mut cur = global_inserted.load(Ordering::Relaxed);
    loop {
        if cur >= global_cap {
            return false;
        }
        match global_inserted.compare_exchange_weak(
            cur,
            cur + 1,
            Ordering::AcqRel,
            Ordering::Relaxed,
        ) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn group_match_and_empty(ctrl_ptr: *const u8, h2: u8) -> (u16, u16) {
    use std::arch::x86_64::{
        __m128i, _mm_cmpeq_epi8, _mm_loadu_si128, _mm_movemask_epi8, _mm_set1_epi8,
    };
    let v = _mm_loadu_si128(ctrl_ptr as *const __m128i);
    let target = _mm_set1_epi8(h2 as i8);
    let cmp = _mm_cmpeq_epi8(v, target);
    let m_mask = _mm_movemask_epi8(cmp) as u16;
    let e_mask = _mm_movemask_epi8(v) as u16;
    (m_mask, e_mask)
}

#[cfg(not(target_arch = "x86_64"))]
#[inline(always)]
unsafe fn group_match_and_empty(ctrl_ptr: *const u8, h2: u8) -> (u16, u16) {
    let mut m_mask = 0u16;
    let mut e_mask = 0u16;
    for i in 0..16 {
        let b = *ctrl_ptr.add(i);
        if b == h2 {
            m_mask |= 1u16 << i;
        }
        if (b & 0x80) != 0 {
            e_mask |= 1u16 << i;
        }
    }
    (m_mask, e_mask)
}

#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn group_empty_mask(ctrl_ptr: *const u8) -> u16 {
    use std::arch::x86_64::{__m128i, _mm_loadu_si128, _mm_movemask_epi8};
    let v = _mm_loadu_si128(ctrl_ptr as *const __m128i);
    _mm_movemask_epi8(v) as u16
}

#[cfg(not(target_arch = "x86_64"))]
#[inline(always)]
unsafe fn group_empty_mask(ctrl_ptr: *const u8) -> u16 {
    let mut e_mask = 0u16;
    for i in 0..16 {
        if (*ctrl_ptr.add(i) & 0x80) != 0 {
            e_mask |= 1u16 << i;
        }
    }
    e_mask
}

/// Exclusive shard slice owned by a single worker thread.
pub struct WorkerShards {
    worker_id: usize,
    key_bytes: usize,
    suffix_bytes: usize,
    shard_base: usize,
    shards_per_worker: usize,
    shard_mask: usize,
    num_groups: usize,
    slots_per_shard: usize,
    hard_cap_per_shard: usize,
    ctrl: MmapBuf,
    keys: MmapBuf,
    shard_lens: Vec<u64>,
    total_len: u64,
}

impl WorkerShards {
    pub fn allocate(
        worker_id: usize,
        layout: TableLayout,
        alloc_policy: AllocPolicy,
        prefault_keys: bool,
    ) -> Result<Self, String> {
        let ctrl_bytes = layout
            .shards_per_worker
            .checked_mul(layout.slots_per_shard)
            .ok_or_else(|| "ctrl slab size overflow".to_string())?;
        let keys_bytes = ctrl_bytes
            .checked_mul(layout.suffix_bytes)
            .ok_or_else(|| "keys slab size overflow".to_string())?;

        let mut ctrl = MmapBuf::new(ctrl_bytes, alloc_policy)?;
        ctrl.fill_byte(EMPTY);

        let mut keys = MmapBuf::new(keys_bytes, alloc_policy)?;
        if prefault_keys {
            keys.prefault(alloc_policy.use_thp);
        }

        let shard_base = worker_id * layout.shards_per_worker;
        Ok(Self {
            worker_id,
            key_bytes: layout.key_bytes,
            suffix_bytes: layout.suffix_bytes,
            shard_base,
            shards_per_worker: layout.shards_per_worker,
            shard_mask: layout.shards_per_worker - 1,
            num_groups: layout.groups_per_shard,
            slots_per_shard: layout.slots_per_shard,
            hard_cap_per_shard: layout.hard_cap_per_shard,
            ctrl,
            keys,
            shard_lens: vec![0u64; layout.shards_per_worker],
            total_len: 0,
        })
    }

    #[cfg(test)]
    #[inline(always)]
    pub fn total_len(&self) -> u64 {
        self.total_len
    }

    #[inline(always)]
    fn prefetch_ctrl(&self, key: &[u8], suffix_len: usize) {
        let local_shard = shard_id_of(key) & self.shard_mask;
        let (h1, _) = hash_suffix(&key[..suffix_len]);
        let g = fast_range(h1, self.num_groups);
        let offset = local_shard * self.slots_per_shard + g * GROUP_SIZE;
        #[cfg(target_arch = "x86_64")]
        unsafe {
            use std::arch::x86_64::{_mm_prefetch, _MM_HINT_T0};
            _mm_prefetch::<_MM_HINT_T0>(self.ctrl.as_ptr().add(offset) as *const i8);
        }
        #[cfg(not(target_arch = "x86_64"))]
        let _ = offset;
    }

    #[inline(always)]
    fn probe_impl<const FIXED_K: usize>(
        &mut self,
        key: &[u8],
        read_only: bool,
        exact_cap: Option<(&AtomicU64, u64)>,
    ) -> ProbeOutcome {
        let suffix_len = if FIXED_K > 0 {
            FIXED_K - 2
        } else {
            self.suffix_bytes
        };
        let shard_id = shard_id_of(key);
        debug_assert!(
            shard_id >= self.shard_base && shard_id < self.shard_base + self.shards_per_worker,
            "key routed to wrong worker: worker={}, shard_id={}",
            self.worker_id,
            shard_id
        );
        let local_shard = shard_id & self.shard_mask;
        let suffix = &key[..suffix_len];
        let (h1, h2) = hash_suffix(suffix);

        let shard_slot_base = local_shard * self.slots_per_shard;
        let ctrl_base = self.ctrl.as_mut_ptr();
        let keys_base = self.keys.as_mut_ptr();

        let mut g = fast_range(h1, self.num_groups);
        loop {
            let group_slot = shard_slot_base + g * GROUP_SIZE;
            let ctrl_ptr = unsafe { ctrl_base.add(group_slot) };
            let (mut m_mask, e_mask) = unsafe { group_match_and_empty(ctrl_ptr, h2) };

            while m_mask != 0 {
                let bit = m_mask.trailing_zeros() as usize;
                m_mask &= m_mask - 1;
                let slot = group_slot + bit;
                let stored = unsafe {
                    std::slice::from_raw_parts(keys_base.add(slot * suffix_len), suffix_len)
                };
                if stored == suffix {
                    return ProbeOutcome::Duplicate;
                }
            }

            if e_mask != 0 {
                if read_only || (self.shard_lens[local_shard] as usize) >= self.hard_cap_per_shard {
                    return ProbeOutcome::NotFoundFrozenOrFull;
                }
                if let Some((global_inserted, global_cap)) = exact_cap {
                    if !try_reserve_global(global_inserted, global_cap) {
                        return ProbeOutcome::NotFoundFrozenOrFull;
                    }
                }
                let bit = e_mask.trailing_zeros() as usize;
                let slot = group_slot + bit;
                unsafe {
                    *ctrl_ptr.add(bit) = h2;
                    std::ptr::copy_nonoverlapping(
                        suffix.as_ptr(),
                        keys_base.add(slot * suffix_len),
                        suffix_len,
                    );
                }
                self.shard_lens[local_shard] += 1;
                self.total_len += 1;
                return ProbeOutcome::Inserted;
            }

            g += 1;
            if g == self.num_groups {
                g = 0;
            }
        }
    }

    /// Process a batch of permuted keys with 16-ahead software prefetching.
    pub fn process_batch<F>(
        &mut self,
        batch: &KeyBatch,
        ctx: &BatchContext<'_>,
        overflow_buf: &mut Vec<u8>,
        flush_overflow: F,
    ) -> BatchStats
    where
        F: FnMut(&mut Vec<u8>),
    {
        assert_eq!(
            batch.key_bytes, self.key_bytes,
            "KeyBatch key_bytes ({}) does not match WorkerShards key_bytes ({})",
            batch.key_bytes, self.key_bytes
        );
        match self.key_bytes {
            16 => self.process_batch_impl::<16, F>(batch, ctx, overflow_buf, flush_overflow),
            20 => self.process_batch_impl::<20, F>(batch, ctx, overflow_buf, flush_overflow),
            32 => self.process_batch_impl::<32, F>(batch, ctx, overflow_buf, flush_overflow),
            64 => self.process_batch_impl::<64, F>(batch, ctx, overflow_buf, flush_overflow),
            _ => self.process_batch_impl::<0, F>(batch, ctx, overflow_buf, flush_overflow),
        }
    }

    #[inline(always)]
    fn process_batch_impl<const FIXED_K: usize, F>(
        &mut self,
        batch: &KeyBatch,
        ctx: &BatchContext<'_>,
        overflow_buf: &mut Vec<u8>,
        mut flush_overflow: F,
    ) -> BatchStats
    where
        F: FnMut(&mut Vec<u8>),
    {
        let k = if FIXED_K > 0 { FIXED_K } else { self.key_bytes };
        let suffix_len = k - 2;
        let data = &batch.data;
        assert_eq!(
            data.len() % k,
            0,
            "KeyBatch data length ({}) is not a multiple of key_bytes ({k})",
            data.len()
        );

        let mut stats = BatchStats::default();
        let len = data.len() / k;
        if len == 0 {
            return stats;
        }

        let mut local_frozen = ctx.frozen.load(Ordering::Acquire);
        if local_frozen && ctx.on_full == OnFullPolicy::Stop {
            return stats;
        }

        // Switch from batched 512-item global accounting to exact per-insert CAS reservation
        // strictly before total inserts across all workers could ever reach global_cap.
        let near_margin = (ctx.num_workers as u64).saturating_mul(1024);
        let mut cached_global = if local_frozen {
            ctx.global_cap
        } else {
            ctx.global_inserted.load(Ordering::Relaxed)
        };
        let mut exact_mode =
            !local_frozen && cached_global.saturating_add(near_margin) >= ctx.global_cap;
        let mut pending_inserted = 0u64;

        let mut scratch = [0u8; 256];
        let mut scratch_dyn = if k > 256 { vec![0u8; k] } else { Vec::new() };

        let prime = PREFETCH_DIST.min(len);
        for i in 0..prime {
            self.prefetch_ctrl(&data[i * k..(i + 1) * k], suffix_len);
        }

        for i in 0..len {
            if i + PREFETCH_DIST < len {
                let pi = i + PREFETCH_DIST;
                self.prefetch_ctrl(&data[pi * k..(pi + 1) * k], suffix_len);
            }

            if !local_frozen && !exact_mode {
                if (i & 511) == 511 {
                    if pending_inserted > 0 {
                        cached_global = ctx
                            .global_inserted
                            .fetch_add(pending_inserted, Ordering::AcqRel)
                            + pending_inserted;
                        pending_inserted = 0;
                    } else {
                        cached_global = ctx.global_inserted.load(Ordering::Relaxed);
                    }
                    if ctx.frozen.load(Ordering::Acquire) || cached_global >= ctx.global_cap {
                        local_frozen = true;
                        if !ctx.frozen.swap(true, Ordering::AcqRel) {
                            stats.triggered_freeze = true;
                        }
                    } else if cached_global.saturating_add(near_margin) >= ctx.global_cap {
                        exact_mode = true;
                    }
                } else if cached_global
                    .saturating_add(pending_inserted)
                    .saturating_add(near_margin)
                    >= ctx.global_cap
                {
                    if pending_inserted > 0 {
                        cached_global = ctx
                            .global_inserted
                            .fetch_add(pending_inserted, Ordering::AcqRel)
                            + pending_inserted;
                        pending_inserted = 0;
                    }
                    exact_mode = true;
                }
            }

            if local_frozen && ctx.on_full == OnFullPolicy::Stop {
                ctx.stop_early.store(true, Ordering::Release);
                break;
            }

            let key = &data[i * k..(i + 1) * k];
            let exact_cap = if !local_frozen && exact_mode {
                Some((ctx.global_inserted, ctx.global_cap))
            } else {
                None
            };

            match self.probe_impl::<FIXED_K>(key, local_frozen, exact_cap) {
                ProbeOutcome::Inserted => {
                    if exact_cap.is_none() {
                        pending_inserted += 1;
                    }
                    stats.inserted += 1;
                }
                ProbeOutcome::Duplicate => {
                    stats.duplicates += 1;
                }
                ProbeOutcome::NotFoundFrozenOrFull => {
                    if !local_frozen {
                        local_frozen = true;
                        if !ctx.frozen.swap(true, Ordering::AcqRel) {
                            stats.triggered_freeze = true;
                        }
                    }
                    match ctx.on_full {
                        OnFullPolicy::Spill => {
                            let tmp: &mut [u8] = if k <= 256 {
                                &mut scratch[..k]
                            } else {
                                &mut scratch_dyn[..k]
                            };
                            tmp.copy_from_slice(key);
                            inv_permute_bytes(tmp);
                            encode_hex_line_into(
                                tmp,
                                ctx.output_format.uppercase,
                                ctx.output_format.prefix_0x,
                                overflow_buf,
                            );
                            stats.overflow += 1;
                            if overflow_buf.len() >= ctx.overflow_flush_threshold {
                                flush_overflow(overflow_buf);
                            }
                        }
                        OnFullPolicy::Drop => {
                            stats.overflow += 1;
                        }
                        OnFullPolicy::Stop => {
                            ctx.stop_early.store(true, Ordering::Release);
                            break;
                        }
                        OnFullPolicy::Error => {
                            ctx.abort_dump.store(true, Ordering::Release);
                            ctx.stop_early.store(true, Ordering::Release);
                            stats.error_on_full = true;
                            break;
                        }
                    }
                }
            }
        }

        if pending_inserted > 0 {
            ctx.global_inserted
                .fetch_add(pending_inserted, Ordering::AcqRel);
        }

        stats
    }

    /// Dump every unique key stored in this worker's shards back into formatted hex lines.
    /// `emit_chunk` returns `true` to continue or `false` to abort early (e.g. writer error).
    pub fn dump_all<G, F>(
        &self,
        chunk_bytes: usize,
        out_fmt: OutputFormatConfig,
        get_buf: G,
        emit_chunk: F,
    ) -> u64
    where
        G: FnMut() -> Vec<u8>,
        F: FnMut(Vec<u8>, u64) -> bool,
    {
        match self.key_bytes {
            16 => self.dump_all_impl::<16, G, F>(chunk_bytes, out_fmt, get_buf, emit_chunk),
            20 => self.dump_all_impl::<20, G, F>(chunk_bytes, out_fmt, get_buf, emit_chunk),
            32 => self.dump_all_impl::<32, G, F>(chunk_bytes, out_fmt, get_buf, emit_chunk),
            64 => self.dump_all_impl::<64, G, F>(chunk_bytes, out_fmt, get_buf, emit_chunk),
            _ => self.dump_all_impl::<0, G, F>(chunk_bytes, out_fmt, get_buf, emit_chunk),
        }
    }

    #[inline(always)]
    fn dump_all_impl<const FIXED_K: usize, G, F>(
        &self,
        chunk_bytes: usize,
        out_fmt: OutputFormatConfig,
        mut get_buf: G,
        mut emit_chunk: F,
    ) -> u64
    where
        G: FnMut() -> Vec<u8>,
        F: FnMut(Vec<u8>, u64) -> bool,
    {
        let k = if FIXED_K > 0 { FIXED_K } else { self.key_bytes };
        let suffix_len = k - 2;
        let line_len = encoded_line_len(k, out_fmt.prefix_0x);
        let mut buf = get_buf();
        buf.clear();
        if buf.capacity() < chunk_bytes + line_len {
            buf.reserve(chunk_bytes + line_len - buf.len());
        }
        let mut buf_lines = 0u64;
        let mut total_dumped = 0u64;
        let mut aborted = false;

        let ctrl_base = self.ctrl.as_ptr();
        let keys_base = self.keys.as_ptr();

        let mut scratch = [0u8; 256];
        let mut scratch_dyn = if k > 256 { vec![0u8; k] } else { Vec::new() };

        'shards: for local_shard in 0..self.shards_per_worker {
            if self.shard_lens[local_shard] == 0 {
                continue;
            }
            let shard_id = (self.shard_base + local_shard) as u16;
            let shard_le = shard_id.to_le_bytes();
            let shard_slot_base = local_shard * self.slots_per_shard;

            for g in 0..self.num_groups {
                let group_slot = shard_slot_base + g * GROUP_SIZE;
                let e_mask = unsafe { group_empty_mask(ctrl_base.add(group_slot)) };
                let mut occ_mask = !e_mask;
                while occ_mask != 0 {
                    let bit = occ_mask.trailing_zeros() as usize;
                    occ_mask &= occ_mask - 1;
                    let slot = group_slot + bit;

                    let tmp: &mut [u8] = if k <= 256 {
                        &mut scratch[..k]
                    } else {
                        &mut scratch_dyn[..k]
                    };
                    unsafe {
                        std::ptr::copy_nonoverlapping(
                            keys_base.add(slot * suffix_len),
                            tmp.as_mut_ptr(),
                            suffix_len,
                        );
                    }
                    tmp[suffix_len] = shard_le[0];
                    tmp[suffix_len + 1] = shard_le[1];
                    inv_permute_bytes(tmp);
                    encode_hex_line_into(tmp, out_fmt.uppercase, out_fmt.prefix_0x, &mut buf);

                    buf_lines += 1;
                    total_dumped += 1;

                    if buf.len() >= chunk_bytes {
                        let mut next = get_buf();
                        next.clear();
                        let out = std::mem::replace(&mut buf, next);
                        let lines = buf_lines;
                        buf_lines = 0;
                        if !emit_chunk(out, lines) {
                            aborted = true;
                            break 'shards;
                        }
                    }
                }
            }
        }

        if !aborted && !buf.is_empty() && !emit_chunk(buf, buf_lines) {
            aborted = true;
        }

        if !aborted {
            debug_assert_eq!(
                total_dumped, self.total_len,
                "dumped count mismatch in worker {}",
                self.worker_id
            );
        }
        total_dumped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bijection::permute_bytes;
    use crate::hex::decode_hex_into;
    use std::collections::HashSet;

    fn run_roundtrip_test_for_width(key_bytes: usize) {
        let layout =
            TableLayout::compute(key_bytes, 32 * 1024 * 1024, 1, 0.875, Some(4_000)).unwrap();
        let policy = AllocPolicy {
            use_thp: false,
            numa_nodemask: 1,
            numa_interleave: false,
        };
        let mut shards = WorkerShards::allocate(0, layout, policy, false).expect("alloc");

        let frozen = AtomicBool::new(false);
        let stop_early = AtomicBool::new(false);
        let abort_dump = AtomicBool::new(false);
        let global_inserted = AtomicU64::new(0);

        let fill_key = |i: u64, dst: &mut [u8]| {
            dst[0..8].copy_from_slice(&i.to_le_bytes());
            for (j, b) in dst[8..].iter_mut().enumerate() {
                *b = (i.wrapping_mul(31).wrapping_add(j as u64 * 17)) as u8;
            }
        };

        let mut batch = KeyBatch::with_capacity(11_000, key_bytes);
        let mut expected_all = HashSet::new();
        let mut raw = vec![0u8; key_bytes];
        for i in 0..8_000u64 {
            fill_key(i, &mut raw);
            expected_all.insert(raw.clone());
            let mut perm = raw.clone();
            permute_bytes(&mut perm);
            batch.push_key(&perm);
        }
        assert_eq!(expected_all.len(), 8_000);

        for i in (0..1_500u64).chain(6_500..8_000u64) {
            fill_key(i, &mut raw);
            let mut perm = raw.clone();
            permute_bytes(&mut perm);
            batch.push_key(&perm);
        }

        let ctx = BatchContext {
            frozen: &frozen,
            stop_early: &stop_early,
            abort_dump: &abort_dump,
            global_inserted: &global_inserted,
            global_cap: layout.global_cap,
            num_workers: 1,
            on_full: OnFullPolicy::Spill,
            output_format: OutputFormatConfig::default(),
            overflow_flush_threshold: 1024 * 1024,
        };
        let mut overflow_raw = Vec::new();
        let stats = shards.process_batch(&batch, &ctx, &mut overflow_raw, |_| {});

        assert!(frozen.load(Ordering::Relaxed));
        assert_eq!(stats.inserted, 4_000);
        assert_eq!(shards.total_len(), 4_000);
        assert_eq!(stats.duplicates, 1_500);
        assert_eq!(stats.overflow, 5_500);

        let line_len = key_bytes * 2 + 1;
        let mut dumped_raw = Vec::new();
        let dumped = shards.dump_all(
            64 * 1024,
            OutputFormatConfig::default(),
            || Vec::with_capacity(64 * 1024 + line_len),
            |c, _| {
                dumped_raw.extend_from_slice(&c);
                true
            },
        );
        assert_eq!(dumped, 4_000);

        let mut set_2 = HashSet::new();
        for chunk in dumped_raw.chunks_exact(line_len) {
            assert_eq!(chunk[line_len - 1], b'\n');
            assert!(decode_hex_into(&chunk[..line_len - 1], &mut raw));
            assert!(set_2.insert(raw.clone()));
        }

        let mut set_1 = HashSet::new();
        for chunk in overflow_raw.chunks_exact(line_len) {
            assert_eq!(chunk[line_len - 1], b'\n');
            assert!(decode_hex_into(&chunk[..line_len - 1], &mut raw));
            assert!(!set_2.contains(&raw));
            set_1.insert(raw.clone());
        }

        let union: HashSet<_> = set_1.union(&set_2).cloned().collect();
        assert_eq!(union, expected_all);
    }

    #[test]
    fn test_fixed_and_dynamic_key_widths() {
        for key_bytes in [8usize, 16, 20, 32, 48, 64] {
            run_roundtrip_test_for_width(key_bytes);
        }
    }

    #[test]
    fn test_dump_early_abort_stops_immediately() {
        let layout = TableLayout::compute(16, 32 * 1024 * 1024, 1, 0.875, None).unwrap();
        let policy = AllocPolicy {
            use_thp: false,
            numa_nodemask: 1,
            numa_interleave: false,
        };
        let mut shards = WorkerShards::allocate(0, layout, policy, false).unwrap();
        let frozen = AtomicBool::new(false);
        let stop_early = AtomicBool::new(false);
        let abort_dump = AtomicBool::new(false);
        let global_inserted = AtomicU64::new(0);

        let mut batch = KeyBatch::with_capacity(5_000, 16);
        let mut raw = [0u8; 16];
        for i in 0..5_000u64 {
            raw[0..8].copy_from_slice(&i.to_le_bytes());
            permute_bytes(&mut raw);
            batch.push_key(&raw);
        }
        let ctx = BatchContext {
            frozen: &frozen,
            stop_early: &stop_early,
            abort_dump: &abort_dump,
            global_inserted: &global_inserted,
            global_cap: layout.global_cap,
            num_workers: 1,
            on_full: OnFullPolicy::Error,
            output_format: OutputFormatConfig::default(),
            overflow_flush_threshold: 1024,
        };
        shards.process_batch(&batch, &ctx, &mut Vec::new(), |_| {});

        let mut calls = 0usize;
        let dumped = shards.dump_all(
            1024,
            OutputFormatConfig::default(),
            || Vec::with_capacity(2048),
            |_, _| {
                calls += 1;
                false // abort on very first chunk!
            },
        );
        assert_eq!(calls, 1);
        assert!(dumped < 5_000);
    }
}
