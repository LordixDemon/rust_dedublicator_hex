//! Sharded, bounded-RAM SwissTable engine supporting arbitrary fixed key byte widths (`K >= 4`).

mod swiss;

pub use swiss::{BatchContext, BatchStats, KeyBatch, ProbeOutcome, WorkerShards};

pub const NUM_SHARDS: usize = 65_536;
pub const GROUP_SIZE: usize = 16;

/// Precomputed shard geometry for a fixed key byte width and RAM budget.
#[derive(Clone, Copy, Debug)]
pub struct TableLayout {
    pub key_bytes: usize,
    pub suffix_bytes: usize,
    pub bytes_per_slot: usize,
    pub shards_per_worker: usize,
    pub groups_per_shard: usize,
    pub slots_per_shard: usize,
    pub hard_cap_per_shard: usize,
    pub total_slots: u64,
    pub global_cap: u64,
    pub actual_table_bytes: u64,
    pub min_table_bytes: u64,
    pub exceeded_budget: bool,
    pub ctrl_bytes_total: u64,
    pub keys_bytes_total: u64,
}

impl TableLayout {
    /// Compute exact shard geometry for `key_bytes >= 4` and a target table byte budget.
    pub fn compute(
        key_bytes: usize,
        target_table_bytes: u64,
        num_workers: usize,
        load_factor: f64,
        max_items_override: Option<u64>,
    ) -> Result<Self, String> {
        if key_bytes < 4 {
            return Err(format!(
                "key_bytes ({key_bytes}) must be >= 4 (hex_len >= 8)"
            ));
        }
        if !num_workers.is_power_of_two() || num_workers > NUM_SHARDS {
            return Err(format!(
                "num_workers ({num_workers}) must be a power of 2 in 1..={NUM_SHARDS}"
            ));
        }

        let suffix_bytes = key_bytes - 2; // top 2 bytes implicit in 16-bit shard_id
        let bytes_per_slot = 1 + suffix_bytes; // 1B SwissTable ctrl + (K-2)B suffix
        let bytes_per_group = GROUP_SIZE
            .checked_mul(bytes_per_slot)
            .ok_or_else(|| "bytes_per_group overflow".to_string())?;

        let load_factor = load_factor.clamp(0.10, 0.90);
        let shards_per_worker = NUM_SHARDS / num_workers;

        let min_table_bytes = (NUM_SHARDS as u64)
            .checked_mul(bytes_per_group as u64)
            .ok_or_else(|| "min_table_bytes overflow".to_string())?;
        let groups_u64 = (target_table_bytes / min_table_bytes).max(1);
        let groups_per_shard = usize::try_from(groups_u64)
            .map_err(|_| format!("groups_per_shard ({groups_u64}) exceeds usize"))?;
        let slots_per_shard = groups_per_shard
            .checked_mul(GROUP_SIZE)
            .ok_or_else(|| "slots_per_shard overflow".to_string())?;

        // Verify per-worker slab sizes fit safely in usize.
        let worker_slots = shards_per_worker
            .checked_mul(slots_per_shard)
            .ok_or_else(|| "per-worker ctrl slab size overflow".to_string())?;
        worker_slots
            .checked_mul(suffix_bytes)
            .ok_or_else(|| "per-worker keys slab size overflow".to_string())?;

        // Keep at least 7% (and >= 1) slots empty per shard so probing always terminates fast.
        let hard_lf = (load_factor + 0.045).min(0.93);
        let hard_cap_per_shard = ((slots_per_shard as f64 * hard_lf) as usize)
            .min(slots_per_shard - 1)
            .max(1);

        let total_slots = (NUM_SHARDS as u64)
            .checked_mul(slots_per_shard as u64)
            .ok_or_else(|| "total_slots overflow".to_string())?;
        let default_cap = ((total_slots as f64) * load_factor) as u64;
        let max_safe_global = (NUM_SHARDS as u64)
            .checked_mul(hard_cap_per_shard as u64)
            .ok_or_else(|| "max_safe_global overflow".to_string())?;
        let global_cap = match max_items_override {
            Some(v) => v.min(max_safe_global).max(1),
            None => default_cap.min(max_safe_global).max(1),
        };

        let ctrl_bytes_total = total_slots;
        let keys_bytes_total = total_slots
            .checked_mul(suffix_bytes as u64)
            .ok_or_else(|| "keys_bytes_total overflow".to_string())?;
        let actual_table_bytes = ctrl_bytes_total
            .checked_add(keys_bytes_total)
            .ok_or_else(|| "actual_table_bytes overflow".to_string())?;
        let exceeded_budget = actual_table_bytes > target_table_bytes;

        Ok(Self {
            key_bytes,
            suffix_bytes,
            bytes_per_slot,
            shards_per_worker,
            groups_per_shard,
            slots_per_shard,
            hard_cap_per_shard,
            total_slots,
            global_cap,
            actual_table_bytes,
            min_table_bytes,
            exceeded_budget,
            ctrl_bytes_total,
            keys_bytes_total,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_500_gib_layout_for_32b_and_20b() {
        let l32 = TableLayout::compute(32, 498 * 1024 * 1024 * 1024, 16, 0.875, None).unwrap();
        assert_eq!(l32.bytes_per_slot, 31);
        assert!(!l32.exceeded_budget);
        assert!(l32.actual_table_bytes <= 498 * 1024 * 1024 * 1024);
        assert!(l32.global_cap > 15_000_000_000);

        let l20 = TableLayout::compute(20, 498 * 1024 * 1024 * 1024, 16, 0.875, None).unwrap();
        assert_eq!(l20.bytes_per_slot, 19);
        assert!(!l20.exceeded_budget);
        assert!(l20.actual_table_bytes <= 498 * 1024 * 1024 * 1024);
        assert!(l20.global_cap > 24_500_000_000);
    }

    #[test]
    fn test_min_table_exceeded_flag() {
        // 256-byte keys require >= 267 MB for 1 group/shard
        let l = TableLayout::compute(256, 32 * 1024 * 1024, 4, 0.875, None).unwrap();
        assert!(l.exceeded_budget);
        assert_eq!(l.groups_per_shard, 1);
    }
}
