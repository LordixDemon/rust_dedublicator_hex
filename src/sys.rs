//! Linux 64-bit memory and I/O primitives: 2 MiB-aligned anonymous `mmap`, optional
//! Transparent Huge Pages (`MADV_HUGEPAGE`), optional multi-NUMA interleaving
//! (`mbind(MPOL_INTERLEAVE)`), `/proc/meminfo` RAM detection, file identity checks,
//! and `posix_fadvise`.

#[cfg(not(all(target_os = "linux", target_pointer_width = "64")))]
compile_error!("rust_dedublicator_hex requires 64-bit Linux");

use std::ffi::c_void;
use std::fs::{File, Metadata};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const MAP_PRIVATE: i32 = 0x02;
const MAP_ANONYMOUS: i32 = 0x20;
const MADV_HUGEPAGE: i32 = 14;
const POSIX_FADV_SEQUENTIAL: i32 = 2;
#[cfg(not(target_arch = "s390x"))]
const POSIX_FADV_DONTNEED: i32 = 4;
#[cfg(target_arch = "s390x")]
const POSIX_FADV_DONTNEED: i32 = 6;

#[cfg(target_arch = "x86_64")]
const SYS_MBIND: i64 = 237;
#[cfg(target_arch = "aarch64")]
const SYS_MBIND: i64 = 235;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const MPOL_INTERLEAVE: usize = 3;

const HUGE_PAGE_SIZE: usize = 2 * 1024 * 1024;
const PAGE_SIZE: usize = 4096;

extern "C" {
    fn mmap(
        addr: *mut c_void,
        length: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, length: usize) -> i32;
    fn madvise(addr: *mut c_void, length: usize, advice: i32) -> i32;
    fn posix_fadvise(fd: i32, offset: i64, len: i64, advice: i32) -> i32;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn syscall(num: i64, ...) -> i64;
}

#[derive(Clone, Copy, Debug)]
pub struct AllocPolicy {
    pub use_thp: bool,
    pub numa_nodemask: u64,
    pub numa_interleave: bool,
}

/// Owned anonymous memory region, 2 MiB-aligned when large so Linux THP can back
/// the entire slab with 2 MiB huge pages.
pub struct MmapBuf {
    raw_ptr: *mut u8,
    raw_len: usize,
    ptr: *mut u8,
    len: usize,
}

unsafe impl Send for MmapBuf {}
unsafe impl Sync for MmapBuf {}

fn round_up_checked(val: usize, align: usize) -> Result<usize, String> {
    let rem = val % align;
    if rem == 0 {
        Ok(val)
    } else {
        val.checked_add(align - rem)
            .ok_or_else(|| format!("memory allocation size overflow ({val} bytes)"))
    }
}

impl MmapBuf {
    pub fn new(len: usize, policy: AllocPolicy) -> Result<Self, String> {
        let len = len.max(PAGE_SIZE);
        let use_huge = policy.use_thp && len >= 4 * 1024 * 1024;
        let (region_len, alloc_len) = if use_huge {
            let rounded = round_up_checked(len, HUGE_PAGE_SIZE)?;
            let total = rounded
                .checked_add(HUGE_PAGE_SIZE)
                .ok_or_else(|| format!("mmap size overflow for {len} bytes"))?;
            (rounded, total)
        } else {
            let rounded = round_up_checked(len, PAGE_SIZE)?;
            (rounded, rounded)
        };

        let raw = unsafe {
            mmap(
                std::ptr::null_mut(),
                alloc_len,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == usize::MAX as *mut c_void || raw.is_null() {
            return Err(format!(
                "mmap failed for {} bytes ({:.2} GiB): {}",
                alloc_len,
                alloc_len as f64 / (1024.0 * 1024.0 * 1024.0),
                std::io::Error::last_os_error()
            ));
        }

        let raw_ptr = raw as *mut u8;
        let raw_addr = raw_ptr as usize;
        let align_offset = if use_huge {
            let rem = raw_addr % HUGE_PAGE_SIZE;
            if rem == 0 {
                0
            } else {
                HUGE_PAGE_SIZE - rem
            }
        } else {
            0
        };
        // Preserve strict pointer provenance from `raw_ptr`.
        let ptr = unsafe { raw_ptr.add(align_offset) };

        if use_huge {
            unsafe {
                let _ = madvise(ptr as *mut c_void, region_len, MADV_HUGEPAGE);
            }
        }

        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if policy.numa_interleave
            && policy.numa_nodemask.count_ones() > 1
            && len >= 16 * 1024 * 1024
        {
            let mask_arr: [u64; 2] = [policy.numa_nodemask, 0];
            unsafe {
                let _ = syscall(
                    SYS_MBIND,
                    ptr as usize,
                    region_len,
                    MPOL_INTERLEAVE,
                    mask_arr.as_ptr() as usize,
                    64usize,
                    0usize,
                );
            }
        }

        Ok(Self {
            raw_ptr,
            raw_len: alloc_len,
            ptr,
            len,
        })
    }

    #[inline(always)]
    pub fn as_ptr(&self) -> *const u8 {
        self.ptr
    }

    #[inline(always)]
    pub fn as_mut_ptr(&mut self) -> *mut u8 {
        self.ptr
    }

    pub fn fill_byte(&mut self, val: u8) {
        unsafe {
            std::ptr::write_bytes(self.ptr, val, self.len);
        }
    }

    /// Touch one byte per page (2 MiB when THP is active, else 4 KiB) so physical pages
    /// commit upfront under the configured NUMA/THP policy.
    pub fn prefault(&mut self, use_huge_stride: bool) {
        let step = if use_huge_stride && self.len >= 4 * 1024 * 1024 && thp_is_enabled() {
            HUGE_PAGE_SIZE
        } else {
            PAGE_SIZE
        };
        let mut off = 0usize;
        while off < self.len {
            unsafe {
                std::ptr::write_volatile(self.ptr.add(off), 0);
            }
            off = off.saturating_add(step);
        }
    }
}

impl Drop for MmapBuf {
    fn drop(&mut self) {
        unsafe {
            let _ = munmap(self.raw_ptr as *mut c_void, self.raw_len);
        }
    }
}

/// Returns `true` unless the kernel explicitly reports THP disabled (`[never]`).
pub fn thp_is_enabled() -> bool {
    let Ok(s) = std::fs::read_to_string("/sys/kernel/mm/transparent_hugepage/enabled") else {
        return false;
    };
    !s.contains("[never]")
}

/// Whether `mbind(MPOL_INTERLEAVE)` syscall support is compiled in for this target architecture.
pub const fn numa_interleave_supported() -> bool {
    cfg!(any(target_arch = "x86_64", target_arch = "aarch64"))
}

/// Parse `/proc/self/status` `Mems_allowed_list` into a bitmask of allowed NUMA nodes (0..62).
pub fn detect_numa_nodemask() -> u64 {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return 1;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Mems_allowed_list:") {
            let mut mask = 0u64;
            for part in rest.trim().split(',') {
                if let Some((a, b)) = part.split_once('-') {
                    if let (Ok(lo), Ok(hi)) = (a.trim().parse::<u32>(), b.trim().parse::<u32>()) {
                        for n in lo..=hi.min(62) {
                            mask |= 1u64 << n;
                        }
                    }
                } else if let Ok(n) = part.trim().parse::<u32>() {
                    if n <= 62 {
                        mask |= 1u64 << n;
                    }
                }
            }
            if mask != 0 {
                return mask;
            }
        }
    }
    1
}

/// Detect available system RAM in bytes from `/proc/meminfo` (`MemAvailable`, fallback `MemTotal`).
pub fn detect_available_ram_bytes() -> Option<u64> {
    let content = std::fs::read_to_string("/proc/meminfo").ok()?;
    let mut mem_total = None;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemAvailable:") {
            if let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                return Some(kb * 1024);
            }
        } else if let Some(rest) = line.strip_prefix("MemTotal:") {
            if let Some(kb) = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                mem_total = Some(kb * 1024);
            }
        }
    }
    mem_total
}

/// Stable Unix file identity `(st_dev, st_ino)` for detecting aliased paths (symlinks/hardlinks).
pub fn file_identity(meta: &Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

/// Check if an existing file at `path` resolves to the same `(dev, ino)` as `target_id`.
pub fn path_aliases_identity(path: &Path, target_id: (u64, u64)) -> bool {
    std::fs::metadata(path)
        .map(|m| file_identity(&m) == target_id)
        .unwrap_or(false)
}

/// Check if two paths resolve to the same target (via existing inode or canonicalized parent + filename).
pub fn paths_alias(a: &Path, b: &Path) -> bool {
    if a == b {
        return true;
    }
    if let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) {
        return file_identity(&ma) == file_identity(&mb);
    }
    let norm = |p: &Path| -> Option<(std::path::PathBuf, std::ffi::OsString)> {
        let name = p.file_name()?.to_os_string();
        let parent = p
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let canon_parent = std::fs::canonicalize(parent).ok()?;
        Some((canon_parent, name))
    };
    match (norm(a), norm(b)) {
        (Some(na), Some(nb)) => na == nb,
        _ => false,
    }
}

/// Advise the kernel that `file` will be read sequentially.
pub fn fadvise_sequential(file: &File) {
    unsafe {
        let _ = posix_fadvise(file.as_raw_fd(), 0, 0, POSIX_FADV_SEQUENTIAL);
    }
}

/// Drop already-consumed or already-written pages from the OS page cache.
pub fn fadvise_dontneed(file: &File, offset: u64, len: u64) {
    if len == 0 {
        return;
    }
    if let (Ok(off_i64), Ok(len_i64)) = (i64::try_from(offset), i64::try_from(len)) {
        unsafe {
            let _ = posix_fadvise(file.as_raw_fd(), off_i64, len_i64, POSIX_FADV_DONTNEED);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mmap_overflow_rejected() {
        let policy = AllocPolicy {
            use_thp: true,
            numa_nodemask: 1,
            numa_interleave: false,
        };
        assert!(MmapBuf::new(usize::MAX, policy).is_err());
        assert!(MmapBuf::new(usize::MAX - 1024, policy).is_err());
    }
}
