//! Process memory inspection (`/proc/<pid>/maps`, `pagemap`, `clear_refs`, `smaps_rollup`),
//! scatter-gather `process_vm_readv` dirty-page dumper, and incremental arena snapshotting.

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use serde::{Deserialize, Serialize};

use aegis_sys::syscall::raw_errno;
use aegis_sys::SysError;

use crate::error::{UffdError, UffdResult};
use crate::format::{
    CpuTaskContext, SnapshotCatalog, SnapshotImage, VmaBackingKind, VmaDescriptor, PAGE_SIZE,
};

pub const PM_SOFT_DIRTY: u64 = 1 << 55;
pub const PM_PRESENT: u64 = 1 << 63;

/// Parsed `/proc/<pid>/smaps_rollup` Proportional Set Size (`PSS`) & CoW sharing metrics (in KiB).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmapsRollup {
    pub rss_kb: u64,
    pub pss_kb: u64,
    pub pss_anon_kb: u64,
    pub pss_file_kb: u64,
    pub pss_shmem_kb: u64,
    pub shared_clean_kb: u64,
    pub shared_dirty_kb: u64,
    pub private_clean_kb: u64,
    pub private_dirty_kb: u64,
}

impl SmapsRollup {
    pub fn read_for_pid(pid: i32) -> UffdResult<Self> {
        let raw = fs::read_to_string(format!("/proc/{pid}/smaps_rollup"))?;
        Ok(Self::parse(&raw))
    }

    pub fn parse(raw: &str) -> Self {
        let mut out = Self::default();
        for line in raw.lines() {
            let Some((key, rest)) = line.split_once(':') else {
                continue;
            };
            let val_kb = rest
                .split_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            match key.trim() {
                "Rss" => out.rss_kb = val_kb,
                "Pss" => out.pss_kb = val_kb,
                "Pss_Anon" => out.pss_anon_kb = val_kb,
                "Pss_File" => out.pss_file_kb = val_kb,
                "Pss_Shmem" => out.pss_shmem_kb = val_kb,
                "Shared_Clean" => out.shared_clean_kb = val_kb,
                "Shared_Dirty" => out.shared_dirty_kb = val_kb,
                "Private_Clean" => out.private_clean_kb = val_kb,
                "Private_Dirty" => out.private_dirty_kb = val_kb,
                _ => {}
            }
        }
        out
    }
}

/// Resets soft-dirty PTE bits for `pid` by writing `"4"` to `/proc/<pid>/clear_refs`.
pub fn reset_soft_dirty_bits(pid: i32) -> UffdResult<()> {
    fs::write(format!("/proc/{pid}/clear_refs"), b"4\n")?;
    Ok(())
}

/// Parses `/proc/<pid>/maps` into structured `VmaDescriptor` entries.
pub fn parse_proc_maps(pid: i32) -> UffdResult<Vec<VmaDescriptor>> {
    let text = fs::read_to_string(format!("/proc/{pid}/maps"))?;
    Ok(parse_proc_maps_str(&text))
}

pub fn parse_proc_maps_str(text: &str) -> Vec<VmaDescriptor> {
    let mut vmas = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(range_s) = parts.next() else {
            continue;
        };
        let Some(perms_s) = parts.next() else {
            continue;
        };
        let Some(offset_s) = parts.next() else {
            continue;
        };
        let _dev = parts.next();
        let _inode = parts.next();
        let pathname = parts.next().unwrap_or("");

        let Some((start_h, end_h)) = range_s.split_once('-') else {
            continue;
        };
        let (Ok(start_addr), Ok(end_addr)) = (
            u64::from_str_radix(start_h, 16),
            u64::from_str_radix(end_h, 16),
        ) else {
            continue;
        };
        let offset = u64::from_str_radix(offset_s, 16).unwrap_or(0);

        let mut prot = 0u32;
        let pbytes = perms_s.as_bytes();
        if pbytes.first() == Some(&b'r') {
            prot |= libc::PROT_READ as u32;
        }
        if pbytes.get(1) == Some(&b'w') {
            prot |= libc::PROT_WRITE as u32;
        }
        if pbytes.get(2) == Some(&b'x') {
            prot |= libc::PROT_EXEC as u32;
        }
        let map_flags = if pbytes.get(3) == Some(&b's') {
            libc::MAP_SHARED as u32
        } else {
            libc::MAP_PRIVATE as u32
        };

        let backing = match pathname {
            "[heap]" => VmaBackingKind::Heap,
            s if s.starts_with("[stack") => VmaBackingKind::Stack,
            "[vdso]" | "[vvar]" | "[vsyscall]" => VmaBackingKind::VdsoOrVvar,
            "" => VmaBackingKind::Anonymous,
            p if p.starts_with('/') => VmaBackingKind::FileBacked {
                rel_path: p.to_string(),
                offset,
            },
            _ => VmaBackingKind::Anonymous,
        };

        vmas.push(VmaDescriptor {
            start_addr,
            end_addr,
            prot_flags: prot,
            map_flags,
            backing,
        });
    }
    vmas
}

/// Reads remote virtual memory `[remote_addr .. remote_addr + len]` from `pid` via zero-copy `process_vm_readv`.
pub fn read_process_memory(pid: i32, remote_addr: u64, out: &mut [u8]) -> UffdResult<()> {
    let local_iov = libc::iovec {
        iov_base: out.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: out.len(),
    };
    let remote_iov = libc::iovec {
        iov_base: remote_addr as usize as *mut libc::c_void,
        iov_len: out.len(),
    };
    // SAFETY: `local_iov` points to caller's valid writable slice `out`; `remote_iov` describes target VA in `pid`.
    let n = unsafe {
        libc::process_vm_readv(pid, &raw const local_iov, 1, &raw const remote_iov, 1, 0)
    };
    if n < 0 {
        return Err(UffdError::Sys(SysError::from_errno(
            "process_vm_readv",
            raw_errno(),
        )));
    }
    if (n as usize) != out.len() {
        return Err(UffdError::CorruptSnapshot(format!(
            "short process_vm_readv: read {n} of {} bytes",
            out.len()
        )));
    }
    Ok(())
}

/// Queries `/proc/<pid>/pagemap` entries `(present, soft_dirty)` for a contiguous virtual range `[start_addr, end_addr)`.
pub fn query_pagemap_range(pid: i32, start_addr: u64, page_count: usize) -> UffdResult<Vec<u64>> {
    let pagemap_path = format!("/proc/{pid}/pagemap");
    if !Path::new(&pagemap_path).exists() {
        return Ok(vec![PM_PRESENT | PM_SOFT_DIRTY; page_count]);
    }
    let mut f = fs::File::open(pagemap_path)?;
    let first_vpn = start_addr / (PAGE_SIZE as u64);
    f.seek(SeekFrom::Start(first_vpn * 8))?;

    let mut raw = vec![0u8; page_count * 8];
    f.read_exact(&mut raw)?;

    let mut entries = Vec::with_capacity(page_count);
    for &chunk in raw.as_chunks::<8>().0 {
        entries.push(u64::from_ne_bytes(chunk));
    }
    Ok(entries)
}

/// Checkpoints an in-memory workspace region `[base_vaddr .. base_vaddr + bytes.len()]` into a
/// full (`parent_id = None`) or incremental (`parent_id = Some(...)`) `.asnap` `SnapshotImage`!
///
/// When `parent_id` + `catalog` (or `dirty_page_indices`) is supplied, ONLY pages mutated relative
/// to the parent snapshot are written into the child `.asnap`!
pub fn checkpoint_workspace_region(
    base_vaddr: u64,
    bytes: &[u8],
    parent_id: Option<String>,
    catalog: Option<&SnapshotCatalog>,
    explicit_dirty_pages: Option<&[usize]>,
    hot_page_trace: Vec<u64>,
) -> UffdResult<SnapshotImage> {
    if !(base_vaddr as usize).is_multiple_of(PAGE_SIZE) || !bytes.len().is_multiple_of(PAGE_SIZE) {
        return Err(UffdError::CorruptSnapshot(
            "workspace base_vaddr and length must be 4096-byte page aligned".to_string(),
        ));
    }

    let num_pages = bytes.len() / PAGE_SIZE;
    let vma = VmaDescriptor {
        start_addr: base_vaddr,
        end_addr: base_vaddr + (bytes.len() as u64),
        prot_flags: (libc::PROT_READ | libc::PROT_WRITE) as u32,
        map_flags: (libc::MAP_PRIVATE | libc::MAP_ANONYMOUS) as u32,
        backing: VmaBackingKind::Anonymous,
    };

    let mut pages_to_emit: Vec<(u64, &[u8])> = Vec::new();
    let mut parent_scratch = [0u8; PAGE_SIZE];

    match (&parent_id, explicit_dirty_pages, catalog) {
        (Some(_), Some(dirty_list), _) => {
            // Fast-path from `UFFDIO_WRITEPROTECT` dirty bitmap: O(dirty_pages) work!
            for &page_idx in dirty_list {
                if page_idx < num_pages {
                    let off = page_idx * PAGE_SIZE;
                    let vaddr = base_vaddr + (off as u64);
                    pages_to_emit.push((vaddr, &bytes[off..off + PAGE_SIZE]));
                }
            }
        }
        (Some(pid), None, Some(cat)) => {
            // Diff against parent snapshot chain (used when `MAP_PRIVATE` CoW fallback is active).
            for page_idx in 0..num_pages {
                let off = page_idx * PAGE_SIZE;
                let vaddr = base_vaddr + (off as u64);
                let cur_slice = &bytes[off..off + PAGE_SIZE];
                let unchanged = match cat.resolve_page_in_chain(pid, vaddr, &mut parent_scratch)? {
                    Some(_) => cur_slice == parent_scratch,
                    None => cur_slice.iter().all(|&b| b == 0),
                };
                if !unchanged {
                    pages_to_emit.push((vaddr, cur_slice));
                }
            }
        }
        _ => {
            for page_idx in 0..num_pages {
                let off = page_idx * PAGE_SIZE;
                let vaddr = base_vaddr + (off as u64);
                pages_to_emit.push((vaddr, &bytes[off..off + PAGE_SIZE]));
            }
        }
    }

    SnapshotImage::build(
        parent_id,
        vec![vma],
        CpuTaskContext {
            arch: std::env::consts::ARCH.to_string(),
            cwd: "/workspace".to_string(),
            ..CpuTaskContext::default()
        },
        hot_page_trace,
        &pages_to_emit,
        true,
    )
}
