# M04 Kernel Design & Threat Specification — `crates/aegis-uffd`

## 1. Scope & Architectural Objectives
`aegis-uffd` implements `AegisBox`'s sub-10ms Copy-on-Write (`CoW`) memory checkpoint, lazy `userfaultfd` demand-paging restore, speculative 8-page prefetcher, `UFFDIO_WRITEPROTECT` incremental dirty-page branching, and portable WASM page-table trace engine.

## 2. Binary `.asnap` Format Specification (`format.rs`)
All multi-byte fields are little-endian; page blocks are 4,096-byte aligned:

```rust
#[repr(C)]
pub struct SnapshotFileHeader {
    pub magic: [u8; 8],               // b"AEGISSNP"
    pub version: u16,                 // 1
    pub arch: u16,                    // 1 = x86_64, 2 = aarch64
    pub page_size: u32,               // 4096
    pub vma_count: u32,
    pub data_page_count: u32,
    pub zero_page_count: u32,
    pub hot_trace_count: u32,
    pub flags: u32,                   // bit 0: INCREMENTAL_DIFF, bit 1: LZ4_COMPRESSED
    pub index_crc32c: u32,            // CRC32C over metadata + sparse page index
    pub parent_snapshot_id: [u8; 24], // all-zero for root snapshot S0; parent digest prefix for child S1..Sk
}
// sizeof(SnapshotFileHeader) == 64 bytes
```

Following the 64-byte header:
1. **Metadata JSON/Binary Section:** `VmaDescriptor` table (`Anonymous`, `FileBacked`, `Stack`, `Heap`, `Vdso`), `CpuTaskContext` (`regs`, `tls_base`, `brk`, `cwd`, `fds`), and `HotPageTrace` (`Vec<u64>`).
2. **Sparse Page Index (`SparsePageEntry`, 24 bytes each, sorted by `vaddr`):**
   - `vaddr: u64` (4 KiB aligned)
   - `blob_offset: u64`
   - `stored_len: u32` (`0` for zero pages)
   - `crc32c: u32` (hardware CRC32C of raw 4,096-byte uncompressed page)
   - Flags encoded in upper bits or companion byte (`is_zero_page`, `is_lz4`).
3. **4 KiB Page Payload Blob:** `lz4_flex`-compressed or raw 4,096-byte page frames. Every restored page is verified against its per-page `CRC32C` **prior** to `UFFDIO_COPY` or `memfd` staging; any 1-bit corruption deterministically aborts restore with `UffdError::PageIntegrityFailure`.

## 3. Kernel `userfaultfd` ABI Layouts & Reactor (`uffd_pager.rs`)
```rust
#[repr(C)]
pub struct UffdioApi {
    pub api: u64,      // 0xAA
    pub features: u64, // UFFD_FEATURE_PAGEFAULT_FLAG_WP (1 << 0)
    pub ioctls: u64,
}

#[repr(C)]
pub struct UffdioRegister {
    pub range_start: u64,
    pub range_len: u64,
    pub mode: u64,     // UFFDIO_REGISTER_MODE_MISSING (1) | UFFDIO_REGISTER_MODE_WP (2)
    pub ioctls: u64,
}

#[repr(C)]
pub struct UffdioCopy {
    pub dst: u64,
    pub src: u64,
    pub len: u64,      // 4096
    pub mode: u64,     // 0 or UFFDIO_COPY_MODE_DONTWAKE (1)
    pub copy: i64,
}

#[repr(C)]
pub struct UffdioZeropage {
    pub range_start: u64,
    pub range_len: u64,
    pub mode: u64,
    pub zeropage: i64,
}

#[repr(C)]
pub struct UffdioWriteProtect {
    pub range_start: u64,
    pub range_len: u64,
    pub mode: u64,     // UFFDIO_WRITEPROTECT_MODE_WP (1) to arm, 0 to resolve fault
}
```

### Dual Execution & CoW Deduplication Modes
1. **Kernel `userfaultfd` Demand Pager (`UffdAvailability::KernelAndUser | UserModeOnly`):**
   - `epoll_wait` reactor services `UFFD_EVENT_PAGEFAULT` messages:
     - Zero pages -> `ioctl(UFFDIO_ZEROPAGE)` (~1 µs, zero decompression).
     - Present pages -> `CRC32C` check + `LZ4` decode into 4 KiB aligned thread-local page buffer -> `ioctl(UFFDIO_COPY)`.
     - Contiguous speculative prefetcher injects up to 7 adjacent hot pages with `UFFDIO_COPY_MODE_DONTWAKE` before waking the faulting thread on the primary page.
     - `UFFDIO_WRITEPROTECT` records exact mutated 4 KiB pages into an atomic bitmap for $O(\text{dirty})$ incremental child snapshots (`S1`).
2. **Verified Shared `memfd` `MAP_PRIVATE` CoW Herd Engine & Fallback:**
   - Stages a `CRC32C`-verified immutable sealed `memfd` image from `.asnap` (resolving incremental parent chains) and maps it `MAP_PRIVATE | MAP_FIXED_NOREPLACE` across `N` cloned sandbox workers (tracking incremental diffs via Linux `/proc/<pid>/clear_refs = 4` + `/proc/<pid>/pagemap` `PM_SOFT_DIRTY` / page hash comparison).
   - Delivers `< 2 ms` restore latency and **> 95% physical host `Pss` memory sharing** across 50 concurrent 64 MiB sandboxes.
