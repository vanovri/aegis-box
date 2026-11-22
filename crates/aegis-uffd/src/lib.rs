//! `aegis-uffd`: Sub-10ms Copy-on-Write (`.asnap`) Memory Snapshot Engine,
//! Lazy `userfaultfd` Demand Pager, Speculative Prefetcher, and WASM CoW Simulator.

pub mod error;
pub mod format;
pub mod sim;

#[cfg(target_os = "linux")]
pub mod checkpoint;
#[cfg(target_os = "linux")]
pub mod uffd_pager;

pub use error::{UffdError, UffdResult};
pub use format::{
    CpuTaskContext, SnapshotCatalog, SnapshotFdEntry, SnapshotFdKind, SnapshotFileHeader,
    SnapshotImage, SparsePageEntry, VmaBackingKind, VmaDescriptor, ASNAP_FLAG_INCREMENTAL,
    ASNAP_FLAG_LZ4, ASNAP_MAGIC, ASNAP_VERSION, PAGE_SIZE,
};
pub use sim::{
    replay_trace_jsonl, run_preset_cow_scenario, BranchNodeSummary, CowBranchSimulator,
    CowSimulationSnapshot, FaultEventKind, FaultTraceEvent, PteState, STUDIO_GRID_PAGES,
};

#[cfg(target_os = "linux")]
pub use checkpoint::{
    checkpoint_workspace_region, parse_proc_maps, parse_proc_maps_str, query_pagemap_range,
    read_process_memory, reset_soft_dirty_bits, SmapsRollup, PM_PRESENT, PM_SOFT_DIRTY,
};
#[cfg(target_os = "linux")]
pub use uffd_pager::{
    build_verified_shared_memfd, PagerStats, RestoreMechanism, RestoredWorkspace,
};
