//! Portable 4,096-Page Virtual Memory Matrix & MCTS Branching CoW Simulator (`linux` + `wasm32`).
//!
//! Models kernel PTE state transitions (`Unmapped`, `ZeroPage`, `SharedCow`, `UffdFaulting`,
//! `Prefetched`, `PrivateDirty`) and replays real JSONL page-fault traces from `uffd_pager`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::UffdResult;

pub const STUDIO_GRID_PAGES: usize = 4096; // 64 x 64 = 16 MiB visual page window

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum PteState {
    Unmapped = 0,
    ZeroPage = 1,
    SharedCow = 2,
    UffdFaulting = 3,
    Prefetched = 4,
    PrivateDirty = 5,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FaultEventKind {
    SnapshotRootCreated,
    BranchForked,
    UffdDemandCopy,
    UffdZeroPage,
    SpeculativePrefetch,
    WriteProtectCowSplit,
    BranchHibernated,
    BranchWokenUffd,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultTraceEvent {
    pub seq: u64,
    pub timestamp_us: u64,
    pub branch_id: String,
    pub parent_branch_id: Option<String>,
    pub kind: FaultEventKind,
    pub page_index: u32,
    pub cluster_len: u32,
    pub latency_ns: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BranchNodeSummary {
    pub branch_id: String,
    pub parent_id: Option<String>,
    pub state: String,
    pub logical_pages: usize,
    pub shared_cow_pages: usize,
    pub zero_pages: usize,
    pub prefetched_pages: usize,
    pub private_dirty_pages: usize,
    pub demand_faults: u64,
    pub prefetch_hits: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CowSimulationSnapshot {
    pub active_branch: String,
    pub step: u32,
    pub branches: Vec<BranchNodeSummary>,
    pub grid_states: Vec<u8>,
    pub logical_total_kb: u64,
    pub physical_host_pss_kb: u64,
    pub deduplication_savings_pct: f64,
    pub total_demand_faults: u64,
    pub total_prefetch_pages: u64,
    pub total_zero_skips: u64,
    pub total_wp_splits: u64,
}

#[derive(Debug, Clone)]
struct BranchPageTable {
    parent_id: Option<String>,
    state: String,
    pages: Vec<PteState>,
    demand_faults: u64,
    prefetch_hits: u64,
}

/// Deterministic MCTS Multi-Branch CoW Page-Table Engine.
#[derive(Debug, Clone)]
pub struct CowBranchSimulator {
    branches: BTreeMap<String, BranchPageTable>,
    active_branch: String,
    step: u32,
    base_resident_pages: usize,
    total_demand_faults: u64,
    total_prefetch_pages: u64,
    total_zero_skips: u64,
    total_wp_splits: u64,
}

impl CowBranchSimulator {
    pub fn new_seeded_mcts() -> Self {
        let mut pages = vec![PteState::Unmapped; STUDIO_GRID_PAGES];
        let mut base_resident = 0usize;
        let mut zero_cnt = 0u64;

        for (idx, p) in pages.iter_mut().enumerate() {
            if idx < 2800 {
                if idx % 7 == 0 {
                    *p = PteState::ZeroPage;
                    zero_cnt += 1;
                } else {
                    *p = PteState::SharedCow;
                    base_resident += 1;
                }
            }
        }

        let mut branches = BTreeMap::new();
        branches.insert(
            "S0-root".to_string(),
            BranchPageTable {
                parent_id: None,
                state: "FrozenSnapshot".to_string(),
                pages,
                demand_faults: 0,
                prefetch_hits: 0,
            },
        );

        Self {
            branches,
            active_branch: "S0-root".to_string(),
            step: 0,
            base_resident_pages: base_resident,
            total_demand_faults: 0,
            total_prefetch_pages: 0,
            total_zero_skips: zero_cnt,
            total_wp_splits: 0,
        }
    }

    pub fn fork_branch(&mut self, parent_id: &str, new_branch_id: &str) -> bool {
        let Some(parent) = self.branches.get(parent_id).cloned() else {
            return false;
        };
        let child_pages: Vec<PteState> = parent
            .pages
            .iter()
            .map(|&st| match st {
                PteState::PrivateDirty | PteState::Prefetched | PteState::UffdFaulting => {
                    PteState::SharedCow
                }
                other => other,
            })
            .collect();

        self.branches.insert(
            new_branch_id.to_string(),
            BranchPageTable {
                parent_id: Some(parent_id.to_string()),
                state: "Running".to_string(),
                pages: child_pages,
                demand_faults: 0,
                prefetch_hits: 0,
            },
        );
        self.active_branch = new_branch_id.to_string();
        self.step += 1;
        true
    }

    pub fn fault_and_prefetch_cluster(
        &mut self,
        branch_id: &str,
        start_page: usize,
        cluster: usize,
    ) {
        let Some(br) = self.branches.get_mut(branch_id) else {
            return;
        };
        if start_page >= STUDIO_GRID_PAGES {
            return;
        }
        br.pages[start_page] = PteState::UffdFaulting;
        br.demand_faults += 1;
        self.total_demand_faults += 1;

        let end = (start_page + cluster).min(STUDIO_GRID_PAGES);
        for p in (start_page + 1)..end {
            if matches!(br.pages[p], PteState::SharedCow | PteState::Unmapped) {
                br.pages[p] = PteState::Prefetched;
                br.prefetch_hits += 1;
                self.total_prefetch_pages += 1;
            }
        }
        self.step += 1;
    }

    pub fn mutate_heap_pages(&mut self, branch_id: &str, start_page: usize, page_count: usize) {
        let Some(br) = self.branches.get_mut(branch_id) else {
            return;
        };
        for idx in 0..page_count {
            let p = (start_page + idx * 3) % STUDIO_GRID_PAGES;
            if br.pages[p] != PteState::PrivateDirty {
                br.pages[p] = PteState::PrivateDirty;
                self.total_wp_splits += 1;
            }
        }
        self.step += 1;
    }

    pub fn hibernate_branch(&mut self, branch_id: &str) {
        if let Some(br) = self.branches.get_mut(branch_id) {
            br.state = "Hibernated".to_string();
            self.step += 1;
        }
    }

    pub fn wake_branch_uffd(&mut self, branch_id: &str, hot_start: usize) {
        if let Some(br) = self.branches.get_mut(branch_id) {
            br.state = "Running".to_string();
        }
        self.fault_and_prefetch_cluster(branch_id, hot_start, 8);
    }

    pub fn set_active_branch(&mut self, branch_id: &str) {
        if self.branches.contains_key(branch_id) {
            self.active_branch = branch_id.to_string();
        }
    }

    pub fn apply_trace_event(&mut self, ev: &FaultTraceEvent) {
        if !self.branches.contains_key(&ev.branch_id) {
            let parent = ev
                .parent_branch_id
                .as_deref()
                .unwrap_or("S0-root")
                .to_string();
            if !self.branches.contains_key(&parent) {
                *self = Self::new_seeded_mcts();
            }
            let _ = self.fork_branch(&parent, &ev.branch_id);
        }
        let idx = (ev.page_index as usize) % STUDIO_GRID_PAGES;
        match ev.kind {
            FaultEventKind::SnapshotRootCreated => {}
            FaultEventKind::BranchForked => {
                let parent = ev
                    .parent_branch_id
                    .as_deref()
                    .unwrap_or("S0-root")
                    .to_string();
                let _ = self.fork_branch(&parent, &ev.branch_id);
            }
            FaultEventKind::UffdDemandCopy => {
                self.fault_and_prefetch_cluster(&ev.branch_id, idx, 1);
            }
            FaultEventKind::SpeculativePrefetch => {
                self.fault_and_prefetch_cluster(
                    &ev.branch_id,
                    idx,
                    (ev.cluster_len as usize).max(2),
                );
            }
            FaultEventKind::UffdZeroPage => {
                if let Some(br) = self.branches.get_mut(&ev.branch_id) {
                    br.pages[idx] = PteState::ZeroPage;
                }
                self.total_zero_skips += 1;
                self.step += 1;
            }
            FaultEventKind::WriteProtectCowSplit => {
                self.mutate_heap_pages(&ev.branch_id, idx, (ev.cluster_len as usize).max(1));
            }
            FaultEventKind::BranchHibernated => self.hibernate_branch(&ev.branch_id),
            FaultEventKind::BranchWokenUffd => self.wake_branch_uffd(&ev.branch_id, idx),
        }
        self.active_branch.clone_from(&ev.branch_id);
    }

    pub fn snapshot_view(&self) -> CowSimulationSnapshot {
        let mut summaries = Vec::with_capacity(self.branches.len());
        let mut logical_pages_sum = 0usize;
        let mut private_dirty_sum = 0usize;

        for (id, br) in &self.branches {
            let mut shared_cow = 0usize;
            let mut zero = 0usize;
            let mut prefetched = 0usize;
            let mut dirty = 0usize;

            for &st in &br.pages {
                match st {
                    PteState::Unmapped => {}
                    PteState::ZeroPage => zero += 1,
                    PteState::SharedCow | PteState::UffdFaulting => shared_cow += 1,
                    PteState::Prefetched => prefetched += 1,
                    PteState::PrivateDirty => dirty += 1,
                }
            }
            let logical = shared_cow + zero + prefetched + dirty;
            if br.state != "Hibernated" {
                logical_pages_sum += logical;
                private_dirty_sum += dirty;
            }

            summaries.push(BranchNodeSummary {
                branch_id: id.clone(),
                parent_id: br.parent_id.clone(),
                state: br.state.clone(),
                logical_pages: logical,
                shared_cow_pages: shared_cow,
                zero_pages: zero,
                prefetched_pages: prefetched,
                private_dirty_pages: dirty,
                demand_faults: br.demand_faults,
                prefetch_hits: br.prefetch_hits,
            });
        }

        let grid_states = self
            .branches
            .get(&self.active_branch)
            .map(|b| b.pages.iter().map(|&s| s as u8).collect())
            .unwrap_or_else(|| vec![0; STUDIO_GRID_PAGES]);

        let logical_total_kb = (logical_pages_sum as u64) * 4;
        let physical_host_pss_kb = ((self.base_resident_pages + private_dirty_sum) as u64) * 4;
        let deduplication_savings_pct = if logical_total_kb > 0
            && logical_total_kb >= physical_host_pss_kb
        {
            ((logical_total_kb - physical_host_pss_kb) as f64 / (logical_total_kb as f64)) * 100.0
        } else {
            0.0
        };

        CowSimulationSnapshot {
            active_branch: self.active_branch.clone(),
            step: self.step,
            branches: summaries,
            grid_states,
            logical_total_kb,
            physical_host_pss_kb,
            deduplication_savings_pct,
            total_demand_faults: self.total_demand_faults,
            total_prefetch_pages: self.total_prefetch_pages,
            total_zero_skips: self.total_zero_skips,
            total_wp_splits: self.total_wp_splits,
        }
    }
}

/// Steps a pre-built MCTS branching scenario (`"mcts-8-way"` or `"hibernate-wake"`) up to `step`.
pub fn run_preset_cow_scenario(scenario: &str, step: u32) -> CowSimulationSnapshot {
    let mut sim = CowBranchSimulator::new_seeded_mcts();
    let actions: &[(&str, &str, usize, usize)] = if scenario == "hibernate-wake" {
        &[
            ("fork", "B1-agent", 0, 0),
            ("mutate", "B1-agent", 64, 32),
            ("hibernate", "B1-agent", 0, 0),
            ("fork", "B2-agent", 0, 0),
            ("wake", "B1-agent", 128, 8),
            ("mutate", "B1-agent", 256, 24),
        ]
    } else {
        &[
            ("fork", "B1-patch-a", 0, 0),
            ("prefetch", "B1-patch-a", 32, 8),
            ("mutate", "B1-patch-a", 40, 32),
            ("fork", "B2-patch-b", 0, 0),
            ("prefetch", "B2-patch-b", 96, 8),
            ("mutate", "B2-patch-b", 120, 48),
            ("fork", "B3-patch-c", 0, 0),
            ("mutate", "B3-patch-c", 512, 24),
            ("hibernate", "B2-patch-b", 0, 0),
            ("wake", "B2-patch-b", 120, 8),
        ]
    };

    let limit = (step as usize).min(actions.len());
    for &(op, branch, p0, cnt) in &actions[..limit] {
        match op {
            "fork" => {
                let _ = sim.fork_branch("S0-root", branch);
            }
            "prefetch" => sim.fault_and_prefetch_cluster(branch, p0, cnt),
            "mutate" => sim.mutate_heap_pages(branch, p0, cnt),
            "hibernate" => sim.hibernate_branch(branch),
            "wake" => sim.wake_branch_uffd(branch, p0),
            _ => {}
        }
    }
    sim.snapshot_view()
}

/// Replays newline-delimited JSON (`JSONL`) kernel page-fault trace events into a `CowSimulationSnapshot`.
pub fn replay_trace_jsonl(trace_jsonl: &str) -> UffdResult<CowSimulationSnapshot> {
    let mut sim = CowBranchSimulator::new_seeded_mcts();
    for line in trace_jsonl.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let ev: FaultTraceEvent = serde_json::from_str(trimmed)?;
        sim.apply_trace_event(&ev);
    }
    Ok(sim.snapshot_view())
}
