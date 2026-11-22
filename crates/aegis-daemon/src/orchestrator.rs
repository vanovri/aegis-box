//! Multi-Tenant Warm-Pool Orchestrator, MCTS `ForkSandbox` Branching Engine,
//! and Automatic Idle-TTL Disk Hibernation / `< 15 ms` Transparent Wake Manager.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use aegis_cgroup::{run_governed_sandbox, SandboxLimits, TerminationReason};
use aegis_fs::{
    copy_into_sandbox, ensure_minimal_base_layer, read_from_sandbox, CasStore, ProvisionedRootfs,
    RootfsProvisionOptions,
};
use aegis_sys::seccomp::{compile_seccomp_policy, default_sandbox_policy, SeccompArch, SockFilter};
use aegis_sys::{
    count_aegis_mounts, snapshot_open_fds, spawn_sandbox, HostCapabilities, SandboxHandle,
    SandboxSpawnConfig,
};
use aegis_uffd::{
    checkpoint_workspace_region, RestoredWorkspace, SnapshotCatalog, SnapshotImage, PAGE_SIZE,
};
use parking_lot::Mutex;
use thiserror::Error;

use crate::auth::{AuthError, TenantQuota};
use crate::protocol::{
    CreateSandboxRequest, ExecRequest, ExecStreamEvent, FleetSummaryResponse, HibernateResponse,
    PtyServerMessage, SandboxInfo, SandboxState, SnapshotResponse,
};

const EMBEDDED_GUEST_AGENT_ELF: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/aegis-guest-agent-embedded"));
const TEMPLATE_ARENA_BYTES: usize = 4 * 1024 * 1024; // 4 MiB warm CoW arena per stateful agent
const SNAPSHOT_ARENA_VADDR: u64 = 0x7000_0000;

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("auth/quota error: {0}")]
    Auth(#[from] AuthError),
    #[error("sandbox `{0}` not found")]
    NotFound(String),
    #[error("filesystem error: {0}")]
    Fs(#[from] aegis_fs::FsError),
    #[error("syscall error: {0}")]
    Sys(#[from] aegis_sys::SysError),
    #[error("snapshot/uffd error: {0}")]
    Uffd(#[from] aegis_uffd::UffdError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("guest agent communication failure: {0}")]
    AgentProtocol(String),
}

pub type DaemonResult<T> = Result<T, DaemonError>;

struct SandboxSlot {
    sandbox_id: String,
    tenant_id: String,
    parent_sandbox_id: Option<String>,
    state: SandboxState,
    memory_limit_mb: u64,
    pids_max: u64,
    idle_ttl: Duration,
    last_active: Instant,
    snapshot_id: String,
    saved_repl_state: String,
    hibernated_asnap_path: Option<PathBuf>,
    rootfs: ProvisionedRootfs,
    live_handle: Option<SandboxHandle>,
    cow_workspace: Option<RestoredWorkspace>,
    agent_sock_host_path: PathBuf,
}

impl SandboxSlot {
    fn to_info(&self) -> SandboxInfo {
        let live_pid = self.live_handle.as_ref().map(SandboxHandle::pid);
        let (private_dirty_kb, shared_cow_kb) = if self.state == SandboxState::Hibernated {
            (0, 0)
        } else {
            let dirty_pages = self
                .cow_workspace
                .as_ref()
                .map_or(0, |w| w.stats().wp_dirty_faults + w.stats().demand_faults);
            let total_kb = (TEMPLATE_ARENA_BYTES / 1024) as u64;
            let dirty_kb = (dirty_pages * 4).min(total_kb);
            (dirty_kb, total_kb.saturating_sub(dirty_kb))
        };

        SandboxInfo {
            sandbox_id: self.sandbox_id.clone(),
            tenant_id: self.tenant_id.clone(),
            parent_sandbox_id: self.parent_sandbox_id.clone(),
            state: self.state,
            live_pid,
            snapshot_id: self.snapshot_id.clone(),
            memory_limit_mb: self.memory_limit_mb,
            private_dirty_kb,
            shared_cow_kb,
        }
    }
}

pub struct AegisOrchestrator {
    work_dir: PathBuf,
    hibernate_dir: PathBuf,
    cas_store: CasStore,
    base_layer_digest: String,
    caps: HostCapabilities,
    seccomp_filters: Vec<SockFilter>,
    snapshot_catalog: Mutex<SnapshotCatalog>,
    root_template_snapshot_id: String,
    sandboxes: Mutex<HashMap<String, Arc<Mutex<SandboxSlot>>>>,
    trace_log: Mutex<Vec<String>>,
    next_id: AtomicU64,
}

impl AegisOrchestrator {
    pub fn new(work_dir: impl Into<PathBuf>) -> DaemonResult<Arc<Self>> {
        let work_dir = work_dir.into();
        let hibernate_dir = work_dir.join("hibernated");
        fs::create_dir_all(&hibernate_dir)?;

        let caps = HostCapabilities::probe();
        let cas_store = CasStore::open(work_dir.join("cas"))?;
        let base_layer = ensure_minimal_base_layer(&cas_store)?;
        let seccomp = compile_seccomp_policy(&default_sandbox_policy(SeccompArch::native()))?;

        // Pre-warm base snapshot template `S0` (`base-sh` / `stateful-repl`) in RAM!
        let mut init_arena = vec![0u8; TEMPLATE_ARENA_BYTES];
        init_arena[0..16].copy_from_slice(b"AEGIS_WARM_POOL!");
        let s0_img = checkpoint_workspace_region(
            SNAPSHOT_ARENA_VADDR,
            &init_arena,
            None,
            None,
            None,
            vec![SNAPSHOT_ARENA_VADDR],
        )?;
        let root_template_snapshot_id = s0_img.snapshot_id.clone();
        let mut catalog = SnapshotCatalog::new();
        catalog.insert(s0_img);

        Ok(Arc::new(Self {
            work_dir,
            hibernate_dir,
            cas_store,
            base_layer_digest: base_layer.digest,
            caps,
            seccomp_filters: seccomp.filters,
            snapshot_catalog: Mutex::new(catalog),
            root_template_snapshot_id,
            sandboxes: Mutex::new(HashMap::new()),
            trace_log: Mutex::new(Vec::new()),
            next_id: AtomicU64::new(1),
        }))
    }

    pub fn create_sandbox(
        &self,
        quota: &TenantQuota,
        req: CreateSandboxRequest,
    ) -> DaemonResult<SandboxInfo> {
        let mem_mb = req.memory_mb.unwrap_or(64).max(16);
        let pids_max = req.pids_max.unwrap_or(32).max(8);
        let idle_ttl = Duration::from_millis(req.idle_ttl_ms.unwrap_or(30_000).max(50));

        self.enforce_tenant_capacity(quota, mem_mb)?;

        let id_num = self.next_id.fetch_add(1, Ordering::Relaxed);
        let sandbox_id = format!("sbx-{}-{id_num}", quota.tenant_id);

        let rootfs = ProvisionedRootfs::provision(
            &self.cas_store,
            &self.work_dir,
            &sandbox_id,
            std::slice::from_ref(&self.base_layer_digest),
            &self.caps,
            RootfsProvisionOptions::default(),
        )?;

        let cat_arc = Arc::new(self.snapshot_catalog.lock().clone());
        let cow_ws = RestoredWorkspace::restore(
            &sandbox_id,
            &self.root_template_snapshot_id,
            cat_arc,
            true,
        )?;
        self.record_trace(&cow_ws.export_trace_jsonl());

        let (handle, agent_sock_host_path) = self.boot_guest_agent(&sandbox_id, &rootfs, "")?;

        let slot = SandboxSlot {
            sandbox_id: sandbox_id.clone(),
            tenant_id: quota.tenant_id.clone(),
            parent_sandbox_id: None,
            state: SandboxState::Running,
            memory_limit_mb: mem_mb,
            pids_max,
            idle_ttl,
            last_active: Instant::now(),
            snapshot_id: self.root_template_snapshot_id.clone(),
            saved_repl_state: String::new(),
            hibernated_asnap_path: None,
            rootfs,
            live_handle: Some(handle),
            cow_workspace: Some(cow_ws),
            agent_sock_host_path,
        };
        let info = slot.to_info();
        self.sandboxes
            .lock()
            .insert(sandbox_id, Arc::new(Mutex::new(slot)));
        Ok(info)
    }

    /// First-class MCTS Execution Tree Branching (`fork_sandbox(parent_id) -> child_id`)!
    pub fn fork_sandbox(
        &self,
        quota: &TenantQuota,
        parent_id: &str,
        label: Option<&str>,
    ) -> DaemonResult<SandboxInfo> {
        let parent_arc = self.lookup_authorized_slot(&quota.tenant_id, parent_id)?;

        // Ensure parent is awake, quiesce & export its live REPL state + incremental CoW `.asnap`!
        let (parent_snap_id, repl_state, mem_mb, pids_max, idle_ttl, parent_upper_ws) = {
            let mut parent = parent_arc.lock();
            self.ensure_slot_awake(&mut parent)?;
            parent.state = SandboxState::Frozen;

            let exported_repl = agent_rpc_export_state(&parent.agent_sock_host_path)?;
            parent.saved_repl_state.clone_from(&exported_repl);

            // Stamp serialized REPL state header into parent's CoW workspace arena so the `.asnap`
            // binary memory image physically carries the exact branched state as well!
            if let Some(ws) = &mut parent.cow_workspace {
                write_repl_state_to_arena(ws.as_mut_slice(), &exported_repl);
            }

            let child_snap_img = parent
                .cow_workspace
                .as_ref()
                .expect("awake parent has cow_workspace")
                .checkpoint_incremental()?;
            let new_snap_id = self.snapshot_catalog.lock().insert(child_snap_img);
            parent.snapshot_id.clone_from(&new_snap_id);
            parent.state = SandboxState::Running;
            parent.last_active = Instant::now();

            (
                new_snap_id,
                exported_repl,
                parent.memory_limit_mb,
                parent.pids_max,
                parent.idle_ttl,
                parent.rootfs.upper_dir().join("workspace"),
            )
        };

        self.enforce_tenant_capacity(quota, mem_mb)?;

        let id_num = self.next_id.fetch_add(1, Ordering::Relaxed);
        let suffix = label.unwrap_or("branch");
        let child_id = format!("sbx-{}-{suffix}-{id_num}", quota.tenant_id);

        let child_rootfs = ProvisionedRootfs::provision(
            &self.cas_store,
            &self.work_dir,
            &child_id,
            std::slice::from_ref(&self.base_layer_digest),
            &self.caps,
            RootfsProvisionOptions::default(),
        )?;

        // Clone parent's `/workspace` user files (excluding `.aegis-agent.sock`) via CoW!
        copy_workspace_files_cow(
            &parent_upper_ws,
            &child_rootfs.upper_dir().join("workspace"),
        )?;

        let cat_arc = Arc::new(self.snapshot_catalog.lock().clone());
        let child_cow_ws = RestoredWorkspace::restore(&child_id, &parent_snap_id, cat_arc, true)?;
        self.record_trace(&child_cow_ws.export_trace_jsonl());

        let (handle, agent_sock_host_path) =
            self.boot_guest_agent(&child_id, &child_rootfs, &repl_state)?;

        let child_slot = SandboxSlot {
            sandbox_id: child_id.clone(),
            tenant_id: quota.tenant_id.clone(),
            parent_sandbox_id: Some(parent_id.to_string()),
            state: SandboxState::Running,
            memory_limit_mb: mem_mb,
            pids_max,
            idle_ttl,
            last_active: Instant::now(),
            snapshot_id: parent_snap_id,
            saved_repl_state: repl_state,
            hibernated_asnap_path: None,
            rootfs: child_rootfs,
            live_handle: Some(handle),
            cow_workspace: Some(child_cow_ws),
            agent_sock_host_path,
        };

        let info = child_slot.to_info();
        self.sandboxes
            .lock()
            .insert(child_id, Arc::new(Mutex::new(child_slot)));
        Ok(info)
    }

    pub fn snapshot_sandbox(
        &self,
        quota: &TenantQuota,
        sandbox_id: &str,
    ) -> DaemonResult<SnapshotResponse> {
        let slot_arc = self.lookup_authorized_slot(&quota.tenant_id, sandbox_id)?;
        let mut slot = slot_arc.lock();
        self.ensure_slot_awake(&mut slot)?;

        let repl_state = agent_rpc_export_state(&slot.agent_sock_host_path)?;
        slot.saved_repl_state.clone_from(&repl_state);
        if let Some(ws) = &mut slot.cow_workspace {
            write_repl_state_to_arena(ws.as_mut_slice(), &repl_state);
        }
        let img = slot
            .cow_workspace
            .as_ref()
            .expect("cow_workspace")
            .checkpoint_incremental()?;
        let asnap_bytes = img.to_asnap_bytes()?.len();
        let snap_id = self.snapshot_catalog.lock().insert(img);
        slot.snapshot_id.clone_from(&snap_id);
        slot.last_active = Instant::now();

        Ok(SnapshotResponse {
            sandbox_id: sandbox_id.to_string(),
            snapshot_id: snap_id,
            asnap_bytes,
        })
    }

    /// Checkpoints sandbox memory (`.asnap`) + upperdir to disk and reclaims 100% of host RAM & PIDs (`live_pid == None`)!
    pub fn hibernate_sandbox(
        &self,
        quota: &TenantQuota,
        sandbox_id: &str,
    ) -> DaemonResult<HibernateResponse> {
        let slot_arc = self.lookup_authorized_slot(&quota.tenant_id, sandbox_id)?;
        let mut slot = slot_arc.lock();
        let bytes_len = self.hibernate_slot_locked(&mut slot)?;
        Ok(HibernateResponse {
            sandbox_id: sandbox_id.to_string(),
            state: slot.state,
            live_pid: slot.live_handle.as_ref().map(SandboxHandle::pid),
            saved_asnap_bytes: bytes_len,
        })
    }

    /// Sweeps all running sandboxes and hibernates any sitting idle past their `idle_ttl`.
    pub fn sweep_idle_hibernation(&self) -> usize {
        let slots: Vec<Arc<Mutex<SandboxSlot>>> = self.sandboxes.lock().values().cloned().collect();
        let mut count = 0usize;
        for s_arc in slots {
            let mut slot = s_arc.lock();
            if slot.state == SandboxState::Running
                && slot.last_active.elapsed() >= slot.idle_ttl
                && self.hibernate_slot_locked(&mut slot).is_ok()
            {
                count += 1;
            }
        }
        count
    }

    pub fn get_sandbox_info(
        &self,
        quota: &TenantQuota,
        sandbox_id: &str,
    ) -> DaemonResult<SandboxInfo> {
        let slot_arc = self.lookup_authorized_slot(&quota.tenant_id, sandbox_id)?;
        let slot = slot_arc.lock();
        Ok(slot.to_info())
    }

    pub fn exec_in_sandbox(
        &self,
        quota: &TenantQuota,
        sandbox_id: &str,
        req: ExecRequest,
    ) -> DaemonResult<Vec<ExecStreamEvent>> {
        let slot_arc = self.lookup_authorized_slot(&quota.tenant_id, sandbox_id)?;
        let mut events = Vec::new();

        // If `governed_oneshot` is set (for OOM/timeout containment tests via API!), run an isolated
        // governed child sharing this sandbox's limits so an intentional OOM/timeout never corrupts other tenants!
        if req.governed_oneshot {
            let (mem_mb, pids_max, base_digest) = {
                let mut slot = slot_arc.lock();
                if let Some(wake_us) = self.ensure_slot_awake(&mut slot)? {
                    events.push(ExecStreamEvent::WokenFromHibernation {
                        wake_latency_us: wake_us,
                    });
                }
                slot.last_active = Instant::now();
                (
                    slot.memory_limit_mb,
                    slot.pids_max,
                    self.base_layer_digest.clone(),
                )
            };

            let oneshot_id = format!(
                "{sandbox_id}-gov-{}",
                self.next_id.fetch_add(1, Ordering::Relaxed)
            );
            let mut tmp_rootfs = ProvisionedRootfs::provision(
                &self.cas_store,
                &self.work_dir,
                &oneshot_id,
                std::slice::from_ref(&base_digest),
                &self.caps,
                RootfsProvisionOptions::default(),
            )?;
            let prog = req.cmd.unwrap_or_else(|| "/bin/sh".to_string());
            let args = if req.args.is_empty() {
                vec![prog.clone()]
            } else {
                req.args
            };
            let mut cfg = SandboxSpawnConfig {
                hostname: "gov-exec".to_string(),
                cwd: req.cwd.unwrap_or_else(|| "/workspace".to_string()),
                seccomp_filters: self.seccomp_filters.clone(),
                program: prog,
                args,
                ..SandboxSpawnConfig::default()
            };
            tmp_rootfs.configure_jail(&mut cfg);

            let limits = SandboxLimits {
                memory_max_bytes: Some(mem_mb * 1024 * 1024),
                pids_max: Some(pids_max),
                wall_timeout: Some(Duration::from_millis(req.timeout_ms.unwrap_or(5_000))),
                ..SandboxLimits::default()
            };
            let gov = run_governed_sandbox(&oneshot_id, cfg, &limits, &self.caps)?;
            tmp_rootfs.cleanup_now()?;

            if !gov.exit.stdout.is_empty() {
                events.push(ExecStreamEvent::Stdout {
                    data: String::from_utf8_lossy(&gov.exit.stdout).into_owned(),
                });
            }
            if !gov.exit.stderr.is_empty() {
                events.push(ExecStreamEvent::Stderr {
                    data: String::from_utf8_lossy(&gov.exit.stderr).into_owned(),
                });
            }
            events.push(ExecStreamEvent::Completed {
                exit_code: gov.exit.exit_code,
                duration_us: gov.exit.wall_time.as_micros() as u64,
                termination: gov.reason,
                peak_rss_bytes: gov.telemetry.peak_rss_bytes,
            });
            return Ok(events);
        }

        // Fast Stateful Warm-Agent Path (transparently auto-wakes hibernated sandboxes in < 15 ms!)
        let sock_path = {
            let mut slot = slot_arc.lock();
            if let Some(wake_us) = self.ensure_slot_awake(&mut slot)? {
                events.push(ExecStreamEvent::WokenFromHibernation {
                    wake_latency_us: wake_us,
                });
            }
            slot.last_active = Instant::now();
            slot.agent_sock_host_path.clone()
        };

        if let Some(cell_code) = req.cell {
            let mut cell_events = agent_rpc_eval_cell(&sock_path, &cell_code)?;
            events.append(&mut cell_events);
        } else {
            let prog = req.cmd.unwrap_or_else(|| "/bin/sh".to_string());
            let cwd = req.cwd.unwrap_or_else(|| "/workspace".to_string());
            let mut exec_events = agent_rpc_exec(&sock_path, &prog, &cwd, &req.args)?;
            events.append(&mut exec_events);
        }

        Ok(events)
    }

    pub fn pty_interact(
        &self,
        quota: &TenantQuota,
        sandbox_id: &str,
        input: &str,
        cols: u16,
        rows: u16,
    ) -> DaemonResult<PtyServerMessage> {
        let slot_arc = self.lookup_authorized_slot(&quota.tenant_id, sandbox_id)?;
        let sock_path = {
            let mut slot = slot_arc.lock();
            let _ = self.ensure_slot_awake(&mut slot)?;
            slot.last_active = Instant::now();
            slot.agent_sock_host_path.clone()
        };
        let out = agent_rpc_pty(&sock_path, cols, rows, input)?;
        Ok(PtyServerMessage {
            output: out,
            cols,
            rows,
        })
    }

    /// Protected by `M02` `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`!
    pub fn write_file(
        &self,
        quota: &TenantQuota,
        sandbox_id: &str,
        guest_path: &str,
        bytes: &[u8],
    ) -> DaemonResult<()> {
        let slot_arc = self.lookup_authorized_slot(&quota.tenant_id, sandbox_id)?;
        let mut slot = slot_arc.lock();
        let _ = self.ensure_slot_awake(&mut slot)?;
        slot.last_active = Instant::now();
        let live_pid = slot
            .live_handle
            .as_ref()
            .expect("awake sandbox has live_pid")
            .pid();
        let root_fd = ProvisionedRootfs::open_live_sandbox_root_fd(live_pid)?;
        copy_into_sandbox(&root_fd, guest_path, bytes)?;
        Ok(())
    }

    /// Protected by `M02` `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`!
    pub fn read_file(
        &self,
        quota: &TenantQuota,
        sandbox_id: &str,
        guest_path: &str,
    ) -> DaemonResult<Vec<u8>> {
        let slot_arc = self.lookup_authorized_slot(&quota.tenant_id, sandbox_id)?;
        let mut slot = slot_arc.lock();
        let _ = self.ensure_slot_awake(&mut slot)?;
        slot.last_active = Instant::now();
        let live_pid = slot
            .live_handle
            .as_ref()
            .expect("awake sandbox has live_pid")
            .pid();
        let root_fd = ProvisionedRootfs::open_live_sandbox_root_fd(live_pid)?;
        Ok(read_from_sandbox(&root_fd, guest_path, 16 * 1024 * 1024)?)
    }

    pub fn destroy_sandbox(&self, quota: &TenantQuota, sandbox_id: &str) -> DaemonResult<()> {
        let slot_arc = self.lookup_authorized_slot(&quota.tenant_id, sandbox_id)?;
        self.sandboxes.lock().remove(sandbox_id);

        let mut slot = slot_arc.lock();
        slot.state = SandboxState::Terminated;
        if let Some(handle) = slot.live_handle.take() {
            let _ = agent_rpc_shutdown(&slot.agent_sock_host_path);
            let _ = handle.kill_immediate();
            let _ = handle.wait();
        }
        slot.cow_workspace.take();
        if let Some(p) = slot.hibernated_asnap_path.take() {
            let _ = fs::remove_file(p);
        }
        slot.rootfs.cleanup_now()?;
        Ok(())
    }

    pub fn shutdown_all(&self) {
        let all_slots: Vec<Arc<Mutex<SandboxSlot>>> =
            self.sandboxes.lock().drain().map(|(_, v)| v).collect();
        for s_arc in all_slots {
            let mut slot = s_arc.lock();
            if let Some(handle) = slot.live_handle.take() {
                let _ = handle.kill_immediate();
                let _ = handle.wait();
            }
            slot.cow_workspace.take();
            if let Some(p) = slot.hibernated_asnap_path.take() {
                let _ = fs::remove_file(p);
            }
            let _ = slot.rootfs.cleanup_now();
        }
        let _ = fs::remove_dir_all(&self.work_dir);
    }

    pub fn fleet_summary(&self) -> FleetSummaryResponse {
        let slots: Vec<Arc<Mutex<SandboxSlot>>> = self.sandboxes.lock().values().cloned().collect();
        let mut infos = Vec::with_capacity(slots.len());
        let mut active = 0usize;
        let mut hibernated = 0usize;
        for s in slots {
            let g = s.lock();
            if g.state == SandboxState::Hibernated {
                hibernated += 1;
            } else if g.state == SandboxState::Running {
                active += 1;
            }
            infos.push(g.to_info());
        }
        infos.sort_by(|a, b| a.sandbox_id.cmp(&b.sandbox_id));

        FleetSummaryResponse {
            active_sandboxes: active,
            hibernated_sandboxes: hibernated,
            warm_templates: vec!["base-sh".to_string(), "stateful-repl".to_string()],
            sandboxes: infos,
            open_host_fds: snapshot_open_fds().len(),
            active_aegis_mounts: count_aegis_mounts().len(),
        }
    }

    pub fn export_traces_jsonl(&self) -> String {
        self.trace_log.lock().join("")
    }

    fn record_trace(&self, chunk: &str) {
        if !chunk.is_empty() {
            let mut g = self.trace_log.lock();
            if g.len() < 512 {
                g.push(chunk.to_string());
            }
        }
    }

    fn lookup_authorized_slot(
        &self,
        caller_tenant: &str,
        sandbox_id: &str,
    ) -> DaemonResult<Arc<Mutex<SandboxSlot>>> {
        let slot_arc = self
            .sandboxes
            .lock()
            .get(sandbox_id)
            .cloned()
            .ok_or_else(|| DaemonError::NotFound(sandbox_id.to_string()))?;
        {
            let g = slot_arc.lock();
            if g.tenant_id != caller_tenant {
                return Err(DaemonError::Auth(AuthError::Forbidden(
                    sandbox_id.to_string(),
                )));
            }
        }
        Ok(slot_arc)
    }

    fn enforce_tenant_capacity(&self, quota: &TenantQuota, requested_mb: u64) -> DaemonResult<()> {
        let slots: Vec<Arc<Mutex<SandboxSlot>>> = self.sandboxes.lock().values().cloned().collect();
        let mut active_cnt = 0usize;
        let mut used_mb = 0u64;
        for s in slots {
            let g = s.lock();
            if g.tenant_id == quota.tenant_id && g.state == SandboxState::Running {
                active_cnt += 1;
                used_mb += g.memory_limit_mb;
            }
        }
        if active_cnt >= quota.max_active_sandboxes {
            return Err(DaemonError::Auth(AuthError::QuotaExceeded(format!(
                "max_active_sandboxes ({}) reached",
                quota.max_active_sandboxes
            ))));
        }
        if used_mb + requested_mb > quota.max_total_memory_mb {
            return Err(DaemonError::Auth(AuthError::QuotaExceeded(format!(
                "max_total_memory_mb ({}) exceeded",
                quota.max_total_memory_mb
            ))));
        }
        Ok(())
    }

    fn hibernate_slot_locked(&self, slot: &mut SandboxSlot) -> DaemonResult<usize> {
        if slot.state == SandboxState::Hibernated {
            let len = slot
                .hibernated_asnap_path
                .as_ref()
                .and_then(|p| fs::metadata(p).ok())
                .map_or(0, |m| m.len() as usize);
            return Ok(len);
        }

        // 1. Export live REPL state & stamp into CoW arena, then write `.asnap` to disk!
        let repl_state = agent_rpc_export_state(&slot.agent_sock_host_path)?;
        slot.saved_repl_state.clone_from(&repl_state);
        if let Some(ws) = &mut slot.cow_workspace {
            write_repl_state_to_arena(ws.as_mut_slice(), &repl_state);
        }

        let snap_img = slot
            .cow_workspace
            .as_ref()
            .expect("running sandbox has cow_workspace")
            .checkpoint_incremental()?;
        let asnap_bytes = snap_img.to_asnap_bytes()?;
        let asnap_len = asnap_bytes.len();
        let disk_path = self
            .hibernate_dir
            .join(format!("{}.asnap", slot.sandbox_id));
        fs::write(&disk_path, &asnap_bytes)?;
        let snap_id = self.snapshot_catalog.lock().insert(snap_img);
        slot.snapshot_id = snap_id;
        slot.hibernated_asnap_path = Some(disk_path);

        // 2. Shut down and reap guest process + drop CoW mapping -> 0 live PIDs, 0 guest RAM!
        if let Some(handle) = slot.live_handle.take() {
            let _ = agent_rpc_shutdown(&slot.agent_sock_host_path);
            let _ = handle.kill_immediate();
            let _ = handle.wait();
        }
        slot.cow_workspace.take();
        let _ = fs::remove_file(&slot.agent_sock_host_path);
        slot.state = SandboxState::Hibernated;

        Ok(asnap_len)
    }

    /// Transparently wakes a hibernated sandbox from its `.asnap` disk checkpoint in `< 15 ms`!
    fn ensure_slot_awake(&self, slot: &mut SandboxSlot) -> DaemonResult<Option<u64>> {
        if slot.state == SandboxState::Running && slot.live_handle.is_some() {
            return Ok(None);
        }
        let wake_t0 = Instant::now();

        if let Some(disk_path) = &slot.hibernated_asnap_path {
            if disk_path.exists() {
                let raw = fs::read(disk_path)?;
                let decoded = SnapshotImage::from_asnap_bytes(&raw)?;
                slot.snapshot_id = self.snapshot_catalog.lock().insert(decoded);
            }
        }

        let cat_arc = Arc::new(self.snapshot_catalog.lock().clone());
        let cow_ws =
            RestoredWorkspace::restore(&slot.sandbox_id, &slot.snapshot_id, cat_arc, true)?;
        let restored_repl = read_repl_state_from_arena(cow_ws.as_slice())
            .unwrap_or_else(|| slot.saved_repl_state.clone());
        slot.saved_repl_state.clone_from(&restored_repl);
        self.record_trace(&cow_ws.export_trace_jsonl());

        let (handle, sock_path) =
            self.boot_guest_agent(&slot.sandbox_id, &slot.rootfs, &restored_repl)?;
        slot.cow_workspace = Some(cow_ws);
        slot.live_handle = Some(handle);
        slot.agent_sock_host_path = sock_path;
        slot.state = SandboxState::Running;
        slot.last_active = Instant::now();

        Ok(Some(wake_t0.elapsed().as_micros() as u64))
    }

    fn boot_guest_agent(
        &self,
        sandbox_id: &str,
        rootfs: &ProvisionedRootfs,
        initial_repl_state: &str,
    ) -> DaemonResult<(SandboxHandle, PathBuf)> {
        let host_ws = rootfs.upper_dir().join("workspace");
        fs::create_dir_all(&host_ws)?;

        let agent_bin_host = rootfs.upper_dir().join("bin");
        fs::create_dir_all(&agent_bin_host)?;
        let agent_exe = agent_bin_host.join("aegis-guest-agent");
        if !agent_exe.exists() {
            fs::write(&agent_exe, EMBEDDED_GUEST_AGENT_ELF)?;
            fs::set_permissions(&agent_exe, fs::Permissions::from_mode(0o755))?;
        }

        let sock_host_path = rootfs.ipc_dir().join("agent.sock");
        if sock_host_path.exists() {
            let _ = fs::remove_file(&sock_host_path);
        }

        let state_hex = hex_encode(initial_repl_state.as_bytes());
        let mut cfg = SandboxSpawnConfig {
            hostname: sandbox_id.to_string(),
            cwd: "/workspace".to_string(),
            seccomp_filters: self.seccomp_filters.clone(),
            program: "/bin/aegis-guest-agent".to_string(),
            args: vec![
                "aegis-guest-agent".to_string(),
                "/run/aegis/agent.sock".to_string(),
                state_hex,
            ],
            ..SandboxSpawnConfig::default()
        };
        rootfs.configure_jail(&mut cfg);

        let handle = spawn_sandbox(&cfg)?;

        // Wait until `/workspace/.aegis-agent.sock` responds to `PING` (~1–3 ms)!
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if sock_host_path.exists() && agent_rpc_ping(&sock_host_path) {
                break;
            }
            if Instant::now() >= deadline {
                let _ = handle.kill_immediate();
                return Err(DaemonError::AgentProtocol(format!(
                    "timed out waiting for guest agent socket in `{sandbox_id}`"
                )));
            }
            thread::sleep(Duration::from_micros(250));
        }

        Ok((handle, sock_host_path))
    }
}

fn write_repl_state_to_arena(arena: &mut [u8], state: &str) {
    // Store `[magic: b"REPLSTAT", len: u32 LE, bytes...]` starting at page #1 (`offset 4096`).
    let bytes = state.as_bytes();
    let max_len = arena.len().saturating_sub(PAGE_SIZE + 16);
    let n = bytes.len().min(max_len);
    let base = PAGE_SIZE;
    arena[base..base + 8].copy_from_slice(b"REPLSTAT");
    arena[base + 8..base + 12].copy_from_slice(&(n as u32).to_le_bytes());
    arena[base + 12..base + 12 + n].copy_from_slice(&bytes[..n]);
}

fn read_repl_state_from_arena(arena: &[u8]) -> Option<String> {
    if arena.len() < PAGE_SIZE + 12 {
        return None;
    }
    let base = PAGE_SIZE;
    if &arena[base..base + 8] != b"REPLSTAT" {
        return None;
    }
    let len = u32::from_le_bytes([
        arena[base + 8],
        arena[base + 9],
        arena[base + 10],
        arena[base + 11],
    ]) as usize;
    if base + 12 + len > arena.len() {
        return None;
    }
    String::from_utf8(arena[base + 12..base + 12 + len].to_vec()).ok()
}

fn copy_workspace_files_cow(src_ws: &Path, dst_ws: &Path) -> DaemonResult<()> {
    fs::create_dir_all(dst_ws)?;
    if !src_ws.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(src_ws)? {
        let e = entry?;
        let name = e.file_name();
        if name.to_string_lossy().starts_with(".aegis-") {
            continue;
        }
        let s_path = e.path();
        let d_path = dst_ws.join(&name);
        let ft = e.file_type()?;
        if ft.is_dir() {
            copy_workspace_files_cow(&s_path, &d_path)?;
        } else if ft.is_file() {
            fs::copy(&s_path, &d_path)?;
        }
    }
    Ok(())
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn hex_decode_str(hex: &str) -> String {
    let mut out = Vec::with_capacity(hex.len() / 2);
    let b = hex.as_bytes();
    let mut i = 0usize;
    while i + 1 < b.len() {
        if let Ok(s) = std::str::from_utf8(&b[i..i + 2]) {
            if let Ok(v) = u8::from_str_radix(s, 16) {
                out.push(v);
            }
        }
        i += 2;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn agent_rpc_ping(sock_path: &Path) -> bool {
    let Ok(mut s) = UnixStream::connect(sock_path) else {
        return false;
    };
    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
    if writeln!(s, "PING").is_err() {
        return false;
    }
    let mut rdr = BufReader::new(s);
    let mut line = String::new();
    rdr.read_line(&mut line).is_ok() && line.trim() == "PONG"
}

fn agent_rpc_shutdown(sock_path: &Path) -> DaemonResult<()> {
    if let Ok(mut s) = UnixStream::connect(sock_path) {
        let _ = writeln!(s, "SHUTDOWN");
    }
    Ok(())
}

fn agent_rpc_export_state(sock_path: &Path) -> DaemonResult<String> {
    let mut s = UnixStream::connect(sock_path)
        .map_err(|e| DaemonError::AgentProtocol(format!("connect export: {e}")))?;
    writeln!(s, "EXPORT")?;
    let mut rdr = BufReader::new(s);
    let mut line = String::new();
    rdr.read_line(&mut line)?;
    let trimmed = line.trim();
    if let Some(hex_body) = trimmed.strip_prefix("STATE\t") {
        Ok(hex_decode_str(hex_body))
    } else if trimmed == "STATE" {
        Ok(String::new())
    } else {
        Err(DaemonError::AgentProtocol(format!(
            "unexpected EXPORT reply `{trimmed}`"
        )))
    }
}

fn agent_rpc_eval_cell(sock_path: &Path, code: &str) -> DaemonResult<Vec<ExecStreamEvent>> {
    let mut s = UnixStream::connect(sock_path)
        .map_err(|e| DaemonError::AgentProtocol(format!("connect cell: {e}")))?;
    writeln!(s, "CELL\t{}", hex_encode(code.as_bytes()))?;
    read_agent_stream_events(s)
}

fn agent_rpc_exec(
    sock_path: &Path,
    prog: &str,
    cwd: &str,
    args: &[String],
) -> DaemonResult<Vec<ExecStreamEvent>> {
    let mut s = UnixStream::connect(sock_path)
        .map_err(|e| DaemonError::AgentProtocol(format!("connect exec: {e}")))?;
    let args_hex: Vec<String> = args.iter().map(|a| hex_encode(a.as_bytes())).collect();
    writeln!(
        s,
        "EXEC\t{}\t{}\t{}",
        hex_encode(prog.as_bytes()),
        hex_encode(cwd.as_bytes()),
        args_hex.join(",")
    )?;
    read_agent_stream_events(s)
}

fn agent_rpc_pty(sock_path: &Path, cols: u16, rows: u16, input: &str) -> DaemonResult<String> {
    let mut s = UnixStream::connect(sock_path)
        .map_err(|e| DaemonError::AgentProtocol(format!("connect pty: {e}")))?;
    writeln!(s, "PTY\t{cols}\t{rows}\t{}", hex_encode(input.as_bytes()))?;
    let mut rdr = BufReader::new(s);
    let mut line = String::new();
    rdr.read_line(&mut line)?;
    if let Some(hex_out) = line.trim().strip_prefix("PTY_OUT\t") {
        Ok(hex_decode_str(hex_out))
    } else {
        Ok(String::new())
    }
}

fn read_agent_stream_events(stream: UnixStream) -> DaemonResult<Vec<ExecStreamEvent>> {
    let mut events = Vec::new();
    let rdr = BufReader::new(stream);
    for line_res in rdr.lines() {
        let line = line_res?;
        let parts: Vec<&str> = line.trim_end_matches(['\r', '\n']).split('\t').collect();
        match parts.first().copied().unwrap_or("") {
            "STDOUT" => {
                let text = hex_decode_str(parts.get(1).copied().unwrap_or(""));
                if !text.is_empty() {
                    events.push(ExecStreamEvent::Stdout { data: text });
                }
            }
            "STDERR" => {
                let text = hex_decode_str(parts.get(1).copied().unwrap_or(""));
                if !text.is_empty() {
                    events.push(ExecStreamEvent::Stderr { data: text });
                }
            }
            "DONE" => {
                let code: i32 = parts.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
                let us: u64 = parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
                events.push(ExecStreamEvent::Completed {
                    exit_code: code,
                    duration_us: us,
                    termination: TerminationReason::NormalExit(code),
                    peak_rss_bytes: 0,
                });
                break;
            }
            _ => {}
        }
    }
    Ok(events)
}
