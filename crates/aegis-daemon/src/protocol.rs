//! Control-plane REST / NDJSON / WebSocket DTOs for `aegis-daemon` (`aegisd`).

use aegis_cgroup::TerminationReason;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SandboxState {
    Running,
    Frozen,
    Hibernated,
    Terminated,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateSandboxRequest {
    pub template: Option<String>,
    pub memory_mb: Option<u64>,
    pub pids_max: Option<u64>,
    pub idle_ttl_ms: Option<u64>,
}

impl Default for CreateSandboxRequest {
    fn default() -> Self {
        Self {
            template: Some("stateful-repl".to_string()),
            memory_mb: Some(64),
            pids_max: Some(32),
            idle_ttl_ms: Some(30_000),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxInfo {
    pub sandbox_id: String,
    pub tenant_id: String,
    pub parent_sandbox_id: Option<String>,
    pub state: SandboxState,
    pub live_pid: Option<i32>,
    pub snapshot_id: String,
    pub memory_limit_mb: u64,
    pub private_dirty_kb: u64,
    pub shared_cow_kb: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ForkSandboxRequest {
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecRequest {
    /// Optional stateless binary execution (`cmd` + `args`).
    pub cmd: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    /// Optional stateful REPL cell (`counter = 42; items.push("alpha")`).
    pub cell: Option<String>,
    pub cwd: Option<String>,
    pub timeout_ms: Option<u64>,
    /// Optional one-shot test flag: allocate/stress memory or trigger timeout to test governed execution.
    pub governed_oneshot: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ExecStreamEvent {
    WokenFromHibernation {
        wake_latency_us: u64,
    },
    Stdout {
        data: String,
    },
    Stderr {
        data: String,
    },
    Completed {
        exit_code: i32,
        duration_us: u64,
        termination: TerminationReason,
        peak_rss_bytes: u64,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotResponse {
    pub sandbox_id: String,
    pub snapshot_id: String,
    pub asnap_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HibernateResponse {
    pub sandbox_id: String,
    pub state: SandboxState,
    pub live_pid: Option<i32>,
    pub saved_asnap_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PtyClientMessage {
    pub input: Option<String>,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PtyServerMessage {
    pub output: String,
    pub cols: u16,
    pub rows: u16,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetSummaryResponse {
    pub active_sandboxes: usize,
    pub hibernated_sandboxes: usize,
    pub warm_templates: Vec<String>,
    pub sandboxes: Vec<SandboxInfo>,
    pub open_host_fds: usize,
    pub active_aegis_mounts: usize,
}
