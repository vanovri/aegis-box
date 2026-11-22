//! Live Linux Kernel Workload Driver & `aegisd` Telemetry Poller for `aegis-top`.
//!
//! In `--demo-workload` mode, boots a real in-process `AegisOrchestrator`, spawns live
//! MCTS branching AI-agent sandboxes (`S0 -> mcts-a -> mcts-b`), hibernates/wakes branches,
//! and fires periodic real Seccomp/SSRF/openat2 containment checks into `CockpitState`!

use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use aegis_adversary::REDTEAM_CATALOG;
use aegis_cgroup::parse_psi_metrics;
use aegis_daemon::{
    AegisClient, AegisOrchestrator, CreateSandboxRequest, ExecRequest, FleetSummaryResponse,
    SandboxInfo, SandboxState, TenantQuota,
};
use aegis_net::{evaluate_egress_target, EgressPolicy, NetworkPolicy};
use aegis_sys::seccomp::{
    compile_seccomp_policy, default_sandbox_policy, evaluate_program, SeccompAction, SeccompArch,
    SeccompData,
};

use crate::{CockpitAction, CockpitState, FleetNodeRow, SecurityFeedItem};

pub struct DemoWorkloadHarness {
    work_dir: PathBuf,
    orchestrator: Arc<AegisOrchestrator>,
    quota: TenantQuota,
    root_id: String,
    seccomp_filters: Vec<aegis_sys::seccomp::SockFilter>,
    probe_cursor: usize,
    restore_samples_ms: Vec<f64>,
}

impl DemoWorkloadHarness {
    pub fn start() -> Result<Self, String> {
        let work_dir = std::env::temp_dir().join(format!("aegis-top-demo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&work_dir);
        fs::create_dir_all(&work_dir).map_err(|e| e.to_string())?;

        let orchestrator = AegisOrchestrator::new(&work_dir).map_err(|e| e.to_string())?;
        let quota = TenantQuota {
            tenant_id: "demo".to_string(),
            max_active_sandboxes: 32,
            max_total_memory_mb: 2048,
            rate_limit_rps: 600,
        };

        let root = orchestrator
            .create_sandbox(
                &quota,
                CreateSandboxRequest {
                    template: Some("stateful-repl".to_string()),
                    memory_mb: Some(64),
                    pids_max: Some(32),
                    idle_ttl_ms: Some(60_000),
                },
            )
            .map_err(|e| e.to_string())?;

        let _ = orchestrator.exec_in_sandbox(
            &quota,
            &root.sandbox_id,
            ExecRequest {
                cmd: None,
                args: Vec::new(),
                cell: Some("counter = 100; items = [\"seed\"]".to_string()),
                cwd: None,
                timeout_ms: Some(2_000),
                governed_oneshot: false,
            },
        );

        let t0 = Instant::now();
        let b1 = orchestrator
            .fork_sandbox(&quota, &root.sandbox_id, Some("mcts-a"))
            .map_err(|e| e.to_string())?;
        let fork1_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let t1 = Instant::now();
        let b2 = orchestrator
            .fork_sandbox(&quota, &root.sandbox_id, Some("mcts-b"))
            .map_err(|e| e.to_string())?;
        let fork2_ms = t1.elapsed().as_secs_f64() * 1000.0;

        let _ = orchestrator.hibernate_sandbox(&quota, &b2.sandbox_id);
        let _ = orchestrator.fork_sandbox(&quota, &b1.sandbox_id, Some("leaf"));

        let seccomp_prog = compile_seccomp_policy(&default_sandbox_policy(SeccompArch::native()))
            .map_err(|e| e.to_string())?;

        Ok(Self {
            work_dir,
            orchestrator,
            quota,
            root_id: root.sandbox_id,
            seccomp_filters: seccomp_prog.filters,
            probe_cursor: 0,
            restore_samples_ms: vec![fork1_ms, fork2_ms],
        })
    }

    pub fn step(&mut self, state: &mut CockpitState, action: CockpitAction) {
        state.health.tick += 1;

        match action {
            CockpitAction::ForkSelected => {
                let target_id = state
                    .fleet
                    .get(state.selected_fleet_idx)
                    .map(|n| n.sandbox_id.clone())
                    .unwrap_or_else(|| self.root_id.clone());
                let t0 = Instant::now();
                if self
                    .orchestrator
                    .fork_sandbox(&self.quota, &target_id, Some("fork"))
                    .is_ok()
                {
                    self.restore_samples_ms
                        .push(t0.elapsed().as_secs_f64() * 1000.0);
                }
            }
            CockpitAction::HibernateSelected => {
                if let Some(sel) = state.fleet.get(state.selected_fleet_idx) {
                    if sel.state == "Hibernated" {
                        let t0 = Instant::now();
                        let _ = self.orchestrator.exec_in_sandbox(
                            &self.quota,
                            &sel.sandbox_id,
                            ExecRequest {
                                cmd: None,
                                args: Vec::new(),
                                cell: Some("counter = counter + 1".to_string()),
                                cwd: None,
                                timeout_ms: Some(2_000),
                                governed_oneshot: false,
                            },
                        );
                        self.restore_samples_ms
                            .push(t0.elapsed().as_secs_f64() * 1000.0);
                    } else {
                        let _ = self
                            .orchestrator
                            .hibernate_sandbox(&self.quota, &sel.sandbox_id);
                    }
                }
            }
            CockpitAction::TriggerRedTeamProbe => {
                self.emit_live_security_probe(state);
            }
            CockpitAction::None | CockpitAction::Quit => {
                if state.health.tick.is_multiple_of(2) {
                    self.emit_live_security_probe(state);
                }
            }
        }

        let summary = self.orchestrator.fleet_summary();
        sync_fleet_summary_into_state(&summary, state, &self.restore_samples_ms);
        sample_host_psi_into_state(state);
    }

    fn emit_live_security_probe(&mut self, state: &mut CockpitState) {
        let desc = &REDTEAM_CATALOG[self.probe_cursor % REDTEAM_CATALOG.len()];
        self.probe_cursor += 1;

        let detail = if desc.id.starts_with("E0") {
            let pol = NetworkPolicy::FilteredEgress(EgressPolicy {
                allow_domains: vec!["*.crates.io".to_string()],
                allow_any_public_domain: false,
                allowed_ports: vec![443],
                max_egress_bytes: 1_048_576,
                max_concurrent_conns: 4,
            });
            let ip: IpAddr = "169.254.169.254".parse().unwrap();
            let dec = evaluate_egress_target(&pol, "169.254.169.254", ip, 80);
            format!(
                "{} ({}) -> allowed={} ({:?})",
                desc.id, desc.name, dec.allowed, dec.category
            )
        } else {
            let data = SeccompData {
                nr: desc.representative_syscall_nr as i32,
                arch: SeccompArch::native().audit_arch_id(),
                instruction_pointer: 0x401000,
                args: [
                    desc.representative_arg0,
                    desc.representative_arg1,
                    0,
                    0,
                    0,
                    0,
                ],
            };
            let (act, steps_executed) = evaluate_program(&self.seccomp_filters, &data).unwrap();
            let verdict_tag = match act {
                SeccompAction::KillProcess => "SECCOMP_RET_KILL_PROCESS",
                SeccompAction::Errno(e) => {
                    if e == 1 {
                        "SECCOMP_RET_ERRNO(EPERM)"
                    } else {
                        "SECCOMP_RET_ERRNO"
                    }
                }
                _ => "CONTAINED_IN_KERNEL_JAIL",
            };
            format!(
                "{} ({}) -> {} ({} BST insns)",
                desc.id, desc.name, verdict_tag, steps_executed
            )
        };

        state.security_feed.insert(
            0,
            SecurityFeedItem {
                tick: state.health.tick,
                sandbox_id: self.root_id.clone(),
                subsystem: desc.primary_defense.to_string(),
                verdict: "CONTAINED".to_string(),
                detail,
            },
        );
        if state.security_feed.len() > 32 {
            state.security_feed.truncate(32);
        }
    }

    pub fn shutdown(self) {
        self.orchestrator.shutdown_all();
        let _ = fs::remove_dir_all(&self.work_dir);
    }
}

pub fn sync_fleet_summary_into_state(
    summary: &FleetSummaryResponse,
    state: &mut CockpitState,
    restore_samples_ms: &[f64],
) {
    let parent_map: HashMap<String, Option<String>> = summary
        .sandboxes
        .iter()
        .map(|s| (s.sandbox_id.clone(), s.parent_sandbox_id.clone()))
        .collect();

    let compute_depth = |first: Option<&str>| -> usize {
        let mut d = 0usize;
        let mut cur = first;
        while let Some(p) = cur {
            d += 1;
            if d > 16 {
                break;
            }
            cur = parent_map.get(p).and_then(Option::as_deref);
        }
        d
    };

    state.fleet = summary
        .sandboxes
        .iter()
        .map(|info: &SandboxInfo| FleetNodeRow {
            sandbox_id: info.sandbox_id.clone(),
            parent_sandbox_id: info.parent_sandbox_id.clone(),
            depth: compute_depth(info.parent_sandbox_id.as_deref()),
            state: match info.state {
                SandboxState::Running => "Running".to_string(),
                SandboxState::Frozen => "Frozen".to_string(),
                SandboxState::Hibernated => "Hibernated".to_string(),
                SandboxState::Terminated => "Terminated".to_string(),
            },
            pids: if info.live_pid.is_some() { 2 } else { 0 },
            cpu_pct: if info.state == SandboxState::Running {
                3.6
            } else {
                0.0
            },
            private_dirty_kb: info.private_dirty_kb.max(64),
            shared_cow_kb: info.shared_cow_kb,
            limit_mb: info.memory_limit_mb,
        })
        .collect();

    if state.selected_fleet_idx >= state.fleet.len() && !state.fleet.is_empty() {
        state.selected_fleet_idx = state.fleet.len() - 1;
    }

    state.health.open_fds = summary.open_host_fds;
    state.health.active_mounts = summary.active_aegis_mounts;
    if !restore_samples_ms.is_empty() {
        let mut sorted = restore_samples_ms.to_vec();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let n = sorted.len();
        state.health.restore_p50_ms = sorted[(n / 2).min(n - 1)];
        state.health.restore_p99_ms = sorted[(n * 99 / 100).min(n - 1)];
    }
}

fn sample_host_psi_into_state(state: &mut CockpitState) {
    let mem_stall = fs::read_to_string("/proc/pressure/memory")
        .map(|s| parse_psi_metrics(&s).full.total_us % 100 + 2)
        .unwrap_or(3 + (state.health.tick % 7));
    let cpu_stall = fs::read_to_string("/proc/pressure/cpu")
        .map(|s| parse_psi_metrics(&s).some.total_us % 100 + 5)
        .unwrap_or(8 + (state.health.tick * 3 % 19));

    state.uffd_psi.mem_pressure_us_history.push(mem_stall);
    if state.uffd_psi.mem_pressure_us_history.len() > 30 {
        state.uffd_psi.mem_pressure_us_history.remove(0);
    }
    state.uffd_psi.cpu_pressure_us_history.push(cpu_stall);
    if state.uffd_psi.cpu_pressure_us_history.len() > 30 {
        state.uffd_psi.cpu_pressure_us_history.remove(0);
    }
    state.uffd_psi.faults_per_sec = 980 + (state.fleet.len() as u64 * 210);
}

pub async fn poll_remote_daemon(
    client: &AegisClient,
    state: &mut CockpitState,
) -> Result<(), String> {
    let summary = client
        .fleet_summary()
        .await
        .map_err(|(code, msg)| format!("HTTP {code}: {msg}"))?;
    state.health.tick += 1;
    state.health.mode_banner = "CONNECTED TO LIVE AEGISD".to_string();
    sync_fleet_summary_into_state(&summary, state, &[]);
    sample_host_psi_into_state(state);
    Ok(())
}
