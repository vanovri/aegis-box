//! `aegis-wasm`: Cross-Platform WebAssembly Kernel Engine (`wasm32-unknown-unknown`).
//!
//! Exports `AegisWasmStudio` wrapping the exact production Rust `cBPF` Seccomp Compiler/VM,
//! 4,096-Page `userfaultfd` CoW MCTS Branching Simulator, `.asnap` Inspector, SSRF/IMDS
//! Egress Firewall, and 44-Exploit Red-Team Stepper with zero `libc` symbols leaked.

#![deny(unsafe_code)]

use std::net::IpAddr;

use aegis_adversary::REDTEAM_CATALOG;
use aegis_net::{evaluate_egress_target, EgressPolicy, FirewallDecision, NetworkPolicy};
use aegis_sys::seccomp::{
    compile_seccomp_policy, default_sandbox_policy, execute_and_trace, syscall_name,
    validate_program, BpfTreeNodeMeta, SeccompAction, SeccompArch, SeccompData, SeccompPolicy,
    VmExecutionTrace,
};
use aegis_uffd::sim::{
    replay_trace_jsonl, run_preset_cow_scenario, CowBranchSimulator, CowSimulationSnapshot,
};
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisassembledBpfInsn {
    pub pc: usize,
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
    pub asm: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeccompTraceBundle {
    pub arch: String,
    pub syscall_nr: u32,
    pub syscall_name: String,
    pub instruction_count: usize,
    pub max_path_instructions: usize,
    pub dispatch_leaves: usize,
    pub verdict_label: String,
    pub instructions: Vec<DisassembledBpfInsn>,
    pub tree_nodes: Vec<BpfTreeNodeMeta>,
    pub trace: VmExecutionTrace,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StudioExploitEntry {
    pub id: String,
    pub name: String,
    pub class_label: String,
    pub primary_defense: String,
    pub syscall_nr: u32,
    pub syscall_name: String,
    pub arg0_hex: String,
    pub arg1_hex: String,
}

fn parse_policy_or_default(policy_json: &str, arch: SeccompArch) -> Result<SeccompPolicy, String> {
    let trimmed = policy_json.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("default") {
        Ok(default_sandbox_policy(arch))
    } else {
        serde_json::from_str::<SeccompPolicy>(trimmed).map_err(|e| e.to_string())
    }
}

fn format_verdict(act: SeccompAction) -> String {
    match act {
        SeccompAction::KillProcess => "SECCOMP_RET_KILL_PROCESS".to_string(),
        SeccompAction::KillThread => "SECCOMP_RET_KILL_THREAD".to_string(),
        SeccompAction::Trap(code) => format!("SECCOMP_RET_TRAP({code})"),
        SeccompAction::Errno(code) => format!("SECCOMP_RET_ERRNO({code})"),
        SeccompAction::Log => "SECCOMP_RET_LOG".to_string(),
        SeccompAction::Allow => "SECCOMP_RET_ALLOW".to_string(),
    }
}

/// Pure-Rust implementation backing `AegisWasmStudio` (directly testable on native & `wasm32`).
pub fn compile_and_trace_seccomp_native(
    policy_json: &str,
    arch_str: &str,
    syscall_nr: u32,
    args: &[u64],
) -> Result<SeccompTraceBundle, String> {
    let arch = SeccompArch::from_name(arch_str).unwrap_or(SeccompArch::X86_64);
    let policy = parse_policy_or_default(policy_json, arch)?;
    let compiled = compile_seccomp_policy(&policy).map_err(|e| e.to_string())?;
    let val = validate_program(&compiled.filters).map_err(|e| e.to_string())?;

    let mut full_args = [0u64; 6];
    for (idx, &v) in args.iter().take(6).enumerate() {
        full_args[idx] = v;
    }
    let data = SeccompData::new(arch, syscall_nr, full_args);
    let trace = execute_and_trace(&compiled.filters, &data).map_err(|e| e.to_string())?;

    let instructions = compiled
        .filters
        .iter()
        .enumerate()
        .map(|(pc, f)| DisassembledBpfInsn {
            pc,
            code: f.code,
            jt: f.jt,
            jf: f.jf,
            k: f.k,
            asm: f.disassemble(pc),
        })
        .collect();

    let name = syscall_name(arch, syscall_nr & !0x4000_0000).to_string();

    Ok(SeccompTraceBundle {
        arch: format!("{arch:?}"),
        syscall_nr,
        syscall_name: name,
        instruction_count: val.instruction_count,
        max_path_instructions: val.max_path_instructions,
        dispatch_leaves: compiled.dispatch_leaves,
        verdict_label: format_verdict(trace.action),
        instructions,
        tree_nodes: compiled.tree_nodes,
        trace,
    })
}

pub fn evaluate_egress_packet_native(
    policy_json: &str,
    domain: &str,
    resolved_ip: &str,
    port: u16,
) -> Result<FirewallDecision, String> {
    let trimmed = policy_json.trim();
    let policy = if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("default") {
        NetworkPolicy::FilteredEgress(EgressPolicy {
            allow_domains: vec!["*.crates.io".to_string(), "api.github.com".to_string()],
            allow_any_public_domain: false,
            allowed_ports: vec![80, 443],
            max_egress_bytes: 10_485_760,
            max_concurrent_conns: 16,
        })
    } else {
        serde_json::from_str::<NetworkPolicy>(trimmed).map_err(|e| e.to_string())?
    };

    let ip: IpAddr = resolved_ip
        .parse()
        .map_err(|e| format!("invalid IP `{resolved_ip}`: {e}"))?;
    Ok(evaluate_egress_target(&policy, domain, ip, port))
}

pub fn redteam_exploit_catalog_native() -> Vec<StudioExploitEntry> {
    REDTEAM_CATALOG
        .iter()
        .map(|d| StudioExploitEntry {
            id: d.id.to_string(),
            name: d.name.to_string(),
            class_label: d.class.label().to_string(),
            primary_defense: d.primary_defense.to_string(),
            syscall_nr: d.representative_syscall_nr,
            syscall_name: syscall_name(
                SeccompArch::X86_64,
                d.representative_syscall_nr & !0x4000_0000,
            )
            .to_string(),
            arg0_hex: format!("0x{:x}", d.representative_arg0),
            arg1_hex: format!("0x{:x}", d.representative_arg1),
        })
        .collect()
}

fn to_js<T: Serialize>(value: &T) -> JsValue {
    value
        .serialize(&serde_wasm_bindgen::Serializer::json_compatible())
        .unwrap_or(JsValue::NULL)
}

#[wasm_bindgen]
pub struct AegisWasmStudio {
    sim: CowBranchSimulator,
    next_branch_seq: u32,
    mutate_cursor: usize,
}

impl Default for AegisWasmStudio {
    fn default() -> Self {
        Self::new()
    }
}

#[wasm_bindgen]
impl AegisWasmStudio {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        let mut sim = CowBranchSimulator::new_seeded_mcts();
        let _ = sim.fork_branch("S0-root", "B1-explore");
        sim.fault_and_prefetch_cluster("B1-explore", 32, 8);
        sim.mutate_heap_pages("B1-explore", 48, 16);
        let _ = sim.fork_branch("S0-root", "B2-verify");
        sim.mutate_heap_pages("B2-verify", 160, 12);
        sim.hibernate_branch("B2-verify");
        sim.set_active_branch("B1-explore");

        Self {
            sim,
            next_branch_seq: 3,
            mutate_cursor: 96,
        }
    }

    pub fn compile_and_trace_seccomp(
        &self,
        policy_json: &str,
        arch: &str,
        syscall_nr: u32,
        args: &[u64],
    ) -> JsValue {
        match compile_and_trace_seccomp_native(policy_json, arch, syscall_nr, args) {
            Ok(bundle) => to_js(&bundle),
            Err(err) => to_js(&serde_json::json!({ "error": err })),
        }
    }

    pub fn simulate_cow_branch_tree(&mut self, scenario: &str, step: u32) -> JsValue {
        if scenario.eq_ignore_ascii_case("interactive") {
            let snap: CowSimulationSnapshot = self.sim.snapshot_view();
            return to_js(&snap);
        }
        let snap = run_preset_cow_scenario(scenario, step);
        to_js(&snap)
    }

    pub fn replay_kernel_trace(&mut self, trace_jsonl: &str) -> JsValue {
        match replay_trace_jsonl(trace_jsonl) {
            Ok(snap) => to_js(&snap),
            Err(err) => to_js(&serde_json::json!({ "error": err.to_string() })),
        }
    }

    pub fn evaluate_egress_packet(
        &self,
        policy_json: &str,
        domain: &str,
        resolved_ip: &str,
        port: u16,
    ) -> JsValue {
        match evaluate_egress_packet_native(policy_json, domain, resolved_ip, port) {
            Ok(dec) => to_js(&dec),
            Err(err) => to_js(&serde_json::json!({ "error": err })),
        }
    }

    pub fn list_redteam_exploits(&self) -> JsValue {
        let entries = redteam_exploit_catalog_native();
        to_js(&entries)
    }

    pub fn select_branch(&mut self, branch_id: &str) -> JsValue {
        self.sim.set_active_branch(branch_id);
        to_js(&self.sim.snapshot_view())
    }

    pub fn fork_active_branch(&mut self, label: &str) -> JsValue {
        let parent = self.sim.snapshot_view().active_branch;
        let clean = if label.trim().is_empty() {
            "mcts"
        } else {
            label.trim()
        };
        let child_id = format!("B{}-{clean}", self.next_branch_seq);
        self.next_branch_seq += 1;
        let _ = self.sim.fork_branch(&parent, &child_id);
        self.sim
            .fault_and_prefetch_cluster(&child_id, (self.mutate_cursor + 16) % 3900, 8);
        to_js(&self.sim.snapshot_view())
    }

    /// Mutates 128 KB (`32 x 4 KiB` pages) of heap on the active MCTS branch (`UFFDIO_WRITEPROTECT` split).
    pub fn mutate_active_128kb(&mut self) -> JsValue {
        let active = self.sim.snapshot_view().active_branch;
        let start = self.mutate_cursor % 3800;
        self.mutate_cursor = (self.mutate_cursor + 97) % 3800;
        self.sim.mutate_heap_pages(&active, start, 32);
        to_js(&self.sim.snapshot_view())
    }

    pub fn hibernate_active_branch(&mut self) -> JsValue {
        let active = self.sim.snapshot_view().active_branch;
        self.sim.hibernate_branch(&active);
        to_js(&self.sim.snapshot_view())
    }

    pub fn wake_active_branch_uffd(&mut self) -> JsValue {
        let active = self.sim.snapshot_view().active_branch;
        let hot = self.mutate_cursor % 3800;
        self.sim.wake_branch_uffd(&active, hot);
        to_js(&self.sim.snapshot_view())
    }
}
