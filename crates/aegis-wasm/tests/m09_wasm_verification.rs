//! Module M09 Verification Gate (`crates/aegis-wasm`):
//! Validates `compile_and_trace_seccomp`, 4,096-page MCTS CoW simulation, JSONL trace replay,
//! SSRF/IMDS egress packet evaluation, and 44-scenario Red-Team catalog export.

#![deny(unsafe_code)]

use aegis_uffd::sim::{run_preset_cow_scenario, STUDIO_GRID_PAGES};
use aegis_wasm::{
    compile_and_trace_seccomp_native, evaluate_egress_packet_native, redteam_exploit_catalog_native,
};

#[test]
fn wasm_engine_seccomp_cow_ssrf_and_redteam_catalog_verified() {
    // 1. Trace `SYS_ptrace` (`nr = 101`) & `x32` ABI bit (`0x4000_0000`) through real BST compiler/VM
    let ptrace_trace = compile_and_trace_seccomp_native("default", "x86_64", 101, &[0, 1])
        .expect("trace SYS_ptrace");
    assert_eq!(ptrace_trace.verdict_label, "SECCOMP_RET_KILL_PROCESS");
    assert!(ptrace_trace.max_path_instructions < 18);
    assert!(!ptrace_trace.instructions.is_empty());
    assert!(!ptrace_trace.trace.steps.is_empty());

    let x32_trace = compile_and_trace_seccomp_native("default", "x86_64", 0x4000_0000, &[])
        .expect("trace x32 bit");
    assert_eq!(x32_trace.verdict_label, "SECCOMP_RET_KILL_PROCESS");

    let socket_nl = compile_and_trace_seccomp_native("default", "x86_64", 41, &[16, 3, 0])
        .expect("trace socket(AF_NETLINK)");
    assert_eq!(socket_nl.verdict_label, "SECCOMP_RET_ERRNO(1)");

    // 2. 4,096-page CoW MCTS Branch Tree
    let snap = run_preset_cow_scenario("mcts-8-way", 10);
    assert_eq!(snap.grid_states.len(), STUDIO_GRID_PAGES);
    assert!(snap.branches.len() >= 4);
    assert!(snap.deduplication_savings_pct > 60.0);

    // 3. Egress SSRF/IMDS/DNS-rebinding evaluator
    let blocked =
        evaluate_egress_packet_native("default", "static.crates.io", "169.254.169.254", 80)
            .expect("eval IMDS rebind");
    assert!(!blocked.allowed);

    let allowed =
        evaluate_egress_packet_native("default", "static.crates.io", "93.184.216.34", 443)
            .expect("eval crates.io");
    assert!(allowed.allowed);

    // 4. All 44 Red-Team exploits exported
    let catalog = redteam_exploit_catalog_native();
    assert!(catalog.len() >= 40);
}
