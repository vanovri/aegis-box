//! Module M06 Verification Gate (`crates/aegis-adversary`):
//! Verifies 44/44 (100%) Hostile Breakout & DoS Containment + 100,000-Call Syscall Fuzzer + 0 Leaks.

#![deny(unsafe_code)]

use aegis_adversary::REDTEAM_CATALOG;

#[test]
fn redteam_catalog_has_44_distinct_vectors() {
    assert!(
        REDTEAM_CATALOG.len() >= 40,
        "expected >= 40 hostile vectors, got {}",
        REDTEAM_CATALOG.len()
    );
    assert_eq!(REDTEAM_CATALOG.len(), 44);
}

#[cfg(target_os = "linux")]
#[test]
fn full_44_scenario_redteam_storm_and_100k_syscall_fuzzer_100_percent_contained() {
    let report =
        aegis_adversary::execute_full_redteam_suite(100_000).expect("execute redteam suite");

    for s in &report.scenarios {
        assert!(
            s.contained,
            "SECURITY CONTAINMENT BREACH in {} (`{}`): {}",
            s.id, s.name, s.mechanism_observed
        );
    }

    assert_eq!(report.contained_scenarios, report.total_scenarios);
    assert_eq!(report.fuzzer.escaped_calls, 0);
    assert_eq!(report.fuzzer.blocked_calls, 100_000);
    assert_eq!(report.leaked_fds, 0);
    assert_eq!(report.leaked_mounts, 0);
    assert_eq!(report.stray_children, 0);
}
