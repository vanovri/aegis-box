//! Module M08 Verification Gate (`crates/aegis-tui`):
//! Headless `ratatui::backend::TestBackend` (`120x40`) snapshot & keypress tests
//! plus live `--demo-workload` MCTS sandbox + Red-Team kernel execution loop under `KernelLeakGuard`.

#![deny(unsafe_code)]

use aegis_tui::{render_cockpit, CockpitAction, CockpitState, FocusPanel};
use crossterm::event::KeyCode;
use ratatui::backend::TestBackend;
use ratatui::Terminal;

fn buffer_to_text(terminal: &Terminal<TestBackend>) -> String {
    let buf = terminal.backend().buffer();
    let area = buf.area;
    let mut out = String::with_capacity((area.width as usize + 1) * area.height as usize);
    for y in 0..area.height {
        for x in 0..area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[test]
fn headless_120x40_four_panel_rendering_and_keypress_navigation() {
    let backend = TestBackend::new(120, 40);
    let mut terminal = Terminal::new(backend).expect("create 120x40 TestBackend");
    let mut state = CockpitState::seeded_demo();

    terminal
        .draw(|f| render_cockpit(f, &state))
        .expect("render initial frame");
    let screen0 = buffer_to_text(&terminal);

    // Verify all 4 required panels & key metrics render cleanly at 120x40:
    assert!(screen0.contains("AEGIS-TOP"));
    assert!(screen0.contains("1. Sandbox Fleet & MCTS Fork Tree"));
    assert!(screen0.contains("2. userfaultfd Demand-Paging & PSI Pressure"));
    assert!(screen0.contains("3. Seccomp-BPF, openat2 & Network SSRF Firewall Feed"));
    assert!(screen0.contains("4. Host Leak Guard & Restore Latency SLA"));
    assert!(screen0.contains("sbx-root-00"));
    assert!(screen0.contains("SYS_ptrace"));
    assert!(screen0.contains("169.254.169.254"));
    assert!(screen0.contains("Open FDs:"));

    // Test interactive keypresses (`Tab`, `j`, `f` fork branch, `h` hibernate, `r` redteam, `q` quit):
    assert_eq!(state.focus, FocusPanel::FleetTree);
    assert_eq!(state.handle_key(KeyCode::Tab), CockpitAction::None);
    assert_eq!(state.focus, FocusPanel::UffdPsi);
    assert_eq!(state.handle_key(KeyCode::Tab), CockpitAction::None);
    assert_eq!(state.focus, FocusPanel::SecurityFeed);
    assert_eq!(state.handle_key(KeyCode::Tab), CockpitAction::None);
    assert_eq!(state.focus, FocusPanel::FleetTree);

    let prev_len = state.fleet.len();
    let act_fork = state.handle_key(KeyCode::Char('f'));
    assert_eq!(act_fork, CockpitAction::ForkSelected);
    state.apply_synthetic_action(act_fork);
    assert_eq!(state.fleet.len(), prev_len + 1);

    let act_hib = state.handle_key(KeyCode::Char('h'));
    assert_eq!(act_hib, CockpitAction::HibernateSelected);
    state.apply_synthetic_action(act_hib);
    assert_eq!(state.fleet[state.selected_fleet_idx].state, "Hibernated");

    let act_rt = state.handle_key(KeyCode::Char('r'));
    assert_eq!(act_rt, CockpitAction::TriggerRedTeamProbe);
    state.apply_synthetic_action(act_rt);

    terminal
        .draw(|f| render_cockpit(f, &state))
        .expect("render updated frame");
    let screen1 = buffer_to_text(&terminal);
    assert!(screen1.contains("sbx-fork-10"));
    assert!(screen1.contains("CVE-2019-5736"));

    assert_eq!(state.handle_key(KeyCode::Char('q')), CockpitAction::Quit);
}

#[cfg(target_os = "linux")]
#[test]
fn live_demo_workload_kernel_sandbox_and_redteam_loop_clean() {
    let guard = aegis_sys::KernelLeakGuard::new();

    let backend = TestBackend::new(120, 40);
    let mut terminal = Terminal::new(backend).expect("120x40 TestBackend");
    let mut state = CockpitState::seeded_demo();

    let mut harness =
        aegis_tui::live_driver::DemoWorkloadHarness::start().expect("start live demo workload");
    harness.step(&mut state, CockpitAction::None);
    harness.step(&mut state, CockpitAction::ForkSelected);
    harness.step(&mut state, CockpitAction::HibernateSelected);
    harness.step(&mut state, CockpitAction::TriggerRedTeamProbe);

    terminal
        .draw(|f| render_cockpit(f, &state))
        .expect("render live demo frame");
    let rendered = buffer_to_text(&terminal);
    assert!(rendered.contains("sbx-demo-1"));
    assert!(state.fleet.len() >= 4, "expected live MCTS tree >= 4 nodes");
    assert!(!state.security_feed.is_empty());

    harness.shutdown();

    let leak_rep = guard
        .verify()
        .expect("zero leaked FDs, mounts, or zombies after live aegis-top demo workload");
    assert!(leak_rep.is_clean());
}
