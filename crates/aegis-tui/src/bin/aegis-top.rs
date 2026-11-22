//! `aegis-top`: Interactive 4-Panel `ratatui` Kernel Sandbox Cockpit CLI.
//!
//! Run `cargo run --release -p aegis-tui -- --demo-workload` to spawn live MCTS branching
//! sandboxes + contained Red-Team probes inside the terminal!

#![deny(unsafe_code)]

use std::io;
use std::time::Duration;

use aegis_tui::{render_cockpit, CockpitAction, CockpitState};
use clap::Parser;
use crossterm::event::{self, Event};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::{CrosstermBackend, TestBackend};
use ratatui::Terminal;

#[derive(Debug, Parser)]
#[command(name = "aegis-top", about = "AegisBox Kernel Sandbox & CoW Cockpit")]
struct Args {
    /// Connect to a live `aegisd` HTTP endpoint (e.g. `127.0.0.1:8080`).
    #[arg(long)]
    server: Option<String>,

    /// Bearer token for `aegisd`.
    #[arg(long, default_value = "tok-alpha-secret")]
    token: String,

    /// Spawn an interactive in-process MCTS sandbox & Red-Team demo workload.
    #[arg(long)]
    demo_workload: bool,

    /// Optional maximum tick count (for non-interactive CI / automated verification).
    #[arg(long)]
    max_ticks: Option<u64>,

    /// Render on a headless `120x40` buffer instead of acquiring a host TTY.
    #[arg(long)]
    headless: bool,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let mut state = CockpitState::seeded_demo();

    #[cfg(target_os = "linux")]
    let mut demo_harness = if args.demo_workload {
        let mut h = aegis_tui::live_driver::DemoWorkloadHarness::start()?;
        h.step(&mut state, CockpitAction::None);
        Some(h)
    } else {
        None
    };

    if args.headless || args.max_ticks.is_some() && !io::IsTerminal::is_terminal(&io::stdout()) {
        let backend = TestBackend::new(120, 40);
        let mut terminal = Terminal::new(backend)?;
        let limit = args.max_ticks.unwrap_or(5);
        for _ in 0..limit {
            #[cfg(target_os = "linux")]
            if let Some(h) = demo_harness.as_mut() {
                h.step(&mut state, CockpitAction::None);
            } else {
                state.apply_synthetic_action(CockpitAction::TriggerRedTeamProbe);
            }
            #[cfg(not(target_os = "linux"))]
            {
                state.apply_synthetic_action(CockpitAction::TriggerRedTeamProbe);
            }
            terminal.draw(|f| render_cockpit(f, &state))?;
        }
        #[cfg(target_os = "linux")]
        if let Some(h) = demo_harness.take() {
            h.shutdown();
        }
        return Ok(());
    }

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    #[cfg(target_os = "linux")]
    let rt = if args.server.is_some() {
        Some(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?,
        )
    } else {
        None
    };

    let mut ticks: u64 = 0;
    let loop_res = (|| -> Result<(), Box<dyn std::error::Error>> {
        loop {
            terminal.draw(|f| render_cockpit(f, &state))?;
            ticks += 1;
            if let Some(max_t) = args.max_ticks {
                if ticks >= max_t {
                    break;
                }
            }

            let mut pending_action = CockpitAction::None;
            if event::poll(Duration::from_millis(250))? {
                if let Event::Key(key) = event::read()? {
                    pending_action = state.handle_key(key.code);
                    if pending_action == CockpitAction::Quit {
                        break;
                    }
                }
            }

            #[cfg(target_os = "linux")]
            {
                if let Some(h) = demo_harness.as_mut() {
                    h.step(&mut state, pending_action);
                } else if let (Some(srv), Some(runtime)) = (args.server.as_deref(), rt.as_ref()) {
                    if let Ok(addr) = srv.parse() {
                        let client = aegis_daemon::AegisClient::new(addr, &args.token);
                        let _ = runtime.block_on(aegis_tui::live_driver::poll_remote_daemon(
                            &client, &mut state,
                        ));
                    }
                } else {
                    state.apply_synthetic_action(pending_action);
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (&args.server, &args.token, args.demo_workload);
                state.apply_synthetic_action(pending_action);
            }
        }
        Ok(())
    })();

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    #[cfg(target_os = "linux")]
    if let Some(h) = demo_harness.take() {
        h.shutdown();
    }

    loop_res
}
