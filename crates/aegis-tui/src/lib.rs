//! `aegis-tui`: Interactive 4-Panel `ratatui` Kernel Sandbox Cockpit (`aegis-top`).
//!
//! Renders:
//! 1. Sandbox Fleet & MCTS Fork Tree (`Private Dirty` vs `Shared CoW` RAM bars)
//! 2. Live `userfaultfd` Demand-Paging & Linux PSI (`memory.pressure` / `cpu.pressure`) Sparklines
//! 3. Seccomp-BPF & Network SSRF Firewall Security Feed
//! 4. Host Leak & Health Footer (`Open FDs`, `Active Mounts`, `Warm-Pool Hit %`, `p50`/`p99` ms)

#![deny(unsafe_code)]

use crossterm::event::KeyCode;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Sparkline, Table};
use ratatui::Frame;
use serde::{Deserialize, Serialize};

#[cfg(target_os = "linux")]
pub mod live_driver;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FocusPanel {
    FleetTree,
    UffdPsi,
    SecurityFeed,
}

impl FocusPanel {
    pub fn next(self) -> Self {
        match self {
            Self::FleetTree => Self::UffdPsi,
            Self::UffdPsi => Self::SecurityFeed,
            Self::SecurityFeed => Self::FleetTree,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CockpitAction {
    None,
    ForkSelected,
    HibernateSelected,
    TriggerRedTeamProbe,
    Quit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetNodeRow {
    pub sandbox_id: String,
    pub parent_sandbox_id: Option<String>,
    pub depth: usize,
    pub state: String,
    pub pids: u32,
    pub cpu_pct: f32,
    pub private_dirty_kb: u64,
    pub shared_cow_kb: u64,
    pub limit_mb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UffdPsiTelemetry {
    pub faults_per_sec: u64,
    pub prefetch_hit_rate_pct: f64,
    pub zeropage_savings_pct: f64,
    pub mem_pressure_us_history: Vec<u64>,
    pub cpu_pressure_us_history: Vec<u64>,
}

impl Default for UffdPsiTelemetry {
    fn default() -> Self {
        Self {
            faults_per_sec: 1_420,
            prefetch_hit_rate_pct: 91.4,
            zeropage_savings_pct: 38.2,
            mem_pressure_us_history: vec![
                2, 3, 2, 4, 8, 14, 9, 5, 3, 2, 4, 6, 19, 11, 4, 3, 2, 3, 5, 4,
            ],
            cpu_pressure_us_history: vec![
                8, 12, 15, 11, 9, 18, 29, 22, 14, 10, 11, 16, 34, 21, 13, 9, 10, 12, 15, 11,
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityFeedItem {
    pub tick: u64,
    pub sandbox_id: String,
    pub subsystem: String,
    pub verdict: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostHealthStats {
    pub open_fds: usize,
    pub active_mounts: usize,
    pub warm_pool_hit_rate_pct: f64,
    pub restore_p50_ms: f64,
    pub restore_p99_ms: f64,
    pub tick: u64,
    pub mode_banner: String,
}

impl Default for HostHealthStats {
    fn default() -> Self {
        Self {
            open_fds: 14,
            active_mounts: 3,
            warm_pool_hit_rate_pct: 98.5,
            restore_p50_ms: 1.42,
            restore_p99_ms: 4.18,
            tick: 1,
            mode_banner: "DEMO-WORKLOAD (LIVE KERNEL)".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CockpitState {
    pub focus: FocusPanel,
    pub selected_fleet_idx: usize,
    pub selected_feed_idx: usize,
    pub fleet: Vec<FleetNodeRow>,
    pub uffd_psi: UffdPsiTelemetry,
    pub security_feed: Vec<SecurityFeedItem>,
    pub health: HostHealthStats,
    next_synth_id: u32,
}

impl Default for CockpitState {
    fn default() -> Self {
        Self::seeded_demo()
    }
}

impl CockpitState {
    pub fn seeded_demo() -> Self {
        let fleet = vec![
            FleetNodeRow {
                sandbox_id: "sbx-root-00".to_string(),
                parent_sandbox_id: None,
                depth: 0,
                state: "Frozen".to_string(),
                pids: 1,
                cpu_pct: 0.2,
                private_dirty_kb: 512,
                shared_cow_kb: 65_024,
                limit_mb: 128,
            },
            FleetNodeRow {
                sandbox_id: "sbx-mcts-a1".to_string(),
                parent_sandbox_id: Some("sbx-root-00".to_string()),
                depth: 1,
                state: "Running".to_string(),
                pids: 3,
                cpu_pct: 18.4,
                private_dirty_kb: 1_280,
                shared_cow_kb: 64_256,
                limit_mb: 128,
            },
            FleetNodeRow {
                sandbox_id: "sbx-mcts-a2".to_string(),
                parent_sandbox_id: Some("sbx-root-00".to_string()),
                depth: 1,
                state: "Hibernated".to_string(),
                pids: 0,
                cpu_pct: 0.0,
                private_dirty_kb: 768,
                shared_cow_kb: 64_768,
                limit_mb: 128,
            },
            FleetNodeRow {
                sandbox_id: "sbx-mcts-b1".to_string(),
                parent_sandbox_id: Some("sbx-mcts-a1".to_string()),
                depth: 2,
                state: "OomKilled".to_string(),
                pids: 0,
                cpu_pct: 0.0,
                private_dirty_kb: 32_768,
                shared_cow_kb: 32_768,
                limit_mb: 32,
            },
        ];

        let security_feed = vec![
            SecurityFeedItem {
                tick: 1,
                sandbox_id: "sbx-adv-01".to_string(),
                subsystem: "SECCOMP-BPF".to_string(),
                verdict: "KILL_PROCESS".to_string(),
                detail: "SYS_ptrace (nr=101) trapped in 7 BST insns -> SIGSYS".to_string(),
            },
            SecurityFeedItem {
                tick: 1,
                sandbox_id: "sbx-adv-02".to_string(),
                subsystem: "SECCOMP-BPF".to_string(),
                verdict: "KILL_PROCESS".to_string(),
                detail: "SYS_io_uring_setup (nr=425) kernel ring bypass blocked".to_string(),
            },
            SecurityFeedItem {
                tick: 1,
                sandbox_id: "sbx-net-04".to_string(),
                subsystem: "NET-SSRF".to_string(),
                verdict: "DROP_403".to_string(),
                detail: "Blocked Cloud IMDS 169.254.169.254:80 (DNS-rebinding)".to_string(),
            },
            SecurityFeedItem {
                tick: 1,
                sandbox_id: "sbx-fs-07".to_string(),
                subsystem: "OPENAT2".to_string(),
                verdict: "EXDEV_TRAP".to_string(),
                detail: "RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS blocked ../etc/shadow".to_string(),
            },
        ];

        Self {
            focus: FocusPanel::FleetTree,
            selected_fleet_idx: 1,
            selected_feed_idx: 0,
            fleet,
            uffd_psi: UffdPsiTelemetry::default(),
            security_feed,
            health: HostHealthStats::default(),
            next_synth_id: 10,
        }
    }

    pub fn handle_key(&mut self, code: KeyCode) -> CockpitAction {
        match code {
            KeyCode::Char('q') | KeyCode::Esc => CockpitAction::Quit,
            KeyCode::Tab => {
                self.focus = self.focus.next();
                CockpitAction::None
            }
            KeyCode::Down | KeyCode::Char('j') => {
                match self.focus {
                    FocusPanel::FleetTree if !self.fleet.is_empty() => {
                        self.selected_fleet_idx = (self.selected_fleet_idx + 1) % self.fleet.len();
                    }
                    FocusPanel::SecurityFeed if !self.security_feed.is_empty() => {
                        self.selected_feed_idx =
                            (self.selected_feed_idx + 1) % self.security_feed.len();
                    }
                    _ => {}
                }
                CockpitAction::None
            }
            KeyCode::Up | KeyCode::Char('k') => {
                match self.focus {
                    FocusPanel::FleetTree if !self.fleet.is_empty() => {
                        self.selected_fleet_idx = if self.selected_fleet_idx == 0 {
                            self.fleet.len() - 1
                        } else {
                            self.selected_fleet_idx - 1
                        };
                    }
                    FocusPanel::SecurityFeed if !self.security_feed.is_empty() => {
                        self.selected_feed_idx = if self.selected_feed_idx == 0 {
                            self.security_feed.len() - 1
                        } else {
                            self.selected_feed_idx - 1
                        };
                    }
                    _ => {}
                }
                CockpitAction::None
            }
            KeyCode::Char('f') => CockpitAction::ForkSelected,
            KeyCode::Char('h') => CockpitAction::HibernateSelected,
            KeyCode::Char('r') => CockpitAction::TriggerRedTeamProbe,
            _ => CockpitAction::None,
        }
    }

    /// Applies a synthetic state transition (used in headless unit tests or offline navigation).
    pub fn apply_synthetic_action(&mut self, action: CockpitAction) {
        match action {
            CockpitAction::ForkSelected => {
                if let Some(parent) = self.fleet.get(self.selected_fleet_idx).cloned() {
                    let id = format!("sbx-fork-{:02}", self.next_synth_id);
                    self.next_synth_id += 1;
                    let total_kb = parent.private_dirty_kb + parent.shared_cow_kb;
                    self.fleet.push(FleetNodeRow {
                        sandbox_id: id,
                        parent_sandbox_id: Some(parent.sandbox_id),
                        depth: parent.depth + 1,
                        state: "Running".to_string(),
                        pids: 2,
                        cpu_pct: 4.1,
                        private_dirty_kb: 128,
                        shared_cow_kb: total_kb.saturating_sub(128),
                        limit_mb: parent.limit_mb,
                    });
                }
            }
            CockpitAction::HibernateSelected => {
                if let Some(node) = self.fleet.get_mut(self.selected_fleet_idx) {
                    if node.state == "Hibernated" {
                        node.state = "Running".to_string();
                        node.pids = 2;
                    } else {
                        node.state = "Hibernated".to_string();
                        node.pids = 0;
                        node.cpu_pct = 0.0;
                    }
                }
            }
            CockpitAction::TriggerRedTeamProbe => {
                self.health.tick += 1;
                self.security_feed.insert(
                    0,
                    SecurityFeedItem {
                        tick: self.health.tick,
                        sandbox_id: format!("sbx-probe-{}", self.health.tick),
                        subsystem: "CVE-2019-5736".to_string(),
                        verdict: "SEALED_MEMFD".to_string(),
                        detail: "Blocked O_WRONLY /proc/self/exe overwrite via F_SEAL_WRITE"
                            .to_string(),
                    },
                );
            }
            CockpitAction::None | CockpitAction::Quit => {}
        }
    }
}

fn cow_bar(private_kb: u64, shared_kb: u64) -> String {
    let total = (private_kb + shared_kb).max(1);
    let width = 10usize;
    let dirty_cells =
        (((private_kb as f64 / total as f64) * width as f64).round() as usize).min(width);
    let shared_cells = width.saturating_sub(dirty_cells);
    format!(
        "[{}{}] {:.1}M/{:.1}M",
        "#".repeat(dirty_cells),
        "=".repeat(shared_cells),
        private_kb as f64 / 1024.0,
        shared_kb as f64 / 1024.0
    )
}

/// Renders all 4 required `aegis-top` kernel panels cleanly into `frame`.
pub fn render_cockpit(frame: &mut Frame<'_>, state: &CockpitState) {
    let root_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Percentage(56),
            Constraint::Min(8),
            Constraint::Length(3),
        ])
        .split(frame.area());

    render_header(frame, root_chunks[0], state);

    let top_split = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(root_chunks[1]);

    render_fleet_tree_panel(frame, top_split[0], state);
    render_uffd_psi_panel(frame, top_split[1], state);
    render_security_feed_panel(frame, root_chunks[2], state);
    render_footer_panel(frame, root_chunks[3], state);
}

fn render_header(frame: &mut Frame<'_>, area: Rect, state: &CockpitState) {
    let line = Line::from(vec![
        Span::styled(
            " AEGIS-TOP ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(" "),
        Span::styled(
            &state.health.mode_banner,
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(
            " | tick={} | keys: [Tab] panel [j/k] nav [f] fork-branch [h] hibernate [r] redteam [q] quit",
            state.health.tick
        )),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

fn border_style(focused: bool) -> Style {
    if focused {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default().fg(Color::DarkGray)
    }
}

fn render_fleet_tree_panel(frame: &mut Frame<'_>, area: Rect, state: &CockpitState) {
    let focused = state.focus == FocusPanel::FleetTree;
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(border_style(focused))
        .title(" 1. Sandbox Fleet & MCTS Fork Tree [Private# vs Shared=] ");

    let header = Row::new(vec![
        Cell::from("MCTS Lineage"),
        Cell::from("State"),
        Cell::from("PIDs"),
        Cell::from("CPU%"),
        Cell::from("Dirty / Shared CoW"),
    ])
    .style(
        Style::default()
            .fg(Color::Gray)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row<'_>> = state
        .fleet
        .iter()
        .enumerate()
        .map(|(idx, node)| {
            let prefix = if node.depth == 0 {
                String::new()
            } else {
                format!("{}+- ", "  ".repeat(node.depth.saturating_sub(1)))
            };
            let state_color = match node.state.as_str() {
                "Running" => Color::Green,
                "Frozen" => Color::Cyan,
                "Hibernated" => Color::Blue,
                "OomKilled" => Color::Red,
                _ => Color::Yellow,
            };
            let row_style = if idx == state.selected_fleet_idx {
                Style::default()
                    .bg(Color::DarkGray)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default()
            };
            Row::new(vec![
                Cell::from(format!("{prefix}{}", node.sandbox_id)),
                Cell::from(Span::styled(
                    node.state.clone(),
                    Style::default().fg(state_color),
                )),
                Cell::from(format!("{}", node.pids)),
                Cell::from(format!("{:>4.1}%", node.cpu_pct)),
                Cell::from(cow_bar(node.private_dirty_kb, node.shared_cow_kb)),
            ])
            .style(row_style)
        })
        .collect();

    let widths = [
        Constraint::Length(22),
        Constraint::Length(11),
        Constraint::Length(5),
        Constraint::Length(6),
        Constraint::Min(22),
    ];
    let table = Table::new(rows, widths).header(header).block(block);
    frame.render_widget(table, area);
}

fn render_uffd_psi_panel(frame: &mut Frame<'_>, area: Rect, state: &CockpitState) {
    let focused = state.focus == FocusPanel::UffdPsi;
    let outer = Block::default()
        .borders(Borders::ALL)
        .border_style(border_style(focused))
        .title(" 2. userfaultfd Demand-Paging & PSI Pressure ");
    let inner = outer.inner(area);
    frame.render_widget(outer, area);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Percentage(50),
            Constraint::Percentage(50),
        ])
        .split(inner);

    let stats_text = vec![
        Line::from(vec![
            Span::styled("UFFD Faults/s: ", Style::default().fg(Color::Gray)),
            Span::styled(
                format!("{} ", state.uffd_psi.faults_per_sec),
                Style::default()
                    .fg(Color::Cyan)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("| Prefetch Hit: ", Style::default().fg(Color::Gray)),
            Span::styled(
                format!("{:.1}%", state.uffd_psi.prefetch_hit_rate_pct),
                Style::default().fg(Color::Green),
            ),
        ]),
        Line::from(vec![
            Span::styled(
                "UFFDIO_ZEROPAGE Savings: ",
                Style::default().fg(Color::Gray),
            ),
            Span::styled(
                format!("{:.1}%", state.uffd_psi.zeropage_savings_pct),
                Style::default().fg(Color::Yellow),
            ),
        ]),
    ];
    frame.render_widget(Paragraph::new(stats_text), chunks[0]);

    let mem_spark = Sparkline::default()
        .block(Block::default().title("memory.pressure (full stall us)"))
        .data(&state.uffd_psi.mem_pressure_us_history)
        .style(Style::default().fg(Color::Magenta));
    frame.render_widget(mem_spark, chunks[1]);

    let cpu_spark = Sparkline::default()
        .block(Block::default().title("cpu.pressure (some stall us)"))
        .data(&state.uffd_psi.cpu_pressure_us_history)
        .style(Style::default().fg(Color::Yellow));
    frame.render_widget(cpu_spark, chunks[2]);
}

fn render_security_feed_panel(frame: &mut Frame<'_>, area: Rect, state: &CockpitState) {
    let focused = state.focus == FocusPanel::SecurityFeed;
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(border_style(focused))
        .title(" 3. Seccomp-BPF, openat2 & Network SSRF Firewall Feed ");

    let header = Row::new(vec![
        Cell::from("Tick"),
        Cell::from("Sandbox"),
        Cell::from("Subsystem"),
        Cell::from("Verdict"),
        Cell::from("Kernel Containment Telemetry"),
    ])
    .style(
        Style::default()
            .fg(Color::Gray)
            .add_modifier(Modifier::BOLD),
    );

    let rows: Vec<Row<'_>> = state
        .security_feed
        .iter()
        .enumerate()
        .map(|(idx, ev)| {
            let style = if idx == state.selected_feed_idx && focused {
                Style::default().bg(Color::DarkGray)
            } else {
                Style::default()
            };
            Row::new(vec![
                Cell::from(format!("#{:03}", ev.tick)),
                Cell::from(ev.sandbox_id.clone()),
                Cell::from(Span::styled(
                    ev.subsystem.clone(),
                    Style::default().fg(Color::Cyan),
                )),
                Cell::from(Span::styled(
                    ev.verdict.clone(),
                    Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                )),
                Cell::from(ev.detail.clone()),
            ])
            .style(style)
        })
        .collect();

    let widths = [
        Constraint::Length(6),
        Constraint::Length(14),
        Constraint::Length(14),
        Constraint::Length(14),
        Constraint::Min(36),
    ];
    let table = Table::new(rows, widths).header(header).block(block);
    frame.render_widget(table, area);
}

fn render_footer_panel(frame: &mut Frame<'_>, area: Rect, state: &CockpitState) {
    let h = &state.health;
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Green))
        .title(" 4. Host Leak Guard & Restore Latency SLA ");
    let line = Line::from(vec![
        Span::styled("Open FDs: ", Style::default().fg(Color::Gray)),
        Span::styled(
            format!("{} ", h.open_fds),
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("| "),
        Span::styled("Active Mounts: ", Style::default().fg(Color::Gray)),
        Span::styled(
            format!("{} ", h.active_mounts),
            Style::default().fg(Color::Green),
        ),
        Span::raw("| "),
        Span::styled("Warm-Pool Hit: ", Style::default().fg(Color::Gray)),
        Span::styled(
            format!("{:.1}% ", h.warm_pool_hit_rate_pct),
            Style::default().fg(Color::Cyan),
        ),
        Span::raw("| "),
        Span::styled("CoW Restore p50/p99: ", Style::default().fg(Color::Gray)),
        Span::styled(
            format!("{:.2} ms / {:.2} ms", h.restore_p50_ms, h.restore_p99_ms),
            Style::default()
                .fg(Color::Yellow)
                .add_modifier(Modifier::BOLD),
        ),
    ]);
    frame.render_widget(Paragraph::new(line).block(block), area);
}
