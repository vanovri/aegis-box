//! Resource limit types, PSI (`memory.pressure` / `cpu.pressure`) parsers, and `TerminationReason`.

use std::time::Duration;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IoDeviceLimit {
    pub major: u32,
    pub minor: u32,
    pub rbps: Option<u64>,
    pub wbps: Option<u64>,
    pub riops: Option<u64>,
    pub wiops: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxLimits {
    pub memory_max_bytes: Option<u64>,
    pub pids_max: Option<u64>,
    /// CPU quota in microseconds per `100_000` µs (100 ms) period (`100_000` = 1.0 core).
    pub cpu_quota_us_per_100ms: Option<u64>,
    pub cpu_weight: Option<u32>,
    pub max_file_size_bytes: Option<u64>,
    pub max_open_files: Option<u64>,
    pub io_limits: Vec<IoDeviceLimit>,
    pub psi_full_stall_us_limit: Option<u64>,
    pub wall_timeout: Option<Duration>,
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self {
            memory_max_bytes: Some(128 * 1024 * 1024),
            pids_max: Some(64),
            cpu_quota_us_per_100ms: Some(100_000),
            cpu_weight: Some(100),
            max_file_size_bytes: Some(64 * 1024 * 1024),
            max_open_files: Some(256),
            io_limits: Vec::new(),
            psi_full_stall_us_limit: None,
            wall_timeout: Some(Duration::from_secs(10)),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct PsiWindow {
    pub avg10: f64,
    pub avg60: f64,
    pub avg300: f64,
    pub total_us: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct PsiMetrics {
    pub some: PsiWindow,
    pub full: PsiWindow,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryEvents {
    pub low: u64,
    pub high: u64,
    pub max: u64,
    pub oom: u64,
    pub oom_kill: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PidsEvents {
    pub max: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemoryStat {
    pub anon_bytes: u64,
    pub file_bytes: u64,
    pub kernel_stack_bytes: u64,
    pub pgfault: u64,
    pub pgmajfault: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SandboxResourceTelemetry {
    pub backend: String,
    pub peak_rss_bytes: u64,
    pub peak_pids: u64,
    pub memory_events: MemoryEvents,
    pub pids_events: PidsEvents,
    pub memory_stat: MemoryStat,
    pub memory_pressure: PsiMetrics,
    pub cpu_pressure: PsiMetrics,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TerminationReason {
    NormalExit(i32),
    OomKilled {
        oom_kill_count: u64,
        peak_rss_bytes: u64,
    },
    ForkBombContained {
        pids_max_rejections: u64,
        peak_pids: u64,
    },
    PsiThrashAborted {
        full_stall_us: u64,
    },
    WallTimeout {
        elapsed_ms: u64,
    },
    SeccompViolation,
    Signaled(i32),
}

/// Parses Linux PSI (`memory.pressure` or `cpu.pressure`) format:
/// `some avg10=0.00 avg60=0.00 avg300=0.00 total=1234`
/// `full avg10=0.00 avg60=0.00 avg300=0.00 total=567`
pub fn parse_psi_metrics(raw: &str) -> PsiMetrics {
    let mut out = PsiMetrics::default();
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(kind) = parts.next() else {
            continue;
        };
        let mut win = PsiWindow::default();
        for kv in parts {
            if let Some((k, v)) = kv.split_once('=') {
                match k {
                    "avg10" => win.avg10 = v.parse().unwrap_or(0.0),
                    "avg60" => win.avg60 = v.parse().unwrap_or(0.0),
                    "avg300" => win.avg300 = v.parse().unwrap_or(0.0),
                    "total" => win.total_us = v.parse().unwrap_or(0),
                    _ => {}
                }
            }
        }
        match kind {
            "some" => out.some = win,
            "full" => out.full = win,
            _ => {}
        }
    }
    out
}

pub fn parse_memory_events(raw: &str) -> MemoryEvents {
    let mut ev = MemoryEvents::default();
    for line in raw.lines() {
        let mut it = line.split_whitespace();
        if let (Some(k), Some(v)) = (it.next(), it.next()) {
            let n = v.parse::<u64>().unwrap_or(0);
            match k {
                "low" => ev.low = n,
                "high" => ev.high = n,
                "max" => ev.max = n,
                "oom" => ev.oom = n,
                "oom_kill" => ev.oom_kill = n,
                _ => {}
            }
        }
    }
    ev
}

pub fn parse_pids_events(raw: &str) -> PidsEvents {
    let mut ev = PidsEvents::default();
    for line in raw.lines() {
        let mut it = line.split_whitespace();
        if let (Some("max"), Some(v)) = (it.next(), it.next()) {
            ev.max = v.parse::<u64>().unwrap_or(0);
        }
    }
    ev
}

pub fn parse_memory_stat(raw: &str) -> MemoryStat {
    let mut st = MemoryStat::default();
    for line in raw.lines() {
        let mut it = line.split_whitespace();
        if let (Some(k), Some(v)) = (it.next(), it.next()) {
            let n = v.parse::<u64>().unwrap_or(0);
            match k {
                "anon" => st.anon_bytes = n,
                "file" => st.file_bytes = n,
                "kernel_stack" => st.kernel_stack_bytes = n,
                "pgfault" => st.pgfault = n,
                "pgmajfault" => st.pgmajfault = n,
                _ => {}
            }
        }
    }
    st
}
