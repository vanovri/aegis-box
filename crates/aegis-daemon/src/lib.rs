//! `aegis-daemon`: Async Multi-Tenant Control Plane, Pre-Warmed Snapshot Pool,
//! In-Sandbox Stateful REPL Guest Agent, MCTS `ForkSandbox` Tree, and Idle Hibernation.

#![deny(unsafe_code)]

pub mod auth;
pub mod protocol;

#[cfg(target_os = "linux")]
pub mod client;
#[cfg(target_os = "linux")]
pub mod orchestrator;
#[cfg(target_os = "linux")]
pub mod server;

pub use auth::{AuthError, TenantAuthRegistry, TenantQuota};
pub use protocol::{
    CreateSandboxRequest, ExecRequest, ExecStreamEvent, FleetSummaryResponse, ForkSandboxRequest,
    HibernateResponse, PtyClientMessage, PtyServerMessage, SandboxInfo, SandboxState,
    SnapshotResponse,
};

#[cfg(target_os = "linux")]
pub use client::{AegisClient, HttpRawResponse};
#[cfg(target_os = "linux")]
pub use orchestrator::{AegisOrchestrator, DaemonError, DaemonResult};
#[cfg(target_os = "linux")]
pub use server::{build_router, AppState};
