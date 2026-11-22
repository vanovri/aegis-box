//! `aegisd`: Production Multi-Tenant Micro-Sandbox Control Plane Daemon.

#![deny(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "aegisd",
    about = "AegisBox Multi-Tenant Micro-Sandbox Control Plane Daemon"
)]
struct Cli {
    #[arg(long, default_value = "127.0.0.1:9080")]
    bind: SocketAddr,

    #[arg(long, default_value = "/tmp/aegisd-state")]
    work_dir: PathBuf,

    #[arg(long, default_value = "aegis-dev-key")]
    admin_api_key: String,
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    let _ = Cli::parse();
    eprintln!("aegisd requires a Linux kernel.");
    ExitCode::FAILURE
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> ExitCode {
    use std::sync::Arc;
    use std::time::Duration;

    use aegis_daemon::{
        build_router, AegisOrchestrator, AppState, TenantAuthRegistry, TenantQuota,
    };

    let cli = Cli::parse();
    let orch = match AegisOrchestrator::new(&cli.work_dir) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("failed to initialize AegisOrchestrator: {e}");
            return ExitCode::FAILURE;
        }
    };

    let auth = Arc::new(TenantAuthRegistry::new(vec![(
        cli.admin_api_key,
        TenantQuota {
            tenant_id: "admin".to_string(),
            max_active_sandboxes: 128,
            max_total_memory_mb: 8192,
            rate_limit_rps: 2000,
        },
    )]));

    // Background idle-TTL auto-hibernation sweeper task.
    let sweep_orch = Arc::clone(&orch);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            let _ = sweep_orch.sweep_idle_hibernation();
        }
    });

    let app = build_router(AppState {
        orchestrator: Arc::clone(&orch),
        auth,
    });

    let listener = match tokio::net::TcpListener::bind(cli.bind).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("failed to bind {}: {e}", cli.bind);
            return ExitCode::FAILURE;
        }
    };
    println!("[aegisd] listening on http://{}", cli.bind);

    let _ = axum::serve(listener, app).await;
    orch.shutdown_all();
    ExitCode::SUCCESS
}
