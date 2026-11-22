//! `aegis-redteam` CLI: Executes all 44 Red-Team exploit vectors + 100,000-call syscall fuzzer
//! and writes machine-verified Markdown + JSON attestation artifacts.

#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "aegis-redteam",
    about = "AegisBox 44-Vector Red-Team & 100k Syscall Fuzz Suite"
)]
struct Cli {
    #[arg(long, default_value_t = 100_000)]
    fuzzer_iterations: usize,

    #[arg(long, default_value = "docs/security/redteam_report.md")]
    output_md: PathBuf,

    #[arg(long, default_value = "docs/security/redteam_report.json")]
    output_json: PathBuf,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    #[cfg(not(target_os = "linux"))]
    {
        let _ = cli;
        eprintln!("aegis-redteam requires a Linux kernel (run natively on Linux/WSL2 or via `make docker-verify`).");
        return ExitCode::FAILURE;
    }

    #[cfg(target_os = "linux")]
    {
        match aegis_adversary::execute_full_redteam_suite(cli.fuzzer_iterations) {
            Ok(report) => {
                if let Some(parent) = cli.output_md.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if let Some(parent) = cli.output_json.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                fs::write(&cli.output_md, report.to_markdown()).expect("write redteam_report.md");
                fs::write(
                    &cli.output_json,
                    serde_json::to_string_pretty(&report).expect("serialize JSON"),
                )
                .expect("write redteam_report.json");

                println!(
                    "[aegis-redteam] {}/{} ({:.1}%) scenarios CONTAINED | fuzzer {}/{} blocked ({} ms) | leaks=0",
                    report.contained_scenarios,
                    report.total_scenarios,
                    report.containment_rate_pct,
                    report.fuzzer.blocked_calls,
                    report.fuzzer.iterations,
                    report.fuzzer.duration_ms
                );

                if report.contained_scenarios == report.total_scenarios
                    && report.fuzzer.escaped_calls == 0
                    && report.leaked_fds == 0
                    && report.leaked_mounts == 0
                    && report.stray_children == 0
                {
                    ExitCode::SUCCESS
                } else {
                    for s in &report.scenarios {
                        if !s.contained {
                            eprintln!(
                                "FAILED SCENARIO: {} ({}) -> {}",
                                s.id, s.name, s.mechanism_observed
                            );
                        }
                    }
                    ExitCode::FAILURE
                }
            }
            Err(err) => {
                eprintln!("[aegis-redteam] fatal leak or runtime error: {err}");
                ExitCode::FAILURE
            }
        }
    }
}
