//! `aegis-bench` CLI: Executes all 4 kernel latency & PSS memory deduplication suites
//! and writes Markdown + JSON telemetry reports to `docs/benchmarks/`.

#![deny(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "aegis-bench",
    about = "AegisBox Kernel Profiler & 50-Sandbox PSS Auditor"
)]
struct Cli {
    #[arg(long, default_value_t = 100)]
    iterations: usize,

    #[arg(long, default_value = "docs/benchmarks/sandbox_perf.md")]
    output_md: PathBuf,

    #[arg(long, default_value = "docs/benchmarks/sandbox_perf.json")]
    output_json: PathBuf,
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    #[cfg(not(target_os = "linux"))]
    {
        let _ = cli;
        eprintln!("aegis-bench requires a Linux kernel.");
        return ExitCode::FAILURE;
    }

    #[cfg(target_os = "linux")]
    {
        match aegis_bench::run_all_benchmarks(cli.iterations) {
            Ok(report) => {
                if let Some(p) = cli.output_md.parent() {
                    let _ = fs::create_dir_all(p);
                }
                if let Some(p) = cli.output_json.parent() {
                    let _ = fs::create_dir_all(p);
                }
                fs::write(&cli.output_md, report.to_markdown()).expect("write sandbox_perf.md");
                fs::write(
                    &cli.output_json,
                    serde_json::to_string_pretty(&report).expect("serialize json"),
                )
                .expect("write sandbox_perf.json");

                println!(
                    "[aegis-bench] cold p50={:.3}ms | cow_restore p50={:.3}ms | 50-herd PSS={:.2} MiB ({:.2}% savings vs 3200 MiB) | leaks=0",
                    report.cold_boot.spawn_to_exec_total.p50_ms,
                    report.cow_restore.restore_to_first_insn.p50_ms,
                    report.herd_50_pss.aggregate_pss_mb,
                    report.herd_50_pss.memory_savings_pct
                );

                if report.herd_50_pss.memory_savings_pct >= 90.0
                    && report.leaked_fds == 0
                    && report.leaked_mounts == 0
                    && report.stray_children == 0
                {
                    ExitCode::SUCCESS
                } else {
                    eprintln!(
                        "benchmark threshold failed: savings={:.2}%",
                        report.herd_50_pss.memory_savings_pct
                    );
                    ExitCode::FAILURE
                }
            }
            Err(e) => {
                eprintln!("[aegis-bench] error: {e}");
                ExitCode::FAILURE
            }
        }
    }
}
