use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=src/bin/aegis-guest-agent.rs");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "linux" {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
    let out_bin = out_dir.join("aegis-guest-agent-embedded");
    let rustc = env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    let target = env::var("TARGET").expect("TARGET missing");

    let status = Command::new(&rustc)
        .arg("--edition=2021")
        .arg("--target")
        .arg(&target)
        .arg("-C")
        .arg("opt-level=z")
        .arg("-C")
        .arg("panic=abort")
        .arg("-C")
        .arg("strip=symbols")
        .arg("src/bin/aegis-guest-agent.rs")
        .arg("-o")
        .arg(&out_bin)
        .status()
        .expect("failed to compile embedded aegis-guest-agent");

    assert!(
        status.success(),
        "compiling embedded aegis-guest-agent failed: {status}"
    );
}
