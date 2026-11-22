use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=src/bomb_stub.rs");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "linux" {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR missing"));
    let out_bin = out_dir.join("aegis-m03-bombs");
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
        .arg("src/bomb_stub.rs")
        .arg("-o")
        .arg(&out_bin)
        .status()
        .expect("failed to compile src/bomb_stub.rs");

    assert!(status.success(), "bomb_stub compilation failed: {status}");
}
