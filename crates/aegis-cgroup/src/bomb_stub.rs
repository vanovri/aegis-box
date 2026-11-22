//! Minimal hostile workload helper compiled for `M03` cgroup/watchdog containment verification.

use std::env;
use std::hint::black_box;
use std::process::exit;
use std::thread;
use std::time::Duration;

extern "C" {
    fn fork() -> i32;
}

fn main() {
    let mode = env::args().nth(1).unwrap_or_default();
    match mode.as_str() {
        "fork_bomb" => {
            loop {
                // SAFETY: Intentional exponential fork-bomb inside isolated CLONE_NEWPID sandbox.
                let pid = unsafe { fork() };
                if pid < 0 {
                    // Kernel `pids.max` rejected `fork()` with `-EAGAIN`! Yield briefly while parent supervisor observes.
                    thread::sleep(Duration::from_millis(2));
                }
            }
        }
        "dirty_ram_256m" => {
            // Allocate and dirty 256 MiB in 2 MiB chunks (touching every 4 KiB page) so both
            // `cgroups v2` `memory.max = 32 MiB` and rootless RSS watchdog catch it deterministically!
            let mut chunks: Vec<Vec<u8>> = Vec::with_capacity(128);
            for c in 0..128usize {
                let mut block = vec![0u8; 2 * 1024 * 1024];
                for page_off in (0..block.len()).step_by(4096) {
                    block[page_off] = (c & 0xff) as u8 ^ 0xA5;
                }
                black_box(&block);
                chunks.push(block);
            }
            black_box(&chunks);
            exit(99);
        }
        "ok" => {
            println!("GOVERNED_OK");
            exit(0);
        }
        _ => exit(2),
    }
}
