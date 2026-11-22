//! Guest worker executed inside each of the 50 concurrent herd sandboxes for
//! `/proc/<pid>/smaps_rollup` `Pss` deduplication auditing & noisy-neighbor load generation.

use std::env;
use std::hint::black_box;
use std::io::Write;
use std::ptr;
use std::thread;
use std::time::Duration;

extern "C" {
    fn mmap(
        addr: *mut core::ffi::c_void,
        len: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut core::ffi::c_void;
    fn read(fd: i32, buf: *mut core::ffi::c_void, count: usize) -> isize;
    fn fork() -> i32;
}

fn main() {
    let mode = env::args().nth(1).unwrap_or_default();
    match mode.as_str() {
        "cow_herd_64m" => {
            // FD 6 is the inherited sealed `memfd` backing the 64 MiB `.asnap` workspace!
            // Map `MAP_PRIVATE` (0x02) `PROT_READ | PROT_WRITE` (0x03), read EVERY 4 KiB page
            // to fault all 16,384 shared CoW pages into our PTEs, dirty 2 private pages, signal
            // ready on stdout, and block on stdin until host completes `/proc/<pid>/smaps_rollup` audit!
            let len = 64 * 1024 * 1024usize;
            // SAFETY: Mapping 64 MiB `MAP_PRIVATE` over inherited immutable `memfd` descriptor 6.
            let p = unsafe { mmap(ptr::null_mut(), len, 3, 2, 6, 0) };
            assert!((p as isize) != -1, "mmap 64m failed");
            // SAFETY: Valid 64 MiB private CoW mapping.
            let slice = unsafe { std::slice::from_raw_parts_mut(p.cast::<u8>(), len) };

            let mut checksum: u64 = 0;
            for off in (0..len).step_by(4096) {
                checksum = checksum.wrapping_add(u64::from(slice[off]));
            }
            // Mutate 2 private 4 KiB pages (`8 KiB` Private_Dirty) per clone!
            slice[4096] ^= 0x5A;
            slice[8192] ^= 0xA5;
            black_box(checksum);

            println!("HERD_READY:{checksum}");
            let _ = std::io::stdout().flush();

            // Block quietly on inherited hold-pipe FD 7 until host finishes `/proc/<pid>/smaps_rollup`.
            let mut dummy = [0u8; 4];
            // SAFETY: Valid 4-byte stack buffer reading EOF/close on inherited hold pipe FD 7.
            let _ = unsafe { read(7, dummy.as_mut_ptr().cast(), dummy.len()) };
        }
        "noisy_fork" => loop {
            // SAFETY: Contained fork storm inside noisy neighbor tenant sandbox.
            unsafe {
                if fork() < 0 {
                    thread::sleep(Duration::from_millis(1));
                }
            }
        },
        "noisy_oom" => {
            let mut v = Vec::new();
            for i in 0..96usize {
                let mut b = vec![0u8; 1024 * 1024];
                for p in (0..b.len()).step_by(4096) {
                    b[p] = (i & 0xff) as u8;
                }
                v.push(b);
            }
            black_box(&v);
        }
        "noisy_cpu" => {
            let mut x = 1u64;
            loop {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                black_box(x);
            }
        }
        _ => {}
    }
}
