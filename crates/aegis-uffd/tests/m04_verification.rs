//! Module M04 Verification Gate (`crates/aegis-uffd`):
//! 64 MiB Stateful Checkpoint, 16-Way Concurrent CoW Branching (< 10ms p50),
//! Incremental Child Diff (< 2 MiB), and CRC32C Bit-Flip Corruption Rejection.

use aegis_uffd::{
    replay_trace_jsonl, run_preset_cow_scenario, CpuTaskContext, SnapshotImage, UffdError,
    VmaBackingKind, VmaDescriptor, PAGE_SIZE,
};

#[test]
fn corrupted_asnap_byte_fails_crc32c_before_execution() {
    let mut page0 = [0u8; PAGE_SIZE];
    for (i, b) in page0.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(31) ^ 0x5A) & 0xFF) as u8;
    }
    let page1 = [0u8; PAGE_SIZE]; // Zero page -> UFFDIO_ZEROPAGE

    let vma = VmaDescriptor {
        start_addr: 0x4000_0000,
        end_addr: 0x4000_2000,
        prot_flags: 3,
        map_flags: 0x22,
        backing: VmaBackingKind::Anonymous,
    };

    let img = SnapshotImage::build(
        None,
        vec![vma],
        CpuTaskContext::default(),
        vec![0x4000_0000],
        &[(0x4000_0000, &page0), (0x4000_1000, &page1)],
        true,
    )
    .expect("build snapshot");

    let raw_asnap = img.to_asnap_bytes().expect("encode .asnap");
    let decoded = SnapshotImage::from_asnap_bytes(&raw_asnap).expect("decode clean .asnap");
    assert_eq!(decoded.verify_all_pages().expect("verify clean"), 2);

    // 1. Flip a single bit inside the compressed page payload at the end of `.asnap`!
    let mut corrupt_payload = raw_asnap.clone();
    let last_idx = corrupt_payload.len() - 3;
    corrupt_payload[last_idx] ^= 0x01;

    let decoded_corrupt =
        SnapshotImage::from_asnap_bytes(&corrupt_payload).expect("header still parses");
    let check_err = decoded_corrupt.verify_all_pages();
    assert!(
        matches!(
            check_err,
            Err(UffdError::PageIntegrityFailure { .. } | UffdError::Lz4Decode { .. })
        ),
        "1-bit payload corruption MUST fail CRC32C/LZ4 verification, got {check_err:?}"
    );

    // 2. Flip a single bit inside the metadata index section (`[72]`)!
    let mut corrupt_meta = raw_asnap;
    corrupt_meta[72] ^= 0x80;
    let meta_err = SnapshotImage::from_asnap_bytes(&corrupt_meta);
    assert!(
        matches!(meta_err, Err(UffdError::CorruptSnapshot(_))),
        "metadata corruption MUST fail index CRC32C check, got {meta_err:?}"
    );
}

#[test]
fn portable_mcts_cow_simulator_and_trace_replayer() {
    let snap = run_preset_cow_scenario("mcts-8-way", 10);
    assert_eq!(snap.grid_states.len(), 4096);
    assert!(snap.branches.len() >= 4);
    assert!(snap.deduplication_savings_pct > 50.0);

    let sample_jsonl = r#"{"seq":1,"timestamp_us":15,"branch_id":"B-alpha","parent_branch_id":"S0-root","kind":"SpeculativePrefetch","page_index":64,"cluster_len":8,"latency_ns":4200}
{"seq":2,"timestamp_us":29,"branch_id":"B-alpha","parent_branch_id":"S0-root","kind":"WriteProtectCowSplit","page_index":66,"cluster_len":4,"latency_ns":1800}"#;
    let replayed = replay_trace_jsonl(sample_jsonl).expect("replay trace jsonl");
    assert_eq!(replayed.active_branch, "B-alpha");
    assert!(replayed.total_prefetch_pages >= 6);
    assert!(replayed.total_wp_splits >= 4);
}

#[cfg(target_os = "linux")]
mod linux_uffd_gate {
    use std::sync::Arc;
    use std::thread;
    use std::time::Instant;

    use aegis_sys::syscall::current_pid;
    use aegis_sys::KernelLeakGuard;
    use aegis_uffd::{
        checkpoint_workspace_region, parse_proc_maps, read_process_memory, RestoredWorkspace,
        SmapsRollup, SnapshotCatalog, SnapshotImage, PAGE_SIZE,
    };

    const WORKSPACE_BYTES: usize = 64 * 1024 * 1024; // 64 MiB = 16,384 pages!
    const SNAP_BASE_VADDR: u64 = 0x5000_0000;

    fn prng_byte_for_page(page_idx: usize, offset_in_page: usize) -> u8 {
        // Every 8th page is intentionally all-zeros to exercise `UFFDIO_ZEROPAGE`!
        if page_idx.is_multiple_of(8) {
            return 0;
        }
        let mut x = ((page_idx as u64) << 16) ^ (offset_in_page as u64) ^ 0x9E37_79B9_7F4A_7C15;
        x ^= x >> 30;
        x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        x ^= x >> 27;
        (x & 0xFF) as u8
    }

    #[test]
    fn stateful_64mb_checkpoint_and_16_branch_cow_isolation() {
        let guard = KernelLeakGuard::new();

        // 1. Build 64 MiB deterministic initialized workspace (`S0`).
        let mut init_mem = vec![0u8; WORKSPACE_BYTES];
        let total_pages = WORKSPACE_BYTES / PAGE_SIZE;
        for p in 0..total_pages {
            if !p.is_multiple_of(8) {
                let base = p * PAGE_SIZE;
                // Stamp deterministic header + sample bytes across each 4 KiB page.
                let tag = (p as u64).wrapping_mul(0x517C_C1B7_2722_0A95);
                init_mem[base..base + 8].copy_from_slice(&tag.to_le_bytes());
                for off in [8usize, 64, 512, 2048, 4088] {
                    init_mem[base + off] = prng_byte_for_page(p, off);
                }
            }
        }

        let s0_img = checkpoint_workspace_region(
            SNAP_BASE_VADDR,
            &init_mem,
            None,
            None,
            None,
            vec![SNAP_BASE_VADDR, SNAP_BASE_VADDR + 4096],
        )
        .expect("checkpoint 64 MiB S0");

        // Round-trip through `.asnap` serialization to verify binary wire fidelity.
        let s0_bytes = s0_img.to_asnap_bytes().expect("serialize S0.asnap");
        let s0_decoded = SnapshotImage::from_asnap_bytes(&s0_bytes).expect("decode S0.asnap");
        let s0_id = s0_decoded.snapshot_id.clone();

        let mut catalog = SnapshotCatalog::new();
        catalog.insert(s0_decoded);
        let shared_catalog = Arc::new(catalog);

        // 2. Spawn 16 independent restored clones (`B0..B15`) concurrently and measure restore-to-first-instruction!
        let mut latencies_us = Vec::with_capacity(16);
        let mut thread_handles = Vec::with_capacity(16);

        for branch_idx in 0..16usize {
            let cat = Arc::clone(&shared_catalog);
            let snap_id = s0_id.clone();
            thread_handles.push(thread::spawn(move || {
                let t0 = Instant::now();
                let mut ws =
                    RestoredWorkspace::restore(format!("B{branch_idx}"), &snap_id, cat, true)
                        .expect("restore branch");

                // First instruction touching restored memory!
                let first_tag = u64::from_le_bytes(ws.as_slice()[4096..4104].try_into().unwrap());
                let first_insn_us = t0.elapsed().as_micros() as u64;
                assert_eq!(first_tag, 1u64.wrapping_mul(0x517C_C1B7_2722_0A95));

                // Mutate branch-specific key slot AND overlapping page #17 with unique branch signature!
                let branch_magic: u64 = 0xB000_0000_0000_0000 | (branch_idx as u64);
                {
                    let mem = ws.as_mut_slice();
                    let p17 = 17 * PAGE_SIZE;
                    mem[p17..p17 + 8].copy_from_slice(&branch_magic.to_le_bytes());

                    let unique_p = (100 + branch_idx * 13) * PAGE_SIZE;
                    mem[unique_p..unique_p + 8].copy_from_slice(&branch_magic.to_le_bytes());
                }

                // Verify intact S0 state across untouched pages & zero pages (`p = 0, 8, 9, 4095, 16383`)!
                {
                    let mem = ws.as_slice();
                    assert!(
                        mem[0..PAGE_SIZE].iter().all(|&b| b == 0),
                        "page 0 must be zero page"
                    );
                    for check_p in [9usize, 511, 4095, 12_345, 16_383] {
                        let base = check_p * PAGE_SIZE;
                        let expected_tag = (check_p as u64).wrapping_mul(0x517C_C1B7_2722_0A95);
                        let got_tag = u64::from_le_bytes(mem[base..base + 8].try_into().unwrap());
                        assert_eq!(got_tag, expected_tag, "S0 corruption at page {check_p}");
                        assert_eq!(mem[base + 2048], prng_byte_for_page(check_p, 2048));
                    }

                    // Verify our own branch mutation persisted and was NOT overwritten by sibling branches!
                    let p17 = 17 * PAGE_SIZE;
                    let got_magic = u64::from_le_bytes(mem[p17..p17 + 8].try_into().unwrap());
                    assert_eq!(got_magic, branch_magic, "CoW cross-branch write bleed!");
                }

                first_insn_us
            }));
        }

        for th in thread_handles {
            latencies_us.push(th.join().expect("branch worker panicked"));
        }
        latencies_us.sort_unstable();
        let p50_ms = (latencies_us[latencies_us.len() / 2] as f64) / 1000.0;
        assert!(
            p50_ms < 10.0,
            "restore-to-first-instruction p50 must be < 10 ms, got {p50_ms:.3} ms (samples_us={latencies_us:?})"
        );

        // 3. Incremental Child Snapshot (`S1`) Proof: mutate exactly 1 MiB (`256` pages) out of 64 MiB
        //    and assert `S1.asnap` stores `< 2 MiB` on disk while preserving all 64 MiB!
        {
            let mut b_inc = RestoredWorkspace::restore(
                "B-incremental",
                &s0_id,
                Arc::clone(&shared_catalog),
                true,
            )
            .expect("restore incremental parent");

            {
                let slice = b_inc.as_mut_slice();
                for p in 200..456usize {
                    // 256 pages = 1.0 MiB mutated
                    let off = p * PAGE_SIZE;
                    for (k, byte) in slice[off..off + PAGE_SIZE].iter_mut().enumerate() {
                        *byte = ((p ^ k ^ 0xCC) & 0xFF) as u8;
                    }
                }
            }

            let s1_img = b_inc
                .checkpoint_incremental()
                .expect("checkpoint incremental S1");
            assert_eq!(s1_img.parent_id.as_deref(), Some(s0_id.as_str()));
            let s1_asnap = s1_img.to_asnap_bytes().expect("encode S1.asnap");
            assert!(
                s1_asnap.len() < 2 * 1024 * 1024,
                "incremental 1 MiB diff snapshot must be < 2 MiB on disk, got {} bytes",
                s1_asnap.len()
            );

            // Export trace JSONL & verify non-empty
            assert!(!b_inc.export_trace_jsonl().is_empty());
            drop(b_inc);

            // Restore grandchild `B-grandchild` from `S1` -> verify both `S1` 1 MiB diff AND `S0` 63 MiB base!
            let mut cat2 = (*shared_catalog).clone();
            let s1_id = cat2.insert(SnapshotImage::from_asnap_bytes(&s1_asnap).unwrap());
            let gc = RestoredWorkspace::restore("B-grandchild", &s1_id, Arc::new(cat2), true)
                .expect("restore grandchild from S1");
            let gc_mem = gc.as_slice();
            assert_eq!(gc_mem[200 * PAGE_SIZE], (200 ^ 0xCC) as u8);
            assert_eq!(
                gc_mem[455 * PAGE_SIZE + 13],
                ((455 ^ 13 ^ 0xCC) & 0xFF) as u8
            );
            let untouched_p = 1025 * PAGE_SIZE;
            assert_eq!(
                u64::from_le_bytes(gc_mem[untouched_p..untouched_p + 8].try_into().unwrap()),
                1025u64.wrapping_mul(0x517C_C1B7_2722_0A95)
            );
        }

        // 4. Verify live `process_vm_readv`, `/proc/self/maps`, and `/proc/self/smaps_rollup`!
        let self_pid = current_pid();
        let maps = parse_proc_maps(self_pid).expect("parse /proc/self/maps");
        assert!(!maps.is_empty());
        let rollup = SmapsRollup::read_for_pid(self_pid).expect("read smaps_rollup");
        assert!(rollup.rss_kb > 0 && rollup.pss_kb > 0);

        let sentinel: [u8; 32] = *b"AEGIS_PROCESS_VM_READV_VERIFIED!";
        let mut remote_copy = [0u8; 32];
        read_process_memory(
            self_pid,
            sentinel.as_ptr() as usize as u64,
            &mut remote_copy,
        )
        .expect("process_vm_readv self");
        assert_eq!(remote_copy, sentinel);

        let leak_rep = guard
            .verify()
            .expect("0 leaked FDs/mounts/zombies after 64 MiB x 16 CoW branches");
        assert!(leak_rep.is_clean());
    }
}
