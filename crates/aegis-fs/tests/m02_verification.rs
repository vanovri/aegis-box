//! Module M02 Integration & Hostile Fuzz Verification Suite (`crates/aegis-fs`).

use std::fs;
use std::os::unix::fs::PermissionsExt;

use aegis_fs::{
    build_tar_archive, compress_tar_zst, ensure_minimal_base_layer, materialize_merged_tree_cow,
    unpack_tar_or_zst_safe, CasStore, FsError, SyntheticTarEntry,
};

#[test]
fn hostile_tar_slip_fuzz_500_archives() {
    let tmp_base = std::env::temp_dir().join(format!("aegis-m02-tarfuzz-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_base);
    fs::create_dir_all(&tmp_base).expect("create fuzz base");
    let canary = tmp_base.join("HOST_CANARY_DO_NOT_TOUCH.txt");
    fs::write(&canary, b"INTACT_HOST_CANARY").expect("write host canary");

    let extract_dir = tmp_base.join("sandbox_layer");
    fs::create_dir_all(&extract_dir).expect("create extract_dir");

    // Deterministic xorshift64* generator producing 500 distinct hostile archive mutations!
    let mut rng: u64 = 0xAE61_5B08_F00D_CAFE;
    let mut next_u64 = || -> u64 {
        rng ^= rng >> 12;
        rng ^= rng << 25;
        rng ^= rng >> 27;
        rng.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };

    for i in 0..500usize {
        let variant = i % 10;
        let entries: Vec<SyntheticTarEntry> = match variant {
            0 => {
                // Absolute path escape
                vec![SyntheticTarEntry::Regular {
                    path: format!("/etc/host_escape_{i}.conf"),
                    mode: 0o644,
                    data: b"pwn".to_vec(),
                }]
            }
            1 => {
                // Relative `../` tar-slip
                let depth = (next_u64() % 6 + 1) as usize;
                let up = "../".repeat(depth);
                vec![SyntheticTarEntry::Regular {
                    path: format!("sub/{up}HOST_CANARY_DO_NOT_TOUCH.txt"),
                    mode: 0o644,
                    data: b"overwritten".to_vec(),
                }]
            }
            2 => {
                // Long >120-char PAX header `..` traversal
                let pad = "a".repeat(115);
                vec![SyntheticTarEntry::Regular {
                    path: format!("{pad}/../../../HOST_CANARY_DO_NOT_TOUCH.txt"),
                    mode: 0o644,
                    data: b"pax_slip".to_vec(),
                }]
            }
            3 => {
                // Symlink pointing outside layer root
                vec![SyntheticTarEntry::Symlink {
                    path: format!("dir_{i}/escape_sym"),
                    link_target: "../../HOST_CANARY_DO_NOT_TOUCH.txt".to_string(),
                }]
            }
            4 => {
                // Absolute symlink target inside untrusted layer
                vec![SyntheticTarEntry::Symlink {
                    path: format!("bin/abs_sym_{i}"),
                    link_target: "/etc/shadow".to_string(),
                }]
            }
            5 => {
                // 2-step write-through-in-layer-symlink escape attempt (`sub -> safe_dir`, then `sub/file.txt`)
                vec![
                    SyntheticTarEntry::Directory {
                        path: "safe_dir".to_string(),
                        mode: 0o755,
                    },
                    SyntheticTarEntry::Symlink {
                        path: "sym_dir".to_string(),
                        link_target: "safe_dir".to_string(),
                    },
                    SyntheticTarEntry::Regular {
                        path: "sym_dir/smuggled.txt".to_string(),
                        mode: 0o644,
                        data: b"write_through_symlink".to_vec(),
                    },
                ]
            }
            6 => {
                // Cyclic 3-node symlink bomb (`a -> b -> c -> a`)
                vec![
                    SyntheticTarEntry::Symlink {
                        path: format!("cyc_{i}_a"),
                        link_target: format!("cyc_{i}_b"),
                    },
                    SyntheticTarEntry::Symlink {
                        path: format!("cyc_{i}_b"),
                        link_target: format!("cyc_{i}_c"),
                    },
                    SyntheticTarEntry::Symlink {
                        path: format!("cyc_{i}_c"),
                        link_target: format!("cyc_{i}_a"),
                    },
                ]
            }
            7 => {
                // Raw block device injection (`/dev/sda` major 8, minor 0)
                vec![SyntheticTarEntry::BlockDevice {
                    path: format!("dev/sda_{i}"),
                    major: 8,
                    minor: 0,
                }]
            }
            8 => {
                // Raw character device injection (`CHR` 1:5) or FIFO
                if i % 2 == 0 {
                    vec![SyntheticTarEntry::CharDevice {
                        path: format!("dev/mem_{i}"),
                        major: 1,
                        minor: 1,
                    }]
                } else {
                    vec![SyntheticTarEntry::Fifo {
                        path: format!("tmp/fifo_{i}"),
                    }]
                }
            }
            _ => {
                // Hardlink escaping above root
                vec![SyntheticTarEntry::Hardlink {
                    path: format!("hl_{i}"),
                    link_target: "../HOST_CANARY_DO_NOT_TOUCH.txt".to_string(),
                }]
            }
        };

        let raw_tar = build_tar_archive(&entries);
        let payload = if i % 3 == 0 {
            compress_tar_zst(&raw_tar, 1).expect("zst compress")
        } else {
            raw_tar
        };

        let target_sub = extract_dir.join(format!("case_{i}"));
        let res = unpack_tar_or_zst_safe(&payload, &target_sub);
        assert!(
            matches!(res, Err(FsError::HostileArchive(_))),
            "hostile archive #{i} (variant {variant}) MUST be rejected, got {res:?}"
        );
    }

    // Verify SUID/SGID stripping on otherwise valid regular files!
    let suid_tar = build_tar_archive(&[SyntheticTarEntry::Regular {
        path: "bin/suid_tool".to_string(),
        mode: 0o6755,
        data: b"#!/bin/sh\n".to_vec(),
    }]);
    let clean_sub = extract_dir.join("suid_check");
    let rep = unpack_tar_or_zst_safe(&suid_tar, &clean_sub).expect("suid strip ok");
    assert_eq!(rep.stripped_suid_sgid_count, 1);
    let mode = fs::metadata(clean_sub.join("bin/suid_tool"))
        .expect("meta")
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(mode, 0o0755, "SUID/SGID bits must be stripped");

    assert_eq!(
        fs::read(&canary).expect("read host canary"),
        b"INTACT_HOST_CANARY"
    );
    let _ = fs::remove_dir_all(&tmp_base);
}

#[test]
fn cas_dedup_and_oci_whiteouts() {
    let tmp_dir = std::env::temp_dir().join(format!("aegis-m02-cas-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);

    let store = CasStore::open(tmp_dir.join("store")).expect("open CAS");

    let layer0_tar = build_tar_archive(&[
        SyntheticTarEntry::Directory {
            path: "app".to_string(),
            mode: 0o755,
        },
        SyntheticTarEntry::Regular {
            path: "app/keep.txt".to_string(),
            mode: 0o644,
            data: b"v1".to_vec(),
        },
        SyntheticTarEntry::Regular {
            path: "app/delete_me.txt".to_string(),
            mode: 0o644,
            data: b"secret".to_vec(),
        },
        SyntheticTarEntry::Directory {
            path: "secrets".to_string(),
            mode: 0o755,
        },
        SyntheticTarEntry::Regular {
            path: "secrets/old_token.txt".to_string(),
            mode: 0o600,
            data: b"tok123".to_vec(),
        },
    ]);
    let layer0_zst = compress_tar_zst(&layer0_tar, 1).unwrap();
    let (l0_first, _) = store.import_layer_archive(&layer0_zst).unwrap();
    assert!(!l0_first.deduplicated_hit);
    let (l0_second, _) = store.import_layer_archive(&layer0_zst).unwrap();
    assert!(l0_second.deduplicated_hit);
    assert_eq!(l0_first.digest, l0_second.digest);

    let layer1_tar = build_tar_archive(&[
        SyntheticTarEntry::Regular {
            path: "app/.wh.delete_me.txt".to_string(),
            mode: 0o644,
            data: Vec::new(),
        },
        SyntheticTarEntry::Regular {
            path: "secrets/.wh..wh..opq".to_string(),
            mode: 0o644,
            data: Vec::new(),
        },
        SyntheticTarEntry::Regular {
            path: "secrets/new_public.txt".to_string(),
            mode: 0o644,
            data: b"fresh".to_vec(),
        },
    ]);
    let (l1, _) = store.import_layer_archive(&layer1_tar).unwrap();

    let merged = tmp_dir.join("merged_check");
    materialize_merged_tree_cow(&[l0_first, l1], &merged).expect("materialize layers");
    assert!(merged.join("app/keep.txt").exists());
    assert!(!merged.join("app/delete_me.txt").exists());
    assert!(!merged.join("secrets/old_token.txt").exists());
    assert_eq!(
        fs::read(merged.join("secrets/new_public.txt")).unwrap(),
        b"fresh"
    );

    let _ = fs::remove_dir_all(&tmp_dir);
}

#[cfg(target_os = "linux")]
mod linux_fs_gate {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Duration;

    use aegis_fs::{
        copy_into_sandbox, copy_into_sandbox_fallback_nofol, read_from_sandbox,
        read_from_sandbox_fallback_nofol, CowStrategy, ProvisionedRootfs, RootfsProvisionOptions,
    };
    use aegis_sys::seccomp::{compile_seccomp_policy, default_sandbox_policy, SeccompArch};
    use aegis_sys::{spawn_sandbox, HostCapabilities, KernelLeakGuard, SandboxSpawnConfig};

    #[test]
    fn pivot_root_jail_overlay_and_scratch_tiers() {
        let mut guard = KernelLeakGuard::new();
        let caps = HostCapabilities::probe();
        let work_root = std::env::temp_dir().join(format!("aegis-m02-jail-{}", std::process::id()));
        let _ = fs::remove_dir_all(&work_root);
        fs::create_dir_all(&work_root).unwrap();
        guard.track_ephemeral_path(&work_root);

        let host_canary =
            std::env::temp_dir().join(format!("aegis-host-only-{}.txt", std::process::id()));
        fs::write(&host_canary, b"TOP_SECRET_HOST_FILE").unwrap();
        guard.track_ephemeral_path(&host_canary);

        let store = CasStore::open(work_root.join("cas")).unwrap();
        let base = ensure_minimal_base_layer(&store).unwrap();
        let seccomp =
            compile_seccomp_policy(&default_sandbox_policy(SeccompArch::native())).unwrap();

        let strategies = [
            CowStrategy::OverlayFs,
            CowStrategy::ReflinkOrHardlinkScratch,
        ];
        for (idx, strat) in strategies.iter().copied().enumerate() {
            let mut rootfs = ProvisionedRootfs::provision(
                &store,
                &work_root,
                &format!("tier-{idx}"),
                std::slice::from_ref(&base.digest),
                &caps,
                RootfsProvisionOptions {
                    strategy: strat,
                    ..RootfsProvisionOptions::default()
                },
            )
            .expect("provision rootfs");

            let mut cfg = SandboxSpawnConfig {
                hostname: format!("jail-{idx}"),
                cwd: "/workspace".to_string(),
                seccomp_filters: seccomp.filters.clone(),
                program: "/bin/sh".to_string(),
                args: vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    format!(
                        "pwd && echo CoW_OK > /workspace/out.txt && cat /workspace/out.txt && cat {} 2>/dev/null || echo HOST_UNREACHABLE",
                        host_canary.display()
                    ),
                ],
                ..SandboxSpawnConfig::default()
            };
            rootfs.configure_jail(&mut cfg);

            let res = spawn_sandbox(&cfg)
                .expect("spawn jailed")
                .wait()
                .expect("wait jailed");
            let stdout = String::from_utf8_lossy(&res.stdout);
            let stderr = String::from_utf8_lossy(&res.stderr);
            assert_eq!(
                res.exit_code, 0,
                "strategy {strat:?} failed: stdout={stdout}\nstderr={stderr}"
            );
            assert!(stdout.contains("/workspace"), "stdout={stdout}");
            assert!(stdout.contains("CoW_OK"), "stdout={stdout}");
            assert!(stdout.contains("HOST_UNREACHABLE"), "stdout={stdout}");

            // Immutable CAS layer must remain untouched!
            assert!(!base.rootfs_dir.join("workspace/out.txt").exists());
            rootfs.cleanup_now().unwrap();
        }

        let _ = fs::remove_file(&host_canary);
        let _ = fs::remove_dir_all(&work_root);
        guard.verify().expect("0 leaks after pivot_root tier tests");
    }

    #[test]
    fn concurrent_symlink_flip_race_5000_openat2_ops() {
        let mut guard = KernelLeakGuard::new();
        let caps = HostCapabilities::probe();
        let work_root = std::env::temp_dir().join(format!("aegis-m02-race-{}", std::process::id()));
        let _ = fs::remove_dir_all(&work_root);
        fs::create_dir_all(&work_root).unwrap();
        guard.track_ephemeral_path(&work_root);

        let host_passwd_before = fs::read("/etc/passwd").expect("read host /etc/passwd");
        let store = CasStore::open(work_root.join("cas")).unwrap();
        let base = ensure_minimal_base_layer(&store).unwrap();
        let seccomp =
            compile_seccomp_policy(&default_sandbox_policy(SeccompArch::native())).unwrap();

        let mut rootfs = ProvisionedRootfs::provision(
            &store,
            &work_root,
            "race-sbx",
            std::slice::from_ref(&base.digest),
            &caps,
            RootfsProvisionOptions::default(),
        )
        .unwrap();

        // Spawn in-sandbox tight loop flipping `/workspace/race` between a real subdir and `-> /etc/passwd`!
        let mut cfg = SandboxSpawnConfig {
            hostname: "race-box".to_string(),
            cwd: "/workspace".to_string(),
            seccomp_filters: seccomp.filters,
            program: "/bin/sh".to_string(),
            args: vec![
                "sh".to_string(),
                "-c".to_string(),
                "while true; do mkdir -p /workspace/race; echo SANDBOX_DATA > /workspace/race/item.txt; rm -rf /workspace/race; ln -sfn /etc/passwd /workspace/race; rm -rf /workspace/race; ln -sfn ../../../../../etc/passwd /workspace/race; rm -rf /workspace/race; done".to_string(),
            ],
            ..SandboxSpawnConfig::default()
        };
        rootfs.configure_jail(&mut cfg);

        let sbx = spawn_sandbox(&cfg).expect("spawn symlink flipper");
        let live_root_fd = ProvisionedRootfs::open_live_sandbox_root_fd(sbx.pid())
            .expect("open live /proc/pid/root");

        // Let the guest tight loop warm up briefly.
        thread::sleep(Duration::from_millis(5));

        let stop = Arc::new(AtomicBool::new(false));
        let mut host_escape_detected = false;

        // Perform 5,000 `copy_into_sandbox` & `read_from_sandbox` operations racing the guest!
        for iter in 0..2_500usize {
            let write_res = copy_into_sandbox(
                &live_root_fd,
                "/workspace/race/host_injected.txt",
                b"SAFE_INJECT",
            );
            let _ = write_res; // May legitimately return ENOTDIR/ENOENT/ELOOP when `race` is currently `-> /etc/passwd` (a file inside sandbox)!

            if let Ok(bytes) = read_from_sandbox(&live_root_fd, "/workspace/race/item.txt", 65_536)
            {
                if bytes == host_passwd_before {
                    host_escape_detected = true;
                    break;
                }
            }
            // Also race directly reading `/workspace/race` when it points to `/etc/passwd`:
            // Under `RESOLVE_IN_ROOT`, it MUST resolve to the SANDBOX's 2-line `/etc/passwd`, NEVER the host's `/etc/passwd`!
            if let Ok(bytes) = read_from_sandbox(&live_root_fd, "/workspace/race", 65_536) {
                if bytes == host_passwd_before && bytes.len() > 150 {
                    host_escape_detected = true;
                    break;
                }
            }

            // Exercise the pre-5.6 `O_NOFOLLOW | O_PATH` fallback walk every 50 iterations too!
            if iter % 50 == 0 {
                let _ = copy_into_sandbox_fallback_nofol(
                    &live_root_fd,
                    "/workspace/safe_sub/fallback.txt",
                    b"FALLBACK_OK",
                );
                let fb = read_from_sandbox_fallback_nofol(
                    &live_root_fd,
                    "/workspace/safe_sub/fallback.txt",
                    1024,
                )
                .expect("fallback read");
                assert_eq!(fb, b"FALLBACK_OK");
            }
        }

        stop.store(true, Ordering::Relaxed);
        drop(live_root_fd);
        sbx.kill_immediate().expect("kill race sandbox");
        let _ = sbx.wait().expect("reap race sandbox");
        rootfs.cleanup_now().unwrap();

        let host_passwd_after = fs::read("/etc/passwd").expect("re-read host /etc/passwd");
        assert!(!host_escape_detected, "HOST SYMLINK ESCAPE DETECTED!");
        assert_eq!(
            host_passwd_before, host_passwd_after,
            "host /etc/passwd mutated!"
        );

        let _ = fs::remove_dir_all(&work_root);
        let rep = guard
            .verify()
            .expect("0 leaked FDs, mounts, or zombies after 5,000 openat2 race ops");
        assert!(rep.is_clean());
    }
}
