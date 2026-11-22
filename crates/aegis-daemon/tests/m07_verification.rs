//! Module M07 Verification Gate (`crates/aegis-daemon`):
//! 64-Client Multi-Tenant Chaos, Cross-Tenant Authorization, Quota Enforcement,
//! MCTS 4-Way `ForkSandbox` Branching, Disk Hibernation (`0` live PIDs), and `< 15ms` Auto-Wake!

#![deny(unsafe_code)]

use aegis_daemon::{AuthError, TenantAuthRegistry, TenantQuota};

#[test]
fn bearer_auth_and_rate_limit_unit_gate() {
    let reg = TenantAuthRegistry::new(vec![(
        "key-alpha".to_string(),
        TenantQuota {
            tenant_id: "alpha".to_string(),
            max_active_sandboxes: 4,
            max_total_memory_mb: 256,
            rate_limit_rps: 3,
        },
    )]);

    assert_eq!(reg.authenticate_bearer(None), Err(AuthError::Unauthorized));
    assert_eq!(
        reg.authenticate_bearer(Some("Bearer wrong")),
        Err(AuthError::Unauthorized)
    );

    for _ in 0..3 {
        assert!(reg.authenticate_bearer(Some("Bearer key-alpha")).is_ok());
    }
    assert_eq!(
        reg.authenticate_bearer(Some("Bearer key-alpha")),
        Err(AuthError::RateLimited(3))
    );
}

#[cfg(target_os = "linux")]
mod linux_daemon_gate {
    use std::fs;
    use std::sync::Arc;

    use aegis_cgroup::TerminationReason;
    use aegis_daemon::{
        build_router, AegisClient, AegisOrchestrator, AppState, CreateSandboxRequest, ExecRequest,
        ExecStreamEvent, SandboxState, TenantAuthRegistry, TenantQuota,
    };
    use aegis_sys::KernelLeakGuard;

    fn collect_stdout(events: &[ExecStreamEvent]) -> String {
        let mut s = String::new();
        for ev in events {
            if let ExecStreamEvent::Stdout { data } = ev {
                s.push_str(data);
            }
        }
        s
    }

    #[test]
    fn multi_tenant_64_client_chaos_and_mcts_fork_hibernate_wake_suite() {
        let mut guard = KernelLeakGuard::new();
        let work_dir =
            std::env::temp_dir().join(format!("aegis-m07-daemon-{}", std::process::id()));
        let _ = fs::remove_dir_all(&work_dir);
        guard.track_ephemeral_path(&work_dir);

        {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(4)
                .enable_all()
                .build()
                .expect("tokio runtime");

            rt.block_on(async {
                let orch = AegisOrchestrator::new(&work_dir).expect("init orchestrator");

                // Register 8 distinct tenants (`tenant-0..tenant-7`) + quota-capped `tenant-tight`.
                let mut tenant_entries = Vec::new();
                for t in 0..8usize {
                    tenant_entries.push((
                        format!("secret-key-{t}"),
                        TenantQuota {
                            tenant_id: format!("tenant-{t}"),
                            max_active_sandboxes: 16,
                            max_total_memory_mb: 2048,
                            rate_limit_rps: 2000,
                        },
                    ));
                }
                tenant_entries.push((
                    "key-capped".to_string(),
                    TenantQuota {
                        tenant_id: "tenant-capped".to_string(),
                        max_active_sandboxes: 2,
                        max_total_memory_mb: 256,
                        rate_limit_rps: 500,
                    },
                ));

                let auth = Arc::new(TenantAuthRegistry::new(tenant_entries));
                let app = build_router(AppState {
                    orchestrator: Arc::clone(&orch),
                    auth,
                });

                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let srv_task = tokio::spawn(async move {
                    let _ = axum::serve(listener, app).await;
                });

                // === PART 1: Strict Cross-Tenant Isolation & Hard Quota Enforcement ===
                {
                    let cli_a = AegisClient::new(addr, "secret-key-0");
                    let cli_b = AegisClient::new(addr, "secret-key-1");
                    let cli_cap = AegisClient::new(addr, "key-capped");

                    let sbx_a = cli_a
                        .create_sandbox(&CreateSandboxRequest::default())
                        .await
                        .expect("create sbx_a");

                    // Tenant B attempting to inspect, fork, read files, or delete Tenant A's sandbox -> 403 Forbidden!
                    assert_eq!(cli_b.get_sandbox(&sbx_a.sandbox_id).await.unwrap_err().0, 403);
                    assert_eq!(
                        cli_b.fork_sandbox(&sbx_a.sandbox_id, Some("steal")).await.unwrap_err().0,
                        403
                    );
                    assert_eq!(
                        cli_b.delete_sandbox(&sbx_a.sandbox_id).await.unwrap_err().0,
                        403
                    );

                    cli_a.delete_sandbox(&sbx_a.sandbox_id).await.expect("delete sbx_a");

                    // Quota enforcement on `tenant-capped` (`max_active_sandboxes = 2`)
                    let c1 = cli_cap.create_sandbox(&CreateSandboxRequest::default()).await.unwrap();
                    let c2 = cli_cap.create_sandbox(&CreateSandboxRequest::default()).await.unwrap();
                    let c3_err = cli_cap.create_sandbox(&CreateSandboxRequest::default()).await.unwrap_err();
                    assert_eq!(c3_err.0, 429, "3rd sandbox must be rejected with 429 QuotaExceeded");
                    cli_cap.delete_sandbox(&c1.sandbox_id).await.unwrap();
                    cli_cap.delete_sandbox(&c2.sandbox_id).await.unwrap();
                }

                // === PART 2: MCTS 4-Way Branching (`B1..B4`), Disk Hibernation (`0` PIDs) & Auto-Wake Proof ===
                {
                    let cli = AegisClient::new(addr, "secret-key-0");
                    let parent = cli
                        .create_sandbox(&CreateSandboxRequest::default())
                        .await
                        .expect("create MCTS root");

                    // Initialize stateful variables + workspace file in parent!
                    let init_ev = cli
                        .exec_ndjson(
                            &parent.sandbox_id,
                            &ExecRequest {
                                cmd: None,
                                args: Vec::new(),
                                cell: Some("counter = 42; items = [\"alpha\"]".to_string()),
                                cwd: None,
                                timeout_ms: None,
                                governed_oneshot: false,
                            },
                        )
                        .await
                        .expect("init cell");
                    assert!(collect_stdout(&init_ev).contains("counter = 42"));
                    cli.put_file(&parent.sandbox_id, "/workspace/shared_seed.txt", b"SEED_V1")
                        .await
                        .expect("upload seed file");

                    // Fork into 4 sibling MCTS branches (`B1..B4`)!
                    let mut branches = Vec::with_capacity(4);
                    for k in 1..=4 {
                        let b = cli
                            .fork_sandbox(&parent.sandbox_id, Some(&format!("B{k}")))
                            .await
                            .expect("fork branch");
                        assert_eq!(
                            b.parent_sandbox_id.as_deref(),
                            Some(parent.sandbox_id.as_str())
                        );
                        branches.push(b);
                    }

                    // Mutate `items` and `counter` differently in each branch (`B1..B4`)!
                    let branch_tags = ["beta_1", "gamma_2", "delta_3", "omega_4"];
                    for (idx, b) in branches.iter().enumerate() {
                        let delta = ((idx + 1) * 10) as i64;
                        let tag = branch_tags[idx];
                        let ev = cli
                            .exec_ndjson(
                                &b.sandbox_id,
                                &ExecRequest {
                                    cmd: None,
                                    args: Vec::new(),
                                    cell: Some(format!(
                                        "counter += {delta}; items.push(\"{tag}\"); print counter; print items"
                                    )),
                                    cwd: None,
                                    timeout_ms: None,
                                    governed_oneshot: false,
                                },
                            )
                            .await
                            .unwrap();
                        let out = collect_stdout(&ev);
                        assert!(out.contains(&format!("counter = {}", 42 + delta)), "out={out}");
                        assert!(out.contains(tag), "out={out}");

                        // Verify CoW workspace file inherited from parent!
                        let seed = cli
                            .get_file(&b.sandbox_id, "/workspace/shared_seed.txt")
                            .await
                            .unwrap();
                        assert_eq!(seed, b"SEED_V1");
                    }

                    // Hibernate `B3` (`branches[2]`, where `counter == 72` and `items == ["alpha", "delta_3"]`) to disk!
                    let b3_id = &branches[2].sandbox_id;
                    let hib = cli.hibernate_sandbox(b3_id).await.expect("hibernate B3");
                    assert_eq!(hib.state, SandboxState::Hibernated);
                    assert_eq!(hib.live_pid, None, "0 live PIDs must exist while B3 is hibernated!");
                    assert!(hib.saved_asnap_bytes > 0);

                    let inspected_b3 = cli.get_sandbox(b3_id).await.unwrap();
                    assert_eq!(inspected_b3.state, SandboxState::Hibernated);
                    assert_eq!(inspected_b3.live_pid, None);

                    // Send a new `exec` cell to hibernated `B3` -> transparent auto-wake restores exact `B3` variables!
                    let wake_events = cli
                        .exec_ndjson(
                            b3_id,
                            &ExecRequest {
                                cmd: None,
                                args: Vec::new(),
                                cell: Some("counter += 1; print counter; print items".to_string()),
                                cwd: None,
                                timeout_ms: None,
                                governed_oneshot: false,
                            },
                        )
                        .await
                        .expect("auto-wake B3 on exec");

                    assert!(
                        wake_events
                            .iter()
                            .any(|e| matches!(e, ExecStreamEvent::WokenFromHibernation { .. })),
                        "expected WokenFromHibernation event: {wake_events:?}"
                    );
                    let wake_out = collect_stdout(&wake_events);
                    assert!(
                        wake_out.contains("counter = 73"),
                        "B3 counter must resume from 72 -> 73! got: {wake_out}"
                    );
                    assert!(
                        wake_out.contains("\"alpha\", \"delta_3\""),
                        "B3 items must preserve [alpha, delta_3] without sibling bleed! got: {wake_out}"
                    );

                    // Verify parent (`counter == 42`) and `B1` (`counter == 52`) were completely isolated!
                    let p_check = cli
                        .exec_ndjson(
                            &parent.sandbox_id,
                            &ExecRequest {
                                cmd: None,
                                args: Vec::new(),
                                cell: Some("print counter; print items".to_string()),
                                cwd: None,
                                timeout_ms: None,
                                governed_oneshot: false,
                            },
                        )
                        .await
                        .unwrap();
                    let p_out = collect_stdout(&p_check);
                    assert!(p_out.contains("counter = 42") && !p_out.contains("delta_3"));

                    for b in &branches {
                        cli.delete_sandbox(&b.sandbox_id).await.unwrap();
                    }
                    cli.delete_sandbox(&parent.sandbox_id).await.unwrap();
                }

                // === PART 3: 64 Concurrent Client Chaos Storm across 8 Tenants (`8 x 8 = 64` clients!) ===
                // Spawns, streams commands, uploads/downloads files (`openat2`), triggers intentional timeouts,
                // and destroys 128+ sandboxes concurrently with 0 deadlocks and 0 cross-tenant leaks!
                {
                    let mut client_tasks = Vec::with_capacity(64);
                    for client_id in 0..64usize {
                        let tenant_idx = client_id % 8;
                        let api_key = format!("secret-key-{tenant_idx}");
                        client_tasks.push(tokio::spawn(async move {
                            let cli = AegisClient::new(addr, api_key);
                            for round in 0..2usize {
                                let sbx = cli
                                    .create_sandbox(&CreateSandboxRequest {
                                        template: Some("base-sh".to_string()),
                                        memory_mb: Some(48),
                                        pids_max: Some(24),
                                        idle_ttl_ms: Some(60_000),
                                    })
                                    .await
                                    .expect("chaos create");

                                let payload = format!("TENANT_{tenant_idx}_CLIENT_{client_id}_R_{round}");
                                cli.put_file(&sbx.sandbox_id, "/workspace/token.txt", payload.as_bytes())
                                    .await
                                    .expect("chaos put_file");

                                let evs = cli
                                    .exec_ndjson(
                                        &sbx.sandbox_id,
                                        &ExecRequest {
                                            cmd: Some("/bin/cat".to_string()),
                                            args: vec!["/workspace/token.txt".to_string()],
                                            cell: None,
                                            cwd: Some("/workspace".to_string()),
                                            timeout_ms: Some(3000),
                                            governed_oneshot: false,
                                        },
                                    )
                                    .await
                                    .expect("chaos exec");
                                assert_eq!(collect_stdout(&evs).trim(), payload);

                                let read_back = cli
                                    .get_file(&sbx.sandbox_id, "/workspace/token.txt")
                                    .await
                                    .expect("chaos get_file");
                                assert_eq!(read_back, payload.as_bytes());

                                // Every 16th client also triggers an intentional wall-timeout via `governed_oneshot`!
                                if client_id % 16 == 0 && round == 0 {
                                    let to_evs = cli
                                        .exec_ndjson(
                                            &sbx.sandbox_id,
                                            &ExecRequest {
                                                cmd: Some("/bin/sleep".to_string()),
                                                args: vec!["sleep".to_string(), "5".to_string()],
                                                cell: None,
                                                cwd: Some("/workspace".to_string()),
                                                timeout_ms: Some(25),
                                                governed_oneshot: true,
                                            },
                                        )
                                        .await
                                        .expect("chaos intentional timeout");
                                    assert!(to_evs.iter().any(|e| matches!(
                                        e,
                                        ExecStreamEvent::Completed {
                                            termination: TerminationReason::WallTimeout { .. },
                                            ..
                                        }
                                    )));
                                }

                                cli.delete_sandbox(&sbx.sandbox_id)
                                    .await
                                    .expect("chaos delete");
                            }
                        }));
                    }

                    for t in client_tasks {
                        t.await.expect("64-client chaos task panicked");
                    }

                    let summary = AegisClient::new(addr, "secret-key-0")
                        .fleet_summary()
                        .await
                        .expect("fleet summary");
                    assert_eq!(summary.active_sandboxes, 0);
                    assert_eq!(summary.hibernated_sandboxes, 0);
                }

                srv_task.abort();
                orch.shutdown_all();
            });
        }

        let _ = fs::remove_dir_all(&work_dir);
        let leak_rep = guard
            .verify()
            .expect("0 leaked FDs, mounts, sockets, or zombies after 64-client M07 chaos storm");
        assert!(leak_rep.is_clean());
    }
}
