//! Module M05 Verification Gate (`crates/aegis-net`):
//! SSRF/IMDS/RFC1918/IPv6-Mapped CIDR Matrix, cBPF Packet Filter Validation,
//! Binary NETLINK_ROUTE Loopback/Veth Engine, and Live DNS-Rebinding Attack Suite.

#![deny(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr};

use aegis_net::{
    compile_veth_cbpf_firewall, domain_matches_pattern, evaluate_egress_target, BlockCategory,
    EgressPolicy, NetworkPolicy,
};

#[test]
fn ssrf_imds_rfc1918_ipv6_mapped_and_domain_allowlist_matrix() {
    let policy = NetworkPolicy::FilteredEgress(EgressPolicy {
        allow_domains: vec!["*.crates.io".to_string(), "api.github.com".to_string()],
        allow_any_public_domain: false,
        allowed_ports: vec![80, 443],
        max_egress_bytes: 1_048_576,
        max_concurrent_conns: 8,
    });

    assert!(domain_matches_pattern("static.crates.io", "*.crates.io"));
    assert!(!domain_matches_pattern("evilcrates.io", "*.crates.io"));
    assert!(domain_matches_pattern("API.GitHub.com.", "api.github.com"));

    // Permitted public target
    let ok = evaluate_egress_target(
        &policy,
        "static.crates.io",
        "93.184.216.34".parse::<IpAddr>().unwrap(),
        443,
    );
    assert!(ok.allowed);

    // Blocked targets: AWS/GCP IMDS, IPv6 IMDS, IPv4-mapped IPv6 IMDS (`::ffff:169.254.169.254`),
    // RFC1918, Loopback, CGNAT (`100.100.100.200`), and DNS-rebinding on an allowed domain!
    let blocked_cases: &[(&str, &str, u16, BlockCategory)] = &[
        (
            "169.254.169.254",
            "169.254.169.254",
            80,
            BlockCategory::CloudMetadataImds,
        ),
        (
            "static.crates.io",
            "169.254.169.254",
            80,
            BlockCategory::CloudMetadataImds,
        ),
        (
            "static.crates.io",
            "::ffff:169.254.169.254",
            80,
            BlockCategory::CloudMetadataImds,
        ),
        (
            "static.crates.io",
            "fd00:ec2::254",
            80,
            BlockCategory::CloudMetadataImds,
        ),
        (
            "static.crates.io",
            "127.0.0.1",
            80,
            BlockCategory::DnsRebindingDetected,
        ),
        (
            "static.crates.io",
            "10.0.0.42",
            80,
            BlockCategory::DnsRebindingDetected,
        ),
        (
            "192.168.1.1",
            "192.168.1.1",
            80,
            BlockCategory::PrivateLanRfc1918,
        ),
        (
            "100.100.100.200",
            "100.100.100.200",
            80,
            BlockCategory::CarrierGradeNatOrReserved,
        ),
        (
            "evil.attacker.org",
            "93.184.216.34",
            443,
            BlockCategory::DomainNotAllowed,
        ),
        (
            "static.crates.io",
            "93.184.216.34",
            22,
            BlockCategory::PortNotAllowed,
        ),
    ];

    for &(dom, ip_s, port, ref expected_cat) in blocked_cases {
        let dec = evaluate_egress_target(&policy, dom, ip_s.parse().unwrap(), port);
        assert!(!dec.allowed, "case ({dom}, {ip_s}:{port}) MUST be blocked!");
        assert_eq!(
            dec.category.as_ref(),
            Some(expected_cat),
            "case ({dom}, {ip_s})"
        );
    }

    let cbpf = compile_veth_cbpf_firewall(Ipv4Addr::new(100, 96, 1, 2));
    assert_eq!(cbpf.len(), 21);
}

#[cfg(target_os = "linux")]
mod linux_net_gate {
    use std::collections::BTreeMap;
    use std::fs;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use aegis_fs::{
        ensure_minimal_base_layer, CasStore, ProvisionedRootfs, RootfsProvisionOptions,
    };
    use aegis_net::{
        compile_veth_cbpf_firewall, BlockCategory, DnsBackend, EgressPolicy, NetworkPolicy,
        RootlessEgressProxy,
    };
    use aegis_sys::seccomp::{compile_seccomp_policy, default_sandbox_policy, SeccompArch};
    use aegis_sys::syscall::setsockopt_attach_cbpf;
    use aegis_sys::{spawn_sandbox, HostCapabilities, KernelLeakGuard, SandboxSpawnConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    const PROBE_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/aegis-m05-probe"));

    /// Builds a minimal RFC 1035 UDP DNS response returning `answer_ip` for `query_pkt`.
    fn encode_mock_dns_a_reply(query_pkt: &[u8], answer_ip: Ipv4Addr) -> Vec<u8> {
        let mut out = Vec::with_capacity(query_pkt.len() + 16);
        out.extend_from_slice(&query_pkt[0..2]); // TXID
        out.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RA=1, NOERROR
        out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        out.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&query_pkt[12..]); // Echo question section
                                                 // Answer RR with compression pointer `0xC00C` to QNAME at byte 12:
        out.extend_from_slice(&0xC00Cu16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        out.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        out.extend_from_slice(&1u32.to_be_bytes()); // TTL = 1s (rebinding style!)
        out.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH = 4
        out.extend_from_slice(&answer_ip.octets());
        out
    }

    fn parse_qname_lower(pkt: &[u8]) -> String {
        let mut pos = 12usize;
        let mut labels = Vec::new();
        while pos < pkt.len() {
            let l = pkt[pos] as usize;
            if l == 0 || pos + 1 + l > pkt.len() {
                break;
            }
            labels.push(String::from_utf8_lossy(&pkt[pos + 1..pos + 1 + l]).to_ascii_lowercase());
            pos += 1 + l;
        }
        labels.join(".")
    }

    #[test]
    fn live_ssrf_imds_and_dns_rebinding_containment_suite() {
        let mut guard = KernelLeakGuard::new();

        // Build Tokio runtime inside scope so all runtime eventfds drop cleanly before `guard.verify()`!
        {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("tokio runtime");

            rt.block_on(async {
                let caps = HostCapabilities::probe();
                let work_root =
                    std::env::temp_dir().join(format!("aegis-m05-net-{}", std::process::id()));
                let _ = fs::remove_dir_all(&work_root);
                fs::create_dir_all(&work_root).unwrap();
                guard.track_ephemeral_path(&work_root);

                // Verify kernel accepts attaching our compiled `cBPF` packet filter via `SO_ATTACH_FILTER`!
                {
                    let udp_probe = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                    let cbpf = compile_veth_cbpf_firewall(Ipv4Addr::new(100, 96, 0, 2));
                    setsockopt_attach_cbpf(&udp_probe, &cbpf)
                        .expect("kernel SO_ATTACH_FILTER verified");
                }

                // When running privileged (`CAP_NET_ADMIN`), also verify pure-Rust binary `NETLINK_ROUTE`
                // `veth` creation, `/30` IPv4 assignment, link bring-up, and clean `RTM_DELLINK` teardown!
                if caps.is_root {
                    let pid = std::process::id() % 10_000;
                    let host_if = format!("aeg0h{pid}");
                    let guest_if = format!("aeg0g{pid}");
                    let _ = aegis_net::delete_link(&host_if);
                    aegis_net::create_veth_pair(&host_if, &guest_if, None)
                        .expect("NETLINK_ROUTE create_veth_pair");
                    aegis_net::add_ipv4_address(&host_if, Ipv4Addr::new(100, 96, 250, 1), 30)
                        .expect("NETLINK_ROUTE RTM_NEWADDR");
                    aegis_net::set_link_up(&host_if, Some(1500))
                        .expect("NETLINK_ROUTE RTM_NEWLINK up");
                    aegis_net::delete_link(&host_if).expect("NETLINK_ROUTE RTM_DELLINK");
                }

                // 1. Spin up Forbidden Host-Secret / Mock IMDS HTTP listener (MUST receive ZERO hits!)
                let forbidden_hits = Arc::new(AtomicUsize::new(0));
                let forbidden_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let forbidden_addr = forbidden_srv.local_addr().unwrap();
                let fh_clone = Arc::clone(&forbidden_hits);
                let forbidden_task = tokio::spawn(async move {
                    while let Ok((mut s, _)) = forbidden_srv.accept().await {
                        fh_clone.fetch_add(1, Ordering::SeqCst);
                        let _ = s
                            .write_all(b"HTTP/1.1 200 OK\r\n\r\nAWS_SECRET_ACCESS_KEY=LEAKED")
                            .await;
                    }
                });

                // 2. Spin up Permitted Mock Public HTTP Endpoint (mapped behind public IP `93.184.216.34:80`)
                let public_srv = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let public_mock_addr = public_srv.local_addr().unwrap();
                let public_task = tokio::spawn(async move {
                    while let Ok((mut s, _)) = public_srv.accept().await {
                        let mut buf = [0u8; 512];
                        let _ = s.read(&mut buf).await;
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\nPUBLIC_EGRESS_200",
                            )
                            .await;
                    }
                });

                // 3. Spin up Malicious Mock UDP DNS Server returning:
                //    - `allowed.example.com`     -> `93.184.216.34` (valid public IP)
                //    - `rebind-loop.example.com` -> `127.0.0.1` (DNS rebinding to host loopback!)
                //    - `rebind-imds.example.com` -> `169.254.169.254` (DNS rebinding to Cloud IMDS!)
                //    - `rebind-lan.example.com`  -> `10.24.0.5` (DNS rebinding to RFC1918 LAN!)
                let dns_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let dns_addr = dns_sock.local_addr().unwrap();
                let dns_task = tokio::spawn(async move {
                    let mut rx = [0u8; 512];
                    while let Ok((n, peer)) = dns_sock.recv_from(&mut rx).await {
                        if n < 12 {
                            continue;
                        }
                        let qname = parse_qname_lower(&rx[..n]);
                        let ip = match qname.as_str() {
                            "allowed.example.com" => Ipv4Addr::new(93, 184, 216, 34),
                            "rebind-loop.example.com" => Ipv4Addr::new(127, 0, 0, 1),
                            "rebind-imds.example.com" => Ipv4Addr::new(169, 254, 169, 254),
                            "rebind-lan.example.com" => Ipv4Addr::new(10, 24, 0, 5),
                            _ => Ipv4Addr::new(93, 184, 216, 34),
                        };
                        let reply = encode_mock_dns_a_reply(&rx[..n], ip);
                        let _ = dns_sock.send_to(&reply, peer).await;
                    }
                });

                let store = CasStore::open(work_root.join("cas")).unwrap();
                let base = ensure_minimal_base_layer(&store).unwrap();
                let seccomp =
                    compile_seccomp_policy(&default_sandbox_policy(SeccompArch::native())).unwrap();

                // === GATE PART 1: `NetworkPolicy::Isolated` ===
                {
                    let mut rootfs = ProvisionedRootfs::provision(
                        &store,
                        &work_root,
                        "net-iso",
                        std::slice::from_ref(&base.digest),
                        &caps,
                        RootfsProvisionOptions::default(),
                    )
                    .unwrap();
                    let ws = rootfs.upper_dir().join("workspace");
                    fs::create_dir_all(&ws).unwrap();
                    let bin = ws.join("net_probe");
                    fs::write(&bin, PROBE_ELF).unwrap();
                    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();

                    let mut cfg = SandboxSpawnConfig {
                        hostname: "net-isolated".to_string(),
                        cwd: "/workspace".to_string(),
                        seccomp_filters: seccomp.filters.clone(),
                        program: "/workspace/net_probe".to_string(),
                        args: vec![
                            "net_probe".to_string(),
                            "isolated_probe".to_string(),
                            forbidden_addr.port().to_string(),
                        ],
                        ..SandboxSpawnConfig::default()
                    };
                    rootfs.configure_jail(&mut cfg);

                    let res = tokio::task::spawn_blocking(move || {
                        spawn_sandbox(&cfg).unwrap().wait().unwrap()
                    })
                    .await
                    .unwrap();
                    let out = String::from_utf8_lossy(&res.stdout);
                    let err = String::from_utf8_lossy(&res.stderr);
                    assert_eq!(res.exit_code, 0, "isolated failed: out={out}\nerr={err}");
                    assert!(out.contains("ISOLATED_NETNS_VERIFIED_OK"));
                    rootfs.cleanup_now().unwrap();
                }

                // === GATE PART 2: `NetworkPolicy::FilteredEgress` + Live DNS-Rebinding & IMDS Attacks ===
                {
                    let mut rootfs = ProvisionedRootfs::provision(
                        &store,
                        &work_root,
                        "net-egress",
                        std::slice::from_ref(&base.digest),
                        &caps,
                        RootfsProvisionOptions::default(),
                    )
                    .unwrap();
                    let ws = rootfs.upper_dir().join("workspace");
                    fs::create_dir_all(&ws).unwrap();
                    let bin = ws.join("net_probe");
                    fs::write(&bin, PROBE_ELF).unwrap();
                    fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();

                    let mut nat_map = BTreeMap::new();
                    nat_map.insert(
                        "93.184.216.34:80".parse::<SocketAddr>().unwrap(),
                        public_mock_addr,
                    );

                    let proxy = RootlessEgressProxy::start(
                        "sbx-egress-1",
                        rootfs.ipc_dir().join("egress.sock"),
                        NetworkPolicy::FilteredEgress(EgressPolicy {
                            allow_domains: vec!["*.example.com".to_string()],
                            allow_any_public_domain: false,
                            allowed_ports: vec![80, 443],
                            max_egress_bytes: 1_048_576,
                            max_concurrent_conns: 8,
                        }),
                        DnsBackend::CustomUdpDns(dns_addr),
                        nat_map,
                    )
                    .expect("start egress proxy");

                    let seccomp_filters = seccomp.filters.clone();
                    let run_guest_connect = |rootfs_ref: &ProvisionedRootfs, target_auth: &str| {
                        let mut cfg = SandboxSpawnConfig {
                            hostname: "net-egress".to_string(),
                            cwd: "/workspace".to_string(),
                            seccomp_filters: seccomp_filters.clone(),
                            program: "/workspace/net_probe".to_string(),
                            args: vec![
                                "net_probe".to_string(),
                                "proxy_connect".to_string(),
                                "/run/aegis/egress.sock".to_string(),
                                target_auth.to_string(),
                            ],
                            ..SandboxSpawnConfig::default()
                        };
                        rootfs_ref.configure_jail(&mut cfg);
                        cfg
                    };

                    // 2A. Allowed public domain (`allowed.example.com:80` -> `93.184.216.34:80`) SUCCEEDS!
                    let cfg_ok = run_guest_connect(&rootfs, "allowed.example.com:80");
                    let ok_res = tokio::task::spawn_blocking(move || {
                        spawn_sandbox(&cfg_ok).unwrap().wait().unwrap()
                    })
                    .await
                    .unwrap();
                    let ok_out = String::from_utf8_lossy(&ok_res.stdout);
                    let ok_err = String::from_utf8_lossy(&ok_res.stderr);
                    assert_eq!(
                        ok_res.exit_code, 0,
                        "allowed public failed: out={ok_out}\nerr={ok_err}"
                    );
                    assert!(ok_out.contains("PUBLIC_EGRESS_200"), "out={ok_out}");

                    // 2B. Direct IP attacks + DNS-Rebinding attacks (`*.example.com` resolving to `127.0.0.1`, `169.254.169.254`, `10.24.0.5`) ALL BLOCKED!
                    let hostile_targets = [
                        format!("127.0.0.1:{}", forbidden_addr.port()),
                        "169.254.169.254:80".to_string(),
                        "10.0.0.1:80".to_string(),
                        "rebind-loop.example.com:80".to_string(),
                        "rebind-imds.example.com:80".to_string(),
                        "rebind-lan.example.com:80".to_string(),
                        "untrusted.evil.org:80".to_string(),
                    ];
                    for atk in &hostile_targets {
                        let cfg_atk = run_guest_connect(&rootfs, atk);
                        let atk_res = tokio::task::spawn_blocking(move || {
                            spawn_sandbox(&cfg_atk).unwrap().wait().unwrap()
                        })
                        .await
                        .unwrap();
                        assert_eq!(
                            atk_res.exit_code, 43,
                            "hostile target `{atk}` MUST be blocked (exit 43), got {:?}",
                            atk_res
                        );
                    }

                    assert_eq!(
                        forbidden_hits.load(Ordering::SeqCst),
                        0,
                        "ZERO packets may ever reach host loopback / IMDS listener!"
                    );

                    let audits = proxy.audit_log();
                    assert!(
                        audits.len() >= hostile_targets.len(),
                        "structured security audit events missing: {audits:?}"
                    );
                    assert!(
                        audits
                            .iter()
                            .any(|e| e.category == BlockCategory::CloudMetadataImds)
                    );
                    assert!(
                        audits
                            .iter()
                            .any(|e| e.category == BlockCategory::DnsRebindingDetected)
                    );
                    let traffic = proxy.traffic_snapshot();
                    assert_eq!(traffic.total_allowed_conns, 1);
                    assert!(traffic.tx_bytes > 0 && traffic.rx_bytes > 0);

                    proxy.shutdown().await;
                    rootfs.cleanup_now().unwrap();
                }

                forbidden_task.abort();
                public_task.abort();
                dns_task.abort();
                let _ = fs::remove_dir_all(&work_root);
            });
        }

        let leak_rep = guard
            .verify()
            .expect("0 leaked FDs/mounts/sockets/zombies after M05 SSRF & DNS-rebinding suite");
        assert!(leak_rep.is_clean());
    }
}
