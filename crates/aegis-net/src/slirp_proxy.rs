//! Rootless Zero-Privilege `AF_UNIX`-Spliced Egress Micro-Proxy & UDP DNS Resolver
//! with live byte-quota metering and anti-DNS-rebinding verification.

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UdpSocket, UnixListener, UnixStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::error::{NetError, NetResult};
use crate::firewall::{evaluate_egress_target, BlockCategory, NetworkPolicy, SecurityAuditEvent};

#[derive(Debug, Clone, Default)]
pub struct EgressTrafficSnapshot {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub total_allowed_conns: u64,
    pub total_blocked_conns: u64,
    pub active_conns: usize,
}

/// Pluggable DNS resolver so production uses system/upstream DNS while hostile security suites
/// can point directly at an adversarial UDP DNS rebinding server!
#[derive(Debug, Clone)]
pub enum DnsBackend {
    SystemResolver,
    CustomUdpDns(SocketAddr),
}

/// Host-side spliced egress controller bound to an `AF_UNIX` socket inside a sandbox's workspace.
pub struct RootlessEgressProxy {
    sock_path: PathBuf,
    audit_events: Arc<Mutex<Vec<SecurityAuditEvent>>>,
    tx_bytes: Arc<AtomicU64>,
    rx_bytes: Arc<AtomicU64>,
    allowed_conns: Arc<AtomicU64>,
    blocked_conns: Arc<AtomicU64>,
    active_conns: Arc<AtomicUsize>,
    shutdown_tx: Option<watch::Sender<bool>>,
    accept_task: Option<JoinHandle<()>>,
}

impl RootlessEgressProxy {
    pub fn start(
        sandbox_id: impl Into<String>,
        unix_sock_path: impl Into<PathBuf>,
        policy: NetworkPolicy,
        dns_backend: DnsBackend,
        public_nat_overrides: BTreeMap<SocketAddr, SocketAddr>,
    ) -> NetResult<Self> {
        let sandbox_id = sandbox_id.into();
        let sock_path = unix_sock_path.into();
        if sock_path.exists() {
            let _ = fs::remove_file(&sock_path);
        }
        if let Some(parent) = sock_path.parent() {
            fs::create_dir_all(parent)?;
        }

        let listener = UnixListener::bind(&sock_path)?;
        let audit_events = Arc::new(Mutex::new(Vec::new()));
        let tx_bytes = Arc::new(AtomicU64::new(0));
        let rx_bytes = Arc::new(AtomicU64::new(0));
        let allowed_conns = Arc::new(AtomicU64::new(0));
        let blocked_conns = Arc::new(AtomicU64::new(0));
        let active_conns = Arc::new(AtomicUsize::new(0));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let audit_c = Arc::clone(&audit_events);
        let tx_c = Arc::clone(&tx_bytes);
        let rx_c = Arc::clone(&rx_bytes);
        let allow_c = Arc::clone(&allowed_conns);
        let block_c = Arc::clone(&blocked_conns);
        let active_c = Arc::clone(&active_conns);
        let nat_arc = Arc::new(public_nat_overrides);

        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        let sbx = sandbox_id.clone();
                        let pol = policy.clone();
                        let dns = dns_backend.clone();
                        let nat = Arc::clone(&nat_arc);
                        let aud = Arc::clone(&audit_c);
                        let tx = Arc::clone(&tx_c);
                        let rx = Arc::clone(&rx_c);
                        let al = Arc::clone(&allow_c);
                        let bl = Arc::clone(&block_c);
                        let ac = Arc::clone(&active_c);

                        tokio::spawn(async move {
                            let _ = handle_proxy_client(
                                stream, sbx, pol, dns, nat, aud, tx, rx, al, bl, ac,
                            )
                            .await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            sock_path,
            audit_events,
            tx_bytes,
            rx_bytes,
            allowed_conns,
            blocked_conns,
            active_conns,
            shutdown_tx: Some(shutdown_tx),
            accept_task: Some(accept_task),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.sock_path
    }

    pub fn audit_log(&self) -> Vec<SecurityAuditEvent> {
        self.audit_events
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    pub fn traffic_snapshot(&self) -> EgressTrafficSnapshot {
        EgressTrafficSnapshot {
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            total_allowed_conns: self.allowed_conns.load(Ordering::Relaxed),
            total_blocked_conns: self.blocked_conns.load(Ordering::Relaxed),
            active_conns: self.active_conns.load(Ordering::Relaxed),
        }
    }

    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(jh) = self.accept_task.take() {
            let _ = jh.await;
        }
        if self.sock_path.exists() {
            let _ = fs::remove_file(&self.sock_path);
        }
    }
}

impl Drop for RootlessEgressProxy {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(jh) = self.accept_task.take() {
            jh.abort();
        }
        if self.sock_path.exists() {
            let _ = fs::remove_file(&self.sock_path);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn handle_proxy_client(
    stream: UnixStream,
    sandbox_id: String,
    policy: NetworkPolicy,
    dns_backend: DnsBackend,
    nat_overrides: Arc<BTreeMap<SocketAddr, SocketAddr>>,
    audit_events: Arc<Mutex<Vec<SecurityAuditEvent>>>,
    tx_bytes: Arc<AtomicU64>,
    rx_bytes: Arc<AtomicU64>,
    allowed_conns: Arc<AtomicU64>,
    blocked_conns: Arc<AtomicU64>,
    active_conns: Arc<AtomicUsize>,
) -> NetResult<()> {
    let mut reader = BufReader::new(stream);
    let mut req_line = String::new();
    let n = reader.read_line(&mut req_line).await?;
    if n == 0 {
        return Ok(());
    }

    // Consume HTTP headers until blank `\r\n`.
    loop {
        let mut hdr = String::new();
        let hn = reader.read_line(&mut hdr).await?;
        if hn == 0 || hdr == "\r\n" || hdr == "\n" {
            break;
        }
    }

    // Expect `CONNECT host:port HTTP/1.1`
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let authority = parts.next().unwrap_or("");
    let mut client = reader.into_inner();

    if !method.eq_ignore_ascii_case("CONNECT") {
        client
            .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            .await?;
        return Ok(());
    }

    let Some((host, port_s)) = authority.rsplit_once(':') else {
        client
            .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            .await?;
        return Ok(());
    };
    let host = host.trim_matches(['[', ']']).to_string();
    let Ok(port) = port_s.parse::<u16>() else {
        client
            .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            .await?;
        return Ok(());
    };

    // Enforce concurrent connection & byte ceiling before resolving/connecting!
    if let NetworkPolicy::FilteredEgress(ref eg) = policy {
        let cur = active_conns.load(Ordering::Relaxed);
        let used = tx_bytes.load(Ordering::Relaxed) + rx_bytes.load(Ordering::Relaxed);
        if cur >= eg.max_concurrent_conns || used >= eg.max_egress_bytes {
            blocked_conns.fetch_add(1, Ordering::Relaxed);
            record_audit(
                &audit_events,
                &sandbox_id,
                &host,
                "0.0.0.0",
                port,
                BlockCategory::EgressQuotaExceeded,
                "concurrent connection or egress byte quota exceeded",
            );
            client
                .write_all(b"HTTP/1.1 429 Too Many Requests\r\nX-Aegis-Block: Quota\r\n\r\n")
                .await?;
            return Ok(());
        }
    }

    // Resolve destination IP(s) right before connection evaluation (defeats DNS rebinding!).
    let resolved_ips = resolve_target_ips(&host, port, &dns_backend).await?;
    if resolved_ips.is_empty() {
        client
            .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            .await?;
        return Ok(());
    }

    for ip in &resolved_ips {
        let decision = evaluate_egress_target(&policy, &host, *ip, port);
        if !decision.allowed {
            let cat = decision.category.unwrap_or(BlockCategory::DomainNotAllowed);
            blocked_conns.fetch_add(1, Ordering::Relaxed);
            record_audit(
                &audit_events,
                &sandbox_id,
                &host,
                &ip.to_string(),
                port,
                cat.clone(),
                &decision.reason,
            );
            let resp = format!(
                "HTTP/1.1 403 Forbidden\r\nX-Aegis-Block: {cat:?}\r\nContent-Length: 0\r\n\r\n"
            );
            client.write_all(resp.as_bytes()).await?;
            return Err(NetError::FirewallBlocked {
                category: cat,
                reason: decision.reason,
            });
        }
    }

    // All resolved IPs passed strict SSRF/IMDS/DNS-rebinding verification!
    let chosen_addr = SocketAddr::new(resolved_ips[0], port);
    let dial_addr = nat_overrides
        .get(&chosen_addr)
        .copied()
        .unwrap_or(chosen_addr);

    let mut upstream = match TcpStream::connect(dial_addr).await {
        Ok(s) => s,
        Err(_) => {
            client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                .await?;
            return Ok(());
        }
    };

    allowed_conns.fetch_add(1, Ordering::Relaxed);
    active_conns.fetch_add(1, Ordering::Relaxed);
    client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;

    let max_budget = match policy {
        NetworkPolicy::FilteredEgress(ref eg) => eg.max_egress_bytes,
        NetworkPolicy::Isolated => 0,
    };

    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = upstream.split();

    let mut c2u = [0u8; 4096];
    let mut u2c = [0u8; 4096];

    loop {
        tokio::select! {
            n_res = cr.read(&mut c2u) => {
                let Ok(n) = n_res else { break; };
                if n == 0 { break; }
                let prev = tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                if prev + (n as u64) > max_budget {
                    break;
                }
                if uw.write_all(&c2u[..n]).await.is_err() { break; }
            }
            n_res = ur.read(&mut u2c) => {
                let Ok(n) = n_res else { break; };
                if n == 0 { break; }
                rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                if cw.write_all(&u2c[..n]).await.is_err() { break; }
            }
        }
    }

    active_conns.fetch_sub(1, Ordering::Relaxed);
    Ok(())
}

fn record_audit(
    log: &Arc<Mutex<Vec<SecurityAuditEvent>>>,
    sandbox_id: &str,
    domain: &str,
    ip: &str,
    port: u16,
    category: BlockCategory,
    detail: &str,
) {
    let mut g = log.lock().unwrap_or_else(|p| p.into_inner());
    g.push(SecurityAuditEvent {
        sandbox_id: sandbox_id.to_string(),
        domain: domain.to_string(),
        resolved_ip: ip.to_string(),
        port,
        category,
        detail: detail.to_string(),
    });
}

async fn resolve_target_ips(host: &str, port: u16, backend: &DnsBackend) -> NetResult<Vec<IpAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    match backend {
        DnsBackend::SystemResolver => {
            let addrs = tokio::net::lookup_host((host, port)).await?;
            Ok(addrs.map(|sa| sa.ip()).collect())
        }
        DnsBackend::CustomUdpDns(dns_server) => query_udp_dns_a(host, *dns_server).await,
    }
}

/// Encodes a minimal RFC 1035 UDP DNS `A` query (`QTYPE = 1`, `QCLASS = 1`) and parses `A` records!
pub async fn query_udp_dns_a(domain: &str, dns_server: SocketAddr) -> NetResult<Vec<IpAddr>> {
    let sock = UdpSocket::bind("127.0.0.1:0").await?;
    let pkt = build_dns_a_query_packet(0xAE61, domain)?;
    sock.send_to(&pkt, dns_server).await?;

    let mut rx = [0u8; 512];
    let (n, _) = tokio::time::timeout(std::time::Duration::from_secs(2), sock.recv_from(&mut rx))
        .await
        .map_err(|_| NetError::Protocol("DNS UDP query timeout".to_string()))??;
    parse_dns_a_response_packet(&rx[..n])
}

pub fn build_dns_a_query_packet(tx_id: u16, domain: &str) -> NetResult<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&tx_id.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query + RD
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0

    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(NetError::Protocol(format!("invalid DNS label `{label}`")));
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0); // Root label
    out.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A (1)
    out.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN (1)
    Ok(out)
}

pub fn parse_dns_a_response_packet(pkt: &[u8]) -> NetResult<Vec<IpAddr>> {
    if pkt.len() < 12 {
        return Err(NetError::Protocol("DNS response < 12 bytes".to_string()));
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;

    let mut pos = 12usize;
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        pos += 4;
        if pos > pkt.len() {
            return Err(NetError::Protocol("truncated DNS question".to_string()));
        }
    }

    let mut ips = Vec::with_capacity(ancount);
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return Err(NetError::Protocol(
                "truncated DNS answer header".to_string(),
            ));
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return Err(NetError::Protocol("truncated DNS RDATA".to_string()));
        }
        if rtype == 1 && rdlen == 4 {
            ips.push(IpAddr::V4(Ipv4Addr::new(
                pkt[pos],
                pkt[pos + 1],
                pkt[pos + 2],
                pkt[pos + 3],
            )));
        }
        pos += rdlen;
    }
    Ok(ips)
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> NetResult<usize> {
    while pos < pkt.len() {
        let len = pkt[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 2 > pkt.len() {
                return Err(NetError::Protocol("truncated DNS pointer".to_string()));
            }
            return Ok(pos + 2);
        }
        pos += 1 + (len as usize);
    }
    Err(NetError::Protocol("unterminated DNS QNAME".to_string()))
}
