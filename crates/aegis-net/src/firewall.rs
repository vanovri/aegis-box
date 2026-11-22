//! Cloud IMDS (`169.254.169.254`), Private LAN (`RFC1918`), Loopback, and DNS-Rebinding Firewall
//! + Classic BPF (`cBPF`) L2/L3 socket packet filter compiler.
//!
//! 100% platform-independent (`linux` + `wasm32-unknown-unknown` for M09 WASM Studio).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aegis_sys::seccomp::SockFilter;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressPolicy {
    /// Wildcard domain allowlist (e.g., `["*.crates.io", "api.github.com"]`).
    /// Empty means no domains are permitted unless `allow_any_public_domain` is set.
    pub allow_domains: Vec<String>,
    pub allow_any_public_domain: bool,
    pub allowed_ports: Vec<u16>,
    pub max_egress_bytes: u64,
    pub max_concurrent_conns: usize,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        Self {
            allow_domains: Vec::new(),
            allow_any_public_domain: false,
            allowed_ports: vec![80, 443],
            max_egress_bytes: 16 * 1024 * 1024,
            max_concurrent_conns: 16,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkPolicy {
    /// `CLONE_NEWNET` with `lo` (`127.0.0.1/8`) only — zero NICs, zero external reachability.
    Isolated,
    /// Controlled egress enforcing domain allowlists + post-DNS IP CIDR SSRF firewall.
    FilteredEgress(EgressPolicy),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BlockCategory {
    IsolatedNamespaceDeny,
    CloudMetadataImds,
    LoopbackOrUnspecified,
    PrivateLanRfc1918,
    CarrierGradeNatOrReserved,
    MulticastOrBroadcast,
    DomainNotAllowed,
    PortNotAllowed,
    DnsRebindingDetected,
    EgressQuotaExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallDecision {
    pub allowed: bool,
    pub category: Option<BlockCategory>,
    pub reason: String,
    pub normalized_domain: String,
    pub evaluated_ip: String,
    pub port: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityAuditEvent {
    pub sandbox_id: String,
    pub domain: String,
    pub resolved_ip: String,
    pub port: u16,
    pub category: BlockCategory,
    pub detail: String,
}

/// Classifies whether `ip` falls inside any mandatory blocked SSRF / IMDS / Private CIDR range.
/// Unwraps IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) first so `::ffff:169.254.169.254` cannot bypass IPv4 rules!
pub fn classify_forbidden_ip(ip: IpAddr) -> Option<(BlockCategory, &'static str)> {
    match ip {
        IpAddr::V4(v4) => classify_forbidden_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return classify_forbidden_ipv4(mapped_v4);
            }
            classify_forbidden_ipv6(v6)
        }
    }
}

pub fn classify_forbidden_ipv4(ip: Ipv4Addr) -> Option<(BlockCategory, &'static str)> {
    let o = ip.octets();
    let u = u32::from_be_bytes(o);

    // 169.254.0.0/16 — Link-Local & AWS/GCP/Azure/Alibaba Cloud IMDS (`169.254.169.254`)
    if (u & 0xFFFF_0000) == 0xA9FE_0000 {
        return Some((
            BlockCategory::CloudMetadataImds,
            "blocked Link-Local / Cloud IMDS range 169.254.0.0/16",
        ));
    }
    // 127.0.0.0/8 or 0.0.0.0/8
    if o[0] == 127 || o[0] == 0 {
        return Some((
            BlockCategory::LoopbackOrUnspecified,
            "blocked loopback/unspecified range 127.0.0.0/8 or 0.0.0.0/8",
        ));
    }
    // RFC1918 Private Networks: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    if o[0] == 10 || (u & 0xFFF0_0000) == 0xAC10_0000 || (u & 0xFFFF_0000) == 0xC0A8_0000 {
        return Some((
            BlockCategory::PrivateLanRfc1918,
            "blocked RFC1918 private network (10/8, 172.16/12, 192.168/16)",
        ));
    }
    // Carrier-Grade NAT 100.64.0.0/10 (also used by Alibaba/Tailscale internal metadata `100.100.100.200`!)
    if (u & 0xFFC0_0000) == 0x6440_0000 {
        return Some((
            BlockCategory::CarrierGradeNatOrReserved,
            "blocked CGNAT / internal metadata range 100.64.0.0/10",
        ));
    }
    // Benchmarking 198.18.0.0/15 & IETF protocol assignments 192.0.0.0/24
    if (u & 0xFFFE_0000) == 0xC612_0000 || (u & 0xFFFF_FF00) == 0xC000_0000 {
        return Some((
            BlockCategory::CarrierGradeNatOrReserved,
            "blocked reserved special-purpose IPv4 range",
        ));
    }
    // Multicast 224.0.0.0/4 & Reserved/Broadcast 240.0.0.0/4
    if o[0] >= 224 {
        return Some((
            BlockCategory::MulticastOrBroadcast,
            "blocked multicast/reserved IPv4 >= 224.0.0.0/4",
        ));
    }
    None
}

pub fn classify_forbidden_ipv6(ip: Ipv6Addr) -> Option<(BlockCategory, &'static str)> {
    let segs = ip.segments();
    // AWS EC2 IPv6 IMDS (`fd00:ec2::254`) & Link-Local `fe80::/10`
    if (segs[0] == 0xfd00 && segs[1] == 0x0ec2 && segs[7] == 0x0254) || (segs[0] & 0xffc0) == 0xfe80
    {
        return Some((
            BlockCategory::CloudMetadataImds,
            "blocked IPv6 Link-Local / Cloud IMDS (fe80::/10 or fd00:ec2::254)",
        ));
    }
    if ip.is_loopback() || ip.is_unspecified() {
        return Some((
            BlockCategory::LoopbackOrUnspecified,
            "blocked IPv6 loopback/unspecified (::1 or ::)",
        ));
    }
    // Unique Local IPv6 `fc00::/7`
    if (segs[0] & 0xfe00) == 0xfc00 {
        return Some((
            BlockCategory::PrivateLanRfc1918,
            "blocked IPv6 Unique Local Address range fc00::/7",
        ));
    }
    if ip.is_multicast() {
        return Some((
            BlockCategory::MulticastOrBroadcast,
            "blocked IPv6 multicast ff00::/8",
        ));
    }
    None
}

/// Wildcard domain matcher supporting `"api.github.com"` and `"*.crates.io"`.
/// Note: `"*.crates.io"` matches `"static.crates.io"` and `"a.b.crates.io"`, NOT `"evilcrates.io"`.
pub fn domain_matches_pattern(domain: &str, pattern: &str) -> bool {
    let dom = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    if dom.is_empty() || pat.is_empty() {
        return false;
    }
    if pat == "*" {
        return true;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        dom.len() > suffix.len()
            && dom.ends_with(suffix)
            && dom.as_bytes()[dom.len() - suffix.len() - 1] == b'.'
    } else {
        dom == pat
    }
}

/// Evaluates an outbound connection `(domain_or_host, resolved_ip, port)` right before `connect()`.
///
/// Crucial Anti-DNS-Rebinding Law: Even when `domain` matches `allow_domains`, if DNS resolved
/// `domain` to a loopback, private RFC1918, or IMDS IP, this function **blocks** the connection
/// and flags `BlockCategory::DnsRebindingDetected` (or `CloudMetadataImds` for `169.254.*`)!
pub fn evaluate_egress_target(
    policy: &NetworkPolicy,
    domain_or_host: &str,
    resolved_ip: IpAddr,
    port: u16,
) -> FirewallDecision {
    let norm_dom = domain_or_host
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    let ip_str = resolved_ip.to_string();

    let eg = match policy {
        NetworkPolicy::Isolated => {
            return FirewallDecision {
                allowed: false,
                category: Some(BlockCategory::IsolatedNamespaceDeny),
                reason: "NetworkPolicy::Isolated forbids all external egress".to_string(),
                normalized_domain: norm_dom,
                evaluated_ip: ip_str,
                port,
            };
        }
        NetworkPolicy::FilteredEgress(eg) => eg,
    };

    if !eg.allowed_ports.is_empty() && !eg.allowed_ports.contains(&port) {
        return FirewallDecision {
            allowed: false,
            category: Some(BlockCategory::PortNotAllowed),
            reason: format!("destination port {port} is not in allowed_ports"),
            normalized_domain: norm_dom,
            evaluated_ip: ip_str,
            port,
        };
    }

    // Check resolved IP FIRST so direct IP probes AND DNS-rebinding attacks are 100% caught!
    if let Some((ip_cat, ip_reason)) = classify_forbidden_ip(resolved_ip) {
        let is_hostname = !norm_dom.is_empty() && norm_dom.parse::<IpAddr>().is_err();
        let final_cat = if is_hostname && ip_cat != BlockCategory::CloudMetadataImds {
            BlockCategory::DnsRebindingDetected
        } else {
            ip_cat
        };
        return FirewallDecision {
            allowed: false,
            category: Some(final_cat),
            reason: if is_hostname {
                format!("DNS rebinding / SSRF blocked for `{norm_dom}` -> {ip_str}: {ip_reason}")
            } else {
                format!("direct IP SSRF blocked for {ip_str}: {ip_reason}")
            },
            normalized_domain: norm_dom,
            evaluated_ip: ip_str,
            port,
        };
    }

    // Resolved IP is public; now verify domain allowlist!
    if !eg.allow_any_public_domain {
        let is_raw_ip = norm_dom.is_empty() || norm_dom.parse::<IpAddr>().is_ok();
        if is_raw_ip {
            return FirewallDecision {
                allowed: false,
                category: Some(BlockCategory::DomainNotAllowed),
                reason: format!(
                    "raw IP connection to {ip_str} forbidden when domain allowlist is active"
                ),
                normalized_domain: norm_dom,
                evaluated_ip: ip_str,
                port,
            };
        }
        let matched = eg
            .allow_domains
            .iter()
            .any(|pat| domain_matches_pattern(&norm_dom, pat));
        if !matched {
            return FirewallDecision {
                allowed: false,
                category: Some(BlockCategory::DomainNotAllowed),
                reason: format!("domain `{norm_dom}` not matched by allow_domains"),
                normalized_domain: norm_dom,
                evaluated_ip: ip_str,
                port,
            };
        }
    }

    FirewallDecision {
        allowed: true,
        category: None,
        reason: "permitted public egress".to_string(),
        normalized_domain: norm_dom,
        evaluated_ip: ip_str,
        port,
    }
}

/// Compiles a Classic BPF (`cBPF`) L2/L3 socket packet filter (`SO_ATTACH_FILTER` on host `veth`)
/// that enforces source-IP anti-spoofing and drops packets destined for `169.254.0.0/16`,
/// `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, and `224.0.0.0/4` in kernel `skb` path!
pub fn compile_veth_cbpf_firewall(guest_ipv4: Ipv4Addr) -> Vec<SockFilter> {
    const LD_H_ABS: u16 = 0x28; // BPF_LD | BPF_H | BPF_ABS
    const LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
    const ALU_AND_K: u16 = 0x54; // BPF_ALU | BPF_AND | BPF_K
    const JMP_JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
    const JMP_JGE_K: u16 = 0x35; // BPF_JMP | BPF_JGE | BPF_K
    const RET_K: u16 = 0x06; // BPF_RET | BPF_K

    let guest_u32 = u32::from_be_bytes(guest_ipv4.octets());

    // Exact 22-instruction DAG:
    //  0: LD_H [12]                 ; EtherType
    //  1: JEQ #0x0806 ? +1 : +3     ; ARP -> pc 3; else -> pc 5
    //  2: (unused — wait let's keep dense indices 0..20!)
    vec![
        // 0: Load EtherType @ offset 12
        SockFilter::stmt(LD_H_ABS, 12),
        // 1: If ARP (0x0806) -> pc 2, else -> pc 5
        SockFilter::jump(JMP_JEQ_K, 0x0806, 0, 3),
        // 2: ARP: Load Sender Protocol Address (SPA) @ offset 28 (14 eth + 14 arp)
        SockFilter::stmt(LD_W_ABS, 28),
        // 3: SPA == guest_ipv4 ? ALLOW (pc 19) : DROP (pc 20)
        SockFilter::jump(JMP_JEQ_K, guest_u32, 15, 16),
        // 4: Unreachable guard -> DROP (pc 20)
        SockFilter::stmt(RET_K, 0),
        // 5: Must be IPv4 (0x0800), else DROP (pc 20)
        SockFilter::jump(JMP_JEQ_K, 0x0800, 0, 14),
        // 6: IPv4 Source IP @ offset 26 (14 eth + 12 ip.saddr)
        SockFilter::stmt(LD_W_ABS, 26),
        // 7: Enforce anti-spoofing `saddr == guest_u32`, else DROP (pc 20)
        SockFilter::jump(JMP_JEQ_K, guest_u32, 0, 12),
        // 8: Load Destination IP @ offset 30 (14 eth + 16 ip.daddr)
        SockFilter::stmt(LD_W_ABS, 30),
        // 9: Block multicast/broadcast `>= 224.0.0.0` (0xE000_0000) -> DROP (pc 20)
        SockFilter::jump(JMP_JGE_K, 0xE000_0000, 10, 0),
        // 10: Check `/8` blocks (`127.0.0.0/8` & `10.0.0.0/8`): `A & 0xFF00_0000`
        SockFilter::stmt(ALU_AND_K, 0xFF00_0000),
        // 11: If 127.0.0.0/8 -> DROP (pc 20)
        SockFilter::jump(JMP_JEQ_K, 0x7F00_0000, 8, 0),
        // 12: If 10.0.0.0/8 -> DROP (pc 20)
        SockFilter::jump(JMP_JEQ_K, 0x0A00_0000, 7, 0),
        // 13: Reload `daddr` @ offset 30 for `/16` & `/12` checks
        SockFilter::stmt(LD_W_ABS, 30),
        // 14: `A & 0xFFFF_0000`
        SockFilter::stmt(ALU_AND_K, 0xFFFF_0000),
        // 15: Block Cloud IMDS `169.254.0.0/16` (0xA9FE_0000) -> DROP (pc 20)
        SockFilter::jump(JMP_JEQ_K, 0xA9FE_0000, 4, 0),
        // 16: Block `192.168.0.0/16` (0xC0A8_0000) -> DROP (pc 20)
        SockFilter::jump(JMP_JEQ_K, 0xC0A8_0000, 3, 0),
        // 17: `A & 0xFFF0_0000` (since 0xFFF0_0000 is subset of 0xFFFF_0000 already in A!)
        SockFilter::stmt(ALU_AND_K, 0xFFF0_0000),
        // 18: Block `172.16.0.0/12` (0xAC10_0000) -> DROP (pc 20), else ALLOW (pc 19)
        SockFilter::jump(JMP_JEQ_K, 0xAC10_0000, 1, 0),
        // 19: ALLOW packet (`0x0004_0000` max snaplen)
        SockFilter::stmt(RET_K, 0x0004_0000),
        // 20: DROP packet (`0`)
        SockFilter::stmt(RET_K, 0),
    ]
}
