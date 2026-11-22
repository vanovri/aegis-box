//! `aegis-net`: Pure-Rust Binary `NETLINK_ROUTE` Engine, Rootless Spliced Micro-Proxy,
//! `cBPF` Packet Filter, and Cloud IMDS / RFC1918 / DNS-Rebinding SSRF Firewall.

#![deny(unsafe_code)]

pub mod error;
pub mod firewall;

#[cfg(target_os = "linux")]
pub mod netlink;
#[cfg(target_os = "linux")]
pub mod slirp_proxy;

pub use error::{NetError, NetResult};
pub use firewall::{
    classify_forbidden_ip, classify_forbidden_ipv4, classify_forbidden_ipv6,
    compile_veth_cbpf_firewall, domain_matches_pattern, evaluate_egress_target, BlockCategory,
    EgressPolicy, FirewallDecision, NetworkPolicy, SecurityAuditEvent,
};

#[cfg(target_os = "linux")]
pub use netlink::{
    add_default_route_ipv4, add_ipv4_address, create_veth_pair, delete_link, encode_nlattr,
    lookup_ifindex, netlink_route_request, set_link_up,
};
#[cfg(target_os = "linux")]
pub use slirp_proxy::{
    build_dns_a_query_packet, parse_dns_a_response_packet, query_udp_dns_a, DnsBackend,
    EgressTrafficSnapshot, RootlessEgressProxy,
};
