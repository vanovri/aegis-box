# M05 Kernel Design & Threat Specification — `crates/aegis-net`

## 1. Scope & Security Objectives
`aegis-net` implements pure-Rust binary Linux Netlink (`NETLINK_ROUTE`), dual-mode sandbox networking (`veth` point-to-point kernel routing + rootless `AF_UNIX` spliced TCP/DNS micro-proxy), socket-level `cBPF` packet filtering (`SO_ATTACH_FILTER`), and default-deny Cloud IMDS / Private LAN / DNS-Rebinding SSRF prevention.

`#![deny(unsafe_code)]` is enforced across `aegis-net`; zero external shells (`ip`, `iptables`, `nft`) or netlink crates (`rtnetlink`, `netlink-packet-route`) are used.

## 2. Binary `NETLINK_ROUTE` Framing (`netlink.rs`)
All messages use native-endian 4-byte `NLA_ALIGNTO` alignment over `AF_NETLINK` (`SOCK_RAW | SOCK_CLOEXEC`, `NETLINK_ROUTE = 0`) with `NLM_F_REQUEST | NLM_F_ACK`:

```rust
#[repr(C)]
pub struct NlMsgHdr {
    pub nlmsg_len: u32,
    pub nlmsg_type: u16,  // RTM_NEWLINK (16), RTM_DELLINK (17), RTM_NEWADDR (20), RTM_NEWROUTE (24)
    pub nlmsg_flags: u16, // NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL
    pub nlmsg_seq: u32,
    pub nlmsg_pid: u32,
} // 16 bytes
```

Supported native kernel operations:
1. `set_link_up(ifindex, mtu)` (`RTM_NEWLINK`, `IFF_UP`, `IFLA_MTU`).
2. `create_veth_pair(host_if, guest_if, guest_netns_fd)` (`RTM_NEWLINK` nested `IFLA_LINKINFO -> IFLA_INFO_KIND("veth") -> IFLA_INFO_DATA -> VETH_INFO_PEER(ifinfomsg + IFLA_IFNAME + IFLA_NET_NS_FD)`).
3. `add_ipv4_addr(ifindex, addr, prefix_len)` (`RTM_NEWADDR`, `IFA_LOCAL` + `IFA_ADDRESS`).
4. `add_default_gateway_v4(ifindex, gateway_ip)` (`RTM_NEWROUTE`, `RTN_UNICAST`, `RTA_GATEWAY`, `RTA_OIF`).
5. `delete_link(ifname)` (`RTM_DELLINK`) on sandbox teardown.

## 3. Anti-SSRF, Private LAN & DNS-Rebinding Firewall (`firewall.rs`)
Every outbound socket and DNS A/AAAA resolution is checked against mandatory blocked CIDR ranges **after** DNS resolution and **immediately prior** to `TcpStream::connect(resolved_socket_addr)`:
- Cloud Metadata / Link-Local: `169.254.0.0/16` (AWS/GCP/Azure/Alibaba `169.254.169.254`), `fe80::/10`, `fd00:ec2::254/128`.
- Loopback & Unspecified: `127.0.0.0/8`, `0.0.0.0/8`, `::1/128`, `::/128`.
- RFC 1918 Private LAN: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7`.
- Carrier-Grade NAT & Shared: `100.64.0.0/10`, Benchmarking `198.18.0.0/15`, Multicast `224.0.0.0/4` / `ff00::/8`.
- IPv4-mapped IPv6 (`::ffff:169.254.169.254`, `::ffff:127.0.0.1`) unwrapped and checked against all IPv4 rules so `::ffff:` encoding bypasses are impossible!
- Domain wildcard allowlist (`allow_domains`, e.g., `["*.crates.io", "api.github.com"]`), `max_egress_bytes`, and `max_concurrent_conns`.
- Classic BPF (`cBPF`) L2/L3 packet filter generator (`compile_veth_cbpf_firewall`) dropping non-IPv4/ARP frames, spoofed source IPs, and packets destined for `169.254.0.0/16`, `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, or `192.168.0.0/16` in kernel `skb` path via `SO_ATTACH_FILTER`.
