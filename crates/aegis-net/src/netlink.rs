//! Pure-Rust Binary Linux `NETLINK_ROUTE` Client (`RTM_NEWLINK`, `RTM_DELLINK`,
//! `RTM_NEWADDR`, `RTM_NEWROUTE`, `veth` peer creation, and `IFLA_NET_NS_FD` migration).
//!
//! Zero external netlink crates and zero `ip` CLI shell-outs.

use std::fs;
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicU32, Ordering};

use aegis_sys::syscall::open_netlink_route_socket;

use crate::error::{NetError, NetResult};

const NLMSG_ERROR: u16 = 2;

const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_NEWADDR: u16 = 20;
const RTM_NEWROUTE: u16 = 24;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_EXCL: u16 = 0x0200;
const NLM_F_CREATE: u16 = 0x0400;

const IFF_UP: u32 = 0x0001;

const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINKINFO: u16 = 18;
const IFLA_NET_NS_FD: u16 = 28;

const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const VETH_INFO_PEER: u16 = 1;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

const RT_TABLE_MAIN: u8 = 254;
const RTPROT_STATIC: u8 = 4;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RTN_UNICAST: u8 = 1;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;

static NL_SEQ: AtomicU32 = AtomicU32::new(1);

/// Encodes a 4-byte aligned Netlink TLV attribute (`nlattr`).
pub fn encode_nlattr(rta_type: u16, payload: &[u8]) -> Vec<u8> {
    let unaligned_len = 4 + payload.len();
    let aligned_len = unaligned_len.div_ceil(4) * 4;
    let mut buf = vec![0u8; aligned_len];
    buf[0..2].copy_from_slice(&(unaligned_len as u16).to_ne_bytes());
    buf[2..4].copy_from_slice(&rta_type.to_ne_bytes());
    buf[4..4 + payload.len()].copy_from_slice(payload);
    buf
}

fn encode_cstr_attr(rta_type: u16, s: &str) -> Vec<u8> {
    let mut nul = Vec::with_capacity(s.len() + 1);
    nul.extend_from_slice(s.as_bytes());
    nul.push(0);
    encode_nlattr(rta_type, &nul)
}

fn encode_ifinfomsg(ifi_index: i32, ifi_flags: u32, ifi_change: u32) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[4..8].copy_from_slice(&ifi_index.to_ne_bytes());
    b[8..12].copy_from_slice(&ifi_flags.to_ne_bytes());
    b[12..16].copy_from_slice(&ifi_change.to_ne_bytes());
    b
}

fn wrap_nlmsg(nlmsg_type: u16, nlmsg_flags: u16, body: &[u8]) -> (u32, Vec<u8>) {
    let seq = NL_SEQ.fetch_add(1, Ordering::Relaxed);
    let total_len = (16 + body.len()).div_ceil(4) * 4;
    let mut pkt = vec![0u8; total_len];
    pkt[0..4].copy_from_slice(&(total_len as u32).to_ne_bytes());
    pkt[4..6].copy_from_slice(&nlmsg_type.to_ne_bytes());
    pkt[6..8].copy_from_slice(&nlmsg_flags.to_ne_bytes());
    pkt[8..12].copy_from_slice(&seq.to_ne_bytes());
    pkt[12..16].copy_from_slice(&0u32.to_ne_bytes());
    pkt[16..16 + body.len()].copy_from_slice(body);
    (seq, pkt)
}

/// Sends a single `NLM_F_REQUEST | NLM_F_ACK` Netlink frame and validates the kernel `NLMSG_ERROR` ACK.
pub fn netlink_route_request(nlmsg_type: u16, extra_flags: u16, body: &[u8]) -> NetResult<()> {
    let owned_sock = open_netlink_route_socket()?;
    let mut sock_file = fs::File::from(owned_sock);
    let (_seq, pkt) = wrap_nlmsg(nlmsg_type, NLM_F_REQUEST | NLM_F_ACK | extra_flags, body);

    sock_file.write_all(&pkt)?;

    let mut rx = [0u8; 4096];
    let n = sock_file.read(&mut rx)?;
    if n < 20 {
        return Err(NetError::Protocol(format!(
            "short NETLINK_ROUTE reply ({n} bytes)"
        )));
    }
    let msg_type = u16::from_ne_bytes([rx[4], rx[5]]);
    if msg_type == NLMSG_ERROR {
        let code = i32::from_ne_bytes([rx[16], rx[17], rx[18], rx[19]]);
        if code < 0 {
            let errno = -code;
            return Err(NetError::NetlinkAck {
                errno,
                message: std::io::Error::from_raw_os_error(errno).to_string(),
            });
        }
    }
    Ok(())
}

/// Resolves an interface's kernel `ifindex` from `/sys/class/net/<ifname>/ifindex` (or fallback `lo = 1`).
pub fn lookup_ifindex(ifname: &str) -> NetResult<i32> {
    let sysfs_path = format!("/sys/class/net/{ifname}/ifindex");
    if let Ok(s) = fs::read_to_string(&sysfs_path) {
        if let Ok(idx) = s.trim().parse::<i32>() {
            if idx > 0 {
                return Ok(idx);
            }
        }
    }
    if ifname == "lo" {
        return Ok(1);
    }
    Err(NetError::InterfaceNotFound(ifname.to_string()))
}

/// Brings interface `ifname` UP (`IFF_UP`) and optionally sets its MTU via `RTM_NEWLINK`.
pub fn set_link_up(ifname: &str, mtu: Option<u32>) -> NetResult<()> {
    let mut body = Vec::with_capacity(48);
    if let Ok(idx) = lookup_ifindex(ifname) {
        body.extend_from_slice(&encode_ifinfomsg(idx, IFF_UP, IFF_UP));
    } else {
        body.extend_from_slice(&encode_ifinfomsg(0, IFF_UP, IFF_UP));
        body.extend_from_slice(&encode_cstr_attr(IFLA_IFNAME, ifname));
    }
    if let Some(m) = mtu {
        body.extend_from_slice(&encode_nlattr(IFLA_MTU, &m.to_ne_bytes()));
    }
    netlink_route_request(RTM_NEWLINK, 0, &body)
}

/// Creates a `veth` pair `(host_ifname, guest_ifname)` and optionally places `guest_ifname`
/// directly into `guest_netns_fd` at creation time (`IFLA_NET_NS_FD`)!
pub fn create_veth_pair(
    host_ifname: &str,
    guest_ifname: &str,
    guest_netns_fd: Option<RawFd>,
) -> NetResult<()> {
    let mut peer_payload = Vec::with_capacity(64);
    peer_payload.extend_from_slice(&encode_ifinfomsg(0, 0, 0));
    peer_payload.extend_from_slice(&encode_cstr_attr(IFLA_IFNAME, guest_ifname));
    if let Some(ns_fd) = guest_netns_fd {
        peer_payload.extend_from_slice(&encode_nlattr(IFLA_NET_NS_FD, &ns_fd.to_ne_bytes()));
    }
    let veth_peer_attr = encode_nlattr(VETH_INFO_PEER, &peer_payload);
    let info_data_attr = encode_nlattr(IFLA_INFO_DATA, &veth_peer_attr);

    let mut linkinfo_inner = encode_cstr_attr(IFLA_INFO_KIND, "veth");
    linkinfo_inner.extend_from_slice(&info_data_attr);
    let linkinfo_attr = encode_nlattr(IFLA_LINKINFO, &linkinfo_inner);

    let mut body = Vec::with_capacity(32 + linkinfo_attr.len());
    body.extend_from_slice(&encode_ifinfomsg(0, 0, 0));
    body.extend_from_slice(&encode_cstr_attr(IFLA_IFNAME, host_ifname));
    body.extend_from_slice(&linkinfo_attr);

    netlink_route_request(RTM_NEWLINK, NLM_F_CREATE | NLM_F_EXCL, &body)
}

/// Assigns an IPv4 CIDR address (`ip/prefix_len`) to `ifname` via `RTM_NEWADDR`.
pub fn add_ipv4_address(ifname: &str, ip: Ipv4Addr, prefix_len: u8) -> NetResult<()> {
    let idx = lookup_ifindex(ifname)? as u32;
    let mut body = Vec::with_capacity(32);
    // struct ifaddrmsg (8 bytes)
    body.push(libc::AF_INET as u8);
    body.push(prefix_len);
    body.push(0); // ifa_flags
    body.push(RT_SCOPE_UNIVERSE);
    body.extend_from_slice(&idx.to_ne_bytes());

    let octets = ip.octets();
    body.extend_from_slice(&encode_nlattr(IFA_LOCAL, &octets));
    body.extend_from_slice(&encode_nlattr(IFA_ADDRESS, &octets));

    netlink_route_request(RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, &body)
}

/// Installs an IPv4 default gateway route (`0.0.0.0/0 via gateway dev ifname`) via `RTM_NEWROUTE`.
pub fn add_default_route_ipv4(ifname: &str, gateway: Ipv4Addr) -> NetResult<()> {
    let idx = lookup_ifindex(ifname)? as u32;
    let mut body = Vec::with_capacity(36);
    // struct rtmsg (12 bytes)
    body.push(libc::AF_INET as u8);
    body.push(0); // rtm_dst_len = 0 (`0.0.0.0/0`)
    body.push(0); // rtm_src_len
    body.push(0); // rtm_tos
    body.push(RT_TABLE_MAIN);
    body.push(RTPROT_STATIC);
    body.push(RT_SCOPE_UNIVERSE);
    body.push(RTN_UNICAST);
    body.extend_from_slice(&0u32.to_ne_bytes()); // rtm_flags

    body.extend_from_slice(&encode_nlattr(RTA_GATEWAY, &gateway.octets()));
    body.extend_from_slice(&encode_nlattr(RTA_OIF, &idx.to_ne_bytes()));

    netlink_route_request(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &body)
}

/// Deletes network interface `ifname` via `RTM_DELLINK`.
pub fn delete_link(ifname: &str) -> NetResult<()> {
    let mut body = Vec::with_capacity(36);
    body.extend_from_slice(&encode_ifinfomsg(0, 0, 0));
    body.extend_from_slice(&encode_cstr_attr(IFLA_IFNAME, ifname));
    netlink_route_request(RTM_DELLINK, 0, &body)
}
