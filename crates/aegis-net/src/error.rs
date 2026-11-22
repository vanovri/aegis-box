//! Error types for `aegis-net`.

use aegis_sys::SysError;
use thiserror::Error;

use crate::firewall::BlockCategory;

#[derive(Debug, Error)]
pub enum NetError {
    #[error("syscall error: {0}")]
    Sys(#[from] SysError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("NETLINK_ROUTE kernel error errno {errno}: {message}")]
    NetlinkAck { errno: i32, message: String },

    #[error("network interface `{0}` not found")]
    InterfaceNotFound(String),

    #[error("egress blocked ({category:?}): {reason}")]
    FirewallBlocked {
        category: BlockCategory,
        reason: String,
    },

    #[error("protocol error: {0}")]
    Protocol(String),
}

pub type NetResult<T> = Result<T, NetError>;
