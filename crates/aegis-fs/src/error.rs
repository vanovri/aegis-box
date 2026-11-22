//! Error types for `aegis-fs`.

use aegis_sys::SysError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum FsError {
    #[error("syscall error: {0}")]
    Sys(#[from] SysError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("hostile archive quarantine violation: {0}")]
    HostileArchive(String),

    #[error("path escape or resolution violation: {0}")]
    PathEscape(String),

    #[error("layer digest `{0}` not found in content-addressable store")]
    LayerNotFound(String),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

pub type FsResult<T> = Result<T, FsError>;
