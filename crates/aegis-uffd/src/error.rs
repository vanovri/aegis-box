//! Error types for `aegis-uffd`.

use aegis_sys::SysError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum UffdError {
    #[error("syscall error: {0}")]
    Sys(#[from] SysError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("corrupt .asnap snapshot header or metadata: {0}")]
    CorruptSnapshot(String),

    #[error("CRC32C integrity failure at vaddr {vaddr:#x}: expected {expected:#010x}, computed {computed:#010x}")]
    PageIntegrityFailure {
        vaddr: u64,
        expected: u32,
        computed: u32,
    },

    #[error("LZ4 decompression failed at vaddr {vaddr:#x}: {reason}")]
    Lz4Decode { vaddr: u64, reason: String },

    #[error("missing parent snapshot `{0}` in incremental chain")]
    MissingParentSnapshot(String),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

pub type UffdResult<T> = Result<T, UffdError>;
