//! Error types for `aegis-sys`.

use thiserror::Error;

/// Unified kernel & validator error returned by `aegis-sys`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SysError {
    #[error("syscall `{syscall}` failed with errno {errno} ({message})")]
    Syscall {
        syscall: &'static str,
        errno: i32,
        message: String,
    },

    #[error("sandbox init failed at stage {stage} with errno {errno} ({message})")]
    InitSetup {
        stage: u16,
        errno: i32,
        message: String,
    },

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("kernel resource leak detected: {0}")]
    ResourceLeak(String),

    #[error("cBPF compiler/verifier error: {0}")]
    Bpf(String),
}

impl SysError {
    pub fn from_errno(syscall: &'static str, errno: i32) -> Self {
        let message = std::io::Error::from_raw_os_error(errno).to_string();
        Self::Syscall {
            syscall,
            errno,
            message,
        }
    }

    pub fn last_os_error(syscall: &'static str) -> Self {
        let err = std::io::Error::last_os_error();
        let errno = err.raw_os_error().unwrap_or(22);
        Self::Syscall {
            syscall,
            errno,
            message: err.to_string(),
        }
    }

    pub fn errno(&self) -> Option<i32> {
        match self {
            Self::Syscall { errno, .. } | Self::InitSetup { errno, .. } => Some(*errno),
            _ => None,
        }
    }

    pub fn is_permission_denied(&self) -> bool {
        matches!(self.errno(), Some(1 | 13))
    }

    pub fn is_not_supported(&self) -> bool {
        matches!(self.errno(), Some(38 | 95 | 524))
    }
}

pub type SysResult<T> = Result<T, SysError>;
