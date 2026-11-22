//! Classic BPF (`cBPF`) instruction encodings and `seccomp_data` ABI definitions.
//!
//! 100% platform-independent (`no libc` required) so identical bytecode compiles
//! on Linux kernels and inside `wasm32-unknown-unknown` (`aegis-wasm`).

use serde::{Deserialize, Serialize};

// Classic BPF instruction classes & modes (Linux `linux/filter.h`).
pub const BPF_LD: u16 = 0x00;
pub const BPF_LDX: u16 = 0x01;
pub const BPF_ST: u16 = 0x02;
pub const BPF_STX: u16 = 0x03;
pub const BPF_ALU: u16 = 0x04;
pub const BPF_JMP: u16 = 0x05;
pub const BPF_RET: u16 = 0x06;
pub const BPF_MISC: u16 = 0x07;

pub const BPF_W: u16 = 0x00;
pub const BPF_ABS: u16 = 0x20;
pub const BPF_MEM: u16 = 0x60;

pub const BPF_ADD: u16 = 0x00;
pub const BPF_SUB: u16 = 0x10;
pub const BPF_MUL: u16 = 0x20;
pub const BPF_DIV: u16 = 0x30;
pub const BPF_OR: u16 = 0x40;
pub const BPF_AND: u16 = 0x50;
pub const BPF_LSH: u16 = 0x60;
pub const BPF_RSH: u16 = 0x70;
pub const BPF_XOR: u16 = 0xa0;

pub const BPF_JA: u16 = 0x00;
pub const BPF_JEQ: u16 = 0x10;
pub const BPF_JGT: u16 = 0x20;
pub const BPF_JGE: u16 = 0x30;
pub const BPF_JSET: u16 = 0x40;

pub const BPF_K: u16 = 0x00;
pub const BPF_X: u16 = 0x08;
pub const BPF_A: u16 = 0x10;

pub const BPF_MAXINSNS: usize = 4096;

// Linux `seccomp_data` field byte offsets (little-endian ABI on x86_64 & aarch64).
pub const SECCOMP_OFFSET_NR: u32 = 0;
pub const SECCOMP_OFFSET_ARCH: u32 = 4;
pub const SECCOMP_OFFSET_IP_LO: u32 = 8;
pub const SECCOMP_OFFSET_IP_HI: u32 = 12;

#[inline]
pub const fn seccomp_arg_lo_offset(arg_idx: usize) -> u32 {
    16 + (arg_idx as u32) * 8
}

#[inline]
pub const fn seccomp_arg_hi_offset(arg_idx: usize) -> u32 {
    20 + (arg_idx as u32) * 8
}

// Linux `AUDIT_ARCH_*` constants and x32 ABI bit.
pub const AUDIT_ARCH_X86_64: u32 = 0xC000_003E;
pub const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
pub const X32_SYSCALL_BIT: u32 = 0x4000_0000;

// Linux `SECCOMP_RET_*` return codes.
pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_KILL_THREAD: u32 = 0x0000_0000;
pub const SECCOMP_RET_TRAP: u32 = 0x0003_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_LOG: u32 = 0x7FFC_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;
pub const SECCOMP_RET_ACTION_FULL: u32 = 0xFFFF_0000;
pub const SECCOMP_RET_DATA: u32 = 0x0000_FFFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SeccompArch {
    X86_64,
    Aarch64,
}

impl SeccompArch {
    pub const fn audit_arch_id(self) -> u32 {
        match self {
            Self::X86_64 => AUDIT_ARCH_X86_64,
            Self::Aarch64 => AUDIT_ARCH_AARCH64,
        }
    }

    pub fn native() -> Self {
        #[cfg(target_arch = "aarch64")]
        {
            Self::Aarch64
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            Self::X86_64
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "x86_64" | "amd64" => Some(Self::X86_64),
            "aarch64" | "arm64" => Some(Self::Aarch64),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SeccompAction {
    KillProcess,
    KillThread,
    Trap(u16),
    Errno(u16),
    Log,
    Allow,
}

impl SeccompAction {
    pub const fn to_ret_k(self) -> u32 {
        match self {
            Self::KillProcess => SECCOMP_RET_KILL_PROCESS,
            Self::KillThread => SECCOMP_RET_KILL_THREAD,
            Self::Trap(code) => SECCOMP_RET_TRAP | (code as u32),
            Self::Errno(errno) => SECCOMP_RET_ERRNO | (errno as u32),
            Self::Log => SECCOMP_RET_LOG,
            Self::Allow => SECCOMP_RET_ALLOW,
        }
    }

    pub const fn from_ret_k(k: u32) -> Option<Self> {
        let data = (k & SECCOMP_RET_DATA) as u16;
        match k & SECCOMP_RET_ACTION_FULL {
            SECCOMP_RET_KILL_PROCESS => Some(Self::KillProcess),
            SECCOMP_RET_KILL_THREAD => Some(Self::KillThread),
            SECCOMP_RET_TRAP => Some(Self::Trap(data)),
            SECCOMP_RET_ERRNO => Some(Self::Errno(data)),
            SECCOMP_RET_LOG => Some(Self::Log),
            SECCOMP_RET_ALLOW => Some(Self::Allow),
            _ => None,
        }
    }
}

/// Kernel `struct sock_filter` (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

const _: () = assert!(std::mem::size_of::<SockFilter>() == 8);

impl SockFilter {
    #[inline]
    pub const fn stmt(code: u16, k: u32) -> Self {
        Self {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }

    #[inline]
    pub const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Self {
        Self { code, jt, jf, k }
    }

    pub const fn to_ne_bytes(&self) -> [u8; 8] {
        let mut out = [0u8; 8];
        let c = self.code.to_ne_bytes();
        let k = self.k.to_ne_bytes();
        out[0] = c[0];
        out[1] = c[1];
        out[2] = self.jt;
        out[3] = self.jf;
        out[4] = k[0];
        out[5] = k[1];
        out[6] = k[2];
        out[7] = k[3];
        out
    }

    pub fn disassemble(&self, pc: usize) -> String {
        match self.code {
            c if c == (BPF_LD | BPF_W | BPF_ABS) => match self.k {
                SECCOMP_OFFSET_NR => format!("{pc:04}: LD  [0] (seccomp_data.nr)"),
                SECCOMP_OFFSET_ARCH => format!("{pc:04}: LD  [4] (seccomp_data.arch)"),
                off if (16..64).contains(&off) && (off - 16).is_multiple_of(8) => {
                    format!("{pc:04}: LD  [{off}] (args[{}].lo32)", (off - 16) / 8)
                }
                off if (16..64).contains(&off) && (off - 20).is_multiple_of(8) => {
                    format!("{pc:04}: LD  [{off}] (args[{}].hi32)", (off - 20) / 8)
                }
                off => format!("{pc:04}: LD  [{off}]"),
            },
            c if c == (BPF_ALU | BPF_AND | BPF_K) => {
                format!("{pc:04}: AND #{:#010x}", self.k)
            }
            c if c == (BPF_JMP | BPF_JA) => {
                let dst = pc + 1 + (self.k as usize);
                format!("{pc:04}: JA  ->{dst:04} (+{})", self.k)
            }
            c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                let t = pc + 1 + usize::from(self.jt);
                let f = pc + 1 + usize::from(self.jf);
                format!(
                    "{pc:04}: JEQ #{:#x} ({}) ? ->{t:04} : ->{f:04}",
                    self.k, self.k
                )
            }
            c if c == (BPF_JMP | BPF_JGE | BPF_K) => {
                let t = pc + 1 + usize::from(self.jt);
                let f = pc + 1 + usize::from(self.jf);
                format!(
                    "{pc:04}: JGE #{:#x} ({}) ? ->{t:04} : ->{f:04}",
                    self.k, self.k
                )
            }
            c if c == (BPF_JMP | BPF_JGT | BPF_K) => {
                let t = pc + 1 + usize::from(self.jt);
                let f = pc + 1 + usize::from(self.jf);
                format!(
                    "{pc:04}: JGT #{:#x} ({}) ? ->{t:04} : ->{f:04}",
                    self.k, self.k
                )
            }
            c if c == (BPF_JMP | BPF_JSET | BPF_K) => {
                let t = pc + 1 + usize::from(self.jt);
                let f = pc + 1 + usize::from(self.jf);
                format!("{pc:04}: JSET #{:#010x} ? ->{t:04} : ->{f:04}", self.k)
            }
            c if c == (BPF_RET | BPF_K) => match SeccompAction::from_ret_k(self.k) {
                Some(act) => format!("{pc:04}: RET {act:?} ({:#010x})", self.k),
                None => format!("{pc:04}: RET {:#010x}", self.k),
            },
            other => format!(
                "{pc:04}: OP({other:#06x}) k={:#x} jt={} jf={}",
                self.k, self.jt, self.jf
            ),
        }
    }
}

/// Kernel `struct sock_fprog`.
#[repr(C)]
pub struct SockFprog {
    pub len: u16,
    pub filter: *const SockFilter,
}

/// Kernel `struct seccomp_data` (64 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeccompData {
    pub nr: i32,
    pub arch: u32,
    pub instruction_pointer: u64,
    pub args: [u64; 6],
}

const _: () = assert!(std::mem::size_of::<SeccompData>() == 64);

impl SeccompData {
    pub const fn new(arch: SeccompArch, nr: u32, args: [u64; 6]) -> Self {
        Self {
            nr: nr as i32,
            arch: arch.audit_arch_id(),
            instruction_pointer: 0x0000_7fff_f7dd_0000,
            args,
        }
    }

    pub const fn read_word_le(&self, offset: u32) -> Option<u32> {
        if offset >= 64 || !offset.is_multiple_of(4) {
            return None;
        }
        let val = match offset {
            0 => self.nr as u32,
            4 => self.arch,
            8 => (self.instruction_pointer & 0xFFFF_FFFF) as u32,
            12 => (self.instruction_pointer >> 32) as u32,
            off => {
                let idx = ((off - 16) / 8) as usize;
                let is_hi = ((off - 16) % 8) == 4;
                if is_hi {
                    (self.args[idx] >> 32) as u32
                } else {
                    (self.args[idx] & 0xFFFF_FFFF) as u32
                }
            }
        };
        Some(val)
    }
}
