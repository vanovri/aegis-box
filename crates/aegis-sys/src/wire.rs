//! Binary wire protocol between the host parent (`aegis-sys::clone`) and the
//! sealed-`memfd` PID 1 reaper (`aegis-init`).
//!
//! Zero external crate dependencies so `src/init_stub.rs` compiles directly via `rustc`.

#![allow(dead_code)]

use std::io::{self, Read, Write};

pub const INIT_WIRE_MAGIC: [u8; 8] = *b"AEGISINI";
pub const INIT_ACK_MAGIC: [u8; 4] = *b"STRT";
pub const INIT_EXIT_MAGIC: [u8; 4] = *b"EXIT";
pub const PRE_EXEC_ERR_MAGIC: [u8; 4] = *b"PERR";

/// Deterministic descriptor slots inside `aegis-init` after `execveat`.
pub const FD_INIT_CFG: i32 = 3;
pub const FD_STATUS_TX: i32 = 4;
pub const FD_CTRL_RX: i32 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireOverlaySpec {
    pub lower_dirs: Vec<String>,
    pub upper_dir: String,
    pub work_dir: String,
    pub merged_dir: String,
    pub userxattr: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireBindSpec {
    pub source: String,
    pub target: String,
    pub read_only: bool,
    pub recursive: bool,
    pub is_file: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireTmpfsSpec {
    pub target: String,
    pub size_bytes: u64,
    pub nr_inodes: u64,
    pub mode: u32,
    pub read_only: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireRlimitSpec {
    pub resource: u32,
    pub soft: u64,
    pub hard: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitWireConfig {
    pub hostname: String,
    pub cwd: String,
    pub make_root_rprivate: bool,
    pub overlay: Option<WireOverlaySpec>,
    pub bind_mounts: Vec<WireBindSpec>,
    pub tmpfs_mounts: Vec<WireTmpfsSpec>,
    pub pivot_root_dir: Option<String>,
    pub populate_minimal_dev: bool,
    pub mount_proc: bool,
    pub mask_proc_sys: bool,
    pub readonly_remounts: Vec<String>,
    pub bring_up_loopback: bool,
    pub rlimits: Vec<WireRlimitSpec>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub drop_all_caps: bool,
    pub no_new_privs: bool,
    pub use_setsid: bool,
    pub seccomp_bpf: Vec<[u8; 8]>,
    pub keep_fds: Vec<i32>,
    pub clear_env: bool,
    pub env: Vec<(String, String)>,
    pub program: String,
    pub args: Vec<String>,
}

impl Default for InitWireConfig {
    fn default() -> Self {
        Self {
            hostname: "aegis-sbx".to_string(),
            cwd: "/".to_string(),
            make_root_rprivate: true,
            overlay: None,
            bind_mounts: Vec::new(),
            tmpfs_mounts: Vec::new(),
            pivot_root_dir: None,
            populate_minimal_dev: false,
            mount_proc: true,
            mask_proc_sys: false,
            readonly_remounts: Vec::new(),
            bring_up_loopback: false,
            rlimits: Vec::new(),
            uid: None,
            gid: None,
            drop_all_caps: true,
            no_new_privs: true,
            use_setsid: true,
            seccomp_bpf: Vec::new(),
            keep_fds: Vec::new(),
            clear_env: true,
            env: vec![(
                "PATH".to_string(),
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
            )],
            program: "/bin/sh".to_string(),
            args: vec!["sh".to_string()],
        }
    }
}

/// Fixed 24-byte start acknowledgement emitted by `aegis-init` once the guest
/// workload `execve` succeeds (or fails prior to start).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitStartAck {
    pub ok: bool,
    pub stage_code: u16,
    pub errno_val: i32,
    pub mount_setup_ns: u64,
    pub seccomp_exec_ns: u64,
}

impl InitStartAck {
    pub fn to_bytes(self) -> [u8; 28] {
        let mut buf = [0u8; 28];
        buf[0..4].copy_from_slice(&INIT_ACK_MAGIC);
        buf[4] = u8::from(self.ok);
        buf[6..8].copy_from_slice(&self.stage_code.to_le_bytes());
        buf[8..12].copy_from_slice(&self.errno_val.to_le_bytes());
        buf[12..20].copy_from_slice(&self.mount_setup_ns.to_le_bytes());
        buf[20..28].copy_from_slice(&self.seccomp_exec_ns.to_le_bytes());
        buf
    }

    pub fn from_bytes(buf: &[u8; 28]) -> Option<Self> {
        if buf[0..4] != INIT_ACK_MAGIC {
            return None;
        }
        Some(Self {
            ok: buf[4] != 0,
            stage_code: u16::from_le_bytes([buf[6], buf[7]]),
            errno_val: i32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            mount_setup_ns: u64::from_le_bytes([
                buf[12], buf[13], buf[14], buf[15], buf[16], buf[17], buf[18], buf[19],
            ]),
            seccomp_exec_ns: u64::from_le_bytes([
                buf[20], buf[21], buf[22], buf[23], buf[24], buf[25], buf[26], buf[27],
            ]),
        })
    }
}

/// Fixed 20-byte final exit frame emitted by `aegis-init` after reaping all children.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitExitReport {
    pub exit_code: i32,
    pub term_signal: i32,
    pub reaped_orphans: u32,
    pub setup_errno: i32,
}

impl InitExitReport {
    pub fn to_bytes(self) -> [u8; 20] {
        let mut buf = [0u8; 20];
        buf[0..4].copy_from_slice(&INIT_EXIT_MAGIC);
        buf[4..8].copy_from_slice(&self.exit_code.to_le_bytes());
        buf[8..12].copy_from_slice(&self.term_signal.to_le_bytes());
        buf[12..16].copy_from_slice(&self.reaped_orphans.to_le_bytes());
        buf[16..20].copy_from_slice(&self.setup_errno.to_le_bytes());
        buf
    }

    pub fn from_bytes(buf: &[u8; 20]) -> Option<Self> {
        if buf[0..4] != INIT_EXIT_MAGIC {
            return None;
        }
        Some(Self {
            exit_code: i32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]),
            term_signal: i32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
            reaped_orphans: u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]),
            setup_errno: i32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]),
        })
    }
}

fn write_u8<W: Write>(w: &mut W, v: u8) -> io::Result<()> {
    w.write_all(&[v])
}

fn write_bool<W: Write>(w: &mut W, v: bool) -> io::Result<()> {
    write_u8(w, u8::from(v))
}

fn write_u32<W: Write>(w: &mut W, v: u32) -> io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

fn write_i32<W: Write>(w: &mut W, v: i32) -> io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

fn write_u64<W: Write>(w: &mut W, v: u64) -> io::Result<()> {
    w.write_all(&v.to_le_bytes())
}

fn write_str<W: Write>(w: &mut W, s: &str) -> io::Result<()> {
    let bytes = s.as_bytes();
    write_u32(w, bytes.len() as u32)?;
    w.write_all(bytes)
}

fn write_opt_str<W: Write>(w: &mut W, s: &Option<String>) -> io::Result<()> {
    match s {
        Some(val) => {
            write_bool(w, true)?;
            write_str(w, val)
        }
        None => write_bool(w, false),
    }
}

fn write_opt_u32<W: Write>(w: &mut W, v: Option<u32>) -> io::Result<()> {
    match v {
        Some(val) => {
            write_bool(w, true)?;
            write_u32(w, val)
        }
        None => write_bool(w, false),
    }
}

fn read_u8<R: Read>(r: &mut R) -> io::Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}

fn read_bool<R: Read>(r: &mut R) -> io::Result<bool> {
    Ok(read_u8(r)? != 0)
}

fn read_u32<R: Read>(r: &mut R) -> io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}

fn read_i32<R: Read>(r: &mut R) -> io::Result<i32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(i32::from_le_bytes(b))
}

fn read_u64<R: Read>(r: &mut R) -> io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}

fn read_str<R: Read>(r: &mut R) -> io::Result<String> {
    let len = read_u32(r)? as usize;
    if len > 16 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "string exceeds 16 MiB limit",
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn read_opt_str<R: Read>(r: &mut R) -> io::Result<Option<String>> {
    if read_bool(r)? {
        Ok(Some(read_str(r)?))
    } else {
        Ok(None)
    }
}

fn read_opt_u32<R: Read>(r: &mut R) -> io::Result<Option<u32>> {
    if read_bool(r)? {
        Ok(Some(read_u32(r)?))
    } else {
        Ok(None)
    }
}

impl InitWireConfig {
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(1024);
        out.write_all(&INIT_WIRE_MAGIC)?;
        write_str(&mut out, &self.hostname)?;
        write_str(&mut out, &self.cwd)?;
        write_bool(&mut out, self.make_root_rprivate)?;

        match &self.overlay {
            Some(ov) => {
                write_bool(&mut out, true)?;
                write_u32(&mut out, ov.lower_dirs.len() as u32)?;
                for d in &ov.lower_dirs {
                    write_str(&mut out, d)?;
                }
                write_str(&mut out, &ov.upper_dir)?;
                write_str(&mut out, &ov.work_dir)?;
                write_str(&mut out, &ov.merged_dir)?;
                write_bool(&mut out, ov.userxattr)?;
            }
            None => write_bool(&mut out, false)?,
        }

        write_u32(&mut out, self.bind_mounts.len() as u32)?;
        for bm in &self.bind_mounts {
            write_str(&mut out, &bm.source)?;
            write_str(&mut out, &bm.target)?;
            write_bool(&mut out, bm.read_only)?;
            write_bool(&mut out, bm.recursive)?;
            write_bool(&mut out, bm.is_file)?;
        }

        write_u32(&mut out, self.tmpfs_mounts.len() as u32)?;
        for tm in &self.tmpfs_mounts {
            write_str(&mut out, &tm.target)?;
            write_u64(&mut out, tm.size_bytes)?;
            write_u64(&mut out, tm.nr_inodes)?;
            write_u32(&mut out, tm.mode)?;
            write_bool(&mut out, tm.read_only)?;
        }

        write_opt_str(&mut out, &self.pivot_root_dir)?;
        write_bool(&mut out, self.populate_minimal_dev)?;
        write_bool(&mut out, self.mount_proc)?;
        write_bool(&mut out, self.mask_proc_sys)?;

        write_u32(&mut out, self.readonly_remounts.len() as u32)?;
        for ro in &self.readonly_remounts {
            write_str(&mut out, ro)?;
        }

        write_bool(&mut out, self.bring_up_loopback)?;

        write_u32(&mut out, self.rlimits.len() as u32)?;
        for rl in &self.rlimits {
            write_u32(&mut out, rl.resource)?;
            write_u64(&mut out, rl.soft)?;
            write_u64(&mut out, rl.hard)?;
        }

        write_opt_u32(&mut out, self.uid)?;
        write_opt_u32(&mut out, self.gid)?;
        write_bool(&mut out, self.drop_all_caps)?;
        write_bool(&mut out, self.no_new_privs)?;
        write_bool(&mut out, self.use_setsid)?;

        write_u32(&mut out, self.seccomp_bpf.len() as u32)?;
        for insn in &self.seccomp_bpf {
            out.write_all(insn)?;
        }

        write_u32(&mut out, self.keep_fds.len() as u32)?;
        for &fd in &self.keep_fds {
            write_i32(&mut out, fd)?;
        }

        write_bool(&mut out, self.clear_env)?;
        write_u32(&mut out, self.env.len() as u32)?;
        for (k, v) in &self.env {
            write_str(&mut out, k)?;
            write_str(&mut out, v)?;
        }

        write_str(&mut out, &self.program)?;
        write_u32(&mut out, self.args.len() as u32)?;
        for a in &self.args {
            write_str(&mut out, a)?;
        }

        Ok(out)
    }

    pub fn decode(mut bytes: &[u8]) -> io::Result<Self> {
        let mut magic = [0u8; 8];
        bytes.read_exact(&mut magic)?;
        if magic != INIT_WIRE_MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid InitWireConfig magic",
            ));
        }

        let hostname = read_str(&mut bytes)?;
        let cwd = read_str(&mut bytes)?;
        let make_root_rprivate = read_bool(&mut bytes)?;

        let overlay = if read_bool(&mut bytes)? {
            let n = read_u32(&mut bytes)? as usize;
            let mut lower_dirs = Vec::with_capacity(n.min(64));
            for _ in 0..n {
                lower_dirs.push(read_str(&mut bytes)?);
            }
            let upper_dir = read_str(&mut bytes)?;
            let work_dir = read_str(&mut bytes)?;
            let merged_dir = read_str(&mut bytes)?;
            let userxattr = read_bool(&mut bytes)?;
            Some(WireOverlaySpec {
                lower_dirs,
                upper_dir,
                work_dir,
                merged_dir,
                userxattr,
            })
        } else {
            None
        };

        let bm_len = read_u32(&mut bytes)? as usize;
        let mut bind_mounts = Vec::with_capacity(bm_len.min(128));
        for _ in 0..bm_len {
            bind_mounts.push(WireBindSpec {
                source: read_str(&mut bytes)?,
                target: read_str(&mut bytes)?,
                read_only: read_bool(&mut bytes)?,
                recursive: read_bool(&mut bytes)?,
                is_file: read_bool(&mut bytes)?,
            });
        }

        let tm_len = read_u32(&mut bytes)? as usize;
        let mut tmpfs_mounts = Vec::with_capacity(tm_len.min(64));
        for _ in 0..tm_len {
            tmpfs_mounts.push(WireTmpfsSpec {
                target: read_str(&mut bytes)?,
                size_bytes: read_u64(&mut bytes)?,
                nr_inodes: read_u64(&mut bytes)?,
                mode: read_u32(&mut bytes)?,
                read_only: read_bool(&mut bytes)?,
            });
        }

        let pivot_root_dir = read_opt_str(&mut bytes)?;
        let populate_minimal_dev = read_bool(&mut bytes)?;
        let mount_proc = read_bool(&mut bytes)?;
        let mask_proc_sys = read_bool(&mut bytes)?;

        let ro_len = read_u32(&mut bytes)? as usize;
        let mut readonly_remounts = Vec::with_capacity(ro_len.min(64));
        for _ in 0..ro_len {
            readonly_remounts.push(read_str(&mut bytes)?);
        }

        let bring_up_loopback = read_bool(&mut bytes)?;

        let rl_len = read_u32(&mut bytes)? as usize;
        let mut rlimits = Vec::with_capacity(rl_len.min(32));
        for _ in 0..rl_len {
            rlimits.push(WireRlimitSpec {
                resource: read_u32(&mut bytes)?,
                soft: read_u64(&mut bytes)?,
                hard: read_u64(&mut bytes)?,
            });
        }

        let uid = read_opt_u32(&mut bytes)?;
        let gid = read_opt_u32(&mut bytes)?;
        let drop_all_caps = read_bool(&mut bytes)?;
        let no_new_privs = read_bool(&mut bytes)?;
        let use_setsid = read_bool(&mut bytes)?;

        let bpf_len = read_u32(&mut bytes)? as usize;
        if bpf_len > 4096 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "seccomp program > 4096 instructions",
            ));
        }
        let mut seccomp_bpf = Vec::with_capacity(bpf_len);
        for _ in 0..bpf_len {
            let mut insn = [0u8; 8];
            bytes.read_exact(&mut insn)?;
            seccomp_bpf.push(insn);
        }

        let kf_len = read_u32(&mut bytes)? as usize;
        let mut keep_fds = Vec::with_capacity(kf_len.min(64));
        for _ in 0..kf_len {
            keep_fds.push(read_i32(&mut bytes)?);
        }

        let clear_env = read_bool(&mut bytes)?;
        let env_len = read_u32(&mut bytes)? as usize;
        let mut env = Vec::with_capacity(env_len.min(256));
        for _ in 0..env_len {
            env.push((read_str(&mut bytes)?, read_str(&mut bytes)?));
        }

        let program = read_str(&mut bytes)?;
        let args_len = read_u32(&mut bytes)? as usize;
        let mut args = Vec::with_capacity(args_len.min(256));
        for _ in 0..args_len {
            args.push(read_str(&mut bytes)?);
        }

        Ok(Self {
            hostname,
            cwd,
            make_root_rprivate,
            overlay,
            bind_mounts,
            tmpfs_mounts,
            pivot_root_dir,
            populate_minimal_dev,
            mount_proc,
            mask_proc_sys,
            readonly_remounts,
            bring_up_loopback,
            rlimits,
            uid,
            gid,
            drop_all_caps,
            no_new_privs,
            use_setsid,
            seccomp_bpf,
            keep_fds,
            clear_env,
            env,
            program,
            args,
        })
    }
}
