//! Tiered Copy-on-Write (`overlayfs` + `FICLONE` / hardlink-farm + bounded `tmpfs`) rootfs provisioner
//! and `pivot_root(".", ".")` jail configurator.

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

use aegis_sys::wire::{WireBindSpec, WireOverlaySpec, WireTmpfsSpec};
use aegis_sys::{HostCapabilities, SandboxSpawnConfig, SysFd};

use crate::cas::{CasLayerInfo, CasStore};
use crate::error::FsResult;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CowStrategy {
    /// Automatically prefer kernel `overlayfs` when supported, falling back to Tier 2.
    Auto,
    /// Tier 1: Kernel `overlayfs` (`userxattr` automatically enabled for rootless `CLONE_NEWUSER`).
    OverlayFs,
    /// Tier 2: `FICLONE` reflink / hardlink read-only lower materialization + bounded `tmpfs` scratch.
    ReflinkOrHardlinkScratch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveCowBackend {
    OverlayFs,
    ReflinkOrHardlinkScratch,
}

#[derive(Debug, Clone)]
pub struct RootfsProvisionOptions {
    pub strategy: CowStrategy,
    pub bind_host_runtime_libs: bool,
    pub tmpfs_scratch_bytes: u64,
    pub tmpfs_max_inodes: u64,
}

impl Default for RootfsProvisionOptions {
    fn default() -> Self {
        Self {
            strategy: CowStrategy::Auto,
            bind_host_runtime_libs: true,
            tmpfs_scratch_bytes: 64 * 1024 * 1024,
            tmpfs_max_inodes: 16_384,
        }
    }
}

/// RAII handle owning a sandbox's ephemeral CoW directories (`upper`, `work`, `merged`, `ipc`).
pub struct ProvisionedRootfs {
    sandbox_dir: PathBuf,
    upper_dir: PathBuf,
    work_dir: PathBuf,
    merged_dir: PathBuf,
    ipc_dir: PathBuf,
    lower_dirs: Vec<PathBuf>,
    backend: ActiveCowBackend,
    userxattr: bool,
    opts: RootfsProvisionOptions,
    cleanup_on_drop: bool,
}

impl ProvisionedRootfs {
    /// Provisions an instant CoW sandbox rootfs from ordered `layer_digests` (`[base, ..., top]`).
    pub fn provision(
        store: &CasStore,
        sandbox_parent_dir: &Path,
        sandbox_id: &str,
        layer_digests: &[String],
        caps: &HostCapabilities,
        opts: RootfsProvisionOptions,
    ) -> FsResult<Self> {
        let mut layers: Vec<CasLayerInfo> = Vec::with_capacity(layer_digests.len());
        for d in layer_digests {
            layers.push(store.get_layer(d)?);
        }

        let sandbox_dir = sandbox_parent_dir.join(format!("aegis-sbx-{sandbox_id}"));
        if sandbox_dir.exists() {
            let _ = fs::remove_dir_all(&sandbox_dir);
        }
        let upper_dir = sandbox_dir.join("upper");
        let work_dir = sandbox_dir.join("work");
        let merged_dir = sandbox_dir.join("merged");
        let ipc_dir = sandbox_dir.join("ipc");
        fs::create_dir_all(&upper_dir)?;
        fs::create_dir_all(&work_dir)?;
        fs::create_dir_all(&merged_dir)?;
        fs::create_dir_all(&ipc_dir)?;

        let use_overlay = match opts.strategy {
            CowStrategy::OverlayFs => true,
            CowStrategy::ReflinkOrHardlinkScratch => false,
            CowStrategy::Auto => {
                caps.overlayfs_supported && (caps.is_root || caps.overlayfs_userxattr)
            }
        };

        let backend = if use_overlay {
            ActiveCowBackend::OverlayFs
        } else {
            materialize_merged_tree_cow(&layers, &merged_dir)?;
            // Pre-create writable workspace in `upper_dir/workspace` and bind it into `merged/workspace`
            // so upper mutations remain isolated from immutable CAS layers!
            fs::create_dir_all(upper_dir.join("workspace"))?;
            ActiveCowBackend::ReflinkOrHardlinkScratch
        };

        // OverlayFS `lowerdir` expects topmost lower layer FIRST (`top:...:base`).
        let lower_dirs: Vec<PathBuf> = layers.iter().rev().map(|l| l.rootfs_dir.clone()).collect();

        Ok(Self {
            sandbox_dir,
            upper_dir,
            work_dir,
            merged_dir,
            ipc_dir,
            lower_dirs,
            backend,
            userxattr: !caps.is_root && caps.overlayfs_userxattr,
            opts,
            cleanup_on_drop: true,
        })
    }

    pub fn backend(&self) -> ActiveCowBackend {
        self.backend
    }

    pub fn sandbox_dir(&self) -> &Path {
        &self.sandbox_dir
    }

    pub fn upper_dir(&self) -> &Path {
        &self.upper_dir
    }

    pub fn merged_dir(&self) -> &Path {
        &self.merged_dir
    }

    /// Direct `MS_BIND`-mounted host<->sandbox `AF_UNIX` IPC directory (`/run/aegis` inside guest),
    /// bypassing `overlayfs` `ovl_inode` wrapping so `AF_UNIX` sockets share exact kernel `struct inode*`!
    pub fn ipc_dir(&self) -> &Path {
        &self.ipc_dir
    }

    /// Opens an `O_RDONLY | O_DIRECTORY | O_CLOEXEC` rootfs anchor on a LIVE running sandbox
    /// (`/proc/<init_pid>/root`) for race-free `openat2(RESOLVE_IN_ROOT)` file injection/extraction.
    pub fn open_live_sandbox_root_fd(init_pid: i32) -> FsResult<SysFd> {
        let proc_root = PathBuf::from(format!("/proc/{init_pid}/root"));
        Ok(SysFd::open_dir_path(&proc_root)?)
    }

    /// Opens an `O_RDONLY | O_DIRECTORY | O_CLOEXEC` anchor on the host-side writable root
    /// (`merged_dir` for Tier 2 or `upper_dir` for pre-boot Tier 1 staging).
    pub fn open_host_stage_fd(&self) -> FsResult<SysFd> {
        let target = match self.backend {
            ActiveCowBackend::OverlayFs => &self.upper_dir,
            ActiveCowBackend::ReflinkOrHardlinkScratch => &self.merged_dir,
        };
        Ok(SysFd::open_dir_path(target)?)
    }

    /// Wires this CoW rootfs, `pivot_root(".", ".")`, `/dev` + `devpts`, `/proc`, and `mask_paths`
    /// directly into `SandboxSpawnConfig`.
    pub fn configure_jail(&self, cfg: &mut SandboxSpawnConfig) {
        let root_str = self.merged_dir.to_string_lossy().into_owned();
        cfg.make_root_rprivate = true;
        cfg.pivot_root_dir = Some(root_str.clone());
        cfg.populate_minimal_dev = true;
        cfg.mount_proc = true;
        cfg.mask_proc_sys = true;

        match self.backend {
            ActiveCowBackend::OverlayFs => {
                // Note: Linux `overlayfs` requires >= 1 lowerdir; if a single lowerdir is used with
                // `upperdir` + `workdir`, standard Linux `lowerdir=<dir>,upperdir=...,workdir=...` works cleanly.
                cfg.overlay = Some(WireOverlaySpec {
                    lower_dirs: self
                        .lower_dirs
                        .iter()
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect(),
                    upper_dir: self.upper_dir.to_string_lossy().into_owned(),
                    work_dir: self.work_dir.to_string_lossy().into_owned(),
                    merged_dir: root_str.clone(),
                    userxattr: self.userxattr,
                });
            }
            ActiveCowBackend::ReflinkOrHardlinkScratch => {
                cfg.overlay = None;
                // Bind isolated writable `/workspace` from `upper_dir/workspace` and bounded `tmpfs` for `/tmp` & `/root`.
                cfg.bind_mounts.push(WireBindSpec {
                    source: self
                        .upper_dir
                        .join("workspace")
                        .to_string_lossy()
                        .into_owned(),
                    target: format!("{root_str}/workspace"),
                    read_only: false,
                    recursive: false,
                    is_file: false,
                });
            }
        }

        // Size & inode-bounded `tmpfs` scratch mounts for `/tmp` so inode/disk bombs stay capped!
        cfg.tmpfs_mounts.push(WireTmpfsSpec {
            target: format!("{root_str}/tmp"),
            size_bytes: self.opts.tmpfs_scratch_bytes,
            nr_inodes: self.opts.tmpfs_max_inodes,
            mode: 0o1777,
            read_only: false,
        });

        // Direct `MS_BIND` mount for `/run/aegis` so host<->sandbox `AF_UNIX` control/egress sockets
        // share identical VFS `struct inode*` even when `/` is backed by `overlayfs`!
        cfg.bind_mounts.push(WireBindSpec {
            source: self.ipc_dir.to_string_lossy().into_owned(),
            target: format!("{root_str}/run/aegis"),
            read_only: false,
            recursive: false,
            is_file: false,
        });

        if self.opts.bind_host_runtime_libs {
            for host_lib in ["/lib", "/lib64", "/usr/lib"] {
                if Path::new(host_lib).is_dir() {
                    cfg.bind_mounts.push(WireBindSpec {
                        source: host_lib.to_string(),
                        target: format!("{root_str}{host_lib}"),
                        read_only: true,
                        recursive: true,
                        is_file: false,
                    });
                }
            }
        }
    }

    pub fn set_cleanup_on_drop(&mut self, enabled: bool) {
        self.cleanup_on_drop = enabled;
    }

    pub fn cleanup_now(&mut self) -> FsResult<()> {
        if self.sandbox_dir.exists() {
            make_tree_removable(&self.sandbox_dir);
            fs::remove_dir_all(&self.sandbox_dir)?;
        }
        Ok(())
    }
}

impl Drop for ProvisionedRootfs {
    fn drop(&mut self) {
        if self.cleanup_on_drop && self.sandbox_dir.exists() {
            make_tree_removable(&self.sandbox_dir);
            let _ = fs::remove_dir_all(&self.sandbox_dir);
        }
    }
}

/// Kernel `overlayfs` creates `workdir/work` with mode `0o000` (`d---------`); restore `0o700`
/// on owned directories prior to rootless `remove_dir_all` so zero `EACCES` leaks occur.
fn make_tree_removable(dir: &Path) {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.is_dir() && !meta.file_type().is_symlink() {
            let mode = meta.permissions().mode();
            if (mode & 0o700) != 0o700 {
                let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode | 0o700));
            }
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    make_tree_removable(&entry.path());
                }
            }
        }
    }
}

/// Materializes stacked CAS layers `[base..top]` into `merged_dir` using `FICLONE` reflink -> hardlink -> copy,
/// honoring OCI `.wh.<name>` tombstones and `.wh..wh..opq` opaque directory markers.
pub fn materialize_merged_tree_cow(layers: &[CasLayerInfo], merged_dir: &Path) -> FsResult<()> {
    fs::create_dir_all(merged_dir)?;
    for layer in layers {
        // 1. Apply opaque directory wipes first so lower entries under opaque dirs are cleared.
        for opq_rel in &layer.whiteouts.opaque_dirs {
            let target = if opq_rel.is_empty() {
                merged_dir.to_path_buf()
            } else {
                merged_dir.join(opq_rel)
            };
            if target.is_dir() {
                for entry in fs::read_dir(&target)? {
                    let e = entry?;
                    let p = e.path();
                    if p.is_dir() && !e.file_type()?.is_symlink() {
                        fs::remove_dir_all(&p)?;
                    } else {
                        fs::remove_file(&p)?;
                    }
                }
            }
        }

        // 2. Apply explicit `.wh.<filename>` deletions against lower layers.
        for del_rel in &layer.whiteouts.deleted_entries {
            let target = merged_dir.join(del_rel);
            if let Ok(meta) = fs::symlink_metadata(&target) {
                if meta.is_dir() && !meta.file_type().is_symlink() {
                    fs::remove_dir_all(&target)?;
                } else {
                    fs::remove_file(&target)?;
                }
            }
        }

        // 3. Overlay current layer files via CoW reflink / hardlink.
        clone_tree_recursive(&layer.rootfs_dir, merged_dir)?;
    }
    Ok(())
}

fn clone_tree_recursive(src_dir: &Path, dst_dir: &Path) -> FsResult<()> {
    fs::create_dir_all(dst_dir)?;
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst_dir.join(entry.file_name());

        if ft.is_dir() {
            if let Ok(existing) = fs::symlink_metadata(&dst_path) {
                if !existing.is_dir() || existing.file_type().is_symlink() {
                    fs::remove_file(&dst_path)?;
                }
            }
            clone_tree_recursive(&src_path, &dst_path)?;
            let mode = entry.metadata()?.permissions().mode() & 0o777;
            fs::set_permissions(&dst_path, fs::Permissions::from_mode(mode | 0o700))?;
        } else if ft.is_symlink() {
            let link_target = fs::read_link(&src_path)?;
            if fs::symlink_metadata(&dst_path).is_ok() {
                let _ = fs::remove_file(&dst_path);
            }
            symlink(link_target, &dst_path)?;
        } else if ft.is_file() {
            if let Ok(existing) = fs::symlink_metadata(&dst_path) {
                if existing.is_dir() && !existing.file_type().is_symlink() {
                    fs::remove_dir_all(&dst_path)?;
                } else {
                    fs::remove_file(&dst_path)?;
                }
            }
            clone_single_file_cow(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

fn clone_single_file_cow(src: &Path, dst: &Path) -> FsResult<()> {
    // Tier A: Try kernel Btrfs/XFS extent reflink (`ioctl(FICLONE)`) first.
    if let (Ok(src_f), Ok(dst_f)) = (
        fs::File::open(src),
        fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(dst),
    ) {
        if aegis_sys::syscall::ficlone(&dst_f, &src_f).is_ok() {
            let mode = src_f.metadata()?.permissions().mode() & 0o777;
            fs::set_permissions(dst, fs::Permissions::from_mode(mode))?;
            return Ok(());
        }
        drop(dst_f);
        let _ = fs::remove_file(dst);
    }

    // Tier B: Read-only CAS hardlink (instantaneous O(1) inode share on ext4/tmpfs!).
    if fs::hard_link(src, dst).is_ok() {
        return Ok(());
    }

    // Tier C: Cross-filesystem byte copy fallback.
    fs::copy(src, dst)?;
    let mode = fs::metadata(src)?.permissions().mode() & 0o777;
    fs::set_permissions(dst, fs::Permissions::from_mode(mode))?;
    Ok(())
}
