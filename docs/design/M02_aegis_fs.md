# M02 Kernel Design & Threat Specification — `crates/aegis-fs`

## 1. Scope & Security Objectives
`aegis-fs` implements content-addressable (`SHA-256`) filesystem layer storage, hostile-archive sanitized TAR/Zstd unpacking, tiered Copy-on-Write (`overlayfs` + `FICLONE` / read-only bind + bounded `tmpfs`) sandbox rootfs provisioning, `pivot_root(".", ".")` mount-namespace jailing, and TOCTOU-immune `openat2` host-guest file transfer.

## 2. Exact Syscalls, Structs & Kernel Invariants

### 2.1 SafeTAR / Zstd Streaming Unpacker & CAS (`cas.rs`, `tar_safe.rs`)
- Parses raw 512-byte POSIX.1-1988 / USTAR (`ustar\0`) and IEEE 1003.1-2001 PAX (`x`/`g`) + GNU LongName (`L`/`K`) records natively in Rust (with automatic Zstandard magic `0xFD2FB528` decompression).
- Content-addressable layout:
  - Raw layer archives hashed via SHA-256 into `store/blobs/sha256/<digest>`.
  - Materialized immutable tree stored under `store/layers/<digest>/rootfs` with OCI whiteout metadata (`.wh.<name>` entry tombstones and `.wh..wh..opq` opaque directory markers).
- **Hostile Archive Quarantine Rules:**
  1. Reject absolute paths (`/etc/shadow`), parent traversals (`..`), and NUL-injected names.
  2. Reject block (`BLK`), character (`CHR`), and FIFO (`FIFO`) special device inodes (`mknod` surface elimination).
  3. Strip `S_ISUID (0o4000)` and `S_ISGID (0o2000)` bits unconditionally unless explicitly opted in.
  4. Resolve all symlink (`2`) and hardlink (`1`) targets against an in-memory virtual inode table during extraction, enforcing maximum symlink hop count `<= 16` (defeating cyclic `a -> b -> a` bombs) and rejecting any link whose lexical/chained target escapes `/` of the layer root.

### 2.2 Tiered Copy-on-Write Rootfs Provisioner (`cow_mount.rs`)
1. **Tier 1 (`OverlayFs`):** Mounts kernel `overlay` inside `CLONE_NEWNS` with `lowerdir=<lN:...:l0>,upperdir=<sbx>/upper,workdir=<sbx>/work` (appending `,userxattr` automatically inside rootless `CLONE_NEWUSER` on Linux >= 5.11).
2. **Tier 2 (`ReflinkOrBindScratch`):** When backing filesystems disallow nested `overlayfs` (e.g., overlay-on-overlay in unprivileged Docker or 9p mounts), clones files via `ioctl(dst, FICLONE, src)` where supported or constructs a `< 1 ms` read-only bind-mount / hardlink lower tree paired with isolated size- and inode-bounded `tmpfs` (`size=64m,nr_inodes=16384`) over `/tmp`, `/root`, and `/workspace`.

### 2.3 Hardened `pivot_root(".", ".")` & Proc/Sys Masking (`jail.rs`)
Executed inside `aegis-init` (`CLONE_NEWNS | CLONE_NEWPID`):
1. `mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL)` — severs mount event propagation to host.
2. `mount(new_root, new_root, NULL, MS_BIND | MS_REC, NULL)` — guarantees `new_root` is an independent mountpoint.
3. Populates `/dev/{null,zero,full,random,urandom}` via safe host character-device bind-mounts prior to pivot, mounts isolated `devpts` (`newinstance,ptmxmode=0666,mode=0620`) at `/dev/pts`, mounts `noexec,nosuid,nodev` `/dev/shm`, and links `/dev/ptmx -> pts/ptmx`.
4. `chdir(new_root)` -> `syscall(SYS_pivot_root, ".", ".")` -> `umount2(".", MNT_DETACH)` -> `chdir("/")` — completely unmounts and detaches the host root filesystem without leaving a `put_old` directory reachable.
5. Mounts private `/proc` (`MS_NOSUID | MS_NODEV | MS_NOEXEC`) and masks `/proc/kcore`, `/proc/keys`, `/proc/timer_list`, `/proc/sched_debug`, `/proc/kallsyms` (`/dev/null` bind) plus `/proc/acpi`, `/proc/scsi`, `/sys/firmware` (read-only empty `tmpfs`).

### 2.4 TOCTOU-Immune Host-Guest File I/O (`safe_io.rs`)
Host threads NEVER call `std::fs::open(host_root.join(guest_path))` or `std::fs::create_dir_all(...)`. Instead:
- Opens an `O_RDONLY | O_DIRECTORY | O_CLOEXEC` anchor descriptor `rootfs_fd` on the sandbox rootfs.
- All file reads/writes execute via `SYS_openat2(rootfs_fd, rel_path, &OpenHow { flags, mode, resolve: RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS }, 24)` (with an iterative `O_NOFOLLOW | O_PATH` component-by-component VFS walk fallback for pre-5.6 kernels).
- Parent directory creation uses `mkdirat` strictly on `RESOLVE_IN_ROOT`-resolved directory descriptors, guaranteeing 0 host symlink escapes even under a 1-microsecond guest symlink-flipping race (`ln -sfn /etc/passwd /workspace/race`).
