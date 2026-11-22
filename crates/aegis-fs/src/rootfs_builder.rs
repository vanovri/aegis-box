//! Offline self-contained minimal sandbox rootfs builder backed by `aegis-guest-box` & `CasStore`.

use crate::cas::{CasLayerInfo, CasStore};
use crate::error::FsResult;
use crate::tar_safe::{build_tar_archive, compress_tar_zst, SyntheticTarEntry};

#[cfg(target_os = "linux")]
pub const AEGIS_GUEST_BOX_ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/aegis-guest-box"));

#[cfg(not(target_os = "linux"))]
pub const AEGIS_GUEST_BOX_ELF: &[u8] = b"";

pub const GUEST_BOX_APPLETS: &[&str] = &[
    "sh", "echo", "cat", "ls", "env", "sleep", "mkdir", "rm", "stat", "ln", "pwd", "id", "true",
    "false", "yes", "touch",
];

/// Builds a compressed `.tar.zst` archive containing a complete minimal POSIX rootfs
/// powered by the compiled pure-Rust `aegis-guest-box` multi-call binary.
pub fn build_minimal_rootfs_tar_zst() -> FsResult<Vec<u8>> {
    let mut entries = vec![
        SyntheticTarEntry::Directory {
            path: "bin".to_string(),
            mode: 0o755,
        },
        SyntheticTarEntry::Directory {
            path: "etc".to_string(),
            mode: 0o755,
        },
        SyntheticTarEntry::Directory {
            path: "tmp".to_string(),
            mode: 0o777,
        },
        SyntheticTarEntry::Directory {
            path: "root".to_string(),
            mode: 0o700,
        },
        SyntheticTarEntry::Directory {
            path: "workspace".to_string(),
            mode: 0o755,
        },
        SyntheticTarEntry::Directory {
            path: "run".to_string(),
            mode: 0o755,
        },
        SyntheticTarEntry::Directory {
            path: "run/aegis".to_string(),
            mode: 0o755,
        },
        SyntheticTarEntry::Directory {
            path: "proc".to_string(),
            mode: 0o555,
        },
        SyntheticTarEntry::Directory {
            path: "sys".to_string(),
            mode: 0o555,
        },
        SyntheticTarEntry::Directory {
            path: "dev".to_string(),
            mode: 0o755,
        },
        SyntheticTarEntry::Directory {
            path: "lib".to_string(),
            mode: 0o755,
        },
        SyntheticTarEntry::Directory {
            path: "lib64".to_string(),
            mode: 0o755,
        },
        SyntheticTarEntry::Directory {
            path: "usr".to_string(),
            mode: 0o755,
        },
        SyntheticTarEntry::Directory {
            path: "usr/bin".to_string(),
            mode: 0o755,
        },
        SyntheticTarEntry::Directory {
            path: "usr/lib".to_string(),
            mode: 0o755,
        },
        SyntheticTarEntry::Regular {
            path: "bin/aegis-guest-box".to_string(),
            mode: 0o755,
            data: AEGIS_GUEST_BOX_ELF.to_vec(),
        },
        SyntheticTarEntry::Regular {
            path: "etc/passwd".to_string(),
            mode: 0o644,
            data: b"root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n".to_vec(),
        },
        SyntheticTarEntry::Regular {
            path: "etc/group".to_string(),
            mode: 0o644,
            data: b"root:x:0:\nnogroup:x:65534:\n".to_vec(),
        },
        SyntheticTarEntry::Regular {
            path: "etc/hostname".to_string(),
            mode: 0o644,
            data: b"aegis-box\n".to_vec(),
        },
    ];

    for &applet in GUEST_BOX_APPLETS {
        entries.push(SyntheticTarEntry::Symlink {
            path: format!("bin/{applet}"),
            link_target: "aegis-guest-box".to_string(),
        });
    }

    let tar = build_tar_archive(&entries);
    compress_tar_zst(&tar, 1)
}

/// Ensures the built-in minimal guest rootfs layer is imported into `store` and returns its CAS metadata.
pub fn ensure_minimal_base_layer(store: &CasStore) -> FsResult<CasLayerInfo> {
    let zst = build_minimal_rootfs_tar_zst()?;
    let (info, _) = store.import_layer_archive(&zst)?;
    Ok(info)
}
