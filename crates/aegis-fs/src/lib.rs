//! `aegis-fs`: Content-Addressable SHA-256 Layer Store, Hostile Archive Sanitizer,
//! Tiered CoW Sandbox Rootfs Provisioner, `pivot_root(".", ".")` Mount Jail,
//! and TOCTOU-Immune `openat2(RESOLVE_IN_ROOT)` Host-Guest File I/O.

#![deny(unsafe_code)]

pub mod cas;
pub mod error;
pub mod rootfs_builder;
pub mod tar_safe;

#[cfg(target_os = "linux")]
pub mod cow_mount;
#[cfg(target_os = "linux")]
pub mod safe_io;

pub use cas::{sha256_hex, CasLayerInfo, CasStore};
pub use error::{FsError, FsResult};
pub use rootfs_builder::{
    build_minimal_rootfs_tar_zst, ensure_minimal_base_layer, AEGIS_GUEST_BOX_ELF, GUEST_BOX_APPLETS,
};
pub use tar_safe::{
    build_tar_archive, compress_tar_zst, sanitize_archive_rel_path, unpack_tar_or_zst_safe,
    ExtractionReport, LayerWhiteouts, SyntheticTarEntry,
};

#[cfg(target_os = "linux")]
pub use cow_mount::{
    materialize_merged_tree_cow, ActiveCowBackend, CowStrategy, ProvisionedRootfs,
    RootfsProvisionOptions,
};
#[cfg(target_os = "linux")]
pub use safe_io::{
    copy_into_sandbox, copy_into_sandbox_fallback_nofol, read_from_sandbox,
    read_from_sandbox_fallback_nofol,
};
