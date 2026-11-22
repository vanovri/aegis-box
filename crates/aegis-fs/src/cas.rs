//! SHA-256 Content-Addressable Layer & Blob Store (`store/blobs/sha256/<hex>` & `store/layers/<hex>`).

use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::{FsError, FsResult};
use crate::tar_safe::{unpack_tar_or_zst_safe, ExtractionReport, LayerWhiteouts};

/// Computes lowercase 64-character SHA-256 hex digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[derive(Debug, Clone)]
pub struct CasLayerInfo {
    pub digest: String,
    pub blob_path: PathBuf,
    pub rootfs_dir: PathBuf,
    pub whiteouts: LayerWhiteouts,
    pub deduplicated_hit: bool,
}

#[derive(Debug, Clone)]
pub struct CasStore {
    root: PathBuf,
}

impl CasStore {
    pub fn open(root: impl Into<PathBuf>) -> FsResult<Self> {
        let root = root.into();
        fs::create_dir_all(root.join("blobs").join("sha256"))?;
        fs::create_dir_all(root.join("layers"))?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn blob_path(&self, digest: &str) -> PathBuf {
        self.root.join("blobs").join("sha256").join(digest)
    }

    pub fn layer_dir(&self, digest: &str) -> PathBuf {
        self.root.join("layers").join(digest)
    }

    pub fn layer_rootfs_dir(&self, digest: &str) -> PathBuf {
        self.layer_dir(digest).join("rootfs")
    }

    /// Stores an arbitrary content-addressed blob by SHA-256, returning `(digest, was_cached)`.
    pub fn put_blob(&self, bytes: &[u8]) -> FsResult<(String, bool)> {
        let digest = sha256_hex(bytes);
        let dst = self.blob_path(&digest);
        if dst.exists() {
            return Ok((digest, true));
        }
        let tmp = dst.with_extension("tmp");
        fs::write(&tmp, bytes)?;
        fs::rename(&tmp, &dst)?;
        Ok((digest, false))
    }

    /// Imports and sanitizes a `.tar` or `.tar.zst` layer archive into the content-addressable store.
    pub fn import_layer_archive(
        &self,
        archive_bytes: &[u8],
    ) -> FsResult<(CasLayerInfo, Option<ExtractionReport>)> {
        let (digest, blob_cached) = self.put_blob(archive_bytes)?;
        let layer_base = self.layer_dir(&digest);
        let rootfs_dir = layer_base.join("rootfs");
        let meta_file = layer_base.join("whiteouts.json");

        if rootfs_dir.exists() && meta_file.exists() {
            let whiteouts: LayerWhiteouts = serde_json::from_slice(&fs::read(&meta_file)?)?;
            return Ok((
                CasLayerInfo {
                    digest,
                    blob_path: self.blob_path(&sha256_hex(archive_bytes)),
                    rootfs_dir,
                    whiteouts,
                    deduplicated_hit: true,
                },
                None,
            ));
        }

        let staging_base = self
            .root
            .join("layers")
            .join(format!(".staging-{digest}-{}", std::process::id()));
        if staging_base.exists() {
            let _ = fs::remove_dir_all(&staging_base);
        }
        let staging_rootfs = staging_base.join("rootfs");
        fs::create_dir_all(&staging_rootfs)?;

        match unpack_tar_or_zst_safe(archive_bytes, &staging_rootfs) {
            Ok(report) => {
                let wh_json = serde_json::to_vec_pretty(&report.whiteouts)?;
                fs::write(staging_base.join("whiteouts.json"), wh_json)?;
                if layer_base.exists() {
                    let _ = fs::remove_dir_all(&staging_base);
                } else {
                    fs::rename(&staging_base, &layer_base)?;
                }
                let info = CasLayerInfo {
                    blob_path: self.blob_path(&digest),
                    whiteouts: report.whiteouts.clone(),
                    deduplicated_hit: blob_cached,
                    digest,
                    rootfs_dir,
                };
                Ok((info, Some(report)))
            }
            Err(err) => {
                let _ = fs::remove_dir_all(&staging_base);
                let _ = fs::remove_file(self.blob_path(&digest));
                Err(err)
            }
        }
    }

    pub fn get_layer(&self, digest: &str) -> FsResult<CasLayerInfo> {
        let rootfs_dir = self.layer_rootfs_dir(digest);
        let meta_file = self.layer_dir(digest).join("whiteouts.json");
        if !rootfs_dir.exists() {
            return Err(FsError::LayerNotFound(digest.to_string()));
        }
        let whiteouts = if meta_file.exists() {
            serde_json::from_slice(&fs::read(&meta_file)?)?
        } else {
            LayerWhiteouts::default()
        };
        Ok(CasLayerInfo {
            digest: digest.to_string(),
            blob_path: self.blob_path(digest),
            rootfs_dir,
            whiteouts,
            deduplicated_hit: true,
        })
    }
}
