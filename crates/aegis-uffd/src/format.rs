//! Page-aligned (`.asnap`) binary snapshot format, incremental CoW parent diffing,
//! `LZ4` block compression, and per-page hardware `CRC32C` verification.
//!
//! 100% platform-independent (`linux` + `wasm32-unknown-unknown`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{UffdError, UffdResult};

pub const PAGE_SIZE: usize = 4096;
pub const ASNAP_MAGIC: [u8; 8] = *b"AEGISSNP";
pub const ASNAP_VERSION: u16 = 1;

pub const ASNAP_FLAG_INCREMENTAL: u32 = 1 << 0;
pub const ASNAP_FLAG_LZ4: u32 = 1 << 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum VmaBackingKind {
    Anonymous,
    FileBacked { rel_path: String, offset: u64 },
    Stack,
    Heap,
    VdsoOrVvar,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VmaDescriptor {
    pub start_addr: u64,
    pub end_addr: u64,
    pub prot_flags: u32,
    pub map_flags: u32,
    pub backing: VmaBackingKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SnapshotFdKind {
    StdinPipe,
    StdoutPipe,
    StderrPipe,
    RegularFile {
        rel_path: String,
        offset: u64,
        flags: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFdEntry {
    pub fd: i32,
    pub kind: SnapshotFdKind,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuTaskContext {
    pub arch: String,
    pub gp_regs: Vec<u64>,
    pub fp_simd_state: Vec<u8>,
    pub tls_base: u64,
    pub brk_addr: u64,
    pub sigmask: u64,
    pub cwd: String,
    pub open_fds: Vec<SnapshotFdEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparsePageEntry {
    pub vaddr: u64,
    pub blob_offset: u64,
    pub stored_len: u32,
    pub crc32c: u32,
    pub is_zero_page: bool,
    pub is_lz4: bool,
}

/// Exact 64-byte `.asnap` binary file header.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotFileHeader {
    pub magic: [u8; 8],
    pub version: u16,
    pub arch: u16,
    pub page_size: u32,
    pub vma_count: u32,
    pub data_page_count: u32,
    pub zero_page_count: u32,
    pub hot_trace_count: u32,
    pub flags: u32,
    pub index_crc32c: u32,
    pub parent_snapshot_id: [u8; 24],
}

const _: () = assert!(std::mem::size_of::<SnapshotFileHeader>() == 64);

impl SnapshotFileHeader {
    pub fn encode(&self) -> [u8; 64] {
        let mut b = [0u8; 64];
        b[0..8].copy_from_slice(&self.magic);
        b[8..10].copy_from_slice(&self.version.to_le_bytes());
        b[10..12].copy_from_slice(&self.arch.to_le_bytes());
        b[12..16].copy_from_slice(&self.page_size.to_le_bytes());
        b[16..20].copy_from_slice(&self.vma_count.to_le_bytes());
        b[20..24].copy_from_slice(&self.data_page_count.to_le_bytes());
        b[24..28].copy_from_slice(&self.zero_page_count.to_le_bytes());
        b[28..32].copy_from_slice(&self.hot_trace_count.to_le_bytes());
        b[32..36].copy_from_slice(&self.flags.to_le_bytes());
        b[36..40].copy_from_slice(&self.index_crc32c.to_le_bytes());
        b[40..64].copy_from_slice(&self.parent_snapshot_id);
        b
    }

    pub fn decode(b: &[u8]) -> UffdResult<Self> {
        if b.len() < 64 {
            return Err(UffdError::CorruptSnapshot(
                "file smaller than 64-byte SnapshotFileHeader".to_string(),
            ));
        }
        let mut magic = [0u8; 8];
        magic.copy_from_slice(&b[0..8]);
        if magic != ASNAP_MAGIC {
            return Err(UffdError::CorruptSnapshot(
                "invalid AEGISSNP magic bytes".to_string(),
            ));
        }
        let version = u16::from_le_bytes([b[8], b[9]]);
        if version != ASNAP_VERSION {
            return Err(UffdError::CorruptSnapshot(format!(
                "unsupported .asnap version {version}"
            )));
        }
        let page_size = u32::from_le_bytes([b[12], b[13], b[14], b[15]]);
        if page_size as usize != PAGE_SIZE {
            return Err(UffdError::CorruptSnapshot(format!(
                "unexpected page_size {page_size}"
            )));
        }
        let mut parent = [0u8; 24];
        parent.copy_from_slice(&b[40..64]);

        Ok(Self {
            magic,
            version,
            arch: u16::from_le_bytes([b[10], b[11]]),
            page_size,
            vma_count: u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
            data_page_count: u32::from_le_bytes([b[20], b[21], b[22], b[23]]),
            zero_page_count: u32::from_le_bytes([b[24], b[25], b[26], b[27]]),
            hot_trace_count: u32::from_le_bytes([b[28], b[29], b[30], b[31]]),
            flags: u32::from_le_bytes([b[32], b[33], b[34], b[35]]),
            index_crc32c: u32::from_le_bytes([b[36], b[37], b[38], b[39]]),
            parent_snapshot_id: parent,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotMetadataEnvelope {
    snapshot_id: String,
    parent_id: Option<String>,
    vmas: Vec<VmaDescriptor>,
    context: CpuTaskContext,
    hot_page_trace: Vec<u64>,
    pages: Vec<SparsePageEntry>,
}

/// Decoded `.asnap` snapshot image with $O(\log N)$ `BTreeMap` sparse page index.
#[derive(Debug, Clone)]
pub struct SnapshotImage {
    pub snapshot_id: String,
    pub parent_id: Option<String>,
    pub header: SnapshotFileHeader,
    pub vmas: Vec<VmaDescriptor>,
    pub context: CpuTaskContext,
    pub hot_page_trace: Vec<u64>,
    pub page_index: BTreeMap<u64, SparsePageEntry>,
    payload_blob: Vec<u8>,
}

impl SnapshotImage {
    /// Builds a new `.asnap` snapshot from raw 4 KiB page slices `(vaddr, &[u8; 4096])`.
    /// All-zero pages are automatically deduplicated into `UFFDIO_ZEROPAGE` index markers!
    pub fn build(
        parent_id: Option<String>,
        vmas: Vec<VmaDescriptor>,
        context: CpuTaskContext,
        hot_page_trace: Vec<u64>,
        raw_pages: &[(u64, &[u8])],
        compress_lz4: bool,
    ) -> UffdResult<Self> {
        let mut page_index = BTreeMap::new();
        let mut payload_blob = Vec::with_capacity(raw_pages.len() * 1024);
        let mut data_page_count: u32 = 0;
        let mut zero_page_count: u32 = 0;

        let zero_crc = crc32c::crc32c(&[0u8; PAGE_SIZE]);

        for &(vaddr, bytes) in raw_pages {
            if !(vaddr as usize).is_multiple_of(PAGE_SIZE) || bytes.len() != PAGE_SIZE {
                return Err(UffdError::CorruptSnapshot(format!(
                    "unaligned page or invalid length ({}) at {vaddr:#x}",
                    bytes.len()
                )));
            }

            if bytes.iter().all(|&b| b == 0) {
                zero_page_count += 1;
                page_index.insert(
                    vaddr,
                    SparsePageEntry {
                        vaddr,
                        blob_offset: 0,
                        stored_len: 0,
                        crc32c: zero_crc,
                        is_zero_page: true,
                        is_lz4: false,
                    },
                );
                continue;
            }

            data_page_count += 1;
            let page_crc = crc32c::crc32c(bytes);
            let blob_offset = payload_blob.len() as u64;

            let (stored_len, is_lz4) = if compress_lz4 {
                let compressed = lz4_flex::block::compress(bytes);
                if compressed.len() < PAGE_SIZE {
                    payload_blob.extend_from_slice(&compressed);
                    (compressed.len() as u32, true)
                } else {
                    payload_blob.extend_from_slice(bytes);
                    (PAGE_SIZE as u32, false)
                }
            } else {
                payload_blob.extend_from_slice(bytes);
                (PAGE_SIZE as u32, false)
            };

            page_index.insert(
                vaddr,
                SparsePageEntry {
                    vaddr,
                    blob_offset,
                    stored_len,
                    crc32c: page_crc,
                    is_zero_page: false,
                    is_lz4,
                },
            );
        }

        let mut id_hasher = Sha256::new();
        if let Some(pid) = &parent_id {
            id_hasher.update(pid.as_bytes());
        }
        for (&vaddr, entry) in &page_index {
            id_hasher.update(vaddr.to_le_bytes());
            id_hasher.update(entry.crc32c.to_le_bytes());
        }
        let full_hash = id_hasher.finalize();
        let mut snapshot_id = String::with_capacity(48);
        for b in &full_hash[..24] {
            use std::fmt::Write;
            let _ = write!(&mut snapshot_id, "{b:02x}");
        }

        let mut parent_bytes = [0u8; 24];
        if let Some(pid) = &parent_id {
            let pb = pid.as_bytes();
            let n = pb.len().min(24);
            parent_bytes[..n].copy_from_slice(&pb[..n]);
        }

        let mut flags = 0u32;
        if parent_id.is_some() {
            flags |= ASNAP_FLAG_INCREMENTAL;
        }
        if compress_lz4 {
            flags |= ASNAP_FLAG_LZ4;
        }

        let header = SnapshotFileHeader {
            magic: ASNAP_MAGIC,
            version: ASNAP_VERSION,
            arch: 1,
            page_size: PAGE_SIZE as u32,
            vma_count: vmas.len() as u32,
            data_page_count,
            zero_page_count,
            hot_trace_count: hot_page_trace.len() as u32,
            flags,
            index_crc32c: 0,
            parent_snapshot_id: parent_bytes,
        };

        Ok(Self {
            snapshot_id,
            parent_id,
            header,
            vmas,
            context,
            hot_page_trace,
            page_index,
            payload_blob,
        })
    }

    /// Serializes this snapshot into page-aligned `.asnap` bytes with metadata + page `CRC32C` protection.
    pub fn to_asnap_bytes(&self) -> UffdResult<Vec<u8>> {
        let env = SnapshotMetadataEnvelope {
            snapshot_id: self.snapshot_id.clone(),
            parent_id: self.parent_id.clone(),
            vmas: self.vmas.clone(),
            context: self.context.clone(),
            hot_page_trace: self.hot_page_trace.clone(),
            pages: self.page_index.values().copied().collect(),
        };
        let meta_bytes = serde_json::to_vec(&env)?;
        let meta_crc = crc32c::crc32c(&meta_bytes);

        let mut hdr = self.header;
        hdr.vma_count = self.vmas.len() as u32;
        hdr.hot_trace_count = self.hot_page_trace.len() as u32;
        hdr.index_crc32c = meta_crc;

        // Layout:
        // [0..64]   SnapshotFileHeader
        // [64..68]  meta_len (u32 LE)
        // [68..68+meta_len] metadata JSON
        // [padded to 4096-byte boundary]
        // [aligned..] payload_blob
        let pre_pad = 68 + meta_bytes.len();
        let aligned_blob_start = pre_pad.div_ceil(PAGE_SIZE) * PAGE_SIZE;
        let mut out = Vec::with_capacity(aligned_blob_start + self.payload_blob.len());

        out.extend_from_slice(&hdr.encode());
        out.extend_from_slice(&(meta_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&meta_bytes);
        out.resize(aligned_blob_start, 0);
        out.extend_from_slice(&self.payload_blob);
        Ok(out)
    }

    /// Parses and validates the `.asnap` header & metadata `CRC32C` from serialized bytes.
    pub fn from_asnap_bytes(bytes: &[u8]) -> UffdResult<Self> {
        let header = SnapshotFileHeader::decode(bytes)?;
        if bytes.len() < 68 {
            return Err(UffdError::CorruptSnapshot(
                "truncated metadata length field".to_string(),
            ));
        }
        let meta_len = u32::from_le_bytes([bytes[64], bytes[65], bytes[66], bytes[67]]) as usize;
        let meta_end = 68usize
            .checked_add(meta_len)
            .ok_or_else(|| UffdError::CorruptSnapshot("meta_len overflow".to_string()))?;
        if meta_end > bytes.len() {
            return Err(UffdError::CorruptSnapshot(
                "metadata extends past EOF".to_string(),
            ));
        }

        let meta_slice = &bytes[68..meta_end];
        let actual_meta_crc = crc32c::crc32c(meta_slice);
        if actual_meta_crc != header.index_crc32c {
            return Err(UffdError::CorruptSnapshot(format!(
                "metadata index CRC32C mismatch: expected {:#010x}, computed {actual_meta_crc:#010x}",
                header.index_crc32c
            )));
        }

        let env: SnapshotMetadataEnvelope = serde_json::from_slice(meta_slice)?;
        let blob_start = meta_end.div_ceil(PAGE_SIZE) * PAGE_SIZE;
        if blob_start > bytes.len() && !env.pages.iter().all(|p| p.is_zero_page) {
            return Err(UffdError::CorruptSnapshot(
                "aligned payload section missing".to_string(),
            ));
        }
        let payload_blob = if blob_start <= bytes.len() {
            bytes[blob_start..].to_vec()
        } else {
            Vec::new()
        };

        let mut page_index = BTreeMap::new();
        for p in env.pages {
            if !p.is_zero_page {
                let end = (p.blob_offset as usize)
                    .checked_add(p.stored_len as usize)
                    .ok_or_else(|| {
                        UffdError::CorruptSnapshot("blob_offset overflow".to_string())
                    })?;
                if end > payload_blob.len() {
                    return Err(UffdError::CorruptSnapshot(format!(
                        "page {:#x} slice out of payload bounds",
                        p.vaddr
                    )));
                }
            }
            page_index.insert(p.vaddr, p);
        }

        Ok(Self {
            snapshot_id: env.snapshot_id,
            parent_id: env.parent_id,
            header,
            vmas: env.vmas,
            context: env.context,
            hot_page_trace: env.hot_page_trace,
            page_index,
            payload_blob,
        })
    }

    /// Decompresses and `CRC32C`-verifies the 4 KiB page at `vaddr` into `out_page`!
    /// Returns `Ok(Some(is_zero_page))` if `vaddr` is present in this snapshot, or `Ok(None)` if absent.
    pub fn materialize_page(
        &self,
        vaddr: u64,
        out_page: &mut [u8; PAGE_SIZE],
    ) -> UffdResult<Option<bool>> {
        let Some(entry) = self.page_index.get(&vaddr) else {
            return Ok(None);
        };
        if entry.is_zero_page {
            out_page.fill(0);
            return Ok(Some(true));
        }

        let start = entry.blob_offset as usize;
        let end = start + (entry.stored_len as usize);
        let raw_slice = &self.payload_blob[start..end];

        if entry.is_lz4 {
            let written = lz4_flex::block::decompress_into(raw_slice, out_page).map_err(|e| {
                UffdError::Lz4Decode {
                    vaddr,
                    reason: e.to_string(),
                }
            })?;
            if written != PAGE_SIZE {
                return Err(UffdError::Lz4Decode {
                    vaddr,
                    reason: format!("decoded {written} bytes instead of {PAGE_SIZE}"),
                });
            }
        } else {
            out_page.copy_from_slice(raw_slice);
        }

        let actual_crc = crc32c::crc32c(out_page);
        if actual_crc != entry.crc32c {
            // Wipe scratch buffer immediately so corrupted bytes can never be consumed!
            out_page.fill(0);
            return Err(UffdError::PageIntegrityFailure {
                vaddr,
                expected: entry.crc32c,
                computed: actual_crc,
            });
        }
        Ok(Some(false))
    }

    /// Validates `CRC32C` integrity of EVERY stored page in this `.asnap` image upfront.
    pub fn verify_all_pages(&self) -> UffdResult<usize> {
        let mut scratch = [0u8; PAGE_SIZE];
        let mut verified = 0usize;
        for &vaddr in self.page_index.keys() {
            let _ = self.materialize_page(vaddr, &mut scratch)?;
            verified += 1;
        }
        Ok(verified)
    }

    pub fn payload_bytes_len(&self) -> usize {
        self.payload_blob.len()
    }
}

/// Multi-generation CoW snapshot store resolving `child -> parent -> root` incremental chains.
#[derive(Debug, Default, Clone)]
pub struct SnapshotCatalog {
    images: BTreeMap<String, SnapshotImage>,
}

impl SnapshotCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, img: SnapshotImage) -> String {
        let id = img.snapshot_id.clone();
        self.images.insert(id.clone(), img);
        id
    }

    pub fn get(&self, snapshot_id: &str) -> Option<&SnapshotImage> {
        self.images.get(snapshot_id)
    }

    /// Resolves `vaddr` walking `snapshot_id -> parent_id -> ...` until found, verifying `CRC32C`.
    /// Returns `Ok(Some(is_zero_page))` or `Ok(None)` if unmapped across the entire chain.
    pub fn resolve_page_in_chain(
        &self,
        snapshot_id: &str,
        vaddr: u64,
        out_page: &mut [u8; PAGE_SIZE],
    ) -> UffdResult<Option<bool>> {
        let mut cur_id = Some(snapshot_id);
        let mut depth = 0usize;

        while let Some(id) = cur_id {
            depth += 1;
            if depth > 64 {
                return Err(UffdError::CorruptSnapshot(
                    "snapshot parent chain cycle (> 64)".to_string(),
                ));
            }
            let img = self
                .images
                .get(id)
                .ok_or_else(|| UffdError::MissingParentSnapshot(id.to_string()))?;
            if let Some(is_zero) = img.materialize_page(vaddr, out_page)? {
                return Ok(Some(is_zero));
            }
            cur_id = img.parent_id.as_deref();
        }
        Ok(None)
    }
}
