//! Pure-Rust POSIX / USTAR / PAX / GNU-LongName `.tar` & `.tar.zst` unpacker, builder,
//! OCI whiteout processor, and Hostile Archive Sanitizer.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Cursor, Read};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{FsError, FsResult};

const TAR_BLOCK: usize = 512;
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];
const MAX_SYMLINK_HOPS: usize = 16;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerWhiteouts {
    /// Relative directory paths marked opaque via `.wh..wh..opq`.
    pub opaque_dirs: BTreeSet<String>,
    /// Relative paths deleted via `.wh.<filename>`.
    pub deleted_entries: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractionReport {
    pub files_extracted: usize,
    pub dirs_created: usize,
    pub symlinks_created: usize,
    pub stripped_suid_sgid_count: usize,
    pub whiteouts: LayerWhiteouts,
}

#[derive(Debug, Clone)]
pub enum SyntheticTarEntry {
    Regular {
        path: String,
        mode: u32,
        data: Vec<u8>,
    },
    Directory {
        path: String,
        mode: u32,
    },
    Symlink {
        path: String,
        link_target: String,
    },
    Hardlink {
        path: String,
        link_target: String,
    },
    CharDevice {
        path: String,
        major: u32,
        minor: u32,
    },
    BlockDevice {
        path: String,
        major: u32,
        minor: u32,
    },
    Fifo {
        path: String,
    },
}

/// Builds a standards-compliant USTAR `.tar` byte stream in pure Rust (used by CAS tests & fuzzers).
pub fn build_tar_archive(entries: &[SyntheticTarEntry]) -> Vec<u8> {
    let mut out = Vec::with_capacity(entries.len() * 1024 + 1024);

    for entry in entries {
        let (path, mode, size, typeflag, linkname, devmajor, devminor, payload): (
            &str,
            u32,
            u64,
            u8,
            &str,
            u32,
            u32,
            &[u8],
        ) = match entry {
            SyntheticTarEntry::Regular { path, mode, data } => (
                path,
                *mode,
                data.len() as u64,
                b'0',
                "",
                0,
                0,
                data.as_slice(),
            ),
            SyntheticTarEntry::Directory { path, mode } => {
                (path, *mode, 0, b'5', "", 0, 0, &[][..])
            }
            SyntheticTarEntry::Symlink { path, link_target } => {
                (path, 0o777, 0, b'2', link_target.as_str(), 0, 0, &[][..])
            }
            SyntheticTarEntry::Hardlink { path, link_target } => {
                (path, 0o644, 0, b'1', link_target.as_str(), 0, 0, &[][..])
            }
            SyntheticTarEntry::CharDevice { path, major, minor } => {
                (path, 0o666, 0, b'3', "", *major, *minor, &[][..])
            }
            SyntheticTarEntry::BlockDevice { path, major, minor } => {
                (path, 0o666, 0, b'4', "", *major, *minor, &[][..])
            }
            SyntheticTarEntry::Fifo { path } => (path, 0o644, 0, b'6', "", 0, 0, &[][..]),
        };

        // If path or linkname exceeds 100 bytes, emit a PAX extended header (`x`) first!
        if path.len() > 100 || linkname.len() > 100 {
            let mut pax_body = Vec::new();
            append_pax_record(&mut pax_body, "path", path);
            if !linkname.is_empty() {
                append_pax_record(&mut pax_body, "linkpath", linkname);
            }
            let pax_hdr = encode_ustar_header(
                "PaxHeader/entry",
                0o644,
                pax_body.len() as u64,
                b'x',
                "",
                0,
                0,
            );
            out.extend_from_slice(&pax_hdr);
            out.extend_from_slice(&pax_body);
            pad_512(&mut out, pax_body.len());
        }

        let short_path = &path[..path.len().min(100)];
        let short_link = &linkname[..linkname.len().min(100)];
        let hdr = encode_ustar_header(
            short_path, mode, size, typeflag, short_link, devmajor, devminor,
        );
        out.extend_from_slice(&hdr);
        if !payload.is_empty() {
            out.extend_from_slice(payload);
            pad_512(&mut out, payload.len());
        }
    }

    // Two 512-byte zero EOF blocks.
    out.extend_from_slice(&[0u8; 1024]);
    out
}

/// Compresses a `.tar` byte buffer into `.tar.zst`.
pub fn compress_tar_zst(tar_bytes: &[u8], level: i32) -> FsResult<Vec<u8>> {
    Ok(zstd::stream::encode_all(Cursor::new(tar_bytes), level)?)
}

fn append_pax_record(buf: &mut Vec<u8>, key: &str, val: &str) {
    // Format: `<len> <key>=<val>\n` where `<len>` includes its own digits!
    let suffix = format!(" {key}={val}\n");
    let mut digits = 1usize;
    loop {
        let total = digits + suffix.len();
        if total.to_string().len() == digits {
            buf.extend_from_slice(format!("{total}{suffix}").as_bytes());
            break;
        }
        digits = total.to_string().len();
    }
}

fn encode_octal(dst: &mut [u8], val: u64) {
    let width = dst.len() - 1;
    let s = format!("{val:0width$o}");
    let bytes = s.as_bytes();
    let copy_len = bytes.len().min(width);
    dst[..copy_len].copy_from_slice(&bytes[bytes.len() - copy_len..]);
    dst[width] = 0;
}

fn encode_ustar_header(
    name: &str,
    mode: u32,
    size: u64,
    typeflag: u8,
    linkname: &str,
    devmajor: u32,
    devminor: u32,
) -> [u8; TAR_BLOCK] {
    let mut blk = [0u8; TAR_BLOCK];
    let nb = name.as_bytes();
    blk[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
    encode_octal(&mut blk[100..108], u64::from(mode));
    encode_octal(&mut blk[108..116], 0);
    encode_octal(&mut blk[116..124], 0);
    encode_octal(&mut blk[124..136], size);
    encode_octal(&mut blk[136..148], 1_700_000_000);
    blk[148..156].fill(b' ');
    blk[156] = typeflag;
    let lb = linkname.as_bytes();
    blk[157..157 + lb.len().min(100)].copy_from_slice(&lb[..lb.len().min(100)]);
    blk[257..263].copy_from_slice(b"ustar\0");
    blk[263..265].copy_from_slice(b"00");
    encode_octal(&mut blk[329..337], u64::from(devmajor));
    encode_octal(&mut blk[337..345], u64::from(devminor));

    let checksum: u32 = blk.iter().map(|&b| u32::from(b)).sum();
    let chk_s = format!("{checksum:06o}\0 ");
    blk[148..156].copy_from_slice(chk_s.as_bytes());
    blk
}

fn pad_512(buf: &mut Vec<u8>, payload_len: usize) {
    let rem = payload_len % TAR_BLOCK;
    if rem != 0 {
        buf.resize(buf.len() + (TAR_BLOCK - rem), 0);
    }
}

/// Extracts `.tar` or `.tar.zst` bytes into `dest_root` while enforcing strict hostile-archive quarantine.
pub fn unpack_tar_or_zst_safe(
    archive_bytes: &[u8],
    dest_root: &Path,
) -> FsResult<ExtractionReport> {
    fs::create_dir_all(dest_root)?;
    if archive_bytes.len() >= 4 && archive_bytes[..4] == ZSTD_MAGIC {
        let mut decoder = zstd::stream::read::Decoder::new(Cursor::new(archive_bytes))?;
        unpack_tar_reader_safe(&mut decoder, dest_root)
    } else {
        let mut cursor = Cursor::new(archive_bytes);
        unpack_tar_reader_safe(&mut cursor, dest_root)
    }
}

/// Validates and normalizes an archive entry path strictly inside the virtual root (no `/`, no `..`, no NUL).
pub fn sanitize_archive_rel_path(raw: &str) -> FsResult<PathBuf> {
    if raw.is_empty() {
        return Err(FsError::HostileArchive(
            "empty archive entry path".to_string(),
        ));
    }
    if raw.contains('\0') {
        return Err(FsError::HostileArchive(
            "NUL byte injected in archive path".to_string(),
        ));
    }
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err(FsError::HostileArchive(format!(
            "absolute path forbidden in layer archive: `{raw}`"
        )));
    }

    let mut clean = PathBuf::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(seg) => {
                let seg_s = seg.to_str().ok_or_else(|| {
                    FsError::HostileArchive("invalid UTF-8 path segment".to_string())
                })?;
                if seg_s.contains('\\') || seg_s == ".." {
                    return Err(FsError::HostileArchive(format!(
                        "traversal segment `{seg_s}` in `{raw}`"
                    )));
                }
                clean.push(seg_s);
            }
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(FsError::HostileArchive(format!(
                    "parent/root escape component in `{raw}`"
                )));
            }
        }
    }

    if clean.as_os_str().is_empty() {
        // Root "." directory entry itself.
        return Ok(PathBuf::new());
    }
    Ok(clean)
}

/// Virtual symlink resolver ensuring neither single-hop nor multi-hop / cyclic symlink chains
/// ever escape outside `/` of the layer root!
fn validate_virtual_symlink_graph(
    symlinks: &BTreeMap<PathBuf, String>,
    origin_path: &Path,
    raw_target: &str,
) -> FsResult<PathBuf> {
    if raw_target.is_empty() || raw_target.contains('\0') {
        return Err(FsError::HostileArchive(
            "invalid empty or NUL symlink target".to_string(),
        ));
    }

    let mut current_dir = origin_path
        .parent()
        .map_or_else(PathBuf::new, Path::to_path_buf);
    let mut pending_target = raw_target.to_string();
    let mut hops = 0usize;

    loop {
        hops += 1;
        if hops > MAX_SYMLINK_HOPS {
            return Err(FsError::HostileArchive(format!(
                "cyclic or overly deep symlink chain (> {MAX_SYMLINK_HOPS} hops) from `{}`",
                origin_path.display()
            )));
        }

        let mut resolved = if pending_target.starts_with('/') {
            // Wait: absolute symlinks inside a container layer (`/bin/busybox`) could escape if host
            // follows them directly without `RESOLVE_IN_ROOT`! Reject absolute symlinks or require
            // strict in-layer resolution; furthermore, verify target stays within root!
            return Err(FsError::HostileArchive(format!(
                "untrusted absolute symlink `{raw_target}` at `{}` rejected",
                origin_path.display()
            )));
        } else {
            current_dir.clone()
        };

        let mut followed_another_symlink = None;
        let comps: Vec<&str> = pending_target.split('/').collect();
        for (idx, seg) in comps.iter().enumerate() {
            if seg.is_empty() || *seg == "." {
                continue;
            }
            if seg.contains('\\') {
                return Err(FsError::HostileArchive(format!(
                    "backslash in symlink target `{raw_target}`"
                )));
            }
            if *seg == ".." {
                if !resolved.pop() {
                    return Err(FsError::HostileArchive(format!(
                        "symlink `{}` -> `{raw_target}` escapes above layer root!",
                        origin_path.display()
                    )));
                }
                continue;
            }

            resolved.push(seg);
            if let Some(next_link) = symlinks.get(&resolved) {
                let remainder = comps[idx + 1..].join("/");
                current_dir = resolved
                    .parent()
                    .map_or_else(PathBuf::new, Path::to_path_buf);
                pending_target = if remainder.is_empty() {
                    next_link.clone()
                } else {
                    format!("{next_link}/{remainder}")
                };
                followed_another_symlink = Some(());
                break;
            }
        }

        if followed_another_symlink.is_none() {
            return Ok(resolved);
        }
    }
}

/// Ensures no ancestor component of `rel_path` is an existing symlink (blocks 2-step write-through-symlink TAR slips!).
fn assert_no_symlink_ancestors(
    symlinks: &BTreeMap<PathBuf, String>,
    dest_root: &Path,
    rel_path: &Path,
) -> FsResult<()> {
    let mut cur = PathBuf::new();
    if let Some(parent) = rel_path.parent() {
        for comp in parent.components() {
            cur.push(comp);
            if symlinks.contains_key(&cur) {
                return Err(FsError::HostileArchive(format!(
                    "archive entry `{}` traverses through symlinked directory `{}`",
                    rel_path.display(),
                    cur.display()
                )));
            }
            let disk = dest_root.join(&cur);
            if let Ok(meta) = fs::symlink_metadata(&disk) {
                if meta.file_type().is_symlink() {
                    return Err(FsError::HostileArchive(format!(
                        "archive entry `{}` traverses on-disk symlink `{}`",
                        rel_path.display(),
                        cur.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

fn unpack_tar_reader_safe<R: Read>(reader: &mut R, dest_root: &Path) -> FsResult<ExtractionReport> {
    let mut report = ExtractionReport {
        files_extracted: 0,
        dirs_created: 0,
        symlinks_created: 0,
        stripped_suid_sgid_count: 0,
        whiteouts: LayerWhiteouts::default(),
    };
    let mut virtual_symlinks: BTreeMap<PathBuf, String> = BTreeMap::new();

    let mut pax_path: Option<String> = None;
    let mut pax_linkpath: Option<String> = None;
    let mut pax_size: Option<u64> = None;

    loop {
        let mut hdr = [0u8; TAR_BLOCK];
        let n = read_full_or_eof(reader, &mut hdr)?;
        if n == 0 {
            break;
        }
        if n < TAR_BLOCK {
            return Err(FsError::HostileArchive(
                "truncated 512-byte TAR header".to_string(),
            ));
        }
        if hdr.iter().all(|&b| b == 0) {
            break;
        }

        verify_tar_checksum(&hdr)?;

        let typeflag = hdr[156];
        let raw_size = pax_size.take().unwrap_or(parse_tar_octal(&hdr[124..136])?);
        if raw_size > 512 * 1024 * 1024 {
            return Err(FsError::HostileArchive(format!(
                "single TAR member size {raw_size} exceeds 512 MiB quarantine ceiling"
            )));
        }

        // Handle PAX (`x` / `g`) and GNU LongName/LongLink (`L` / `K`) metadata blocks.
        if typeflag == b'x' || typeflag == b'g' {
            let payload = read_member_payload(reader, raw_size as usize)?;
            parse_pax_overrides(&payload, &mut pax_path, &mut pax_linkpath, &mut pax_size)?;
            continue;
        }
        if typeflag == b'L' {
            let payload = read_member_payload(reader, raw_size as usize)?;
            let s = trim_nul_str(&payload)?;
            pax_path = Some(s);
            continue;
        }
        if typeflag == b'K' {
            let payload = read_member_payload(reader, raw_size as usize)?;
            let s = trim_nul_str(&payload)?;
            pax_linkpath = Some(s);
            continue;
        }

        let entry_path_str = match pax_path.take() {
            Some(p) => p,
            None => extract_header_path(&hdr)?,
        };
        let entry_link_str = match pax_linkpath.take() {
            Some(l) => l,
            None => trim_nul_str(&hdr[157..257])?,
        };
        let raw_mode = parse_tar_octal(&hdr[100..108])? as u32;

        // Device / FIFO quarantine check BEFORE touching disk!
        if matches!(typeflag, b'3' | b'4' | b'6') {
            return Err(FsError::HostileArchive(format!(
                "forbidden special device/FIFO typeflag `{}` at `{entry_path_str}`",
                typeflag as char
            )));
        }

        let rel_path = sanitize_archive_rel_path(&entry_path_str)?;
        if rel_path.as_os_str().is_empty() {
            if raw_size > 0 {
                let _ = read_member_payload(reader, raw_size as usize)?;
            }
            continue;
        }

        assert_no_symlink_ancestors(&virtual_symlinks, dest_root, &rel_path)?;

        // Check OCI whiteout markers (`.wh..wh..opq` & `.wh.<name>`).
        if let Some(fname) = rel_path.file_name().and_then(|s| s.to_str()) {
            if fname == ".wh..wh..opq" {
                if raw_size > 0 {
                    let _ = read_member_payload(reader, raw_size as usize)?;
                }
                let parent_rel = rel_path
                    .parent()
                    .map_or_else(String::new, |p| p.to_string_lossy().into_owned());
                report.whiteouts.opaque_dirs.insert(parent_rel);
                continue;
            }
            if let Some(deleted_name) = fname.strip_prefix(".wh.") {
                if raw_size > 0 {
                    let _ = read_member_payload(reader, raw_size as usize)?;
                }
                let target_rel = match rel_path.parent() {
                    Some(p) if !p.as_os_str().is_empty() => p.join(deleted_name),
                    _ => PathBuf::from(deleted_name),
                };
                report
                    .whiteouts
                    .deleted_entries
                    .insert(target_rel.to_string_lossy().into_owned());
                continue;
            }
        }

        let sanitized_mode = if (raw_mode & 0o6000) != 0 {
            report.stripped_suid_sgid_count += 1;
            raw_mode & 0o0777
        } else {
            raw_mode & 0o0777
        };

        let host_dest = dest_root.join(&rel_path);
        if let Some(parent) = host_dest.parent() {
            fs::create_dir_all(parent)?;
        }

        match typeflag {
            0 | b'0' | b'7' => {
                let payload = read_member_payload(reader, raw_size as usize)?;
                if host_dest.symlink_metadata().is_ok() {
                    let _ = fs::remove_file(&host_dest);
                }
                fs::write(&host_dest, &payload)?;
                let mode = if sanitized_mode == 0 {
                    0o644
                } else {
                    sanitized_mode
                };
                fs::set_permissions(&host_dest, fs::Permissions::from_mode(mode))?;
                report.files_extracted += 1;
            }
            b'5' => {
                if raw_size > 0 {
                    let _ = read_member_payload(reader, raw_size as usize)?;
                }
                fs::create_dir_all(&host_dest)?;
                let mode = if sanitized_mode == 0 {
                    0o755
                } else {
                    sanitized_mode | 0o700
                };
                fs::set_permissions(&host_dest, fs::Permissions::from_mode(mode))?;
                report.dirs_created += 1;
            }
            b'2' => {
                if raw_size > 0 {
                    let _ = read_member_payload(reader, raw_size as usize)?;
                }
                // Tentatively add to virtual graph to detect self-loops and multi-hop escapes!
                virtual_symlinks.insert(rel_path.clone(), entry_link_str.clone());
                if let Err(err) =
                    validate_virtual_symlink_graph(&virtual_symlinks, &rel_path, &entry_link_str)
                {
                    virtual_symlinks.remove(&rel_path);
                    return Err(err);
                }
                // Re-validate all existing symlinks in case this new symlink completed a cycle!
                for (origin, tgt) in &virtual_symlinks {
                    validate_virtual_symlink_graph(&virtual_symlinks, origin, tgt)?;
                }
                if host_dest.symlink_metadata().is_ok() {
                    let _ = fs::remove_file(&host_dest);
                }
                symlink(&entry_link_str, &host_dest)?;
                report.symlinks_created += 1;
            }
            b'1' => {
                if raw_size > 0 {
                    let _ = read_member_payload(reader, raw_size as usize)?;
                }
                let link_rel = sanitize_archive_rel_path(&entry_link_str)?;
                assert_no_symlink_ancestors(&virtual_symlinks, dest_root, &link_rel)?;
                if virtual_symlinks.contains_key(&link_rel) {
                    return Err(FsError::HostileArchive(format!(
                        "hardlink `{}` targets symlink `{}`",
                        rel_path.display(),
                        link_rel.display()
                    )));
                }
                let target_on_disk = dest_root.join(&link_rel);
                if !target_on_disk.exists() {
                    return Err(FsError::HostileArchive(format!(
                        "hardlink target `{}` does not exist inside layer",
                        link_rel.display()
                    )));
                }
                if host_dest.symlink_metadata().is_ok() {
                    let _ = fs::remove_file(&host_dest);
                }
                fs::hard_link(&target_on_disk, &host_dest)?;
                report.files_extracted += 1;
            }
            other => {
                return Err(FsError::HostileArchive(format!(
                    "unsupported TAR entry typeflag `{other}` at `{entry_path_str}`"
                )));
            }
        }
    }

    Ok(report)
}

fn read_full_or_eof<R: Read>(r: &mut R, buf: &mut [u8]) -> FsResult<usize> {
    let mut off = 0usize;
    while off < buf.len() {
        let n = r.read(&mut buf[off..])?;
        if n == 0 {
            break;
        }
        off += n;
    }
    Ok(off)
}

fn read_member_payload<R: Read>(r: &mut R, size: usize) -> FsResult<Vec<u8>> {
    let mut data = vec![0u8; size];
    let got = read_full_or_eof(r, &mut data)?;
    if got < size {
        return Err(FsError::HostileArchive(
            "unexpected EOF inside TAR member payload".to_string(),
        ));
    }
    let rem = size % TAR_BLOCK;
    if rem != 0 {
        let pad_len = TAR_BLOCK - rem;
        let mut pad = [0u8; TAR_BLOCK];
        let got_pad = read_full_or_eof(r, &mut pad[..pad_len])?;
        if got_pad < pad_len {
            return Err(FsError::HostileArchive(
                "unexpected EOF inside TAR 512-byte padding".to_string(),
            ));
        }
    }
    Ok(data)
}

fn verify_tar_checksum(hdr: &[u8; TAR_BLOCK]) -> FsResult<()> {
    let stored = parse_tar_octal(&hdr[148..156])? as u32;
    let mut unsigned_sum: u32 = 0;
    let mut signed_sum: i32 = 0;
    for (i, &b) in hdr.iter().enumerate() {
        if (148..156).contains(&i) {
            unsigned_sum += u32::from(b' ');
            signed_sum += i32::from(b' ');
        } else {
            unsigned_sum += u32::from(b);
            signed_sum += i32::from(b as i8);
        }
    }
    if stored != unsigned_sum && stored != (signed_sum as u32) {
        return Err(FsError::HostileArchive(format!(
            "TAR header checksum mismatch: stored={stored:#o}, computed={unsigned_sum:#o}"
        )));
    }
    Ok(())
}

fn parse_tar_octal(field: &[u8]) -> FsResult<u64> {
    if !field.is_empty() && (field[0] & 0x80) != 0 {
        // GNU base-256 binary extension for large integers.
        let mut acc: u64 = 0;
        for &b in &field[1..] {
            acc = acc
                .checked_shl(8)
                .and_then(|v| v.checked_add(u64::from(b)))
                .ok_or_else(|| FsError::HostileArchive("base-256 integer overflow".to_string()))?;
        }
        return Ok(acc);
    }
    let trimmed: Vec<u8> = field
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .filter(|&b| b != b' ')
        .collect();
    if trimmed.is_empty() {
        return Ok(0);
    }
    let s = std::str::from_utf8(&trimmed)
        .map_err(|_| FsError::HostileArchive("invalid ASCII octal field".to_string()))?;
    u64::from_str_radix(s, 8)
        .map_err(|_| FsError::HostileArchive(format!("malformed octal field `{s}`")))
}

fn trim_nul_str(bytes: &[u8]) -> FsResult<String> {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end])
        .map(str::to_owned)
        .map_err(|_| FsError::HostileArchive("invalid UTF-8 string in TAR header".to_string()))
}

fn extract_header_path(hdr: &[u8; TAR_BLOCK]) -> FsResult<String> {
    let name = trim_nul_str(&hdr[0..100])?;
    let is_ustar = &hdr[257..262] == b"ustar";
    if is_ustar {
        let prefix = trim_nul_str(&hdr[345..500])?;
        if !prefix.is_empty() {
            return Ok(format!("{prefix}/{name}"));
        }
    }
    Ok(name)
}

fn parse_pax_overrides(
    payload: &[u8],
    out_path: &mut Option<String>,
    out_link: &mut Option<String>,
    out_size: &mut Option<u64>,
) -> FsResult<()> {
    let text = std::str::from_utf8(payload)
        .map_err(|_| FsError::HostileArchive("non-UTF8 PAX header".to_string()))?;
    let mut cursor = text;
    while !cursor.is_empty() {
        let Some(sp_idx) = cursor.find(' ') else {
            return Err(FsError::HostileArchive(
                "malformed PAX record length".to_string(),
            ));
        };
        let rec_len: usize = cursor[..sp_idx]
            .parse()
            .map_err(|_| FsError::HostileArchive("invalid PAX length integer".to_string()))?;
        if rec_len == 0 || rec_len > cursor.len() {
            return Err(FsError::HostileArchive(
                "PAX record length out of bounds".to_string(),
            ));
        }
        let rec = &cursor[sp_idx + 1..rec_len];
        let rec = rec.strip_suffix('\n').unwrap_or(rec);
        if let Some((k, v)) = rec.split_once('=') {
            match k {
                "path" => *out_path = Some(v.to_string()),
                "linkpath" => *out_link = Some(v.to_string()),
                "size" => {
                    *out_size = Some(
                        v.parse::<u64>()
                            .map_err(|_| FsError::HostileArchive("bad PAX size".to_string()))?,
                    );
                }
                _ => {}
            }
        }
        cursor = &cursor[rec_len..];
    }
    Ok(())
}
