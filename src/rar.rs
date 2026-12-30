//! Native RAR 5.0 archive creator & reader + automatic system tool delegation.
//!
//! Implements the public RAR 5.0 Archive Format specification:
//! - **Native creation** (`create_rar`): writes 100% spec-compliant RAR 5.0
//!   archives (signature `Rar!\x1A\x07\x01\x00`, Main header, File/Dir headers
//!   with UTF-8 names, Unix timestamps, SIMD CRC32, Store method 0, End header)
//!   with streaming 4 MiB I/O and zero external dependencies.
//!   If WinRAR's `rar` / `rar.exe` CLI is installed on the host and compression
//!   (`level != 0`) or encryption (`-p`) is requested, automatically delegates to
//!   it for full proprietary RAR5 compression & AES-256 encryption.
//! - **Native extraction / listing / testing**: parses RAR 5.0 archives natively
//!   with strict Zip-Slip validation. RAR 5.0 Store archives extract in parallel
//!   across all cores at full disk speed with CRC32 verification on every OS;
//!   compressed/encrypted RAR4/RAR5 archives automatically delegate to system
//!   `tar.exe` (Windows 11 libarchive), `bsdtar`, `unrar`, `unar`, or `7z`.

use std::fs::{self, File};
use std::hash::BuildHasherDefault;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, UNIX_EPOCH};

use libdeflater::crc32;
use memmap2::Mmap;
use rayon::prelude::*;

use crate::human;
use crate::zip::FxHashSet;

pub const RAR5_MAGIC: &[u8; 8] = b"Rar!\x1A\x07\x01\x00";

const HEAD_TYPE_MAIN: u64 = 1;
const HEAD_TYPE_FILE: u64 = 2;
const HEAD_TYPE_SERVICE: u64 = 3;
const HEAD_TYPE_CRYPT: u64 = 4;
const HEAD_TYPE_END: u64 = 5;

const HFL_EXTRA: u64 = 0x0001;
const HFL_DATA: u64 = 0x0002;

const FFL_DIR: u64 = 0x0001;
const FFL_TIME: u64 = 0x0002;
const FFL_CRC32: u64 = 0x0004;

const IO_BUF: usize = 4 << 20;
const STREAM_THRESHOLD: u64 = 16 << 20;

#[inline]
fn encode_vint(mut val: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
            out.push(byte);
        } else {
            out.push(byte);
            break;
        }
    }
}

#[inline]
fn decode_vint(data: &[u8], pos: &mut usize) -> Result<u64, String> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let b = *data
            .get(*pos)
            .ok_or_else(|| "truncated RAR5 vint".to_string())?;
        *pos += 1;
        val |= u64::from(b & 0x7F)
            .checked_shl(shift)
            .ok_or_else(|| "RAR5 vint overflow".to_string())?;
        if b & 0x80 == 0 {
            return Ok(val);
        }
        shift += 7;
    }
    Err("RAR5 vint exceeds 10 bytes".into())
}

#[inline]
fn read_u32_le(data: &[u8], pos: &mut usize) -> Result<u32, String> {
    let slice = data
        .get(*pos..*pos + 4)
        .ok_or_else(|| "truncated RAR5 header".to_string())?;
    *pos += 4;
    Ok(u32::from_le_bytes(slice.try_into().unwrap()))
}

fn write_rar5_block<W: Write>(w: &mut W, body: &[u8]) -> io::Result<()> {
    let mut size_and_body = Vec::with_capacity(10 + body.len());
    encode_vint(body.len() as u64, &mut size_and_body);
    size_and_body.extend_from_slice(body);
    let head_crc = crc32(&size_and_body);
    w.write_all(&head_crc.to_le_bytes())?;
    w.write_all(&size_and_body)
}

struct RarInputItem {
    path: PathBuf,
    archive_name: String,
    is_dir: bool,
    size: u64,
    mtime: u32,
}

fn collect_rar_inputs(root: &Path, rel: &Path, out: &mut Vec<RarInputItem>) -> Result<(), String> {
    let meta = fs::symlink_metadata(root)
        .map_err(|e| format!("cannot read {}: {e}", root.display()))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs().min(u32::MAX as u64) as u32)
        .unwrap_or(0);
    let name = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");

    if meta.is_dir() {
        if !name.is_empty() {
            out.push(RarInputItem {
                path: root.to_path_buf(),
                archive_name: name,
                is_dir: true,
                size: 0,
                mtime,
            });
        }
        let mut children: Vec<PathBuf> = fs::read_dir(root)
            .map_err(|e| format!("cannot read dir {}: {e}", root.display()))?
            .filter_map(|e| e.ok().map(|d| d.path()))
            .collect();
        children.sort();
        for child in children {
            if let Some(fname) = child.file_name() {
                collect_rar_inputs(&child, &rel.join(fname), out)?;
            }
        }
    } else if meta.is_file() && !name.is_empty() {
        out.push(RarInputItem {
            path: root.to_path_buf(),
            archive_name: name,
            is_dir: false,
            size: meta.len(),
            mtime,
        });
    }
    Ok(())
}

/// Searches for WinRAR's official `rar` CLI binary on the host.
fn find_winrar_cli() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        for candidate in [
            r"C:\Program Files\WinRAR\Rar.exe",
            r"C:\Program Files (x86)\WinRAR\Rar.exe",
        ] {
            let p = PathBuf::from(candidate);
            if p.exists() {
                return Some(p);
            }
        }
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let p = dir.join("rar.exe");
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let p = dir.join("rar");
                if p.is_file() {
                    return Some(p);
                }
            }
        }
        None
    }
}

/// Builds the RAR5 File Header body (starting from `head_type`) and returns
/// `(body, crc_offset_inside_body)`.
fn build_file_header_body(
    item: &RarInputItem,
    data_crc: u32,
) -> (Vec<u8>, Option<usize>) {
    let mut body = Vec::with_capacity(64 + item.archive_name.len());
    encode_vint(HEAD_TYPE_FILE, &mut body);
    // RAR5 / libarchive expects regular files (even 0-byte files) to carry HFL_DATA.
    let has_data = !item.is_dir;
    let hflags = if has_data { HFL_DATA } else { 0 };
    encode_vint(hflags, &mut body);
    if has_data {
        encode_vint(item.size, &mut body);
    }

    let mut fflags = FFL_TIME;
    if item.is_dir {
        fflags |= FFL_DIR;
    } else {
        fflags |= FFL_CRC32;
    }
    encode_vint(fflags, &mut body);
    encode_vint(if item.is_dir { 0 } else { item.size }, &mut body);

    #[cfg(windows)]
    let (host_os, attrs) = (0u64, if item.is_dir { 0x10u64 } else { 0x20u64 });
    #[cfg(not(windows))]
    let (host_os, attrs) = (1u64, if item.is_dir { 0o040755u64 } else { 0o100644u64 });

    encode_vint(attrs, &mut body);
    body.extend_from_slice(&item.mtime.to_le_bytes());

    let crc_off = if !item.is_dir {
        let off = body.len();
        body.extend_from_slice(&data_crc.to_le_bytes());
        Some(off)
    } else {
        None
    };

    // Compression information = 0: RAR 5.0 version (0), non-solid (0), Store method (0), dict (0).
    encode_vint(0, &mut body);
    encode_vint(host_os, &mut body);
    let name_bytes = item.archive_name.as_bytes();
    encode_vint(name_bytes.len() as u64, &mut body);
    body.extend_from_slice(name_bytes);
    (body, crc_off)
}

#[inline]
fn write_chunked(file: &mut File, data: &[u8]) -> io::Result<()> {
    #[cfg(windows)]
    {
        crate::win_io::write_raw_chunked(file, data)
    }
    #[cfg(not(windows))]
    {
        file.write_all(data)
    }
}

/// Creates a `.rar` (RAR 5.0) archive.
///
/// - If WinRAR's `rar` CLI is installed and compression (`level != 0`) or
///   encryption (`password.is_some()`) is requested, delegates to `rar a -ma5`.
/// - Otherwise writes a standard RAR 5.0 archive natively in Store mode with
///   SIMD CRC32 and streaming 4 MiB I/O (zero external dependencies).
pub fn create_rar(
    output: &Path,
    inputs: &[PathBuf],
    level: i32,
    jobs: usize,
    password: Option<&str>,
    quiet: bool,
    start: Instant,
) -> Result<(), String> {
    if inputs.is_empty() {
        return Err("no input files or directories specified".into());
    }

    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }

    // Delegate compressed or encrypted RAR5 creation to WinRAR's `rar` CLI when installed.
    if (level != 0 || password.is_some())
        && let Some(rar_bin) = find_winrar_cli()
    {
        let m_lvl = if level <= 0 {
            0
        } else if level <= 2 {
            1
        } else if level <= 4 {
            2
        } else if level <= 6 {
            3
        } else if level <= 8 {
            4
        } else {
            5
        };
        let mut cmd = Command::new(&rar_bin);
        cmd.arg("a")
            .arg("-ma5")
            .arg(format!("-m{m_lvl}"))
            .arg(format!("-mt{}", jobs.clamp(1, 64)))
            .arg("-ep1")
            .arg("-r")
            .arg("-y");
        if let Some(pw) = password {
            cmd.arg(format!("-p{pw}"));
        }
        cmd.arg(output);
        for inp in inputs {
            cmd.arg(inp);
        }
        let out = cmd
            .output()
            .map_err(|e| format!("failed to launch {}: {e}", rar_bin.display()))?;
        if !out.status.success() {
            return Err(format!(
                "rar failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        if !quiet {
            let out_sz = fs::metadata(output).map(|m| m.len()).unwrap_or(0);
            println!(
                "Created {} ({}) in {:.3} s (RAR5 via {})",
                output.display(),
                human(out_sz),
                start.elapsed().as_secs_f64(),
                rar_bin.display()
            );
        }
        return Ok(());
    }

    if password.is_some() {
        return Err(
            "RAR5 encryption requires WinRAR's `rar` CLI installed on the system (use .zip -p or .7z -p for built-in AES-256)"
                .into(),
        );
    }

    // Native RAR 5.0 writer (Store mode, 100% spec-compliant, zero dependencies).
    let mut items = Vec::new();
    for inp in inputs {
        let base = inp
            .file_name()
            .ok_or_else(|| format!("invalid input path: {}", inp.display()))?;
        collect_rar_inputs(inp, Path::new(base), &mut items)?;
    }
    if items.is_empty() {
        return Err("no files found to archive".into());
    }

    let mut out_file = File::create(output)
        .map_err(|e| format!("cannot create {}: {e}", output.display()))?;

    let write_res: Result<(u64, u64, u64), String> = (|| {
        // 1. RAR 5.0 Signature
        out_file
            .write_all(RAR5_MAGIC)
            .map_err(|e| format!("write error: {e}"))?;

        // 2. Main Archive Header (type 1, flags 0, archive_flags 0)
        let mut main_body = Vec::with_capacity(4);
        encode_vint(HEAD_TYPE_MAIN, &mut main_body);
        encode_vint(0, &mut main_body);
        encode_vint(0, &mut main_body);
        write_rar5_block(&mut out_file, &main_body).map_err(|e| format!("write error: {e}"))?;

        // Precompute CRCs in parallel for small/medium files (< 16 MiB) while
        // streaming huge files (>= 16 MiB) in a single pass with 4 MiB RAM.
        let mut total_bytes = 0u64;
        let mut n_files = 0u64;
        let mut n_dirs = 0u64;
        let mut stream_buf = Vec::<u8>::new();
        let mut write_buf = Vec::<u8>::with_capacity(IO_BUF);

        let flush_buf = |file: &mut File, buf: &mut Vec<u8>| -> Result<(), String> {
            if !buf.is_empty() {
                write_chunked(file, buf).map_err(|e| format!("write error: {e}"))?;
                buf.clear();
            }
            Ok(())
        };

        for item in &items {
            if item.is_dir {
                let (body, _) = build_file_header_body(item, 0);
                write_rar5_block(&mut write_buf, &body).map_err(|e| format!("write error: {e}"))?;
                if write_buf.len() >= IO_BUF {
                    flush_buf(&mut out_file, &mut write_buf)?;
                }
                n_dirs += 1;
                continue;
            }

            n_files += 1;
            total_bytes += item.size;

            if item.size == 0 {
                let (body, _) = build_file_header_body(item, 0);
                write_rar5_block(&mut write_buf, &body).map_err(|e| format!("write error: {e}"))?;
                if write_buf.len() >= IO_BUF {
                    flush_buf(&mut out_file, &mut write_buf)?;
                }
                continue;
            }

            if item.size >= STREAM_THRESHOLD {
                // Single-pass streaming write + CRC32 + header seek-back patch.
                flush_buf(&mut out_file, &mut write_buf)?;
                let block_start = out_file
                    .stream_position()
                    .map_err(|e| format!("seek error: {e}"))?;
                let (mut body, crc_off) = build_file_header_body(item, 0);
                let mut size_vint = Vec::with_capacity(10);
                encode_vint(body.len() as u64, &mut size_vint);
                let mut hdr = Vec::with_capacity(4 + size_vint.len() + body.len());
                hdr.extend_from_slice(&0u32.to_le_bytes());
                hdr.extend_from_slice(&size_vint);
                hdr.extend_from_slice(&body);
                out_file
                    .write_all(&hdr)
                    .map_err(|e| format!("write error: {e}"))?;

                if stream_buf.len() < IO_BUF {
                    stream_buf.resize(IO_BUF, 0);
                }
                let mut src = File::open(&item.path)
                    .map_err(|e| format!("cannot open {}: {e}", item.path.display()))?;
                let mut running_crc = 0u32;
                let mut written = 0u64;
                loop {
                    let n = src
                        .read(&mut stream_buf)
                        .map_err(|e| format!("read error {}: {e}", item.path.display()))?;
                    if n == 0 {
                        break;
                    }
                    let slice = &stream_buf[..n];
                    running_crc = unsafe {
                        libdeflate_sys::libdeflate_crc32(
                            running_crc,
                            slice.as_ptr() as *const core::ffi::c_void,
                            n,
                        )
                    };
                    write_chunked(&mut out_file, slice)
                        .map_err(|e| format!("write error: {e}"))?;
                    written += n as u64;
                }
                if written != item.size {
                    return Err(format!(
                        "{}: file changed size during archiving",
                        item.path.display()
                    ));
                }
                let end_pos = out_file
                    .stream_position()
                    .map_err(|e| format!("seek error: {e}"))?;

                if let Some(off) = crc_off {
                    body[off..off + 4].copy_from_slice(&running_crc.to_le_bytes());
                }
                let mut patched_sb = Vec::with_capacity(size_vint.len() + body.len());
                patched_sb.extend_from_slice(&size_vint);
                patched_sb.extend_from_slice(&body);
                let head_crc = crc32(&patched_sb);

                out_file
                    .seek(SeekFrom::Start(block_start))
                    .map_err(|e| format!("seek error: {e}"))?;
                out_file
                    .write_all(&head_crc.to_le_bytes())
                    .map_err(|e| format!("patch error: {e}"))?;
                out_file
                    .write_all(&patched_sb)
                    .map_err(|e| format!("patch error: {e}"))?;
                out_file
                    .seek(SeekFrom::Start(end_pos))
                    .map_err(|e| format!("seek error: {e}"))?;
            } else {
                let data = fs::read(&item.path)
                    .map_err(|e| format!("cannot read {}: {e}", item.path.display()))?;
                let data_crc = crc32(&data);
                let (body, _) = build_file_header_body(item, data_crc);
                write_rar5_block(&mut write_buf, &body).map_err(|e| format!("write error: {e}"))?;
                if write_buf.len() + data.len() > IO_BUF {
                    flush_buf(&mut out_file, &mut write_buf)?;
                    if data.len() >= IO_BUF {
                        write_chunked(&mut out_file, &data)
                            .map_err(|e| format!("write error: {e}"))?;
                    } else {
                        write_buf.extend_from_slice(&data);
                    }
                } else {
                    write_buf.extend_from_slice(&data);
                }
            }
        }

        // 3. End of Archive Header (type 5, flags 0, end_flags 0)
        let mut end_body = Vec::with_capacity(4);
        encode_vint(HEAD_TYPE_END, &mut end_body);
        encode_vint(0, &mut end_body);
        encode_vint(0, &mut end_body);
        write_rar5_block(&mut write_buf, &end_body).map_err(|e| format!("write error: {e}"))?;
        flush_buf(&mut out_file, &mut write_buf)?;
        out_file.flush().map_err(|e| format!("flush error: {e}"))?;
        Ok((n_files, n_dirs, total_bytes))
    })();

    drop(out_file);
    let (n_files, n_dirs, total_bytes) = match write_res {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(output);
            return Err(e);
        }
    };

    if !quiet {
        let out_sz = fs::metadata(output).map(|m| m.len()).unwrap_or(0);
        let dt = start.elapsed().as_secs_f64();
        let rate = if dt > 0.0 {
            total_bytes as f64 / dt
        } else {
            0.0
        };
        let note = if level != 0 {
            " [native RAR5 store; install WinRAR `rar` CLI for compressed RAR5]"
        } else {
            " [native RAR5 store]"
        };
        println!(
            "Created {} ({n_files} files, {n_dirs} dirs): {} -> {} in {:.3} s  [{}/s]{note}",
            output.display(),
            human(total_bytes),
            human(out_sz),
            dt,
            human(rate as u64)
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Native RAR 5.0 parser & parallel Store extractor (+ system fallback)
// ---------------------------------------------------------------------------

struct Rar5Entry {
    name: String,
    is_dir: bool,
    unpacked_size: u64,
    data_offset: usize,
    data_size: usize,
    crc32: Option<u32>,
    method: u8,
}

enum Rar5ParseOutcome {
    /// Parsed as a native RAR 5.0 archive whose file entries are all Store (method 0).
    NativeStore(Vec<Rar5Entry>),
    /// Valid RAR archive, but requires an external decompressor (RAR4, compressed, encrypted, or split).
    NeedsExternal,
}

fn parse_rar5(data: &[u8]) -> Result<Rar5ParseOutcome, String> {
    if data.len() < 8 || &data[..8] != RAR5_MAGIC {
        return Ok(Rar5ParseOutcome::NeedsExternal);
    }

    let mut pos = 8usize;
    let mut entries = Vec::new();
    let mut has_compressed = false;

    while pos + 4 <= data.len() {
        let expected_crc = read_u32_le(data, &mut pos)?;
        let crc_start = pos;
        let head_size = usize::try_from(decode_vint(data, &mut pos)?)
            .map_err(|_| "RAR5 header size overflow".to_string())?;
        let head_end = pos
            .checked_add(head_size)
            .filter(|&end| end <= data.len())
            .ok_or_else(|| "truncated RAR5 header".to_string())?;

        let got_crc = crc32(&data[crc_start..head_end]);
        if got_crc != expected_crc {
            return Err("RAR5 header CRC32 mismatch".into());
        }

        let mut hp = pos;
        let head_type = decode_vint(data, &mut hp)?;
        let head_flags = decode_vint(data, &mut hp)?;

        let _extra_size = if head_flags & HFL_EXTRA != 0 {
            decode_vint(data, &mut hp)?
        } else {
            0
        };
        let data_size_u64 = if head_flags & HFL_DATA != 0 {
            decode_vint(data, &mut hp)?
        } else {
            0
        };
        let data_size = usize::try_from(data_size_u64)
            .map_err(|_| "RAR5 data size overflow".to_string())?;
        let data_start = head_end;
        let data_end = data_start
            .checked_add(data_size)
            .filter(|&end| end <= data.len())
            .ok_or_else(|| "truncated RAR5 data area".to_string())?;

        match head_type {
            HEAD_TYPE_CRYPT => return Ok(Rar5ParseOutcome::NeedsExternal),
            HEAD_TYPE_MAIN | HEAD_TYPE_SERVICE => {}
            HEAD_TYPE_END => break,
            HEAD_TYPE_FILE => {
                // Split-across-volumes flags (0x0008 / 0x0010) need external handling.
                if head_flags & (0x0008 | 0x0010) != 0 {
                    return Ok(Rar5ParseOutcome::NeedsExternal);
                }
                let file_flags = decode_vint(data, &mut hp)?;
                let unpacked_size = decode_vint(data, &mut hp)?;
                let _attrs = decode_vint(data, &mut hp)?;
                if file_flags & FFL_TIME != 0 {
                    let _mtime = read_u32_le(data, &mut hp)?;
                }
                let entry_crc = if file_flags & FFL_CRC32 != 0 {
                    Some(read_u32_le(data, &mut hp)?)
                } else {
                    None
                };
                let comp_info = decode_vint(data, &mut hp)?;
                let method = ((comp_info >> 7) & 0x07) as u8;
                let _host_os = decode_vint(data, &mut hp)?;
                let name_len = usize::try_from(decode_vint(data, &mut hp)?)
                    .map_err(|_| "RAR5 name length overflow".to_string())?;
                let name_bytes = data
                    .get(hp..hp + name_len)
                    .ok_or_else(|| "truncated RAR5 entry name".to_string())?;
                let raw_name = String::from_utf8_lossy(name_bytes);
                let safe_name = crate::zip::normalize_name(&raw_name)
                    .map_err(|why| format!("unsafe RAR entry path {raw_name:?}: {why}"))?;

                let is_dir = (file_flags & FFL_DIR) != 0;
                if !is_dir && method != 0 {
                    has_compressed = true;
                }
                if !safe_name.is_empty() {
                    entries.push(Rar5Entry {
                        name: safe_name,
                        is_dir,
                        unpacked_size,
                        data_offset: data_start,
                        data_size,
                        crc32: entry_crc,
                        method,
                    });
                }
            }
            _ => {}
        }
        pos = data_end;
    }

    if has_compressed {
        Ok(Rar5ParseOutcome::NeedsExternal)
    } else {
        Ok(Rar5ParseOutcome::NativeStore(entries))
    }
}

fn find_external_rar_extractor() -> Option<(PathBuf, &'static str)> {
    #[cfg(windows)]
    {
        let sys_tar = PathBuf::from(r"C:\Windows\System32\tar.exe");
        if sys_tar.exists() {
            return Some((sys_tar, "tar"));
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        let candidates: &[(&str, &str)] = if cfg!(windows) {
            &[
                ("unrar.exe", "unrar"),
                ("7z.exe", "7z"),
                ("bsdtar.exe", "tar"),
            ]
        } else {
            &[
                ("bsdtar", "tar"),
                ("unrar", "unrar"),
                ("7z", "7z"),
                ("7zz", "7z"),
            ]
        };
        for &(bin, kind) in candidates {
            for dir in std::env::split_paths(&path_var) {
                let p = dir.join(bin);
                if p.is_file() {
                    return Some((p, kind));
                }
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub fn extract_rar(
    path: &Path,
    dest: &Path,
    password: Option<&str>,
    skip_existing: bool,
    test_only: bool,
    quiet: bool,
    jobs: usize,
    includes: &[String],
    excludes: &[String],
    start: Instant,
) -> Result<(), String> {
    let f = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let map = unsafe { Mmap::map(&f) }.map_err(|e| format!("cannot map {}: {e}", path.display()))?;

    match parse_rar5(&map)? {
        Rar5ParseOutcome::NativeStore(entries) => {
            if !test_only {
                fs::create_dir_all(dest)
                    .map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
            }
            let dest_abs = if test_only {
                None
            } else {
                Some(if dest.is_absolute() {
                    dest.to_path_buf()
                } else {
                    std::env::current_dir()
                        .map_err(|e| format!("cannot resolve cwd: {e}"))?
                        .join(dest)
                })
            };

            let mut dirs_set: FxHashSet<&str> =
                FxHashSet::with_capacity_and_hasher(64, BuildHasherDefault::default());
            let mut files: Vec<&Rar5Entry> = Vec::with_capacity(entries.len());
            let mut n_dirs = 0u64;

            for e in &entries {
                if !crate::smart::matches_filters(&e.name, includes, excludes) {
                    continue;
                }
                if e.is_dir {
                    n_dirs += 1;
                    if !test_only {
                        let mut cur = e.name.as_str();
                        while !cur.is_empty() && dirs_set.insert(cur) {
                            match cur.rsplit_once('/') {
                                Some((p, _)) => cur = p,
                                None => break,
                            }
                        }
                    }
                } else {
                    if !test_only
                        && let Some((parent, _)) = e.name.rsplit_once('/')
                    {
                        let mut cur = parent;
                        while !cur.is_empty() && dirs_set.insert(cur) {
                            match cur.rsplit_once('/') {
                                Some((p, _)) => cur = p,
                                None => break,
                            }
                        }
                    }
                    files.push(e);
                }
            }

            #[cfg(windows)]
            let base_w = dest_abs.as_deref().map(crate::win_io::WidePathBuf::from_dest);

            if !test_only && !dirs_set.is_empty() {
                let mut dirs: Vec<&str> = dirs_set.into_iter().collect();
                dirs.sort_unstable_by_key(|d| d.len());
                #[cfg(windows)]
                {
                    let mut wp = base_w.as_ref().unwrap().clone_base();
                    for d in dirs {
                        wp.create_dir(d)
                            .map_err(|err| format!("cannot create dir {d}: {err}"))?;
                    }
                }
                #[cfg(not(windows))]
                {
                    let droot = dest_abs.as_ref().unwrap();
                    for d in dirs {
                        let rel: PathBuf = d.split('/').collect();
                        fs::create_dir_all(droot.join(rel))
                            .map_err(|err| format!("cannot create dir {d}: {err}"))?;
                    }
                }
            }

            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(jobs.min(files.len().max(1)))
                .build()
                .map_err(|e| format!("thread pool error: {e}"))?;
            let n_files = AtomicU64::new(0);
            let n_bytes = AtomicU64::new(0);

            let extract_entry = |e: &Rar5Entry,
                                 #[cfg(windows)] state: &mut Option<crate::win_io::WidePathBuf>|
             -> Result<(), String> {
                let payload = &map[e.data_offset..e.data_offset + e.data_size];
                if payload.len() as u64 != e.unpacked_size || e.method != 0 {
                    return Err(format!("{}: RAR5 stored size mismatch", e.name));
                }
                if test_only {
                    if let Some(exp) = e.crc32
                        && crc32(payload) != exp
                    {
                        return Err(format!("{}: CRC32 mismatch", e.name));
                    }
                    n_files.fetch_add(1, Ordering::Relaxed);
                    n_bytes.fetch_add(e.unpacked_size, Ordering::Relaxed);
                    return Ok(());
                }

                #[cfg(windows)]
                {
                    let ptr = state.as_mut().unwrap().set_rel(&e.name);
                    let wrote = if let Some(exp) = e.crc32 {
                        if payload.len() >= (4 << 20) {
                            crate::win_io::write_file_fast_fused_crc(
                                ptr,
                                payload,
                                skip_existing,
                                None,
                                exp,
                            )
                            .map_err(|err| format!("{}: {err}", e.name))?
                        } else {
                            if crc32(payload) != exp {
                                return Err(format!("{}: CRC32 mismatch", e.name));
                            }
                            crate::win_io::write_file_fast(ptr, payload, skip_existing, None)
                                .map_err(|err| format!("{}: {err}", e.name))?
                        }
                    } else {
                        crate::win_io::write_file_fast(ptr, payload, skip_existing, None)
                            .map_err(|err| format!("{}: {err}", e.name))?
                    };
                    if wrote {
                        n_files.fetch_add(1, Ordering::Relaxed);
                        n_bytes.fetch_add(e.unpacked_size, Ordering::Relaxed);
                    }
                }
                #[cfg(not(windows))]
                {
                    if let Some(exp) = e.crc32
                        && crc32(payload) != exp
                    {
                        return Err(format!("{}: CRC32 mismatch", e.name));
                    }
                    let rel: PathBuf = e.name.split('/').collect();
                    let target = dest_abs.as_ref().unwrap().join(rel);
                    if !(skip_existing && target.exists()) {
                        fs::write(&target, payload)
                            .map_err(|err| format!("{}: {err}", e.name))?;
                        n_files.fetch_add(1, Ordering::Relaxed);
                        n_bytes.fetch_add(e.unpacked_size, Ordering::Relaxed);
                    }
                }
                Ok(())
            };

            #[cfg(windows)]
            pool.install(|| {
                files.par_iter().try_for_each_init(
                    || base_w.as_ref().map(crate::win_io::WidePathBuf::clone_base),
                    |state, e| extract_entry(e, state),
                )
            })?;
            #[cfg(not(windows))]
            pool.install(|| files.par_iter().try_for_each(|e| extract_entry(e)))?;

            if !quiet {
                let nf = n_files.load(Ordering::Relaxed);
                let nb = n_bytes.load(Ordering::Relaxed);
                let dt = start.elapsed().as_secs_f64();
                let rate = if dt > 0.0 { nb as f64 / dt } else { 0.0 };
                let verb = if test_only { "Verified" } else { "Extracted" };
                println!(
                    "{verb} {nf} files, {n_dirs} dirs ({}) in {:.3} s  [{}/s]",
                    human(nb),
                    dt,
                    human(rate as u64)
                );
            }
            Ok(())
        }
        Rar5ParseOutcome::NeedsExternal => {
            let (bin, kind) = find_external_rar_extractor().ok_or(
                "compressed RAR extraction requires system libarchive (tar/bsdtar), unrar, or 7z",
            )?;
            let mut cmd = Command::new(&bin);
            match (kind, test_only) {
                ("tar", true) => {
                    cmd.arg("-tf").arg(path);
                }
                ("tar", false) => {
                    fs::create_dir_all(dest)
                        .map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
                    cmd.arg("-xf").arg(path).arg("-C").arg(dest);
                }
                ("unrar", true) => {
                    cmd.arg("t").arg("-y");
                    if let Some(pw) = password {
                        cmd.arg(format!("-p{pw}"));
                    }
                    cmd.arg(path);
                }
                ("unrar", false) => {
                    fs::create_dir_all(dest)
                        .map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
                    cmd.arg("x").arg("-y");
                    if let Some(pw) = password {
                        cmd.arg(format!("-p{pw}"));
                    }
                    cmd.arg(path).arg(dest);
                }
                ("7z", true) => {
                    cmd.arg("t").arg("-y");
                    if let Some(pw) = password {
                        cmd.arg(format!("-p{pw}"));
                    }
                    cmd.arg(path);
                }
                ("7z", false) => {
                    fs::create_dir_all(dest)
                        .map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
                    cmd.arg("x").arg("-y").arg(format!("-o{}", dest.display()));
                    if let Some(pw) = password {
                        cmd.arg(format!("-p{pw}"));
                    }
                    cmd.arg(path);
                }
                _ => return Err("unsupported external RAR backend".into()),
            }
            let out = cmd
                .output()
                .map_err(|e| format!("failed to launch {}: {e}", bin.display()))?;
            if !out.status.success() {
                return Err(format!(
                    "RAR operation failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            if !quiet {
                let verb = if test_only { "Verified" } else { "Extracted" };
                println!(
                    "{verb} RAR archive {} in {:.3} s (via {})",
                    path.display(),
                    start.elapsed().as_secs_f64(),
                    bin.display()
                );
            }
            Ok(())
        }
    }
}

pub fn list_rar(path: &Path) -> Result<(), String> {
    let f = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let map = unsafe { Mmap::map(&f) }.map_err(|e| format!("cannot map {}: {e}", path.display()))?;

    if let Rar5ParseOutcome::NativeStore(entries) = parse_rar5(&map)? {
        println!("{:<8} {:>12}  Name", "Type", "Size");
        let mut n_files = 0u64;
        let mut n_dirs = 0u64;
        let mut total = 0u64;
        for e in &entries {
            if e.is_dir {
                n_dirs += 1;
                println!("{:<8} {:>12}  {}/", "dir", "-", e.name);
            } else {
                n_files += 1;
                total += e.unpacked_size;
                println!("{:<8} {:>12}  {}", "file", e.unpacked_size, e.name);
            }
        }
        println!("Total: {n_files} files, {n_dirs} dirs, {}", human(total));
        return Ok(());
    }

    let (bin, kind) = find_external_rar_extractor()
        .ok_or("listing compressed RAR requires system tar/bsdtar, unrar, or 7z")?;
    let mut cmd = Command::new(&bin);
    match kind {
        "tar" => cmd.arg("-tf").arg(path),
        "unrar" => cmd.arg("lb").arg(path),
        "7z" => cmd.arg("l").arg(path),
        _ => return Err("unsupported external RAR backend".into()),
    };
    let out = cmd
        .output()
        .map_err(|e| format!("failed to launch {}: {e}", bin.display()))?;
    if !out.status.success() {
        return Err(format!(
            "RAR list failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    print!("{}", String::from_utf8_lossy(&out.stdout));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_rar5_roundtrip() {
        let root = std::env::temp_dir().join(format!("rz_rar5_rt_{}", std::process::id()));
        let src = root.join("src");
        let out_rar = root.join("test.rar");
        let ext = root.join("ext");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(src.join("nested")).unwrap();

        let payload_a = b"Hello native RAR 5.0 from rustzip!\n".repeat(500);
        let payload_b = (0u8..=255u8).cycle().take(12345).collect::<Vec<u8>>();
        fs::write(src.join("hello.txt"), &payload_a).unwrap();
        fs::write(src.join("nested/data.bin"), &payload_b).unwrap();
        fs::write(src.join("empty.txt"), b"").unwrap();

        create_rar(&out_rar, std::slice::from_ref(&src), 0, 4, None, true, Instant::now())
            .unwrap();
        assert!(out_rar.exists());

        // Verify in-RAM test
        extract_rar(&out_rar, &ext, None, false, true, true, 4, &[], &[], Instant::now()).unwrap();

        // Extract and verify bytes match
        extract_rar(&out_rar, &ext, None, false, false, true, 4, &[], &[], Instant::now())
            .unwrap();
        assert_eq!(fs::read(ext.join("src/hello.txt")).unwrap(), payload_a);
        assert_eq!(fs::read(ext.join("src/nested/data.bin")).unwrap(), payload_b);
        assert_eq!(fs::read(ext.join("src/empty.txt")).unwrap(), b"");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_malicious_rar5_paths() {
        for bad in ["../../evil.txt", "/etc/passwd", r"C:\evil.txt", r"\\?\C:\evil.txt"] {
            let mut archive = Vec::new();
            archive.extend_from_slice(RAR5_MAGIC);

            let mut main_body = Vec::new();
            encode_vint(HEAD_TYPE_MAIN, &mut main_body);
            encode_vint(0, &mut main_body);
            encode_vint(0, &mut main_body);
            write_rar5_block(&mut archive, &main_body).unwrap();

            let item = RarInputItem {
                path: PathBuf::new(),
                archive_name: bad.to_string(),
                is_dir: false,
                size: 4,
                mtime: 0,
            };
            let (body, _) = build_file_header_body(&item, crc32(b"evil"));
            write_rar5_block(&mut archive, &body).unwrap();
            archive.extend_from_slice(b"evil");

            let mut end_body = Vec::new();
            encode_vint(HEAD_TYPE_END, &mut end_body);
            encode_vint(0, &mut end_body);
            encode_vint(0, &mut end_body);
            write_rar5_block(&mut archive, &end_body).unwrap();

            assert!(
                parse_rar5(&archive).is_err(),
                "expected malicious RAR5 entry {bad:?} to be rejected"
            );
        }
    }
}
