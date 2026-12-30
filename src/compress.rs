//! Smart parallel ZIP creator using libdeflate + mmap + Rayon.
//!
//! Automatically detects already-compressed files (by extension, magic bytes,
//! and a fast 8 KiB sample probe) and stores them at memory speed. Compresses
//! everything else in parallel with automatic STORE fallback if compression
//! does not shrink the file. Emits UTF-8 names, DOS timestamps, and Zip64
//! headers whenever required.

use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use libdeflater::crc32;
use memmap2::Mmap;
use rayon::prelude::*;

use crate::human;
use crate::smart::{self, RawCompressor};

const ZIP_UTF8_FLAG: u16 = 0x0800;
const VERSION_DEFLATE: u16 = 20;
const VERSION_ZIP64: u16 = 45;
const U32_MAX: u64 = 0xFFFF_FFFF;
/// Files at or above this size are read via `mmap` instead of `fs::read`.
const MMAP_THRESHOLD: u64 = 64 << 10;
/// Large unencrypted STORE entries stream straight from disk in 4 MiB chunks
/// with zero full-file RAM allocation and single-pass CRC32.
const STREAM_STORE_THRESHOLD: u64 = 16 << 20;
const BATCH_MAX_FILES: usize = 1024;
/// Buffer size for sequential ZIP header/payload output.
const OUT_BUF_CAP: usize = 4 << 20;

#[derive(Clone, Copy, Debug)]
pub enum Level {
    /// Smart auto selection (level 6 for compressible files, STORE for incompressible).
    Auto,
    /// Fixed libdeflate level (0 = store, 1..=12 = deflate).
    Fixed(i32),
}

pub struct CompressOpts {
    pub output: PathBuf,
    pub inputs: Vec<PathBuf>,
    pub level: Level,
    pub jobs: usize,
    pub quiet: bool,
    pub verbose: bool,
    pub password: Option<String>,
}

struct InputItem {
    path: PathBuf,
    archive_name: String,
    is_dir: bool,
    size: u64,
    dos_time: u16,
    dos_date: u16,
}

enum Payload {
    Bytes(Vec<u8>),
    /// Zero-copy memory-mapped STORE payload (avoids allocating/copying into RAM).
    Mmap(Mmap),
    /// Unencrypted stored file streamed directly from disk in a single pass.
    StreamFile(PathBuf),
    /// Huge compressible file streamed via `flate2` DeflateEncoder (zero OOM).
    StreamDeflate(PathBuf, i32),
}

struct CompressedEntry {
    name: String,
    method: u16,
    aes_actual_method: Option<u16>,
    crc32: u32,
    comp_size: u64,
    uncomp_size: u64,
    dos_time: u16,
    dos_date: u16,
    is_dir: bool,
    payload: Payload,
}

struct CdRecord {
    name: String,
    method: u16,
    aes_actual_method: Option<u16>,
    crc32: u32,
    comp_size: u64,
    uncomp_size: u64,
    dos_time: u16,
    dos_date: u16,
    local_offset: u64,
    is_dir: bool,
}

struct FastWriter {
    file: File,
    buf: Vec<u8>,
    pos: u64,
}

impl FastWriter {
    fn new(file: File) -> Self {
        FastWriter {
            file,
            buf: Vec::with_capacity(OUT_BUF_CAP),
            pos: 0,
        }
    }

    #[inline]
    fn pos(&self) -> u64 {
        self.pos
    }

    #[inline]
    fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.pos += data.len() as u64;
        if data.len() >= OUT_BUF_CAP {
            self.flush()?;
            write_chunked(&mut self.file, data)
        } else {
            if self.buf.len() + data.len() > OUT_BUF_CAP {
                self.flush()?;
            }
            self.buf.extend_from_slice(data);
            Ok(())
        }
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            write_chunked(&mut self.file, &self.buf)?;
            self.buf.clear();
        }
        Ok(())
    }

    /// Streams `src_path` straight into the output file in 4 MiB chunks,
    /// computing CRC32 in the same single pass with only 4 MiB of RAM.
    fn stream_store_file(&mut self, src_path: &Path) -> io::Result<u32> {
        self.flush()?;
        let mut src = File::open(src_path)?;
        let mut buf = vec![0u8; OUT_BUF_CAP];
        let mut running_crc = 0u32;
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let slice = &buf[..n];
            running_crc = unsafe {
                libdeflate_sys::libdeflate_crc32(
                    running_crc,
                    slice.as_ptr() as *const core::ffi::c_void,
                    n,
                )
            };
            write_chunked(&mut self.file, slice)?;
            self.pos += n as u64;
        }
        Ok(running_crc)
    }

    /// Streams and DEFLATE-compresses `src_path` in 4 MiB chunks, computing
    /// CRC32 in the same single pass. Returns `(crc32, comp_size)`.
    fn stream_deflate_file(&mut self, src_path: &Path, level: i32) -> io::Result<(u32, u64)> {
        self.flush()?;
        let start_pos = self.pos;
        let mut src = File::open(src_path)?;
        let mut enc = flate2::write::DeflateEncoder::new(
            &mut self.file,
            flate2::Compression::new(level.clamp(1, 9) as u32),
        );
        let mut buf = vec![0u8; OUT_BUF_CAP];
        let mut running_crc = 0u32;
        loop {
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            let slice = &buf[..n];
            running_crc = unsafe {
                libdeflate_sys::libdeflate_crc32(
                    running_crc,
                    slice.as_ptr() as *const core::ffi::c_void,
                    n,
                )
            };
            enc.write_all(slice)?;
        }
        let f = enc.finish()?;
        let end_pos = f.stream_position()?;
        let comp_size = end_pos - start_pos;
        self.pos = end_pos;
        Ok((running_crc, comp_size))
    }

    /// Patches a 4-byte CRC32 at `offset` in the already-written local header.
    fn patch_u32_at(&mut self, offset: u64, val: u32) -> io::Result<()> {
        self.flush()?;
        self.file.seek(SeekFrom::Start(offset))?;
        self.file.write_all(&val.to_le_bytes())?;
        self.file.seek(SeekFrom::Start(self.pos))?;
        Ok(())
    }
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

/// Converts a `SystemTime` into `(dos_time, dos_date)` in UTC (approximate local-free DOS stamp).
fn system_time_to_dos(st: SystemTime) -> (u16, u16) {
    let secs = st
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    // Civil date from Unix days (Howard Hinnant's algorithm).
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = (rem / 3600) as u16;
    let min = ((rem % 3600) / 60) as u16;
    let sec = ((rem % 60) / 2) as u16;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u16;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u16;
    if month <= 2 {
        year += 1;
    }

    if year < 1980 {
        return (0, (1 << 5) | 1); // 1980-01-01 00:00:00
    }
    let y = (year - 1980).min(127) as u16;
    let dos_date = (y << 9) | (month << 5) | day;
    let dos_time = (hour << 11) | (min << 5) | sec;
    (dos_time, dos_date)
}

fn path_to_archive_name(rel: &Path) -> String {
    let mut out = String::new();
    for (i, comp) in rel.components().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(&comp.as_os_str().to_string_lossy());
    }
    out
}

fn collect_recursive(
    root_path: &Path,
    rel_prefix: &Path,
    out: &mut Vec<InputItem>,
) -> Result<(), String> {
    let meta = fs::symlink_metadata(root_path)
        .map_err(|e| format!("cannot read {}: {e}", root_path.display()))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    let (dos_time, dos_date) = meta
        .modified()
        .map(system_time_to_dos)
        .unwrap_or((0, (1 << 5) | 1));

    if meta.is_dir() {
        let mut name = path_to_archive_name(rel_prefix);
        if !name.is_empty() {
            if !name.ends_with('/') {
                name.push('/');
            }
            out.push(InputItem {
                path: root_path.to_path_buf(),
                archive_name: name,
                is_dir: true,
                size: 0,
                dos_time,
                dos_date,
            });
        }
        let rd = fs::read_dir(root_path)
            .map_err(|e| format!("cannot read directory {}: {e}", root_path.display()))?;
        let mut children: Vec<PathBuf> = Vec::new();
        for entry in rd {
            let entry = entry.map_err(|e| format!("cannot read directory entry: {e}"))?;
            children.push(entry.path());
        }
        children.sort();
        for child in children {
            let Some(fname) = child.file_name() else {
                continue;
            };
            let child_rel = rel_prefix.join(fname);
            collect_recursive(&child, &child_rel, out)?;
        }
    } else if meta.is_file() {
        let name = path_to_archive_name(rel_prefix);
        if !name.is_empty() {
            out.push(InputItem {
                path: root_path.to_path_buf(),
                archive_name: name,
                is_dir: false,
                size: meta.len(),
                dos_time,
                dos_date,
            });
        }
    }
    Ok(())
}

fn process_item(
    item: &InputItem,
    level: Level,
    password: Option<&str>,
    stream_deflate_threshold: u64,
    comp: &mut Option<RawCompressor>,
    probe_comp: &mut RawCompressor,
    probe_buf: &mut Vec<u8>,
) -> Result<CompressedEntry, String> {
    if item.is_dir {
        return Ok(CompressedEntry {
            name: item.archive_name.clone(),
            method: 0,
            aes_actual_method: None,
            crc32: 0,
            comp_size: 0,
            uncomp_size: 0,
            dos_time: item.dos_time,
            dos_date: item.dos_date,
            is_dir: true,
            payload: Payload::Bytes(Vec::new()),
        });
    }

    if item.size == 0 {
        let (method, aes_actual_method, payload) = if let Some(pw) = password {
            (
                crate::crypto::AES_METHOD,
                Some(0),
                crate::crypto::encrypt_aes256(&[], pw)?,
            )
        } else {
            (0, None, Vec::new())
        };
        return Ok(CompressedEntry {
            name: item.archive_name.clone(),
            method,
            aes_actual_method,
            crc32: 0,
            comp_size: payload.len() as u64,
            uncomp_size: 0,
            dos_time: item.dos_time,
            dos_date: item.dos_date,
            is_dir: false,
            payload: Payload::Bytes(payload),
        });
    }

    // Fast path for huge unencrypted files that are already incompressible or
    // explicitly stored: stream directly from disk in 4 MiB chunks with a
    // single-pass CRC32 (zero multi-GB RAM allocation or copy).
    if password.is_none() && item.size >= STREAM_STORE_THRESHOLD {
        let mut head = [0u8; 64];
        let should_stream_store = match level {
            Level::Fixed(0) => true,
            Level::Fixed(_) => {
                let mut f = File::open(&item.path)
                    .map_err(|e| format!("cannot open {}: {e}", item.path.display()))?;
                let n = f.read(&mut head).unwrap_or(0);
                smart::is_incompressible_ext(&item.path)
                    || smart::is_incompressible_magic(&head[..n])
            }
            Level::Auto => {
                let mut f = File::open(&item.path)
                    .map_err(|e| format!("cannot open {}: {e}", item.path.display()))?;
                let n = f.read(&mut head).unwrap_or(0);
                if smart::is_incompressible_ext(&item.path)
                    || smart::is_incompressible_magic(&head[..n])
                {
                    true
                } else {
                    // Probe 8 KiB from the middle without mapping the entire file.
                    let mut sample = [0u8; 8 << 10];
                    let _ = f.seek(SeekFrom::Start(item.size / 2));
                    let sn = f.read(&mut sample).unwrap_or(0);
                    smart::probe_incompressible(&sample[..sn], probe_comp, probe_buf)
                }
            }
        };
        if should_stream_store {
            return Ok(CompressedEntry {
                name: item.archive_name.clone(),
                method: 0,
                aes_actual_method: None,
                crc32: 0, // Patched after single-pass streaming write.
                comp_size: item.size,
                uncomp_size: item.size,
                dos_time: item.dos_time,
                dos_date: item.dos_date,
                is_dir: false,
                payload: Payload::StreamFile(item.path.clone()),
            });
        }
        // Huge compressible file exceeding the RAM budget: stream-deflate so
        // rustzip never OOMs even on 50 GB logs.
        if item.size > stream_deflate_threshold {
            let lvl = match level {
                Level::Auto => 4,
                Level::Fixed(l) => l.clamp(1, 9),
            };
            return Ok(CompressedEntry {
                name: item.archive_name.clone(),
                method: 8,
                aes_actual_method: None,
                crc32: 0, // Patched after streaming write.
                comp_size: item.size, // Forces Zip64 header slot when large; patched after write.
                uncomp_size: item.size,
                dos_time: item.dos_time,
                dos_date: item.dos_date,
                is_dir: false,
                payload: Payload::StreamDeflate(item.path.clone(), lvl),
            });
        }
    }

    // Smart read: avoid mmap overhead for small files, mmap large ones directly.
    let mut owned_data: Option<Vec<u8>> = None;
    let mut mapped_data: Option<Mmap> = None;
    if item.size >= MMAP_THRESHOLD {
        let f = File::open(&item.path)
            .map_err(|e| format!("cannot open {}: {e}", item.path.display()))?;
        let m = unsafe { Mmap::map(&f) }
            .map_err(|e| format!("cannot map {}: {e}", item.path.display()))?;
        mapped_data = Some(m);
    } else {
        owned_data = Some(
            fs::read(&item.path)
                .map_err(|e| format!("cannot read {}: {e}", item.path.display()))?,
        );
    }

    let data: &[u8] = if let Some(ref m) = mapped_data {
        m
    } else {
        owned_data.as_deref().unwrap()
    };

    let uncomp_size = data.len() as u64;
    let crc = crc32(data);

    let effective_level = match level {
        Level::Fixed(0) => 0,
        Level::Fixed(l) => {
            if smart::is_incompressible_ext(&item.path) || smart::is_incompressible_magic(data) {
                0
            } else {
                l
            }
        }
        Level::Auto => {
            if smart::should_store(&item.path, data, probe_comp, probe_buf) {
                0
            } else if data.len() >= (32 << 20) {
                // Keep huge files super snappy while preserving strong ratio.
                4
            } else {
                6
            }
        }
    };

    let (raw_method, compressed_opt): (u16, Option<Vec<u8>>) = if effective_level == 0 {
        (0u16, None)
    } else {
        let c = match comp {
            Some(existing) if existing.level() == effective_level => existing,
            _ => {
                *comp = Some(RawCompressor::new(effective_level));
                comp.as_mut().unwrap()
            }
        };

        let bound = c.compress_bound(data.len());
        let mut out = Vec::<u8>::with_capacity(bound.min(data.len()));
        let got = unsafe { c.compress_raw(data, out.as_mut_ptr(), out.capacity()) };
        if got > 0 && (got as u64) < uncomp_size {
            unsafe { out.set_len(got) };
            (8u16, Some(out))
        } else {
            // Auto-fallback to STORE: never expand a file.
            (0u16, None)
        }
    };

    if let Some(pw) = password {
        let plain: &[u8] = match &compressed_opt {
            Some(v) => v.as_slice(),
            None => data,
        };
        let enc = crate::crypto::encrypt_aes256(plain, pw)?;
        Ok(CompressedEntry {
            name: item.archive_name.clone(),
            method: crate::crypto::AES_METHOD,
            aes_actual_method: Some(raw_method),
            crc32: 0, // AE-2 spec: CRC is zeroed and authenticated by HMAC-SHA1-80.
            comp_size: enc.len() as u64,
            uncomp_size,
            dos_time: item.dos_time,
            dos_date: item.dos_date,
            is_dir: false,
            payload: Payload::Bytes(enc),
        })
    } else {
        let (comp_size, payload) = match compressed_opt {
            Some(v) => (v.len() as u64, Payload::Bytes(v)),
            None => {
                if let Some(m) = mapped_data {
                    (uncomp_size, Payload::Mmap(m))
                } else {
                    (uncomp_size, Payload::Bytes(owned_data.unwrap()))
                }
            }
        };
        Ok(CompressedEntry {
            name: item.archive_name.clone(),
            method: raw_method,
            aes_actual_method: None,
            crc32: crc,
            comp_size,
            uncomp_size,
            dos_time: item.dos_time,
            dos_date: item.dos_date,
            is_dir: false,
            payload,
        })
    }
}

fn aes_extra_bytes(actual_method: u16) -> [u8; 11] {
    let mut b = [0u8; 11];
    b[0..2].copy_from_slice(&crate::crypto::AES_EXTRA_ID.to_le_bytes());
    b[2..4].copy_from_slice(&7u16.to_le_bytes());
    b[4..6].copy_from_slice(&2u16.to_le_bytes()); // AE-2
    b[6..8].copy_from_slice(b"AE");
    b[8] = crate::crypto::AES256_STRENGTH;
    b[9..11].copy_from_slice(&actual_method.to_le_bytes());
    b
}

fn write_local_header(w: &mut FastWriter, e: &CompressedEntry) -> io::Result<()> {
    let need_z64 = e.uncomp_size >= U32_MAX || e.comp_size >= U32_MAX;
    let ver = if need_z64 { VERSION_ZIP64 } else if e.aes_actual_method.is_some() { 51 } else { VERSION_DEFLATE };
    let flags = ZIP_UTF8_FLAG | if e.aes_actual_method.is_some() { 1 } else { 0 };
    let name_bytes = e.name.as_bytes();
    let extra_len: u16 = (if need_z64 { 20 } else { 0 }) + (if e.aes_actual_method.is_some() { 11 } else { 0 });

    let mut hdr = [0u8; 30];
    hdr[0..4].copy_from_slice(b"PK\x03\x04");
    hdr[4..6].copy_from_slice(&ver.to_le_bytes());
    hdr[6..8].copy_from_slice(&flags.to_le_bytes());
    hdr[8..10].copy_from_slice(&e.method.to_le_bytes());
    hdr[10..12].copy_from_slice(&e.dos_time.to_le_bytes());
    hdr[12..14].copy_from_slice(&e.dos_date.to_le_bytes());
    hdr[14..18].copy_from_slice(&e.crc32.to_le_bytes());
    let c32 = if need_z64 { U32_MAX as u32 } else { e.comp_size as u32 };
    let u32_ = if need_z64 { U32_MAX as u32 } else { e.uncomp_size as u32 };
    hdr[18..22].copy_from_slice(&c32.to_le_bytes());
    hdr[22..26].copy_from_slice(&u32_.to_le_bytes());
    hdr[26..28].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
    hdr[28..30].copy_from_slice(&extra_len.to_le_bytes());

    w.write_all(&hdr)?;
    w.write_all(name_bytes)?;
    if need_z64 {
        let mut z = [0u8; 20];
        z[0..2].copy_from_slice(&0x0001u16.to_le_bytes());
        z[2..4].copy_from_slice(&16u16.to_le_bytes());
        z[4..12].copy_from_slice(&e.uncomp_size.to_le_bytes());
        z[12..20].copy_from_slice(&e.comp_size.to_le_bytes());
        w.write_all(&z)?;
    }
    if let Some(actual) = e.aes_actual_method {
        w.write_all(&aes_extra_bytes(actual))?;
    }
    Ok(())
}

fn write_central_dir(w: &mut FastWriter, records: &[CdRecord]) -> io::Result<()> {
    let cd_start = w.pos();
    for r in records {
        let z_uncomp = r.uncomp_size >= U32_MAX;
        let z_comp = r.comp_size >= U32_MAX;
        let z_off = r.local_offset >= U32_MAX;
        let mut z_fields = 0u16;
        if z_uncomp {
            z_fields += 8;
        }
        if z_comp {
            z_fields += 8;
        }
        if z_off {
            z_fields += 8;
        }
        let extra_len = (if z_fields > 0 { 4 + z_fields } else { 0 })
            + (if r.aes_actual_method.is_some() { 11 } else { 0 });
        let ver_needed = if z_fields > 0 {
            VERSION_ZIP64
        } else if r.aes_actual_method.is_some() {
            51
        } else {
            VERSION_DEFLATE
        };
        let flags = ZIP_UTF8_FLAG | if r.aes_actual_method.is_some() { 1 } else { 0 };
        let ver_made: u16 = ver_needed; // MS-DOS/Windows compat (host = 0)
        let ext_attr: u32 = if r.is_dir { 0x10 } else { 0 };
        let name_bytes = r.name.as_bytes();

        let mut hdr = [0u8; 46];
        hdr[0..4].copy_from_slice(b"PK\x01\x02");
        hdr[4..6].copy_from_slice(&ver_made.to_le_bytes());
        hdr[6..8].copy_from_slice(&ver_needed.to_le_bytes());
        hdr[8..10].copy_from_slice(&flags.to_le_bytes());
        hdr[10..12].copy_from_slice(&r.method.to_le_bytes());
        hdr[12..14].copy_from_slice(&r.dos_time.to_le_bytes());
        hdr[14..16].copy_from_slice(&r.dos_date.to_le_bytes());
        hdr[16..20].copy_from_slice(&r.crc32.to_le_bytes());
        hdr[20..24].copy_from_slice(&(if z_comp { U32_MAX as u32 } else { r.comp_size as u32 }).to_le_bytes());
        hdr[24..28].copy_from_slice(&(if z_uncomp { U32_MAX as u32 } else { r.uncomp_size as u32 }).to_le_bytes());
        hdr[28..30].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        hdr[30..32].copy_from_slice(&extra_len.to_le_bytes());
        hdr[38..42].copy_from_slice(&ext_attr.to_le_bytes());
        hdr[42..46].copy_from_slice(&(if z_off { U32_MAX as u32 } else { r.local_offset as u32 }).to_le_bytes());

        w.write_all(&hdr)?;
        w.write_all(name_bytes)?;
        if z_fields > 0 {
            w.write_all(&0x0001u16.to_le_bytes())?;
            w.write_all(&z_fields.to_le_bytes())?;
            if z_uncomp {
                w.write_all(&r.uncomp_size.to_le_bytes())?;
            }
            if z_comp {
                w.write_all(&r.comp_size.to_le_bytes())?;
            }
            if z_off {
                w.write_all(&r.local_offset.to_le_bytes())?;
            }
        }
        if let Some(actual) = r.aes_actual_method {
            w.write_all(&aes_extra_bytes(actual))?;
        }
    }

    let cd_end = w.pos();
    let cd_size = cd_end - cd_start;
    let count = records.len() as u64;
    let need_z64_eocd = count >= 0xFFFF || cd_size >= U32_MAX || cd_start >= U32_MAX;

    if need_z64_eocd {
        let z64_off = w.pos();
        let mut z = [0u8; 56];
        z[0..4].copy_from_slice(b"PK\x06\x06");
        z[4..12].copy_from_slice(&44u64.to_le_bytes());
        z[12..14].copy_from_slice(&VERSION_ZIP64.to_le_bytes());
        z[14..16].copy_from_slice(&VERSION_ZIP64.to_le_bytes());
        z[24..32].copy_from_slice(&count.to_le_bytes());
        z[32..40].copy_from_slice(&count.to_le_bytes());
        z[40..48].copy_from_slice(&cd_size.to_le_bytes());
        z[48..56].copy_from_slice(&cd_start.to_le_bytes());
        w.write_all(&z)?;

        let mut loc = [0u8; 20];
        loc[0..4].copy_from_slice(b"PK\x06\x07");
        loc[8..16].copy_from_slice(&z64_off.to_le_bytes());
        loc[16..20].copy_from_slice(&1u32.to_le_bytes());
        w.write_all(&loc)?;
    }

    let mut eocd = [0u8; 22];
    eocd[0..4].copy_from_slice(b"PK\x05\x06");
    let c16 = count.min(0xFFFF) as u16;
    eocd[8..10].copy_from_slice(&c16.to_le_bytes());
    eocd[10..12].copy_from_slice(&c16.to_le_bytes());
    eocd[12..16].copy_from_slice(&(cd_size.min(U32_MAX) as u32).to_le_bytes());
    eocd[16..20].copy_from_slice(&(cd_start.min(U32_MAX) as u32).to_le_bytes());
    w.write_all(&eocd)?;
    w.flush()
}

pub fn run(opts: CompressOpts) -> Result<(), String> {
    let start = Instant::now();
    if opts.inputs.is_empty() {
        return Err("no input files or directories specified".into());
    }

    let mut items: Vec<InputItem> = Vec::new();
    for input in &opts.inputs {
        let base_name = input
            .file_name()
            .ok_or_else(|| format!("invalid input path: {}", input.display()))?;
        collect_recursive(input, Path::new(base_name), &mut items)?;
    }
    if items.is_empty() {
        return Err("no files found to archive".into());
    }

    // Schedule largest files first so big entries start immediately across all
    // cores instead of straggling at the tail of a batch (dirs stay first).
    items.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| b.size.cmp(&a.size))
            .then_with(|| a.archive_name.cmp(&b.archive_name))
    });

    if let Some(parent) = opts.output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let out_file = File::create(&opts.output)
        .map_err(|e| format!("cannot create {}: {e}", opts.output.display()))?;

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(opts.jobs)
        .build()
        .map_err(|e| format!("cannot start thread pool: {e}"))?;

    let batch_budget_bytes = smart::dynamic_compress_batch_bytes();
    let pw = opts.password.as_deref();
    let verbose = opts.verbose;
    let level = opts.level;
    let item_count = items.len();
    let chan_cap = (opts.jobs * 2).clamp(8, 128);

    struct WriteStats {
        n_files: u64,
        n_dirs: u64,
        n_deflated: u64,
        n_stored: u64,
        total_uncomp: u64,
        total_comp: u64,
        archive_size: u64,
    }

    // Pipeline compression (Rayon workers) with sequential disk writing (dedicated
    // writer thread) so NTFS I/O overlaps completely with CPU compression.
    let res: Result<WriteStats, String> = std::thread::scope(|s| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<CompressedEntry>(chan_cap);

        let writer_handle = s.spawn(move || -> Result<WriteStats, String> {
            let mut writer = FastWriter::new(out_file);
            let mut records: Vec<CdRecord> = Vec::with_capacity(item_count);
            let mut total_uncomp = 0u64;
            let mut total_comp = 0u64;
            let mut n_files = 0u64;
            let mut n_dirs = 0u64;
            let mut n_stored = 0u64;
            let mut n_deflated = 0u64;

            for e in rx {
                let local_offset = writer.pos();
                write_local_header(&mut writer, &e)
                    .map_err(|err| format!("write error: {err}"))?;
                let (final_crc, final_comp_size) = match &e.payload {
                    Payload::Bytes(b) => {
                        if !b.is_empty() {
                            writer
                                .write_all(b)
                                .map_err(|err| format!("write error: {err}"))?;
                        }
                        (e.crc32, e.comp_size)
                    }
                    Payload::Mmap(m) => {
                        if !m.is_empty() {
                            writer
                                .write_all(m)
                                .map_err(|err| format!("write error: {err}"))?;
                        }
                        (e.crc32, e.comp_size)
                    }
                    Payload::StreamFile(src_path) => {
                        let crc = writer
                            .stream_store_file(src_path)
                            .map_err(|err| format!("stream error {}: {err}", src_path.display()))?;
                        writer
                            .patch_u32_at(local_offset + 14, crc)
                            .map_err(|err| format!("header patch error: {err}"))?;
                        (crc, e.comp_size)
                    }
                    Payload::StreamDeflate(src_path, lvl) => {
                        let (crc, comp_sz) = writer
                            .stream_deflate_file(src_path, *lvl)
                            .map_err(|err| {
                                format!("stream deflate error {}: {err}", src_path.display())
                            })?;
                        let header_z64 = e.uncomp_size >= U32_MAX || e.comp_size >= U32_MAX;
                        writer
                            .patch_u32_at(local_offset + 14, crc)
                            .map_err(|err| format!("header patch error: {err}"))?;
                        if header_z64 {
                            let z64_comp_off = local_offset + 30 + e.name.len() as u64 + 4 + 8;
                            writer
                                .flush()
                                .map_err(|err| format!("flush error: {err}"))?;
                            writer
                                .file
                                .seek(SeekFrom::Start(z64_comp_off))
                                .map_err(|err| format!("seek error: {err}"))?;
                            writer
                                .file
                                .write_all(&comp_sz.to_le_bytes())
                                .map_err(|err| format!("patch error: {err}"))?;
                            writer
                                .file
                                .seek(SeekFrom::Start(writer.pos))
                                .map_err(|err| format!("seek error: {err}"))?;
                        } else {
                            writer
                                .patch_u32_at(local_offset + 18, comp_sz as u32)
                                .map_err(|err| format!("header patch error: {err}"))?;
                        }
                        (crc, comp_sz)
                    }
                };
                let effective_method = e.aes_actual_method.unwrap_or(e.method);
                if verbose {
                    let m = if e.is_dir {
                        "dir"
                    } else if e.aes_actual_method.is_some() {
                        if effective_method == 0 {
                            "aes+st"
                        } else {
                            "aes+df"
                        }
                    } else if effective_method == 0 {
                        "store"
                    } else {
                        "deflate"
                    };
                    println!(
                        "  [{m:<7}] {:>10} -> {:>10}  {}",
                        e.uncomp_size, final_comp_size, e.name
                    );
                }
                if e.is_dir {
                    n_dirs += 1;
                } else {
                    n_files += 1;
                    if effective_method == 0 {
                        n_stored += 1;
                    } else {
                        n_deflated += 1;
                    }
                    total_uncomp += e.uncomp_size;
                    total_comp += final_comp_size;
                }
                records.push(CdRecord {
                    name: e.name,
                    method: e.method,
                    aes_actual_method: e.aes_actual_method,
                    crc32: final_crc,
                    comp_size: final_comp_size,
                    uncomp_size: e.uncomp_size,
                    dos_time: e.dos_time,
                    dos_date: e.dos_date,
                    local_offset,
                    is_dir: e.is_dir,
                });
            }

            write_central_dir(&mut writer, &records)
                .map_err(|err| format!("write error: {err}"))?;
            let archive_size = writer.pos();
            let _ = writer.file.flush();
            Ok(WriteStats {
                n_files,
                n_dirs,
                n_deflated,
                n_stored,
                total_uncomp,
                total_comp,
                archive_size,
            })
        });

        let mut comp_err: Option<String> = None;
        let mut idx = 0usize;
        while idx < items.len() {
            let batch_start = idx;
            let mut batch_bytes = 0u64;
            while idx < items.len() && (idx - batch_start) < BATCH_MAX_FILES {
                let sz = items[idx].size;
                if idx > batch_start && batch_bytes + sz > batch_budget_bytes {
                    break;
                }
                batch_bytes += sz;
                idx += 1;
            }
            let batch = &items[batch_start..idx];

            let batch_res: Result<(), String> = pool.install(|| {
                batch.par_iter().try_for_each_init(
                    || {
                        (
                            None::<RawCompressor>,
                            RawCompressor::new(1),
                            Vec::<u8>::new(),
                            tx.clone(),
                        )
                    },
                    |(comp, probe_comp, probe_buf, sender), item| {
                        let entry = process_item(
                            item,
                            level,
                            pw,
                            batch_budget_bytes,
                            comp,
                            probe_comp,
                            probe_buf,
                        )?;
                        sender
                            .send(entry)
                            .map_err(|_| "writer thread exited unexpectedly".to_string())
                    },
                )
            });
            if let Err(e) = batch_res {
                comp_err = Some(e);
                break;
            }
        }
        drop(tx);

        let write_res = writer_handle
            .join()
            .unwrap_or_else(|_| Err("writer thread panicked".into()));
        if let Some(e) = comp_err {
            return Err(e);
        }
        write_res
    });

    let WriteStats {
        n_files,
        n_dirs,
        n_deflated,
        n_stored,
        total_uncomp,
        total_comp,
        archive_size,
    } = match res {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&opts.output);
            return Err(e);
        }
    };

    if !opts.quiet {
        let elapsed = start.elapsed().as_secs_f64();
        let ratio = if total_uncomp > 0 {
            100.0 * (1.0 - (total_comp as f64 / total_uncomp as f64))
        } else {
            0.0
        };
        let rate = if elapsed > 0.0 {
            total_uncomp as f64 / elapsed
        } else {
            0.0
        };
        println!(
            "Created {} ({n_files} files [{n_deflated} deflated, {n_stored} stored], {n_dirs} dirs): {} -> {} ({ratio:.1}% saved) in {:.3} s  [{}/s]",
            opts.output.display(),
            human(total_uncomp),
            human(archive_size),
            elapsed,
            human(rate as u64)
        );
    }
    Ok(())
}
