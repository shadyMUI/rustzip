//! Universal archive format support:
//! - `.zip` (handled by the ultra-fast native parallel engine in `main.rs`/`compress.rs`)
//! - `.7z` (`sevenz-turbo` powered by `lzma-turbo` ASM: multi-threaded solid encode & parallel decode, AES-256)
//! - `.tar.zst`/`.tzst`, `.zst` (parallel multi-frame Zstandard encode & decode + fast single-frame decode)
//! - `.tar.xz`/`.txz`, `.xz` (multi-threaded `lzma-turbo` XZ encode & block-parallel decode)
//! - `.tar.bz2`/`.tbz2`, `.bz2` (parallel `pbzip2`-style multi-stream BZip2)
//! - `.tar.gz`/`.tgz`, `.gz` (parallel `libdeflate` RFC 1952 `FEXTRA` multi-member encode & decode)
//! - `.tar` (fast dir-cached, reusable-buffer streaming TAR)
//! - `.rar` (native RAR 5.0 create/extract/list/test + system `rar`/`tar`/`unrar`/`7z` delegation)

use std::ffi::c_void;
use std::fs::{self, File};
use std::hash::BuildHasherDefault;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use bzip2::read::MultiBzDecoder;
use bzip2::write::BzEncoder;
use flate2::read::MultiGzDecoder;
use libdeflate_sys::{
    libdeflate_alloc_decompressor, libdeflate_free_decompressor, libdeflate_gzip_decompress_ex,
    libdeflate_result_LIBDEFLATE_SUCCESS,
};
use memmap2::Mmap;
use rayon::prelude::*;
use sevenz_turbo::{
    ArchiveEntry, ArchiveLimits, ArchiveReader, ArchiveWriter, EncoderConfiguration,
    EncoderMethod, Password, ReadAt, SourceReader,
};

use crate::human;
use crate::zip::FxHashSet;

const IO_BUF: usize = 4 << 20;
const ZST_FRAME_SIZE: usize = 4 << 20;
const GZ_MEMBER_SIZE: usize = 1 << 20;
const BZ2_BLOCK_SIZE: usize = 900 * 1024;
const MAX_FAST_DECODE_OUT: u64 = 2 << 30; // 2 GiB cap for in-memory/mmap fast paths

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveKind {
    Zip,
    SevenZ,
    Rar,
    TarZst,
    TarXz,
    TarBz2,
    TarGz,
    Tar,
    Zst,
    Xz,
    Bz2,
    Gz,
}

/// Detects archive format from extension first, falling back to leading magic bytes.
pub fn detect_kind(path: &Path, header: &[u8]) -> ArchiveKind {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    if name.ends_with(".tar.zst") || name.ends_with(".tar.zstd") || name.ends_with(".tzst") {
        return ArchiveKind::TarZst;
    }
    if name.ends_with(".tar.xz") || name.ends_with(".txz") {
        return ArchiveKind::TarXz;
    }
    if name.ends_with(".tar.bz2") || name.ends_with(".tbz2") || name.ends_with(".tbz") {
        return ArchiveKind::TarBz2;
    }
    if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        return ArchiveKind::TarGz;
    }
    if name.ends_with(".7z") {
        return ArchiveKind::SevenZ;
    }
    if name.ends_with(".rar") {
        return ArchiveKind::Rar;
    }
    if name.ends_with(".zst") || name.ends_with(".zstd") {
        return ArchiveKind::Zst;
    }
    if name.ends_with(".xz") {
        return ArchiveKind::Xz;
    }
    if name.ends_with(".bz2") {
        return ArchiveKind::Bz2;
    }
    if name.ends_with(".gz") {
        return ArchiveKind::Gz;
    }
    if name.ends_with(".tar") {
        return ArchiveKind::Tar;
    }

    if header.len() >= 6 && &header[..6] == b"7z\xBC\xAF\x27\x1C" {
        return ArchiveKind::SevenZ;
    }
    if header.len() >= 6 && &header[..6] == b"Rar!\x1A\x07" {
        return ArchiveKind::Rar;
    }
    if header.len() >= 4 && &header[..4] == b"\x28\xB5\x2F\xFD" {
        return ArchiveKind::Zst;
    }
    if header.len() >= 6 && &header[..6] == b"\xFD7zXZ\x00" {
        return ArchiveKind::Xz;
    }
    if header.len() >= 3 && &header[..3] == b"BZh" {
        return ArchiveKind::Bz2;
    }
    if header.len() >= 2 && &header[..2] == b"\x1F\x8B" {
        return ArchiveKind::Gz;
    }
    if header.len() >= 262 && &header[257..262] == b"ustar" {
        return ArchiveKind::Tar;
    }
    ArchiveKind::Zip
}

/// Validates and normalizes an archive entry path across all formats (`.tar`,
/// `.7z`, etc.) using the same cross-platform Zip-Slip rules as `.zip`.
fn safe_rel_path(raw: &Path) -> Result<PathBuf, String> {
    let raw_str = raw.to_string_lossy();
    let normalized = crate::zip::normalize_name(&raw_str)
        .map_err(|why| format!("unsafe archive path {raw_str:?}: {why}"))?;
    let mut clean = PathBuf::new();
    for part in normalized.split('/') {
        if !part.is_empty() {
            clean.push(part);
        }
    }
    Ok(clean)
}

fn single_output_name(src: &Path, dest: Option<&Path>, strip_ext: &[&str]) -> PathBuf {
    let stem = src
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "output".into());
    let mut out_name = stem.clone();
    for ext in strip_ext {
        if stem.to_ascii_lowercase().ends_with(ext) {
            out_name = stem[..stem.len() - ext.len()].to_string();
            break;
        }
    }
    if out_name.is_empty() {
        out_name = "output".into();
    }
    match dest {
        Some(d) if d.is_dir() => d.join(out_name),
        Some(d) => d.to_path_buf(),
        None => PathBuf::from(out_name),
    }
}

/// Copies all bytes from `reader` into `writer` using a caller-owned large buffer
/// (avoiding std `io::copy`'s tiny 8 KiB buffer and per-file allocations).
#[inline]
fn copy_with_buf<R: Read + ?Sized, W: Write + ?Sized>(
    reader: &mut R,
    writer: &mut W,
    buf: &mut [u8],
) -> io::Result<u64> {
    let mut total = 0u64;
    loop {
        let n = match reader.read(buf) {
            Ok(0) => return Ok(total),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        writer.write_all(&buf[..n])?;
        total += n as u64;
    }
}

#[inline]
fn ensure_parent_dirs(
    rel_slash: &str,
    created_dirs: &mut FxHashSet<String>,
    #[cfg(windows)] wpath: &mut crate::win_io::WidePathBuf,
    #[cfg(not(windows))] dest: &Path,
) -> Result<(), String> {
    let Some((parent, _)) = rel_slash.rsplit_once('/') else {
        return Ok(());
    };
    if parent.is_empty() || created_dirs.contains(parent) {
        return Ok(());
    }
    // Create missing ancestors shortest-first.
    let mut missing = Vec::new();
    let mut cur = parent;
    while !cur.is_empty() && !created_dirs.contains(cur) {
        missing.push(cur);
        match cur.rsplit_once('/') {
            Some((p, _)) => cur = p,
            None => break,
        }
    }
    for dir in missing.into_iter().rev() {
        #[cfg(windows)]
        wpath
            .create_dir(dir)
            .map_err(|e| format!("cannot create directory {dir}: {e}"))?;
        #[cfg(not(windows))]
        {
            let p: PathBuf = dir.split('/').collect();
            fs::create_dir_all(dest.join(p))
                .map_err(|e| format!("cannot create directory {dir}: {e}"))?;
        }
        created_dirs.insert(dir.to_string());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn extract_tar_stream<R: Read>(
    reader: R,
    dest: &Path,
    skip_existing: bool,
    test_only: bool,
    quiet: bool,
    includes: &[String],
    excludes: &[String],
    start: Instant,
) -> Result<(), String> {
    let dest_abs = if test_only {
        None
    } else {
        fs::create_dir_all(dest).map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
        Some(if dest.is_absolute() {
            dest.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| format!("cannot resolve cwd: {e}"))?
                .join(dest)
        })
    };

    #[cfg(windows)]
    let mut wpath = dest_abs.as_deref().map(crate::win_io::WidePathBuf::from_dest);

    let mut created_dirs: FxHashSet<String> =
        FxHashSet::with_capacity_and_hasher(64, BuildHasherDefault::default());
    let mut copy_buf = vec![0u8; IO_BUF];

    let mut ar = tar::Archive::new(reader);
    let mut n_files = 0u64;
    let mut n_dirs = 0u64;
    let mut n_bytes = 0u64;

    let entries = ar.entries().map_err(|e| format!("invalid tar archive: {e}"))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("tar entry error: {e}"))?;
        let raw_path = entry.path().map_err(|e| format!("tar path error: {e}"))?;
        let rel = safe_rel_path(&raw_path)?;
        if rel.as_os_str().is_empty() {
            continue;
        }
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        if !crate::smart::matches_filters(&rel_str, includes, excludes) {
            continue;
        }
        let kind = entry.header().entry_type();
        #[cfg(windows)]
        let size = entry.header().size().unwrap_or(0);

        // Symlink / hardlink safety: reject links whose target escapes `dest`
        // (and never materialize host symlinks/hardlinks during extraction).
        if kind.is_symlink() || kind.is_hard_link() {
            if let Ok(Some(link_target)) = entry.link_name() {
                let _ = safe_rel_path(&link_target).map_err(|why| {
                    format!("unsafe link target for {}: {why}", raw_path.display())
                })?;
            }
            continue;
        }

        if test_only {
            let copied = copy_with_buf(&mut entry, &mut io::sink(), &mut copy_buf)
                .map_err(|e| format!("tar read error: {e}"))?;
            n_bytes += copied;
            if kind.is_dir() {
                n_dirs += 1;
            } else {
                n_files += 1;
            }
            continue;
        }

        if kind.is_dir() {
            if !created_dirs.contains(&rel_str) {
                #[cfg(windows)]
                {
                    let wp = wpath.as_mut().unwrap();
                    ensure_parent_dirs(&rel_str, &mut created_dirs, wp)?;
                    wp.create_dir(&rel_str)
                        .map_err(|e| format!("cannot create directory {rel_str}: {e}"))?;
                }
                #[cfg(not(windows))]
                {
                    let target = dest_abs.as_ref().unwrap().join(&rel);
                    fs::create_dir_all(&target)
                        .map_err(|e| format!("cannot create {}: {e}", target.display()))?;
                }
                created_dirs.insert(rel_str);
            }
            n_dirs += 1;
        } else if kind.is_file() {
            #[cfg(windows)]
            {
                let wp = wpath.as_mut().unwrap();
                ensure_parent_dirs(&rel_str, &mut created_dirs, wp)?;
                let ptr = wp.set_rel(&rel_str);
                let Some(mut sink) =
                    crate::win_io::WinFastWriter::create_wide(ptr, Some(size), skip_existing)
                        .map_err(|e| format!("cannot create {rel_str}: {e}"))?
                else {
                    continue;
                };
                let copied = copy_with_buf(&mut entry, &mut sink, &mut copy_buf)
                    .map_err(|e| format!("tar extract error: {e}"))?;
                sink.finish()
                    .map_err(|e| format!("tar close error: {e}"))?;
                n_bytes += copied;
                n_files += 1;
            }
            #[cfg(not(windows))]
            {
                let droot = dest_abs.as_ref().unwrap();
                ensure_parent_dirs(&rel_str, &mut created_dirs, droot)?;
                let target = droot.join(&rel);
                if skip_existing && target.exists() {
                    continue;
                }
                let mut out_f = File::create(&target)
                    .map_err(|e| format!("cannot create {}: {e}", target.display()))?;
                let copy_res = copy_with_buf(&mut entry, &mut out_f, &mut copy_buf);
                drop(out_f);
                let copied = match copy_res {
                    Ok(n) => n,
                    Err(e) => {
                        let _ = fs::remove_file(&target);
                        return Err(format!("tar extract error: {e}"));
                    }
                };
                n_bytes += copied;
                n_files += 1;
            }
        }
    }

    if !quiet {
        let dt = start.elapsed().as_secs_f64();
        let rate = if dt > 0.0 { n_bytes as f64 / dt } else { 0.0 };
        let verb = if test_only { "Verified" } else { "Extracted" };
        println!(
            "{verb} {n_files} files, {n_dirs} dirs ({}) in {:.3} s  [{}/s]",
            human(n_bytes),
            dt,
            human(rate as u64)
        );
    }
    Ok(())
}

pub fn list_tar_stream<R: Read>(reader: R) -> Result<(), String> {
    let mut ar = tar::Archive::new(reader);
    println!("{:<8} {:>12}  Name", "Type", "Size");
    let mut n_files = 0u64;
    let mut n_dirs = 0u64;
    let mut total = 0u64;
    for entry in ar.entries().map_err(|e| format!("invalid tar archive: {e}"))? {
        let entry = entry.map_err(|e| format!("tar entry error: {e}"))?;
        let path = entry.path().map_err(|e| format!("tar path error: {e}"))?;
        let size = entry.header().size().unwrap_or(0);
        let is_dir = entry.header().entry_type().is_dir();
        if is_dir {
            n_dirs += 1;
            println!("{:<8} {:>12}  {}", "dir", "-", path.display());
        } else {
            n_files += 1;
            total += size;
            println!("{:<8} {:>12}  {}", "file", size, path.display());
        }
    }
    println!("Total: {n_files} files, {n_dirs} dirs, {}", human(total));
    Ok(())
}

// ---------------------------------------------------------------------------
// 7z powered by `sevenz-turbo` (`lzma-turbo` ASM + zero-copy MmapReadAt)
// ---------------------------------------------------------------------------

struct MmapReadAt(Arc<Mmap>);

impl ReadAt for MmapReadAt {
    #[inline]
    fn read_at(&self, buf: &mut [u8], offset: u64) -> io::Result<usize> {
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        let Some(rest) = self.0.get(start..) else {
            return Ok(0);
        };
        let n = rest.len().min(buf.len());
        buf[..n].copy_from_slice(&rest[..n]);
        Ok(n)
    }

    #[inline]
    fn size(&self) -> io::Result<u64> {
        Ok(self.0.len() as u64)
    }
}

#[allow(clippy::too_many_arguments)]
fn extract_7z(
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
    let pw = match password {
        Some(p) => Password::from(p),
        None => Password::empty(),
    };
    let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let map = unsafe { Mmap::map(&file) }.map_err(|e| format!("cannot map {}: {e}", path.display()))?;
    let mut reader = ArchiveReader::from_read_at(
        MmapReadAt(Arc::new(map)),
        pw,
        ArchiveLimits::default(),
    )
    .map_err(|e| format!("cannot open 7z archive: {e}"))?
    .with_threads(jobs.max(1) as u32);

    let dest_abs = if test_only {
        None
    } else {
        fs::create_dir_all(dest).map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
        Some(if dest.is_absolute() {
            dest.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(|e| format!("cannot resolve cwd: {e}"))?
                .join(dest)
        })
    };

    let mut n_files = 0u64;
    let mut n_dirs = 0u64;
    let mut n_bytes = 0u64;

    if test_only {
        reader
            .for_each_entries_direct(|entry, data| {
                let name = entry.name().replace('\\', "/");
                let rel = safe_rel_path(Path::new(&name))
                    .map_err(|why| sevenz_turbo::Error::Other(why.into()))?;
                if rel.as_os_str().is_empty() {
                    return Ok(true);
                }
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                if !crate::smart::matches_filters(&rel_str, includes, excludes) {
                    return Ok(true);
                }
                if entry.is_directory() {
                    n_dirs += 1;
                    return Ok(true);
                }
                let n = data.write_rest(&mut io::sink())?;
                n_bytes += n;
                n_files += 1;
                Ok(true)
            })
            .map_err(|e| format!("7z extraction error: {e}"))?;
    } else {
        // Decouple file writes onto an async writer thread for entries <= 64 MiB so
        // `sevenz-turbo` never stalls on NTFS WriteFile / CloseHandle / AV scans.
        const ASYNC_WRITE_MAX: u64 = 64 << 20;
        let dest_root = dest_abs.as_ref().unwrap();

        #[cfg(windows)]
        let base_w = crate::win_io::WidePathBuf::from_dest(dest_root);

        let extract_res: Result<(), String> = std::thread::scope(|s| {
            let (tx, rx) = std::sync::mpsc::sync_channel::<(String, Vec<u8>)>(8);

            #[cfg(windows)]
            let writer_base = base_w.clone_base();
            let writer_handle = s.spawn(move || -> Result<(), String> {
                #[cfg(windows)]
                let mut wp = writer_base;
                for (rel_str, payload) in rx {
                    #[cfg(windows)]
                    {
                        let ptr = wp.set_rel(&rel_str);
                        crate::win_io::write_file_fast(ptr, &payload, skip_existing, None)
                            .map_err(|e| format!("{rel_str}: {e}"))?;
                    }
                    #[cfg(not(windows))]
                    {
                        let rel: PathBuf = rel_str.split('/').collect();
                        let target = dest_root.join(rel);
                        if !(skip_existing && target.exists())
                            && let Err(e) = fs::write(&target, &payload)
                        {
                            let _ = fs::remove_file(&target);
                            return Err(format!("{rel_str}: {e}"));
                        }
                    }
                }
                Ok(())
            });

            #[cfg(windows)]
            let mut wpath = base_w;
            let mut created_dirs: FxHashSet<String> =
                FxHashSet::with_capacity_and_hasher(64, BuildHasherDefault::default());

            let dec_res = reader
                .for_each_entries_direct(|entry, data| {
                    let name = entry.name().replace('\\', "/");
                    let rel = safe_rel_path(Path::new(&name))
                        .map_err(|why| sevenz_turbo::Error::Other(why.into()))?;
                    if rel.as_os_str().is_empty() {
                        return Ok(true);
                    }
                    let rel_str = rel.to_string_lossy().replace('\\', "/");
                    if !crate::smart::matches_filters(&rel_str, includes, excludes) {
                        return Ok(true);
                    }
                    if entry.is_directory() {
                        if !created_dirs.contains(&rel_str) {
                            #[cfg(windows)]
                            {
                                ensure_parent_dirs(&rel_str, &mut created_dirs, &mut wpath)
                                    .map_err(|why| sevenz_turbo::Error::Other(why.into()))?;
                                wpath.create_dir(&rel_str)?;
                            }
                            #[cfg(not(windows))]
                            {
                                fs::create_dir_all(dest_root.join(&rel))?;
                            }
                            created_dirs.insert(rel_str);
                        }
                        n_dirs += 1;
                        return Ok(true);
                    }

                    #[cfg(windows)]
                    ensure_parent_dirs(&rel_str, &mut created_dirs, &mut wpath)
                        .map_err(|why| sevenz_turbo::Error::Other(why.into()))?;
                    #[cfg(not(windows))]
                    ensure_parent_dirs(&rel_str, &mut created_dirs, dest_root)
                        .map_err(|why| sevenz_turbo::Error::Other(why.into()))?;

                    let sz = entry.size();
                    if sz <= ASYNC_WRITE_MAX {
                        let mut buf = Vec::with_capacity(sz as usize);
                        let n = data.write_rest(&mut buf)?;
                        tx.send((rel_str, buf)).map_err(|_| {
                            sevenz_turbo::Error::Other("7z writer thread aborted".into())
                        })?;
                        n_bytes += n;
                        n_files += 1;
                    } else {
                        #[cfg(windows)]
                        {
                            let ptr = wpath.set_rel(&rel_str);
                            let Some(mut sink) = crate::win_io::WinFastWriter::create_wide(
                                ptr,
                                Some(sz),
                                skip_existing,
                            )?
                            else {
                                return Ok(true);
                            };
                            let n = data.write_rest(&mut sink)?;
                            sink.finish()?;
                            n_bytes += n;
                            n_files += 1;
                        }
                        #[cfg(not(windows))]
                        {
                            let target = dest_root.join(&rel);
                            if skip_existing && target.exists() {
                                return Ok(true);
                            }
                            let mut out_f = File::create(&target)?;
                            let res = data.write_rest(&mut out_f);
                            drop(out_f);
                            let n = match res {
                                Ok(n) => n,
                                Err(e) => {
                                    let _ = fs::remove_file(&target);
                                    return Err(e.into());
                                }
                            };
                            n_bytes += n;
                            n_files += 1;
                        }
                    }
                    Ok(true)
                })
                .map_err(|e| format!("7z extraction error: {e}"));

            drop(tx);
            let write_res = writer_handle
                .join()
                .unwrap_or_else(|_| Err("7z writer thread panicked".into()));
            dec_res?;
            write_res
        });
        extract_res?;
    }

    if !quiet {
        let dt = start.elapsed().as_secs_f64();
        let rate = if dt > 0.0 { n_bytes as f64 / dt } else { 0.0 };
        let verb = if test_only { "Verified" } else { "Extracted" };
        println!(
            "{verb} {n_files} files, {n_dirs} dirs ({}) in {:.3} s  [{}/s]",
            human(n_bytes),
            dt,
            human(rate as u64)
        );
    }
    Ok(())
}

struct LazyFileReader {
    path: PathBuf,
    file: Option<File>,
}

impl LazyFileReader {
    fn new(path: PathBuf) -> Self {
        Self { path, file: None }
    }
}

impl Read for LazyFileReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.file.is_none() {
            self.file = Some(File::open(&self.path)?);
        }
        let n = self.file.as_mut().unwrap().read(buf)?;
        if n == 0 {
            self.file = None;
        }
        Ok(n)
    }
}

struct SevenZFile {
    src: PathBuf,
    entry: ArchiveEntry,
    size: u64,
    incompressible: bool,
}

fn collect_7z_entries(
    src: &Path,
    rel: &Path,
    probe_incomp: bool,
    dirs: &mut Vec<ArchiveEntry>,
    files: &mut Vec<SevenZFile>,
) -> Result<(), String> {
    let meta = fs::symlink_metadata(src)
        .map_err(|e| format!("cannot read {}: {e}", src.display()))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    let name = rel.to_string_lossy().replace('\\', "/");
    if meta.is_dir() {
        if !name.is_empty() {
            dirs.push(ArchiveEntry::new_directory(&name));
        }
        let mut children: Vec<PathBuf> = fs::read_dir(src)
            .map_err(|e| format!("cannot read dir {}: {e}", src.display()))?
            .filter_map(|e| e.ok().map(|d| d.path()))
            .collect();
        children.sort();
        for child in children {
            if let Some(fname) = child.file_name() {
                collect_7z_entries(&child, &rel.join(fname), probe_incomp, dirs, files)?;
            }
        }
    } else if meta.is_file() && !name.is_empty() {
        let sz = meta.len();
        let mut incomp = false;
        if probe_incomp && sz >= (64 << 10) {
            if crate::smart::is_incompressible_ext(src) {
                incomp = true;
            } else if let Ok(mut f) = File::open(src) {
                let mut head = [0u8; 64];
                let n = f.read(&mut head).unwrap_or(0);
                if crate::smart::is_incompressible_magic(&head[..n]) {
                    incomp = true;
                }
            }
        }
        files.push(SevenZFile {
            src: src.to_path_buf(),
            entry: ArchiveEntry::from_path(src, name),
            size: sz,
            incompressible: incomp,
        });
    }
    Ok(())
}

fn compress_7z(
    output: &Path,
    inputs: &[PathBuf],
    level: i32,
    jobs: usize,
    password: Option<&str>,
    quiet: bool,
    start: Instant,
) -> Result<(), String> {
    let preset = level.clamp(0, 9) as u32;
    let probe_incomp = password.is_none() && preset > 0;
    let mut dirs = Vec::new();
    let mut all_files = Vec::new();
    for input in inputs {
        let base = input
            .file_name()
            .ok_or_else(|| format!("invalid input path: {}", input.display()))?;
        collect_7z_entries(input, Path::new(base), probe_incomp, &mut dirs, &mut all_files)?;
    }

    let in_bytes: u64 = all_files.iter().map(|f| f.size).sum();

    let out_f = File::create(output)
        .map_err(|e| format!("cannot create 7z archive: {e}"))?;
    let buffered = BufWriter::with_capacity(IO_BUF, out_f);

    let write_res: Result<(), String> = (|| {
        let mut writer = ArchiveWriter::new(buffered)
            .map_err(|e| format!("cannot initialize 7z archive: {e}"))?;

        for d in dirs {
            writer
                .push_archive_entry(d, None::<File>)
                .map_err(|e| format!("7z dir error: {e}"))?;
        }

        let (incomp_files, comp_files): (Vec<_>, Vec<_>) =
            all_files.into_iter().partition(|f| f.incompressible);

        // Store already-compressed media files at memory speed (zero CPU waste).
        if !incomp_files.is_empty() {
            writer.set_content_methods(vec![EncoderConfiguration::new(EncoderMethod::COPY)]);
            let entries: Vec<ArchiveEntry> = incomp_files.iter().map(|f| f.entry.clone()).collect();
            let readers: Vec<SourceReader<LazyFileReader>> = incomp_files
                .iter()
                .map(|f| SourceReader::new(LazyFileReader::new(f.src.clone())))
                .collect();
            writer
                .push_archive_entries_send(entries, readers)
                .map_err(|e| format!("7z store block error: {e}"))?;
        }

        // Compress everything else in a solid multi-threaded LZMA2 block via lzma-turbo!
        if !comp_files.is_empty() {
            if preset == 0 {
                if let Some(pw) = password {
                    writer.set_content_methods(vec![
                        sevenz_turbo::encoder_options::AesEncoderOptions::new(Password::from(pw))
                            .into(),
                        EncoderConfiguration::new(EncoderMethod::COPY),
                    ]);
                } else {
                    writer.set_content_methods(vec![EncoderConfiguration::new(
                        EncoderMethod::COPY,
                    )]);
                }
            } else {
                // Match 7-Zip -mx=5's 16 MiB dictionary at level 5 with 16 MiB parallel
                // chunks so all CPU threads stay saturated while preserving solid ratio.
                let dict_for_level: u32 = match preset {
                    1 => 256 << 10,
                    2 => 1 << 20,
                    3 => 4 << 20,
                    4 => 8 << 20,
                    5 => 16 << 20,
                    6 => 32 << 20,
                    7 => 64 << 20,
                    _ => 64 << 20,
                };
                let chunk_sz = u64::from(dict_for_level).max(4 << 20);
                let mut lzma2 = sevenz_turbo::encoder_options::Lzma2Options::from_level_mt(
                    preset,
                    jobs.max(1) as u32,
                    chunk_sz,
                );
                lzma2.set_dictionary_size(dict_for_level);
                if let Some(pw) = password {
                    writer.set_content_methods(vec![
                        sevenz_turbo::encoder_options::AesEncoderOptions::new(Password::from(pw))
                            .into(),
                        lzma2.into(),
                    ]);
                } else {
                    writer.set_content_methods(vec![lzma2.into()]);
                }
            }

            let entries: Vec<ArchiveEntry> = comp_files.iter().map(|f| f.entry.clone()).collect();
            let readers: Vec<SourceReader<LazyFileReader>> = comp_files
                .iter()
                .map(|f| SourceReader::new(LazyFileReader::new(f.src.clone())))
                .collect();
            writer
                .push_archive_entries_send(entries, readers)
                .map_err(|e| format!("7z compress error: {e}"))?;
        }

        let mut bw = writer.finish().map_err(|e| format!("7z finish error: {e}"))?;
        bw.flush().map_err(|e| format!("7z flush error: {e}"))?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(output);
        return Err(e);
    }

    if !quiet {
        let out_sz = fs::metadata(output).map(|m| m.len()).unwrap_or(0);
        let dt = start.elapsed().as_secs_f64();
        let ratio = if in_bytes > 0 {
            100.0 * (1.0 - (out_sz as f64 / in_bytes as f64))
        } else {
            0.0
        };
        let rate = if dt > 0.0 { in_bytes as f64 / dt } else { 0.0 };
        println!(
            "Created {}: {} -> {} ({ratio:.1}% saved) in {:.3} s  [{}/s]",
            output.display(),
            human(in_bytes),
            human(out_sz),
            dt,
            human(rate as u64)
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Parallel RFC 1952 Gzip (`RZ` FEXTRA subfield, 100% standard-compliant)
// ---------------------------------------------------------------------------

const RZ_FEXTRA_OVERHEAD: usize = 14; // 2B XLEN + 2B "RZ" + 2B SLEN + 4B comp_len + 4B uncomp_len

fn compress_gzip_member_rz(
    comp: &mut libdeflater::Compressor,
    chunk: &[u8],
) -> Result<Vec<u8>, String> {
    let bound = comp.gzip_compress_bound(chunk.len());
    let mut raw = vec![0u8; bound];
    let n = comp
        .gzip_compress(chunk, &mut raw)
        .map_err(|e| format!("gzip compress error: {e}"))?;
    if n < 18 {
        return Err("gzip member unexpectedly short".into());
    }
    let total_len = (n + RZ_FEXTRA_OVERHEAD) as u32;
    let uncomp_len = chunk.len() as u32;
    let mut out = Vec::with_capacity(n + RZ_FEXTRA_OVERHEAD);
    out.extend_from_slice(&raw[..10]);
    out[3] |= 0x04; // FLG.FEXTRA
    out.extend_from_slice(&12u16.to_le_bytes()); // XLEN = 12
    out.extend_from_slice(b"RZ"); // Subfield ID
    out.extend_from_slice(&8u16.to_le_bytes()); // SLEN = 8
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(&uncomp_len.to_le_bytes());
    out.extend_from_slice(&raw[10..n]);
    Ok(out)
}

struct GzMember {
    in_start: usize,
    in_end: usize,
    out_len: usize,
}

/// Scans an `Mmap` for consecutive RFC 1952 gzip members carrying our `RZ` FEXTRA index.
fn scan_rz_gzip_members(data: &[u8]) -> Option<(Vec<GzMember>, u64)> {
    let mut members = Vec::new();
    let mut off = 0usize;
    let mut total_out = 0u64;
    while off < data.len() {
        if off + 24 > data.len() {
            return None;
        }
        if data[off] != 0x1F || data[off + 1] != 0x8B || data[off + 2] != 8 {
            return None;
        }
        if data[off + 3] & 0x04 == 0 {
            return None;
        }
        let xlen = u16::from_le_bytes([data[off + 10], data[off + 11]]) as usize;
        let extra_start = off + 12;
        let extra_end = extra_start.checked_add(xlen)?;
        if extra_end > data.len() {
            return None;
        }
        let mut p = extra_start;
        let mut found: Option<(usize, usize)> = None;
        while p + 4 <= extra_end {
            let si1 = data[p];
            let si2 = data[p + 1];
            let slen = u16::from_le_bytes([data[p + 2], data[p + 3]]) as usize;
            p += 4;
            if p + slen > extra_end {
                return None;
            }
            if si1 == b'R' && si2 == b'Z' && slen == 8 {
                let mlen = u32::from_le_bytes(data[p..p + 4].try_into().ok()?) as usize;
                let ulen = u32::from_le_bytes(data[p + 4..p + 8].try_into().ok()?) as usize;
                found = Some((mlen, ulen));
                break;
            }
            p += slen;
        }
        let (mlen, ulen) = found?;
        if mlen < 24 || off + mlen > data.len() {
            return None;
        }
        total_out = total_out.checked_add(ulen as u64)?;
        members.push(GzMember {
            in_start: off,
            in_end: off + mlen,
            out_len: ulen,
        });
        off += mlen;
    }
    if members.len() >= 2 {
        Some((members, total_out))
    } else {
        None
    }
}

/// Decompresses a single RFC 1952 gzip member into an uninitialized `Vec<u8>` via `libdeflate`.
fn libdeflate_gunzip_into(
    dec: *mut libdeflate_sys::libdeflate_decompressor,
    input: &[u8],
    expected_out: usize,
    out: &mut Vec<u8>,
) -> Result<(usize, usize), String> {
    out.clear();
    out.reserve(expected_out);
    let mut actual_in = 0usize;
    let mut actual_out = 0usize;
    let ret = unsafe {
        libdeflate_gzip_decompress_ex(
            dec,
            input.as_ptr() as *const c_void,
            input.len(),
            out.as_mut_ptr() as *mut c_void,
            expected_out,
            &mut actual_in,
            &mut actual_out,
        )
    };
    if ret != libdeflate_result_LIBDEFLATE_SUCCESS {
        return Err("libdeflate gzip decompression failed".into());
    }
    unsafe { out.set_len(actual_out) };
    Ok((actual_in, actual_out))
}

struct RawLibdeflateDec(*mut libdeflate_sys::libdeflate_decompressor);
unsafe impl Send for RawLibdeflateDec {}
impl RawLibdeflateDec {
    fn new() -> Self {
        let p = unsafe { libdeflate_alloc_decompressor() };
        assert!(!p.is_null(), "libdeflate_alloc_decompressor returned NULL");
        Self(p)
    }
}
impl Drop for RawLibdeflateDec {
    fn drop(&mut self) {
        unsafe { libdeflate_free_decompressor(self.0) };
    }
}

/// Parallel `.gz` decompression (for multi-member `RZ`-indexed `.gz`) OR fast
/// single-shot `libdeflate` decompression (for foreign single-member `.gz`).
#[allow(clippy::too_many_arguments)]
fn try_decompress_gz_fast(
    path: &Path,
    dest: Option<&Path>,
    skip_existing: bool,
    test_only: bool,
    quiet: bool,
    jobs: usize,
    start: Instant,
) -> Option<Result<(), String>> {
    let file = File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if meta.len() < 18 {
        return None;
    }
    let map = unsafe { Mmap::map(&file) }.ok()?;

    // Fast path 1: Multi-member parallel `libdeflate` via `RZ` FEXTRA index.
    if jobs > 1
        && let Some((members, total_out)) = scan_rz_gzip_members(&map)
    {
        return Some(decompress_gz_members_parallel(
            &map,
            &members,
            total_out,
            path,
            dest,
            skip_existing,
            test_only,
            quiet,
            jobs,
            start,
        ));
    }

    // Fast path 2: Foreign single-member `.gz` directly via `libdeflate` (2x faster than zlib-rs).
    if map.len() >= 18 && map[0] == 0x1F && map[1] == 0x8B {
        let isize_hint = u32::from_le_bytes(map[map.len() - 4..].try_into().ok()?) as usize;
        if isize_hint > 0 && (isize_hint as u64) <= (512 << 20) && (isize_hint as u64) >= (map.len() as u64 / 2) {
            let dec = RawLibdeflateDec::new();
            let mut out = Vec::new();
            if let Ok((in_used, out_len)) = libdeflate_gunzip_into(dec.0, &map, isize_hint, &mut out)
                && in_used == map.len()
            {
                if !test_only {
                    let out_path = single_output_name(path, dest, &[".gz"]);
                    if skip_existing && out_path.exists() {
                        if !quiet {
                            println!("Skipped {} (already exists)", out_path.display());
                        }
                        return Some(Ok(()));
                    }
                    if let Some(parent) = out_path.parent()
                        && !parent.as_os_str().is_empty()
                        && let Err(e) = fs::create_dir_all(parent)
                    {
                        return Some(Err(format!("cannot create {}: {e}", parent.display())));
                    }
                    if let Err(e) = write_slice_fast(&out_path, &out) {
                        return Some(Err(e));
                    }
                }
                if !quiet {
                    let dt = start.elapsed().as_secs_f64();
                    let rate = if dt > 0.0 { out_len as f64 / dt } else { 0.0 };
                    let verb = if test_only { "Verified" } else { "Extracted" };
                    println!(
                        "{verb} 1 file ({}) in {:.3} s  [{}/s]",
                        human(out_len as u64),
                        dt,
                        human(rate as u64)
                    );
                }
                return Some(Ok(()));
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn decompress_gz_members_parallel(
    map: &[u8],
    members: &[GzMember],
    total_out: u64,
    path: &Path,
    dest: Option<&Path>,
    skip_existing: bool,
    test_only: bool,
    quiet: bool,
    jobs: usize,
    start: Instant,
) -> Result<(), String> {
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(jobs)
        .build()
        .map_err(|e| format!("cannot start thread pool: {e}"))?;

    if test_only {
        pool.install(|| {
            members.par_iter().try_for_each_init(
                || (RawLibdeflateDec::new(), Vec::<u8>::new()),
                |(dec, buf), m| {
                    let (_, got) =
                        libdeflate_gunzip_into(dec.0, &map[m.in_start..m.in_end], m.out_len, buf)?;
                    if got != m.out_len {
                        return Err(format!("gzip member size mismatch ({got} != {})", m.out_len));
                    }
                    Ok(())
                },
            )
        })?;
    } else {
        let out_path = single_output_name(path, dest, &[".gz"]);
        if skip_existing && out_path.exists() {
            if !quiet {
                println!("Skipped {} (already exists)", out_path.display());
            }
            return Ok(());
        }
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        let batch_len = (jobs * 2).max(4);
        write_batched_parallel(&out_path, total_out, members.chunks(batch_len), |chunk| {
            pool.install(|| {
                chunk
                    .par_iter()
                    .map_init(RawLibdeflateDec::new, |dec, m| {
                        let mut buf = Vec::new();
                        let (_, got) = libdeflate_gunzip_into(
                            dec.0,
                            &map[m.in_start..m.in_end],
                            m.out_len,
                            &mut buf,
                        )?;
                        if got != m.out_len {
                            return Err(format!(
                                "gzip member size mismatch ({got} != {})",
                                m.out_len
                            ));
                        }
                        Ok(buf)
                    })
                    .collect::<Result<Vec<Vec<u8>>, String>>()
            })
        })?;
    }

    if !quiet {
        let dt = start.elapsed().as_secs_f64();
        let rate = if dt > 0.0 { total_out as f64 / dt } else { 0.0 };
        let verb = if test_only { "Verified" } else { "Extracted" };
        println!(
            "{verb} 1 file ({}) in {:.3} s  [{}/s]",
            human(total_out),
            dt,
            human(rate as u64)
        );
    }
    Ok(())
}

/// Pipelined writer: runs `decode_batch` on the caller (Rayon pool) while a
/// dedicated writer thread streams completed batches sequentially to disk with
/// preallocation + 4 MiB chunked writes (and cleans up partial files on error).
fn write_batched_parallel<B, I, F>(
    out_path: &Path,
    total_out: u64,
    batches: I,
    mut decode_batch: F,
) -> Result<(), String>
where
    I: Iterator<Item = B>,
    F: FnMut(B) -> Result<Vec<Vec<u8>>, String>,
{
    #[cfg(windows)]
    let writer = crate::win_io::WinFastWriter::create_path(out_path, Some(total_out), false)
        .map_err(|e| format!("cannot create {}: {e}", out_path.display()))?
        .ok_or_else(|| format!("file already exists: {}", out_path.display()))?;
    #[cfg(not(windows))]
    let writer = {
        let _ = total_out;
        let f = File::create(out_path)
            .map_err(|e| format!("cannot create {}: {e}", out_path.display()))?;
        BufWriter::with_capacity(IO_BUF, f)
    };

    let res: Result<(), String> = std::thread::scope(|s| {
        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<Vec<u8>>>(2);
        let wh = s.spawn(move || -> Result<(), String> {
            let mut w = writer;
            for batch in rx {
                for block in batch {
                    if !block.is_empty() {
                        w.write_all(&block).map_err(|e| format!("write error: {e}"))?;
                    }
                }
            }
            #[cfg(windows)]
            w.finish().map_err(|e| format!("close error: {e}"))?;
            #[cfg(not(windows))]
            w.flush().map_err(|e| format!("flush error: {e}"))?;
            Ok(())
        });

        let mut decode_err: Option<String> = None;
        for b in batches {
            match decode_batch(b) {
                Ok(blocks) => {
                    if tx.send(blocks).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    decode_err = Some(e);
                    break;
                }
            }
        }
        drop(tx);
        let write_res = wh
            .join()
            .unwrap_or_else(|_| Err("writer thread panicked".into()));
        if let Some(e) = decode_err {
            return Err(e);
        }
        write_res
    });

    #[cfg(not(windows))]
    if res.is_err() {
        let _ = fs::remove_file(out_path);
    }
    res
}

fn write_slice_fast(out_path: &Path, data: &[u8]) -> Result<(), String> {
    #[cfg(windows)]
    {
        let mut w = crate::win_io::WinFastWriter::create_path(out_path, Some(data.len() as u64), false)
            .map_err(|e| format!("cannot create {}: {e}", out_path.display()))?
            .ok_or_else(|| format!("file already exists: {}", out_path.display()))?;
        w.write_all(data).map_err(|e| format!("write error: {e}"))?;
        w.finish().map_err(|e| format!("close error: {e}"))?;
        Ok(())
    }
    #[cfg(not(windows))]
    {
        if let Err(e) = fs::write(out_path, data) {
            let _ = fs::remove_file(out_path);
            return Err(format!("write error: {e}"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Parallel streaming writers for `.tar.gz`, `.tar.zst`, `.tar.bz2`
// ---------------------------------------------------------------------------

struct ParallelBlockWriter<W: Write, F> {
    inner: W,
    pool: rayon::ThreadPool,
    block_size: usize,
    batch_blocks: usize,
    pending: Vec<Vec<u8>>,
    cur: Vec<u8>,
    compress_batch: F,
}

impl<W, F> ParallelBlockWriter<W, F>
where
    W: Write,
    F: Fn(&rayon::ThreadPool, &[Vec<u8>]) -> Result<Vec<Vec<u8>>, String>,
{
    fn new(inner: W, jobs: usize, block_size: usize, compress_batch: F) -> Result<Self, String> {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(jobs.max(1))
            .build()
            .map_err(|e| format!("thread pool error: {e}"))?;
        let batch_blocks = jobs.clamp(1, 32);
        Ok(Self {
            inner,
            pool,
            block_size,
            batch_blocks,
            pending: Vec::with_capacity(batch_blocks),
            cur: Vec::with_capacity(block_size),
            compress_batch,
        })
    }

    fn flush_pending(&mut self) -> io::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let encoded = (self.compress_batch)(&self.pool, &self.pending)
            .map_err(io::Error::other)?;
        self.pending.clear();
        for block in encoded {
            self.inner.write_all(&block)?;
        }
        Ok(())
    }

    fn finish(mut self) -> io::Result<W> {
        if !self.cur.is_empty() {
            let tail = std::mem::take(&mut self.cur);
            self.pending.push(tail);
        }
        self.flush_pending()?;
        self.inner.flush()?;
        Ok(self.inner)
    }
}

impl<W, F> Write for ParallelBlockWriter<W, F>
where
    W: Write,
    F: Fn(&rayon::ThreadPool, &[Vec<u8>]) -> Result<Vec<Vec<u8>>, String>,
{
    fn write(&mut self, mut buf: &[u8]) -> io::Result<usize> {
        let total = buf.len();
        while !buf.is_empty() {
            let space = self.block_size - self.cur.len();
            let take = buf.len().min(space);
            self.cur.extend_from_slice(&buf[..take]);
            buf = &buf[take..];
            if self.cur.len() == self.block_size {
                let full = std::mem::replace(&mut self.cur, Vec::with_capacity(self.block_size));
                self.pending.push(full);
                if self.pending.len() >= self.batch_blocks {
                    self.flush_pending()?;
                }
            }
        }
        Ok(total)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Parallel `Read` adapter that decodes pre-indexed compressed frames/members in
/// Rayon batches and hands uncompressed bytes straight to `tar::Archive`.
struct ParallelChunkReader<T, F> {
    pool: rayon::ThreadPool,
    items: Vec<T>,
    next_idx: usize,
    batch_size: usize,
    ready: std::collections::VecDeque<Vec<u8>>,
    cur: Vec<u8>,
    cur_pos: usize,
    decode_batch: F,
}

impl<T, F> ParallelChunkReader<T, F>
where
    F: Fn(&rayon::ThreadPool, &[T]) -> Result<Vec<Vec<u8>>, String>,
{
    fn new(jobs: usize, items: Vec<T>, decode_batch: F) -> Result<Self, String> {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(jobs.max(1))
            .build()
            .map_err(|e| format!("thread pool error: {e}"))?;
        let batch_size = jobs.clamp(2, 32);
        Ok(Self {
            pool,
            items,
            next_idx: 0,
            batch_size,
            ready: std::collections::VecDeque::new(),
            cur: Vec::new(),
            cur_pos: 0,
            decode_batch,
        })
    }
}

impl<T, F> Read for ParallelChunkReader<T, F>
where
    F: Fn(&rayon::ThreadPool, &[T]) -> Result<Vec<Vec<u8>>, String>,
{
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        while self.cur_pos >= self.cur.len() {
            if let Some(next) = self.ready.pop_front() {
                self.cur = next;
                self.cur_pos = 0;
                continue;
            }
            if self.next_idx >= self.items.len() {
                return Ok(0);
            }
            let end = (self.next_idx + self.batch_size).min(self.items.len());
            let decoded = (self.decode_batch)(&self.pool, &self.items[self.next_idx..end])
                .map_err(io::Error::other)?;
            self.next_idx = end;
            self.ready.extend(decoded);
        }
        let avail = &self.cur[self.cur_pos..];
        let n = avail.len().min(out.len());
        out[..n].copy_from_slice(&avail[..n]);
        self.cur_pos += n;
        Ok(n)
    }
}

// ---------------------------------------------------------------------------
// Fast `.zst` frame scanner & decoder (multi-frame parallel + single-frame direct)
// ---------------------------------------------------------------------------

struct ZstFrame {
    in_start: usize,
    in_end: usize,
    out_len: usize,
}

fn scan_zst_frames(map: &[u8]) -> Option<(Vec<ZstFrame>, u64)> {
    let mut frames = Vec::new();
    let mut off = 0usize;
    let mut total_out = 0u64;
    while off < map.len() {
        let comp_sz = zstd::zstd_safe::find_frame_compressed_size(&map[off..]).ok()?;
        if comp_sz == 0 || off + comp_sz > map.len() {
            return None;
        }
        let content_sz = zstd::zstd_safe::get_frame_content_size(&map[off..off + comp_sz]).ok()??;
        let out_len = usize::try_from(content_sz).ok()?;
        total_out = total_out.checked_add(content_sz)?;
        frames.push(ZstFrame {
            in_start: off,
            in_end: off + comp_sz,
            out_len,
        });
        off += comp_sz;
    }
    if frames.is_empty() {
        None
    } else {
        Some((frames, total_out))
    }
}

/// Fast `.zst` decompressor:
/// - Multi-frame (`>= 2` frames): pipelined parallel Rayon decode -> sequential 4 MiB `WinFastWriter`
/// - Single-frame (known size `<= 2 GiB`): direct zero-copy `Mmap` -> `DCtx::decompress`
///   into `write_via_mmap` (Windows) or single-shot buffer (Unix), beating `zstd -d`!
/// - Returns `None` to fall back to streaming `zstd::Decoder` for unknown-size / huge files.
#[allow(clippy::too_many_arguments)]
fn try_decompress_zst_fast(
    path: &Path,
    dest: Option<&Path>,
    skip_existing: bool,
    test_only: bool,
    quiet: bool,
    jobs: usize,
    start: Instant,
) -> Option<Result<(), String>> {
    let file = File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if meta.len() < 12 {
        return None;
    }
    let map = unsafe { Mmap::map(&file) }.ok()?;
    let (frames, total_out) = scan_zst_frames(&map)?;

    // Multi-frame parallel decode (works for arbitrarily large files thanks to bounded batches!).
    if frames.len() >= 2 && jobs > 1 {
        let pool = match rayon::ThreadPoolBuilder::new().num_threads(jobs).build() {
            Ok(p) => p,
            Err(e) => return Some(Err(format!("cannot start thread pool: {e}"))),
        };
        if test_only {
            let res: Result<(), String> = pool.install(|| {
                frames.par_iter().try_for_each_init(
                    || (zstd::zstd_safe::DCtx::create(), Vec::<u8>::new()),
                    |(dctx, buf), fr| {
                        buf.clear();
                        buf.reserve(fr.out_len);
                        let got = {
                            let spare = &mut buf.spare_capacity_mut()[..fr.out_len];
                            // SAFETY: decompress writes all `got` bytes before returning Ok(got).
                            let dst = unsafe {
                                core::slice::from_raw_parts_mut(
                                    spare.as_mut_ptr() as *mut u8,
                                    fr.out_len,
                                )
                            };
                            dctx.decompress(dst, &map[fr.in_start..fr.in_end])
                                .map_err(|code| format!("zstd decompress error (code {code})"))?
                        };
                        if got != fr.out_len {
                            return Err(format!(
                                "zstd frame size mismatch ({got} != {})",
                                fr.out_len
                            ));
                        }
                        Ok(())
                    },
                )
            });
            if let Err(e) = res {
                return Some(Err(e));
            }
        } else {
            let out_path = single_output_name(path, dest, &[".zst", ".zstd"]);
            if skip_existing && out_path.exists() {
                if !quiet {
                    println!("Skipped {} (already exists)", out_path.display());
                }
                return Some(Ok(()));
            }
            if let Some(parent) = out_path.parent()
                && !parent.as_os_str().is_empty()
                && let Err(e) = fs::create_dir_all(parent)
            {
                return Some(Err(format!("cannot create {}: {e}", parent.display())));
            }
            let batch_len = jobs.clamp(2, 16);
            if let Err(e) =
                write_batched_parallel(&out_path, total_out, frames.chunks(batch_len), |chunk| {
                    pool.install(|| {
                        chunk
                            .par_iter()
                            .map_init(zstd::zstd_safe::DCtx::create, |dctx, fr| {
                                let mut buf = Vec::<u8>::with_capacity(fr.out_len);
                                let dst = unsafe {
                                    core::slice::from_raw_parts_mut(buf.as_mut_ptr(), fr.out_len)
                                };
                                let got = dctx
                                    .decompress(dst, &map[fr.in_start..fr.in_end])
                                    .map_err(|code| format!("zstd decompress error (code {code})"))?;
                                if got != fr.out_len {
                                    return Err(format!(
                                        "zstd frame size mismatch ({got} != {})",
                                        fr.out_len
                                    ));
                                }
                                unsafe { buf.set_len(got) };
                                Ok(buf)
                            })
                            .collect::<Result<Vec<Vec<u8>>, String>>()
                    })
                })
            {
                return Some(Err(e));
            }
        }

        if !quiet {
            let dt = start.elapsed().as_secs_f64();
            let rate = if dt > 0.0 { total_out as f64 / dt } else { 0.0 };
            let verb = if test_only { "Verified" } else { "Extracted" };
            println!(
                "{verb} 1 file ({}) in {:.3} s  [{}/s]",
                human(total_out),
                dt,
                human(rate as u64)
            );
        }
        return Some(Ok(()));
    }

    // Single-frame pipelined cache-hot decode (e.g. files created by Meta `zstd -T0`):
    // Thread 1 decodes straight from zero-copy `Mmap` into reusable 4 MiB buffers while
    // Thread 2 writes sequentially with preallocation + 4 MiB Win32 WriteFile (no 50k page faults!).
    if frames.len() == 1 && total_out <= MAX_FAST_DECODE_OUT {
        let fr = &frames[0];
        if test_only {
            let mut dec = match zstd::stream::read::Decoder::with_buffer(&map[fr.in_start..fr.in_end]) {
                Ok(d) => d,
                Err(e) => return Some(Err(format!("invalid zstd stream: {e}"))),
            };
            let mut buf = vec![0u8; IO_BUF];
            if let Err(e) = copy_with_buf(&mut dec, &mut io::sink(), &mut buf) {
                return Some(Err(format!("zstd decompress error: {e}")));
            }
        } else {
            let out_path = single_output_name(path, dest, &[".zst", ".zstd"]);
            if skip_existing && out_path.exists() {
                if !quiet {
                    println!("Skipped {} (already exists)", out_path.display());
                }
                return Some(Ok(()));
            }
            if let Some(parent) = out_path.parent()
                && !parent.as_os_str().is_empty()
                && let Err(e) = fs::create_dir_all(parent)
            {
                return Some(Err(format!("cannot create {}: {e}", parent.display())));
            }

            #[cfg(windows)]
            let writer = match crate::win_io::WinFastWriter::create_path(&out_path, Some(total_out), false) {
                Ok(Some(w)) => w,
                Ok(None) => return Some(Ok(())),
                Err(e) => return Some(Err(format!("cannot create {}: {e}", out_path.display()))),
            };
            #[cfg(not(windows))]
            let writer = match File::create(&out_path) {
                Ok(f) => BufWriter::with_capacity(IO_BUF, f),
                Err(e) => return Some(Err(format!("cannot create {}: {e}", out_path.display()))),
            };

            let pipe_res: Result<(), String> = std::thread::scope(|s| {
                const PIPE_CHUNK: usize = 2 << 20;
                let (data_tx, data_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(4);
                let (free_tx, free_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(4);
                for _ in 0..4 {
                    let _ = free_tx.send(vec![0u8; PIPE_CHUNK]);
                }

                let wh = s.spawn(move || -> Result<(), String> {
                    let mut w = writer;
                    for mut buf in data_rx {
                        if !buf.is_empty() {
                            w.write_all(&buf).map_err(|e| format!("write error: {e}"))?;
                        }
                        buf.resize(PIPE_CHUNK, 0);
                        let _ = free_tx.send(buf);
                    }
                    #[cfg(windows)]
                    w.finish().map_err(|e| format!("close error: {e}"))?;
                    #[cfg(not(windows))]
                    w.flush().map_err(|e| format!("flush error: {e}"))?;
                    Ok(())
                });

                let mut dec = zstd::stream::read::Decoder::with_buffer(&map[fr.in_start..fr.in_end])
                    .map_err(|e| format!("invalid zstd stream: {e}"))?;
                let mut dec_err: Option<String> = None;
                while let Ok(mut buf) = free_rx.recv() {
                    let mut filled = 0usize;
                    while filled < buf.len() {
                        match dec.read(&mut buf[filled..]) {
                            Ok(0) => break,
                            Ok(n) => filled += n,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(e) => {
                                dec_err = Some(format!("zstd decompress error: {e}"));
                                break;
                            }
                        }
                    }
                    if dec_err.is_some() {
                        break;
                    }
                    if filled == 0 {
                        break;
                    }
                    buf.truncate(filled);
                    if data_tx.send(buf).is_err() {
                        break;
                    }
                }
                drop(data_tx);
                let write_res = wh
                    .join()
                    .unwrap_or_else(|_| Err("zstd writer thread panicked".into()));
                if let Some(e) = dec_err {
                    return Err(e);
                }
                write_res
            });
            #[cfg(not(windows))]
            if pipe_res.is_err() {
                let _ = fs::remove_file(&out_path);
            }
            if let Err(e) = pipe_res {
                return Some(Err(e));
            }
        }

        if !quiet {
            let dt = start.elapsed().as_secs_f64();
            let rate = if dt > 0.0 { total_out as f64 / dt } else { 0.0 };
            let verb = if test_only { "Verified" } else { "Extracted" };
            println!(
                "{verb} 1 file ({}) in {:.3} s  [{}/s]",
                human(total_out),
                dt,
                human(rate as u64)
            );
        }
        return Some(Ok(()));
    }

    None
}

// ---------------------------------------------------------------------------
// Unified Extract / List / Compress dispatch for all non-ZIP formats
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub fn extract_other(
    path: &Path,
    kind: ArchiveKind,
    dest: Option<&Path>,
    password: Option<&str>,
    skip_existing: bool,
    test_only: bool,
    quiet: bool,
    jobs: usize,
    includes: &[String],
    excludes: &[String],
) -> Result<(), String> {
    let start = Instant::now();
    let out_dir = dest.unwrap_or_else(|| Path::new("."));

    match kind {
        ArchiveKind::SevenZ => {
            return extract_7z(
                path,
                out_dir,
                password,
                skip_existing,
                test_only,
                quiet,
                jobs,
                includes,
                excludes,
                start,
            );
        }
        ArchiveKind::Rar => {
            return crate::rar::extract_rar(
                path,
                out_dir,
                password,
                skip_existing,
                test_only,
                quiet,
                jobs,
                includes,
                excludes,
                start,
            );
        }
        ArchiveKind::Zst => {
            if let Some(res) =
                try_decompress_zst_fast(path, dest, skip_existing, test_only, quiet, jobs, start)
            {
                return res;
            }
        }
        ArchiveKind::Gz => {
            if let Some(res) =
                try_decompress_gz_fast(path, dest, skip_existing, test_only, quiet, jobs, start)
            {
                return res;
            }
        }
        ArchiveKind::TarZst if jobs > 1 => {
            if let Ok(file) = File::open(path)
                && let Ok(map) = unsafe { Mmap::map(&file) }
                && let Some((frames, _)) = scan_zst_frames(&map)
                && frames.len() >= 2
            {
                let map_arc = Arc::new(map);
                let map_ref = map_arc.clone();
                let reader = ParallelChunkReader::new(jobs, frames, move |pool, batch| {
                    let m = &map_ref;
                    pool.install(|| {
                        batch
                            .par_iter()
                            .map_init(zstd::zstd_safe::DCtx::create, |dctx, fr| {
                                let mut buf = Vec::<u8>::with_capacity(fr.out_len);
                                let dst = unsafe {
                                    core::slice::from_raw_parts_mut(buf.as_mut_ptr(), fr.out_len)
                                };
                                let got = dctx
                                    .decompress(dst, &m[fr.in_start..fr.in_end])
                                    .map_err(|code| format!("zstd decompress error (code {code})"))?;
                                if got != fr.out_len {
                                    return Err(format!(
                                        "zstd frame size mismatch ({got} != {})",
                                        fr.out_len
                                    ));
                                }
                                unsafe { buf.set_len(got) };
                                Ok(buf)
                            })
                            .collect::<Result<Vec<Vec<u8>>, String>>()
                    })
                })?;
                return extract_tar_stream(
                    reader,
                    out_dir,
                    skip_existing,
                    test_only,
                    quiet,
                    includes,
                    excludes,
                    start,
                );
            }
        }
        ArchiveKind::TarGz if jobs > 1 => {
            if let Ok(file) = File::open(path)
                && let Ok(map) = unsafe { Mmap::map(&file) }
                && let Some((members, _)) = scan_rz_gzip_members(&map)
            {
                let map_arc = Arc::new(map);
                let map_ref = map_arc.clone();
                let reader = ParallelChunkReader::new(jobs, members, move |pool, batch| {
                    let m = &map_ref;
                    pool.install(|| {
                        batch
                            .par_iter()
                            .map_init(RawLibdeflateDec::new, |dec, mem| {
                                let mut buf = Vec::new();
                                let (_, got) = libdeflate_gunzip_into(
                                    dec.0,
                                    &m[mem.in_start..mem.in_end],
                                    mem.out_len,
                                    &mut buf,
                                )?;
                                if got != mem.out_len {
                                    return Err(format!(
                                        "gzip member size mismatch ({got} != {})",
                                        mem.out_len
                                    ));
                                }
                                Ok(buf)
                            })
                            .collect::<Result<Vec<Vec<u8>>, String>>()
                    })
                })?;
                return extract_tar_stream(
                    reader,
                    out_dir,
                    skip_existing,
                    test_only,
                    quiet,
                    includes,
                    excludes,
                    start,
                );
            }
        }
        ArchiveKind::TarXz => {
            let f = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
            let opts = lzma_turbo::XzOptions::default().with_threads(jobs.max(1));
            match lzma_turbo::XzParallelReader::with_options(f, opts) {
                Ok(dec) => {
                    return extract_tar_stream(
                        dec,
                        out_dir,
                        skip_existing,
                        test_only,
                        quiet,
                        includes,
                        excludes,
                        start,
                    );
                }
                Err(_) => {
                    let f2 = File::open(path)
                        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
                    let dec = lzma_turbo::XzReader::new(BufReader::with_capacity(IO_BUF, f2));
                    return extract_tar_stream(
                        dec,
                        out_dir,
                        skip_existing,
                        test_only,
                        quiet,
                        includes,
                        excludes,
                        start,
                    );
                }
            }
        }
        ArchiveKind::Xz => {
            let f = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
            let opts = lzma_turbo::XzOptions::default().with_threads(jobs.max(1));
            match lzma_turbo::XzParallelReader::with_options(f, opts) {
                Ok(mut dec) => {
                    return copy_single(
                        &mut dec,
                        path,
                        dest,
                        &[".xz"],
                        skip_existing,
                        test_only,
                        quiet,
                        start,
                    );
                }
                Err(_) => {
                    let f2 = File::open(path)
                        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
                    let mut dec = lzma_turbo::XzReader::new(BufReader::with_capacity(IO_BUF, f2));
                    return copy_single(
                        &mut dec,
                        path,
                        dest,
                        &[".xz"],
                        skip_existing,
                        test_only,
                        quiet,
                        start,
                    );
                }
            }
        }
        _ => {}
    }

    let f = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let reader = BufReader::with_capacity(IO_BUF, f);

    match kind {
        ArchiveKind::Tar => extract_tar_stream(
            reader,
            out_dir,
            skip_existing,
            test_only,
            quiet,
            includes,
            excludes,
            start,
        ),
        ArchiveKind::TarGz => extract_tar_stream(
            MultiGzDecoder::new(reader),
            out_dir,
            skip_existing,
            test_only,
            quiet,
            includes,
            excludes,
            start,
        ),
        ArchiveKind::TarBz2 => extract_tar_stream(
            MultiBzDecoder::new(reader),
            out_dir,
            skip_existing,
            test_only,
            quiet,
            includes,
            excludes,
            start,
        ),
        ArchiveKind::TarZst => {
            let dec = zstd::stream::read::Decoder::new(reader)
                .map_err(|e| format!("invalid zstd stream: {e}"))?;
            extract_tar_stream(
                dec,
                out_dir,
                skip_existing,
                test_only,
                quiet,
                includes,
                excludes,
                start,
            )
        }
        ArchiveKind::Gz => {
            let mut dec = MultiGzDecoder::new(reader);
            copy_single(&mut dec, path, dest, &[".gz"], skip_existing, test_only, quiet, start)
        }
        ArchiveKind::Bz2 => {
            let mut dec = MultiBzDecoder::new(reader);
            copy_single(&mut dec, path, dest, &[".bz2"], skip_existing, test_only, quiet, start)
        }
        ArchiveKind::Zst => {
            let mut dec = zstd::stream::read::Decoder::new(reader)
                .map_err(|e| format!("invalid zstd stream: {e}"))?;
            copy_single(
                &mut dec,
                path,
                dest,
                &[".zst", ".zstd"],
                skip_existing,
                test_only,
                quiet,
                start,
            )
        }
        ArchiveKind::Zip | ArchiveKind::SevenZ | ArchiveKind::Rar | ArchiveKind::TarXz | ArchiveKind::Xz => {
            Err("internal error: handled separately".into())
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn copy_single<R: Read>(
    reader: &mut R,
    src: &Path,
    dest: Option<&Path>,
    strip_ext: &[&str],
    skip_existing: bool,
    test_only: bool,
    quiet: bool,
    start: Instant,
) -> Result<(), String> {
    let mut copy_buf = vec![0u8; IO_BUF];
    let copied = if test_only {
        copy_with_buf(reader, &mut io::sink(), &mut copy_buf)
            .map_err(|e| format!("decompress error: {e}"))?
    } else {
        let out_path = single_output_name(src, dest, strip_ext);
        if skip_existing && out_path.exists() {
            if !quiet {
                println!("Skipped {} (already exists)", out_path.display());
            }
            return Ok(());
        }
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        #[cfg(windows)]
        {
            let Some(mut sink) =
                crate::win_io::WinFastWriter::create_path(&out_path, None, skip_existing)
                    .map_err(|e| format!("cannot create {}: {e}", out_path.display()))?
            else {
                if !quiet {
                    println!("Skipped {} (already exists)", out_path.display());
                }
                return Ok(());
            };
            let n = copy_with_buf(reader, &mut sink, &mut copy_buf)
                .map_err(|e| format!("decompress error: {e}"))?;
            sink.finish().map_err(|e| format!("close error: {e}"))?;
            n
        }
        #[cfg(not(windows))]
        {
            let mut out_f = File::create(&out_path)
                .map_err(|e| format!("cannot create {}: {e}", out_path.display()))?;
            let copy_res = copy_with_buf(reader, &mut out_f, &mut copy_buf);
            drop(out_f);
            match copy_res {
                Ok(n) => n,
                Err(e) => {
                    let _ = fs::remove_file(&out_path);
                    return Err(format!("decompress error: {e}"));
                }
            }
        }
    };
    if !quiet {
        let dt = start.elapsed().as_secs_f64();
        let rate = if dt > 0.0 { copied as f64 / dt } else { 0.0 };
        let verb = if test_only { "Verified" } else { "Extracted" };
        println!(
            "{verb} 1 file ({}) in {:.3} s  [{}/s]",
            human(copied),
            dt,
            human(rate as u64)
        );
    }
    Ok(())
}

pub fn list_other(
    path: &Path,
    kind: ArchiveKind,
    password: Option<&str>,
    jobs: usize,
) -> Result<(), String> {
    match kind {
        ArchiveKind::SevenZ => {
            let pw = match password {
                Some(p) => Password::from(p),
                None => Password::empty(),
            };
            let reader = ArchiveReader::open(path, pw)
                .map_err(|e| format!("cannot open 7z archive: {e}"))?;
            println!("{:<8} {:>12}  Name", "Type", "Size");
            let mut n_files = 0u64;
            let mut n_dirs = 0u64;
            let mut total = 0u64;
            for entry in &reader.archive().files {
                if entry.is_directory() {
                    n_dirs += 1;
                    println!("{:<8} {:>12}  {}", "dir", "-", entry.name());
                } else {
                    n_files += 1;
                    total += entry.size();
                    println!("{:<8} {:>12}  {}", "file", entry.size(), entry.name());
                }
            }
            println!("Total: {n_files} files, {n_dirs} dirs, {}", human(total));
            return Ok(());
        }
        ArchiveKind::Rar => {
            return crate::rar::list_rar(path);
        }
        ArchiveKind::TarXz => {
            let f = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
            let opts = lzma_turbo::XzOptions::default().with_threads(jobs.max(1));
            return match lzma_turbo::XzParallelReader::with_options(f, opts) {
                Ok(dec) => list_tar_stream(dec),
                Err(_) => {
                    let f2 = File::open(path)
                        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
                    list_tar_stream(lzma_turbo::XzReader::new(BufReader::with_capacity(IO_BUF, f2)))
                }
            };
        }
        _ => {}
    }

    let f = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let reader = BufReader::with_capacity(IO_BUF, f);
    match kind {
        ArchiveKind::Tar => list_tar_stream(reader),
        ArchiveKind::TarGz => list_tar_stream(MultiGzDecoder::new(reader)),
        ArchiveKind::TarBz2 => list_tar_stream(MultiBzDecoder::new(reader)),
        ArchiveKind::TarZst => {
            let dec = zstd::stream::read::Decoder::new(reader)
                .map_err(|e| format!("invalid zstd stream: {e}"))?;
            list_tar_stream(dec)
        }
        ArchiveKind::Gz | ArchiveKind::Bz2 | ArchiveKind::Xz | ArchiveKind::Zst => {
            let sz = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            println!("{kind:?} stream: {} ({})", path.display(), human(sz));
            Ok(())
        }
        ArchiveKind::Zip | ArchiveKind::SevenZ | ArchiveKind::Rar | ArchiveKind::TarXz => {
            Err("internal error: handled separately".into())
        }
    }
}

pub fn compress_other(
    output: &Path,
    kind: ArchiveKind,
    inputs: &[PathBuf],
    level: i32,
    jobs: usize,
    password: Option<&str>,
    quiet: bool,
) -> Result<(), String> {
    let start = Instant::now();
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }

    if kind == ArchiveKind::Rar {
        return crate::rar::create_rar(output, inputs, level, jobs, password, quiet, start);
    }

    if kind == ArchiveKind::SevenZ {
        return compress_7z(output, inputs, level, jobs, password, quiet, start);
    }

    if password.is_some() {
        return Err("-p/--password is supported for .zip, .7z, and .rar (with WinRAR) archives".into());
    }

    let out_f = File::create(output)
        .map_err(|e| format!("cannot create {}: {e}", output.display()))?;
    let buffered = BufWriter::with_capacity(IO_BUF, out_f);

    let comp_res: Result<u64, String> = match kind {
        ArchiveKind::Tar => write_tar_to(buffered, inputs),
        ArchiveKind::TarGz => {
            let lvl = libdeflater::CompressionLvl::new(level.clamp(1, 12)).unwrap_or_default();
            let mut enc = ParallelBlockWriter::new(
                buffered,
                jobs,
                GZ_MEMBER_SIZE,
                move |pool, chunks| {
                    pool.install(|| {
                        chunks
                            .par_iter()
                            .map_init(
                                || libdeflater::Compressor::new(lvl),
                                |comp, chunk| compress_gzip_member_rz(comp, chunk),
                            )
                            .collect()
                    })
                },
            )?;
            let mut builder = tar::Builder::new(&mut enc);
            let n = append_inputs_to_tar(&mut builder, inputs)?;
            builder.finish().map_err(|e| format!("tar finish error: {e}"))?;
            drop(builder);
            let mut w = enc.finish().map_err(|e| format!("gzip finish error: {e}"))?;
            w.flush().map_err(|e| format!("flush error: {e}"))?;
            Ok(n)
        }
        ArchiveKind::TarBz2 => {
            let blevel = bzip2::Compression::new(level.clamp(1, 9) as u32);
            let mut enc = ParallelBlockWriter::new(
                buffered,
                jobs,
                BZ2_BLOCK_SIZE,
                move |pool, chunks| {
                    pool.install(|| {
                        chunks
                            .par_iter()
                            .map(|chunk| {
                                let mut out = Vec::with_capacity(chunk.len() / 2 + 64);
                                let mut bz = BzEncoder::new(&mut out, blevel);
                                bz.write_all(chunk)
                                    .map_err(|e| format!("bzip2 compress error: {e}"))?;
                                bz.finish()
                                    .map_err(|e| format!("bzip2 finish error: {e}"))?;
                                Ok(out)
                            })
                            .collect()
                    })
                },
            )?;
            let mut builder = tar::Builder::new(&mut enc);
            let n = append_inputs_to_tar(&mut builder, inputs)?;
            builder.finish().map_err(|e| format!("tar finish error: {e}"))?;
            drop(builder);
            let mut w = enc.finish().map_err(|e| format!("bzip2 finish error: {e}"))?;
            w.flush().map_err(|e| format!("flush error: {e}"))?;
            Ok(n)
        }
        ArchiveKind::TarXz => {
            let props = lzma_turbo::LzmaEncProps::xz_preset(level.clamp(0, 9) as u32, false)
                .unwrap_or_default();
            let mut enc = lzma_turbo::XzWriter::new(buffered, &props)
                .map_err(|e| format!("xz encoder error: {e}"))?;
            enc.set_block_size(16 << 20);
            enc.set_threads(jobs.max(1));
            let mut builder = tar::Builder::new(&mut enc);
            let n = append_inputs_to_tar(&mut builder, inputs)?;
            builder.finish().map_err(|e| format!("tar finish error: {e}"))?;
            drop(builder);
            let mut w = enc.finish().map_err(|e| format!("xz finish error: {e}"))?;
            w.flush().map_err(|e| format!("flush error: {e}"))?;
            Ok(n)
        }
        ArchiveKind::TarZst => {
            let zlevel = level.clamp(1, 22);
            let mut enc = ParallelBlockWriter::new(
                buffered,
                jobs,
                ZST_FRAME_SIZE,
                move |pool, chunks| {
                    pool.install(|| {
                        chunks
                            .par_iter()
                            .map_init(
                                || zstd::bulk::Compressor::new(zlevel),
                                |comp, chunk| {
                                    let c = comp
                                        .as_mut()
                                        .map_err(|e| format!("zstd init error: {e}"))?;
                                    c.compress(chunk)
                                        .map_err(|e| format!("zstd compress error: {e}"))
                                },
                            )
                            .collect()
                    })
                },
            )?;
            let mut builder = tar::Builder::new(&mut enc);
            let n = append_inputs_to_tar(&mut builder, inputs)?;
            builder.finish().map_err(|e| format!("tar finish error: {e}"))?;
            drop(builder);
            let mut w = enc.finish().map_err(|e| format!("zstd finish error: {e}"))?;
            w.flush().map_err(|e| format!("flush error: {e}"))?;
            Ok(n)
        }
        ArchiveKind::Gz => {
            let f = open_single_input(inputs, ".gz", ".tar.gz")?;
            let sz = f.metadata().map(|m| m.len()).unwrap_or(0);
            let lvl = libdeflater::CompressionLvl::new(level.clamp(1, 12)).unwrap_or_default();
            if sz >= (2 << 20) && jobs > 1 {
                let map = unsafe { Mmap::map(&f) }.map_err(|e| format!("mmap error: {e}"))?;
                let pool = rayon::ThreadPoolBuilder::new()
                    .num_threads(jobs)
                    .build()
                    .map_err(|e| format!("thread pool error: {e}"))?;
                let mut w = buffered;
                let chunks: Vec<&[u8]> = map.chunks(GZ_MEMBER_SIZE).collect();
                // Avoid per-batch barrier stalls on files <= 512 MiB; batch larger files to bound RAM.
                let batch_len = if sz <= (512 << 20) { chunks.len().max(1) } else { jobs.clamp(4, 64) };
                for batch in chunks.chunks(batch_len) {
                    let members: Result<Vec<Vec<u8>>, String> = pool.install(|| {
                        batch
                            .par_iter()
                            .map_init(
                                || libdeflater::Compressor::new(lvl),
                                |comp, chunk| compress_gzip_member_rz(comp, chunk),
                            )
                            .collect()
                    });
                    for m in members? {
                        w.write_all(&m).map_err(|e| format!("write error: {e}"))?;
                    }
                }
                w.flush().map_err(|e| format!("flush error: {e}"))?;
                Ok(sz)
            } else {
                let mut f = f;
                let mut enc = flate2::write::GzEncoder::new(
                    buffered,
                    flate2::Compression::new(level.clamp(0, 9) as u32),
                );
                let mut copy_buf = vec![0u8; IO_BUF];
                let n = copy_with_buf(&mut f, &mut enc, &mut copy_buf)
                    .map_err(|e| format!("compress error: {e}"))?;
                let mut w = enc.finish().map_err(|e| format!("gzip finish error: {e}"))?;
                w.flush().map_err(|e| format!("flush error: {e}"))?;
                Ok(n)
            }
        }
        ArchiveKind::Bz2 => {
            let f = open_single_input(inputs, ".bz2", ".tar.bz2")?;
            let sz = f.metadata().map(|m| m.len()).unwrap_or(0);
            let blevel = bzip2::Compression::new(level.clamp(1, 9) as u32);
            if sz >= (BZ2_BLOCK_SIZE as u64 * 2) && jobs > 1 {
                let map = unsafe { Mmap::map(&f) }.map_err(|e| format!("mmap error: {e}"))?;
                let pool = rayon::ThreadPoolBuilder::new()
                    .num_threads(jobs)
                    .build()
                    .map_err(|e| format!("thread pool error: {e}"))?;
                let mut w = buffered;
                let chunks: Vec<&[u8]> = map.chunks(BZ2_BLOCK_SIZE).collect();
                for batch in chunks.chunks(jobs.clamp(2, 32)) {
                    let blocks: Result<Vec<Vec<u8>>, String> = pool.install(|| {
                        batch
                            .par_iter()
                            .map(|chunk| {
                                let mut out = Vec::with_capacity(chunk.len() / 2 + 64);
                                let mut bz = BzEncoder::new(&mut out, blevel);
                                bz.write_all(chunk)
                                    .map_err(|e| format!("bzip2 compress error: {e}"))?;
                                bz.finish()
                                    .map_err(|e| format!("bzip2 finish error: {e}"))?;
                                Ok(out)
                            })
                            .collect()
                    });
                    for blk in blocks? {
                        w.write_all(&blk).map_err(|e| format!("write error: {e}"))?;
                    }
                }
                w.flush().map_err(|e| format!("flush error: {e}"))?;
                Ok(sz)
            } else {
                let mut f = f;
                let mut enc = BzEncoder::new(buffered, blevel);
                let mut copy_buf = vec![0u8; IO_BUF];
                let n = copy_with_buf(&mut f, &mut enc, &mut copy_buf)
                    .map_err(|e| format!("compress error: {e}"))?;
                let mut w = enc.finish().map_err(|e| format!("bzip2 finish error: {e}"))?;
                w.flush().map_err(|e| format!("flush error: {e}"))?;
                Ok(n)
            }
        }
        ArchiveKind::Xz => {
            let mut f = open_single_input(inputs, ".xz", ".tar.xz")?;
            let props = lzma_turbo::LzmaEncProps::xz_preset(level.clamp(0, 9) as u32, false)
                .unwrap_or_default();
            let mut enc = lzma_turbo::XzWriter::new(buffered, &props)
                .map_err(|e| format!("xz encoder error: {e}"))?;
            enc.set_block_size(16 << 20);
            enc.set_threads(jobs.max(1));
            let mut copy_buf = vec![0u8; IO_BUF];
            let n = copy_with_buf(&mut f, &mut enc, &mut copy_buf)
                .map_err(|e| format!("compress error: {e}"))?;
            let mut w = enc.finish().map_err(|e| format!("xz finish error: {e}"))?;
            w.flush().map_err(|e| format!("flush error: {e}"))?;
            Ok(n)
        }
        ArchiveKind::Zst => {
            let f = open_single_input(inputs, ".zst", ".tar.zst")?;
            let sz = f.metadata().map(|m| m.len()).unwrap_or(0);
            let zlevel = level.clamp(1, 22);
            if sz >= (2 << 20) && jobs > 1 {
                let map = unsafe { Mmap::map(&f) }.map_err(|e| format!("mmap error: {e}"))?;
                let pool = rayon::ThreadPoolBuilder::new()
                    .num_threads(jobs)
                    .build()
                    .map_err(|e| format!("thread pool error: {e}"))?;
                let mut w = buffered;
                let chunks: Vec<&[u8]> = map.chunks(ZST_FRAME_SIZE).collect();
                // Single parallel wave for files <= 512 MiB (zero barrier stalls); batched above.
                let batch_len = if sz <= (512 << 20) { chunks.len().max(1) } else { jobs.clamp(4, 32) };
                for batch in chunks.chunks(batch_len) {
                    let frames: Result<Vec<Vec<u8>>, String> = pool.install(|| {
                        batch
                            .par_iter()
                            .map_init(
                                || zstd::bulk::Compressor::new(zlevel),
                                |comp, chunk| {
                                    let c = comp
                                        .as_mut()
                                        .map_err(|e| format!("zstd init error: {e}"))?;
                                    c.compress(chunk)
                                        .map_err(|e| format!("zstd compress error: {e}"))
                                },
                            )
                            .collect()
                    });
                    for fr in frames? {
                        w.write_all(&fr).map_err(|e| format!("write error: {e}"))?;
                    }
                }
                w.flush().map_err(|e| format!("flush error: {e}"))?;
                Ok(sz)
            } else {
                let mut enc = zstd::stream::write::Encoder::new(buffered, zlevel)
                    .map_err(|e| format!("zstd encoder error: {e}"))?;
                let _ = enc.multithread(jobs.max(1) as u32);
                let mut f = f;
                let mut copy_buf = vec![0u8; IO_BUF];
                copy_with_buf(&mut f, &mut enc, &mut copy_buf)
                    .map_err(|e| format!("compress error: {e}"))?;
                let mut w = enc.finish().map_err(|e| format!("zstd finish error: {e}"))?;
                w.flush().map_err(|e| format!("flush error: {e}"))?;
                Ok(sz)
            }
        }
        ArchiveKind::Zip | ArchiveKind::SevenZ | ArchiveKind::Rar => {
            Err("internal error: handled separately".into())
        }
    };

    let in_bytes = match comp_res {
        Ok(n) => n,
        Err(e) => {
            let _ = fs::remove_file(output);
            return Err(e);
        }
    };

    if !quiet {
        let out_sz = fs::metadata(output).map(|m| m.len()).unwrap_or(0);
        let dt = start.elapsed().as_secs_f64();
        let ratio = if in_bytes > 0 {
            100.0 * (1.0 - (out_sz as f64 / in_bytes as f64))
        } else {
            0.0
        };
        let rate = if dt > 0.0 { in_bytes as f64 / dt } else { 0.0 };
        println!(
            "Created {}: {} -> {} ({ratio:.1}% saved) in {:.3} s  [{}/s]",
            output.display(),
            human(in_bytes),
            human(out_sz),
            dt,
            human(rate as u64)
        );
    }
    Ok(())
}

fn open_single_input(inputs: &[PathBuf], ext: &str, tar_ext: &str) -> Result<File, String> {
    if inputs.len() != 1 || !inputs[0].is_file() {
        return Err(format!(
            "{ext} supports a single input file (use {tar_ext} for directories)"
        ));
    }
    File::open(&inputs[0]).map_err(|e| format!("cannot open {}: {e}", inputs[0].display()))
}

fn write_tar_to<W: Write>(mut writer: W, inputs: &[PathBuf]) -> Result<u64, String> {
    let mut builder = tar::Builder::new(&mut writer);
    let n = append_inputs_to_tar(&mut builder, inputs)?;
    builder.finish().map_err(|e| format!("tar finish error: {e}"))?;
    drop(builder);
    writer.flush().map_err(|e| format!("flush error: {e}"))?;
    Ok(n)
}

fn append_inputs_to_tar<W: Write>(
    builder: &mut tar::Builder<W>,
    inputs: &[PathBuf],
) -> Result<u64, String> {
    let mut total = 0u64;
    for input in inputs {
        let base = input
            .file_name()
            .ok_or_else(|| format!("invalid input path: {}", input.display()))?;
        let meta = fs::metadata(input)
            .map_err(|e| format!("cannot read {}: {e}", input.display()))?;
        if meta.is_dir() {
            builder
                .append_dir_all(base, input)
                .map_err(|e| format!("tar dir error {}: {e}", input.display()))?;
            total += dir_size(input);
        } else if meta.is_file() {
            let mut f = File::open(input)
                .map_err(|e| format!("cannot open {}: {e}", input.display()))?;
            builder
                .append_file(base, &mut f)
                .map_err(|e| format!("tar file error {}: {e}", input.display()))?;
            total += meta.len();
        }
    }
    Ok(total)
}

fn dir_size(path: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(rd) = fs::read_dir(path) {
        for e in rd.flatten() {
            let p = e.path();
            if let Ok(m) = fs::symlink_metadata(&p) {
                if m.is_file() {
                    total += m.len();
                } else if m.is_dir() {
                    total += dir_size(&p);
                }
            }
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a raw 512-byte TAR header + payload block with an arbitrary entry name
    /// (bypassing `tar::Builder`'s own path validation so we can test malicious inputs).
    fn raw_tar_entry(name: &str, typeflag: u8, linkname: &str, payload: &[u8]) -> Vec<u8> {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let sz_str = format!("{:011o}\0", payload.len());
        hdr[124..136].copy_from_slice(sz_str.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = typeflag;
        let lb = linkname.as_bytes();
        hdr[157..157 + lb.len().min(100)].copy_from_slice(&lb[..lb.len().min(100)]);
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
        let chk = format!("{:06o}\0 ", sum);
        hdr[148..156].copy_from_slice(chk.as_bytes());

        let mut out = hdr.to_vec();
        out.extend_from_slice(payload);
        let pad = (512 - (payload.len() % 512)) % 512;
        out.extend(core::iter::repeat_n(0u8, pad));
        out.extend(core::iter::repeat_n(0u8, 1024)); // EOF blocks
        out
    }

    #[test]
    fn rejects_malicious_tar_paths_and_escaping_symlinks() {
        let root = std::env::temp_dir().join(format!("rz_tar_sec_{}", std::process::id()));
        let dest = root.join("target");
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&dest).unwrap();

        for bad in ["../../evil.txt", "/etc/passwd", r"C:\evil.txt", r"\\?\C:\evil.txt"] {
            let tar_bytes = raw_tar_entry(bad, b'0', "", b"pwned");
            let res = extract_tar_stream(
                &tar_bytes[..],
                &dest,
                false,
                false,
                true,
                &[],
                &[],
                Instant::now(),
            );
            assert!(
                res.is_err(),
                "expected malicious TAR entry {bad:?} to be rejected"
            );
        }
        assert!(!root.join("evil.txt").exists(), "file escaped target dir!");

        // Escaping symlink must also be rejected.
        let sym_tar = raw_tar_entry("escape_link", b'2', "../../etc/passwd", b"");
        let res = extract_tar_stream(
            &sym_tar[..],
            &dest,
            false,
            false,
            true,
            &[],
            &[],
            Instant::now(),
        );
        assert!(res.is_err(), "expected escaping TAR symlink to be rejected");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parallel_multiframe_zst_roundtrip() {
        let root = std::env::temp_dir().join(format!("rz_zst_mt_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        // 9 MiB -> produces 3 concatenated 4 MiB Zstd frames.
        let src = root.join("sample.bin");
        let pattern = b"rustzip parallel multi-frame zstd roundtrip test line!\n";
        let mut data = Vec::with_capacity(9 << 20);
        while data.len() < (9 << 20) {
            data.extend_from_slice(pattern);
        }
        data.truncate(9 << 20);
        fs::write(&src, &data).unwrap();

        let zst_path = root.join("sample.bin.zst");
        compress_other(&zst_path, ArchiveKind::Zst, std::slice::from_ref(&src), 3, 4, None, true)
            .unwrap();

        let out = root.join("restored.bin");
        let parallel_res = try_decompress_zst_fast(
            &zst_path,
            Some(&out),
            false,
            false,
            true,
            4,
            Instant::now(),
        );
        assert!(parallel_res.is_some(), "expected fast zstd path to trigger");
        parallel_res.unwrap().unwrap();
        assert_eq!(fs::read(&out).unwrap(), data);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parallel_rz_gzip_and_7z_turbo_roundtrip() {
        let root = std::env::temp_dir().join(format!("rz_gz_7z_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        // 3 MiB -> 3 parallel 1 MiB RFC 1952 RZ-indexed gzip members.
        let src = root.join("payload.txt");
        let pattern = b"rustzip parallel libdeflate RFC1952 FEXTRA RZ gzip member test!\n";
        let mut data = Vec::with_capacity(3 << 20);
        while data.len() < (3 << 20) {
            data.extend_from_slice(pattern);
        }
        data.truncate(3 << 20);
        fs::write(&src, &data).unwrap();

        let gz_path = root.join("payload.txt.gz");
        compress_other(&gz_path, ArchiveKind::Gz, std::slice::from_ref(&src), 6, 4, None, true)
            .unwrap();

        // Must be readable both by our parallel libdeflate path AND by standard MultiGzDecoder!
        let gz_raw = fs::read(&gz_path).unwrap();
        assert!(scan_rz_gzip_members(&gz_raw).is_some());
        let mut std_out = Vec::new();
        MultiGzDecoder::new(&gz_raw[..]).read_to_end(&mut std_out).unwrap();
        assert_eq!(std_out, data);

        let out_gz = root.join("restored.txt");
        extract_other(&gz_path, ArchiveKind::Gz, Some(&out_gz), None, false, false, true, 4, &[], &[])
            .unwrap();
        assert_eq!(fs::read(&out_gz).unwrap(), data);

        // 7z roundtrip with sevenz-turbo (solid MT)
        let sz_path = root.join("bundle.7z");
        compress_other(&sz_path, ArchiveKind::SevenZ, std::slice::from_ref(&src), 5, 4, None, true)
            .unwrap();
        let ext_7z = root.join("ext7z");
        extract_other(&sz_path, ArchiveKind::SevenZ, Some(&ext_7z), None, false, false, true, 4, &[], &[])
            .unwrap();
        assert_eq!(fs::read(ext_7z.join("payload.txt")).unwrap(), data);

        let _ = fs::remove_dir_all(&root);
    }
}
