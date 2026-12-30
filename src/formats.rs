//! Universal archive format support:
//! - `.zip` (handled by the ultra-fast native parallel engine in `main.rs`/`compress.rs`)
//! - `.7z` (pure Rust `sevenz-rust2`: LZMA2, LZMA, Deflate, BZip2, PPMd, Zstd, AES-256)
//! - `.tar.zst`/`.tzst`, `.zst` (multi-threaded Zstandard)
//! - `.tar.xz`/`.txz`, `.xz` (multi-threaded pure-Rust `lzma-rust2`)
//! - `.tar.bz2`/`.tbz2`, `.bz2` (`bzip2`)
//! - `.tar.gz`/`.tgz`, `.gz` (`flate2`)
//! - `.tar` (`tar`)
//! - `.rar` (smart detection + system `tar.exe`/libarchive fallback when available)

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use bzip2::read::MultiBzDecoder;
use bzip2::write::BzEncoder;
use flate2::Compression;
use flate2::read::MultiGzDecoder;
use flate2::write::GzEncoder;
use lzma_rust2::{XzOptions, XzReaderMt, XzWriterMt};
use memmap2::{Mmap, MmapMut};
use rayon::prelude::*;
use sevenz_rust2::{ArchiveReader, Password};

use crate::human;

const IO_BUF: usize = 4 << 20;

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
    if !test_only {
        fs::create_dir_all(dest).map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
    }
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
            let mut sink = io::sink();
            let copied = io::copy(&mut entry, &mut sink)
                .map_err(|e| format!("tar read error: {e}"))?;
            n_bytes += copied;
            if kind.is_dir() {
                n_dirs += 1;
            } else {
                n_files += 1;
            }
            continue;
        }

        let target = dest.join(&rel);
        if kind.is_dir() {
            fs::create_dir_all(&target)
                .map_err(|e| format!("cannot create {}: {e}", target.display()))?;
            n_dirs += 1;
        } else if kind.is_file() {
            if skip_existing && target.exists() {
                continue;
            }
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
            }
            let out_f = File::create(&target)
                .map_err(|e| format!("cannot create {}: {e}", target.display()))?;
            let mut writer = BufWriter::with_capacity(IO_BUF.min(size.max(65536) as usize), out_f);
            let copy_res = io::copy(&mut entry, &mut writer)
                .and_then(|copied| writer.flush().map(|()| copied));
            drop(writer);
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

fn find_system_bsdtar() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let sys = PathBuf::from(r"C:\Windows\System32\tar.exe");
        if sys.exists() {
            return Some(sys);
        }
    }
    None
}

fn extract_rar_via_bsdtar(path: &Path, dest: &Path, quiet: bool, start: Instant) -> Result<(), String> {
    let tar_bin = find_system_bsdtar()
        .ok_or("RAR extraction requires system libarchive/tar.exe (Windows 11 23H2+)")?;
    fs::create_dir_all(dest).map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
    let out = Command::new(tar_bin)
        .arg("-xf")
        .arg(path)
        .arg("-C")
        .arg(dest)
        .output()
        .map_err(|e| format!("failed to launch system tar.exe for RAR: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "RAR extraction failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    if !quiet {
        println!(
            "Extracted RAR archive {} in {:.3} s (via system libarchive)",
            path.display(),
            start.elapsed().as_secs_f64()
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn extract_7z(
    path: &Path,
    dest: &Path,
    password: Option<&str>,
    skip_existing: bool,
    test_only: bool,
    quiet: bool,
    includes: &[String],
    excludes: &[String],
    start: Instant,
) -> Result<(), String> {
    let pw = match password {
        Some(p) => Password::from(p),
        None => Password::empty(),
    };
    let mut reader =
        ArchiveReader::open(path, pw).map_err(|e| format!("cannot open 7z archive: {e}"))?;
    let mut n_files = 0u64;
    let mut n_dirs = 0u64;
    let mut n_bytes = 0u64;

    if !test_only {
        fs::create_dir_all(dest).map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
    }

    reader
        .for_each_entries(|entry, data| {
            let name = entry.name().replace('\\', "/");
            let rel = safe_rel_path(Path::new(&name))
                .map_err(|why| sevenz_rust2::Error::Other(why.into()))?;
            if rel.as_os_str().is_empty() {
                return Ok(true);
            }
            if !crate::smart::matches_filters(&name, includes, excludes) {
                return Ok(true);
            }
            if entry.is_directory() {
                if !test_only {
                    fs::create_dir_all(dest.join(&rel))?;
                }
                n_dirs += 1;
                return Ok(true);
            }
            if test_only {
                let n = io::copy(data, &mut io::sink())?;
                n_bytes += n;
                n_files += 1;
                return Ok(true);
            }
            let target = dest.join(&rel);
            if skip_existing && target.exists() {
                return Ok(true);
            }
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out_f = File::create(&target)?;
            let copy_res = io::copy(data, &mut out_f);
            drop(out_f);
            let n = match copy_res {
                Ok(n) => n,
                Err(e) => {
                    let _ = fs::remove_file(&target);
                    return Err(e.into());
                }
            };
            n_bytes += n;
            n_files += 1;
            Ok(true)
        })
        .map_err(|e| format!("7z extraction error: {e}"))?;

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
                includes,
                excludes,
                start,
            );
        }
        ArchiveKind::Rar => {
            if test_only {
                let tar_bin = find_system_bsdtar()
                    .ok_or("RAR testing requires system libarchive/tar.exe")?;
                let out = Command::new(tar_bin)
                    .arg("-tf")
                    .arg(path)
                    .output()
                    .map_err(|e| format!("failed to run tar.exe: {e}"))?;
                if !out.status.success() {
                    return Err(format!("RAR test failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
                }
                if !quiet {
                    println!("Verified RAR archive {} (via system libarchive)", path.display());
                }
                return Ok(());
            }
            return extract_rar_via_bsdtar(path, out_dir, quiet, start);
        }
        _ => {}
    }

    let f = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let reader = BufReader::with_capacity(IO_BUF, f);

    match kind {
        ArchiveKind::Tar => extract_tar_stream(reader, out_dir, skip_existing, test_only, quiet, includes, excludes, start),
        ArchiveKind::TarGz => {
            extract_tar_stream(MultiGzDecoder::new(reader), out_dir, skip_existing, test_only, quiet, includes, excludes, start)
        }
        ArchiveKind::TarBz2 => {
            extract_tar_stream(MultiBzDecoder::new(reader), out_dir, skip_existing, test_only, quiet, includes, excludes, start)
        }
        ArchiveKind::TarXz => {
            let dec = XzReaderMt::new(reader, true, jobs.max(1) as u32)
                .map_err(|e| format!("invalid xz stream: {e}"))?;
            extract_tar_stream(dec, out_dir, skip_existing, test_only, quiet, includes, excludes, start)
        }
        ArchiveKind::TarZst => {
            let dec = zstd::stream::read::Decoder::new(reader)
                .map_err(|e| format!("invalid zstd stream: {e}"))?;
            extract_tar_stream(dec, out_dir, skip_existing, test_only, quiet, includes, excludes, start)
        }
        ArchiveKind::Gz => {
            let mut dec = MultiGzDecoder::new(reader);
            copy_single(&mut dec, path, dest, &[".gz"], skip_existing, test_only, quiet, start)
        }
        ArchiveKind::Bz2 => {
            let mut dec = MultiBzDecoder::new(reader);
            copy_single(&mut dec, path, dest, &[".bz2"], skip_existing, test_only, quiet, start)
        }
        ArchiveKind::Xz => {
            let mut dec = XzReaderMt::new(reader, true, jobs.max(1) as u32)
                .map_err(|e| format!("invalid xz stream: {e}"))?;
            copy_single(&mut dec, path, dest, &[".xz"], skip_existing, test_only, quiet, start)
        }
        ArchiveKind::Zst => {
            if jobs > 1
                && let Some(res) = try_decompress_zst_parallel(
                    path,
                    dest,
                    skip_existing,
                    test_only,
                    quiet,
                    jobs,
                    start,
                )
            {
                return res;
            }
            let mut dec = zstd::stream::read::Decoder::new(reader)
                .map_err(|e| format!("invalid zstd stream: {e}"))?;
            copy_single(&mut dec, path, dest, &[".zst", ".zstd"], skip_existing, test_only, quiet, start)
        }
        ArchiveKind::Zip | ArchiveKind::SevenZ | ArchiveKind::Rar => {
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
    let copied = if test_only {
        io::copy(reader, &mut io::sink()).map_err(|e| format!("decompress error: {e}"))?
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
        let out_f = File::create(&out_path)
            .map_err(|e| format!("cannot create {}: {e}", out_path.display()))?;
        let mut writer = BufWriter::with_capacity(IO_BUF, out_f);
        let copy_res = io::copy(reader, &mut writer).and_then(|n| writer.flush().map(|()| n));
        drop(writer);
        match copy_res {
            Ok(n) => n,
            Err(e) => {
                let _ = fs::remove_file(&out_path);
                return Err(format!("decompress error: {e}"));
            }
        }
    };
    if !quiet {
        let dt = start.elapsed().as_secs_f64();
        let rate = if dt > 0.0 { copied as f64 / dt } else { 0.0 };
        let verb = if test_only { "Verified" } else { "Extracted" };
        println!("{verb} 1 file ({}) in {:.3} s  [{}/s]", human(copied), dt, human(rate as u64));
    }
    Ok(())
}

pub fn list_other(path: &Path, kind: ArchiveKind, password: Option<&str>, jobs: usize) -> Result<(), String> {
    match kind {
        ArchiveKind::SevenZ => {
            let pw = match password {
                Some(p) => Password::from(p),
                None => Password::empty(),
            };
            let reader =
                ArchiveReader::open(path, pw).map_err(|e| format!("cannot open 7z archive: {e}"))?;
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
            let tar_bin = find_system_bsdtar()
                .ok_or("RAR listing requires system libarchive/tar.exe")?;
            let out = Command::new(tar_bin)
                .arg("-tf")
                .arg(path)
                .output()
                .map_err(|e| format!("failed to run tar.exe: {e}"))?;
            if !out.status.success() {
                return Err(format!("RAR list failed: {}", String::from_utf8_lossy(&out.stderr).trim()));
            }
            print!("{}", String::from_utf8_lossy(&out.stdout));
            return Ok(());
        }
        _ => {}
    }

    let f = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let reader = BufReader::with_capacity(IO_BUF, f);
    match kind {
        ArchiveKind::Tar => list_tar_stream(reader),
        ArchiveKind::TarGz => list_tar_stream(MultiGzDecoder::new(reader)),
        ArchiveKind::TarBz2 => list_tar_stream(MultiBzDecoder::new(reader)),
        ArchiveKind::TarXz => {
            let dec = XzReaderMt::new(reader, true, jobs.max(1) as u32)
                .map_err(|e| format!("invalid xz stream: {e}"))?;
            list_tar_stream(dec)
        }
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
        ArchiveKind::Zip | ArchiveKind::SevenZ | ArchiveKind::Rar => {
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
        return Err("creating .rar archives is proprietary; use .zip, .tar.zst, or .7z".into());
    }

    if kind == ArchiveKind::SevenZ {
        let mut writer = sevenz_rust2::ArchiveWriter::create(output)
            .map_err(|e| format!("cannot create 7z archive: {e}"))?;
        let preset = level.clamp(0, 9) as u32;
        let lzma2 = sevenz_rust2::encoder_options::Lzma2Options::from_level_mt(
            preset,
            jobs.max(1) as u32,
            2 << 20,
        );
        if let Some(pw) = password {
            writer.set_content_methods(vec![
                sevenz_rust2::encoder_options::AesEncoderOptions::new(Password::from(pw)).into(),
                lzma2.into(),
            ]);
        } else {
            writer.set_content_methods(vec![lzma2.into()]);
        }
        let mut in_bytes = 0u64;
        for input in inputs {
            let base = input
                .file_name()
                .ok_or_else(|| format!("invalid input path: {}", input.display()))?;
            let meta = fs::metadata(input)
                .map_err(|e| format!("cannot read {}: {e}", input.display()))?;
            if meta.is_dir() {
                in_bytes += dir_size(input);
            } else {
                in_bytes += meta.len();
            }
            add_7z_recursive(&mut writer, input, Path::new(base))?;
        }
        writer.finish().map_err(|e| format!("7z finish error: {e}"))?;
        if !quiet {
            let out_sz = fs::metadata(output).map(|m| m.len()).unwrap_or(0);
            let dt = start.elapsed().as_secs_f64();
            let ratio = if in_bytes > 0 { 100.0 * (1.0 - (out_sz as f64 / in_bytes as f64)) } else { 0.0 };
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
        return Ok(());
    }

    if password.is_some() {
        return Err("-p/--password is supported for .zip and .7z archives".into());
    }

    let out_f = File::create(output)
        .map_err(|e| format!("cannot create {}: {e}", output.display()))?;
    let buffered = BufWriter::with_capacity(IO_BUF, out_f);

    let in_bytes = match kind {
        ArchiveKind::Tar => write_tar_to(buffered, inputs)?,
        ArchiveKind::TarGz => {
            let enc = GzEncoder::new(buffered, Compression::new(level.clamp(0, 9) as u32));
            write_tar_to(enc, inputs)?
        }
        ArchiveKind::TarBz2 => {
            let enc = BzEncoder::new(buffered, bzip2::Compression::new(level.clamp(1, 9) as u32));
            write_tar_to(enc, inputs)?
        }
        ArchiveKind::TarXz => {
            let mut opts = XzOptions::with_preset(level.clamp(0, 9) as u32);
            opts.set_block_size(NonZeroU64::new(16 << 20));
            let mut enc = XzWriterMt::new(buffered, opts, jobs.max(1) as u32)
                .map_err(|e| format!("xz encoder error: {e}"))?;
            let mut builder = tar::Builder::new(&mut enc);
            let n = append_inputs_to_tar(&mut builder, inputs)?;
            builder.finish().map_err(|e| format!("tar finish error: {e}"))?;
            drop(builder);
            let mut w = enc.finish().map_err(|e| format!("xz finish error: {e}"))?;
            w.flush().map_err(|e| format!("flush error: {e}"))?;
            n
        }
        ArchiveKind::TarZst => {
            let zlevel = level.clamp(1, 22);
            let mut enc = zstd::stream::write::Encoder::new(buffered, zlevel)
                .map_err(|e| format!("zstd encoder error: {e}"))?;
            let _ = enc.multithread(jobs.max(1) as u32);
            let mut zbuf = BufWriter::with_capacity(IO_BUF, &mut enc);
            let mut builder = tar::Builder::new(&mut zbuf);
            let n = append_inputs_to_tar(&mut builder, inputs)?;
            builder.finish().map_err(|e| format!("tar finish error: {e}"))?;
            drop(builder);
            zbuf.flush().map_err(|e| format!("flush error: {e}"))?;
            drop(zbuf);
            let mut w = enc.finish().map_err(|e| format!("zstd finish error: {e}"))?;
            w.flush().map_err(|e| format!("flush error: {e}"))?;
            n
        }
        ArchiveKind::Gz => {
            let f = open_single_input(inputs, ".gz", ".tar.gz")?;
            let sz = f.metadata().map(|m| m.len()).unwrap_or(0);
            if sz >= (2 << 20) && jobs > 1 {
                // Parallel block-based multi-member gzip (`pigz`-style) via libdeflate.
                // Valid RFC 1952 gzip readable by every gzip tool on Earth.
                let map = unsafe { Mmap::map(&f) }
                    .map_err(|e| format!("mmap error: {e}"))?;
                let lvl = libdeflater::CompressionLvl::new(level.clamp(1, 12))
                    .unwrap_or_default();
                let block_size: usize = 1 << 20;
                let chunks: Vec<&[u8]> = map.chunks(block_size).collect();
                let pool = rayon::ThreadPoolBuilder::new()
                    .num_threads(jobs)
                    .build()
                    .map_err(|e| format!("thread pool error: {e}"))?;
                let members: Result<Vec<Vec<u8>>, String> = pool.install(|| {
                    chunks
                        .par_iter()
                        .map_init(
                            || libdeflater::Compressor::new(lvl),
                            |comp, chunk| {
                                let mut out = vec![0u8; comp.gzip_compress_bound(chunk.len())];
                                let n = comp
                                    .gzip_compress(chunk, &mut out)
                                    .map_err(|e| format!("gzip compress error: {e}"))?;
                                out.truncate(n);
                                Ok(out)
                            },
                        )
                        .collect()
                });
                let mut w = buffered;
                for m in members? {
                    w.write_all(&m).map_err(|e| format!("write error: {e}"))?;
                }
                w.flush().map_err(|e| format!("flush error: {e}"))?;
                sz
            } else {
                let mut f = f;
                let mut enc = GzEncoder::new(buffered, Compression::new(level.clamp(0, 9) as u32));
                let n = io::copy(&mut f, &mut enc).map_err(|e| format!("compress error: {e}"))?;
                let mut w = enc.finish().map_err(|e| format!("gzip finish error: {e}"))?;
                w.flush().map_err(|e| format!("flush error: {e}"))?;
                n
            }
        }
        ArchiveKind::Bz2 => {
            let mut f = open_single_input(inputs, ".bz2", ".tar.bz2")?;
            let mut enc = BzEncoder::new(buffered, bzip2::Compression::new(level.clamp(1, 9) as u32));
            let n = io::copy(&mut f, &mut enc).map_err(|e| format!("compress error: {e}"))?;
            let mut w = enc.finish().map_err(|e| format!("bzip2 finish error: {e}"))?;
            w.flush().map_err(|e| format!("flush error: {e}"))?;
            n
        }
        ArchiveKind::Xz => {
            let mut f = open_single_input(inputs, ".xz", ".tar.xz")?;
            let mut opts = XzOptions::with_preset(level.clamp(0, 9) as u32);
            opts.set_block_size(NonZeroU64::new(16 << 20));
            let mut enc = XzWriterMt::new(buffered, opts, jobs.max(1) as u32)
                .map_err(|e| format!("xz encoder error: {e}"))?;
            let n = io::copy(&mut f, &mut enc).map_err(|e| format!("compress error: {e}"))?;
            let mut w = enc.finish().map_err(|e| format!("xz finish error: {e}"))?;
            w.flush().map_err(|e| format!("flush error: {e}"))?;
            n
        }
        ArchiveKind::Zst => {
            let f = open_single_input(inputs, ".zst", ".tar.zst")?;
            let sz = f.metadata().map(|m| m.len()).unwrap_or(0);
            let zlevel = level.clamp(1, 22);
            if sz >= (2 << 20) && jobs > 1 {
                // Parallel concatenated Zstandard frames (100% valid RFC 8878,
                // readable by Meta `zstd -d`, `7-Zip`, `bsdtar`, and `rustzip`).
                // Eliminates single-producer zstdmt job-queue overhead.
                let map = unsafe { Mmap::map(&f) }
                    .map_err(|e| format!("mmap error: {e}"))?;
                let block_size: usize = 4 << 20;
                let chunks: Vec<&[u8]> = map.chunks(block_size).collect();
                let pool = rayon::ThreadPoolBuilder::new()
                    .num_threads(jobs)
                    .build()
                    .map_err(|e| format!("thread pool error: {e}"))?;
                let frames: Result<Vec<Vec<u8>>, String> = pool.install(|| {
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
                });
                let mut w = buffered;
                for fr in frames? {
                    w.write_all(&fr).map_err(|e| format!("write error: {e}"))?;
                }
                w.flush().map_err(|e| format!("flush error: {e}"))?;
                sz
            } else {
                let mut enc = zstd::stream::write::Encoder::new(buffered, zlevel)
                    .map_err(|e| format!("zstd encoder error: {e}"))?;
                let _ = enc.multithread(jobs.max(1) as u32);
                let mut f = f;
                io::copy(&mut f, &mut enc).map_err(|e| format!("compress error: {e}"))?;
                let mut w = enc.finish().map_err(|e| format!("zstd finish error: {e}"))?;
                w.flush().map_err(|e| format!("flush error: {e}"))?;
                sz
            }
        }
        ArchiveKind::Zip | ArchiveKind::SevenZ | ArchiveKind::Rar => {
            return Err("internal error: handled separately".into());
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
        return Err(format!("{ext} supports a single input file (use {tar_ext} for directories)"));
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

fn append_inputs_to_tar<W: Write>(builder: &mut tar::Builder<W>, inputs: &[PathBuf]) -> Result<u64, String> {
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

fn add_7z_recursive(
    writer: &mut sevenz_rust2::ArchiveWriter<File>,
    src: &Path,
    rel: &Path,
) -> Result<(), String> {
    let meta = fs::symlink_metadata(src).map_err(|e| format!("cannot read {}: {e}", src.display()))?;
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    let name = rel.to_string_lossy().replace('\\', "/");
    if meta.is_dir() {
        let entry = sevenz_rust2::ArchiveEntry::new_directory(&name);
        writer
            .push_archive_entry(entry, None::<File>)
            .map_err(|e| format!("7z dir error {}: {e}", src.display()))?;
        let mut children: Vec<PathBuf> = fs::read_dir(src)
            .map_err(|e| format!("cannot read dir {}: {e}", src.display()))?
            .filter_map(|e| e.ok().map(|d| d.path()))
            .collect();
        children.sort();
        for child in children {
            if let Some(fname) = child.file_name() {
                add_7z_recursive(writer, &child, &rel.join(fname))?;
            }
        }
    } else if meta.is_file() {
        let entry = sevenz_rust2::ArchiveEntry::from_path(src, name);
        let f = File::open(src).map_err(|e| format!("cannot open {}: {e}", src.display()))?;
        writer
            .push_archive_entry(entry, Some(f))
            .map_err(|e| format!("7z file error {}: {e}", src.display()))?;
    }
    Ok(())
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

struct ZstFrame {
    in_start: usize,
    in_end: usize,
    out_offset: usize,
    out_len: usize,
}

#[derive(Clone, Copy)]
struct SendMutPtr(*mut u8);
unsafe impl Send for SendMutPtr {}
unsafe impl Sync for SendMutPtr {}

impl SendMutPtr {
    #[inline]
    fn as_ptr(&self) -> *mut u8 {
        self.0
    }
}

/// Attempts parallel multi-frame `.zst` decompression when the archive contains
/// at least 2 concatenated Zstandard frames with known content sizes (such as
/// files written by `rustzip` or `pzstd`/`t2sz`). Returns `None` to fall back to
/// the sequential streaming decoder for single-frame or unknown-size streams.
fn try_decompress_zst_parallel(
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
    if meta.len() < 16 {
        return None;
    }
    let map = unsafe { Mmap::map(&file) }.ok()?;

    // Scan frame boundaries and content sizes in O(num_frames).
    let mut frames: Vec<ZstFrame> = Vec::new();
    let mut off = 0usize;
    let mut total_out: u64 = 0;
    const MAX_MMAP_OUT: u64 = 2 << 30; // 2 GiB cap for parallel mmap output

    while off < map.len() {
        let comp_sz = zstd::zstd_safe::find_frame_compressed_size(&map[off..]).ok()?;
        if comp_sz == 0 || off + comp_sz > map.len() {
            return None;
        }
        let content_sz = zstd::zstd_safe::get_frame_content_size(&map[off..off + comp_sz]).ok()??;
        let out_off = usize::try_from(total_out).ok()?;
        let out_len = usize::try_from(content_sz).ok()?;
        total_out = total_out.checked_add(content_sz)?;
        if total_out > MAX_MMAP_OUT {
            return None;
        }
        frames.push(ZstFrame {
            in_start: off,
            in_end: off + comp_sz,
            out_offset: out_off,
            out_len,
        });
        off += comp_sz;
    }

    if frames.len() < 2 {
        return None;
    }

    let pool = match rayon::ThreadPoolBuilder::new().num_threads(jobs).build() {
        Ok(p) => p,
        Err(e) => return Some(Err(format!("cannot start thread pool: {e}"))),
    };

    if test_only {
        let res: Result<(), String> = pool.install(|| {
            frames.par_iter().try_for_each_init(
                || (zstd::zstd_safe::DCtx::create(), Vec::<u8>::new()),
                |(dctx, buf), fr| {
                    buf.resize(fr.out_len, 0);
                    let got = dctx
                        .decompress(&mut buf[..fr.out_len], &map[fr.in_start..fr.in_end])
                        .map_err(|code| format!("zstd decompress error (code {code})"))?;
                    if got != fr.out_len {
                        return Err(format!("zstd frame size mismatch ({got} != {})", fr.out_len));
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
        let out_f = match OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&out_path)
        {
            Ok(f) => f,
            Err(e) => return Some(Err(format!("cannot create {}: {e}", out_path.display()))),
        };
        if let Err(e) = out_f.set_len(total_out) {
            drop(out_f);
            let _ = fs::remove_file(&out_path);
            return Some(Err(format!("cannot size {}: {e}", out_path.display())));
        }
        if total_out > 0 {
            let mut out_map = match unsafe { MmapMut::map_mut(&out_f) } {
                Ok(m) => m,
                Err(e) => {
                    drop(out_f);
                    let _ = fs::remove_file(&out_path);
                    return Some(Err(format!("cannot map {}: {e}", out_path.display())));
                }
            };
            let base = SendMutPtr(out_map.as_mut_ptr());
            let res: Result<(), String> = pool.install(|| {
                frames.par_iter().try_for_each_init(
                    zstd::zstd_safe::DCtx::create,
                    |dctx, fr| {
                        // SAFETY: each frame writes to a strictly disjoint [out_offset..out_offset+out_len]
                        // range within `out_map` (verified during the sequential header scan above).
                        let dst = unsafe {
                            core::slice::from_raw_parts_mut(base.as_ptr().add(fr.out_offset), fr.out_len)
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
                        Ok(())
                    },
                )
            });
            drop(out_map);
            drop(out_f);
            if let Err(e) = res {
                let _ = fs::remove_file(&out_path);
                return Some(Err(e));
            }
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
    Some(Ok(()))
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
            assert!(res.is_err(), "expected malicious TAR entry {bad:?} to be rejected");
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
        let parallel_res = try_decompress_zst_parallel(
            &zst_path,
            Some(&out),
            false,
            false,
            true,
            4,
            Instant::now(),
        );
        assert!(parallel_res.is_some(), "expected multi-frame parallel path to trigger");
        parallel_res.unwrap().unwrap();
        assert_eq!(fs::read(&out).unwrap(), data);

        let _ = fs::remove_dir_all(&root);
    }
}
