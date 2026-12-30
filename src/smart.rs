//! Intelligent heuristics for archive extraction and compression.
//!
//! Classifies files by extension, magic bytes, and a tiny fast compression
//! probe so incompressible data is stored at memory speed instead of burning
//! CPU, and tunes worker counts to match the shape of the archive.

use std::ffi::c_void;
use std::path::Path;

use libdeflate_sys::{
    libdeflate_alloc_compressor, libdeflate_compressor, libdeflate_deflate_compress,
    libdeflate_deflate_compress_bound, libdeflate_free_compressor,
};

/// Files at or above this size get a fast sample probe if their format is unknown.
const PROBE_THRESHOLD: usize = 64 << 10;
/// Size of the sample slice tested by the compressibility probe.
const PROBE_SAMPLE: usize = 8 << 10;

/// Detects a known non-ZIP archive format from leading magic bytes for clearer errors.
pub fn detect_archive_format(data: &[u8]) -> Option<&'static str> {
    if data.len() >= 6 && &data[..6] == b"7z\xBC\xAF\x27\x1C" {
        return Some("7-Zip (.7z)");
    }
    if data.len() >= 6 && &data[..6] == b"Rar!\x1A\x07" {
        return Some("RAR (.rar)");
    }
    if data.len() >= 4 && &data[..4] == b"\x28\xB5\x2F\xFD" {
        return Some("Zstandard (.zst)");
    }
    if data.len() >= 2 && &data[..2] == b"\x1F\x8B" {
        return Some("gzip (.gz)");
    }
    if data.len() >= 6 && &data[..6] == b"\xFD7zXZ\x00" {
        return Some("XZ (.xz)");
    }
    if data.len() >= 3 && &data[..3] == b"BZh" {
        return Some("bzip2 (.bz2)");
    }
    if data.len() >= 262 && &data[257..262] == b"ustar" {
        return Some("TAR (.tar)");
    }
    None
}

/// Returns true if the file extension is almost always already compressed.
pub fn is_incompressible_ext(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        // Archives & compressed streams
        "zip" | "gz" | "tgz" | "bz2" | "tbz2" | "xz" | "txz" | "zst" | "lz4" | "br"
            | "7z" | "rar" | "cab" | "jar" | "war" | "whl" | "nupkg" | "apk" | "ipa"
            | "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "epub"
            // Images
            | "jpg" | "jpeg" | "png" | "webp" | "avif" | "heic" | "heif" | "gif" | "jxl"
            // Video
            | "mp4" | "m4v" | "mkv" | "mov" | "avi" | "webm" | "wmv" | "flv"
            // Audio
            | "mp3" | "aac" | "m4a" | "ogg" | "oga" | "opus" | "flac" | "wma"
            // Fonts
            | "woff" | "woff2"
            // Game / media containers
            | "pak" | "vpk" | "unity3d"
    )
}

/// Returns true if the file's magic bytes match a pre-compressed format.
pub fn is_incompressible_magic(data: &[u8]) -> bool {
    if data.len() < 4 {
        return false;
    }
    // PNG
    if data.len() >= 8 && &data[..8] == b"\x89PNG\r\n\x1A\n" {
        return true;
    }
    // JPEG
    if data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF {
        return true;
    }
    // GIF
    if data.len() >= 6 && (&data[..6] == b"GIF87a" || &data[..6] == b"GIF89a") {
        return true;
    }
    // WebP (RIFF....WEBP)
    if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return true;
    }
    // ZIP / JAR / DOCX / etc.
    if &data[..4] == b"PK\x03\x04" || &data[..4] == b"PK\x05\x06" {
        return true;
    }
    // gzip / zstd / xz / bzip2 / 7z / rar
    if &data[..2] == b"\x1F\x8B"
        || &data[..4] == b"\x28\xB5\x2F\xFD"
        || (data.len() >= 6 && &data[..6] == b"\xFD7zXZ\x00")
        || &data[..3] == b"BZh"
        || (data.len() >= 6 && &data[..6] == b"7z\xBC\xAF\x27\x1C")
        || (data.len() >= 6 && &data[..6] == b"Rar!\x1A\x07")
    {
        return true;
    }
    // FLAC / Ogg / Matroska(WebM/MKV)
    if &data[..4] == b"fLaC" || &data[..4] == b"OggS" || &data[..4] == b"\x1A\x45\xDF\xA3" {
        return true;
    }
    // MP4 / MOV / HEIC / AVIF (ISO BMFF `ftyp`)
    if data.len() >= 12 && &data[4..8] == b"ftyp" {
        return true;
    }
    // WOFF2
    if &data[..4] == b"wOF2" {
        return true;
    }
    false
}

/// Fast owned wrapper around `libdeflate_compressor` for raw DEFLATE compression.
pub struct RawCompressor {
    p: std::ptr::NonNull<libdeflate_compressor>,
    level: i32,
}

unsafe impl Send for RawCompressor {}
unsafe impl Sync for RawCompressor {}

impl RawCompressor {
    pub fn new(level: i32) -> Self {
        let clamped = level.clamp(1, 12);
        let ptr = unsafe { libdeflate_alloc_compressor(clamped) };
        let p = std::ptr::NonNull::new(ptr).expect("libdeflate_alloc_compressor returned NULL");
        RawCompressor { p, level: clamped }
    }

    pub fn level(&self) -> i32 {
        self.level
    }

    #[inline]
    pub fn compress_bound(&self, in_len: usize) -> usize {
        unsafe { libdeflate_deflate_compress_bound(self.p.as_ptr(), in_len) }
    }

    /// Compresses `input` into `out_ptr[..out_cap]` (which may be uninitialized).
    /// Returns `0` if compressed output would exceed `out_cap`.
    #[inline]
    pub unsafe fn compress_raw(&mut self, input: &[u8], out_ptr: *mut u8, out_cap: usize) -> usize {
        unsafe {
            libdeflate_deflate_compress(
                self.p.as_ptr(),
                input.as_ptr() as *const c_void,
                input.len(),
                out_ptr as *mut c_void,
                out_cap,
            )
        }
    }
}

impl Drop for RawCompressor {
    fn drop(&mut self) {
        unsafe { libdeflate_free_compressor(self.p.as_ptr()) };
    }
}

/// Runs a fast level-1 compression probe on `sample`. Returns `true` if
/// compression barely shrinks the sample (< 2% saving).
#[inline]
pub fn probe_incompressible(
    sample: &[u8],
    probe_comp: &mut RawCompressor,
    probe_buf: &mut Vec<u8>,
) -> bool {
    if sample.is_empty() {
        return true;
    }
    let bound = probe_comp.compress_bound(sample.len());
    probe_buf.clear();
    probe_buf.reserve(bound);
    let compressed = unsafe { probe_comp.compress_raw(sample, probe_buf.as_mut_ptr(), bound) };
    compressed == 0 || compressed * 100 >= sample.len() * 98
}

/// Smart decision: should this file be stored uncompressed instead of deflated?
///
/// Uses extension check, magic-byte check, and for larger unknown files a quick
/// 8 KiB probe with the level-1 compressor.
pub fn should_store(path: &Path, data: &[u8], probe_comp: &mut RawCompressor, probe_buf: &mut Vec<u8>) -> bool {
    if data.is_empty() {
        return true;
    }
    if is_incompressible_ext(path) || is_incompressible_magic(data) {
        return true;
    }
    if data.len() >= PROBE_THRESHOLD {
        let off = if data.len() > PROBE_SAMPLE * 4 {
            data.len() / 2
        } else {
            0
        };
        let end = (off + PROBE_SAMPLE).min(data.len());
        return probe_incompressible(&data[off..end], probe_comp, probe_buf);
    }
    false
}

/// Computes a smart extraction memory budget (in MiB) based on available RAM.
pub fn dynamic_extract_budget_mb() -> usize {
    #[cfg(windows)]
    {
        let avail = crate::win_io::available_ram_bytes();
        if avail > 0 {
            // Use up to 25% of available physical RAM, clamped to [1 GiB, 8 GiB].
            let mb = (avail / (1024 * 1024) / 4) as usize;
            return mb.clamp(1024, 8192);
        }
    }
    1024
}

/// Computes a smart compression batch budget (in bytes) based on available RAM.
pub fn dynamic_compress_batch_bytes() -> u64 {
    #[cfg(windows)]
    {
        let avail = crate::win_io::available_ram_bytes();
        if avail > 0 {
            // Use up to 25% of available physical RAM, clamped to [256 MiB, 4 GiB].
            return (avail / 4).clamp(256 << 20, 4 << 30);
        }
    }
    256 << 20
}

/// Simple, fast glob matcher supporting `*` (any chars) and `?` (one char).
/// Case-insensitive on Windows so `--include "*.TXT"` matches `file.txt`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let pb: Vec<char> = pattern.chars().collect();
    let tb: Vec<char> = text.chars().collect();
    let eq = |a: char, b: char| {
        #[cfg(windows)]
        {
            a.eq_ignore_ascii_case(&b)
        }
        #[cfg(not(windows))]
        {
            a == b
        }
    };
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_p: Option<usize> = None;
    let mut star_t = 0usize;
    while ti < tb.len() {
        if pi < pb.len() && (pb[pi] == '?' || eq(pb[pi], tb[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < pb.len() && pb[pi] == '*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < pb.len() && pb[pi] == '*' {
        pi += 1;
    }
    pi == pb.len()
}

/// Checks whether an archive entry path passes `--include` / `--exclude` globs.
pub fn matches_filters(name: &str, includes: &[String], excludes: &[String]) -> bool {
    let base = name.rsplit('/').next().unwrap_or(name);
    if !includes.is_empty()
        && !includes
            .iter()
            .any(|g| glob_match(g, name) || glob_match(g, base))
    {
        return false;
    }
    if excludes
        .iter()
        .any(|g| glob_match(g, name) || glob_match(g, base))
    {
        return false;
    }
    true
}

/// Chooses a smart default worker count for extraction based on archive shape.
pub fn recommended_extract_jobs(file_count: usize, total_bytes: u64, large_count: usize, max_cores: usize) -> usize {
    if file_count <= 1 || max_cores <= 1 {
        return 1;
    }
    // Mostly large files: scale up to number of large files (capped at cores).
    if large_count >= 2 && total_bytes / (file_count.max(1) as u64) >= (1 << 20) {
        return large_count.clamp(1, max_cores);
    }
    // Many tiny files on Windows: moderate-high concurrency balances NTFS/AV throughput.
    #[cfg(windows)]
    if file_count >= 500 && total_bytes < (128 << 20) {
        return max_cores.min(8);
    }
    max_cores
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_incompressible_magic() {
        assert!(is_incompressible_magic(b"\x89PNG\r\n\x1A\nxxxx"));
        assert!(is_incompressible_magic(b"\xFF\xD8\xFF\xE0xxxx"));
        assert!(is_incompressible_magic(b"PK\x03\x04xxxx"));
        assert!(is_incompressible_magic(b"\x28\xB5\x2F\xFDxxxx"));
        assert!(!is_incompressible_magic(b"fn main() { println!(\"hi\"); }"));
    }

    #[test]
    fn detects_archive_formats() {
        assert_eq!(detect_archive_format(b"7z\xBC\xAF\x27\x1C\x00"), Some("7-Zip (.7z)"));
        assert_eq!(detect_archive_format(b"\x1F\x8B\x08\x00"), Some("gzip (.gz)"));
        assert_eq!(detect_archive_format(b"plain text"), None);
    }
}
