<p align="center">
  <img src="assets/banner.png" alt="rustzip — universal, smart, ultra-fast parallel archiver & extractor" width="100%">
</p>

<p align="center">
  <a href="https://github.com/shadyMUI/rustzip/actions/workflows/ci.yml"><img src="https://github.com/shadyMUI/rustzip/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/shadyMUI/rustzip/actions/workflows/release.yml"><img src="https://github.com/shadyMUI/rustzip/actions/workflows/release.yml/badge.svg" alt="Release"></a>
  <a href="#license"><img src="https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg" alt="License: MIT OR Apache-2.0"></a>
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey.svg" alt="Platforms">
  <img src="https://img.shields.io/badge/Rust-2024%20edition-orange.svg" alt="Rust 2024 edition">
</p>

**Universal, smart, ultra-fast parallel archiver and extractor written in Rust.**

`rustzip` combines `libdeflate`, `mmap`, Rayon, multi-threaded Zstandard, pure-Rust `7z`/`xz`/`bzip2`, and direct Windows Win32 I/O (`\\?\` paths, preallocation, 4 MiB chunked writes, single-pass fused CRC32, and direct `MapViewOfFile` extraction) to deliver peak throughput across both compression and extraction.

## Why rustzip is fast

- **Smart per-file engine**: classifies every file by extension, magic bytes, and an 8 KiB level-1 compression probe. Incompressible data is streamed directly in `STORE` mode (4 MiB RAM, single-pass CRC32) instead of wasting CPU; compressible data is compressed in parallel with `libdeflate` across all cores.
- **Zero-copy where it matters**: memory-mapped input (`memmap2`), memory-mapped decompression output on Windows (`MapViewOfFile`), single-pass fused CRC32 + write, and 4 MiB chunks to stay out of Windows' MM/NTFS slow paths.
- **Parallel by default**: multi-file ZIP compression and extraction, parallel `libdeflate` multi-member `.gz`, 4 MiB parallel Zstandard frames, and parallel multi-frame `.zst` decoding.
- **Smart resource tuning**: worker counts and RAM budgets auto-adapt to the archive shape and available physical memory; huge single entries fall back to streaming so they never run out of memory.

## Features

- **Universal format support**

| Format | Extract | Create | List | Test | Encryption |
|---|:---:|:---:|:---:|:---:|:---:|
| `.zip` (Store / Deflate / Zip64) | Yes | Yes | Yes | Yes | WinZip AES-256 (R/W), ZipCrypto (R) |
| `.7z` (LZMA2 MT / LZMA / Deflate / BZip2 / PPMd / Zstd) | Yes | Yes | Yes | Yes | AES-256 (R/W) |
| `.tar.zst` / `.tzst`, `.zst` (multi-threaded Zstd, parallel multi-frame decode) | Yes | Yes | Yes | Yes | — |
| `.tar.xz` / `.txz`, `.xz` (multi-threaded LZMA2) | Yes | Yes | Yes | Yes | — |
| `.tar.bz2` / `.tbz2`, `.bz2` | Yes | Yes | Yes | Yes | — |
| `.tar.gz` / `.tgz`, `.gz` (parallel `libdeflate` multi-member) | Yes | Yes | Yes | Yes | — |
| `.tar` | Yes | Yes | Yes | Yes | — |
| `.rar` (via system `libarchive`/`tar.exe` when available) | Yes | — | Yes | Yes | — |

- **Smart compression engine**: classifies files by extension, magic bytes, and an 8 KiB level-1 probe; streams incompressible files directly in `STORE` mode (4 MiB RAM, single-pass CRC32) and automatically falls back to `STORE` if compression does not shrink a file.
- **High-throughput Windows I/O**: extended `\\?\` paths (no `MAX_PATH` limit), file preallocation, 4 MiB chunked `WriteFile`, single-pass fused SIMD CRC32 + write, and direct `MapViewOfFile` decompression for huge entries. Clean portable fallbacks on Linux and macOS.
- **Streaming fallback & dynamic RAM budget**: auto-scales memory budgets to 25% of available RAM and transparently streams huge single entries (both compression and decompression) without running out of memory.
- **Extraction security hardening**: blocks Zip-Slip path traversal (`..`, `/...`, `C:\...`, `\\?\...`, drive/ADS `:`, illegal characters, Windows reserved device names) and escaping symlinks/hardlinks across `.zip`, `.tar`, and `.7z`, and deletes partial/corrupted files on error.
- **Native Windows GUI & Explorer integration**: lightweight ~250 KB Win32 GUI (`rustzip-gui.exe`) with drag & drop + per-user right-click context menu (`--install-menu`, no admin required).

---

## Benchmarks (Official Silesia Corpus)

Measured on **AMD Ryzen 7 9700X (8C/16T, Zen 5)**, **Windows 11**, NVMe SSD, best of 3 runs from the same directory, with **100% SHA-256 verification** against reference outputs.

**Corpus**: Official [Silesia Corpus](https://sun.aei.polsl.pl/~sdeor/index.php?page=silesia) — 12 real-world files (`dickens`, `mozilla`, `mr`, `nci`, `ooffice`, `osdb`, `reymont`, `samba`, `sao`, `webster`, `x-ray`, `xml`), **211,938,580 bytes (202.1 MiB)**.

**Rivals**: `GoogleChrome/ripunzip 2.0.4`, `meta/zstd 1.6.0`, `7-Zip 26.03`, `bsdtar` (Windows inbox `tar.exe`).

### Speedup at a glance

<p align="center">
  <img src="assets/benchmark-speedup.png" alt="Speedup of rustzip vs the fastest rival across Silesia Corpus and 5 GB stress tests" width="100%">
</p>

### Compression throughput

<p align="center">
  <img src="assets/benchmark-compress.png" alt="Compression throughput comparison: rustzip vs 7-Zip and zstd 1.6.0" width="100%">
</p>

### Extraction time

<p align="center">
  <img src="assets/benchmark-extract.png" alt="Extraction time comparison: rustzip vs ripunzip, bsdtar and 7-Zip" width="100%">
</p>

### Terminal view

<p align="center">
  <img src="assets/terminal-benchmark.png" alt="rustzip bench live output and Silesia Corpus comparison" width="100%">
</p>

*(Top: live `rustzip bench` run on the test machine. Bottom: official Silesia Corpus comparison against the fastest rivals.)*

### Full results table

| Benchmark | `rustzip` | `ripunzip 2.0.4` | `zstd 1.6.0` | `7-Zip 26.03` | `bsdtar` | Notes |
|---|---:|---:|---:|---:|---:|---|
| **`silesia.zip` extract** (official) | **0.080 s** (2,511 MB/s) | 0.130 s | — | 0.607 s | 0.267 s | **1.63x** `ripunzip`, **3.34x** `bsdtar`, **7.59x** `7-Zip` |
| **`silesia.zip` compress** (12 files) | **0.296 s** (682 MB/s) | — | — | 3.196 s | — | **10.8x** faster than `7-Zip` (32.23% vs 30.97%) |
| **`silesia.tar -> .zst` compress** | **0.117 s** (1,729 MB/s) | — | 0.143 s | — | — | **1.22x** faster than `zstd -T0 -3` (31.34% vs 31.24%) |
| **`silesia.tar -> .gz` compress** | **0.171 s** (1,181 MB/s) | — | — | — | — | Parallel `libdeflate` multi-member (31.93%) |
| **`silesia.tar -> .gz` extract** | **0.254 s** (796 MB/s) | — | — | 0.605 s | — | **2.38x** faster than `7-Zip` |
| **Single 512 MB `.zip` extract** (Silesia data) | **0.535 s** (957 MB/s) | 1.005 s | — | 1.541 s | 0.649 s | Direct `MapViewOfFile` — **1.21x** `bsdtar`, **1.88x** `ripunzip` |
| **5,000 small files `.zip` extract** | **0.451 s** | 1.007 s | — | 2.419 s | 1.106 s | **2.23x** `ripunzip`, **2.45x** `bsdtar`, **5.36x** `7-Zip` |
| **5 GB incompressible `.zip` create** | **5.702 s** (836 MB/s) | — | — | 75.645 s | — | **13.3x** `7-Zip` (smart 8 KiB probe -> streaming `STORE`) |
| **5 GB compressible `.zip` create** | **1.603 s** (3,118 MB/s) | — | — | 11.415 s | — | **7.1x** `7-Zip` |
| **`silesia -> .7z` compress** | 21.858 s (9.2 MB/s) | — | — | **17.185 s** | — | Native C/ASM `7-Zip` remains ~27% faster on LZMA2 |
| **`silesia -> .7z` extract** | 1.016 s (199 MB/s) | — | — | **0.680 s** | — | Native C/ASM `7-Zip` remains faster on `.7z` |

*(You can run a quick local benchmark on your own hardware at any time with `rustzip bench`.)*

---

## Installation

### Prebuilt Binaries (GitHub Releases)

Download the archive for your platform from the [Releases](https://github.com/shadyMUI/rustzip/releases) page:

- **Windows (x86_64 baseline, compatible with all modern x64 PCs)**: `rustzip-windows-x86_64-v2.zip`
- **Windows (x86_64 AVX2 / Haswell+ / Zen+)**: `rustzip-windows-x86_64-avx2.zip`
- **Linux (x86_64)**: `rustzip-linux-x86_64.tar.gz`
- **macOS (Apple Silicon ARM64)**: `rustzip-macos-arm64.tar.gz`

On Windows, double-click `Install-rustzip.bat` (no admin rights required) to install `rustzip.exe` and `rustzip-gui.exe` to `%LOCALAPPDATA%\rustzip`, add it to your user `PATH`, create a Start Menu shortcut, and register the Explorer right-click menu. Run `Uninstall-rustzip.bat` to remove everything cleanly.

### Build from Source

```sh
cargo install --path .
```

To build with maximum CPU-specific optimizations for your own machine (AVX2, BMI2, AES-NI, SHA-NI, VPCLMULQDQ):

```sh
# Linux / macOS
RUSTFLAGS="-C target-cpu=native" cargo build --release --bins

# Windows (PowerShell)
$env:RUSTFLAGS="-C target-cpu=x86-64-v3 -C target-feature=+aes,+sha,+pclmulqdq,+vpclmulqdq"
cargo build --release --bins
```

---

## CLI Usage

```sh
# Extract (auto-detects format from extension or magic bytes)
rustzip archive.zip [dest]
rustzip x archive.7z -o dest
rustzip x archive.tar.zst -o dest --include "*.rs" --exclude "*.tmp"
rustzip x secret.zip -o dest -p "my-password"

# Smart parallel compression
rustzip c out.zip folder_or_files...
rustzip c out.tar.zst folder/ -l 3
rustzip c out.7z folder/ -p "my-password"
rustzip c secret.zip folder/ -p "my-password"

# List contents, verify integrity in RAM, or run built-in benchmark
rustzip l archive.zip
rustzip t archive.zip
rustzip bench

# Windows Explorer context menu (current user HKCU, no admin required)
rustzip --install-menu
rustzip --uninstall-menu
```

### Main Flags

| Flag | Description |
|---|---|
| `-o, --out <DIR>` | Output directory |
| `-j, --jobs <N>` | Worker threads (auto-tuned on extract by default) |
| `-l, --level <L>` | Compression level: `auto`, `fast`, `best`, `store`, or `0..22` |
| `--fast` / `--best` / `--store` | Shortcuts for `-l 1`, `-l 12`, `-l 0` |
| `-p, --password <PW>` | Password for `.zip` (AES-256 / ZipCrypto) or `.7z` (AES-256) |
| `--include <GLOB>` / `--exclude <GLOB>` | Filter entries to extract or test (repeatable) |
| `--no-crc` | Skip CRC32 verification for maximum raw extract speed |
| `--skip-existing` / `--overwrite` | Skip or overwrite existing files |
| `--no-times` | Skip restoring DOS modification timestamps |
| `-q, --quiet` / `-v, --verbose` | Quiet or per-entry output |

---

## Windows GUI & Explorer Integration

`rustzip-gui.exe` is a small native Win32 GUI (no Electron, no runtime dependencies) that starts instantly:

- Drag & drop files and folders to compress, or drop an archive to extract, verify, or list it.
- Choose output format (`.zip`, `.tar.zst`, `.7z`, `.tar.gz`, `.tar.xz`), compression level, and optional AES-256 password.
- Long operations run on a background thread so the window stays responsive and shows live status.

Right-click integration (registered per user in `HKCU\Software\Classes`, no administrator rights):

- **On files/folders**: *Comprimi con rustzip...* (opens the GUI with the selection), *Comprimi subito in .zip (rustzip)*, *Comprimi subito in .tar.zst (rustzip)*.
- **On archives** (`.zip`, `.7z`, `.rar`, `.tar`, `.gz`, `.tgz`, `.xz`, `.txz`, `.bz2`, `.tbz2`, `.zst`, `.tzst`): *Estrai qui con rustzip*, *Apri / Estrai con rustzip...*.

On Windows 11, classic context-menu entries appear under **Show more options** or with **Shift + right-click**.

---

## Security

- **Zip-Slip protection on all formats**: entry paths are normalized and rejected if they are absolute, UNC (`\\?\`), contain drive/ADS `:` or `..` traversal, or use illegal characters or Windows reserved device names (e.g. `CON`, `NUL`).
- **Link safety**: symlink and hardlink targets that escape the destination directory are refused across `.zip`, `.tar`, and `.7z`.
- **Failure cleanup**: partial or corrupted output files are deleted on write errors, CRC mismatches, or decompression failures, and Windows file mappings/handles are always released.
- **Encryption**: WinZip AES-256 (AE-2, PBKDF2-HMAC-SHA1 + AES-256-CTR + HMAC-SHA1 authentication) for `.zip`, AES-256 for `.7z`, and legacy ZipCrypto decryption for older ZIP files.

---

## Project Structure

```text
src/
  main.rs              CLI dispatcher, parallel ZIP extraction, streaming fallback
  compress.rs          Parallel smart ZIP creation (Zip64, AES-256, streaming STORE)
  zip.rs               ZIP parser, central directory, Zip-Slip path validation
  formats.rs           .7z, .tar, .gz, .xz, .bz2, .zst, .rar dispatch + codecs
  smart.rs             File-type/compressibility probe, thread auto-tuning, RAM budgets
  crypto.rs            WinZip AES-256 (AE-1/AE-2), PBKDF2, AES-256-CTR, HMAC-SHA1
  win_io.rs            Win32 I/O (\\?\ paths, preallocation, fused CRC32 write, MapViewOfFile)
  menu.rs              Per-user Explorer context menu registration (HKCU)
  bin/rustzip_gui.rs   Native Win32 GUI (drag & drop, format/level/password)
assets/                Benchmark charts and terminal capture used in this README
.github/workflows/     ci.yml (clippy + tests + build) and release.yml (tagged binaries)
install.ps1 / uninstall.ps1 (+ .bat launchers)
```

## Testing & CI

```sh
cargo test --all-targets
cargo clippy --all-targets -- -D warnings
cargo build --release --bins
```

- **CI** (`.github/workflows/ci.yml`) runs clippy, unit tests, and a release build on `windows-latest`, `ubuntu-latest`, and `macos-latest`.
- **Release** (`.github/workflows/release.yml`) triggers on `v*` tags and uploads four prebuilt archives to the GitHub Release: Windows x86_64 baseline (`x86-64-v2`), Windows x86_64 AVX2 (`x86-64-v3` + AES/SHA/CLMUL), Linux x86_64, and macOS ARM64.
- Unit tests cover path-traversal rejection (`../../evil.txt`, `/etc/passwd`, `C:\evil.txt`, UNC paths), CRC-mismatch cleanup, crypto round-trips, and archive format handling.

---

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache License, Version 2.0](LICENSE-APACHE), at your option.
