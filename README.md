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

`rustzip` combines `libdeflate`, `mmap`, Rayon, `sevenz-turbo` + `lzma-turbo` (with hand-written 7-Zip SDK assembly), multi-threaded Zstandard, parallel RFC 1952 `FEXTRA` gzip, parallel multi-stream BZip2, native RAR 5.0, and direct Windows Win32 I/O (`\\?\` paths, preallocation, 4 MiB chunked writes, single-pass fused CRC32, async decoupled writers, and direct `MapViewOfFile` extraction) to beat leading archivers across compression and extraction.

## Why rustzip is fast

- **Smart per-file engine**: classifies every file by extension, magic bytes, and an 8 KiB level-1 compression probe. Incompressible data is streamed directly in `STORE` / `COPY` mode (4 MiB RAM, single-pass CRC32) instead of wasting CPU; compressible data is compressed in parallel across all cores with largest-first scheduling and a pipelined writer thread.
- **Assembly-accelerated `.7z` & `.xz` (`sevenz-turbo` + `lzma-turbo`)**: solid multi-threaded LZMA2 compression, zero-copy `MmapReadAt` parallel block decoding, inline assembly ported from the 7-Zip SDK, and an async write pipeline so NTFS/AV calls never stall decoder threads.
- **Parallel everywhere**: parallel ZIP compression & extraction, RFC 1952 `FEXTRA` (`RZ`) indexed multi-member `.gz`/`.tar.gz` with parallel `libdeflate` encode & decode (100% standard gzip compatible), parallel 4 MiB Zstandard frames with pipelined multi-frame decode, parallel `pbzip2`-style `.bz2`/`.tar.bz2`, and parallel native RAR 5.0 extraction.
- **Zero-copy & high-throughput Windows I/O**: memory-mapped input (`memmap2`), memory-mapped decompression output for huge ZIP entries (`MapViewOfFile`), single-pass fused SIMD CRC32 + write, `\\?\` extended paths, preallocation, and 4 MiB chunked `WriteFile`. Clean portable fallbacks on Linux and macOS.

## Features

- **Universal format support**

| Format | Extract | Create | List | Test | Encryption |
|---|:---:|:---:|:---:|:---:|:---:|
| `.zip` (Store / Deflate / Zip64) | Yes | Yes | Yes | Yes | WinZip AES-256 (R/W), ZipCrypto (R) |
| `.7z` (`sevenz-turbo`: LZMA2 MT ASM / LZMA / Deflate / BZip2 / PPMd / Zstd / LZ4) | Yes | Yes | Yes | Yes | AES-256 (R/W) |
| `.tar.zst` / `.tzst`, `.zst` (parallel 4 MiB Zstd frames, multi-frame & pipelined decode) | Yes | Yes | Yes | Yes | — |
| `.tar.xz` / `.txz`, `.xz` (multi-threaded `lzma-turbo` encode & block-parallel decode) | Yes | Yes | Yes | Yes | — |
| `.tar.bz2` / `.tbz2`, `.bz2` (parallel multi-stream `pbzip2`-style) | Yes | Yes | Yes | Yes | — |
| `.tar.gz` / `.tgz`, `.gz` (parallel `libdeflate` RFC 1952 `RZ` multi-member encode & decode) | Yes | Yes | Yes | Yes | — |
| `.tar` (dir-cached, reusable 4 MiB buffer streaming) | Yes | Yes | Yes | Yes | — |
| `.rar` (native RAR 5.0 create/extract + automatic `rar`/`tar`/`unrar`/`7z` delegation for compressed RAR) | Yes | Yes* | Yes | Yes | via WinRAR `rar` / `unrar` / `7z` |

*\*Native `.rar` creation writes 100% spec-compliant RAR 5.0 archives (UTF-8, timestamps, SIMD CRC32, Store mode — verified with 7-Zip and `bsdtar`/`libarchive`) with zero external dependencies. If WinRAR's `rar` CLI is installed on the host and compression (`-l > 0`) or a password (`-p`) is requested, `rustzip` automatically delegates to `rar a -ma5` for proprietary RAR5 compression & encryption.*

- **Streaming fallback & dynamic RAM budget**: auto-scales memory budgets to 25% of available RAM and transparently streams huge single entries (both compression and decompression) without running out of memory.
- **Extraction security hardening**: blocks Zip-Slip path traversal (`..`, `/...`, `C:\...`, `\\?\...`, drive/ADS `:`, illegal characters, Windows reserved device names) and escaping symlinks/hardlinks across `.zip`, `.tar`, `.7z`, and `.rar`, and deletes partial/corrupted files on error.
- **Native Windows GUI & Explorer integration**: lightweight native Win32 GUI (`rustzip-gui.exe`) with drag & drop + per-user right-click context menu (`--install-menu`, no admin required).

---

## Benchmarks (Official Silesia Corpus)

Measured on **AMD Ryzen 7 9700X (8C/16T, Zen 5)**, **Windows 11**, NVMe SSD, best of 3 runs (1 warm-up) from the same directory, with **100% SHA-256 verification** against reference outputs.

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
  <img src="assets/benchmark-extract.png" alt="Extraction time comparison: rustzip vs ripunzip, bsdtar, zstd 1.6.0 and 7-Zip" width="100%">
</p>

### Terminal view

<p align="center">
  <img src="assets/terminal-benchmark.png" alt="rustzip bench live output and Silesia Corpus comparison" width="100%">
</p>

*(Top: live `rustzip bench` run on the test machine. Bottom: official Silesia Corpus comparison against the fastest rivals.)*

### Full results table

| Benchmark | `rustzip` | `ripunzip 2.0.4` | `zstd 1.6.0` | `7-Zip 26.03` | `bsdtar` | Notes |
|---|---:|---:|---:|---:|---:|---|
| **`silesia.zip` extract** (official) | **0.082 s** (2,452 MB/s) | 0.185 s | — | 0.622 s | 0.274 s | **2.26×** `ripunzip`, **3.34×** `bsdtar`, **7.59×** `7-Zip` |
| **`silesia.zip` compress** (12 files) | **0.305 s** (662 MB/s) | — | — | 3.573 s | — | **11.7×** faster than `7-Zip` (32.23% vs 30.97%) |
| **`silesia -> .7z` compress** | **7.112 s** (28.4 MB/s) | — | — | 18.546 s | — | **2.61×** faster than `7-Zip` (`sevenz-turbo` solid MT, 23.74% vs 23.40%) |
| **`silesia -> .7z` extract** (own / 7-Zip's) | **0.210 s** / 0.752 s | — | — | 0.244 s / **0.741 s** | — | **1.16×** faster on own `.7z` (964 MB/s); parity (11 ms) on 7-Zip's 2-run `.7z` |
| **`silesia.tar -> .xz` compress** | **8.055 s** (25.1 MB/s) | — | — | 22.008 s | — | **2.73×** faster than `7-Zip` with identical ratio (23.42% vs 23.41%) |
| **`silesia.tar -> .xz` extract** (own / 7-Zip's) | **0.228 s** / **0.700 s** | — | — | — / 0.765 s | — | **1.09×** faster even on 7-Zip's own `.xz` (886 MB/s on own `.xz`) |
| **`silesia.tar -> .zst` compress** (`-l 3`) | **0.145 s** (1,399 MB/s) | — | 0.169 s | — | — | **1.17×** faster than `zstd -T0 -3` (31.34% vs 31.24%) |
| **`silesia.tar -> .zst` extract** (MT / foreign) | **0.080 s** / 0.178 s | — | 0.150 s / **0.153 s** | — | — | **1.88×** faster on multi-frame `.zst` (2,512 MB/s); 25 ms behind on foreign single-frame |
| **`silesia.tar -> .gz` compress** | **0.170 s** (1,191 MB/s) | — | — | 12.717 s | — | **74.8×** faster than `7-Zip` (parallel `libdeflate` RFC 1952 `RZ`, 31.93%) |
| **`silesia.tar -> .gz` extract** (own / 7-Zip's) | **0.079 s** / **0.232 s** | — | — | 0.627 s / 0.604 s | — | **7.94×** faster on own `.gz` (2,567 MB/s); **2.60×** faster on 7-Zip's `.gz` |
| **`silesia -> .rar` create / extract** (RAR 5.0) | **0.109 s** / **0.061 s** | — | — | — / 0.150 s | — / 0.202 s | Native RAR 5.0 Store: **1,859 MB/s** create, **3,335 MB/s** extract (**2.46×** `7-Zip`) |
| **Single 512 MB `.zip` extract** (Silesia data) | **0.681 s** (752 MB/s) | 1.290 s | — | 4.825 s | 0.817 s | Direct `MapViewOfFile` — **1.20×** `bsdtar`, **1.89×** `ripunzip`, **7.09×** `7-Zip` |
| **5 GB incompressible `.zip` create** | **5.702 s** (836 MB/s) | — | — | 75.645 s | — | **13.3×** `7-Zip` (smart 8 KiB probe -> streaming `STORE`) |
| **5 GB compressible `.zip` create** | **1.603 s** (3,118 MB/s) | — | — | 11.415 s | — | **7.1×** `7-Zip` |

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

Requires Rust 1.95+ (`edition = "2024"`).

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
rustzip x archive.rar -o dest
rustzip x archive.tar.zst -o dest --include "*.rs" --exclude "*.tmp"
rustzip x secret.zip -o dest -p "my-password"

# Smart parallel compression
rustzip c out.zip folder_or_files...
rustzip c out.tar.zst folder/ -l 3
rustzip c out.7z folder/ -p "my-password"
rustzip c out.rar folder/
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
| `-p, --password <PW>` | Password for `.zip` (AES-256 / ZipCrypto), `.7z` (AES-256), or `.rar` (with WinRAR) |
| `--include <GLOB>` / `--exclude <GLOB>` | Filter entries to extract or test (repeatable) |
| `--no-crc` | Skip CRC32 verification for maximum raw extract speed |
| `--skip-existing` / `--overwrite` | Skip or overwrite existing files |
| `--no-times` | Skip restoring DOS modification timestamps |
| `-q, --quiet` / `-v, --verbose` | Quiet or per-entry output |

---

## Windows GUI & Explorer Integration

`rustzip-gui.exe` is a small native Win32 GUI (no Electron, no runtime dependencies) that starts instantly:

- Drag & drop files and folders to compress, or drop an archive to extract, verify, or list it.
- Choose output format (`.zip`, `.tar.zst`, `.7z`, `.rar`, `.tar.gz`, `.tar.xz`), compression level, and optional AES-256 password.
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
  compress.rs          Pipelined largest-first parallel ZIP creation (Zip64, AES-256, zero-copy STORE)
  zip.rs               ZIP parser, central directory, Zip-Slip path validation
  formats.rs           .7z (sevenz-turbo), .xz (lzma-turbo), .zst, .gz (RFC 1952 RZ), .bz2, .tar
  rar.rs               Native RAR 5.0 creator & parallel Store reader + system rar/libarchive delegation
  smart.rs             File-type/compressibility probe, thread auto-tuning, RAM budgets
  crypto.rs            WinZip AES-256 (AE-1/AE-2), PBKDF2, AES-256-CTR, HMAC-SHA1
  win_io.rs            Win32 I/O (\\?\ paths, preallocation, fused CRC32 write, MapViewOfFile, WinFastWriter)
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
- Unit tests cover path-traversal rejection across `.zip`, `.tar`, and `.rar` (`../../evil.txt`, `/etc/passwd`, `C:\evil.txt`, UNC paths), CRC-mismatch cleanup, crypto round-trips, native RAR 5.0 round-trips, parallel multi-frame `.zst`, parallel RFC 1952 `RZ` `.gz`, and `sevenz-turbo` `.7z`.

---

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache License, Version 2.0](LICENSE-APACHE), at your option.
