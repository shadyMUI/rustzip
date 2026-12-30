mod compress;
mod crypto;
mod formats;
mod menu;
mod rar;
mod smart;
#[cfg(windows)]
mod win_io;
mod zip;

use std::env;
use std::ffi::c_void;
use std::fs::{self, File};
use std::hash::BuildHasherDefault;
use std::io::{BufWriter, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::Instant;

use flate2::read::DeflateDecoder;
use libdeflate_sys::{
    libdeflate_alloc_decompressor, libdeflate_decompressor, libdeflate_deflate_decompress,
    libdeflate_free_decompressor, libdeflate_result_LIBDEFLATE_BAD_DATA,
    libdeflate_result_LIBDEFLATE_INSUFFICIENT_SPACE, libdeflate_result_LIBDEFLATE_SUCCESS,
};
use libdeflater::crc32;
use memmap2::Mmap;
use rayon::prelude::*;

use crate::compress::{CompressOpts, Level};
use crate::formats::ArchiveKind;
use crate::zip::FxHashSet;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Worker buffers larger than this are freed right after use.
const KEEP_BUF_LIMIT: usize = 64 << 20;
const MIB: usize = 1 << 20;
/// Streaming buffer chunk for entries exceeding the dynamic RAM budget.
const STREAM_BUF: usize = 4 << 20;
/// Entries at or above this size fuse CRC32 + WriteFile in one cache-hot pass.
#[cfg(windows)]
const FUSED_CRC_THRESHOLD: usize = 4 << 20;
/// Huge single deflated entries at or above this size decompress straight into
/// a memory-mapped output file on Windows (zero user-space buffer or copy).
#[cfg(windows)]
const DIRECT_MMAP_THRESHOLD: usize = 64 << 20;

const USAGE: &str = "\
rustzip - universal, smart, ultra-fast parallel archiver & extractor

Supported formats:
  .zip (Store/Deflate/Zip64/AES-256/ZipCrypto)
  .7z  (LZMA2 MT/LZMA/Deflate/BZip2/PPMd/Zstd/LZ4/AES-256 via sevenz-turbo)
  .tar.zst/.tzst, .zst (multi-threaded Zstandard, parallel multi-frame decode)
  .tar.xz/.txz, .xz    (multi-threaded XZ/LZMA2 via lzma-turbo)
  .tar.bz2/.tbz2, .bz2 (parallel multi-stream BZip2)
  .tar.gz/.tgz, .gz    (parallel libdeflate multi-member gzip)
  .tar                 (TAR)
  .rar                 (native RAR 5.0 create/extract + system rar/libarchive)

Usage:
  rustzip [OPTIONS] <ARCHIVE> [DEST]              Extract (default)
  rustzip x|extract [OPTIONS] <ARCHIVE> [DEST]    Extract archive
  rustzip c|a|compress [OPTIONS] <OUT> <PATH...>  Create archive (smart)
  rustzip l|ls|list [OPTIONS] <ARCHIVE>           List archive contents
  rustzip t|test [OPTIONS] <ARCHIVE>              Verify archive integrity
  rustzip bench                                   Benchmark all engines on this PC
  rustzip --install-menu                          Add Windows Explorer menu (HKCU)
  rustzip --uninstall-menu                        Remove Windows Explorer menu

Extract / test options:
  -o, --out <DIR>       Output directory (default: current directory)
  -j, --jobs <N>        Worker threads (default: smart auto-tune)
  -p, --password <PW>   Password for AES-256 / ZipCrypto / 7z archives
      --include <GLOB>  Only extract/test matching entries (repeatable)
      --exclude <GLOB>  Skip matching entries (repeatable)
      --no-crc          Skip CRC32 verification for maximum raw speed
      --skip-existing   Do not overwrite files that already exist
      --overwrite       Overwrite existing files (default)
      --no-times        Do not restore file modification timestamps

Compress options:
  -l, --level <L>       auto (default), fast (1), best (12), or 0..22
      --fast            Shortcut for -l 1
      --best            Shortcut for -l 12
      --store           Shortcut for -l 0 (no compression)
  -p, --password <PW>   Encrypt .zip (AES-256) or .7z (AES-256)
  -j, --jobs <N>        Worker threads (default: all CPU cores)

General options:
  -q, --quiet           Print nothing on success
  -v, --verbose         Print each processed entry
  -h, --help            Show this help
  -V, --version         Show the version
";

enum Command {
    Extract(ExtractOpts),
    Compress(CompressOpts),
    List(PathBuf, Option<String>, Option<usize>),
    Test(ExtractOpts),
    Bench,
    InstallMenu,
    UninstallMenu,
}

struct ExtractOpts {
    archive: PathBuf,
    dest: Option<PathBuf>,
    jobs: Option<usize>,
    quiet: bool,
    verbose: bool,
    verify_crc: bool,
    skip_existing: bool,
    preserve_times: bool,
    password: Option<String>,
    includes: Vec<String>,
    excludes: Vec<String>,
}

/// Thin owned wrapper around `libdeflate_decompressor` so we can decompress
/// straight into an uninitialized `Vec<u8>` spare capacity without zero-filling.
struct RawDecompressor {
    p: NonNull<libdeflate_decompressor>,
}

unsafe impl Send for RawDecompressor {}
unsafe impl Sync for RawDecompressor {}

impl RawDecompressor {
    fn new() -> Self {
        let ptr = unsafe { libdeflate_alloc_decompressor() };
        let p = NonNull::new(ptr).expect("libdeflate_alloc_decompressor returned NULL");
        RawDecompressor { p }
    }

    #[inline]
    unsafe fn deflate_decompress_raw(
        &mut self,
        comp: &[u8],
        out_ptr: *mut u8,
        out_cap: usize,
    ) -> Result<usize, &'static str> {
        let mut out_nbytes: usize = 0;
        let ret = unsafe {
            libdeflate_deflate_decompress(
                self.p.as_ptr(),
                comp.as_ptr() as *const c_void,
                comp.len(),
                out_ptr as *mut c_void,
                out_cap,
                &mut out_nbytes,
            )
        };
        if ret == libdeflate_result_LIBDEFLATE_SUCCESS {
            Ok(out_nbytes)
        } else if ret == libdeflate_result_LIBDEFLATE_BAD_DATA {
            Err("invalid compressed data")
        } else if ret == libdeflate_result_LIBDEFLATE_INSUFFICIENT_SPACE {
            Err("decompressed data exceeds declared size")
        } else {
            Err("decompression failed")
        }
    }
}

impl Drop for RawDecompressor {
    fn drop(&mut self) {
        unsafe { libdeflate_free_decompressor(self.p.as_ptr()) };
    }
}

fn parse_jobs(value: &str) -> Result<usize, String> {
    match value.parse::<usize>() {
        Ok(n) if n >= 1 => Ok(n),
        _ => Err(format!("invalid thread count: {value}")),
    }
}

fn parse_level(value: &str) -> Result<Level, String> {
    match value.to_ascii_lowercase().as_str() {
        "auto" | "smart" => Ok(Level::Auto),
        "fast" => Ok(Level::Fixed(1)),
        "best" | "max" => Ok(Level::Fixed(12)),
        "store" | "none" => Ok(Level::Fixed(0)),
        s => match s.parse::<i32>() {
            Ok(n) if (0..=22).contains(&n) => Ok(Level::Fixed(n)),
            _ => Err(format!("invalid compression level: {value}")),
        },
    }
}

fn parse_args(args: Vec<String>) -> Result<Option<Command>, String> {
    if args.is_empty() {
        return Err("missing arguments (try --help)".into());
    }

    let first = args[0].as_str();
    let (mode, rest): (&str, Vec<String>) = match first {
        "-h" | "--help" => {
            print!("{USAGE}");
            return Ok(None);
        }
        "-V" | "--version" => {
            println!("rustzip {VERSION}");
            return Ok(None);
        }
        "--install-menu" => return Ok(Some(Command::InstallMenu)),
        "--uninstall-menu" => return Ok(Some(Command::UninstallMenu)),
        "bench" | "benchmark" => return Ok(Some(Command::Bench)),
        "x" | "extract" => ("extract", args[1..].to_vec()),
        "c" | "a" | "compress" => ("compress", args[1..].to_vec()),
        "l" | "ls" | "list" => ("list", args[1..].to_vec()),
        "t" | "test" => ("test", args[1..].to_vec()),
        _ => ("extract", args),
    };

    let mut out_flag: Option<PathBuf> = None;
    let mut jobs: Option<usize> = None;
    let mut quiet = false;
    let mut verbose = false;
    let mut verify_crc = true;
    let mut skip_existing = false;
    let mut preserve_times = true;
    let mut level = Level::Auto;
    let mut password: Option<String> = None;
    let mut includes: Vec<String> = Vec::new();
    let mut excludes: Vec<String> = Vec::new();
    let mut positional: Vec<PathBuf> = Vec::new();
    let mut positional_only = false;
    let mut it = rest.into_iter();

    while let Some(arg) = it.next() {
        if !positional_only && arg.starts_with('-') && arg != "-" {
            match arg.as_str() {
                "--" => positional_only = true,
                "-h" | "--help" => {
                    print!("{USAGE}");
                    return Ok(None);
                }
                "-V" | "--version" => {
                    println!("rustzip {VERSION}");
                    return Ok(None);
                }
                "--install-menu" => return Ok(Some(Command::InstallMenu)),
                "--uninstall-menu" => return Ok(Some(Command::UninstallMenu)),
                "-q" | "--quiet" => quiet = true,
                "-v" | "--verbose" => verbose = true,
                "--no-crc" => verify_crc = false,
                "--skip-existing" => skip_existing = true,
                "--overwrite" => skip_existing = false,
                "--no-times" => preserve_times = false,
                "--preserve-times" => preserve_times = true,
                "--fast" => level = Level::Fixed(1),
                "--best" => level = Level::Fixed(12),
                "--store" => level = Level::Fixed(0),
                "-o" | "--out" => {
                    let v = it.next().ok_or("option needs a value: -o")?;
                    out_flag = Some(PathBuf::from(v));
                }
                "-j" | "--jobs" => {
                    let v = it.next().ok_or("option needs a value: -j")?;
                    jobs = Some(parse_jobs(&v)?);
                }
                "-l" | "--level" => {
                    let v = it.next().ok_or("option needs a value: -l")?;
                    level = parse_level(&v)?;
                }
                "-p" | "--password" => {
                    let v = it.next().ok_or("option needs a value: -p")?;
                    password = Some(v);
                }
                "--include" => {
                    let v = it.next().ok_or("option needs a value: --include")?;
                    includes.push(v);
                }
                "--exclude" => {
                    let v = it.next().ok_or("option needs a value: --exclude")?;
                    excludes.push(v);
                }
                _ => {
                    if let Some(v) = arg.strip_prefix("--out=") {
                        out_flag = Some(PathBuf::from(v));
                    } else if let Some(v) = arg.strip_prefix("--jobs=") {
                        jobs = Some(parse_jobs(v)?);
                    } else if let Some(v) = arg.strip_prefix("-j") {
                        jobs = Some(parse_jobs(v)?);
                    } else if let Some(v) = arg.strip_prefix("--level=") {
                        level = parse_level(v)?;
                    } else if let Some(v) = arg.strip_prefix("--password=") {
                        password = Some(v.to_string());
                    } else if let Some(v) = arg.strip_prefix("--include=") {
                        includes.push(v.to_string());
                    } else if let Some(v) = arg.strip_prefix("--exclude=") {
                        excludes.push(v.to_string());
                    } else if let Some(v) = arg.strip_prefix('-') {
                        if let Ok(n) = v.parse::<i32>()
                            && (0..=22).contains(&n)
                        {
                            level = Level::Fixed(n);
                            continue;
                        }
                        return Err(format!("unknown option: {arg}"));
                    } else {
                        return Err(format!("unknown option: {arg}"));
                    }
                }
            }
        } else {
            positional.push(PathBuf::from(arg));
        }
    }

    match mode {
        "list" => {
            if positional.len() != 1 {
                return Err("list expects exactly one archive path".into());
            }
            Ok(Some(Command::List(positional.remove(0), password, jobs)))
        }
        "test" => {
            if positional.len() != 1 {
                return Err("test expects exactly one archive path".into());
            }
            Ok(Some(Command::Test(ExtractOpts {
                archive: positional.remove(0),
                dest: None,
                jobs,
                quiet,
                verbose,
                verify_crc: true,
                skip_existing: false,
                preserve_times: false,
                password,
                includes,
                excludes,
            })))
        }
        "compress" => {
            if positional.len() < 2 {
                return Err("compress expects <OUT> <INPUT...>".into());
            }
            let output = positional.remove(0);
            let max_cores = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1);
            Ok(Some(Command::Compress(CompressOpts {
                output,
                inputs: positional,
                level,
                jobs: jobs.unwrap_or(max_cores),
                quiet,
                verbose,
                password,
            })))
        }
        _ => {
            if positional.is_empty() {
                return Err("missing archive path (try --help)".into());
            }
            if positional.len() > 2 {
                return Err(format!("unexpected argument: {}", positional[2].display()));
            }
            let archive = positional.remove(0);
            let dest = positional.pop();
            if out_flag.is_some() && dest.is_some() {
                return Err("destination given twice".into());
            }
            Ok(Some(Command::Extract(ExtractOpts {
                archive,
                dest: out_flag.or(dest),
                jobs,
                quiet,
                verbose,
                verify_crc,
                skip_existing,
                preserve_times,
                password,
                includes,
                excludes,
            })))
        }
    }
}

fn sniff_header(path: &Path) -> [u8; 512] {
    let mut buf = [0u8; 512];
    if let Ok(mut f) = File::open(path) {
        let _ = f.read(&mut buf);
    }
    buf
}

fn main() -> ExitCode {
    let cmd = match parse_args(env::args().skip(1).collect()) {
        Ok(Some(c)) => c,
        Ok(None) => return ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let max_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let res = match cmd {
        Command::InstallMenu => menu::install(),
        Command::UninstallMenu => menu::uninstall(),
        Command::Bench => run_bench(max_cores),
        Command::Extract(opts) => {
            let kind = formats::detect_kind(&opts.archive, &sniff_header(&opts.archive));
            if kind == ArchiveKind::Zip {
                run_extract(opts, false)
            } else {
                formats::extract_other(
                    &opts.archive,
                    kind,
                    opts.dest.as_deref(),
                    opts.password.as_deref(),
                    opts.skip_existing,
                    false,
                    opts.quiet,
                    opts.jobs.unwrap_or(max_cores),
                    &opts.includes,
                    &opts.excludes,
                )
            }
        }
        Command::Test(opts) => {
            let kind = formats::detect_kind(&opts.archive, &sniff_header(&opts.archive));
            if kind == ArchiveKind::Zip {
                run_extract(opts, true)
            } else {
                formats::extract_other(
                    &opts.archive,
                    kind,
                    None,
                    opts.password.as_deref(),
                    false,
                    true,
                    opts.quiet,
                    opts.jobs.unwrap_or(max_cores),
                    &opts.includes,
                    &opts.excludes,
                )
            }
        }
        Command::List(path, password, jobs) => {
            let kind = formats::detect_kind(&path, &sniff_header(&path));
            if kind == ArchiveKind::Zip {
                run_list(&path)
            } else {
                formats::list_other(&path, kind, password.as_deref(), jobs.unwrap_or(max_cores))
            }
        }
        Command::Compress(opts) => {
            let kind = formats::detect_kind(&opts.output, &[]);
            if kind == ArchiveKind::Zip {
                compress::run(opts)
            } else {
                let lvl = match opts.level {
                    Level::Auto => match kind {
                        ArchiveKind::TarZst | ArchiveKind::Zst => 3,
                        ArchiveKind::SevenZ => 5,
                        _ => 6,
                    },
                    Level::Fixed(l) => l,
                };
                formats::compress_other(
                    &opts.output,
                    kind,
                    &opts.inputs,
                    lvl,
                    opts.jobs,
                    opts.password.as_deref(),
                    opts.quiet,
                )
            }
        }
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

struct Shared<'a> {
    data: &'a [u8],
    #[cfg(windows)]
    base_w: Option<&'a win_io::WidePathBuf>,
    dest: Option<&'a Path>,
    mem: MemBudget,
    bytes: AtomicU64,
    files: AtomicU64,
    skipped: AtomicU64,
    verify_crc: bool,
    skip_existing: bool,
    #[cfg_attr(not(windows), allow(dead_code))]
    preserve_times: bool,
    verbose: bool,
    test_only: bool,
    password: Option<&'a str>,
}

struct MemBudget {
    free_mb: Mutex<usize>,
    ready: Condvar,
    total_mb: usize,
}

impl MemBudget {
    fn new(total_mb: usize) -> Self {
        MemBudget {
            free_mb: Mutex::new(total_mb),
            ready: Condvar::new(),
            total_mb,
        }
    }

    fn acquire(&self, bytes: usize) -> MemPermit<'_> {
        let mb = bytes.div_ceil(MIB).min(self.total_mb);
        let mut free = self.free_mb.lock().unwrap_or_else(|p| p.into_inner());
        while *free < mb {
            free = self.ready.wait(free).unwrap_or_else(|p| p.into_inner());
        }
        *free -= mb;
        MemPermit { budget: self, mb }
    }
}

struct MemPermit<'a> {
    budget: &'a MemBudget,
    mb: usize,
}

impl Drop for MemPermit<'_> {
    fn drop(&mut self) {
        let mut free = self.budget.free_mb.lock().unwrap_or_else(|p| p.into_inner());
        *free += self.mb;
        self.budget.ready.notify_all();
    }
}

#[cfg(not(windows))]
fn rel_path(name: &str) -> PathBuf {
    name.split('/').collect()
}

pub fn human(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

fn format_dos_datetime(date: u16, time: u16) -> String {
    if date == 0 {
        return "----/--/-- --:--".into();
    }
    let year = 1980 + ((date >> 9) & 0x7F);
    let month = (date >> 5) & 0x0F;
    let day = date & 0x1F;
    let hour = (time >> 11) & 0x1F;
    let min = (time >> 5) & 0x3F;
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{min:02}")
}

fn open_and_map(path: &Path) -> Result<Mmap, String> {
    let file = File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("not a file: {}", path.display()));
    }
    if meta.len() < 22 {
        return Err(format!("not a ZIP file: {}", path.display()));
    }
    unsafe { Mmap::map(&file) }.map_err(|e| format!("cannot map {}: {e}", path.display()))
}

fn run_list(path: &Path) -> Result<(), String> {
    let map = open_and_map(path)?;
    let archive = zip::parse(&map)?;
    println!(
        "{:<10} {:>12} {:>12} {:>6}  {:<16}  Name",
        "Method", "Size", "Packed", "Ratio", "Modified"
    );
    let mut total_uncomp = 0u64;
    let mut total_comp = 0u64;
    let mut n_files = 0u64;
    let mut n_dirs = 0u64;
    for e in &archive.entries {
        if e.is_dir {
            n_dirs += 1;
            println!(
                "{:<10} {:>12} {:>12} {:>6}  {:<16}  {}/",
                "dir",
                "-",
                "-",
                "-",
                format_dos_datetime(e.dos_date, e.dos_time),
                e.name
            );
        } else {
            n_files += 1;
            total_uncomp += e.uncomp_size;
            total_comp += e.comp_size;
            let method = if let Some(aes) = e.aes {
                if aes.actual_method == 0 { "aes+store" } else { "aes+defl" }
            } else {
                match e.method {
                    0 => "store",
                    8 => "deflate",
                    _ => "other",
                }
            };
            let ratio = if e.uncomp_size > 0 {
                format!("{:.0}%", 100.0 * (e.comp_size as f64 / e.uncomp_size as f64))
            } else {
                "-".into()
            };
            println!(
                "{:<10} {:>12} {:>12} {:>6}  {:<16}  {}",
                method,
                e.uncomp_size,
                e.comp_size,
                ratio,
                format_dos_datetime(e.dos_date, e.dos_time),
                e.name
            );
        }
    }
    println!(
        "Total: {n_files} files, {n_dirs} dirs, {} uncompressed, {} packed",
        human(total_uncomp),
        human(total_comp)
    );
    Ok(())
}

#[inline]
fn record_dir_chain<'a>(set: &mut FxHashSet<&'a str>, dir: &'a str) {
    let mut cur = dir;
    while !cur.is_empty() && set.insert(cur) {
        match cur.rsplit_once('/') {
            Some((parent, _)) => cur = parent,
            None => break,
        }
    }
}

fn run_extract(opts: ExtractOpts, test_only: bool) -> Result<(), String> {
    let start = Instant::now();
    let map = open_and_map(&opts.archive)?;
    let archive = zip::parse(&map)?;

    let dest_abs: Option<PathBuf> = if test_only {
        None
    } else {
        let dest = opts.dest.unwrap_or_else(|| PathBuf::from("."));
        fs::create_dir_all(&dest).map_err(|e| format!("cannot create {}: {e}", dest.display()))?;
        Some(if dest.is_absolute() {
            dest
        } else {
            env::current_dir()
                .map_err(|e| format!("cannot resolve current directory: {e}"))?
                .join(dest)
        })
    };

    #[cfg(windows)]
    let base_w = dest_abs.as_deref().map(win_io::WidePathBuf::from_dest);

    let mut files: Vec<&zip::Entry> = Vec::with_capacity(archive.entries.len());
    let mut dirs_set: FxHashSet<&str> = FxHashSet::with_capacity_and_hasher(
        archive.entries.len() / 8 + 16,
        BuildHasherDefault::default(),
    );
    let mut dir_count = 0usize;
    let mut total_uncomp = 0u64;
    let mut large_count = 0usize;
    const LARGE_FIRST: u64 = 1 << 20;

    for e in &archive.entries {
        if !smart::matches_filters(e.name.as_ref(), &opts.includes, &opts.excludes) {
            continue;
        }
        if e.is_dir {
            if !test_only {
                record_dir_chain(&mut dirs_set, e.name.as_ref());
            }
            dir_count += 1;
        } else {
            if !test_only
                && let Some((parent, _)) = e.name.rsplit_once('/')
            {
                record_dir_chain(&mut dirs_set, parent);
            }
            total_uncomp += e.uncomp_size;
            if e.uncomp_size >= LARGE_FIRST {
                large_count += 1;
            }
            files.push(e);
        }
    }

    if !test_only && !dirs_set.is_empty() {
        let mut dirs: Vec<&str> = dirs_set.into_iter().collect();
        dirs.sort_unstable_by_key(|d| d.len());
        #[cfg(windows)]
        {
            let mut w = base_w.as_ref().unwrap().clone_base();
            for d in dirs {
                w.create_dir(d)
                    .map_err(|err| format!("cannot create directory {d}: {err}"))?;
            }
        }
        #[cfg(not(windows))]
        {
            let dest = dest_abs.as_ref().unwrap();
            for d in dirs {
                fs::create_dir_all(dest.join(rel_path(d)))
                    .map_err(|err| format!("cannot create directory {d}: {err}"))?;
            }
        }
    }

    let mut big: Vec<&zip::Entry> = Vec::with_capacity(large_count);
    let mut small: Vec<&zip::Entry> = Vec::with_capacity(files.len());
    for e in files {
        if e.uncomp_size >= LARGE_FIRST {
            big.push(e);
        } else {
            small.push(e);
        }
    }
    big.sort_unstable_by_key(|a| std::cmp::Reverse(a.uncomp_size));
    big.extend(small);
    let files = big;

    let max_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let jobs = opts.jobs.unwrap_or_else(|| {
        if test_only {
            max_cores.min(files.len().max(1))
        } else {
            smart::recommended_extract_jobs(files.len(), total_uncomp, large_count, max_cores)
        }
    });

    let mem_budget_mb = smart::dynamic_extract_budget_mb();
    let shared = Shared {
        data: &map,
        #[cfg(windows)]
        base_w: base_w.as_ref(),
        dest: dest_abs.as_deref(),
        mem: MemBudget::new(mem_budget_mb),
        bytes: AtomicU64::new(0),
        files: AtomicU64::new(0),
        skipped: AtomicU64::new(0),
        verify_crc: opts.verify_crc,
        skip_existing: opts.skip_existing,
        preserve_times: opts.preserve_times,
        verbose: opts.verbose,
        test_only,
        password: opts.password.as_deref(),
    };

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(jobs)
        .build()
        .map_err(|e| format!("cannot start thread pool: {e}"))?;

    let show_progress = !opts.quiet && !opts.verbose && std::io::stderr().is_terminal() && total_uncomp >= (32 << 20);
    let progress_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let progress_bytes = std::sync::Arc::new(AtomicU64::new(0));
    let progress_handle = if show_progress {
        let stop = progress_stop.clone();
        let pb = progress_bytes.clone();
        let verb = if test_only { "Verifying" } else { "Extracting" };
        Some(std::thread::spawn(move || {
            let t0 = Instant::now();
            while !stop.load(Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(120));
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                let done = pb.load(Ordering::Relaxed);
                let dt = t0.elapsed().as_secs_f64().max(0.001);
                let pct = if total_uncomp > 0 {
                    (done as f64 / total_uncomp as f64 * 100.0).min(100.0)
                } else {
                    100.0
                };
                eprint!("\r{verb}: {pct:5.1}% ({} / {})  [{}/s]   ", human(done), human(total_uncomp), human((done as f64 / dt) as u64));
                let _ = std::io::stderr().flush();
            }
            eprint!("\r\x1b[2K");
            let _ = std::io::stderr().flush();
        }))
    } else {
        None
    };

    let res = pool.install(|| {
        files.par_iter().try_for_each_init(
            || {
                (
                    RawDecompressor::new(),
                    Vec::<u8>::new(),
                    #[cfg(windows)]
                    shared.base_w.map(win_io::WidePathBuf::clone_base),
                )
            },
            |state, e| {
                #[cfg(windows)]
                let r = {
                    let (dec, buf, wpath) = state;
                    extract_one(&shared, dec, buf, wpath.as_mut(), e)
                };
                #[cfg(not(windows))]
                let r = {
                    let (dec, buf) = state;
                    extract_one(&shared, dec, buf, e)
                };
                if show_progress && r.is_ok() {
                    progress_bytes.fetch_add(e.uncomp_size, Ordering::Relaxed);
                }
                r
            },
        )
    });
    if let Some(h) = progress_handle {
        progress_stop.store(true, Ordering::Relaxed);
        let _ = h.join();
    }
    res?;

    if !opts.quiet {
        let elapsed = start.elapsed().as_secs_f64();
        let n_files = shared.files.load(Ordering::Relaxed);
        let n_bytes = shared.bytes.load(Ordering::Relaxed);
        let n_skipped = shared.skipped.load(Ordering::Relaxed);
        let rate = if elapsed > 0.0 {
            n_bytes as f64 / elapsed
        } else {
            0.0
        };
        let verb = if test_only { "Verified" } else { "Extracted" };
        if n_skipped > 0 {
            println!(
                "{verb} {n_files} files ({n_skipped} skipped), {dir_count} dirs ({}) in {:.3} s  [{}/s]",
                human(n_bytes),
                elapsed,
                human(rate as u64)
            );
        } else {
            println!(
                "{verb} {n_files} files, {dir_count} dirs ({}) in {:.3} s  [{}/s]",
                human(n_bytes),
                elapsed,
                human(rate as u64)
            );
        }
    }
    Ok(())
}

/// Streaming fallback for deflated entries larger than the RAM budget.
fn extract_stream_deflate(
    shared: &Shared,
    comp: &[u8],
    e: &zip::Entry,
    check_crc: bool,
    out_path: Option<PathBuf>,
) -> Result<bool, String> {
    let mut dec = DeflateDecoder::new(comp);
    let mut chunk = vec![0u8; STREAM_BUF];
    let mut running_crc = 0u32;
    let mut total = 0u64;

    if shared.test_only {
        loop {
            let n = dec
                .read(&mut chunk)
                .map_err(|err| format!("{}: streaming deflate error: {err}", e.name))?;
            if n == 0 {
                break;
            }
            if check_crc {
                running_crc = crc32_update(running_crc, &chunk[..n]);
            }
            total += n as u64;
        }
    } else {
        let p = out_path.unwrap();
        if shared.skip_existing && p.exists() {
            return Ok(false);
        }
        let f = File::create(&p).map_err(|err| format!("{}: {err}", e.name))?;
        let mut w = BufWriter::with_capacity(STREAM_BUF, f);
        let write_res: Result<(), String> = (|| {
            loop {
                let n = dec
                    .read(&mut chunk)
                    .map_err(|err| format!("{}: streaming deflate error: {err}", e.name))?;
                if n == 0 {
                    break;
                }
                if check_crc {
                    running_crc = crc32_update(running_crc, &chunk[..n]);
                }
                w.write_all(&chunk[..n])
                    .map_err(|err| format!("{}: {err}", e.name))?;
                total += n as u64;
            }
            w.flush().map_err(|err| format!("{}: {err}", e.name))?;
            Ok(())
        })();
        drop(w);
        if let Err(err) = write_res {
            let _ = fs::remove_file(&p);
            return Err(err);
        }
        if total != e.uncomp_size {
            let _ = fs::remove_file(&p);
            return Err(format!(
                "{}: size mismatch (directory says {}, data has {total})",
                e.name, e.uncomp_size
            ));
        }
        if check_crc && running_crc != e.crc32 {
            let _ = fs::remove_file(&p);
            return Err(format!("{}: CRC mismatch", e.name));
        }
        return Ok(true);
    }

    if total != e.uncomp_size {
        return Err(format!(
            "{}: size mismatch (directory says {}, data has {total})",
            e.name, e.uncomp_size
        ));
    }
    if check_crc && running_crc != e.crc32 {
        return Err(format!("{}: CRC mismatch", e.name));
    }
    Ok(true)
}

#[inline]
fn crc32_update(prev: u32, data: &[u8]) -> u32 {
    unsafe {
        libdeflate_sys::libdeflate_crc32(prev, data.as_ptr() as *const c_void, data.len())
    }
}

#[inline]
fn extract_one(
    shared: &Shared,
    dec: &mut RawDecompressor,
    buf: &mut Vec<u8>,
    #[cfg(windows)] wpath: Option<&mut win_io::WidePathBuf>,
    e: &zip::Entry,
) -> Result<(), String> {
    let data = shared.data;
    let start = zip::data_offset(data, e)?;
    let comp_size =
        usize::try_from(e.comp_size).map_err(|_| format!("{}: entry too large", e.name))?;
    let uncomp_size =
        usize::try_from(e.uncomp_size).map_err(|_| format!("{}: entry too large", e.name))?;
    let end = start
        .checked_add(comp_size)
        .filter(|&end| end <= data.len())
        .ok_or_else(|| format!("{}: truncated data", e.name))?;
    let raw_comp = &data[start..end];

    let decrypted: Vec<u8>;
    let (comp, method, check_crc) = if let Some(aes) = e.aes {
        let pw = shared
            .password
            .ok_or_else(|| format!("{}: archive is AES-256 encrypted (pass -p <password>)", e.name))?;
        decrypted = crypto::decrypt_aes256(raw_comp, pw, aes)
            .map_err(|err| format!("{}: {err}", e.name))?;
        // AE-2 authenticates ciphertext with HMAC-SHA1-80 and zeroes the ZIP CRC field.
        let need_crc = shared.verify_crc && aes.vendor_version != 2;
        (&decrypted[..], aes.actual_method, need_crc)
    } else if e.zipcrypto {
        let pw = shared
            .password
            .ok_or_else(|| format!("{}: archive is ZipCrypto encrypted (pass -p <password>)", e.name))?;
        let check_byte = if e.has_data_desc {
            (e.dos_time >> 8) as u8
        } else {
            (e.crc32 >> 24) as u8
        };
        decrypted = crypto::decrypt_zipcrypto(raw_comp, pw, check_byte)
            .map_err(|err| format!("{}: {err}", e.name))?;
        (&decrypted[..], e.method, shared.verify_crc)
    } else {
        (raw_comp, e.method, shared.verify_crc)
    };

    #[cfg(windows)]
    let dos_time = if shared.preserve_times {
        Some((e.dos_date, e.dos_time))
    } else {
        None
    };

    #[cfg(windows)]
    let out_ptr = wpath.map(|w| w.set_rel(&e.name));
    #[cfg(not(windows))]
    let out_path = shared.dest.map(|d| d.join(rel_path(&e.name)));

    let mut wrote = true;

    match method {
        0 => {
            if comp.len() != uncomp_size {
                return Err(format!("{}: stored size mismatch", e.name));
            }
            if shared.test_only {
                if check_crc && crc32(comp) != e.crc32 {
                    return Err(format!("{}: CRC mismatch", e.name));
                }
            } else {
                #[cfg(windows)]
                {
                    if check_crc && comp.len() >= FUSED_CRC_THRESHOLD {
                        wrote = win_io::write_file_fast_fused_crc(
                            out_ptr.unwrap(),
                            comp,
                            shared.skip_existing,
                            dos_time,
                            e.crc32,
                        )
                        .map_err(|err| format!("{}: {err}", e.name))?;
                    } else {
                        if check_crc && crc32(comp) != e.crc32 {
                            return Err(format!("{}: CRC mismatch", e.name));
                        }
                        wrote = win_io::write_file_fast(
                            out_ptr.unwrap(),
                            comp,
                            shared.skip_existing,
                            dos_time,
                        )
                        .map_err(|err| format!("{}: {err}", e.name))?;
                    }
                }
                #[cfg(not(windows))]
                {
                    if check_crc && crc32(comp) != e.crc32 {
                        return Err(format!("{}: CRC mismatch", e.name));
                    }
                    let p = out_path.as_ref().unwrap();
                    if shared.skip_existing && p.exists() {
                        wrote = false;
                    } else {
                        fs::write(p, comp).map_err(|err| format!("{}: {err}", e.name))?;
                    }
                }
            }
        }
        8 => {
            if uncomp_size == 0 {
                if check_crc && e.crc32 != 0 {
                    return Err(format!("{}: CRC mismatch", e.name));
                }
                if !shared.test_only {
                    #[cfg(windows)]
                    {
                        wrote = win_io::create_empty_file_fast(
                            out_ptr.unwrap(),
                            shared.skip_existing,
                            dos_time,
                        )
                        .map_err(|err| format!("{}: {err}", e.name))?;
                    }
                    #[cfg(not(windows))]
                    {
                        let p = out_path.as_ref().unwrap();
                        if shared.skip_existing && p.exists() {
                            wrote = false;
                        } else {
                            File::create(p).map_err(|err| format!("{}: {err}", e.name))?;
                        }
                    }
                }
            } else {
                #[cfg(windows)]
                let done_direct_mmap = if !shared.test_only
                    && uncomp_size >= DIRECT_MMAP_THRESHOLD
                    && uncomp_size <= shared.mem.total_mb * MIB
                {
                    wrote = win_io::write_via_mmap(
                        out_ptr.unwrap(),
                        uncomp_size,
                        shared.skip_existing,
                        dos_time,
                        if check_crc { Some(e.crc32) } else { None },
                        |ptr, cap| {
                            unsafe { dec.deflate_decompress_raw(comp, ptr, cap) }
                                .map_err(|err| err.to_string())
                        },
                    )
                    .map_err(|err| format!("{}: {err}", e.name))?;
                    true
                } else {
                    false
                };
                #[cfg(not(windows))]
                let done_direct_mmap = false;

                if !done_direct_mmap {
                    if uncomp_size > shared.mem.total_mb * MIB {
                        // Streaming fallback so entries larger than the RAM budget still succeed.
                        let fallback_path = if shared.test_only {
                            None
                        } else {
                            let mut p = shared.dest.unwrap().to_path_buf();
                            for part in e.name.split('/') {
                                p.push(part);
                            }
                            Some(p)
                        };
                        wrote = extract_stream_deflate(shared, comp, e, check_crc, fallback_path)?;
                    } else {
                        let _permit = if uncomp_size >= MIB {
                            Some(shared.mem.acquire(uncomp_size))
                        } else {
                            None
                        };
                        buf.clear();
                        buf.try_reserve(uncomp_size).map_err(|_| {
                            format!("{}: not enough memory ({uncomp_size} bytes)", e.name)
                        })?;
                        let got =
                            unsafe { dec.deflate_decompress_raw(comp, buf.as_mut_ptr(), uncomp_size) }
                                .map_err(|err| format!("{}: {err}", e.name))?;
                        if got != uncomp_size {
                            return Err(format!(
                                "{}: size mismatch (directory says {uncomp_size}, data has {got})",
                                e.name
                            ));
                        }
                        let out = unsafe { std::slice::from_raw_parts(buf.as_ptr(), uncomp_size) };
                        if shared.test_only {
                            if check_crc && crc32(out) != e.crc32 {
                                return Err(format!("{}: CRC mismatch", e.name));
                            }
                        } else {
                            #[cfg(windows)]
                            {
                                if check_crc && out.len() >= FUSED_CRC_THRESHOLD {
                                    wrote = win_io::write_file_fast_fused_crc(
                                        out_ptr.unwrap(),
                                        out,
                                        shared.skip_existing,
                                        dos_time,
                                        e.crc32,
                                    )
                                    .map_err(|err| format!("{}: {err}", e.name))?;
                                } else {
                                    if check_crc && crc32(out) != e.crc32 {
                                        return Err(format!("{}: CRC mismatch", e.name));
                                    }
                                    wrote = win_io::write_file_fast(
                                        out_ptr.unwrap(),
                                        out,
                                        shared.skip_existing,
                                        dos_time,
                                    )
                                    .map_err(|err| format!("{}: {err}", e.name))?;
                                }
                            }
                            #[cfg(not(windows))]
                            {
                                if check_crc && crc32(out) != e.crc32 {
                                    return Err(format!("{}: CRC mismatch", e.name));
                                }
                                let p = out_path.as_ref().unwrap();
                                if shared.skip_existing && p.exists() {
                                    wrote = false;
                                } else {
                                    fs::write(p, out).map_err(|err| format!("{}: {err}", e.name))?;
                                }
                            }
                        }
                        if uncomp_size >= KEEP_BUF_LIMIT {
                            buf.shrink_to(0);
                        }
                    }
                }
            }
        }
        _ => {
            return Err(format!(
                "{}: unsupported compression method {method}",
                e.name
            ));
        }
    }

    #[cfg(unix)]
    if !shared.test_only && wrote {
        use std::os::unix::fs::PermissionsExt;
        let mode = e.unix_mode & 0o777;
        if mode != 0 {
            let _ = fs::set_permissions(out_path.as_ref().unwrap(), fs::Permissions::from_mode(mode));
        }
    }

    if shared.verbose {
        let tag = if !wrote {
            "skip"
        } else if e.aes.is_some() {
            "aes"
        } else if e.zipcrypto {
            "zipcry"
        } else if method == 0 {
            "store"
        } else {
            "deflate"
        };
        println!("  [{tag:<7}] {:>10}  {}", e.uncomp_size, e.name);
    }

    if wrote {
        shared.bytes.fetch_add(e.uncomp_size, Ordering::Relaxed);
        shared.files.fetch_add(1, Ordering::Relaxed);
    } else {
        shared.skipped.fetch_add(1, Ordering::Relaxed);
    }
    Ok(())
}

/// Built-in self-benchmark comparing `.zip`, `.tar.zst`, `.tar.gz`, and `.7z`.
fn run_bench(max_cores: usize) -> Result<(), String> {
    let dir = env::temp_dir().join(format!("rustzip_bench_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let src = dir.join("src");
    fs::create_dir_all(&src).map_err(|e| e.to_string())?;

    let base = b"pub fn process_record(id: u64, data: &[u8]) -> u32 { data.iter().fold(id as u32, |a, &b| a.wrapping_mul(31).wrapping_add(b as u32)) }\n";
    let mut chunk = Vec::with_capacity(base.len() * 500 + 2048);
    for _ in 0..500 {
        chunk.extend_from_slice(base);
    }
    for i in 0..2048u32 {
        chunk.push((i.wrapping_mul(2_654_435_761) >> 24) as u8);
    }
    let file_size = 32usize << 20;
    let mut buf = Vec::with_capacity(file_size);
    while buf.len() < file_size {
        let rem = (file_size - buf.len()).min(chunk.len());
        buf.extend_from_slice(&chunk[..rem]);
    }
    let n_files = 4usize;
    for i in 0..n_files {
        fs::write(src.join(format!("data_{i}.rs")), &buf).map_err(|e| e.to_string())?;
    }
    let total = (file_size * n_files) as u64;
    println!(
        "rustzip {VERSION} benchmark — {max_cores} threads, RAM budget {} MiB, dataset {} ({n_files} x 32 MB)\n",
        smart::dynamic_extract_budget_mb(),
        human(total)
    );
    println!("{:<12} {:>10} {:>12} {:>10} {:>12} {:>10}", "Format", "Compress", "Comp Speed", "Size", "Extract", "Ext Speed");
    println!("{}", "-".repeat(72));

    let ext = dir.join("ext");
    for (label, ext_name, kind, lvl) in [
        (".zip (auto)", "out.zip", ArchiveKind::Zip, 6),
        (".tar.zst", "out.tar.zst", ArchiveKind::TarZst, 3),
        (".tar.gz", "out.tar.gz", ArchiveKind::TarGz, 6),
        (".7z", "out.7z", ArchiveKind::SevenZ, 5),
    ] {
        let arc = dir.join(ext_name);
        let t0 = Instant::now();
        if kind == ArchiveKind::Zip {
            compress::run(CompressOpts {
                output: arc.clone(),
                inputs: vec![src.clone()],
                level: Level::Auto,
                jobs: max_cores,
                quiet: true,
                verbose: false,
                password: None,
            })?;
        } else {
            formats::compress_other(
                &arc,
                kind,
                std::slice::from_ref(&src),
                lvl,
                max_cores,
                None,
                true,
            )?;
        }
        let dt_c = t0.elapsed().as_secs_f64();
        let arc_sz = fs::metadata(&arc).map(|m| m.len()).unwrap_or(0);

        let _ = fs::remove_dir_all(&ext);
        let t1 = Instant::now();
        if kind == ArchiveKind::Zip {
            run_extract(
                ExtractOpts {
                    archive: arc.clone(),
                    dest: Some(ext.clone()),
                    jobs: None,
                    quiet: true,
                    verbose: false,
                    verify_crc: true,
                    skip_existing: false,
                    preserve_times: true,
                    password: None,
                    includes: Vec::new(),
                    excludes: Vec::new(),
                },
                false,
            )?;
        } else {
            formats::extract_other(&arc, kind, Some(&ext), None, false, false, true, max_cores, &[], &[])?;
        }
        let dt_x = t1.elapsed().as_secs_f64();
        let cs = human((total as f64 / dt_c) as u64) + "/s";
        let xs = human((total as f64 / dt_x) as u64) + "/s";
        println!("{:<12} {:>9.3}s {:>12} {:>10} {:>9.3}s {:>12}", label, dt_c, cs, human(arc_sz), dt_x, xs);
        let _ = fs::remove_file(&arc);
    }

    let _ = fs::remove_dir_all(&dir);
    Ok(())
}
