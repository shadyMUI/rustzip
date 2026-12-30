//! Fast Windows filesystem helpers using direct Win32 calls.
//!
//! Avoids per-file `PathBuf` allocations, skips `RtlDosPathNameToNtPathName_U`
//! via extended-length `\\?\` paths, preallocates large files, and writes in
//! 4 MiB chunks (over 12x faster than a single large `WriteFile` on NTFS).

use std::io;
use std::path::Path;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const CREATE_NEW: u32 = 1;
const CREATE_ALWAYS: u32 = 2;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const FILE_FLAG_SEQUENTIAL_SCAN: u32 = 0x0800_0000;
const FILE_SHARE_ALL: u32 = 0x01 | 0x02 | 0x04;
const PAGE_READWRITE: u32 = 0x04;
const FILE_MAP_WRITE: u32 = 0x0002;
const FILE_END_OF_FILE_INFO: i32 = 6;
const INVALID_HANDLE_VALUE: isize = -1;
const ERROR_FILE_EXISTS: i32 = 80;
const ERROR_ALREADY_EXISTS: i32 = 183;

/// Write chunk size that avoids Windows MM/NTFS slow path for large writes.
const WRITE_CHUNK: usize = 4 << 20;
/// Preallocate file size before writing for entries at or above this size.
const PREALLOC_THRESHOLD: usize = 64 << 10;

#[repr(C)]
struct FileEndOfFileInfo {
    end_of_file: i64,
}

#[repr(C)]
struct FileTime {
    low: u32,
    high: u32,
}

#[repr(C)]
struct MemoryStatusEx {
    length: u32,
    memory_load: u32,
    total_phys: u64,
    avail_phys: u64,
    total_page_file: u64,
    avail_page_file: u64,
    total_virtual: u64,
    avail_virtual: u64,
    avail_extended_virtual: u64,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sa: *const core::ffi::c_void,
        disp: u32,
        flags: u32,
        template: isize,
    ) -> isize;
    fn WriteFile(
        file: isize,
        buf: *const u8,
        len: u32,
        written: *mut u32,
        overlapped: *mut core::ffi::c_void,
    ) -> i32;
    fn CloseHandle(h: isize) -> i32;
    fn DeleteFileW(name: *const u16) -> i32;
    fn CreateFileMappingW(
        file: isize,
        sa: *const core::ffi::c_void,
        protect: u32,
        max_high: u32,
        max_low: u32,
        name: *const u16,
    ) -> isize;
    fn MapViewOfFile(
        mapping: isize,
        access: u32,
        off_high: u32,
        off_low: u32,
        bytes: usize,
    ) -> *mut u8;
    fn UnmapViewOfFile(addr: *const u8) -> i32;
    fn CreateDirectoryW(name: *const u16, sa: *const core::ffi::c_void) -> i32;
    fn SetFileInformationByHandle(
        file: isize,
        class: i32,
        info: *const core::ffi::c_void,
        size: u32,
    ) -> i32;
    fn DosDateTimeToFileTime(fat_date: u16, fat_time: u16, ft: *mut FileTime) -> i32;
    fn LocalFileTimeToFileTime(local: *const FileTime, utc: *mut FileTime) -> i32;
    fn SetFileTime(
        file: isize,
        creation: *const FileTime,
        last_access: *const FileTime,
        last_write: *const FileTime,
    ) -> i32;
    fn GlobalMemoryStatusEx(buf: *mut MemoryStatusEx) -> i32;
    fn GetLastError() -> u32;
}

/// Returns currently available physical RAM in bytes (0 on failure).
pub fn available_ram_bytes() -> u64 {
    let mut st = MemoryStatusEx {
        length: core::mem::size_of::<MemoryStatusEx>() as u32,
        memory_load: 0,
        total_phys: 0,
        avail_phys: 0,
        total_page_file: 0,
        avail_page_file: 0,
        total_virtual: 0,
        avail_virtual: 0,
        avail_extended_virtual: 0,
    };
    if unsafe { GlobalMemoryStatusEx(&mut st) } != 0 {
        st.avail_phys
    } else {
        0
    }
}

/// Reusable UTF-16 path buffer pre-seeded with `\\?\<abs_dest>\`.
pub struct WidePathBuf {
    buf: Vec<u16>,
    base_len: usize,
}

impl WidePathBuf {
    /// Builds a reusable buffer from an absolute destination directory path.
    pub fn from_dest(dest: &Path) -> Self {
        use std::os::windows::ffi::OsStrExt;
        let mut buf: Vec<u16> = Vec::with_capacity(260);
        let raw: Vec<u16> = dest.as_os_str().encode_wide().collect();

        // Add extended-length prefix so Windows skips path normalization and
        // accepts paths longer than MAX_PATH natively.
        if raw.starts_with(&[b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16]) {
            buf.extend_from_slice(&raw);
        } else if raw.starts_with(&[b'\\' as u16, b'\\' as u16]) {
            // UNC path: \\server\share -> \\?\UNC\server\share
            buf.extend_from_slice(&[
                b'\\' as u16,
                b'\\' as u16,
                b'?' as u16,
                b'\\' as u16,
                b'U' as u16,
                b'N' as u16,
                b'C' as u16,
                b'\\' as u16,
            ]);
            buf.extend_from_slice(&raw[2..]);
        } else {
            buf.extend_from_slice(&[b'\\' as u16, b'\\' as u16, b'?' as u16, b'\\' as u16]);
            buf.extend_from_slice(&raw);
        }

        // Normalize any `/` to `\` in the prefix and ensure one trailing `\`.
        for c in &mut buf {
            if *c == b'/' as u16 {
                *c = b'\\' as u16;
            }
        }
        while buf.last() == Some(&(b'\\' as u16)) {
            buf.pop();
        }
        buf.push(b'\\' as u16);

        let base_len = buf.len();
        WidePathBuf { buf, base_len }
    }

    pub fn clone_base(&self) -> Self {
        let mut buf = Vec::with_capacity(self.base_len + 256);
        buf.extend_from_slice(&self.buf[..self.base_len]);
        WidePathBuf {
            buf,
            base_len: self.base_len,
        }
    }

    /// Sets the relative path (normalized with `/` separators) into the buffer
    /// as a NUL-terminated UTF-16 string with `\` separators.
    #[inline]
    pub fn set_rel(&mut self, rel: &str) -> *const u16 {
        self.buf.truncate(self.base_len);
        self.buf.reserve(rel.len() + 1);
        if rel.is_ascii() {
            for &b in rel.as_bytes() {
                self.buf.push(if b == b'/' { b'\\' as u16 } else { b as u16 });
            }
        } else {
            for ch in rel.chars() {
                if ch == '/' {
                    self.buf.push(b'\\' as u16);
                } else {
                    let mut tmp = [0u16; 2];
                    self.buf.extend_from_slice(ch.encode_utf16(&mut tmp));
                }
            }
        }
        self.buf.push(0);
        self.buf.as_ptr()
    }

    /// Creates a single directory (ignoring `ERROR_ALREADY_EXISTS`).
    /// Caller must ensure any parent directories already exist.
    #[inline]
    pub fn create_dir(&mut self, rel: &str) -> io::Result<()> {
        let ptr = self.set_rel(rel);
        // SAFETY: `ptr` is valid and NUL-terminated for the duration of the call.
        let ok = unsafe { CreateDirectoryW(ptr, core::ptr::null()) };
        if ok != 0 {
            return Ok(());
        }
        let err = unsafe { GetLastError() } as i32;
        if err == ERROR_ALREADY_EXISTS {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(err))
        }
    }
}

/// Writes `data` to the file at `path_ptr`, preallocating large files and
/// writing in 4 MiB chunks to avoid the slow Windows large-`WriteFile` path.
/// Returns `Ok(true)` if written, or `Ok(false)` if skipped because it existed.
#[inline]
pub fn write_file_fast(
    path_ptr: *const u16,
    data: &[u8],
    skip_existing: bool,
    dos_time: Option<(u16, u16)>,
) -> io::Result<bool> {
    let disp = if skip_existing { CREATE_NEW } else { CREATE_ALWAYS };
    // SAFETY: `path_ptr` is a valid NUL-terminated UTF-16 path.
    let h = unsafe {
        CreateFileW(
            path_ptr,
            GENERIC_WRITE,
            FILE_SHARE_ALL,
            core::ptr::null(),
            disp,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
            0,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() } as i32;
        if skip_existing && (err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS) {
            return Ok(false);
        }
        return Err(io::Error::from_raw_os_error(err));
    }

    match write_handle(h, data) {
        Ok(()) => {
            if let Some((date, time)) = dos_time {
                set_file_time_dos(h, date, time);
            }
            unsafe { CloseHandle(h) };
            Ok(true)
        }
        Err(err) => {
            unsafe {
                CloseHandle(h);
                DeleteFileW(path_ptr);
            }
            Err(err)
        }
    }
}

/// Writes `data` in 4 MiB chunks while computing CRC32 over each chunk while it
/// is still hot in CPU cache (single pass over DRAM/page cache). If
/// `expected_crc` does not match, deletes the output file and returns an error.
/// Returns `Ok(true)` if written, or `Ok(false)` if skipped because it existed.
#[inline]
pub fn write_file_fast_fused_crc(
    path_ptr: *const u16,
    data: &[u8],
    skip_existing: bool,
    dos_time: Option<(u16, u16)>,
    expected_crc: u32,
) -> Result<bool, String> {
    let disp = if skip_existing { CREATE_NEW } else { CREATE_ALWAYS };
    // SAFETY: `path_ptr` is a valid NUL-terminated UTF-16 path.
    let h = unsafe {
        CreateFileW(
            path_ptr,
            GENERIC_WRITE,
            FILE_SHARE_ALL,
            core::ptr::null(),
            disp,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
            0,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() } as i32;
        if skip_existing && (err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS) {
            return Ok(false);
        }
        return Err(io::Error::from_raw_os_error(err).to_string());
    }

    let mut running_crc = 0u32;
    let res = write_handle_crc(h, data, &mut running_crc);
    let crc_ok = running_crc == expected_crc;
    if res.is_ok()
        && crc_ok
        && let Some((date, time)) = dos_time
    {
        set_file_time_dos(h, date, time);
    }
    unsafe { CloseHandle(h) };
    if let Err(err) = res {
        unsafe { DeleteFileW(path_ptr) };
        return Err(err.to_string());
    }
    if !crc_ok {
        unsafe { DeleteFileW(path_ptr) };
        return Err("CRC mismatch".into());
    }
    Ok(true)
}

#[inline]
fn write_handle_crc(h: isize, data: &[u8], running_crc: &mut u32) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    if data.len() >= PREALLOC_THRESHOLD {
        let info = FileEndOfFileInfo {
            end_of_file: data.len() as i64,
        };
        unsafe {
            SetFileInformationByHandle(
                h,
                FILE_END_OF_FILE_INFO,
                &info as *const FileEndOfFileInfo as *const core::ffi::c_void,
                core::mem::size_of::<FileEndOfFileInfo>() as u32,
            );
        }
    }

    let mut crc = *running_crc;
    let mut off = 0usize;
    while off < data.len() {
        let n = (data.len() - off).min(WRITE_CHUNK);
        let ptr = unsafe { data.as_ptr().add(off) };
        crc = unsafe {
            libdeflate_sys::libdeflate_crc32(crc, ptr as *const core::ffi::c_void, n)
        };
        let mut written = 0u32;
        let ok = unsafe { WriteFile(h, ptr, n as u32, &mut written, core::ptr::null_mut()) };
        if ok == 0 {
            return Err(io::Error::from_raw_os_error(unsafe { GetLastError() } as i32));
        }
        if written == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        off += written as usize;
        if written as usize != n {
            // Rare partial write fallback: handle remainder without double-CRCing.
            let mut rem_off = written as usize;
            while rem_off < n {
                let rn = (n - rem_off) as u32;
                let mut rw = 0u32;
                let rok = unsafe {
                    WriteFile(h, ptr.add(rem_off), rn, &mut rw, core::ptr::null_mut())
                };
                if rok == 0 {
                    return Err(io::Error::from_raw_os_error(unsafe { GetLastError() } as i32));
                }
                if rw == 0 {
                    return Err(io::Error::from(io::ErrorKind::WriteZero));
                }
                rem_off += rw as usize;
            }
            off = off - written as usize + n;
        }
    }
    *running_crc = crc;
    Ok(())
}

/// Maps the output file of `uncomp_size` bytes directly into memory and invokes
/// `fill(out_ptr, uncomp_size)` to decompress straight into OS file cache with
/// zero intermediate user-space buffer and zero `WriteFile` copy.
/// Verifies `expected_crc` if `Some(...)` and deletes the file on any failure.
pub fn write_via_mmap<F>(
    path_ptr: *const u16,
    uncomp_size: usize,
    skip_existing: bool,
    dos_time: Option<(u16, u16)>,
    expected_crc: Option<u32>,
    fill: F,
) -> Result<bool, String>
where
    F: FnOnce(*mut u8, usize) -> Result<usize, String>,
{
    let disp = if skip_existing { CREATE_NEW } else { CREATE_ALWAYS };
    let h = unsafe {
        CreateFileW(
            path_ptr,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_ALL,
            core::ptr::null(),
            disp,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
            0,
        )
    };
    if h == INVALID_HANDLE_VALUE {
        let err = unsafe { GetLastError() } as i32;
        if skip_existing && (err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS) {
            return Ok(false);
        }
        return Err(io::Error::from_raw_os_error(err).to_string());
    }

    let info = FileEndOfFileInfo {
        end_of_file: uncomp_size as i64,
    };
    let ok_eof = unsafe {
        SetFileInformationByHandle(
            h,
            FILE_END_OF_FILE_INFO,
            &info as *const FileEndOfFileInfo as *const core::ffi::c_void,
            core::mem::size_of::<FileEndOfFileInfo>() as u32,
        )
    };
    if ok_eof == 0 {
        let err = io::Error::from_raw_os_error(unsafe { GetLastError() } as i32);
        unsafe {
            CloseHandle(h);
            DeleteFileW(path_ptr);
        }
        return Err(err.to_string());
    }

    let mapping = unsafe {
        CreateFileMappingW(h, core::ptr::null(), PAGE_READWRITE, 0, 0, core::ptr::null())
    };
    if mapping == 0 {
        let err = io::Error::from_raw_os_error(unsafe { GetLastError() } as i32);
        unsafe {
            CloseHandle(h);
            DeleteFileW(path_ptr);
        }
        return Err(err.to_string());
    }

    let view = unsafe { MapViewOfFile(mapping, FILE_MAP_WRITE, 0, 0, uncomp_size) };
    if view.is_null() {
        let err = io::Error::from_raw_os_error(unsafe { GetLastError() } as i32);
        unsafe {
            CloseHandle(mapping);
            CloseHandle(h);
            DeleteFileW(path_ptr);
        }
        return Err(err.to_string());
    }

    let fill_res = fill(view, uncomp_size);
    let check_res = match fill_res {
        Ok(got) if got != uncomp_size => Err(format!(
            "size mismatch (directory says {uncomp_size}, data has {got})"
        )),
        Ok(_) => {
            if let Some(exp) = expected_crc {
                let got_crc = unsafe {
                    libdeflate_sys::libdeflate_crc32(
                        0,
                        view as *const core::ffi::c_void,
                        uncomp_size,
                    )
                };
                if got_crc != exp {
                    Err("CRC mismatch".into())
                } else {
                    Ok(())
                }
            } else {
                Ok(())
            }
        }
        Err(e) => Err(e),
    };

    unsafe {
        UnmapViewOfFile(view);
        CloseHandle(mapping);
    }
    match check_res {
        Ok(()) => {
            if let Some((date, time)) = dos_time {
                set_file_time_dos(h, date, time);
            }
            unsafe { CloseHandle(h) };
            Ok(true)
        }
        Err(err) => {
            unsafe {
                CloseHandle(h);
                DeleteFileW(path_ptr);
            }
            Err(err)
        }
    }
}

/// Creates or truncates an empty file at `path_ptr`.
#[inline]
pub fn create_empty_file_fast(
    path_ptr: *const u16,
    skip_existing: bool,
    dos_time: Option<(u16, u16)>,
) -> io::Result<bool> {
    write_file_fast(path_ptr, &[], skip_existing, dos_time)
}

/// Streaming Win32 file writer with `\\?\` path support, optional preallocation,
/// 4 MiB chunked `WriteFile`, and automatic partial-file cleanup on error/drop.
pub struct WinFastWriter {
    handle: isize,
    path_wide: Vec<u16>,
    committed: bool,
}

impl WinFastWriter {
    /// Opens/creates a file at `path_ptr` (NUL-terminated UTF-16).
    /// Returns `Ok(None)` if `skip_existing` is true and the file already exists.
    pub fn create_wide(
        path_ptr: *const u16,
        prealloc_size: Option<u64>,
        skip_existing: bool,
    ) -> io::Result<Option<Self>> {
        let disp = if skip_existing { CREATE_NEW } else { CREATE_ALWAYS };
        let h = unsafe {
            CreateFileW(
                path_ptr,
                GENERIC_WRITE,
                FILE_SHARE_ALL,
                core::ptr::null(),
                disp,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
                0,
            )
        };
        if h == INVALID_HANDLE_VALUE {
            let err = unsafe { GetLastError() } as i32;
            if skip_existing && (err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS) {
                return Ok(None);
            }
            return Err(io::Error::from_raw_os_error(err));
        }

        if let Some(sz) = prealloc_size
            && sz >= PREALLOC_THRESHOLD as u64
            && sz <= i64::MAX as u64
        {
            let info = FileEndOfFileInfo {
                end_of_file: sz as i64,
            };
            unsafe {
                SetFileInformationByHandle(
                    h,
                    FILE_END_OF_FILE_INFO,
                    &info as *const FileEndOfFileInfo as *const core::ffi::c_void,
                    core::mem::size_of::<FileEndOfFileInfo>() as u32,
                );
            }
        }

        // Copy the NUL-terminated path so Drop can safely delete on abort even
        // after the caller's reusable WidePathBuf moves on.
        let mut len = 0usize;
        unsafe {
            while *path_ptr.add(len) != 0 {
                len += 1;
            }
        }
        let mut path_wide = Vec::with_capacity(len + 1);
        unsafe {
            path_wide.extend_from_slice(core::slice::from_raw_parts(path_ptr, len + 1));
        }

        Ok(Some(WinFastWriter {
            handle: h,
            path_wide,
            committed: false,
        }))
    }

    /// Opens/creates a file from an arbitrary `Path` (resolving to `\\?\` when possible).
    pub fn create_path(
        path: &Path,
        prealloc_size: Option<u64>,
        skip_existing: bool,
    ) -> io::Result<Option<Self>> {
        let abs = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()?.join(path)
        };
        let parent = abs.parent().unwrap_or_else(|| Path::new("."));
        let fname = abs
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid output file path"))?;
        let mut wp = WidePathBuf::from_dest(parent);
        let ptr = wp.set_rel(&fname.to_string_lossy());
        Self::create_wide(ptr, prealloc_size, skip_existing)
    }

    /// Marks the file complete and closes its handle without deleting it.
    pub fn finish(mut self) -> io::Result<()> {
        self.committed = true;
        if self.handle != INVALID_HANDLE_VALUE {
            let h = self.handle;
            self.handle = INVALID_HANDLE_VALUE;
            unsafe { CloseHandle(h) };
        }
        Ok(())
    }
}

impl io::Write for WinFastWriter {
    #[inline]
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }
        let mut off = 0usize;
        while off < data.len() {
            let n = (data.len() - off).min(WRITE_CHUNK) as u32;
            let mut written = 0u32;
            let ok = unsafe {
                WriteFile(
                    self.handle,
                    data.as_ptr().add(off),
                    n,
                    &mut written,
                    core::ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(io::Error::from_raw_os_error(unsafe { GetLastError() } as i32));
            }
            if written == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            off += written as usize;
        }
        Ok(data.len())
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for WinFastWriter {
    fn drop(&mut self) {
        if self.handle != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.handle) };
            self.handle = INVALID_HANDLE_VALUE;
        }
        if !self.committed && !self.path_wide.is_empty() {
            unsafe { DeleteFileW(self.path_wide.as_ptr()) };
        }
    }
}

#[inline]
fn set_file_time_dos(h: isize, dos_date: u16, dos_time: u16) {
    if dos_date == 0 {
        return;
    }
    let mut local_ft = FileTime { low: 0, high: 0 };
    let mut utc_ft = FileTime { low: 0, high: 0 };
    unsafe {
        if DosDateTimeToFileTime(dos_date, dos_time, &mut local_ft) != 0
            && LocalFileTimeToFileTime(&local_ft, &mut utc_ft) != 0
        {
            SetFileTime(h, core::ptr::null(), core::ptr::null(), &utc_ft);
        }
    }
}

/// Writes `data` to an open raw handle in 4 MiB chunks.
#[inline]
pub fn write_raw_chunked(file: &std::fs::File, data: &[u8]) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    let h = file.as_raw_handle() as isize;
    let mut off = 0usize;
    while off < data.len() {
        let n = (data.len() - off).min(WRITE_CHUNK) as u32;
        let mut written = 0u32;
        let ok = unsafe {
            WriteFile(
                h,
                data.as_ptr().add(off),
                n,
                &mut written,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::from_raw_os_error(unsafe { GetLastError() } as i32));
        }
        if written == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        off += written as usize;
    }
    Ok(())
}

#[inline]
fn write_handle(h: isize, data: &[u8]) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    if data.len() >= PREALLOC_THRESHOLD {
        let info = FileEndOfFileInfo {
            end_of_file: data.len() as i64,
        };
        // Best-effort preallocation; ignore failure and proceed to WriteFile.
        unsafe {
            SetFileInformationByHandle(
                h,
                FILE_END_OF_FILE_INFO,
                &info as *const FileEndOfFileInfo as *const core::ffi::c_void,
                core::mem::size_of::<FileEndOfFileInfo>() as u32,
            );
        }
    }

    let mut off = 0usize;
    while off < data.len() {
        let n = (data.len() - off).min(WRITE_CHUNK) as u32;
        let mut written = 0u32;
        let ok = unsafe {
            WriteFile(
                h,
                data.as_ptr().add(off),
                n,
                &mut written,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(io::Error::from_raw_os_error(unsafe { GetLastError() } as i32));
        }
        if written == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        off += written as usize;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fused_crc_verifies_and_deletes_on_mismatch() {
        let dir = std::env::temp_dir().join(format!("rz_fused_unit_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let data = b"hello fused CRC32 write check!".repeat(1000);
        let good_crc = libdeflater::crc32(&data);

        let mut wp = WidePathBuf::from_dest(&dir);
        let ok_ptr = wp.set_rel("good.bin");
        assert!(write_file_fast_fused_crc(ok_ptr, &data, false, None, good_crc).unwrap());
        assert_eq!(std::fs::read(dir.join("good.bin")).unwrap(), data);

        let bad_ptr = wp.set_rel("bad.bin");
        let res = write_file_fast_fused_crc(bad_ptr, &data, false, None, good_crc ^ 0xFFFF);
        assert!(res.is_err());
        assert!(!dir.join("bad.bin").exists(), "corrupt file must be deleted");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
