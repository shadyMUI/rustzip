//! Minimal, fast parser for the ZIP central directory.
//!
//! Supports stored and deflate entries and the Zip64 extensions.
//! Entries are read straight from the memory-mapped archive; clean UTF-8 entry
//! names are borrowed without allocation.

use std::borrow::Cow;
use std::collections::HashSet;
use std::hash::{BuildHasherDefault, Hasher};

/// Fast non-cryptographic hasher (FxHash) for internal lookup sets.
#[derive(Default)]
pub struct FxHasher(u64);

impl Hasher for FxHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        const K: u64 = 0x517c_c1b7_2722_0a95;
        let mut h = self.0;
        while bytes.len() >= 8 {
            let word = u64::from_ne_bytes(bytes[..8].try_into().unwrap());
            h = (h.rotate_left(5) ^ word).wrapping_mul(K);
            bytes = &bytes[8..];
        }
        if bytes.len() >= 4 {
            let word = u32::from_ne_bytes(bytes[..4].try_into().unwrap()) as u64;
            h = (h.rotate_left(5) ^ word).wrapping_mul(K);
            bytes = &bytes[4..];
        }
        if bytes.len() >= 2 {
            let word = u16::from_ne_bytes(bytes[..2].try_into().unwrap()) as u64;
            h = (h.rotate_left(5) ^ word).wrapping_mul(K);
            bytes = &bytes[2..];
        }
        if !bytes.is_empty() {
            h = (h.rotate_left(5) ^ bytes[0] as u64).wrapping_mul(K);
        }
        self.0 = h;
    }
}

pub type FxHashSet<T> = HashSet<T, BuildHasherDefault<FxHasher>>;

pub struct Archive<'a> {
    pub entries: Vec<Entry<'a>>,
}

pub struct Entry<'a> {
    /// Normalized relative path, always with `/` separators.
    pub name: Cow<'a, str>,
    pub method: u16,
    pub dos_time: u16,
    pub dos_date: u16,
    pub crc32: u32,
    pub comp_size: u64,
    pub uncomp_size: u64,
    /// Offset of the local file header.
    pub local_offset: u64,
    pub is_dir: bool,
    pub aes: Option<crate::crypto::AesExtra>,
    pub zipcrypto: bool,
    pub has_data_desc: bool,
    #[cfg_attr(not(unix), allow(dead_code))]
    pub unix_mode: u32,
}

const TRUNC: &str = "truncated central directory";

/// Cursor over a byte slice; every read is bounds-checked and returns `None`
/// on truncated input instead of panicking.
struct Cur<'a> {
    d: &'a [u8],
    p: usize,
}

impl<'a> Cur<'a> {
    #[inline]
    fn new(d: &'a [u8]) -> Self {
        Cur { d, p: 0 }
    }

    #[inline]
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.p.checked_add(n)?;
        if end > self.d.len() {
            return None;
        }
        let s = &self.d[self.p..end];
        self.p = end;
        Some(s)
    }

    #[inline]
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    #[inline]
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    #[inline]
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    let len = data.len();
    if len < 22 {
        return None;
    }
    let min = len.saturating_sub(22 + 0xFFFF);
    let mut pos = len - 22;
    loop {
        if &data[pos..pos + 4] == b"PK\x05\x06" {
            let comment_len = u16::from_le_bytes([data[pos + 20], data[pos + 21]]) as usize;
            if pos + 22 + comment_len == len {
                return Some(pos);
            }
        }
        if pos == min {
            return None;
        }
        pos -= 1;
    }
}

/// Returns the Zip64 end-of-central-directory record, if the locator is present.
fn zip64_eocd(data: &[u8], eocd: usize) -> Option<&[u8]> {
    let loc = eocd.checked_sub(20)?;
    if &data[loc..loc + 4] != b"PK\x06\x07" {
        return None;
    }
    let off = usize::try_from(u64::from_le_bytes(data[loc + 8..loc + 16].try_into().ok()?)).ok()?;
    let end = off.checked_add(56)?;
    if end > data.len() || &data[off..off + 4] != b"PK\x06\x06" {
        return None;
    }
    Some(&data[off..end])
}

pub fn parse<'a>(data: &'a [u8]) -> Result<Archive<'a>, String> {
    let eocd = find_eocd(data).ok_or_else(|| {
        if let Some(fmt) = crate::smart::detect_archive_format(data) {
            format!("not a ZIP archive (detected {fmt})")
        } else {
            "not a ZIP file (no end-of-central-directory record)".into()
        }
    })?;

    let mut c = Cur::new(&data[eocd + 4..]);
    let disk = c.u16().ok_or(TRUNC)?;
    let cd_disk = c.u16().ok_or(TRUNC)?;
    let _entries_disk = c.u16().ok_or(TRUNC)?;
    let mut n_entries = c.u16().ok_or(TRUNC)? as u64;
    let mut cd_size = c.u32().ok_or(TRUNC)? as u64;
    let mut cd_offset = c.u32().ok_or(TRUNC)? as u64;
    let _comment_len = c.u16().ok_or(TRUNC)?;
    let mut multi_volume = disk != 0 || cd_disk != 0;

    if let Some(z64) = zip64_eocd(data, eocd) {
        let mut z = Cur::new(z64);
        let _sig = z.u32().ok_or(TRUNC)?;
        let _record_size = z.u64().ok_or(TRUNC)?;
        let _made_by = z.u16().ok_or(TRUNC)?;
        let _needed = z.u16().ok_or(TRUNC)?;
        let z_disk = z.u32().ok_or(TRUNC)?;
        let z_cd_disk = z.u32().ok_or(TRUNC)?;
        let _z_entries_disk = z.u64().ok_or(TRUNC)?;
        n_entries = z.u64().ok_or(TRUNC)?;
        cd_size = z.u64().ok_or(TRUNC)?;
        cd_offset = z.u64().ok_or(TRUNC)?;
        multi_volume = z_disk != 0 || z_cd_disk != 0;
    }
    if multi_volume {
        return Err("multi-volume ZIP archives are not supported".into());
    }

    let cd_start = usize::try_from(cd_offset).map_err(|_| "invalid central directory offset")?;
    let cd_len = usize::try_from(cd_size).map_err(|_| "invalid central directory size")?;
    let cd_end = cd_start
        .checked_add(cd_len)
        .filter(|&end| end <= data.len())
        .ok_or("central directory is outside the file")?;

    // Every central directory record is at least 46 bytes.
    let cap = n_entries.min(cd_size / 46) as usize;
    let mut entries: Vec<Entry<'a>> = Vec::with_capacity(cap);
    let mut c = Cur::new(&data[cd_start..cd_end]);

    for _ in 0..n_entries {
        if c.take(4).ok_or(TRUNC)? != b"PK\x01\x02" {
            return Err("bad central directory entry".into());
        }
        let made_by = c.u16().ok_or(TRUNC)?;
        let _needed = c.u16().ok_or(TRUNC)?;
        let flags = c.u16().ok_or(TRUNC)?;
        let method = c.u16().ok_or(TRUNC)?;
        let dos_time = c.u16().ok_or(TRUNC)?;
        let dos_date = c.u16().ok_or(TRUNC)?;
        let crc = c.u32().ok_or(TRUNC)?;
        let comp32 = c.u32().ok_or(TRUNC)?;
        let uncomp32 = c.u32().ok_or(TRUNC)?;
        let name_len = c.u16().ok_or(TRUNC)? as usize;
        let extra_len = c.u16().ok_or(TRUNC)? as usize;
        let comment_len = c.u16().ok_or(TRUNC)? as usize;
        let _disk_start = c.u16().ok_or(TRUNC)?;
        let _internal = c.u16().ok_or(TRUNC)?;
        let external = c.u32().ok_or(TRUNC)?;
        let offset32 = c.u32().ok_or(TRUNC)?;
        let name_raw = c.take(name_len).ok_or(TRUNC)?;
        let extra = c.take(extra_len).ok_or(TRUNC)?;
        let _comment = c.take(comment_len).ok_or(TRUNC)?;

        // Parse Zip64 (0x0001) and WinZip AES (0x9901) extra fields when present.
        let mut uncomp = uncomp32 as u64;
        let mut comp = comp32 as u64;
        let mut offset = offset32 as u64;
        let mut aes_extra: Option<crate::crypto::AesExtra> = None;
        let need_z64 = uncomp32 == 0xFFFF_FFFF || comp32 == 0xFFFF_FFFF || offset32 == 0xFFFF_FFFF;
        let need_aes = method == crate::crypto::AES_METHOD;
        if need_z64 || need_aes {
            let mut e = 0usize;
            let mut found_z64 = false;
            while e + 4 <= extra.len() {
                let id = u16::from_le_bytes([extra[e], extra[e + 1]]);
                let sz = u16::from_le_bytes([extra[e + 2], extra[e + 3]]) as usize;
                e += 4;
                let body = extra.get(e..e + sz).ok_or("truncated extra field")?;
                e += sz;
                if id == 0x0001 && need_z64 {
                    let mut z = Cur::new(body);
                    if uncomp32 == 0xFFFF_FFFF {
                        uncomp = z.u64().ok_or("truncated Zip64 extra field")?;
                    }
                    if comp32 == 0xFFFF_FFFF {
                        comp = z.u64().ok_or("truncated Zip64 extra field")?;
                    }
                    if offset32 == 0xFFFF_FFFF {
                        offset = z.u64().ok_or("truncated Zip64 extra field")?;
                    }
                    found_z64 = true;
                } else if id == crate::crypto::AES_EXTRA_ID && body.len() >= 7 {
                    let vendor_version = u16::from_le_bytes([body[0], body[1]]);
                    if &body[2..4] == b"AE" {
                        let strength = body[4];
                        let actual_method = u16::from_le_bytes([body[5], body[6]]);
                        aes_extra = Some(crate::crypto::AesExtra {
                            vendor_version,
                            strength,
                            actual_method,
                        });
                    }
                }
            }
            if need_z64 && !found_z64 {
                return Err("missing Zip64 extra field".into());
            }
        }

        let is_encrypted = flags & 1 != 0;
        let has_data_desc = flags & 0x0008 != 0;
        let is_zipcrypto = is_encrypted && (!need_aes || aes_extra.is_none());
        if method != 0 && method != 8 && !need_aes {
            return Err(format!(
                "unsupported compression method {method}: {}",
                String::from_utf8_lossy(name_raw)
            ));
        }

        let raw: Cow<'a, str> = if flags & 0x0800 != 0 {
            String::from_utf8_lossy(name_raw)
        } else {
            match std::str::from_utf8(name_raw) {
                Ok(s) => Cow::Borrowed(s),
                Err(_) => Cow::Owned(decode_cp437(name_raw)),
            }
        };
        let unix_mode = if made_by >> 8 == 3 { external >> 16 } else { 0 };
        let is_dir = raw.ends_with('/')
            || raw.ends_with('\\')
            || (unix_mode & 0xF000) == 0x4000;
        let name = normalize_cow(raw)
            .map_err(|why| format!("unsafe entry name: {why}"))?;
        if name.is_empty() {
            if is_dir {
                continue; // entry for the archive root, e.g. "./"
            }
            return Err("invalid empty entry name".into());
        }

        entries.push(Entry {
            name,
            method,
            dos_time,
            dos_date,
            crc32: crc,
            comp_size: comp,
            uncomp_size: uncomp,
            local_offset: offset,
            is_dir,
            aes: aes_extra,
            zipcrypto: is_zipcrypto,
            has_data_desc,
            unix_mode,
        });
    }

    // Duplicate names: keep only the last entry, as an overwriting extractor would.
    let mut has_dup = false;
    {
        let mut names: FxHashSet<&str> = FxHashSet::with_capacity_and_hasher(
            entries.len(),
            BuildHasherDefault::default(),
        );
        for e in &entries {
            if !names.insert(e.name.as_ref()) {
                has_dup = true;
                break;
            }
        }
    }
    if !has_dup {
        return Ok(Archive { entries });
    }
    let mut seen_owned: FxHashSet<String> = FxHashSet::with_capacity_and_hasher(
        entries.len(),
        BuildHasherDefault::default(),
    );
    let mut kept: Vec<Entry<'a>> = Vec::with_capacity(entries.len());
    for e in entries.into_iter().rev() {
        if !seen_owned.contains(e.name.as_ref()) {
            seen_owned.insert(e.name.clone().into_owned());
            kept.push(e);
        }
    }
    kept.reverse();
    Ok(Archive { entries: kept })
}

/// Computes where the entry's compressed data starts by reading its local header.
#[inline]
pub fn data_offset(data: &[u8], e: &Entry) -> Result<usize, String> {
    let off = usize::try_from(e.local_offset)
        .map_err(|_| format!("{}: invalid local header offset", e.name))?;
    let hdr_end = off
        .checked_add(30)
        .filter(|&end| end <= data.len())
        .ok_or_else(|| format!("{}: bad local file header", e.name))?;
    if &data[off..off + 4] != b"PK\x03\x04" {
        return Err(format!("{}: bad local file header", e.name));
    }
    let nlen = u16::from_le_bytes([data[off + 26], data[off + 27]]) as usize;
    let elen = u16::from_le_bytes([data[off + 28], data[off + 29]]) as usize;
    let start = hdr_end
        .checked_add(nlen)
        .and_then(|v| v.checked_add(elen))
        .filter(|&v| v <= data.len())
        .ok_or_else(|| format!("{}: bad local file header", e.name))?;
    Ok(start)
}

/// Fast-path validation for already-normalized relative paths.
#[inline]
fn is_already_clean(s: &str) -> bool {
    if s.is_empty() || s.starts_with('/') || s.ends_with('/') {
        return false;
    }
    let bytes = s.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\\' {
            return false;
        }
        if b < 0x20 || matches!(b, b':' | b'<' | b'>' | b'"' | b'|' | b'?' | b'*') {
            return false;
        }
        if b == b'/' {
            let part = &s[start..i];
            if !is_clean_part(part) {
                return false;
            }
            start = i + 1;
        }
    }
    is_clean_part(&s[start..])
}

#[inline]
fn is_clean_part(part: &str) -> bool {
    if part.is_empty() || part == "." || part == ".." {
        return false;
    }
    if part.ends_with('.') || part.ends_with(' ') || is_reserved_device(part) {
        return false;
    }
    true
}

fn normalize_cow<'a>(raw: Cow<'a, str>) -> Result<Cow<'a, str>, &'static str> {
    if is_already_clean(&raw) {
        return Ok(raw);
    }
    Ok(Cow::Owned(normalize_name(&raw)?))
}

/// Turns an archive path into a safe relative path, or explains why it is unsafe.
///
/// Rejects absolute paths, UNC prefixes (`\\?\`), drive/stream separators (`:`),
/// `..` components, illegal Windows characters, and reserved device names on all
/// platforms for consistent cross-platform security.
pub fn normalize_name(raw: &str) -> Result<String, &'static str> {
    if raw.starts_with('/') || raw.starts_with('\\') {
        return Err("absolute path");
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in raw.split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return Err("path traversal");
        }
        // Windows silently strips trailing dots and spaces, so strip them first.
        let trimmed = part.trim_end_matches(['.', ' ']);
        if trimmed.is_empty() {
            continue;
        }
        if trimmed == ".." {
            return Err("path traversal");
        }
        if trimmed.contains(':') {
            return Err("drive or stream separator in name");
        }
        if trimmed
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err("illegal character in name");
        }
        if is_reserved_device(trimmed) {
            return Err("reserved Windows device name");
        }
        parts.push(trimmed);
    }
    Ok(parts.join("/"))
}

#[inline]
fn is_reserved_device(part: &str) -> bool {
    let bytes = part.as_bytes();
    let stem_len = bytes.iter().position(|&b| b == b'.').unwrap_or(bytes.len());
    let mut stem = &bytes[..stem_len];
    while stem.last() == Some(&b' ') {
        stem = &stem[..stem.len() - 1];
    }
    match stem.len() {
        3 => {
            stem.eq_ignore_ascii_case(b"CON")
                || stem.eq_ignore_ascii_case(b"PRN")
                || stem.eq_ignore_ascii_case(b"AUX")
                || stem.eq_ignore_ascii_case(b"NUL")
        }
        4 => {
            (stem[..3].eq_ignore_ascii_case(b"COM") || stem[..3].eq_ignore_ascii_case(b"LPT"))
                && stem[3].is_ascii_digit()
                && stem[3] != b'0'
        }
        _ => false,
    }
}

/// Decodes the IBM code page 437, the ZIP default for names without the UTF-8 flag.
fn decode_cp437(bytes: &[u8]) -> String {
    const HIGH: [char; 128] = [
        'Ç', 'ü', 'é', 'â', 'ä', 'à', 'å', 'ç', 'ê', 'ë', 'è', 'ï', 'î', 'ì', 'Ä', 'Å',
        'É', 'æ', 'Æ', 'ô', 'ö', 'ò', 'û', 'ù', 'ÿ', 'Ö', 'Ü', '¢', '£', '¥', '₧', 'ƒ',
        'á', 'í', 'ó', 'ú', 'ñ', 'Ñ', 'ª', 'º', '¿', '⌐', '¬', '½', '¼', '¡', '«', '»',
        '░', '▒', '▓', '│', '┤', '╡', '╢', '╖', '╕', '╣', '║', '╗', '╝', '╜', '╛', '┐',
        '└', '┴', '┬', '├', '─', '┼', '╞', '╟', '╚', '╔', '╩', '╦', '╠', '═', '╬', '╧',
        '╨', '╤', '╥', '╙', '╘', '╒', '╓', '╫', '╪', '┘', '┌', '█', '▄', '▌', '▐', '▀',
        'α', 'ß', 'Γ', 'π', 'Σ', 'σ', 'µ', 'τ', 'Φ', 'Θ', 'Ω', 'δ', '∞', 'φ', 'ε', '∩',
        '≡', '±', '≥', '≤', '⌠', '⌡', '÷', '≈', '°', '∙', '·', '√', 'ⁿ', '²', '■', '\u{a0}',
    ];
    bytes
        .iter()
        .map(|&b| {
            if b < 0x80 {
                b as char
            } else {
                HIGH[(b - 0x80) as usize]
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_safe_paths() {
        assert_eq!(normalize_name("a/./b\\c.txt").unwrap(), "a/b/c.txt");
        assert_eq!(normalize_name("./").unwrap(), "");
        assert_eq!(normalize_name("dir/sub/").unwrap(), "dir/sub");
    }

    #[test]
    fn rejects_unsafe_paths() {
        assert!(normalize_name("../evil").is_err());
        assert!(normalize_name("../../evil.txt").is_err());
        assert!(normalize_name("a/../../evil").is_err());
        assert!(normalize_name("/etc/passwd").is_err());
        assert!(normalize_name("\\windows\\system32").is_err());
        assert!(normalize_name(r"\\?\C:\evil.txt").is_err());
        assert!(normalize_name(r"C:\evil.txt").is_err());
        assert!(normalize_name("a/b:stream").is_err());
        assert!(normalize_name("CON.txt").is_err());
        assert!(normalize_name("dir/NUL").is_err());
        assert_eq!(normalize_name("dir/name... ").unwrap(), "dir/name");
    }

    #[test]
    fn rejects_malicious_zip_archives() {
        // Minimal valid stored ZIP builder for testing path-traversal rejection.
        fn make_zip_with_name(name: &str) -> Vec<u8> {
            let nb = name.as_bytes();
            let data = b"evil";
            let crc = libdeflater::crc32(data);
            let mut v = Vec::new();
            // Local file header
            v.extend_from_slice(b"PK\x03\x04");
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&crc.to_le_bytes());
            v.extend_from_slice(&(data.len() as u32).to_le_bytes());
            v.extend_from_slice(&(data.len() as u32).to_le_bytes());
            v.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(nb);
            v.extend_from_slice(data);
            let cd_off = v.len() as u32;
            // Central directory header
            v.extend_from_slice(b"PK\x01\x02");
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&20u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&crc.to_le_bytes());
            v.extend_from_slice(&(data.len() as u32).to_le_bytes());
            v.extend_from_slice(&(data.len() as u32).to_le_bytes());
            v.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes());
            v.extend_from_slice(nb);
            let cd_sz = (v.len() as u32) - cd_off;
            // EOCD
            v.extend_from_slice(b"PK\x05\x06");
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v.extend_from_slice(&1u16.to_le_bytes());
            v.extend_from_slice(&1u16.to_le_bytes());
            v.extend_from_slice(&cd_sz.to_le_bytes());
            v.extend_from_slice(&cd_off.to_le_bytes());
            v.extend_from_slice(&0u16.to_le_bytes());
            v
        }

        for bad in [
            "../../evil.txt",
            "/etc/passwd",
            r"C:\evil.txt",
            r"\\?\C:\evil.txt",
            "sub/../../../escape.txt",
        ] {
            let z = make_zip_with_name(bad);
            assert!(
                parse(&z).is_err(),
                "expected malicious ZIP entry {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn decodes_cp437() {
        assert_eq!(decode_cp437(&[b'c', b'a', b'f', 0x82]), "café");
    }
}
