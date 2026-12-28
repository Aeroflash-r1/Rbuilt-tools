use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::deflate::{deflate_raw, should_store_uncompressed, DeflateLevel};
use crate::versions::cpu_worker_count;

const CRC32_POLY: u32 = 0xEDB8_8320;
const LOCAL_HEADER_SIG: u32 = 0x0403_4B50;
const CENTRAL_HEADER_SIG: u32 = 0x0201_4B50;
const EOCD_SIG: u32 = 0x0605_4B50;
const STREAM_BUF_LEN: usize = 64 * 1024;

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (CRC32_POLY & mask);
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

fn crc32_update(mut crc: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        let idx = ((crc ^ b as u32) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    crc
}

fn crc32(bytes: &[u8]) -> u32 {
    !crc32_update(0xFFFF_FFFF, bytes)
}

/// Creates the parent directory of `path`, treating a bare filename
/// (`"app.apk"`, whose parent is `Some("")`) as "current directory".
fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format_io("create output dir", parent, e))?;
    }
    Ok(())
}

/// Returns a unique sibling temp path for atomic output (`<name>.tmp.<pid>.<n>.<nanos>`),
/// so concurrent writers never clobber each other's in-progress archive.
fn unique_tmp_path_for(path: &Path) -> PathBuf {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let stem = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("archive");
    let tmp_name = format!("{stem}.tmp.{}.{n}.{nanos}", std::process::id());
    match path.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => parent.join(tmp_name),
        None => PathBuf::from(tmp_name),
    }
}

/// Deletes the temp file on drop unless the writer committed it via rename,
/// so failed builds never leave a partial archive (or stale `.tmp`) behind.
struct TempFileGuard {
    path: PathBuf,
    committed: bool,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            committed: false,
        }
    }

    fn commit(&mut self) {
        self.committed = true;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if !self.committed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Rejects ZIP entry names that are empty, absolute, contain backslashes or
/// control characters, or have empty/`.`/`..` path segments (traversal).
fn validate_zip_entry_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("ZIP entry name must not be empty".to_string());
    }
    let bytes = name.as_bytes();
    if name.starts_with('/')
        || name.starts_with('\\')
        || name.contains('\\')
        || name.contains('\0')
        || name.chars().any(|c| (c as u32) < 0x20)
        || (bytes.len() >= 2 && bytes[1] == b':')
        || name
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(format!("Unsafe ZIP entry name '{name}'"));
    }
    Ok(())
}

/// Validates every entry name and rejects duplicates within the batch itself.
fn validate_zip_entry_names<'a>(names: impl Iterator<Item = &'a str>) -> Result<(), String> {
    let mut seen: HashSet<&str> = HashSet::new();
    for name in names {
        validate_zip_entry_name(name)?;
        if !seen.insert(name) {
            return Err(format!("Duplicate ZIP entry name '{name}'"));
        }
    }
    Ok(())
}

/// Extra-field ID used for alignment padding in local headers (unknown to
/// readers, skipped via its declared length like any other extra subfield).
const ALIGN_EXTRA_ID: u16 = 0xD935;

/// Computes the local-header extra-field length needed so a STOREd payload
/// starts at `alignment` in the file. Returns 0 when no padding is required
/// (payload already aligned, or no alignment requested). Padding shorter
/// than a 4-byte extra subfield header is bumped by one alignment period.
fn store_alignment_extra_len(
    current_pos: u64,
    name_len: u16,
    alignment: u64,
) -> Result<u16, String> {
    if alignment == 0 {
        return Ok(0);
    }
    let data_start = current_pos + 30 + name_len as u64;
    let rem = data_start % alignment;
    if rem == 0 {
        return Ok(0);
    }
    let mut pad = alignment - rem;
    if pad < 4 {
        pad += alignment;
    }
    u16::try_from(pad).map_err(|_| "ZIP alignment padding exceeds 64 KiB".to_string())
}

fn crc32_and_len_file(path: &Path) -> Result<(u32, u32), String> {
    let file = File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let mut reader = BufReader::with_capacity(STREAM_BUF_LEN, file);
    let mut buf = [0u8; STREAM_BUF_LEN];
    let mut crc: u32 = 0xFFFF_FFFF;
    let mut total: u64 = 0;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        crc = crc32_update(crc, &buf[..n]);
        total += n as u64;
        if total > u32::MAX as u64 {
            return Err(format!("{} exceeds 4 GiB ZIP limit", path.display()));
        }
    }
    Ok((!crc, total as u32))
}

fn copy_exact_bytes<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    mut remaining: u64,
    src_desc: &Path,
) -> Result<(), String> {
    let mut buf = [0u8; STREAM_BUF_LEN];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = reader
            .read(&mut buf[..want])
            .map_err(|e| format_io("read", src_desc, e))?;
        if n == 0 {
            return Err(format!(
                "Unexpected EOF while reading {}",
                src_desc.display()
            ));
        }
        writer
            .write_all(&buf[..n])
            .map_err(|e| format!("failed to write APK stream: {e}"))?;
        remaining -= n as u64;
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AppendStats {
    pub deflated_entries: usize,
    pub stored_entries: usize,
    pub raw_bytes: u64,
    pub packed_bytes: u64,
}

fn read_u16_le(data: &[u8], off: usize) -> Result<u16, String> {
    let bytes = data
        .get(off..off + 2)
        .ok_or_else(|| "ZIP truncated while reading u16".to_string())?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Result<u32, String> {
    let bytes = data
        .get(off..off + 4)
        .ok_or_else(|| "ZIP truncated while reading u32".to_string())?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn find_eocd(data: &[u8]) -> Result<usize, String> {
    if data.len() < 22 {
        return Err("ZIP file too small to contain EOCD".to_string());
    }
    let min_pos = data.len().saturating_sub(22 + u16::MAX as usize);
    let mut pos = data.len() - 22;
    loop {
        if read_u32_le(data, pos)? == EOCD_SIG {
            let comment_len = read_u16_le(data, pos + 20)? as usize;
            if pos + 22 + comment_len == data.len() {
                return Ok(pos);
            }
        }
        if pos == min_pos {
            break;
        }
        pos -= 1;
    }
    Err("Could not locate ZIP End of Central Directory record".to_string())
}

/// Appends new entries into an existing standard ZIP/APK using pure-Rust DEFLATE
/// for compressible entries (`.dex`, JSON/text assets) and `STORE` for `.so`,
/// `resources.arsc`, and already-compressed media, without modifying existing payloads.
pub fn append_files_to_apk_with_level(
    base_apk: &Path,
    out_apk: &Path,
    entries: &[(String, PathBuf)],
    level: DeflateLevel,
) -> Result<AppendStats, String> {
    validate_zip_entry_names(entries.iter().map(|(name, _)| name.as_str()))?;
    // Always write to a unique sibling temp file and rename over the output
    // on success: concurrent runs cannot clobber each other, and a failed
    // write leaves any pre-existing output APK untouched.
    let write_target = unique_tmp_path_for(out_apk);
    let mut tmp_guard = TempFileGuard::new(write_target.clone());

    let mut base_file = File::open(base_apk)
        .map_err(|e| format!("failed to open base APK {}: {e}", base_apk.display()))?;
    let base_len = base_file
        .metadata()
        .map_err(|e| format_io("stat base APK", base_apk, e))?
        .len();
    if base_len < 22 {
        return Err("ZIP file too small to contain EOCD".to_string());
    }

    let tail_start = base_len.saturating_sub(22 + u16::MAX as u64);
    let tail_len = (base_len - tail_start) as usize;
    base_file
        .seek(SeekFrom::Start(tail_start))
        .map_err(|e| format_io("seek base APK tail", base_apk, e))?;
    let mut tail = vec![0u8; tail_len];
    base_file
        .read_exact(&mut tail)
        .map_err(|e| format_io("read base APK tail", base_apk, e))?;
    let rel_eocd = find_eocd(&tail)?;
    let eocd_pos = tail_start as usize + rel_eocd;

    let disk_num = read_u16_le(&tail, rel_eocd + 4)?;
    let cd_disk = read_u16_le(&tail, rel_eocd + 6)?;
    if disk_num != 0 || cd_disk != 0 {
        return Err("Multi-disk ZIP archives are not supported".to_string());
    }

    let existing_count = read_u16_le(&tail, rel_eocd + 10)?;
    let cd_size = read_u32_le(&tail, rel_eocd + 12)? as usize;
    let cd_offset = read_u32_le(&tail, rel_eocd + 16)? as usize;
    if cd_offset == 0xFFFF_FFFF || cd_size == 0xFFFF_FFFF || existing_count == u16::MAX {
        return Err("ZIP64 APKs are not supported in Milestone 1".to_string());
    }
    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or_else(|| "ZIP central directory bounds overflow".to_string())?;
    if cd_end > eocd_pos {
        return Err("ZIP central directory extends past EOCD".to_string());
    }

    base_file
        .seek(SeekFrom::Start(cd_offset as u64))
        .map_err(|e| format_io("seek central directory", base_apk, e))?;
    let mut base_cd = vec![0u8; cd_size];
    base_file
        .read_exact(&mut base_cd)
        .map_err(|e| format_io("read central directory", base_apk, e))?;

    // Validate duplicate entry names, normalize central directory DOS timestamps to 1980-01-01,
    // and collect local header offsets to patch after copying base data.
    let mut local_offsets = Vec::with_capacity(existing_count as usize);
    let mut norm_cursor = 0usize;
    for _ in 0..existing_count {
        if read_u32_le(&base_cd, norm_cursor)? != CENTRAL_HEADER_SIG {
            return Err("Invalid central directory entry signature".to_string());
        }
        let name_len = read_u16_le(&base_cd, norm_cursor + 28)? as usize;
        let extra_len = read_u16_le(&base_cd, norm_cursor + 30)? as usize;
        let comment_len = read_u16_le(&base_cd, norm_cursor + 32)? as usize;
        let name_bytes = base_cd
            .get(norm_cursor + 46..norm_cursor + 46 + name_len)
            .ok_or_else(|| "Central directory entry name out of bounds".to_string())?;
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| "Non-UTF-8 entry name in base APK".to_string())?;
        if entries.iter().any(|(new_name, _)| new_name == name) {
            return Err(format!("Entry '{name}' already exists in base APK"));
        }
        let local_off = read_u32_le(&base_cd, norm_cursor + 42)? as u64;
        if local_off + 30 > cd_offset as u64 {
            return Err("Invalid local file header offset in base APK".to_string());
        }
        local_offsets.push(local_off);

        // DOS 1980-01-01 00:00:00 -> time=0x0000, date=0x0021
        base_cd[norm_cursor + 12..norm_cursor + 14].copy_from_slice(&0u16.to_le_bytes());
        base_cd[norm_cursor + 14..norm_cursor + 16].copy_from_slice(&0x0021u16.to_le_bytes());

        norm_cursor = norm_cursor + 46 + name_len + extra_len + comment_len;
    }

    ensure_parent_dir(&write_target)?;
    let mut out_file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&write_target)
        .map_err(|e| format_io("open output APK", &write_target, e))?;

    // Stream local payloads from base APK directly without buffering the whole archive in RAM.
    base_file
        .seek(SeekFrom::Start(0))
        .map_err(|e| format_io("rewind base APK", base_apk, e))?;
    {
        let mut base_reader = BufReader::with_capacity(STREAM_BUF_LEN, &mut base_file);
        let mut out_writer = BufWriter::with_capacity(STREAM_BUF_LEN, &mut out_file);
        copy_exact_bytes(
            &mut base_reader,
            &mut out_writer,
            cd_offset as u64,
            base_apk,
        )?;
        out_writer
            .flush()
            .map_err(|e| format_io("flush base APK stream", &write_target, e))?;
    }
    drop(base_file);

    // Patch local header DOS timestamps in-place in the output file.
    let mut sig_buf = [0u8; 4];
    for local_off in local_offsets {
        out_file
            .seek(SeekFrom::Start(local_off))
            .map_err(|e| format_io("seek local header", &write_target, e))?;
        out_file
            .read_exact(&mut sig_buf)
            .map_err(|e| format_io("read local header sig", &write_target, e))?;
        if u32::from_le_bytes(sig_buf) != LOCAL_HEADER_SIG {
            return Err("Invalid local file header signature in base APK".to_string());
        }
        out_file
            .seek(SeekFrom::Start(local_off + 10))
            .map_err(|e| format_io("seek local timestamp", &write_target, e))?;
        out_file
            .write_all(&[0x00, 0x00, 0x21, 0x00])
            .map_err(|e| format_io("patch local timestamp", &write_target, e))?;
    }
    out_file
        .seek(SeekFrom::Start(cd_offset as u64))
        .map_err(|e| format_io("seek output append offset", &write_target, e))?;

    let mut new_cd = Vec::new();
    let total_new = u16::try_from(entries.len())
        .map_err(|_| "Too many entries to append to ZIP".to_string())?;
    let total_entries = existing_count
        .checked_add(total_new)
        .ok_or_else(|| "Total ZIP entry count exceeds 65535".to_string())?;

    enum PreparedPayload {
        Compressed(Vec<u8>),
        StreamFromFile(PathBuf, u32),
    }

    struct PreparedEntry {
        uncompressed_size: u32,
        crc: u32,
        method: u16,
        payload: PreparedPayload,
    }

    let prepared_slots: Vec<Mutex<Option<PreparedEntry>>> =
        (0..entries.len()).map(|_| Mutex::new(None)).collect();
    let next_idx = AtomicUsize::new(0);
    let workers = entries.len().min(cpu_worker_count(8));
    let first_err: Mutex<Option<String>> = Mutex::new(None);

    if workers > 0 {
        thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| loop {
                    // Recover poisoned guards instead of treating them as
                    // "no error"/"missing entry": a panicking worker must
                    // surface its real error, not a misleading one downstream.
                    if first_err
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .is_some()
                    {
                        break;
                    }
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    if idx >= entries.len() {
                        break;
                    }
                    let (zip_name, file_path) = &entries[idx];
                    let res = (|| -> Result<PreparedEntry, String> {
                        // Keep native libs (.so), resources.arsc, and already-compressed media STORE'd
                        // for 16 KB ELF alignment and direct mmap without retaining payload bytes in RAM.
                        if should_store_uncompressed(zip_name) {
                            let (crc, uncompressed_size) = crc32_and_len_file(file_path)?;
                            return Ok(PreparedEntry {
                                uncompressed_size,
                                crc,
                                method: 0,
                                payload: PreparedPayload::StreamFromFile(
                                    file_path.clone(),
                                    uncompressed_size,
                                ),
                            });
                        }

                        let data = fs::read(file_path)
                            .map_err(|e| format!("failed to read {}: {e}", file_path.display()))?;
                        let uncompressed_size = u32::try_from(data.len()).map_err(|_| {
                            format!("{} exceeds 4 GiB ZIP limit", file_path.display())
                        })?;
                        let crc = crc32(&data);
                        let deflated = deflate_raw(&data, level);
                        if deflated.len() < data.len() {
                            drop(data);
                            Ok(PreparedEntry {
                                uncompressed_size,
                                crc,
                                method: 8,
                                payload: PreparedPayload::Compressed(deflated),
                            })
                        } else {
                            drop(data);
                            Ok(PreparedEntry {
                                uncompressed_size,
                                crc,
                                method: 0,
                                payload: PreparedPayload::StreamFromFile(
                                    file_path.clone(),
                                    uncompressed_size,
                                ),
                            })
                        }
                    })();
                    match res {
                        Ok(entry) => {
                            let mut slot = prepared_slots[idx]
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            *slot = Some(entry);
                        }
                        Err(err) => {
                            let mut g = first_err.lock().unwrap_or_else(|e| e.into_inner());
                            if g.is_none() {
                                *g = Some(err);
                            }
                            break;
                        }
                    }
                });
            }
        });
    }
    if let Some(err) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
        return Err(err);
    }

    let mut out_writer = BufWriter::with_capacity(STREAM_BUF_LEN, &mut out_file);
    let mut current_pos: u64 = cd_offset as u64;
    let mut stats = AppendStats::default();
    let mut local_hdr_buf = Vec::with_capacity(128);

    for (idx, (zip_name, file_path)) in entries.iter().enumerate() {
        let prepared = prepared_slots[idx]
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
            .ok_or_else(|| format!("internal error: missing prepared entry for {zip_name}"))?;
        let uncompressed_size = prepared.uncompressed_size;
        let local_offset = u32::try_from(current_pos)
            .map_err(|_| "APK offset exceeds 4 GiB ZIP limit".to_string())?;
        let name_bytes = zip_name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| format!("ZIP entry name too long: {zip_name}"))?;
        let crc = prepared.crc;
        let method = prepared.method;
        if method == 8 {
            stats.deflated_entries += 1;
        } else {
            stats.stored_entries += 1;
        }
        let compressed_size = match &prepared.payload {
            PreparedPayload::Compressed(bytes) => u32::try_from(bytes.len())
                .map_err(|_| format!("{} exceeds 4 GiB ZIP limit", file_path.display()))?,
            PreparedPayload::StreamFromFile(_, len) => *len,
        };
        stats.raw_bytes += uncompressed_size as u64;
        stats.packed_bytes += compressed_size as u64;

        // DOS date/time pinned to 1980-01-01 00:00:00 for deterministic builds.
        let mod_time: u16 = 0;
        let mod_date: u16 = 0x0021;
        // UTF-8 flag bit 11.
        let flags: u16 = 0x0800;

        // STOREd payloads are aligned via a local extra-field padding
        // subfield: native libs to 16 KiB (ELF page alignment), everything
        // else stored to 4 KiB. The (later) zipalign pass keeps these valid.
        let alignment: u64 = if method == 0 {
            if zip_name.to_ascii_lowercase().ends_with(".so") {
                16_384
            } else {
                4_096
            }
        } else {
            0
        };
        let extra_len = store_alignment_extra_len(current_pos, name_len, alignment)?;
        let mut extra_bytes: Vec<u8> = Vec::new();
        if extra_len >= 4 {
            extra_bytes.extend_from_slice(&ALIGN_EXTRA_ID.to_le_bytes());
            extra_bytes.extend_from_slice(&(extra_len - 4).to_le_bytes());
            extra_bytes.resize(extra_len as usize, 0);
        }

        // Local file header
        local_hdr_buf.clear();
        local_hdr_buf.extend_from_slice(&LOCAL_HEADER_SIG.to_le_bytes());
        local_hdr_buf.extend_from_slice(&20u16.to_le_bytes()); // version needed
        local_hdr_buf.extend_from_slice(&flags.to_le_bytes());
        local_hdr_buf.extend_from_slice(&method.to_le_bytes());
        local_hdr_buf.extend_from_slice(&mod_time.to_le_bytes());
        local_hdr_buf.extend_from_slice(&mod_date.to_le_bytes());
        local_hdr_buf.extend_from_slice(&crc.to_le_bytes());
        local_hdr_buf.extend_from_slice(&compressed_size.to_le_bytes());
        local_hdr_buf.extend_from_slice(&uncompressed_size.to_le_bytes());
        local_hdr_buf.extend_from_slice(&name_len.to_le_bytes());
        local_hdr_buf.extend_from_slice(&extra_len.to_le_bytes()); // extra len (alignment padding)
        local_hdr_buf.extend_from_slice(name_bytes);
        local_hdr_buf.extend_from_slice(&extra_bytes);
        out_writer
            .write_all(&local_hdr_buf)
            .map_err(|e| format_io("write local header", &write_target, e))?;
        current_pos += local_hdr_buf.len() as u64;

        match prepared.payload {
            PreparedPayload::Compressed(bytes) => {
                out_writer
                    .write_all(&bytes)
                    .map_err(|e| format_io("write deflated entry", &write_target, e))?;
                current_pos += bytes.len() as u64;
            }
            PreparedPayload::StreamFromFile(path, len) => {
                let mut f = File::open(&path)
                    .map_err(|e| format!("failed to open {}: {e}", path.display()))?;
                copy_exact_bytes(&mut f, &mut out_writer, len as u64, &path)?;
                current_pos += len as u64;
            }
        }

        // Central directory header
        new_cd.extend_from_slice(&CENTRAL_HEADER_SIG.to_le_bytes());
        new_cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
        new_cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
        new_cd.extend_from_slice(&flags.to_le_bytes());
        new_cd.extend_from_slice(&method.to_le_bytes());
        new_cd.extend_from_slice(&mod_time.to_le_bytes());
        new_cd.extend_from_slice(&mod_date.to_le_bytes());
        new_cd.extend_from_slice(&crc.to_le_bytes());
        new_cd.extend_from_slice(&compressed_size.to_le_bytes());
        new_cd.extend_from_slice(&uncompressed_size.to_le_bytes());
        new_cd.extend_from_slice(&name_len.to_le_bytes());
        new_cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
        new_cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
        new_cd.extend_from_slice(&0u16.to_le_bytes()); // disk number start
        new_cd.extend_from_slice(&0u16.to_le_bytes()); // internal file attrs
        new_cd.extend_from_slice(&0u32.to_le_bytes()); // external file attrs
        new_cd.extend_from_slice(&local_offset.to_le_bytes());
        new_cd.extend_from_slice(name_bytes);
    }

    let new_cd_offset = u32::try_from(current_pos)
        .map_err(|_| "Central directory offset exceeds 4 GiB ZIP limit".to_string())?;
    out_writer
        .write_all(&base_cd)
        .map_err(|e| format_io("write base central directory", &write_target, e))?;
    out_writer
        .write_all(&new_cd)
        .map_err(|e| format_io("write new central directory", &write_target, e))?;
    let new_cd_size = u32::try_from(base_cd.len() + new_cd.len())
        .map_err(|_| "Central directory size exceeds 4 GiB ZIP limit".to_string())?;

    // End of Central Directory
    let mut eocd_buf = [0u8; 22];
    eocd_buf[0..4].copy_from_slice(&EOCD_SIG.to_le_bytes());
    eocd_buf[4..6].copy_from_slice(&0u16.to_le_bytes()); // disk number
    eocd_buf[6..8].copy_from_slice(&0u16.to_le_bytes()); // cd start disk
    eocd_buf[8..10].copy_from_slice(&total_entries.to_le_bytes());
    eocd_buf[10..12].copy_from_slice(&total_entries.to_le_bytes());
    eocd_buf[12..16].copy_from_slice(&new_cd_size.to_le_bytes());
    eocd_buf[16..20].copy_from_slice(&new_cd_offset.to_le_bytes());
    eocd_buf[20..22].copy_from_slice(&0u16.to_le_bytes()); // comment length
    out_writer
        .write_all(&eocd_buf)
        .map_err(|e| format_io("write EOCD", &write_target, e))?;
    out_writer
        .flush()
        .map_err(|e| format_io("flush output APK", &write_target, e))?;
    drop(out_writer);
    drop(out_file);

    fs::rename(&write_target, out_apk).map_err(|e| format_io("replace APK", out_apk, e))?;
    tmp_guard.commit();
    Ok(stats)
}

fn format_io(action: &str, path: &Path, err: io::Error) -> String {
    format!("failed to {action} {}: {err}", path.display())
}

/// Encodes a deterministic ZIP archive (STORE method, fixed DOS timestamp) in memory.
pub fn encode_zip_entries_bytes(entries: &[(String, Vec<u8>)]) -> Result<Vec<u8>, String> {
    validate_zip_entry_names(entries.iter().map(|(name, _)| name.as_str()))?;
    let mut out = Vec::with_capacity(65_536);
    let mut cd = Vec::new();
    let total_entries = u16::try_from(entries.len())
        .map_err(|_| "Too many entries for standard ZIP archive".to_string())?;

    for (zip_name, data) in entries {
        let size = u32::try_from(data.len())
            .map_err(|_| format!("Entry '{zip_name}' exceeds 4 GiB ZIP limit"))?;
        let local_offset =
            u32::try_from(out.len()).map_err(|_| "ZIP offset exceeds 4 GiB limit".to_string())?;
        let name_bytes = zip_name.as_bytes();
        let name_len = u16::try_from(name_bytes.len())
            .map_err(|_| format!("ZIP entry name too long: {zip_name}"))?;
        let crc = crc32(data);
        let mod_time: u16 = 0;
        let mod_date: u16 = 0x0021;
        let method: u16 = 0; // STORE
        let flags: u16 = 0x0800; // UTF-8

        out.extend_from_slice(&LOCAL_HEADER_SIG.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&mod_time.to_le_bytes());
        out.extend_from_slice(&mod_date.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        cd.extend_from_slice(&CENTRAL_HEADER_SIG.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&flags.to_le_bytes());
        cd.extend_from_slice(&method.to_le_bytes());
        cd.extend_from_slice(&mod_time.to_le_bytes());
        cd.extend_from_slice(&mod_date.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes());
        cd.extend_from_slice(&size.to_le_bytes());
        cd.extend_from_slice(&name_len.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&local_offset.to_le_bytes());
        cd.extend_from_slice(name_bytes);
    }

    let cd_offset = u32::try_from(out.len())
        .map_err(|_| "Central directory offset exceeds 4 GiB limit".to_string())?;
    let cd_size = u32::try_from(cd.len())
        .map_err(|_| "Central directory size exceeds 4 GiB limit".to_string())?;
    out.extend_from_slice(&cd);

    out.extend_from_slice(&EOCD_SIG.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&total_entries.to_le_bytes());
    out.extend_from_slice(&total_entries.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    Ok(out)
}

/// Writes a brand-new deterministic ZIP archive (STORE method, fixed DOS timestamp)
/// from in-memory entries. Retained for tests/small in-memory archives.
#[allow(dead_code)]
pub fn write_zip_entries(out_zip: &Path, entries: &[(String, Vec<u8>)]) -> Result<(), String> {
    let out = encode_zip_entries_bytes(entries)?;
    ensure_parent_dir(out_zip)?;
    fs::write(out_zip, &out).map_err(|e| format_io("write ZIP", out_zip, e))?;
    Ok(())
}

/// Writes a deterministic STORE-only ZIP archive (fixed DOS timestamp) while streaming file
/// payloads from disk, so `.aab` assembly uses bounded memory regardless of bundle size.
pub fn write_file_zip_entries(out_zip: &Path, entries: &[(String, PathBuf)]) -> Result<(), String> {
    validate_zip_entry_names(entries.iter().map(|(name, _)| name.as_str()))?;
    ensure_parent_dir(out_zip)?;
    let total_entries = u16::try_from(entries.len())
        .map_err(|_| "Too many entries for standard ZIP archive".to_string())?;
    let tmp = unique_tmp_path_for(out_zip);
    let file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&tmp)
        .map_err(|e| format_io("create temporary ZIP", &tmp, e))?;
    let mut out = BufWriter::with_capacity(STREAM_BUF_LEN, file);
    let mut cd: Vec<u8> = Vec::new();
    let mut buf = [0u8; STREAM_BUF_LEN];
    let mut cursor: u64 = 0;

    let write_result: Result<(), String> = (|| {
        for (zip_name, path) in entries {
            let name_bytes = zip_name.as_bytes();
            let name_len = u16::try_from(name_bytes.len())
                .map_err(|_| format!("ZIP entry name too long: {zip_name}"))?;
            let local_offset =
                u32::try_from(cursor).map_err(|_| "ZIP offset exceeds 4 GiB limit".to_string())?;
            let flags: u16 = 0x0800; // UTF-8
            let method: u16 = 0; // STORE
            let mod_time: u16 = 0;
            let mod_date: u16 = 0x0021;

            out.write_all(&LOCAL_HEADER_SIG.to_le_bytes())
                .map_err(|e| format_io("write ZIP header", &tmp, e))?;
            out.write_all(&20u16.to_le_bytes())
                .map_err(|e| format_io("write ZIP header", &tmp, e))?;
            out.write_all(&flags.to_le_bytes())
                .map_err(|e| format_io("write ZIP header", &tmp, e))?;
            out.write_all(&method.to_le_bytes())
                .map_err(|e| format_io("write ZIP header", &tmp, e))?;
            out.write_all(&mod_time.to_le_bytes())
                .map_err(|e| format_io("write ZIP header", &tmp, e))?;
            out.write_all(&mod_date.to_le_bytes())
                .map_err(|e| format_io("write ZIP header", &tmp, e))?;
            out.write_all(&0u32.to_le_bytes())
                .map_err(|e| format_io("write ZIP header", &tmp, e))?;
            out.write_all(&0u32.to_le_bytes())
                .map_err(|e| format_io("write ZIP header", &tmp, e))?;
            out.write_all(&0u32.to_le_bytes())
                .map_err(|e| format_io("write ZIP header", &tmp, e))?;
            out.write_all(&name_len.to_le_bytes())
                .map_err(|e| format_io("write ZIP header", &tmp, e))?;
            out.write_all(&0u16.to_le_bytes())
                .map_err(|e| format_io("write ZIP header", &tmp, e))?;
            out.write_all(name_bytes)
                .map_err(|e| format_io("write ZIP header", &tmp, e))?;

            let src =
                File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
            let mut reader = BufReader::with_capacity(STREAM_BUF_LEN, src);
            let mut crc: u32 = 0xFFFF_FFFF;
            let mut size: u64 = 0;
            loop {
                let n = reader
                    .read(&mut buf)
                    .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
                if n == 0 {
                    break;
                }
                crc = crc32_update(crc, &buf[..n]);
                out.write_all(&buf[..n])
                    .map_err(|e| format_io("write ZIP payload", &tmp, e))?;
                size += n as u64;
                if size > u32::MAX as u64 {
                    return Err(format!("{} exceeds 4 GiB ZIP limit", path.display()));
                }
            }
            let crc = !crc;
            let size = size as u32;
            cursor += 30 + name_len as u64 + size as u64;

            out.flush().map_err(|e| format_io("flush ZIP", &tmp, e))?;
            out.seek(SeekFrom::Start(local_offset as u64 + 14))
                .map_err(|e| format_io("patch ZIP header", &tmp, e))?;
            out.write_all(&crc.to_le_bytes())
                .map_err(|e| format_io("patch ZIP header", &tmp, e))?;
            out.write_all(&size.to_le_bytes())
                .map_err(|e| format_io("patch ZIP header", &tmp, e))?;
            out.write_all(&size.to_le_bytes())
                .map_err(|e| format_io("patch ZIP header", &tmp, e))?;
            out.flush().map_err(|e| format_io("flush ZIP", &tmp, e))?;
            out.seek(SeekFrom::Start(cursor))
                .map_err(|e| format_io("seek ZIP", &tmp, e))?;

            cd.extend_from_slice(&CENTRAL_HEADER_SIG.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes());
            cd.extend_from_slice(&flags.to_le_bytes());
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&mod_time.to_le_bytes());
            cd.extend_from_slice(&mod_date.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&size.to_le_bytes());
            cd.extend_from_slice(&size.to_le_bytes());
            cd.extend_from_slice(&name_len.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u32.to_le_bytes());
            cd.extend_from_slice(&local_offset.to_le_bytes());
            cd.extend_from_slice(name_bytes);
        }
        let cd_offset = u32::try_from(cursor)
            .map_err(|_| "Central directory offset exceeds 4 GiB limit".to_string())?;
        let cd_size = u32::try_from(cd.len())
            .map_err(|_| "Central directory size exceeds 4 GiB limit".to_string())?;
        out.write_all(&cd)
            .map_err(|e| format_io("write ZIP central directory", &tmp, e))?;
        out.write_all(&EOCD_SIG.to_le_bytes())
            .map_err(|e| format_io("write ZIP EOCD", &tmp, e))?;
        out.write_all(&0u16.to_le_bytes())
            .map_err(|e| format_io("write ZIP EOCD", &tmp, e))?;
        out.write_all(&0u16.to_le_bytes())
            .map_err(|e| format_io("write ZIP EOCD", &tmp, e))?;
        out.write_all(&total_entries.to_le_bytes())
            .map_err(|e| format_io("write ZIP EOCD", &tmp, e))?;
        out.write_all(&total_entries.to_le_bytes())
            .map_err(|e| format_io("write ZIP EOCD", &tmp, e))?;
        out.write_all(&cd_size.to_le_bytes())
            .map_err(|e| format_io("write ZIP EOCD", &tmp, e))?;
        out.write_all(&cd_offset.to_le_bytes())
            .map_err(|e| format_io("write ZIP EOCD", &tmp, e))?;
        out.write_all(&0u16.to_le_bytes())
            .map_err(|e| format_io("write ZIP EOCD", &tmp, e))?;
        out.flush().map_err(|e| format_io("flush ZIP", &tmp, e))?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(first_err) = fs::rename(&tmp, out_zip) {
        if out_zip.exists() {
            let _ = fs::remove_file(out_zip);
        }
        fs::rename(&tmp, out_zip).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format_io("finalize ZIP", out_zip, e)
        })?;
        let _ = first_err;
    }
    Ok(())
}

/// Reads stored (method 0) entries from a ZIP buffer and verifies CRC32.
pub fn read_zip_stored_entries(zip: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let eocd = find_eocd(zip)?;
    let count = read_u16_le(zip, eocd + 10)? as usize;
    let cd_offset = read_u32_le(zip, eocd + 16)? as usize;
    let mut cursor = cd_offset;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        if read_u32_le(zip, cursor)? != CENTRAL_HEADER_SIG {
            return Err("invalid ZIP central header".to_string());
        }
        let method = read_u16_le(zip, cursor + 10)?;
        if method != 0 {
            return Err(format!(
                "unsupported ZIP method {method} (expected STORE=0)"
            ));
        }
        let expected_crc = read_u32_le(zip, cursor + 16)?;
        let size = read_u32_le(zip, cursor + 24)? as usize;
        let name_len = read_u16_le(zip, cursor + 28)? as usize;
        let extra_len = read_u16_le(zip, cursor + 30)? as usize;
        let comment_len = read_u16_le(zip, cursor + 32)? as usize;
        let local_off = read_u32_le(zip, cursor + 42)? as usize;
        let name_bytes = zip
            .get(cursor + 46..cursor + 46 + name_len)
            .ok_or_else(|| "ZIP CD name out of bounds".to_string())?;
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| "non-UTF-8 ZIP entry name".to_string())?
            .to_string();

        if read_u32_le(zip, local_off)? != LOCAL_HEADER_SIG {
            return Err("invalid ZIP local header".to_string());
        }
        let l_name_len = read_u16_le(zip, local_off + 26)? as usize;
        let l_extra_len = read_u16_le(zip, local_off + 28)? as usize;
        let data_start = local_off + 30 + l_name_len + l_extra_len;
        let data_end = data_start
            .checked_add(size)
            .ok_or_else(|| "ZIP entry size overflow".to_string())?;
        let data = zip
            .get(data_start..data_end)
            .ok_or_else(|| "ZIP entry data out of bounds".to_string())?;
        if crc32(data) != expected_crc {
            return Err(format!("ZIP CRC-32 mismatch for '{name}'"));
        }
        entries.push((name, data.to_vec()));
        cursor = cursor + 46 + name_len + extra_len + comment_len;
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_zip_bytes_roundtrip_and_verifies_crc() {
        let input = vec![
            ("a/hello.txt".to_string(), b"hello world".to_vec()),
            ("b/bin.dat".to_string(), vec![1, 2, 3, 4, 255]),
        ];
        let packed = encode_zip_entries_bytes(&input).expect("pack");
        let unpacked = read_zip_stored_entries(&packed).expect("unpack");
        assert_eq!(unpacked, input);
    }

    #[test]
    fn append_normalizes_base_zip_timestamps_to_1980() {
        let tmp = std::env::temp_dir().join(format!("rbuild-zip-norm-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");

        // Build a base ZIP and patch its DOS mod_time/mod_date to a non-1980 timestamp (e.g. 2026).
        let mut base_zip =
            encode_zip_entries_bytes(&[("AndroidManifest.xml".to_string(), b"manifest".to_vec())])
                .expect("encode base");
        // Local header time/date at +10..+14
        base_zip[10..12].copy_from_slice(&0x5A3Cu16.to_le_bytes());
        base_zip[12..14].copy_from_slice(&0x5C8Au16.to_le_bytes());
        // CD header time/date
        let eocd = find_eocd(&base_zip).expect("eocd");
        let cd_off = read_u32_le(&base_zip, eocd + 16).expect("cd_off") as usize;
        base_zip[cd_off + 12..cd_off + 14].copy_from_slice(&0x5A3Cu16.to_le_bytes());
        base_zip[cd_off + 14..cd_off + 16].copy_from_slice(&0x5C8Au16.to_le_bytes());

        let base_path = tmp.join("base.apk");
        let dex_path = tmp.join("classes.dex");
        let out_path = tmp.join("out.apk");
        fs::write(&base_path, &base_zip).expect("write base");
        fs::write(&dex_path, b"dex\n039\0").expect("write dex");

        append_files_to_apk_with_level(
            &base_path,
            &out_path,
            &[("classes.dex".to_string(), dex_path)],
            DeflateLevel::Fast,
        )
        .expect("append");

        let out = fs::read(&out_path).expect("read out");
        let out_eocd = find_eocd(&out).expect("out eocd");
        let out_cd_off = read_u32_le(&out, out_eocd + 16).expect("out cd_off") as usize;
        let out_count = read_u16_le(&out, out_eocd + 10).expect("out count") as usize;
        assert_eq!(out_count, 2);

        let mut cursor = out_cd_off;
        for _ in 0..out_count {
            assert_eq!(read_u16_le(&out, cursor + 12).expect("cd time"), 0x0000);
            assert_eq!(read_u16_le(&out, cursor + 14).expect("cd date"), 0x0021);
            let loff = read_u32_le(&out, cursor + 42).expect("loff") as usize;
            assert_eq!(read_u16_le(&out, loff + 10).expect("lh time"), 0x0000);
            assert_eq!(read_u16_le(&out, loff + 12).expect("lh date"), 0x0021);
            let nl = read_u16_le(&out, cursor + 28).expect("nl") as usize;
            let el = read_u16_le(&out, cursor + 30).expect("el") as usize;
            let cl = read_u16_le(&out, cursor + 32).expect("cl") as usize;
            cursor += 46 + nl + el + cl;
        }
        let decoded = read_zip_stored_entries(&out).expect("verify payload crc");
        assert_eq!(decoded.len(), 2);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn append_deflates_dex_and_stores_native_libs() {
        let tmp = std::env::temp_dir().join(format!("rbuild-zip-defl-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");

        let base_zip =
            encode_zip_entries_bytes(&[("resources.arsc".to_string(), b"arsc".to_vec())])
                .expect("encode base");
        let base_path = tmp.join("base.apk");
        let dex_path = tmp.join("classes.dex");
        let so_path = tmp.join("libdemo.so");
        let out_path = tmp.join("out.apk");

        let mut dex_data = Vec::new();
        for i in 0..500 {
            dex_data.extend_from_slice(format!("Lcom/example/Item_{};", i % 20).as_bytes());
        }
        let so_data = vec![b'A'; 4096];
        fs::write(&base_path, &base_zip).expect("write base");
        fs::write(&dex_path, &dex_data).expect("write dex");
        fs::write(&so_path, &so_data).expect("write so");

        let stats = append_files_to_apk_with_level(
            &base_path,
            &out_path,
            &[
                ("classes.dex".to_string(), dex_path),
                ("lib/arm64-v8a/libdemo.so".to_string(), so_path),
            ],
            DeflateLevel::Best,
        )
        .expect("append");
        assert_eq!(stats.deflated_entries, 1);
        assert_eq!(stats.stored_entries, 1);
        assert!(stats.packed_bytes < stats.raw_bytes);

        let out = fs::read(&out_path).expect("read out");
        let eocd = find_eocd(&out).expect("eocd");
        let mut cursor = read_u32_le(&out, eocd + 16).expect("cd_off") as usize;
        let count = read_u16_le(&out, eocd + 10).expect("count") as usize;
        let mut seen = Vec::new();
        for _ in 0..count {
            let method = read_u16_le(&out, cursor + 10).expect("method");
            let csize = read_u32_le(&out, cursor + 20).expect("csize");
            let usize_ = read_u32_le(&out, cursor + 24).expect("usize");
            let nl = read_u16_le(&out, cursor + 28).expect("nl") as usize;
            let el = read_u16_le(&out, cursor + 30).expect("el") as usize;
            let cl = read_u16_le(&out, cursor + 32).expect("cl") as usize;
            let name = std::str::from_utf8(&out[cursor + 46..cursor + 46 + nl])
                .expect("utf8")
                .to_string();
            seen.push((name, method, csize, usize_));
            cursor += 46 + nl + el + cl;
        }
        assert_eq!(seen.len(), 3);
        let dex_entry = seen.iter().find(|e| e.0 == "classes.dex").expect("dex");
        assert_eq!(dex_entry.1, 8);
        assert!(dex_entry.2 < dex_entry.3);
        assert_eq!(dex_entry.3 as usize, dex_data.len());
        let so_entry = seen
            .iter()
            .find(|e| e.0 == "lib/arm64-v8a/libdemo.so")
            .expect("so");
        assert_eq!(so_entry.1, 0);
        assert_eq!(so_entry.2, so_entry.3);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn streams_file_entries_to_store_zip() {
        let tmp =
            std::env::temp_dir().join(format!("rbuild-zip-stream-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("dir")).expect("mkdir");
        let a_data = b"alpha payload".to_vec();
        let b_data: Vec<u8> = (0u8..=255).cycle().take(70_000).collect();
        let a_path = tmp.join("a.bin");
        let b_path = tmp.join("dir/b.bin");
        fs::write(&a_path, &a_data).expect("write a");
        fs::write(&b_path, &b_data).expect("write b");

        let out_path = tmp.join("out.zip");
        let entries = vec![
            ("a.bin".to_string(), a_path),
            ("dir/b.bin".to_string(), b_path),
        ];
        write_file_zip_entries(&out_path, &entries).expect("write zip");

        let raw = fs::read(&out_path).expect("read zip");
        let decoded = read_zip_stored_entries(&raw).expect("decode zip");
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].0, "a.bin");
        assert_eq!(decoded[0].1, a_data);
        assert_eq!(decoded[1].0, "dir/b.bin");
        assert_eq!(decoded[1].1, b_data);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn rejects_unsafe_and_duplicate_entry_names() {
        for bad in [
            "",
            "/abs/path",
            "../evil",
            "a/../b",
            "a/./b",
            "a//b",
            "a\\b",
            "C:/evil",
        ] {
            assert!(
                validate_zip_entry_name(bad).is_err(),
                "expected rejection of {bad:?}"
            );
        }
        for good in [
            "classes.dex",
            "lib/arm64-v8a/libdemo.so",
            "res/raw/a-b_c.txt",
        ] {
            assert!(
                validate_zip_entry_name(good).is_ok(),
                "expected acceptance of {good:?}"
            );
        }
        // Duplicates within the incoming batch are rejected by every writer.
        let dup_bytes = vec![
            ("a.txt".to_string(), b"x".to_vec()),
            ("a.txt".to_string(), b"y".to_vec()),
        ];
        assert!(encode_zip_entries_bytes(&dup_bytes).is_err());
        assert!(ensure_parent_dir(Path::new("bare.apk")).is_ok());
    }

    #[test]
    fn stored_native_lib_payload_is_16k_aligned() {
        let tmp =
            std::env::temp_dir().join(format!("rbuild-zip-align-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");
        let base_zip =
            encode_zip_entries_bytes(&[("AndroidManifest.xml".to_string(), b"m".to_vec())])
                .expect("encode base");
        let base_path = tmp.join("base.apk");
        let so_path = tmp.join("libdemo.so");
        let out_path = tmp.join("out.apk");
        fs::write(&base_path, &base_zip).expect("write base");
        fs::write(&so_path, vec![b'A'; 8192]).expect("write so");
        append_files_to_apk_with_level(
            &base_path,
            &out_path,
            &[("lib/arm64-v8a/libdemo.so".to_string(), so_path)],
            DeflateLevel::Fast,
        )
        .expect("append");

        let out = fs::read(&out_path).expect("read out");
        let eocd = find_eocd(&out).expect("eocd");
        let mut cursor = read_u32_le(&out, eocd + 16).expect("cd_off") as usize;
        let count = read_u16_le(&out, eocd + 10).expect("count") as usize;
        let mut found = false;
        for _ in 0..count {
            let nl = read_u16_le(&out, cursor + 28).expect("nl") as usize;
            let name = std::str::from_utf8(&out[cursor + 46..cursor + 46 + nl])
                .expect("utf8")
                .to_string();
            if name == "lib/arm64-v8a/libdemo.so" {
                found = true;
                let loff = read_u32_le(&out, cursor + 42).expect("loff") as usize;
                let lnl = read_u16_le(&out, loff + 26).expect("lnl") as usize;
                let lel = read_u16_le(&out, loff + 28).expect("lel") as usize;
                let data_start = loff + 30 + lnl + lel;
                assert_eq!(
                    data_start % 16_384,
                    0,
                    "stored .so payload must be 16 KiB aligned"
                );
                assert!(lel >= 4, "alignment padding needs a full extra subfield");
            }
            let el = read_u16_le(&out, cursor + 30).expect("el") as usize;
            let cl = read_u16_le(&out, cursor + 32).expect("cl") as usize;
            cursor += 46 + nl + el + cl;
        }
        assert!(found);
        let _ = fs::remove_dir_all(&tmp);
    }
}
