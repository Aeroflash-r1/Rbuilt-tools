use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::path::{Component, Path, PathBuf};

use crate::deflate::inflate_raw;
use crate::manifest_merge::extract_package_attr;

#[derive(Debug, Clone)]
pub struct ExtractedAar {
    pub package: Option<String>,
    pub classes_jars: Vec<PathBuf>,
    pub res_dir: Option<PathBuf>,
    pub manifest: Option<PathBuf>,
    pub r_txt: Option<PathBuf>,
    pub proguard_rules: Option<PathBuf>,
    pub assets_dir: Option<PathBuf>,
    pub jni_dir: Option<PathBuf>,
}

const LOCAL_HEADER_SIG: u32 = 0x0403_4B50;
const CENTRAL_HEADER_SIG: u32 = 0x0201_4B50;
const EOCD_SIG: u32 = 0x0605_4B50;
/// Refuse absurd archives before allocating decompression buffers.
const MAX_AAR_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_ENTRY_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_TOTAL_BYTES: u64 = 2 * 1024 * 1024 * 1024;

const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        let idx = ((crc ^ b as u32) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_TABLE[idx];
    }
    !crc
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

/// Rejects absolute, traversing, backslash, drive-letter, and control-char
/// entry names before anything is written to disk.
fn validate_entry_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("AAR entry name must not be empty".to_string());
    }
    let bytes = name.as_bytes();
    let is_dir = name.ends_with('/');
    let core = name.trim_end_matches('/');
    if core.is_empty()
        || name.starts_with('/')
        || name.starts_with('\\')
        || name.contains('\\')
        || name.contains('\0')
        || name.chars().any(|c| (c as u32) < 0x20)
        || (bytes.len() >= 2 && bytes[1] == b':')
        || core
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(format!("Unsafe AAR entry name '{name}'"));
    }
    let _ = is_dir;
    Ok(())
}

/// Allowlist of AAR members rbuild consumes. Everything else (e.g.
/// `META-INF/`, signing blocks, stray scripts) is skipped, never extracted.
fn aar_entry_allowed(name: &str) -> bool {
    if name == "classes.jar"
        || name == "R.txt"
        || name == "proguard.txt"
        || name == "AndroidManifest.xml"
    {
        return true;
    }
    if let Some(file) = name.strip_prefix("libs/") {
        // `libs/*.jar` only (single level, no subdirectories).
        return !file.is_empty() && !file.contains('/') && file.len() > 4 && file.ends_with(".jar");
    }
    name.starts_with("res/") || name.starts_with("assets/") || name.starts_with("jni/")
}

fn safe_dest(root: &Path, entry_name: &str) -> Result<PathBuf, String> {
    validate_entry_name(entry_name)?;
    let mut dest = root.to_path_buf();
    for seg in entry_name.trim_end_matches('/').split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(format!("Unsafe AAR entry name '{entry_name}'"));
        }
        dest.push(seg);
    }
    // Lexical containment check: the joined path must stay under `root`.
    let root_norm = root
        .components()
        .filter(|c| !matches!(c, Component::CurDir))
        .collect::<PathBuf>();
    let dest_norm = dest
        .components()
        .filter(|c| !matches!(c, Component::CurDir))
        .collect::<PathBuf>();
    if !dest_norm.starts_with(&root_norm) || dest_norm == root_norm {
        return Err(format!(
            "AAR entry '{entry_name}' escapes extraction directory"
        ));
    }
    Ok(dest)
}

/// Extracts entries accepted by `allow` from an in-memory ZIP buffer into
/// `dest_dir` (which must already exist). STORE and DEFLATE entries are
/// supported; CRC-32 and uncompressed sizes are verified, every entry name
/// is validated (even skipped ones), and symlinks are refused. Returns the
/// number of files written.
pub(crate) fn extract_zip_with_filter(
    zip: &[u8],
    dest_dir: &Path,
    allow: &dyn Fn(&str) -> bool,
) -> Result<usize, String> {
    let eocd = find_eocd(zip)?;
    let disk_num = read_u16_le(zip, eocd + 4)?;
    let cd_disk = read_u16_le(zip, eocd + 6)?;
    if disk_num != 0 || cd_disk != 0 {
        return Err("Multi-disk ZIP archives are not supported".to_string());
    }
    let count = read_u16_le(zip, eocd + 10)? as usize;
    let cd_size = read_u32_le(zip, eocd + 12)? as usize;
    let cd_offset = read_u32_le(zip, eocd + 16)? as usize;
    if cd_offset == 0xFFFF_FFFF || cd_size == 0xFFFF_FFFF || count == u16::MAX as usize {
        return Err("ZIP64 AARs are not supported".to_string());
    }
    let cd_end = cd_offset
        .checked_add(cd_size)
        .ok_or_else(|| "ZIP central directory bounds overflow".to_string())?;
    if cd_end > eocd {
        return Err("ZIP central directory extends past EOCD".to_string());
    }

    let mut cursor = cd_offset;
    let mut seen: HashSet<String> = HashSet::new();
    let mut written = 0usize;
    let mut total_bytes: u64 = 0;

    for _ in 0..count {
        if read_u32_le(zip, cursor)? != CENTRAL_HEADER_SIG {
            return Err("Invalid ZIP central directory entry in AAR".to_string());
        }
        let flags = read_u16_le(zip, cursor + 8)?;
        if flags & 0x0001 != 0 {
            return Err("Encrypted AAR entries are not supported".to_string());
        }
        let method = read_u16_le(zip, cursor + 10)?;
        let expected_crc = read_u32_le(zip, cursor + 16)?;
        let compressed_size = read_u32_le(zip, cursor + 20)? as usize;
        let uncompressed_size = read_u32_le(zip, cursor + 24)? as usize;
        if compressed_size as u64 > MAX_ENTRY_BYTES || uncompressed_size as u64 > MAX_ENTRY_BYTES {
            return Err("AAR entry exceeds maximum supported size".to_string());
        }
        let name_len = read_u16_le(zip, cursor + 28)? as usize;
        let extra_len = read_u16_le(zip, cursor + 30)? as usize;
        let comment_len = read_u16_le(zip, cursor + 32)? as usize;
        let version_made_by = read_u16_le(zip, cursor + 4)?;
        let external_attrs = read_u32_le(zip, cursor + 38)?;
        let local_off = read_u32_le(zip, cursor + 42)? as usize;
        let name_bytes = zip
            .get(cursor + 46..cursor + 46 + name_len)
            .ok_or_else(|| "ZIP central directory entry name out of bounds".to_string())?;
        let name = std::str::from_utf8(name_bytes)
            .map_err(|_| "Non-UTF-8 entry name in AAR".to_string())?
            .to_string();
        cursor += 46 + name_len + extra_len + comment_len;

        // Every entry name is validated, even ones the allowlist will skip.
        validate_entry_name(&name)?;
        if !seen.insert(name.clone()) {
            return Err(format!("Duplicate AAR entry '{name}'"));
        }
        // Reject symlinks/hardlink-style entries (Unix creator, mode 0o120xxx).
        if version_made_by >> 8 == 3 {
            let mode = external_attrs >> 16;
            if mode & 0o170_000 == 0o120_000 {
                return Err(format!("Refusing to extract symlink AAR entry '{name}'"));
            }
        }

        let is_dir = name.ends_with('/');
        if !allow(&name) {
            continue;
        }

        // Verify the local header agrees with the central directory entry.
        if read_u32_le(zip, local_off)? != LOCAL_HEADER_SIG {
            return Err(format!("Invalid local ZIP header for AAR entry '{name}'"));
        }
        let local_method = read_u16_le(zip, local_off + 8)?;
        if local_method != method {
            return Err(format!(
                "ZIP method mismatch for AAR entry '{name}' (central {method}, local {local_method})"
            ));
        }
        let l_name_len = read_u16_le(zip, local_off + 26)? as usize;
        let l_extra_len = read_u16_le(zip, local_off + 28)? as usize;
        let l_name_bytes = zip
            .get(local_off + 30..local_off + 30 + l_name_len)
            .ok_or_else(|| "ZIP local header entry name out of bounds".to_string())?;
        if l_name_bytes != name_bytes {
            return Err(format!(
                "ZIP local/central name mismatch for AAR entry '{name}'"
            ));
        }
        let data_start = local_off + 30 + l_name_len + l_extra_len;
        let data_end = data_start
            .checked_add(compressed_size)
            .ok_or_else(|| "ZIP entry size overflow".to_string())?;
        let compressed = zip
            .get(data_start..data_end)
            .ok_or_else(|| "ZIP entry data out of bounds".to_string())?;

        let dest = safe_dest(dest_dir, &name)?;
        if is_dir {
            fs::create_dir_all(&dest)
                .map_err(|e| format!("failed to create {}: {e}", dest.display()))?;
            continue;
        }

        let data: Vec<u8> = match method {
            0 => {
                if compressed.len() != uncompressed_size {
                    return Err(format!(
                        "Stored AAR entry '{name}' size mismatch (central {uncompressed_size}, local {})",
                        compressed.len()
                    ));
                }
                compressed.to_vec()
            }
            8 => {
                let decoded = inflate_raw(compressed, uncompressed_size)
                    .map_err(|e| format!("failed to inflate AAR entry '{name}': {e}"))?;
                if decoded.len() != uncompressed_size {
                    return Err(format!(
                        "Inflated AAR entry '{name}' size mismatch (expected {uncompressed_size}, got {})",
                        decoded.len()
                    ));
                }
                decoded
            }
            other => {
                return Err(format!(
                    "Unsupported ZIP method {other} for AAR entry '{name}' (expected STORE=0 or DEFLATE=8)"
                ));
            }
        };
        if crc32(&data) != expected_crc {
            return Err(format!("ZIP CRC-32 mismatch for AAR entry '{name}'"));
        }
        total_bytes = total_bytes
            .checked_add(data.len() as u64)
            .ok_or_else(|| "AAR total uncompressed size overflow".to_string())?;
        if total_bytes > MAX_TOTAL_BYTES {
            return Err("AAR exceeds maximum total uncompressed size".to_string());
        }
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        let mut file = fs::File::create(&dest)
            .map_err(|e| format!("failed to write {}: {e}", dest.display()))?;
        file.write_all(&data)
            .map_err(|e| format!("failed to write {}: {e}", dest.display()))?;
        written += 1;
    }
    Ok(written)
}

fn extract_zip_allowlisted(zip: &[u8], dest_dir: &Path) -> Result<usize, String> {
    extract_zip_with_filter(zip, dest_dir, &aar_entry_allowed)
}

/// Extracts an `.aar` archive into `dest_dir` (idempotent if `.rbuild_extracted`
/// marker exists). Extraction is done in-process (own ZIP reader + pure-Rust
/// DEFLATE inflate) with an allowlist: `classes.jar`, `libs/*.jar`, `res/`,
/// `R.txt`, `proguard.txt`, `assets/`, `jni/`, and `AndroidManifest.xml`.
/// `jar_tool` is retained for API compatibility and no longer invoked.
pub fn extract_aar(
    aar_path: &Path,
    dest_dir: &Path,
    _jar_tool: &Path,
) -> Result<ExtractedAar, String> {
    let marker = dest_dir.join(".rbuild_extracted");
    if !marker.is_file() {
        let lock_name = format!(
            "{}.lock",
            dest_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("aar")
        );
        let _extract_lock = crate::lock::FileLock::acquire(
            &dest_dir.with_file_name(lock_name),
            &format!("extract AAR {}", dest_dir.display()),
            Some(std::time::Duration::from_secs(300)),
        )?;
        if !marker.is_file() {
            if let Some(parent) = dest_dir.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
            }
            let tid = format!("{:?}", std::thread::current().id())
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect::<String>();
            let tmp_dir = PathBuf::from(format!(
                "{}.tmp.{}.{tid}",
                dest_dir.display(),
                std::process::id()
            ));
            if tmp_dir.exists() {
                let _ = fs::remove_dir_all(&tmp_dir);
            }
            fs::create_dir_all(&tmp_dir)
                .map_err(|e| format!("failed to create {}: {e}", tmp_dir.display()))?;

            let extract_result = (|| -> Result<(), String> {
                let len = fs::metadata(aar_path)
                    .map_err(|e| format!("failed to stat {}: {e}", aar_path.display()))?
                    .len();
                if len > MAX_AAR_BYTES {
                    return Err(format!(
                        "AAR {} exceeds maximum supported size ({MAX_AAR_BYTES} bytes)",
                        aar_path.display()
                    ));
                }
                let bytes = fs::read(aar_path)
                    .map_err(|e| format!("failed to read {}: {e}", aar_path.display()))?;
                extract_zip_allowlisted(&bytes, &tmp_dir)
                    .map_err(|e| format!("failed to extract AAR {}: {e}", aar_path.display()))?;
                Ok(())
            })();
            if let Err(e) = extract_result {
                let _ = fs::remove_dir_all(&tmp_dir);
                return Err(e);
            }

            if let Err(e) = fs::write(tmp_dir.join(".rbuild_extracted"), b"ok") {
                let _ = fs::remove_dir_all(&tmp_dir);
                return Err(format!(
                    "failed to mark extracted AAR {}: {e}",
                    dest_dir.display()
                ));
            }
            if !marker.is_file() {
                if dest_dir.exists() {
                    let _ = fs::remove_dir_all(dest_dir);
                }
                if fs::rename(&tmp_dir, dest_dir).is_err() {
                    let _ = fs::remove_dir_all(&tmp_dir);
                    if !marker.is_file() {
                        return Err(format!(
                            "failed to finalize extracted AAR {}",
                            dest_dir.display()
                        ));
                    }
                }
            } else {
                let _ = fs::remove_dir_all(&tmp_dir);
            }
        }
    }

    let mut classes_jars = Vec::new();
    let main_jar = dest_dir.join("classes.jar");
    if main_jar.is_file() {
        classes_jars.push(main_jar);
    }
    let libs_dir = dest_dir.join("libs");
    if libs_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&libs_dir) {
            let mut jars: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("jar"))
                .collect();
            jars.sort();
            classes_jars.extend(jars);
        }
    }

    let res_candidate = dest_dir.join("res");
    let res_dir =
        (res_candidate.is_dir() && dir_has_files(&res_candidate)).then_some(res_candidate);

    let mf_candidate = dest_dir.join("AndroidManifest.xml");
    let (manifest, package) = if mf_candidate.is_file() {
        let pkg = fs::read_to_string(&mf_candidate)
            .ok()
            .and_then(|s| extract_package_attr(&s));
        (Some(mf_candidate), pkg)
    } else {
        (None, None)
    };

    let r_txt_candidate = dest_dir.join("R.txt");
    let r_txt = r_txt_candidate.is_file().then_some(r_txt_candidate);

    let pg_candidate = dest_dir.join("proguard.txt");
    let proguard_rules = if pg_candidate.is_file()
        && fs::metadata(&pg_candidate)
            .map(|m| m.len() > 0)
            .unwrap_or(false)
    {
        Some(pg_candidate)
    } else {
        None
    };

    let assets_candidate = dest_dir.join("assets");
    let assets_dir =
        (assets_candidate.is_dir() && dir_has_files(&assets_candidate)).then_some(assets_candidate);

    let jni_candidate = dest_dir.join("jni");
    let jni_dir =
        (jni_candidate.is_dir() && dir_has_files(&jni_candidate)).then_some(jni_candidate);

    Ok(ExtractedAar {
        package,
        classes_jars,
        res_dir,
        manifest,
        r_txt,
        proguard_rules,
        assets_dir,
        jni_dir,
    })
}

fn dir_has_files(dir: &Path) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() {
            return true;
        }
        if p.is_dir() && dir_has_files(&p) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deflate::{deflate_raw, DeflateLevel};

    struct ZipEntrySpec {
        name: String,
        data: Vec<u8>,
        compress: bool,
        unix_mode: u32,
    }

    fn spec(name: &str, data: &[u8], compress: bool) -> ZipEntrySpec {
        ZipEntrySpec {
            name: name.to_string(),
            data: data.to_vec(),
            compress,
            unix_mode: 0o100_644,
        }
    }

    fn build_zip(entries: &[ZipEntrySpec]) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::new();
        let mut central: Vec<u8> = Vec::new();
        for e in entries {
            let payload: Vec<u8> = if e.compress {
                deflate_raw(&e.data, DeflateLevel::Best)
            } else {
                e.data.clone()
            };
            let method: u16 = if e.compress { 8 } else { 0 };
            let crc = crc32(&e.data);
            let local_off = out.len() as u32;
            out.extend_from_slice(&LOCAL_HEADER_SIG.to_le_bytes());
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&method.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // time
            out.extend_from_slice(&0x21u16.to_le_bytes()); // date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra
            out.extend_from_slice(e.name.as_bytes());

            out.extend_from_slice(&payload);

            central.extend_from_slice(&CENTRAL_HEADER_SIG.to_le_bytes());
            central.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes()); // made by (unix)
            central.extend_from_slice(&20u16.to_le_bytes()); // needed
            central.extend_from_slice(&0u16.to_le_bytes()); // flags
            central.extend_from_slice(&method.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0x21u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            central.extend_from_slice(&(e.data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // extra
            central.extend_from_slice(&0u16.to_le_bytes()); // comment
            central.extend_from_slice(&0u16.to_le_bytes()); // disk
            central.extend_from_slice(&0u16.to_le_bytes()); // int attrs
            central.extend_from_slice(&(e.unix_mode << 16).to_le_bytes()); // ext attrs
            central.extend_from_slice(&local_off.to_le_bytes());
            central.extend_from_slice(e.name.as_bytes());
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(&EOCD_SIG.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rbuild_aar_test_{}_{}_{tag}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn allowlist_covers_consumed_members_only() {
        for good in [
            "classes.jar",
            "libs/foo.jar",
            "res/values/strings.xml",
            "res/raw/",
            "R.txt",
            "proguard.txt",
            "assets/data.bin",
            "jni/arm64-v8a/libx.so",
            "AndroidManifest.xml",
        ] {
            assert!(aar_entry_allowed(good), "should allow {good:?}");
        }
        for bad in [
            "META-INF/MANIFEST.MF",
            "libs/readme.txt",
            "libs/sub/foo.jar",
            "evil.sh",
            "classes.jar.bak",
            "resx/file",
            "META-INF/services/x",
        ] {
            assert!(!aar_entry_allowed(bad), "should skip {bad:?}");
        }
    }

    #[test]
    fn extracts_allowlisted_stored_and_deflated_entries_and_skips_rest() {
        let base = tmpdir("ok");
        let dest = base.join("out");
        fs::create_dir_all(&dest).unwrap();
        let classes = b"fake classes jar bytes";
        let manifest = br#"<manifest package="com.example.aar"/>"#;
        let strings = b"<resources/>";
        let entries = vec![
            spec("classes.jar", classes, true),
            spec("AndroidManifest.xml", manifest, true),
            spec("res/values/strings.xml", strings, false),
            spec("libs/extra.jar", b"extra jar", true),
            spec("META-INF/MANIFEST.MF", b"Manifest-Version: 1.0", false),
            spec("evil.sh", b"#!/bin/sh\necho pwned", false),
            spec("libs/readme.txt", b"nope", false),
        ];
        let zip = build_zip(&entries);
        let written = extract_zip_allowlisted(&zip, &dest).expect("extract");
        assert_eq!(written, 4);
        assert_eq!(fs::read(dest.join("classes.jar")).unwrap(), classes);
        assert_eq!(
            fs::read(dest.join("AndroidManifest.xml")).unwrap(),
            manifest
        );
        assert_eq!(
            fs::read(dest.join("res/values/strings.xml")).unwrap(),
            strings
        );
        assert_eq!(fs::read(dest.join("libs/extra.jar")).unwrap(), b"extra jar");
        assert!(!dest.join("META-INF").exists());
        assert!(!dest.join("evil.sh").exists());
        assert!(!dest.join("libs/readme.txt").exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn extract_aar_end_to_end_marks_extracted_and_reports_fields() {
        let base = tmpdir("e2e");
        let aar_path = base.join("lib.aar");
        let entries = vec![
            spec("classes.jar", b"jar-bytes", false),
            spec(
                "AndroidManifest.xml",
                br#"<manifest package="com.example.lib"/>"#,
                false,
            ),
            spec("res/values/strings.xml", b"<resources/>", false),
            spec("R.txt", b"int string app_name 0x7f010001\n", false),
        ];
        fs::write(&aar_path, build_zip(&entries)).unwrap();
        let dest = base.join("unpacked");
        let ex = extract_aar(&aar_path, &dest, Path::new("jar-unused")).expect("extract_aar");
        assert_eq!(ex.package.as_deref(), Some("com.example.lib"));
        assert_eq!(ex.classes_jars.len(), 1);
        assert!(ex.res_dir.is_some());
        assert!(ex.r_txt.is_some());
        // Idempotent second call uses the marker.
        let ex2 = extract_aar(&aar_path, &dest, Path::new("jar-unused")).expect("cached");
        assert_eq!(ex2.package.as_deref(), Some("com.example.lib"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_traversal_absolute_and_backslash_entries() {
        for bad_name in [
            "../evil.txt",
            "res/../../evil.txt",
            "/abs/path.txt",
            "res\\evil.txt",
            "a//b.txt",
            "C:/evil.txt",
        ] {
            let base = tmpdir("trav");
            let dest = base.join("out");
            fs::create_dir_all(&dest).unwrap();
            let zip = build_zip(&[
                spec("classes.jar", b"ok", false),
                spec(bad_name, b"evil", false),
            ]);
            let err = extract_zip_allowlisted(&zip, &dest)
                .expect_err(&format!("should reject {bad_name:?}"));
            assert!(err.contains("Unsafe"), "{err}");
            assert!(!base.join("evil.txt").exists());
            let _ = fs::remove_dir_all(&base);
        }
    }

    #[test]
    fn rejects_crc_mismatch_duplicates_and_symlinks() {
        let base = tmpdir("crc");
        let dest = base.join("out");
        fs::create_dir_all(&dest).unwrap();
        let mut zip = build_zip(&[spec("classes.jar", b"gooddata", false)]);
        // Corrupt one payload byte (local data starts after 30-byte header + name).
        let data_off = 30 + "classes.jar".len();
        zip[data_off] ^= 0xFF;
        let err = extract_zip_allowlisted(&zip, &dest).expect_err("crc mismatch");
        assert!(err.contains("CRC-32"), "{err}");
        let _ = fs::remove_dir_all(&base);

        let base = tmpdir("dup");
        let dest = base.join("out");
        fs::create_dir_all(&dest).unwrap();
        let zip = build_zip(&[
            spec("classes.jar", b"one", false),
            spec("classes.jar", b"two", false),
        ]);
        let err = extract_zip_allowlisted(&zip, &dest).expect_err("duplicate");
        assert!(err.contains("Duplicate"), "{err}");
        let _ = fs::remove_dir_all(&base);

        let base = tmpdir("link");
        let dest = base.join("out");
        fs::create_dir_all(&dest).unwrap();
        let mut link = spec("classes.jar", b"/etc/passwd", false);
        link.unix_mode = 0o120_777;
        let zip = build_zip(&[link]);
        let err = extract_zip_allowlisted(&zip, &dest).expect_err("symlink");
        assert!(err.contains("symlink"), "{err}");
        let _ = fs::remove_dir_all(&base);
    }
}
