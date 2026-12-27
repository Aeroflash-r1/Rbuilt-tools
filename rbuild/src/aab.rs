use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::zip_append::write_file_zip_entries;

/// Encodes a minimal spec-compliant `BundleConfig.pb` (`com.android.bundle.BundleConfig`)
/// in pure Rust protobuf wire format (zero external protobuf crates).
///
/// Field numbers from AOSP `bundletool/src/main/proto/config.proto`:
/// - BundleConfig.bundletool = 1 (message Bundletool { string version = 2; })
/// - BundleConfig.optimizations = 2 (message Optimizations { SplitsConfig splits_config = 1; })
///   - SplitsConfig.split_dimension = 1 (repeated SplitDimension { Value value = 1; bool negate = 2; })
///     - SplitDimension.Value: ABI=1, SCREEN_DENSITY=2, LANGUAGE=3
pub fn encode_bundle_config_pb(bundletool_version: &str) -> Vec<u8> {
    let mut bundletool_msg = Vec::new();
    pb_bytes(&mut bundletool_msg, 2, bundletool_version.as_bytes());

    let mut splits_msg = Vec::new();
    for dim in [1u64, 2u64, 3u64] {
        let mut split_dim = Vec::new();
        pb_varint_field(&mut split_dim, 1, dim);
        pb_bytes(&mut splits_msg, 1, &split_dim);
    }

    let mut opts_msg = Vec::new();
    pb_bytes(&mut opts_msg, 1, &splits_msg);

    let mut root = Vec::new();
    pb_bytes(&mut root, 1, &bundletool_msg);
    pb_bytes(&mut root, 2, &opts_msg);
    root
}

fn pb_varint(buf: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut b = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        buf.push(b);
        if val == 0 {
            break;
        }
    }
}

fn pb_varint_field(buf: &mut Vec<u8>, field_num: u64, val: u64) {
    pb_varint(buf, field_num << 3);
    pb_varint(buf, val);
}

fn pb_bytes(buf: &mut Vec<u8>, field_num: u64, data: &[u8]) {
    pb_varint(buf, (field_num << 3) | 2);
    pb_varint(buf, data.len() as u64);
    buf.extend_from_slice(data);
}

/// Assembles a deterministic Android App Bundle (`.aab`) from a proto-format base APK
/// produced by `aapt2 link --proto-format`, compiled `.dex` files, and optional extra
/// `assets/` / `lib/<abi>/*.so` entries.
pub fn assemble_aab(
    proto_apk: &Path,
    dex_files: &[PathBuf],
    extra_entries: &[(String, PathBuf)],
    unpack_dir: &Path,
    jar_tool: &Path,
    out_aab: &Path,
) -> Result<(), String> {
    if unpack_dir.exists() {
        fs::remove_dir_all(unpack_dir)
            .map_err(|e| format!("failed to clear {}: {e}", unpack_dir.display()))?;
    }
    fs::create_dir_all(unpack_dir)
        .map_err(|e| format!("failed to create {}: {e}", unpack_dir.display()))?;

    // Unpack aapt2's --proto-format output (contains AndroidManifest.xml, resources.pb, res/, assets/).
    let unzip_ok = Command::new("unzip")
        .args(["-q", "-o"])
        .arg(proto_apk)
        .arg("-d")
        .arg(unpack_dir)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !unzip_ok {
        let abs = fs::canonicalize(proto_apk).unwrap_or_else(|_| proto_apk.to_path_buf());
        let out = Command::new(jar_tool)
            .arg("xf")
            .arg(&abs)
            .current_dir(unpack_dir)
            .output()
            .map_err(|e| format!("failed to unpack proto APK: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "failed to unpack proto APK {}: {}",
                proto_apk.display(),
                String::from_utf8_lossy(&out.stderr)
            ));
        }
    }

    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    let bundle_config_path = unpack_dir.join("BundleConfig.pb");
    fs::write(
        &bundle_config_path,
        encode_bundle_config_pb(&crate::versions::ecosystem_versions().bundletool_version),
    )
    .map_err(|e| format!("write BundleConfig.pb failed: {e}"))?;
    entries.push(("BundleConfig.pb".to_string(), bundle_config_path));

    // Move AndroidManifest.xml -> base/manifest/AndroidManifest.xml
    let mf = unpack_dir.join("AndroidManifest.xml");
    if !mf.is_file() {
        return Err("proto APK missing AndroidManifest.xml".to_string());
    }
    entries.push(("base/manifest/AndroidManifest.xml".to_string(), mf));

    // resources.pb -> base/resources.pb
    let res_pb = unpack_dir.join("resources.pb");
    if res_pb.is_file() {
        entries.push(("base/resources.pb".to_string(), res_pb));
    }

    // res/** -> base/res/**
    let res_dir = unpack_dir.join("res");
    if res_dir.is_dir() {
        collect_zip_dir(&res_dir, &res_dir, "base/res", &mut entries)?;
    }

    // assets/** -> base/assets/**
    let assets_dir = unpack_dir.join("assets");
    if assets_dir.is_dir() {
        collect_zip_dir(&assets_dir, &assets_dir, "base/assets", &mut entries)?;
    }

    // Extra module + AAR assets/ -> base/assets/, lib/<abi>/*.so -> base/lib/,
    // and any classpath resources (e.g. KSP META-INF/services) -> base/root/.
    for (zip_name, file_path) in extra_entries {
        let target = aab_target_path(zip_name);
        if entries.iter().any(|(k, _)| k == &target) {
            continue;
        }
        entries.push((target, file_path.clone()));
    }

    // classes*.dex -> base/dex/classes*.dex
    for dex in dex_files {
        let name = dex
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| "invalid dex filename".to_string())?;
        entries.push((format!("base/dex/{name}"), dex.clone()));
    }

    // Deterministic entry ordering.
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    write_file_zip_entries(out_aab, &entries)
}

fn aab_target_path(zip_name: &str) -> String {
    if zip_name.starts_with("assets/") || zip_name.starts_with("lib/") {
        format!("base/{zip_name}")
    } else {
        let clean = zip_name.trim_start_matches("root/");
        format!("base/root/{clean}")
    }
}

fn collect_zip_dir(
    base: &Path,
    dir: &Path,
    zip_prefix: &str,
    out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    let mut items: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("failed to list {}: {e}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to read dir entry: {e}"))?;
    items.sort_by_key(|e| e.path());
    for item in items {
        let path = item.path();
        if path.is_dir() {
            collect_zip_dir(base, &path, zip_prefix, out)?;
        } else {
            let rel = path
                .strip_prefix(base)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((format!("{zip_prefix}/{rel}"), path));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_non_empty_bundle_config_pb() {
        let pb = encode_bundle_config_pb("1.18.3");
        // Tag 0x0a = field 1 length-delimited (bundletool)
        // Tag 0x12 = field 2 length-delimited (bundletool.version)
        assert_eq!(pb[0], 0x0a);
        assert_eq!(pb[2], 0x12);
        assert!(pb.windows(6).any(|w| w == b"1.18.3"));
    }

    #[test]
    fn maps_extra_entries_to_bundletool_allowed_dirs() {
        assert_eq!(
            aab_target_path("assets/config.json"),
            "base/assets/config.json"
        );
        assert_eq!(
            aab_target_path("lib/arm64-v8a/libdemo.so"),
            "base/lib/arm64-v8a/libdemo.so"
        );
        assert_eq!(
            aab_target_path("META-INF/services/com.example.Svc"),
            "base/root/META-INF/services/com.example.Svc"
        );
    }
}
