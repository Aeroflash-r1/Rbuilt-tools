use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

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

/// Extracts an `.aar` archive into `dest_dir` (idempotent if `.rbuild_extracted` marker exists).
/// Uses `unzip` if present on PATH, falling back to JDK's `jar xf`.
pub fn extract_aar(
    aar_path: &Path,
    dest_dir: &Path,
    jar_tool: &Path,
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

            let status = Command::new("unzip")
                .arg("-q")
                .arg("-o")
                .arg(aar_path)
                .arg("-d")
                .arg(&tmp_dir)
                .output();

            let extracted_ok = match status {
                Ok(out) => out.status.success(),
                Err(_) => false,
            };

            if !extracted_ok {
                let out = Command::new(jar_tool)
                    .arg("xf")
                    .arg(fs::canonicalize(aar_path).unwrap_or_else(|_| aar_path.to_path_buf()))
                    .current_dir(&tmp_dir)
                    .output()
                    .map_err(|e| format!("failed to run jar xf on {}: {e}", aar_path.display()))?;
                if !out.status.success() {
                    let _ = fs::remove_dir_all(&tmp_dir);
                    return Err(format!(
                        "failed to extract AAR {}: {}",
                        aar_path.display(),
                        String::from_utf8_lossy(&out.stderr)
                    ));
                }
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
