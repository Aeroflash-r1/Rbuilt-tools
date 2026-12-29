use std::fs;
use std::io::Read;
use std::path::Path;
use std::time::UNIX_EPOCH;

use crate::cas::Sha256;
use crate::config::WorkspaceConfig;

/// Computes a pure-Rust fingerprint over all watched source files
/// (`rbuild.toml`, `kotlin_dir`, `res_dir`, `manifest`) using file path,
/// size, mtime, and a content hash. The content hash catches same-size
/// edits whose mtime is preserved (e.g. editors/tools that restore
/// timestamps), which a metadata-only fingerprint would miss.
/// Portable across Linux and ARM64 Android (Termux) with zero external crates.
pub fn snapshot_workspace(project_dir: &Path, ws: &WorkspaceConfig) -> String {
    let mut h = Sha256::new();
    let cfg = project_dir.join("rbuild.toml");
    hash_meta(&mut h, &cfg);
    for m in &ws.modules {
        hash_meta(&mut h, &m.manifest);
        hash_tree_meta(&mut h, &m.kotlin_dir);
        hash_tree_meta(&mut h, &m.java_dir);
        hash_tree_meta(&mut h, &m.res_dir);
        hash_tree_meta(&mut h, &m.assets_dir);
        hash_tree_meta(&mut h, &m.jni_libs_dir);
        hash_tree_meta(&mut h, &m.c_dir);
        hash_tree_meta(&mut h, &m.rust_dir);
    }
    h.finish_hex()
}

fn hash_tree_meta(h: &mut Sha256, dir: &Path) {
    if !dir.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        if p.is_dir() {
            hash_tree_meta(h, &p);
        } else {
            hash_meta(h, &p);
        }
    }
}

fn hash_meta(h: &mut Sha256, path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        h.update(path.to_string_lossy().as_bytes());
        h.update(b"\0");
        h.update(&meta.len().to_le_bytes());
        let nanos = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        h.update(&nanos.to_le_bytes());
        // Content-hash fallback: detects edits that preserve size and mtime.
        match fs::File::open(path) {
            Ok(mut file) => {
                let mut content = Sha256::new();
                let mut buf = [0u8; 64 * 1024];
                let mut ok = true;
                loop {
                    match file.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => content.update(&buf[..n]),
                        Err(_) => {
                            ok = false;
                            break;
                        }
                    }
                }
                if ok {
                    h.update(b"content\0");
                    h.update(content.finish_hex().as_bytes());
                } else {
                    h.update(b"content-unreadable\0");
                }
            }
            Err(_) => {
                h.update(b"content-missing\0");
            }
        }
        h.update(b"\0");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::WorkspaceConfig;
    use std::process::Command;

    fn empty_ws() -> WorkspaceConfig {
        WorkspaceConfig {
            name: "watch-test".to_string(),
            modules: Vec::new(),
            signing: None,
            flavors: Vec::new(),
            build_types: Vec::new(),
            pre_build: Vec::new(),
            post_build: Vec::new(),
        }
    }

    fn touch_at(path: &Path, epoch_secs: u64) -> bool {
        Command::new("touch")
            .arg("-d")
            .arg(format!("@{epoch_secs}"))
            .arg(path)
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    #[test]
    fn snapshot_detects_same_size_edit_with_preserved_mtime() {
        let base = std::env::temp_dir().join(format!(
            "rbuild_watch_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let cfg = base.join("rbuild.toml");
        fs::write(&cfg, "name = \"aaaa\"\n").unwrap();
        // Pin mtime so the rewrite below can restore exactly the same value.
        if !touch_at(&cfg, 1_700_000_000) {
            let _ = fs::remove_dir_all(&base);
            return; // `touch -d @epoch` unavailable on this host; skip gracefully.
        }
        let ws = empty_ws();
        let before = snapshot_workspace(&base, &ws);
        assert_eq!(before, snapshot_workspace(&base, &ws), "stable snapshot");

        // Same size, different content, identical mtime: metadata-only
        // fingerprints would miss this; the content hash must catch it.
        fs::write(&cfg, "name = \"bbbb\"\n").unwrap();
        assert!(touch_at(&cfg, 1_700_000_000));
        let after_edit = snapshot_workspace(&base, &ws);
        assert_ne!(
            before, after_edit,
            "content edit with preserved mtime must be detected"
        );

        // Different size is of course also detected, and restoring the
        // original bytes (with the pinned mtime) reproduces the fingerprint.
        fs::write(&cfg, "name = \"aaaa\"\n").unwrap();
        assert!(touch_at(&cfg, 1_700_000_000));
        assert_eq!(before, snapshot_workspace(&base, &ws));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn snapshot_changes_when_tree_file_appears() {
        let base = std::env::temp_dir().join(format!(
            "rbuild_watch_tree_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&base);
        let src = base.join("src/main/kotlin");
        fs::create_dir_all(&src).unwrap();
        fs::write(base.join("rbuild.toml"), "name = \"x\"\n").unwrap();
        fs::write(src.join("Main.kt"), "class Main").unwrap();

        let toml = "name = \"x\"\npackage = \"com.example.x\"\n";
        let mut ws = crate::config::parse_workspace_toml(toml, &base, &base.join("rbuild.toml"))
            .expect("parse");
        let before = snapshot_workspace(&base, &ws);
        fs::write(src.join("Other.kt"), "class Other").unwrap();
        let after_add = snapshot_workspace(&base, &ws);
        assert_ne!(before, after_add);

        // Edit a tree file in place.
        fs::write(src.join("Main.kt"), "class Main2").unwrap();
        let after_edit = snapshot_workspace(&base, &ws);
        assert_ne!(after_add, after_edit);
        ws.modules.clear();
        let _ = fs::remove_dir_all(&base);
    }
}
