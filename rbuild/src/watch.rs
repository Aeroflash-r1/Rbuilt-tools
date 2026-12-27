use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::cas::Sha256;
use crate::config::WorkspaceConfig;

/// Computes a lightweight pure-Rust fingerprint over all watched source files
/// (`rbuild.toml`, `kotlin_dir`, `res_dir`, `manifest`) using file path, size, and mtime.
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
        h.update(&meta.len().to_le_bytes());
        let nanos = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or_else(|| {
                SystemTime::UNIX_EPOCH
                    .elapsed()
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            });
        h.update(&nanos.to_le_bytes());
    }
}
