use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::lock::FileLock;
use crate::zip_append::{encode_zip_entries_bytes, read_zip_stored_entries};

fn resolve_shared_cache_dir(
    rbuild_override: Option<&Path>,
    xdg_cache: Option<&Path>,
    home: Option<&Path>,
    temp_dir: &Path,
) -> PathBuf {
    if let Some(v) = rbuild_override.filter(|p| !p.as_os_str().is_empty()) {
        return v.to_path_buf();
    }
    if let Some(xdg) = xdg_cache.filter(|p| !p.as_os_str().is_empty()) {
        return xdg.join("rbuild");
    }
    if let Some(home) = home.filter(|p| !p.as_os_str().is_empty()) {
        return home.join(".cache").join("rbuild");
    }
    temp_dir.join("rbuild-cache")
}

/// Shared cross-project cache root (`~/.cache/rbuild`, `$XDG_CACHE_HOME/rbuild`, or `$RBUILD_SHARED_CACHE_DIR`),
/// used for Maven library downloads (`m2/`) and pre-dexed library DEX entries.
pub fn shared_cache_dir() -> PathBuf {
    let rbuild_override = env::var_os("RBUILD_SHARED_CACHE_DIR").map(PathBuf::from);
    let xdg_cache = env::var_os("XDG_CACHE_HOME").map(PathBuf::from);
    let home = env::var_os("HOME").map(PathBuf::from);
    resolve_shared_cache_dir(
        rbuild_override.as_deref(),
        xdg_cache.as_deref(),
        home.as_deref(),
        &env::temp_dir(),
    )
}

/// Generates a 32-hex-char auth token for the local build daemons.
/// Mixes `/dev/urandom` with several fallback entropy sources so a fresh
/// token is produced even in restricted sandboxes.
pub fn generate_daemon_token() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut seed = Vec::with_capacity(128);
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        let mut buf = [0u8; 32];
        if f.read_exact(&mut buf).is_ok() {
            seed.extend_from_slice(&buf);
        }
    }
    if seed.is_empty() {
        if let Ok(uuid) = std::fs::read_to_string("/proc/sys/kernel/random/uuid") {
            seed.extend_from_slice(uuid.trim().as_bytes());
        }
        if let Ok(mut f) = std::fs::File::open("/dev/random") {
            let mut buf = [0u8; 16];
            if f.read_exact(&mut buf).is_ok() {
                seed.extend_from_slice(&buf);
            }
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    seed.extend_from_slice(&nanos.to_le_bytes());
    let stack_marker = 0u8;
    let stack_addr = &stack_marker as *const u8 as usize;
    seed.extend_from_slice(&stack_addr.to_le_bytes());
    seed.extend_from_slice(&std::process::id().to_le_bytes());
    seed.extend_from_slice(format!("{:?}", thread::current().id()).as_bytes());
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write(&seed);
    seed.extend_from_slice(&hasher.finish().to_le_bytes());
    sha256_bytes(&seed)[..32].to_string()
}

/// Length-checked constant-time-ish string comparison for daemon tokens.
pub fn daemon_token_eq(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// FIPS 180-4 SHA-256 initial hash constants.
const H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// FIPS 180-4 SHA-256 round constants.
const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: H0,
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total_len += data.len() as u64;
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            if data.len() < need {
                self.buf[self.buf_len..self.buf_len + data.len()].copy_from_slice(data);
                self.buf_len += data.len();
                return;
            }
            self.buf[self.buf_len..64].copy_from_slice(&data[..need]);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
            data = &data[need..];
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finish_hex(mut self) -> String {
        let bit_len = self.total_len * 8;
        self.update(&[0x80]);
        if self.buf_len > 56 {
            let pad = 64 - self.buf_len;
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
            let _ = pad;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = String::with_capacity(64);
        for word in self.state {
            use std::fmt::Write;
            let _ = write!(&mut out, "{word:08x}");
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
        self.state[5] = self.state[5].wrapping_add(f);
        self.state[6] = self.state[6].wrapping_add(g);
        self.state[7] = self.state[7].wrapping_add(h);
    }
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finish_hex()
}

pub fn sha256_file(path: &Path) -> Result<String, String> {
    let mut file =
        fs::File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finish_hex())
}

pub fn hash_file_into(hasher: &mut Sha256, label: &str, path: &Path) -> Result<(), String> {
    hash_file_into_with_content_sha256(hasher, label, path).map(|_| ())
}

/// Streams `path` into `hasher` exactly like `hash_file_into` (label, `\0`, length,
/// content, `\0`), while also returning the plain SHA-256 of the file content
/// (no framing) so callers can reuse the same read for another cache key.
pub fn hash_file_into_with_content_sha256(
    hasher: &mut Sha256,
    label: &str,
    path: &Path,
) -> Result<String, String> {
    let mut file = fs::File::open(path)
        .map_err(|e| format!("cache hash failed reading {}: {e}", path.display()))?;
    let len = file
        .metadata()
        .map_err(|e| format!("cache hash failed stat {}: {e}", path.display()))?
        .len();
    hasher.update(label.as_bytes());
    hasher.update(&[0u8]);
    hasher.update(&len.to_le_bytes());
    let mut content = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("cache hash failed reading {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        content.update(&buf[..n]);
        hasher.update(&buf[..n]);
    }
    hasher.update(&[0u8]);
    Ok(content.finish_hex())
}

/// Optional HTTP Level-2 Remote CAS backend (`GET/PUT <url>/actions/<key>.zip`).
#[derive(Debug, Clone)]
pub struct RemoteCasConfig {
    pub base_url: String,
    pub push: bool,
    pub offline: bool,
}

/// Content-addressed build cache storing stage outputs as directory snapshots
/// keyed by SHA-256 of tool version, flags, and sorted input file hashes.
#[derive(Debug, Clone)]
pub struct CasCache {
    root: PathBuf,
    enabled: bool,
    remote: Option<RemoteCasConfig>,
}

impl CasCache {
    pub fn new(root: PathBuf, enabled: bool) -> Self {
        Self {
            root,
            enabled,
            remote: None,
        }
    }

    pub fn with_remote(mut self, remote: Option<RemoteCasConfig>) -> Self {
        self.remote = remote;
        self
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn remote_config(&self) -> Option<RemoteCasConfig> {
        self.remote.clone()
    }

    pub fn remote_summary(&self) -> Option<String> {
        self.remote.as_ref().map(|r| {
            if r.offline {
                format!("{} (paused: --offline)", r.base_url)
            } else if r.push {
                format!("{} (pull+push)", r.base_url)
            } else {
                format!("{} (pull)", r.base_url)
            }
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn entry_dir(&self, key: &str) -> PathBuf {
        let component = cas_key_component(key);
        let prefix = component.get(..2).unwrap_or("xx");
        self.root.join("actions").join(prefix).join(component)
    }

    fn key_lock_path(&self, key: &str) -> PathBuf {
        let component = cas_key_component(key);
        let prefix = component.get(..2).unwrap_or("xx");
        self.root
            .join("actions")
            .join(prefix)
            .join(format!("{component}.lock"))
    }

    /// Restores a cached directory snapshot into `dest_dir`. Returns `Ok(true)` on cache hit.
    pub fn restore_dir(&self, key: &str, dest_dir: &Path) -> Result<bool, String> {
        if !self.enabled {
            return Ok(false);
        }
        let src = self.entry_dir(key);
        let _entry_lock = FileLock::acquire(
            &self.key_lock_path(key),
            "cache restore",
            Some(Duration::from_secs(300)),
        )?;
        let marker = src.join(".rbuild_complete");
        if !marker.is_file() && !self.try_pull_remote(key, &src) {
            return Ok(false);
        }
        if dest_dir.exists() {
            fs::remove_dir_all(dest_dir)
                .map_err(|e| format!("failed to clear {}: {e}", dest_dir.display()))?;
        }
        fs::create_dir_all(dest_dir)
            .map_err(|e| format!("failed to create {}: {e}", dest_dir.display()))?;
        if let Err(err) = copy_dir_recursive(&src, dest_dir, true) {
            let _ = fs::remove_dir_all(dest_dir);
            return Err(err);
        }
        Ok(true)
    }

    /// Saves `src_dir` into the cache under `key` (and uploads to remote CAS when `--remote-cache-push` is enabled).
    pub fn store_dir(&self, key: &str, src_dir: &Path) -> Result<(), String> {
        if !self.enabled {
            return Ok(());
        }
        let dest = self.entry_dir(key);
        let _entry_lock = FileLock::acquire(
            &self.key_lock_path(key),
            "cache store",
            Some(Duration::from_secs(300)),
        )?;
        if !dest.join(".rbuild_complete").is_file() {
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!("failed to create cache parent {}: {e}", parent.display())
                })?;
            }
            let tid = format!("{:?}", thread::current().id())
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect::<String>();
            let tmp = PathBuf::from(format!(
                "{}.tmp.{}.{tid}",
                dest.display(),
                std::process::id()
            ));
            if tmp.exists() {
                let _ = fs::remove_dir_all(&tmp);
            }
            fs::create_dir_all(&tmp)
                .map_err(|e| format!("failed to create cache tmp {}: {e}", tmp.display()))?;
            if let Err(err) = copy_dir_recursive(src_dir, &tmp, false) {
                let _ = fs::remove_dir_all(&tmp);
                return Err(err);
            }
            if let Err(e) = fs::write(tmp.join(".rbuild_complete"), b"ok") {
                let _ = fs::remove_dir_all(&tmp);
                return Err(format!(
                    "failed to finalize cache entry {}: {e}",
                    dest.display()
                ));
            }
            if dest.join(".rbuild_complete").is_file() {
                let _ = fs::remove_dir_all(&tmp);
            } else {
                if dest.exists() {
                    let _ = fs::remove_dir_all(&dest);
                }
                if fs::rename(&tmp, &dest).is_err() {
                    let _ = fs::remove_dir_all(&tmp);
                    if !dest.join(".rbuild_complete").is_file() {
                        return Err(format!("failed to commit cache entry {}", dest.display()));
                    }
                }
            }
        }
        self.try_push_remote(key, &dest);
        Ok(())
    }

    fn try_pull_remote(&self, key: &str, entry_dir: &Path) -> bool {
        let Some(ref remote) = self.remote else {
            return false;
        };
        if remote.offline {
            return false;
        }
        if !remote_base_url_allowed(&remote.base_url) {
            eprintln!(
                "warning: ignoring remote CAS URL (expected https://, or http:// on loopback): {}",
                remote.base_url
            );
            return false;
        }
        let url = format!(
            "{}/actions/{}.zip",
            remote.base_url.trim_end_matches('/'),
            cas_key_component(key)
        );
        // Download to a temp file (bounded by --max-filesize and re-checked
        // below) instead of buffering the whole response in memory.
        let Some(parent) = entry_dir.parent() else {
            return false;
        };
        if fs::create_dir_all(parent).is_err() {
            return false;
        }
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let download_path = parent.join(format!(
            "{}.pull.{}.{nanos}.zip",
            entry_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("entry"),
            std::process::id()
        ));
        let mut cmd = Command::new("curl");
        cmd.args([
            "-fsSL",
            "--connect-timeout",
            "3",
            "--max-time",
            "120",
            "--max-filesize",
            &MAX_REMOTE_CAS_BYTES.to_string(),
            "-o",
        ])
        .arg(&download_path);
        // The bearer token goes through curl's config file (stdin), never
        // through argv where every local process could read it via /proc.
        let token_config = match remote_cache_token() {
            Some(token) => match curl_header_config(&token) {
                Some(cfg) => Some(cfg),
                None => {
                    eprintln!(
                        "warning: ignoring RBUILD_REMOTE_CACHE_TOKEN with characters that cannot be sent safely"
                    );
                    None
                }
            },
            None => None,
        };
        if token_config.is_some() {
            cmd.arg("--config").arg("-").stdin(Stdio::piped());
        }
        cmd.stdout(Stdio::null()).stderr(Stdio::null());
        let mut child = match cmd.arg(&url).spawn() {
            Ok(child) => child,
            Err(_) => {
                let _ = fs::remove_file(&download_path);
                return false;
            }
        };
        if let Some(cfg) = &token_config {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(cfg.as_bytes());
            }
        }
        let status_ok = child.wait().map(|s| s.success()).unwrap_or(false);
        if !status_ok {
            // Includes ordinary cache misses (HTTP 404) — stay quiet.
            let _ = fs::remove_file(&download_path);
            return false;
        }
        let downloaded_len = fs::metadata(&download_path)
            .map(|m| m.len())
            .unwrap_or(u64::MAX);
        if downloaded_len > MAX_REMOTE_CAS_BYTES {
            eprintln!(
                "warning: remote CAS entry for {} exceeds {MAX_REMOTE_CAS_BYTES} bytes; ignoring",
                cas_key_component(key)
            );
            let _ = fs::remove_file(&download_path);
            return false;
        }
        let zip_bytes = match fs::read(&download_path) {
            Ok(bytes) => bytes,
            Err(_) => {
                let _ = fs::remove_file(&download_path);
                return false;
            }
        };
        let _ = fs::remove_file(&download_path);
        let Ok(entries) = read_zip_stored_entries(&zip_bytes) else {
            return false;
        };
        if !verify_cas_manifest(&entries) {
            return false;
        }
        let tmp = entry_dir.with_file_name(format!(
            "{}.pull.{}.tmp",
            entry_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("entry"),
            std::process::id()
        ));
        if tmp.exists() && fs::remove_dir_all(&tmp).is_err() {
            return false;
        }
        if fs::create_dir_all(&tmp).is_err() {
            return false;
        }
        for (rel, data) in &entries {
            if rel == CAS_MANIFEST_NAME || rel == ".rbuild_complete" {
                continue;
            }
            if !safe_zip_rel_path(rel) {
                let _ = fs::remove_dir_all(&tmp);
                return false;
            }
            let target = tmp.join(rel);
            if let Some(parent) = target.parent() {
                if fs::create_dir_all(parent).is_err() {
                    let _ = fs::remove_dir_all(&tmp);
                    return false;
                }
            }
            if fs::write(&target, data).is_err() {
                let _ = fs::remove_dir_all(&tmp);
                return false;
            }
        }
        if fs::write(tmp.join(".rbuild_complete"), b"ok").is_err() {
            let _ = fs::remove_dir_all(&tmp);
            return false;
        }
        if entry_dir.exists() && fs::remove_dir_all(entry_dir).is_err() {
            let _ = fs::remove_dir_all(&tmp);
            return false;
        }
        if fs::rename(&tmp, entry_dir).is_err() {
            let _ = fs::remove_dir_all(&tmp);
            return false;
        }
        true
    }

    fn try_push_remote(&self, key: &str, entry_dir: &Path) {
        let Some(ref remote) = self.remote else {
            return;
        };
        if !remote.push || remote.offline {
            return;
        }
        let component = cas_key_component(key);
        if !remote_base_url_allowed(&remote.base_url) {
            eprintln!(
                "warning: remote CAS push skipped for {component}: unsupported URL (expected https://, or http:// on loopback)"
            );
            return;
        }
        let mut entries = Vec::new();
        if let Err(e) = collect_zip_dir(entry_dir, entry_dir, &mut entries) {
            eprintln!("warning: remote CAS push skipped for {component}: failed to collect cache entry: {e}");
            return;
        }
        entries.push((
            CAS_MANIFEST_NAME.to_string(),
            build_cas_manifest(&entries).into_bytes(),
        ));
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let bytes = match encode_zip_entries_bytes(&entries) {
            Ok(bytes) => bytes,
            Err(e) => {
                eprintln!(
                    "warning: remote CAS push skipped for {component}: failed to encode ZIP: {e}"
                );
                return;
            }
        };
        if bytes.len() as u64 > MAX_REMOTE_CAS_BYTES {
            eprintln!(
                "warning: remote CAS push skipped for {component}: entry exceeds {MAX_REMOTE_CAS_BYTES} bytes"
            );
            return;
        }
        let url = format!(
            "{}/actions/{component}.zip",
            remote.base_url.trim_end_matches('/')
        );
        let mut cmd = Command::new("curl");
        cmd.args([
            "-fsS",
            "-X",
            "PUT",
            "--connect-timeout",
            "3",
            "--max-time",
            "120",
            "--data-binary",
            "@-",
        ]);
        // Bearer token via a private (0600) curl config file passed with
        // --config, never via argv (`ps` / /proc/<pid>/cmdline). stdin is
        // already used for the upload payload, so `--config -` cannot be
        // used here the way the pull path uses it.
        let mut token_config_path: Option<PathBuf> = None;
        if let Some(token) = remote_cache_token() {
            match curl_header_config(&token) {
                Some(cfg) => {
                    let nanos = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_nanos())
                        .unwrap_or(0);
                    let cfg_path = env::temp_dir()
                        .join(format!("rbuild-curl-config.{}.{nanos}", std::process::id()));
                    match write_private_token_config(&cfg_path, &cfg) {
                        Ok(()) => {
                            cmd.arg("--config").arg(&cfg_path);
                            token_config_path = Some(cfg_path);
                        }
                        Err(e) => {
                            eprintln!("warning: remote CAS push for {component} proceeding without token: failed to write curl config: {e}");
                        }
                    }
                }
                None => {
                    eprintln!("warning: remote CAS push for {component} proceeding without token: RBUILD_REMOTE_CACHE_TOKEN contains characters that cannot be sent safely");
                }
            }
        }
        let mut child = match cmd
            .arg(&url)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(child) => child,
            Err(e) => {
                if let Some(p) = &token_config_path {
                    let _ = fs::remove_file(p);
                }
                eprintln!(
                    "warning: remote CAS push failed for {component}: failed to run curl: {e}"
                );
                return;
            }
        };
        let mut write_err: Option<std::io::Error> = None;
        if let Some(mut stdin) = child.stdin.take() {
            if let Err(e) = stdin.write_all(&bytes) {
                write_err = Some(e);
            }
        }
        let output = child.wait_with_output();
        if let Some(p) = &token_config_path {
            let _ = fs::remove_file(p);
        }
        if let Some(e) = write_err {
            eprintln!(
                "warning: remote CAS push failed for {component}: failed to upload data: {e}"
            );
            return;
        }
        match output {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                let stderr = String::from_utf8_lossy(&out.stderr);
                let stderr = stderr.trim();
                if stderr.is_empty() {
                    eprintln!(
                        "warning: remote CAS push failed for {component}: curl exited with {}",
                        out.status
                    );
                } else {
                    eprintln!("warning: remote CAS push failed for {component}: curl exited with {}: {stderr}", out.status);
                }
            }
            Err(e) => {
                eprintln!("warning: remote CAS push failed for {component}: {e}");
            }
        }
    }

    pub fn clear(&self) -> Result<(), String> {
        if self.root.exists() {
            fs::remove_dir_all(&self.root)
                .map_err(|e| format!("failed to remove cache {}: {e}", self.root.display()))?;
        }
        Ok(())
    }
}

const CAS_MANIFEST_NAME: &str = ".rbuild_content";
const DEFAULT_SHARED_CACHE_MAX_MB: u64 = 2048;

fn remote_cache_token() -> Option<String> {
    env::var("RBUILD_REMOTE_CACHE_TOKEN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

/// Upper bound for a single remote CAS ZIP (pull download and push upload).
const MAX_REMOTE_CAS_BYTES: u64 = 512 * 1024 * 1024;

/// Returns the host portion of a URL authority (`host[:port]` or `[v6]:port`),
/// rejecting empty hosts, userinfo tricks, and malformed ports.
fn url_host(authority: &str) -> Option<&str> {
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    if let Some(rest) = host_port.strip_prefix('[') {
        let (v6, after) = rest.split_once(']')?;
        if v6.is_empty() {
            return None;
        }
        if !after.is_empty() {
            let port = after.strip_prefix(':')?;
            if port.is_empty() || !port.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
        }
        Some(v6)
    } else {
        let (host, port) = match host_port.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (host_port, None),
        };
        if let Some(p) = port {
            if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
        }
        if host.is_empty() {
            return None;
        }
        Some(host)
    }
}

/// Only HTTPS remote cache URLs are used, plus plain HTTP for loopback hosts
/// (`localhost`, `127.0.0.0/8`, `::1`) to support local proxy/test servers.
/// Anything else (`file://`, `ftp://`, non-loopback `http://`, … accepted by
/// curl) is rejected before any request is made.
fn remote_base_url_allowed(base_url: &str) -> bool {
    let trimmed = base_url.trim();
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let (scheme, rest) = if let Some(rest) = lower.strip_prefix("https://") {
        ("https", rest)
    } else if let Some(rest) = lower.strip_prefix("http://") {
        ("http", rest)
    } else {
        return false;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.is_empty() {
        return false;
    }
    let Some(host) = url_host(authority) else {
        return false;
    };
    if scheme == "https" {
        return true;
    }
    // Plain HTTP is only permitted for loopback hosts and must not carry userinfo.
    if authority.contains('@') {
        return false;
    }
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
        || host
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// A CAS key is normally a 64-char SHA-256 hex digest. Any other key is
/// mapped to the SHA-256 of its bytes so the resulting path component is
/// always a short ASCII name: slicing/using the raw key could panic on a
/// multi-byte char boundary or escape the cache root via `/`/`..`.
fn cas_key_component(key: &str) -> String {
    let safe = !key.is_empty()
        && key.len() <= 128
        && !key.starts_with('.')
        && !key.contains("..")
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
    if safe {
        key.to_string()
    } else {
        sha256_bytes(key.as_bytes())
    }
}

/// Builds a curl config-file snippet carrying the bearer token. Tokens with
/// control characters, quotes, or backslashes are rejected rather than
/// escaped ambiguously.
fn curl_header_config(token: &str) -> Option<String> {
    if token.is_empty()
        || token
            .chars()
            .any(|c| c.is_control() || c == '"' || c == '\\')
    {
        return None;
    }
    Some(format!("header = \"Authorization: Bearer {token}\"\n"))
}

/// Writes curl config contents to a fresh file with owner-only permissions
/// (0600 on Unix) so the token is not readable by other local users.
fn write_private_token_config(path: &Path, contents: &str) -> Result<(), std::io::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(contents.as_bytes())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, contents)
    }
}

fn safe_zip_rel_path(rel: &str) -> bool {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.contains('\\')
        || rel
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return false;
    }
    Path::new(rel)
        .components()
        .all(|c| matches!(c, Component::Normal(_)))
}

/// Builds a deterministic per-file SHA-256 manifest for remote CAS integrity checks.
fn build_cas_manifest(entries: &[(String, Vec<u8>)]) -> String {
    let mut rows: Vec<(String, String)> = entries
        .iter()
        .filter(|(rel, _)| rel != CAS_MANIFEST_NAME && rel != ".rbuild_complete")
        .map(|(rel, data)| (rel.clone(), sha256_bytes(data)))
        .collect();
    rows.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::from("rbuild-cas-v1\n");
    for (rel, hash) in rows {
        out.push_str(&hash);
        out.push('\t');
        out.push_str(&rel);
        out.push('\n');
    }
    out
}

/// Verifies that every file in a pulled remote CAS entry matches its manifest hashes.
fn verify_cas_manifest(entries: &[(String, Vec<u8>)]) -> bool {
    let Some((_, manifest_bytes)) = entries.iter().find(|(rel, _)| rel == CAS_MANIFEST_NAME) else {
        return false;
    };
    let Ok(manifest) = std::str::from_utf8(manifest_bytes) else {
        return false;
    };
    let mut lines = manifest.lines();
    if lines.next() != Some("rbuild-cas-v1") {
        return false;
    }
    let mut expected = std::collections::BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((hash, rel)) = line.split_once('\t') else {
            return false;
        };
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return false;
        }
        if !safe_zip_rel_path(rel) || expected.insert(rel.to_string(), hash.to_string()).is_some() {
            return false;
        }
    }
    let mut actual = std::collections::BTreeMap::new();
    for (rel, data) in entries {
        if rel == CAS_MANIFEST_NAME || rel == ".rbuild_complete" {
            continue;
        }
        if !safe_zip_rel_path(rel) || actual.insert(rel.clone(), sha256_bytes(data)).is_some() {
            return false;
        }
    }
    expected == actual
}

/// Returns the shared-cache action size cap in bytes.
/// `RBUILD_SHARED_CACHE_MAX_MB=0` disables automatic pruning; default is 2048 MiB.
pub fn shared_cache_max_bytes_from(raw: Option<&str>) -> Option<u64> {
    let mb = match raw.map(str::trim) {
        Some(s) if !s.is_empty() => s.parse::<u64>().unwrap_or(DEFAULT_SHARED_CACHE_MAX_MB),
        _ => DEFAULT_SHARED_CACHE_MAX_MB,
    };
    if mb == 0 {
        None
    } else {
        Some(mb.saturating_mul(1024 * 1024))
    }
}

pub fn shared_cache_max_bytes() -> Option<u64> {
    shared_cache_max_bytes_from(env::var("RBUILD_SHARED_CACHE_MAX_MB").ok().as_deref())
}

fn dir_size_and_mtime(path: &Path) -> (u64, SystemTime) {
    let mut total = 0u64;
    let mut newest = UNIX_EPOCH;
    let Ok(entries) = fs::read_dir(path) else {
        return (0, newest);
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            let (sz, mt) = dir_size_and_mtime(&p);
            total = total.saturating_add(sz);
            if mt > newest {
                newest = mt;
            }
        } else {
            total = total.saturating_add(meta.len());
            if let Ok(mt) = meta.modified() {
                if mt > newest {
                    newest = mt;
                }
            }
        }
    }
    (total, newest)
}

/// Prunes the shared action CAS to stay under `max_bytes` (evicting oldest entries first,
/// skipping entries currently locked by another process). Returns bytes freed.
pub fn prune_actions_dir(actions_dir: &Path, max_bytes: u64) -> Result<u64, String> {
    if !actions_dir.is_dir() {
        return Ok(0);
    }
    let mut entries: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
    for prefix in fs::read_dir(actions_dir)
        .map_err(|e| format!("failed to scan {}: {e}", actions_dir.display()))?
        .flatten()
    {
        let prefix_path = prefix.path();
        if !prefix_path.is_dir() {
            continue;
        }
        let Ok(children) = fs::read_dir(&prefix_path) else {
            continue;
        };
        for child in children.flatten() {
            let path = child.path();
            if !path.is_dir() || !path.join(".rbuild_complete").is_file() {
                continue;
            }
            let (size, mtime) = dir_size_and_mtime(&path);
            entries.push((path, size, mtime));
        }
    }
    let total: u64 = entries.iter().map(|e| e.1).sum();
    if total <= max_bytes {
        return Ok(0);
    }
    // Evict down to 80% of the cap so pruning isn't run on every build.
    let target = max_bytes.saturating_mul(80) / 100;
    entries.sort_by_key(|a| a.2);
    let mut remaining = total;
    let mut freed = 0u64;
    for (path, size, _) in entries {
        if remaining <= target {
            break;
        }
        let Some(key) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let lock_path = path.with_file_name(format!("{key}.lock"));
        match FileLock::try_acquire(&lock_path) {
            Ok(Some(_guard)) => {
                if fs::remove_dir_all(&path).is_ok() {
                    remaining = remaining.saturating_sub(size);
                    freed = freed.saturating_add(size);
                }
            }
            _ => continue,
        }
    }
    Ok(freed)
}

/// Best-effort automatic pruning of the shared action CAS, invoked after a build.
pub fn prune_shared_cache() -> Result<u64, String> {
    let Some(max_bytes) = shared_cache_max_bytes() else {
        return Ok(0);
    };
    prune_actions_dir(&shared_cache_dir().join("actions"), max_bytes)
}

fn collect_zip_dir(
    base: &Path,
    dir: &Path,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), String> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        if name == ".rbuild_complete" {
            continue;
        }
        let p = entry.path();
        if p.is_dir() {
            collect_zip_dir(base, &p, out)?;
        } else {
            let rel = p
                .strip_prefix(base)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            let data = fs::read(&p).map_err(|e| e.to_string())?;
            out.push((rel, data));
        }
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path, skip_marker: bool) -> Result<(), String> {
    if !src.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dst).map_err(|e| format!("failed to create {}: {e}", dst.display()))?;
    for entry in fs::read_dir(src).map_err(|e| format!("failed to read {}: {e}", src.display()))? {
        let entry = entry.map_err(|e| format!("failed to read dir entry: {e}"))?;
        let name = entry.file_name();
        if skip_marker && name == ".rbuild_complete" {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(&name);
        if src_path.is_dir() {
            copy_dir_recursive(&src_path, &dst_path, skip_marker)?;
        } else {
            // Try hardlink first (zero-copy); fall back to regular copy across filesystems.
            if fs::hard_link(&src_path, &dst_path).is_err() {
                fs::copy(&src_path, &dst_path).map_err(|e| {
                    format!(
                        "failed to copy {} -> {}: {e}",
                        src_path.display(),
                        dst_path.display()
                    )
                })?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_nist_vectors() {
        assert_eq!(
            sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_bytes(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn sha256_streaming_matches_in_memory() {
        let base = std::env::temp_dir().join("rbuild_test_cas_stream");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let file = base.join("payload.bin");
        let data: Vec<u8> = (0u8..=255).cycle().take(150_000).collect();
        fs::write(&file, &data).unwrap();
        assert_eq!(sha256_file(&file).unwrap(), sha256_bytes(&data));
        let mut h1 = Sha256::new();
        hash_file_into(&mut h1, "payload", &file).unwrap();
        let mut h2 = Sha256::new();
        h2.update(b"payload\0");
        h2.update(&(data.len() as u64).to_le_bytes());
        h2.update(&data);
        h2.update(&[0u8]);
        assert_eq!(h1.finish_hex(), h2.finish_hex());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn hash_file_into_with_content_sha256_matches_separate_hashes() {
        let base =
            std::env::temp_dir().join(format!("rbuild_test_cas_dual_hash_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let file = base.join("Source.kt");
        let data: Vec<u8> = (0u8..=255).cycle().take(200_000).collect();
        fs::write(&file, &data).unwrap();

        let mut framed = Sha256::new();
        let content_sha =
            hash_file_into_with_content_sha256(&mut framed, "kt/Source.kt", &file).unwrap();
        let mut expected_framed = Sha256::new();
        hash_file_into(&mut expected_framed, "kt/Source.kt", &file).unwrap();
        assert_eq!(framed.finish_hex(), expected_framed.finish_hex());
        assert_eq!(content_sha, sha256_bytes(&data));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn shared_cache_dir_precedence() {
        let tmp = Path::new("/tmp");
        assert_eq!(
            resolve_shared_cache_dir(
                Some(Path::new("/custom/rbuild")),
                Some(Path::new("/xdg")),
                Some(Path::new("/home/u")),
                tmp,
            ),
            PathBuf::from("/custom/rbuild")
        );
        assert_eq!(
            resolve_shared_cache_dir(
                None,
                Some(Path::new("/xdg")),
                Some(Path::new("/home/u")),
                tmp
            ),
            PathBuf::from("/xdg/rbuild")
        );
        assert_eq!(
            resolve_shared_cache_dir(None, None, Some(Path::new("/home/u")), tmp),
            PathBuf::from("/home/u/.cache/rbuild")
        );
        assert_eq!(
            resolve_shared_cache_dir(None, Some(Path::new("")), Some(Path::new("")), tmp),
            PathBuf::from("/tmp/rbuild-cache")
        );
    }

    #[test]
    fn cas_manifest_detects_corruption_missing_files_and_traversal() {
        let entries = vec![
            ("classes/Foo.class".to_string(), b"foo".to_vec()),
            ("res/values/a.xml".to_string(), b"xml".to_vec()),
        ];
        let manifest = build_cas_manifest(&entries);
        let mut valid = entries.clone();
        valid.push((CAS_MANIFEST_NAME.to_string(), manifest.into_bytes()));
        assert!(verify_cas_manifest(&valid));

        let mut corrupt = valid.clone();
        corrupt[0].1 = b"bar".to_vec();
        assert!(!verify_cas_manifest(&corrupt));

        let mut missing = valid.clone();
        missing.remove(1);
        assert!(!verify_cas_manifest(&missing));

        assert!(!verify_cas_manifest(&entries));
        assert!(safe_zip_rel_path("classes/Foo.class"));
        assert!(!safe_zip_rel_path("../evil"));
        assert!(!safe_zip_rel_path("/abs/path"));
        assert!(!safe_zip_rel_path("a/./b"));
        assert!(!safe_zip_rel_path("a\\b"));
    }

    #[test]
    fn remote_restore_verifies_manifest_and_rejects_tampering() {
        let base =
            std::env::temp_dir().join(format!("rbuild_test_cas_remote_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let local_root = base.join("local");
        let key = "a".repeat(64);
        let entries = vec![
            ("classes/Main.class".to_string(), b"class-bytes".to_vec()),
            ("res/raw/a.txt".to_string(), b"hello".to_vec()),
        ];
        let mut zentries = entries.clone();
        zentries.push((
            CAS_MANIFEST_NAME.to_string(),
            build_cas_manifest(&entries).into_bytes(),
        ));
        let zip = encode_zip_entries_bytes(&zentries).expect("zip");

        // Serve the two ZIPs over a tiny local HTTP stub (remote CAS is
        // http/https only) and capture request headers to prove the bearer
        // token is sent (via curl config/stdin, not argv).
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind stub");
        let port = listener.local_addr().unwrap().port();
        let zip_for_server = zip.clone();
        // The tampered ZIP is written after the first restore below; the
        // server reads bodies from this shared slot per-request order.
        let bodies = std::sync::Arc::new(std::sync::Mutex::new(vec![zip_for_server]));
        let bodies_for_server = bodies.clone();
        let server = thread::spawn(move || {
            let mut requests: Vec<String> = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept");
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let mut raw: Vec<u8> = Vec::new();
                let mut buf = [0u8; 4096];
                while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => raw.extend_from_slice(&buf[..n]),
                    }
                }
                requests.push(String::from_utf8_lossy(&raw).to_string());
                let body = {
                    let guard = bodies_for_server.lock().unwrap();
                    guard.first().cloned().unwrap_or_default()
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
                // Rotate to the next prepared body for the following request.
                let mut guard = bodies_for_server.lock().unwrap();
                if !guard.is_empty() {
                    guard.remove(0);
                }
            }
            requests
        });

        std::env::set_var("RBUILD_REMOTE_CACHE_TOKEN", "test-token-123");
        let cache = CasCache::new(local_root, true).with_remote(Some(RemoteCasConfig {
            base_url: format!("http://127.0.0.1:{port}"),
            push: false,
            offline: false,
        }));
        let dest = base.join("dest");
        assert!(cache.restore_dir(&key, &dest).expect("restore"));
        assert_eq!(
            fs::read(dest.join("classes/Main.class")).unwrap(),
            b"class-bytes"
        );
        assert_eq!(fs::read(dest.join("res/raw/a.txt")).unwrap(), b"hello");

        let bad_key = "b".repeat(64);
        let mut bad = zentries.clone();
        bad[0].1 = b"tampered".to_vec();
        let bad_zip = encode_zip_entries_bytes(&bad).expect("zip");
        bodies.lock().unwrap().push(bad_zip);
        let dest2 = base.join("dest2");
        assert!(!cache.restore_dir(&bad_key, &dest2).expect("restore bad"));
        let requests = server.join().expect("http stub thread");
        std::env::remove_var("RBUILD_REMOTE_CACHE_TOKEN");
        assert_eq!(requests.len(), 2);
        for req in &requests {
            let lower = req.to_ascii_lowercase();
            assert!(
                lower.contains("authorization: bearer test-token-123"),
                "bearer token must reach the server as a header, got: {req}"
            );
            assert!(
                req.starts_with("GET /actions/"),
                "unexpected request: {req}"
            );
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cas_key_components_are_safe_and_never_panic() {
        // Valid SHA-256 hex keys keep their identity (and on-disk layout).
        let hex = "a".repeat(64);
        assert_eq!(cas_key_component(&hex), hex);
        // Multi-byte first char must not panic on slicing.
        assert_eq!(cas_key_component(&"é".repeat(40)).len(), 64);
        assert_eq!(cas_key_component(""), sha256_bytes(b""));
        // Traversal attempts are hashed into a plain component.
        for bad in ["../../evil", "/abs/path", "..", "a/b", "a\\b", ".hidden"] {
            let c = cas_key_component(bad);
            assert!(
                !c.contains('/') && !c.contains('\\') && !c.contains(".."),
                "{bad} -> {c}"
            );
            assert_eq!(c.len(), 64);
        }
        // entry_dir for hostile keys stays under <root>/actions/<prefix>/.
        let cache = CasCache::new(PathBuf::from("/tmp/rbuild-cas-key-test"), true);
        for bad in ["../../evil", "éé", ""] {
            let dir = cache.entry_dir(bad);
            assert!(
                dir.starts_with("/tmp/rbuild-cas-key-test/actions"),
                "{dir:?}"
            );
            assert!(dir.components().all(|c| c.as_os_str() != ".."));
        }
        assert!(!remote_base_url_allowed("file:///tmp/x"));
        assert!(!remote_base_url_allowed("ftp://example.com/x"));
        assert!(remote_base_url_allowed("https://cache.example.com"));
        assert!(remote_base_url_allowed(
            "https://cache.example.com:8443/prefix"
        ));
        assert!(remote_base_url_allowed("http://127.0.0.1:8080"));
        assert!(remote_base_url_allowed("http://LOCALHOST:8080/base"));
        assert!(remote_base_url_allowed("http://[::1]:9000"));
        assert!(remote_base_url_allowed("http://127.5.6.7"));
        // Plain HTTP is restricted to loopback hosts; userinfo lookalikes are rejected.
        for bad in [
            "http://example.com",
            "http://192.168.1.10:8080",
            "http://10.0.0.1",
            "http://127.0.0.1.evil.example",
            "http://localhost@evil.example",
            "http://localhost.evil.example",
            "http://[::2]:8080",
            "https://",
            "https:///path",
            "https://host:notaport",
            "http://",
            "https://cache.example.com/with space",
            "",
        ] {
            assert!(!remote_base_url_allowed(bad), "should reject {bad:?}");
        }
        assert_eq!(
            curl_header_config("tok123").as_deref(),
            Some("header = \"Authorization: Bearer tok123\"\n")
        );
        assert!(curl_header_config("bad\"token").is_none());
        assert!(curl_header_config("bad\ntoken").is_none());
    }

    #[test]
    fn parses_shared_cache_limit_override() {
        assert_eq!(shared_cache_max_bytes_from(None), Some(2048 * 1024 * 1024));
        assert_eq!(
            shared_cache_max_bytes_from(Some("128")),
            Some(128 * 1024 * 1024)
        );
        assert_eq!(shared_cache_max_bytes_from(Some("0")), None);
    }

    #[test]
    fn prune_actions_dir_evicts_entries_until_under_cap() {
        let base =
            std::env::temp_dir().join(format!("rbuild_test_cas_prune_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let actions = base.join("actions");
        for prefix in ["aa", "bb", "cc"] {
            let dir = actions
                .join(prefix)
                .join(format!("{prefix}{}", "0".repeat(62)));
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("payload.bin"), vec![b'x'; 1000]).unwrap();
            fs::write(dir.join(".rbuild_complete"), b"ok").unwrap();
            thread::sleep(Duration::from_millis(20));
        }
        // Each entry is 1000 + 2 bytes; cap 2100 => evict to 80% (1680) => two entries removed.
        let freed = prune_actions_dir(&actions, 2100).expect("prune");
        assert_eq!(freed, 2004);
        let remaining = fs::read_dir(actions.join("aa"))
            .unwrap()
            .chain(fs::read_dir(actions.join("bb")).unwrap())
            .chain(fs::read_dir(actions.join("cc")).unwrap())
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_dir())
            .count();
        assert_eq!(remaining, 1);
        // Under the cap: no-op.
        assert_eq!(prune_actions_dir(&actions, 10_000).expect("prune noop"), 0);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn daemon_token_generation_and_constant_time_compare() {
        let t1 = generate_daemon_token();
        let t2 = generate_daemon_token();
        assert_eq!(t1.len(), 32);
        assert_eq!(t2.len(), 32);
        assert_ne!(t1, t2);
        assert!(t1.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(daemon_token_eq(&t1, &t1));
        assert!(!daemon_token_eq(&t1, &t2));
        assert!(!daemon_token_eq(&t1, &t1[..31]));
        assert!(!daemon_token_eq("", &t1));
        assert!(daemon_token_eq("", ""));
    }
}
