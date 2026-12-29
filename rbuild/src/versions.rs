//! Centralized Google / Android / Kotlin ecosystem version registry and host tuning helpers.
//!
//! Updating `rbuild` for new Android SDKs, R8, KSP2, Kotlin releases, or Maven mirrors only
//! requires updating this file — or placing a lightweight override file at
//! `$RBUILD_VERSIONS_FILE` or `~/.config/rbuild/versions.toml` with zero recompilation:
//!
//! ```toml
//! ksp2_version = "2.3.20"
//! ksp_language_version = "2.3"
//! ksp_api_version = "2.3"
//! jvm_target = "11"
//! target_sdk = 37
//! min_r8_for_kotlin_2_2 = 9
//! bundletool_version = "1.18.3"
//! repos = ["https://dl.google.com/dl/android/maven2", "https://repo.maven.apache.org/maven2"]
//! ```
//!
//! Runtime memory tuning can also be overridden without rebuilding:
//! `RBUILD_JVM_HEAP` (e.g. `1536m`), `RBUILD_MAX_WORKERS`,
//! `RBUILD_DAEMON_IDLE_SECS` (default `600`), `RBUILD_PARALLEL_STAGES`
//! (`1`/`0`), and `RBUILD_MEMORY_MODE` (`normal|constrained|critical`).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::thread;

pub const DEFAULT_REPOS: &[&str] = &[
    "https://dl.google.com/dl/android/maven2",
    "https://repo.maven.apache.org/maven2",
];

pub const DEFAULT_KSP2_VERSION: &str = "2.3.16";
pub const DEFAULT_KSP2_GROUP_ARTIFACT: &str =
    "com.google.devtools.ksp:symbol-processing-aa-embeddable";
pub const DEFAULT_KSP2_RUNTIME_COORD: &str =
    "com.google.devtools.ksp:symbol-processing-aa-embeddable:2.3.16";
pub const DEFAULT_KSP_LANGUAGE_VERSION: &str = "2.3";
pub const DEFAULT_KSP_API_VERSION: &str = "2.3";
pub const DEFAULT_JVM_TARGET: &str = "11";
pub const DEFAULT_MIN_SDK: u32 = 24;
pub const DEFAULT_TARGET_SDK: u32 = 37;
pub const DEFAULT_MIN_R8_FOR_KOTLIN_2_2: u32 = 9;
pub const DEFAULT_MIN_BUILD_TOOLS_16K: u32 = 35;
pub const DEFAULT_BUNDLETOOL_VERSION: &str = "1.18.3";
pub const DEFAULT_DAEMON_IDLE_SECS: u64 = 600;
pub const DEFAULT_COMPOSE_DEPS: &[&str] = &[
    "androidx.activity:activity-compose:1.13.1",
    "androidx.compose.material3:material3:1.5.0",
];

#[derive(Debug, Clone)]
pub struct EcosystemVersions {
    pub ksp2_version: String,
    pub ksp_language_version: String,
    pub ksp_api_version: String,
    pub jvm_target: String,
    pub default_min_sdk: u32,
    pub default_target_sdk: u32,
    pub min_r8_for_kotlin_2_2: u32,
    pub min_build_tools_16k: u32,
    pub bundletool_version: String,
    pub default_repos: Vec<String>,
    pub compose_deps: Vec<String>,
    pub override_source: Option<PathBuf>,
}

impl Default for EcosystemVersions {
    fn default() -> Self {
        Self {
            ksp2_version: DEFAULT_KSP2_VERSION.to_string(),
            ksp_language_version: DEFAULT_KSP_LANGUAGE_VERSION.to_string(),
            ksp_api_version: DEFAULT_KSP_API_VERSION.to_string(),
            jvm_target: DEFAULT_JVM_TARGET.to_string(),
            default_min_sdk: DEFAULT_MIN_SDK,
            default_target_sdk: DEFAULT_TARGET_SDK,
            min_r8_for_kotlin_2_2: DEFAULT_MIN_R8_FOR_KOTLIN_2_2,
            min_build_tools_16k: DEFAULT_MIN_BUILD_TOOLS_16K,
            bundletool_version: DEFAULT_BUNDLETOOL_VERSION.to_string(),
            default_repos: DEFAULT_REPOS.iter().map(|s| (*s).to_string()).collect(),
            compose_deps: DEFAULT_COMPOSE_DEPS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
            override_source: None,
        }
    }
}

impl EcosystemVersions {
    pub fn ksp2_runtime_coord(&self) -> String {
        format!("{DEFAULT_KSP2_GROUP_ARTIFACT}:{}", self.ksp2_version)
    }

    /// Loads defaults from an explicit versions.toml path (if it exists).
    pub fn from_file(path: &Path) -> Self {
        let mut cfg = Self::default();
        if let Ok(raw) = fs::read_to_string(path) {
            apply_versions_toml(&mut cfg, &raw);
            cfg.override_source = Some(path.to_path_buf());
        }
        cfg
    }

    pub fn load_with_overrides() -> Self {
        let mut cfg = match discover_versions_file() {
            Some(path) => Self::from_file(&path),
            None => Self::default(),
        };
        apply_env_overrides(&mut cfg);
        cfg
    }
}

/// Applies environment overrides (`RBUILD_KSP2_VERSION`, `RBUILD_JVM_TARGET`, `RBUILD_REPOS`).
pub fn apply_env_overrides(cfg: &mut EcosystemVersions) {
    if let Ok(v) = env::var("RBUILD_KSP2_VERSION") {
        let t = v.trim();
        if !t.is_empty() {
            cfg.ksp2_version = t.to_string();
        }
    }
    if let Ok(v) = env::var("RBUILD_JVM_TARGET") {
        let t = v.trim();
        if !t.is_empty() {
            cfg.jvm_target = t.to_string();
        }
    }
    if let Ok(v) = env::var("RBUILD_REPOS") {
        let list: Vec<String> = v
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();
        if !list.is_empty() {
            cfg.default_repos = list;
        }
    }
}

pub fn ecosystem_versions() -> &'static EcosystemVersions {
    static CACHE: OnceLock<EcosystemVersions> = OnceLock::new();
    CACHE.get_or_init(EcosystemVersions::load_with_overrides)
}

pub fn user_config_dir() -> Option<PathBuf> {
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME") {
        let p = PathBuf::from(xdg).join("rbuild");
        if !p.as_os_str().is_empty() {
            return Some(p);
        }
    }
    env::var_os("HOME").map(|h| PathBuf::from(h).join(".config").join("rbuild"))
}

fn discover_versions_file() -> Option<PathBuf> {
    if let Some(p) = env::var_os("RBUILD_VERSIONS_FILE") {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Some(path);
        }
    }
    let user_file = user_config_dir()?.join("versions.toml");
    user_file.is_file().then_some(user_file)
}

fn strip_comment_simple(line: &str) -> &str {
    let mut in_quotes = false;
    let mut prev_escape = false;
    for (idx, ch) in line.char_indices() {
        if prev_escape {
            prev_escape = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => prev_escape = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_quoted_string(raw: &str) -> Option<String> {
    let s = raw.trim();
    let inner = s.strip_prefix('"')?.strip_suffix('"')?;
    Some(inner.replace("\\\"", "\"").replace("\\\\", "\\"))
}

fn parse_quoted_array(raw: &str) -> Option<Vec<String>> {
    let inner = raw.trim().strip_prefix('[')?.strip_suffix(']')?.trim();
    if inner.is_empty() {
        return Some(Vec::new());
    }
    let mut out = Vec::new();
    let mut in_quotes = false;
    let mut prev_escape = false;
    let mut start = 0usize;
    for (idx, ch) in inner.char_indices() {
        if prev_escape {
            prev_escape = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => prev_escape = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                out.push(parse_quoted_string(&inner[start..idx])?);
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        out.push(parse_quoted_string(tail)?);
    }
    Some(out)
}

pub fn apply_versions_toml(cfg: &mut EcosystemVersions, raw: &str) {
    for line in raw.lines() {
        let trimmed = strip_comment_simple(line).trim();
        if trimmed.is_empty() || trimmed.starts_with('[') {
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        let val = val.trim();
        match key {
            "ksp2_version" => {
                if let Some(s) = parse_quoted_string(val).filter(|s| !s.is_empty()) {
                    cfg.ksp2_version = s;
                }
            }
            "ksp_language_version" => {
                if let Some(s) = parse_quoted_string(val).filter(|s| !s.is_empty()) {
                    cfg.ksp_language_version = s;
                }
            }
            "ksp_api_version" => {
                if let Some(s) = parse_quoted_string(val).filter(|s| !s.is_empty()) {
                    cfg.ksp_api_version = s;
                }
            }
            "jvm_target" => {
                if let Some(s) = parse_quoted_string(val).filter(|s| !s.is_empty()) {
                    cfg.jvm_target = s;
                }
            }
            "min_sdk" => {
                if let Ok(n) = val.parse::<u32>() {
                    cfg.default_min_sdk = n;
                }
            }
            "target_sdk" => {
                if let Ok(n) = val.parse::<u32>() {
                    cfg.default_target_sdk = n;
                }
            }
            "min_r8_for_kotlin_2_2" => {
                if let Ok(n) = val.parse::<u32>() {
                    cfg.min_r8_for_kotlin_2_2 = n;
                }
            }
            "min_build_tools_16k" => {
                if let Ok(n) = val.parse::<u32>() {
                    cfg.min_build_tools_16k = n;
                }
            }
            "bundletool_version" => {
                if let Some(s) = parse_quoted_string(val).filter(|s| !s.is_empty()) {
                    cfg.bundletool_version = s;
                }
            }
            "repos" => {
                if let Some(list) = parse_quoted_array(val).filter(|l| !l.is_empty()) {
                    cfg.default_repos = list;
                }
            }
            "compose_deps" => {
                if let Some(list) = parse_quoted_array(val).filter(|l| !l.is_empty()) {
                    cfg.compose_deps = list;
                }
            }
            _ => {}
        }
    }
}

/// Available-memory threshold (MiB) below which rbuild leaves normal mode:
/// parallel stages and the resident KSP daemon are disabled.
pub const MEMORY_CONSTRAINED_AVAIL_MB: u64 = 2048;
/// Available-memory threshold (MiB) for critical pressure: minimal workers,
/// short daemon idle timeout, and idle daemons stopped after the build.
pub const MEMORY_CRITICAL_AVAIL_MB: u64 = 1200;
/// Available-memory threshold (MiB) below which idle daemons are stopped
/// after a build (safety valve).
pub const MEMORY_STOP_DAEMONS_AVAIL_MB: u64 = 1024;

/// Host memory pressure tier, decided once per build from a single snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemoryMode {
    /// Enough RAM: parallel stages, warm KSP daemon, long daemon idle timeout.
    Normal,
    /// Tight RAM: sequential stages, one-shot KSP CLI, shorter idle timeout.
    Constrained,
    /// Very low RAM: minimal workers, shortest idle timeout, stop daemons after build.
    Critical,
}

impl MemoryMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            MemoryMode::Normal => "normal",
            MemoryMode::Constrained => "constrained",
            MemoryMode::Critical => "critical",
        }
    }
}

/// Memory policy snapshot for one rbuild process/build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryBudget {
    pub total_mb: Option<u64>,
    pub available_mb: Option<u64>,
    pub mode: MemoryMode,
    /// May library DEXing overlap with Kotlin compilation?
    pub parallel_stages: bool,
    /// May KSP run in a resident daemon JVM?
    pub ksp_daemon: bool,
    /// Stop idle build daemons at the end of the build if memory is tight?
    pub stop_daemons_after_build: bool,
    /// Worker cap for hash/download/AAR/KSP/D8 fallback pools.
    pub max_workers: usize,
    /// Thread count for the D8 daemon batch pool.
    pub d8_threads: usize,
    /// Idle lifetime for freshly spawned build daemons.
    pub daemon_idle_secs: u64,
    pub kotlinc_heap_mb: u64,
    pub ksp_heap_mb: u64,
    pub d8_heap_mb: u64,
    pub r8_heap_mb: u64,
}

impl MemoryBudget {
    pub fn heap_mb_for(&self, profile: JvmHeapProfile) -> u64 {
        match profile {
            JvmHeapProfile::Kotlinc => self.kotlinc_heap_mb,
            JvmHeapProfile::Ksp => self.ksp_heap_mb,
            JvmHeapProfile::D8 => self.d8_heap_mb,
            JvmHeapProfile::R8 => self.r8_heap_mb,
        }
    }

    /// Compact human-readable summary for `rbuild doctor` / diagnostics.
    pub fn summary(&self) -> String {
        format!(
            "{} mode ({} stages, KSP daemon {}, avail {} MiB, workers {}, D8 threads {}, idle {}s; heaps kt {}m/ksp {}m/d8 {}m/r8 {}m)",
            self.mode.as_str(),
            if self.parallel_stages {
                "parallel"
            } else {
                "sequential"
            },
            if self.ksp_daemon { "on" } else { "off" },
            self.available_mb
                .map(|m| m.to_string())
                .unwrap_or_else(|| "?".to_string()),
            self.max_workers,
            self.d8_threads,
            self.daemon_idle_secs,
            self.kotlinc_heap_mb,
            self.ksp_heap_mb,
            self.d8_heap_mb,
            self.r8_heap_mb
        )
    }
}

/// Parses an explicit `RBUILD_MEMORY_MODE` override (`normal|constrained|critical`).
pub fn parse_memory_mode(v: &str) -> Option<MemoryMode> {
    match v.trim().to_ascii_lowercase().as_str() {
        "normal" => Some(MemoryMode::Normal),
        "constrained" | "low" => Some(MemoryMode::Constrained),
        "critical" | "minimal" => Some(MemoryMode::Critical),
        _ => None,
    }
}

/// Parses boolean-ish env flag values (`1/true/yes`, `0/false/no`).
pub fn parse_bool_flag(v: &str) -> Option<bool> {
    let t = v.trim();
    if t == "0" || t.eq_ignore_ascii_case("false") || t.eq_ignore_ascii_case("no") {
        return Some(false);
    }
    if t == "1" || t.eq_ignore_ascii_case("true") || t.eq_ignore_ascii_case("yes") {
        return Some(true);
    }
    None
}

fn available_cpus() -> usize {
    thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(2)
}

fn max_workers_env_override() -> Option<usize> {
    env::var("RBUILD_MAX_WORKERS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| *n >= 1)
}

/// Pure worker-count calculation shared by `cpu_worker_count` and the memory budget.
/// Applies CPU, total-RAM, and live available-memory caps (or an explicit override).
pub fn worker_count_for(
    max_workers: usize,
    total_mb: Option<u64>,
    available_mb: Option<u64>,
    cpus: usize,
    override_n: Option<usize>,
) -> usize {
    let hard_max = max_workers.max(1);
    if let Some(n) = override_n {
        if n >= 1 {
            return n.min(hard_max);
        }
    }
    let ram_cap = match total_mb {
        Some(total) if total <= 4500 => 2,
        Some(total) if total <= 6500 => 4,
        _ => hard_max,
    };
    let mem_cap = match available_mb {
        Some(avail) if avail < 1800 => 2,
        Some(avail) if avail < 3000 => 3,
        _ => hard_max,
    };
    cpus.clamp(1, hard_max.min(ram_cap).min(mem_cap))
}

/// Returns a bounded worker count scaled to host CPU cores and RAM (preventing memory pressure
/// on 4–6 GB Termux tablets/phones). Override anytime via `RBUILD_MAX_WORKERS`.
pub fn cpu_worker_count(max_workers: usize) -> usize {
    worker_count_for(
        max_workers,
        detect_total_ram_mb(),
        detect_available_ram_mb(),
        available_cpus(),
        max_workers_env_override(),
    )
}

/// Reads total host RAM in MiB from `/proc/meminfo` (available on Linux and Termux Android).
pub fn detect_total_ram_mb() -> Option<u64> {
    parse_meminfo_mb("MemTotal:")
}

/// Reads currently available host RAM in MiB from `/proc/meminfo`.
pub fn detect_available_ram_mb() -> Option<u64> {
    parse_meminfo_mb("MemAvailable:")
}

fn parse_meminfo_mb(key: &str) -> Option<u64> {
    let meminfo = fs::read_to_string("/proc/meminfo").ok()?;
    for line in meminfo.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            let kb = rest.split_whitespace().next()?.parse::<u64>().ok()?;
            return Some(kb / 1024);
        }
    }
    None
}

/// Target workload profile for JVM heap sizing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JvmHeapProfile {
    Kotlinc,
    Ksp,
    D8,
    R8,
}

fn base_jvm_heap_mb(total_mb: Option<u64>, profile: JvmHeapProfile) -> u64 {
    match (total_mb, profile) {
        (Some(t), JvmHeapProfile::Kotlinc) if t <= 3500 => 1024,
        (Some(t), JvmHeapProfile::Ksp) if t <= 3500 => 768,
        (Some(t), JvmHeapProfile::D8) if t <= 3500 => 768,
        (Some(t), JvmHeapProfile::R8) if t <= 3500 => 1024,

        (Some(t), JvmHeapProfile::Kotlinc) if t <= 4500 => 1280,
        (Some(t), JvmHeapProfile::Ksp) if t <= 4500 => 1024,
        (Some(t), JvmHeapProfile::D8) if t <= 4500 => 768,
        (Some(t), JvmHeapProfile::R8) if t <= 4500 => 1280,

        (Some(t), JvmHeapProfile::Kotlinc) if t <= 6500 => 1536,
        (Some(t), JvmHeapProfile::Ksp) if t <= 6500 => 1280,
        (Some(t), JvmHeapProfile::D8) if t <= 6500 => 1024,
        (Some(t), JvmHeapProfile::R8) if t <= 6500 => 1536,

        (Some(t), JvmHeapProfile::Kotlinc) if t <= 9000 => 2560,
        (Some(t), JvmHeapProfile::Ksp) if t <= 9000 => 1536,
        (Some(t), JvmHeapProfile::D8) if t <= 9000 => 1536,
        (Some(t), JvmHeapProfile::R8) if t <= 9000 => 2560,

        (Some(_), JvmHeapProfile::Kotlinc) => 3072,
        (Some(_), JvmHeapProfile::Ksp) => 2048,
        (Some(_), JvmHeapProfile::D8) => 2048,
        (Some(_), JvmHeapProfile::R8) => 3072,

        (None, JvmHeapProfile::Ksp) => 1280,
        (None, JvmHeapProfile::D8) => 1024,
        (None, _) => 1536,
    }
}

/// Computes a sensible JVM heap size in MiB for the given total/available RAM and tool profile.
///
/// On 6 GB ARM64 devices (~5500-6200 MiB `MemTotal`), capping `kotlinc` at 1024 MiB causes heavy
/// Full GC thrashing (3-4x slower compiles, up to 11m on Wearsic), while 1536 MiB provides the optimal
/// performance without memory pressure or swapping when Kotlin and D8 daemons share RAM.
///
/// When live `MemAvailable` is tight, the heap tapers down with a *dynamic* floor
/// (512 MiB for Kotlin/R8, 384 MiB for KSP/D8) instead of clamping back up to a
/// large floor that would ignore the actual memory pressure.
pub fn compute_jvm_heap_mb(
    total_mb: Option<u64>,
    avail_mb: Option<u64>,
    profile: JvmHeapProfile,
) -> u64 {
    let base = base_jvm_heap_mb(total_mb, profile);
    if let Some(avail) = avail_mb {
        let (headroom, floor) = match profile {
            JvmHeapProfile::Kotlinc | JvmHeapProfile::R8 => (768, 512),
            JvmHeapProfile::Ksp => (512, 384),
            JvmHeapProfile::D8 => (640, 384),
        };
        if avail < base + headroom {
            let safe = avail.saturating_sub(headroom);
            let rounded = (safe / 128) * 128;
            return rounded.clamp(floor.min(base), base);
        }
    }
    base
}

/// Pure memory-budget computation for a given RAM snapshot and optional
/// `RBUILD_PARALLEL_STAGES` override.
pub fn memory_budget_for(
    total_mb: Option<u64>,
    available_mb: Option<u64>,
    parallel_override: Option<bool>,
) -> MemoryBudget {
    memory_budget_for_mode(total_mb, available_mb, parallel_override, None)
}

/// Like [`memory_budget_for`], with an optional forced [`MemoryMode`]
/// (`RBUILD_MEMORY_MODE=normal|constrained|critical`).
pub fn memory_budget_for_mode(
    total_mb: Option<u64>,
    available_mb: Option<u64>,
    parallel_override: Option<bool>,
    mode_override: Option<MemoryMode>,
) -> MemoryBudget {
    let effective_avail = available_mb
        .or_else(|| total_mb.map(|t| t / 2))
        .unwrap_or(8192);
    let normal =
        effective_avail >= MEMORY_CONSTRAINED_AVAIL_MB && total_mb.is_none_or(|t| t >= 4096);
    let detected_mode = if normal {
        MemoryMode::Normal
    } else if effective_avail >= MEMORY_CRITICAL_AVAIL_MB {
        MemoryMode::Constrained
    } else {
        MemoryMode::Critical
    };
    let mode = mode_override.unwrap_or(detected_mode);
    let parallel_stages = parallel_override.unwrap_or(mode == MemoryMode::Normal);
    let ksp_daemon = mode == MemoryMode::Normal;
    let stop_daemons_after_build = mode == MemoryMode::Critical;
    let max_workers = worker_count_for(
        8,
        total_mb,
        available_mb,
        available_cpus(),
        max_workers_env_override(),
    );
    // On 6 GB-class devices, limit D8's parallel batch pool so it does not
    // starve/overcommit while overlapped with the Kotlin compiler.
    let d8_threads = if total_mb.is_some_and(|t| t <= 6500) {
        if parallel_stages {
            max_workers.min(3)
        } else {
            max_workers.min(2)
        }
    } else {
        max_workers
    };
    let daemon_idle_secs = match mode {
        MemoryMode::Normal => DEFAULT_DAEMON_IDLE_SECS,
        MemoryMode::Constrained => 180,
        MemoryMode::Critical => 60,
    };
    MemoryBudget {
        total_mb,
        available_mb,
        mode,
        parallel_stages,
        ksp_daemon,
        stop_daemons_after_build,
        max_workers,
        d8_threads,
        daemon_idle_secs,
        kotlinc_heap_mb: compute_jvm_heap_mb(total_mb, available_mb, JvmHeapProfile::Kotlinc),
        ksp_heap_mb: compute_jvm_heap_mb(total_mb, available_mb, JvmHeapProfile::Ksp),
        d8_heap_mb: compute_jvm_heap_mb(total_mb, available_mb, JvmHeapProfile::D8),
        r8_heap_mb: compute_jvm_heap_mb(total_mb, available_mb, JvmHeapProfile::R8),
    }
}

static MEMORY_SNAPSHOT: OnceLock<(Option<u64>, Option<u64>)> = OnceLock::new();

/// Returns the process-wide memory budget, computed from a RAM snapshot taken
/// once from `/proc/meminfo` so every daemon spawn and stage decision in a
/// build agrees. Environment overrides (`RBUILD_PARALLEL_STAGES`,
/// `RBUILD_MEMORY_MODE`, `RBUILD_MAX_WORKERS`) are applied on every call.
pub fn memory_budget() -> MemoryBudget {
    let (total, avail) =
        *MEMORY_SNAPSHOT.get_or_init(|| (detect_total_ram_mb(), detect_available_ram_mb()));
    let parallel_override = env::var("RBUILD_PARALLEL_STAGES")
        .ok()
        .and_then(|v| parse_bool_flag(&v));
    let mode_override = env::var("RBUILD_MEMORY_MODE")
        .ok()
        .and_then(|v| parse_memory_mode(&v));
    match mode_override {
        Some(mode) => memory_budget_for_mode(total, avail, parallel_override, Some(mode)),
        None => memory_budget_for(total, avail, parallel_override),
    }
}

/// Returns the idle lifetime for warm build daemons in seconds.
/// Override with `RBUILD_DAEMON_IDLE_SECS` (default 600, lower under memory pressure).
pub fn daemon_idle_secs() -> u64 {
    if let Ok(v) = env::var("RBUILD_DAEMON_IDLE_SECS") {
        if let Ok(n) = v.trim().parse::<u64>() {
            if n >= 1 {
                return n;
            }
        }
    }
    memory_budget().daemon_idle_secs
}

/// Returns the `-Xmx...` flag for the requested JVM tool profile.
/// Override anytime via `RBUILD_JVM_HEAP` (e.g. `2048m`, `2g`).
pub fn jvm_heap_arg_for(profile: JvmHeapProfile) -> String {
    if let Ok(v) = env::var("RBUILD_JVM_HEAP") {
        let t = v.trim();
        if !t.is_empty() {
            if t.starts_with("-Xmx") {
                return t.to_string();
            }
            return format!("-Xmx{t}");
        }
    }
    let mb = memory_budget().heap_mb_for(profile);
    format!("-Xmx{mb}m")
}

/// Computes a safe JVM heap cap (`-Xmx...`) tuned for the Kotlin compiler daemon by default.
/// Override anytime via `RBUILD_JVM_HEAP` (e.g. `2048m`, `2g`).
pub fn jvm_heap_arg() -> String {
    jvm_heap_arg_for(JvmHeapProfile::Kotlinc)
}

/// Returns GC/memory flags that encourage resident build daemons to release
/// unused heap pages back to the OS when idle, and cap metaspace (measured
/// peak: Kotlin ~85 MiB, KSP ~77 MiB, D8 ~32 MiB on Wearsic) so a runaway
/// daemon can't grow unboundedly on 4-6 GB devices.
pub fn jvm_gc_args() -> Vec<String> {
    vec![
        "-XX:+UseG1GC".to_string(),
        "-XX:SoftRefLRUPolicyMSPerMB=50".to_string(),
        "-XX:MinHeapFreeRatio=15".to_string(),
        "-XX:MaxHeapFreeRatio=35".to_string(),
        "-XX:MaxMetaspaceSize=512m".to_string(),
    ]
}

/// Writes `contents` atomically via a unique temp sibling file + rename.
#[allow(dead_code)]
pub fn write_file_atomic(path: &Path, contents: &[u8]) -> Result<(), String> {
    // Bare filename ("versions.toml") has parent Some(""); skip create_dir_all("").
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let tid = format!("{:?}", thread::current().id())
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>();
    let tmp = PathBuf::from(format!(
        "{}.tmp.{}.{tid}",
        path.display(),
        std::process::id()
    ));
    fs::write(&tmp, contents).map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to finalize {}: {e}", path.display())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_ksp_coordinate_matches_version_constant() {
        let cfg = EcosystemVersions::default();
        assert_eq!(cfg.ksp2_runtime_coord(), DEFAULT_KSP2_RUNTIME_COORD);
        assert_eq!(cfg.bundletool_version, DEFAULT_BUNDLETOOL_VERSION);
    }

    #[test]
    fn parses_versions_override_toml() {
        let mut cfg = EcosystemVersions::default();
        let raw = r#"
            # Override after a new Google/Kotlin release
            ksp2_version = "2.4.1"
            ksp_language_version = "2.4"
            ksp_api_version = "2.4"
            jvm_target = "17"
            target_sdk = 38
            min_r8_for_kotlin_2_2 = 10
            bundletool_version = "1.19.0"
            repos = ["https://maven.example.com/repo", "https://dl.google.com/dl/android/maven2"]
            compose_deps = ["androidx.activity:activity-compose:1.14.0", "androidx.compose.material3:material3:1.6.0"]
        "#;
        apply_versions_toml(&mut cfg, raw);
        assert_eq!(cfg.ksp2_version, "2.4.1");
        assert_eq!(
            cfg.ksp2_runtime_coord(),
            "com.google.devtools.ksp:symbol-processing-aa-embeddable:2.4.1"
        );
        assert_eq!(cfg.ksp_language_version, "2.4");
        assert_eq!(cfg.ksp_api_version, "2.4");
        assert_eq!(cfg.jvm_target, "17");
        assert_eq!(cfg.default_target_sdk, 38);
        assert_eq!(cfg.min_r8_for_kotlin_2_2, 10);
        assert_eq!(cfg.bundletool_version, "1.19.0");
        assert_eq!(cfg.default_repos.len(), 2);
        assert_eq!(cfg.default_repos[0], "https://maven.example.com/repo");
        assert_eq!(cfg.compose_deps.len(), 2);
        assert_eq!(
            cfg.compose_deps[0],
            "androidx.activity:activity-compose:1.14.0"
        );
    }

    #[test]
    fn cpu_worker_count_clamps_sane_range() {
        assert!(cpu_worker_count(1) == 1);
        let n = cpu_worker_count(8);
        assert!((1..=8).contains(&n));
    }

    #[test]
    fn jvm_heap_arg_is_valid_xmx_flag() {
        let flag = jvm_heap_arg();
        assert!(flag.starts_with("-Xmx"), "unexpected heap flag: {flag}");
    }

    #[test]
    fn jvm_gc_args_bound_metaspace_and_release_heap() {
        let args = jvm_gc_args();
        assert!(args.iter().any(|a| a == "-XX:+UseG1GC"));
        assert!(args.iter().any(|a| a == "-XX:MinHeapFreeRatio=15"));
        assert!(args.iter().any(|a| a == "-XX:MaxHeapFreeRatio=35"));
        assert!(args.iter().any(|a| a == "-XX:MaxMetaspaceSize=512m"));
    }

    #[test]
    fn sizes_jvm_heap_sensibly_for_6gb_and_other_devices() {
        // 3 GB device
        assert_eq!(
            compute_jvm_heap_mb(Some(3000), Some(2000), JvmHeapProfile::Kotlinc),
            1024
        );
        assert_eq!(
            compute_jvm_heap_mb(Some(3000), Some(2000), JvmHeapProfile::D8),
            768
        );
        // 4 GB device
        assert_eq!(
            compute_jvm_heap_mb(Some(4096), Some(2800), JvmHeapProfile::Kotlinc),
            1280
        );
        // 6 GB ARM64 tablet (~5846 MiB MemTotal): choose 1536m automatically
        assert_eq!(
            compute_jvm_heap_mb(Some(5846), Some(3400), JvmHeapProfile::Kotlinc),
            1536
        );
        assert_eq!(
            compute_jvm_heap_mb(Some(5846), Some(3400), JvmHeapProfile::R8),
            1536
        );
        assert_eq!(
            compute_jvm_heap_mb(Some(5846), Some(3400), JvmHeapProfile::D8),
            1024
        );
        // KSP profile (6 GB device)
        assert_eq!(
            compute_jvm_heap_mb(Some(5846), Some(3400), JvmHeapProfile::Ksp),
            1280
        );
        // 6 GB device with tight MemAvailable (2000 MiB) tapers dynamically to 1152m
        assert_eq!(
            compute_jvm_heap_mb(Some(5846), Some(2000), JvmHeapProfile::Kotlinc),
            1152
        );
        // Under real pressure the dynamic floor drops below the old 1280m clamp
        assert_eq!(
            compute_jvm_heap_mb(Some(5846), Some(1300), JvmHeapProfile::Kotlinc),
            512
        );
        assert_eq!(
            compute_jvm_heap_mb(Some(5846), Some(900), JvmHeapProfile::D8),
            384
        );
        // 8 GB and 12 GB devices
        assert_eq!(
            compute_jvm_heap_mb(Some(8192), Some(5000), JvmHeapProfile::Kotlinc),
            2560
        );
        assert_eq!(
            compute_jvm_heap_mb(Some(12288), Some(9000), JvmHeapProfile::Kotlinc),
            3072
        );
    }

    #[test]
    fn memory_budget_modes_and_split() {
        // 6 GB device with plenty available -> Normal, parallel + KSP daemon.
        let normal = memory_budget_for(Some(5846), Some(2600), None);
        assert_eq!(normal.mode, MemoryMode::Normal);
        assert!(normal.parallel_stages);
        assert!(normal.ksp_daemon);
        assert!(!normal.stop_daemons_after_build);
        assert_eq!(normal.max_workers, 3);
        assert_eq!(normal.d8_threads, 3);
        assert_eq!(normal.daemon_idle_secs, DEFAULT_DAEMON_IDLE_SECS);
        assert_eq!(normal.kotlinc_heap_mb, 1536);
        assert_eq!(normal.ksp_heap_mb, 1280);
        assert_eq!(normal.d8_heap_mb, 1024);
        assert_eq!(normal.heap_mb_for(JvmHeapProfile::R8), 1536);

        // Env override can disable parallel stages while keeping normal heaps.
        let forced_seq = memory_budget_for(Some(5846), Some(2600), Some(false));
        assert_eq!(forced_seq.mode, MemoryMode::Normal);
        assert!(!forced_seq.parallel_stages);
        assert_eq!(forced_seq.d8_threads, 2);

        // Tight memory (1500 MiB available) -> Constrained: sequential, no KSP daemon.
        let tight = memory_budget_for(Some(5846), Some(1500), None);
        assert_eq!(tight.mode, MemoryMode::Constrained);
        assert!(!tight.parallel_stages);
        assert!(!tight.ksp_daemon);
        assert!(!tight.stop_daemons_after_build);
        assert_eq!(tight.max_workers, 2);
        assert_eq!(tight.d8_threads, 2);
        assert_eq!(tight.daemon_idle_secs, 180);
        assert!(tight.kotlinc_heap_mb <= 1024);
        assert!(tight.ksp_heap_mb <= 1024);
        assert!(tight.d8_heap_mb <= 768);

        // Very low memory (900 MiB) -> Critical: stop daemons after build, 60s idle.
        let critical = memory_budget_for(Some(5846), Some(900), None);
        assert_eq!(critical.mode, MemoryMode::Critical);
        assert!(!critical.parallel_stages);
        assert!(!critical.ksp_daemon);
        assert!(critical.stop_daemons_after_build);
        assert_eq!(critical.daemon_idle_secs, 60);
        assert_eq!(critical.kotlinc_heap_mb, 512);
        assert_eq!(critical.ksp_heap_mb, 384);
        assert_eq!(critical.d8_heap_mb, 384);
        assert!(critical.summary().contains("critical mode"));
        assert!(critical.summary().contains("sequential stages"));

        // 8 GB device keeps larger heaps and 8-thread D8 cap is not shrunk.
        let big = memory_budget_for(Some(8192), Some(5000), None);
        assert_eq!(big.mode, MemoryMode::Normal);
        assert_eq!(big.kotlinc_heap_mb, 2560);
        assert!(big.d8_threads >= 4);
        assert!(big.summary().contains("parallel stages"));
    }

    #[test]
    fn worker_count_respects_memory_and_override() {
        // 6 GB total, plenty available, 8 CPUs -> 4 worker cap from total RAM table.
        assert_eq!(worker_count_for(8, Some(5846), Some(4000), 8, None), 4);
        // Tight available memory caps to 3 then 2.
        assert_eq!(worker_count_for(8, Some(5846), Some(2500), 8, None), 3);
        assert_eq!(worker_count_for(8, Some(5846), Some(1400), 8, None), 2);
        // 4 GB device caps to 2.
        assert_eq!(worker_count_for(8, Some(4000), Some(2000), 8, None), 2);
        // Explicit env override wins (clamped by max_workers).
        assert_eq!(worker_count_for(8, Some(4000), Some(1200), 8, Some(6)), 6);
        assert_eq!(worker_count_for(4, Some(5846), Some(1200), 8, Some(6)), 4);
        // CPU count cap.
        assert_eq!(worker_count_for(8, Some(8192), Some(8000), 2, None), 2);
        assert_eq!(parse_memory_mode("normal"), Some(MemoryMode::Normal));
        assert_eq!(
            parse_memory_mode("Constrained"),
            Some(MemoryMode::Constrained)
        );
        assert_eq!(parse_memory_mode("critical"), Some(MemoryMode::Critical));
        assert_eq!(parse_memory_mode("minimal"), Some(MemoryMode::Critical));
        assert_eq!(parse_memory_mode("bogus"), None);
        // Forced mode overrides detection but keeps heap sizing data-driven.
        let forced =
            memory_budget_for_mode(Some(5846), Some(2800), None, Some(MemoryMode::Constrained));
        assert_eq!(forced.mode, MemoryMode::Constrained);
        assert!(!forced.parallel_stages);
        assert!(!forced.ksp_daemon);
        assert_eq!(forced.daemon_idle_secs, 180);
        assert_eq!(parse_bool_flag("YES"), Some(true));
        assert_eq!(parse_bool_flag("0"), Some(false));
        assert_eq!(parse_bool_flag("maybe"), None);
    }
}
