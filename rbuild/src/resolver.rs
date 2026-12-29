use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::cas::{sha256_bytes, sha256_file, shared_cache_dir};
use crate::json::{parse_json, JsonValue};
use crate::ui::{fmt_duration, StatusLine};
use crate::versions::{cpu_worker_count, ecosystem_versions, write_file_atomic};

#[allow(dead_code)]
pub const DEFAULT_REPOS: &[&str] = crate::versions::DEFAULT_REPOS;

const META_WORKERS: usize = 16;
const DOWNLOAD_WORKERS: usize = 8;
const MAX_DOWNLOAD_ATTEMPTS: usize = 5;
const MAX_META_ATTEMPTS: usize = 3;

#[derive(Debug, Clone)]
pub struct ResolvedArtifact {
    pub group: String,
    pub artifact: String,
    pub version: String,
    pub ext: String,
    pub url: String,
    pub sha256: String,
    pub local_path: PathBuf,
    /// Verification provenance: `module-sha256` / `module-sha1` (checksum in
    /// Gradle `.module` metadata), `sidecar-sha256` / `sidecar-sha1`
    /// (repository `.sha256`/`.sha1` sidecar), `lockfile` (recorded in a v2
    /// lockfile / verified against the lockfile SHA-256), `legacy-lockfile`
    /// (pre-provenance v1 lock), or `unverified` (no checksum anywhere).
    pub checksum_source: String,
}

/// Provenance label when no checksum could be verified for an artifact.
pub const CHECKSUM_SOURCE_UNVERIFIED: &str = "unverified";
/// Provenance label for artifacts from pre-provenance (v1) lockfiles.
pub const CHECKSUM_SOURCE_LEGACY_LOCKFILE: &str = "legacy-lockfile";

fn module_source(algo: &str) -> String {
    format!("module-{algo}")
}

fn sidecar_source(algo: &str) -> String {
    format!("sidecar-{algo}")
}

fn is_unverified_checksum_source(source: &str) -> bool {
    source == CHECKSUM_SOURCE_UNVERIFIED || source == CHECKSUM_SOURCE_LEGACY_LOCKFILE
}

fn valid_checksum_source(source: &str) -> bool {
    matches!(
        source,
        "module-sha256"
            | "module-sha1"
            | "sidecar-sha256"
            | "sidecar-sha1"
            | "lockfile"
            | "legacy-lockfile"
            | "unverified"
    )
}

/// Env fallback (`RBUILD_REQUIRE_CHECKSUMS=1`) so host-side resolutions
/// (KSP processors, compiler plugins, unit tests) obey the same policy
/// when the CLI flag propagation sets it.
fn require_checksums_env() -> bool {
    std::env::var("RBUILD_REQUIRE_CHECKSUMS")
        .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn warn_unverified_artifacts(artifacts: &[ResolvedArtifact]) {
    let unverified: Vec<&ResolvedArtifact> = artifacts
        .iter()
        .filter(|a| is_unverified_checksum_source(&a.checksum_source))
        .collect();
    if unverified.is_empty() {
        return;
    }
    eprintln!(
        "  warning: {} artifact(s) loaded WITHOUT checksum verification (integrity unverified; pass --require-checksums to fail):",
        unverified.len()
    );
    for a in &unverified {
        eprintln!(
            "    unverified: {}:{}:{} ({}) from {} [{}]",
            a.group, a.artifact, a.version, a.ext, a.url, a.checksum_source
        );
    }
}

fn enforce_require_checksums(
    artifacts: &[ResolvedArtifact],
    require_checksums: bool,
) -> Result<(), String> {
    if !require_checksums {
        return Ok(());
    }
    let unverified: Vec<String> = artifacts
        .iter()
        .filter(|a| is_unverified_checksum_source(&a.checksum_source))
        .map(|a| {
            format!(
                "{}:{}:{} ({}) from {} [{}]",
                a.group, a.artifact, a.version, a.ext, a.url, a.checksum_source
            )
        })
        .collect();
    if unverified.is_empty() {
        return Ok(());
    }
    Err(format!(
        "--require-checksums: {} artifact(s) have no verifiable checksum and cannot be trusted:\n  {}\nRegenerate the lockfile (delete rbuild.lock) or use repositories that publish .module checksums/.sha256 sidecars.",
        unverified.len(),
        unverified.join("\n  ")
    ))
}

#[derive(Debug, Clone)]
struct DepSpec {
    group: String,
    artifact: String,
    version: String,
}

/// Expected content digest for a downloaded artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExpectedChecksum {
    algo: &'static str, // "sha256" or "sha1"
    hex: String,
}

#[derive(Debug, Clone)]
struct ArtifactMeta {
    ext: String,
    url: String,
    deps: Vec<DepSpec>,
    /// Checksum published in the `.module` file entry for the chosen artifact,
    /// when present (avoids an extra sidecar HTTP request on download).
    checksum: Option<ExpectedChecksum>,
}

#[derive(Debug, Clone)]
enum FetchTextOutcome {
    Found(String),
    NotFound,
    NetworkError(String),
}

/// Which runtime variant to prefer when selecting a Gradle Module Metadata
/// variant. App dependencies target Android (aar/androidJvm); build-time tools
/// (KSP processors/runtime, compiler plugins, unit tests) run on the host JVM
/// and must prefer standard-jvm variants (e.g. Guava's `-jre` jar instead of
/// its `-android` jar).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VariantPlatform {
    #[default]
    Android,
    HostJvm,
}

/// Returns the relative cache path for a resolved Maven artifact.
/// Uses the file name from the resolved URL when it is a safe plain name so
/// different GMM variants of the same coordinate (e.g. Guava's
/// `guava-33.6.0-jre.jar` vs `guava-33.6.0-android.jar`) never overwrite each
/// other in the shared m2 cache; otherwise falls back to the canonical
/// `{artifact}-{version}.{ext}` name.
fn artifact_cache_rel_path(
    group: &str,
    artifact: &str,
    version: &str,
    ext: &str,
    url: &str,
) -> String {
    let canonical = format!("{artifact}-{version}.{ext}");
    let url_name = url
        .split(['?', '#'])
        .next()
        .unwrap_or(url)
        .rsplit('/')
        .next()
        .unwrap_or("");
    let file_name = if is_safe_cache_file_name(url_name) {
        url_name.to_string()
    } else {
        canonical
    };
    format!(
        "{}/{}/{}/{}",
        group.replace('.', "/"),
        artifact,
        version,
        file_name
    )
}

fn is_safe_cache_file_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', '\0'])
        && !name.chars().any(|c| (c as u32) < 0x20)
}

/// A single Maven path segment (group label / artifact / version) must be a
/// plain, non-traversing name. Remote POM/module/lockfile data is untrusted:
/// a segment like `../../evil` or `/abs` must never reach a filesystem join.
fn is_safe_maven_segment(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && !s.contains("..")
        && !s.starts_with('.')
        && !s.ends_with('.')
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+' | '~'))
}

/// Validates a Maven coordinate before it is used in any cache path or URL.
/// An empty `version` is tolerated (filled in later from BOM/constraints).
fn validate_maven_coord(group: &str, artifact: &str, version: &str) -> Result<(), String> {
    if group.is_empty() || group.split('.').any(|label| !is_safe_maven_segment(label)) {
        return Err(format!("unsafe or invalid Maven group '{group}'"));
    }
    if !is_safe_maven_segment(artifact) {
        return Err(format!("unsafe or invalid Maven artifact '{artifact}'"));
    }
    if !version.is_empty() && !is_safe_maven_segment(version) {
        return Err(format!("unsafe or invalid Maven version '{version}'"));
    }
    Ok(())
}

fn coordinate_is_safe(group: &str, artifact: &str, version: &str) -> bool {
    validate_maven_coord(group, artifact, version).is_ok()
}

/// Joins a Maven-relative path onto a cache root, rejecting absolute paths
/// and any `..`/`.`/root components so the result always stays under `base`.
fn m2_join(base: &Path, rel: &str) -> Result<PathBuf, String> {
    let rel_path = Path::new(rel);
    // Path::components() normalizes away `.` segments, so check the raw
    // segments too, and reject backslashes outright.
    if rel.contains('\\')
        || rel
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        || rel_path.is_absolute()
        || !rel_path
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        return Err(format!("unsafe Maven cache path '{rel}'"));
    }
    Ok(base.join(rel_path))
}

fn update_progress(sink: Option<&Arc<Mutex<String>>>, msg: String) {
    if let Some(lock) = sink {
        if let Ok(mut guard) = lock.lock() {
            *guard = msg;
        }
    }
}

/// Resolves transitive Android/JVM dependencies using Gradle Module Metadata (`.module`)
/// first (including KMP `available-at` redirects), falling back to Maven `pom.xml`.
/// When `offline == true`, forbids network access and resolves strictly from `rbuild.lock` + local `m2` cache.
pub fn resolve_dependencies_offline(
    roots: &[String],
    repos: &[String],
    cache_root: &Path,
    lockfile_path: &Path,
    bundled_kotlin_version: &str,
    offline: bool,
) -> Result<Vec<ResolvedArtifact>, String> {
    resolve_dependencies_with_progress(
        roots,
        repos,
        cache_root,
        lockfile_path,
        bundled_kotlin_version,
        offline,
        VariantPlatform::Android,
        None,
    )
}

/// Same as `resolve_dependencies_offline`, but prefers standard-JVM variants.
/// Use for build-time classpaths that run on the host JVM (KSP processors and
/// runtime, compiler plugins, unit-test runner) rather than inside the APK.
pub fn resolve_dependencies_offline_for_host(
    roots: &[String],
    repos: &[String],
    cache_root: &Path,
    lockfile_path: &Path,
    bundled_kotlin_version: &str,
    offline: bool,
) -> Result<Vec<ResolvedArtifact>, String> {
    resolve_dependencies_with_progress(
        roots,
        repos,
        cache_root,
        lockfile_path,
        bundled_kotlin_version,
        offline,
        VariantPlatform::HostJvm,
        None,
    )
}

/// Same as `resolve_dependencies_offline`, reporting wave metadata/download status into `progress`
/// so a live terminal spinner can render single-line status cleanly without output races.
#[allow(dead_code)]
#[allow(clippy::too_many_arguments)]
pub fn resolve_dependencies_with_progress(
    roots: &[String],
    repos: &[String],
    cache_root: &Path,
    lockfile_path: &Path,
    bundled_kotlin_version: &str,
    offline: bool,
    platform: VariantPlatform,
    progress: Option<&Arc<Mutex<String>>>,
) -> Result<Vec<ResolvedArtifact>, String> {
    resolve_dependencies_with_excludes(
        roots,
        &[],
        repos,
        cache_root,
        lockfile_path,
        bundled_kotlin_version,
        offline,
        platform,
        progress,
    )
}

/// Resolves dependencies while skipping any coordinate matching `excludes`
/// (`"group:artifact"`, `"group:*"`, or `"*:artifact"`).
#[allow(clippy::too_many_arguments)]
pub fn resolve_dependencies_with_excludes(
    roots: &[String],
    excludes: &[String],
    repos: &[String],
    cache_root: &Path,
    lockfile_path: &Path,
    bundled_kotlin_version: &str,
    offline: bool,
    platform: VariantPlatform,
    progress: Option<&Arc<Mutex<String>>>,
) -> Result<Vec<ResolvedArtifact>, String> {
    resolve_dependencies_with_excludes_require(
        roots,
        excludes,
        repos,
        cache_root,
        lockfile_path,
        bundled_kotlin_version,
        offline,
        platform,
        progress,
        false,
    )
}

/// Like [`resolve_dependencies_with_excludes`], but when `require_checksums`
/// is true (or `RBUILD_REQUIRE_CHECKSUMS=1`) fails if any artifact lacks a
/// verifiable checksum (`--require-checksums` / F2 strict mode).
#[allow(clippy::too_many_arguments)]
pub fn resolve_dependencies_with_excludes_require(
    roots: &[String],
    excludes: &[String],
    repos: &[String],
    cache_root: &Path,
    lockfile_path: &Path,
    bundled_kotlin_version: &str,
    offline: bool,
    platform: VariantPlatform,
    progress: Option<&Arc<Mutex<String>>>,
    require_checksums: bool,
) -> Result<Vec<ResolvedArtifact>, String> {
    let require_checksums = require_checksums || require_checksums_env();
    if roots.is_empty() {
        return Ok(Vec::new());
    }

    let shared_m2 = shared_cache_dir().join("m2");
    fs::create_dir_all(&shared_m2)
        .map_err(|e| format!("failed to create m2 cache {}: {e}", shared_m2.display()))?;
    let legacy_m2 = cache_root.join("m2");
    let m2_cache = shared_m2;

    let effective_repos: Vec<String> = if repos.is_empty() {
        ecosystem_versions().default_repos.clone()
    } else {
        repos.to_vec()
    };

    // Fast path: reuse rbuild.lock only if root specs, repos, excludes, and
    // the bundled Kotlin version all match. The Debug form of each list is
    // unambiguous (quoted/escaped), so no concatenation collisions are possible.
    // Host-JVM resolution gets a distinct key so old lockfiles that selected
    // Android variants for build tools are regenerated.
    let mut key_src = format!(
        "rbuild-lock-key-v2\nbundled_kotlin={bundled_kotlin_version:?}\nrepos={effective_repos:?}\nroots={roots:?}\nexcludes={excludes:?}"
    );
    if platform == VariantPlatform::HostJvm {
        key_src.push_str("\nvariant_platform=host-jvm");
    }
    let roots_key = sha256_bytes(key_src.as_bytes());
    if lockfile_path.is_file() && lockfile_roots_key_matches(lockfile_path, &roots_key) {
        // The lockfile claims to match these roots, so any failure here
        // (SHA-256 mismatch, malformed/unsafe entry, offline miss) is a
        // hard error: silently falling back to the network and overwriting
        // the lockfile would hide tampering/corruption.
        return try_load_lockfile(
            lockfile_path,
            &roots_key,
            &m2_cache,
            Some(&legacy_m2),
            offline,
            progress,
            require_checksums,
        );
    }

    // Wave-parallel BFS transitive resolution with highest-version conflict resolution.
    let mut selected_versions: BTreeMap<(String, String), String> = BTreeMap::new();
    let mut artifacts_meta: BTreeMap<(String, String), ArtifactMeta> = BTreeMap::new();
    let mut constraints: HashMap<(String, String), String> = HashMap::new();
    let mut queue: VecDeque<DepSpec> = VecDeque::new();

    for coord in roots {
        let parts: Vec<&str> = coord.split(':').collect();
        if parts.len() != 3 {
            return Err(format!(
                "Invalid dependency coordinate '{coord}' (expected group:artifact:version)"
            ));
        }
        validate_maven_coord(parts[0], parts[1], parts[2])
            .map_err(|e| format!("Invalid dependency coordinate '{coord}': {e}"))?;
        queue.push_back(DepSpec {
            group: parts[0].to_string(),
            artifact: parts[1].to_string(),
            version: parts[2].to_string(),
        });
    }

    let mut visited: HashSet<(String, String, String)> = HashSet::new();
    let meta_fetched = AtomicUsize::new(0);

    while !queue.is_empty() {
        let mut wave: Vec<DepSpec> = Vec::new();
        let mut wave_seen: HashSet<(String, String, String)> = HashSet::new();

        while let Some(mut dep) = queue.pop_front() {
            if let Some(cv) = constraints.get(&(dep.group.clone(), dep.artifact.clone())) {
                if dep.version.is_empty()
                    || cmp_versions(cv, &dep.version) == std::cmp::Ordering::Greater
                {
                    dep.version = cv.clone();
                }
            }
            if dep.version.is_empty() {
                continue;
            }
            if is_excluded(&dep.group, &dep.artifact, excludes) {
                continue;
            }
            if is_bundled_kotlin_stdlib(
                &dep.group,
                &dep.artifact,
                &dep.version,
                bundled_kotlin_version,
            ) {
                continue;
            }
            let ga = (dep.group.clone(), dep.artifact.clone());
            if let Some(existing) = selected_versions.get(&ga) {
                if cmp_versions(&dep.version, existing) != std::cmp::Ordering::Greater {
                    continue;
                }
            }
            let key = (dep.group.clone(), dep.artifact.clone(), dep.version.clone());
            if visited.contains(&key) || !wave_seen.insert(key) {
                continue;
            }
            wave.push(dep);
        }

        if wave.is_empty() {
            break;
        }

        // Prefetch uncached metadata in parallel for this entire BFS wave.
        if !offline {
            prefetch_meta_wave(
                &wave,
                &effective_repos,
                &m2_cache,
                &meta_fetched,
                progress,
                platform,
            )?;
        }

        // Process wave deterministically on the coordinator thread.
        for mut dep in wave {
            if let Some(cv) = constraints.get(&(dep.group.clone(), dep.artifact.clone())) {
                if cmp_versions(cv, &dep.version) == std::cmp::Ordering::Greater {
                    dep.version = cv.clone();
                }
            }
            let ga = (dep.group.clone(), dep.artifact.clone());
            if let Some(existing) = selected_versions.get(&ga) {
                if cmp_versions(&dep.version, existing) != std::cmp::Ordering::Greater {
                    continue;
                }
            }
            let visit_key = (dep.group.clone(), dep.artifact.clone(), dep.version.clone());
            if !visited.insert(visit_key) {
                continue;
            }

            let mut rctx = ResolveCtx {
                repos: &effective_repos,
                m2_cache: &m2_cache,
                constraints: &mut constraints,
                offline,
                meta_fetched: &meta_fetched,
                progress,
                platform,
            };

            let meta =
                match fetch_artifact_meta(&dep.group, &dep.artifact, &dep.version, &mut rctx, 0)? {
                    Some(m) => m,
                    None => continue, // BOM / platform-only artifact without binary
                };

            selected_versions.insert(ga.clone(), dep.version.clone());
            for ((cg, ca), cv) in rctx.constraints.iter() {
                if let Some(existing) = selected_versions.get(&(cg.clone(), ca.clone())) {
                    if cmp_versions(cv, existing) == std::cmp::Ordering::Greater {
                        queue.push_back(DepSpec {
                            group: cg.clone(),
                            artifact: ca.clone(),
                            version: cv.clone(),
                        });
                    }
                }
            }
            for child in &meta.deps {
                if is_excluded(&child.group, &child.artifact, excludes) {
                    continue;
                }
                if is_bundled_kotlin_stdlib(
                    &child.group,
                    &child.artifact,
                    &child.version,
                    bundled_kotlin_version,
                ) {
                    continue;
                }
                let cga = (child.group.clone(), child.artifact.clone());
                let mut next_ver = child.version.clone();
                if let Some(cv) = rctx.constraints.get(&cga) {
                    if next_ver.is_empty()
                        || cmp_versions(cv, &next_ver) == std::cmp::Ordering::Greater
                    {
                        next_ver = cv.clone();
                    }
                }
                let should_push = match selected_versions.get(&cga) {
                    Some(existing) => {
                        cmp_versions(&next_ver, existing) == std::cmp::Ordering::Greater
                    }
                    None => true,
                };
                if should_push {
                    queue.push_back(DepSpec {
                        group: child.group.clone(),
                        artifact: child.artifact.clone(),
                        version: next_ver,
                    });
                }
            }
            artifacts_meta.insert(ga, meta);
        }
    }

    let total_meta = meta_fetched.load(Ordering::Relaxed);
    if total_meta > 0 && progress.is_none() {
        eprintln!(
            "  [resolve] fetched {} metadata file{}",
            total_meta,
            if total_meta == 1 { "" } else { "s" }
        );
    }

    // Collect downloadable targets first so we can report progress and download in parallel.
    let mut pending = Vec::new();
    let mut missing_jobs = Vec::new();
    let mut cached_sources: HashMap<PathBuf, String> = HashMap::new();
    for ((group, artifact), version) in &selected_versions {
        let Some(meta) = artifacts_meta.get(&(group.clone(), artifact.clone())) else {
            continue;
        };
        if meta.url.is_empty() {
            continue;
        }
        let rel_file = artifact_cache_rel_path(group, artifact, version, &meta.ext, &meta.url);
        let local_path = m2_join(&m2_cache, &rel_file)?;
        let mut needs_download = !local_path.is_file();
        if needs_download {
            let _ = try_seed_from_legacy_m2(&legacy_m2, &m2_cache, &rel_file);
            needs_download = !local_path.is_file();
        }
        // If the cached file exists but does not match the checksum published in
        // `.module` metadata (e.g. a wrong-variant or corrupted file), treat it
        // as a cache miss and re-download it.
        let mut cached_mismatch: Option<String> = None;
        if !needs_download && cached_artifact_needs_download(&local_path, meta.checksum.as_ref()) {
            if let Some(expected) = &meta.checksum {
                cached_mismatch = verify_expected_checksum(&local_path, expected).err();
            }
            needs_download = true;
        }
        // Provenance for artifacts served from the local cache. In strict
        // mode (`--require-checksums`) a cached file without a `.module`
        // checksum is additionally verified against the repository sidecar
        // so previously cached artifacts can still satisfy the policy.
        if !needs_download {
            let source = if let Some(exp) = &meta.checksum {
                module_source(exp.algo)
            } else if require_checksums && !offline {
                match fetch_expected_checksum(&meta.url) {
                    Some((algo, hex)) => {
                        let expected = ExpectedChecksum {
                            algo,
                            hex: hex.clone(),
                        };
                        match verify_expected_checksum(&local_path, &expected) {
                            Ok(()) => sidecar_source(algo),
                            Err(e) => {
                                cached_mismatch = Some(e);
                                needs_download = true;
                                String::new()
                            }
                        }
                    }
                    None => CHECKSUM_SOURCE_UNVERIFIED.to_string(),
                }
            } else {
                CHECKSUM_SOURCE_UNVERIFIED.to_string()
            };
            if !needs_download {
                cached_sources.insert(local_path.clone(), source);
            }
        }
        if needs_download {
            if offline {
                if let Some(reason) = &cached_mismatch {
                    return Err(format!(
                        "offline mode: cached artifact {group}:{artifact}:{version} failed checksum verification ({reason})"
                    ));
                }
                return Err(format!(
                    "offline mode: missing cached artifact {group}:{artifact}:{version} ({})",
                    local_path.display()
                ));
            }
            missing_jobs.push(DownloadJob {
                label: format!("{artifact}-{version}.{}", meta.ext),
                url: meta.url.clone(),
                dest: local_path.clone(),
                expected: meta.checksum.clone(),
                check_sidecar: true,
                provenance_hint: None,
            });
        }
        pending.push((group, artifact, version, meta, local_path));
    }

    let mut downloaded_sources: HashMap<PathBuf, String> = HashMap::new();
    if !missing_jobs.is_empty() {
        downloaded_sources = download_jobs_parallel(&missing_jobs, progress)?;
    }

    let paths: Vec<&Path> = pending.iter().map(|(_, _, _, _, p)| p.as_path()).collect();
    let hashes = sha256_files_parallel(&paths)?;
    let mut resolved = Vec::with_capacity(pending.len());
    for ((group, artifact, version, meta, local_path), sha256) in pending.into_iter().zip(hashes) {
        let checksum_source = downloaded_sources
            .get(&local_path)
            .cloned()
            .or_else(|| cached_sources.get(&local_path).cloned())
            .unwrap_or_else(|| CHECKSUM_SOURCE_UNVERIFIED.to_string());
        resolved.push(ResolvedArtifact {
            group: group.to_string(),
            artifact: artifact.to_string(),
            version: version.to_string(),
            ext: meta.ext.clone(),
            url: meta.url.clone(),
            sha256,
            local_path,
            checksum_source,
        });
    }

    warn_unverified_artifacts(&resolved);
    enforce_require_checksums(&resolved, require_checksums)?;
    write_lockfile(lockfile_path, &roots_key, &resolved)?;
    Ok(resolved)
}

#[derive(Debug, Clone)]
struct BatchFetchRequest {
    url: String,
    dest: PathBuf,
}

/// Fetches multiple small text resources concurrently with a single
/// `curl --parallel` process. Each URL is written to a unique temp file next to
/// its destination and atomically renamed only when curl reports HTTP 200 with
/// exit code 0; everything else is removed. Returns one bool per request, in
/// request order (mapped via `%{urlnum}`, since `--parallel` completes out of
/// order).
fn fetch_urls_batch(requests: &[BatchFetchRequest], max_parallel: usize) -> Vec<bool> {
    let mut results = vec![false; requests.len()];
    if requests.is_empty() {
        return results;
    }
    let pid = std::process::id();
    let mut tmps: Vec<Option<PathBuf>> = Vec::with_capacity(requests.len());
    for (idx, req) in requests.iter().enumerate() {
        let Some(parent) = req.dest.parent().filter(|p| !p.as_os_str().is_empty()) else {
            tmps.push(None);
            continue;
        };
        if fs::create_dir_all(parent).is_err() {
            tmps.push(None);
            continue;
        }
        let stem = req
            .dest
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("meta");
        let tmp = parent.join(format!(".{stem}.batch.{pid}.{idx}"));
        let _ = fs::remove_file(&tmp);
        tmps.push(Some(tmp));
    }

    let mut cmd = Command::new("curl");
    cmd.arg("-sS")
        .arg("--parallel")
        .arg("--parallel-max")
        .arg(max_parallel.max(1).to_string())
        .arg("-f")
        .args(["--connect-timeout", "6", "--max-time", "20"])
        .args(["--proto", "=http,https", "--proto-redir", "=http,https"])
        .args(["--write-out", "%{urlnum}\t%{http_code}\t%{exitcode}\n"]);
    let mut any_requested = false;
    for (req, tmp) in requests.iter().zip(&tmps) {
        // `--url` keeps URLs starting with '-' from being parsed as options.
        if let Some(tmp) = tmp {
            cmd.arg("-o").arg(tmp).arg("--url").arg(&req.url);
            any_requested = true;
        }
    }
    if !any_requested {
        return results;
    }

    let output = match cmd.output() {
        Ok(o) => o,
        Err(_) => {
            for tmp in tmps.iter().flatten() {
                let _ = fs::remove_file(tmp);
            }
            return results;
        }
    };

    // One `--write-out` line per transfer: urlnum, http_code, exitcode.
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let mut parts = line.split('\t');
        let Some(idx) = parts.next().and_then(|s| s.trim().parse::<usize>().ok()) else {
            continue;
        };
        let http_code = parts.next().unwrap_or("").trim();
        let exit_code = parts.next().unwrap_or("").trim();
        if idx < requests.len() && exit_code == "0" && http_code == "200" {
            results[idx] = true;
        }
    }

    for (idx, tmp) in tmps.iter().enumerate() {
        let Some(tmp) = tmp else {
            continue;
        };
        if results[idx] {
            // Validate UTF-8 like curl_get_text_resilient and commit atomically.
            match fs::read_to_string(tmp) {
                Ok(_) => {
                    if fs::rename(tmp, &requests[idx].dest).is_err() {
                        results[idx] = false;
                        let _ = fs::remove_file(tmp);
                    }
                }
                Err(_) => {
                    results[idx] = false;
                    let _ = fs::remove_file(tmp);
                }
            }
        } else {
            let _ = fs::remove_file(tmp);
        }
    }
    results
}

struct BatchMetaTarget {
    artifact: String,
    version: String,
    depth: usize,
    repo: String,
    module_rel: String,
    pom_rel: String,
    module_cache: PathBuf,
    pom_cache: PathBuf,
}

/// Batches the primary-repository metadata fetches for a dependency wave into
/// at most two `curl --parallel` processes per redirect level: one for
/// `.module` files and one for fallback `.pom` files. `available-at` redirect
/// targets are followed in the next level (up to depth 4). Anything left over
/// (secondary repositories, transient retries, invalid responses) is handled by
/// the existing resilient per-URL `prefetch_one_meta` path.
fn prefetch_meta_batched(
    initial: &[&DepSpec],
    repos: &[String],
    m2_cache: &Path,
    meta_fetched: &AtomicUsize,
    progress: Option<&Arc<Mutex<String>>>,
    platform: VariantPlatform,
) -> Result<(), String> {
    if repos.is_empty() {
        return Ok(());
    }
    let max_parallel = cpu_worker_count(META_WORKERS);
    let mut frontier: Vec<(String, String, String, usize)> = initial
        .iter()
        .map(|d| (d.group.clone(), d.artifact.clone(), d.version.clone(), 0))
        .collect();
    let mut visited: HashSet<(String, String, String)> = HashSet::new();

    while !frontier.is_empty() {
        let mut targets: Vec<BatchMetaTarget> = Vec::new();
        for (group, artifact, version, depth) in frontier.drain(..) {
            if depth > 4 {
                continue;
            }
            if !visited.insert((group.clone(), artifact.clone(), version.clone())) {
                continue;
            }
            validate_maven_coord(&group, &artifact, &version)?;
            let ordered = ordered_repos_for(&group, repos);
            let Some(repo) = ordered.first() else {
                continue;
            };
            let g_path = group.replace('.', "/");
            let module_rel = format!("{g_path}/{artifact}/{version}/{artifact}-{version}.module");
            let pom_rel = format!("{g_path}/{artifact}/{version}/{artifact}-{version}.pom");
            let module_cache = m2_join(m2_cache, &module_rel)?;
            let pom_cache = m2_join(m2_cache, &pom_rel)?;
            targets.push(BatchMetaTarget {
                artifact,
                version,
                depth,
                repo: (*repo).clone(),
                module_rel,
                pom_rel,
                module_cache,
                pom_cache,
            });
        }

        // Level 1: `.module` files (only for deps that don't have one cached).
        let mut mod_reqs = Vec::new();
        let mut mod_owners = Vec::new();
        for (i, t) in targets.iter().enumerate() {
            if t.module_cache.is_file() {
                continue;
            }
            mod_reqs.push(BatchFetchRequest {
                url: format!("{}/{}", t.repo.trim_end_matches('/'), t.module_rel),
                dest: t.module_cache.clone(),
            });
            mod_owners.push(i);
        }
        for (req_i, ok) in fetch_urls_batch(&mod_reqs, max_parallel).iter().enumerate() {
            if !*ok {
                continue;
            }
            let t = &targets[mod_owners[req_i]];
            if let Ok(repo_file) = m2_join(m2_cache, &format!("{}.repo", t.module_rel)) {
                let _ = write_cached(&repo_file, &t.repo);
            }
            let count = meta_fetched.fetch_add(1, Ordering::Relaxed) + 1;
            update_progress(
                progress,
                format!("meta {count}: {}-{}", t.artifact, t.version),
            );
        }

        // Level 2: `.pom` fallback for modules that are missing or unusable
        // (redirect-only modules are followed below instead).
        let mut pom_reqs = Vec::new();
        let mut pom_owners = Vec::new();
        for (i, t) in targets.iter().enumerate() {
            if t.pom_cache.is_file() {
                continue;
            }
            if let Ok(text) = fs::read_to_string(&t.module_cache) {
                if extract_redirect_target(&text, platform).is_some() {
                    continue;
                }
                if module_has_usable_variant(&text, platform) {
                    continue;
                }
            }
            pom_reqs.push(BatchFetchRequest {
                url: format!("{}/{}", t.repo.trim_end_matches('/'), t.pom_rel),
                dest: t.pom_cache.clone(),
            });
            pom_owners.push(i);
        }
        for (req_i, ok) in fetch_urls_batch(&pom_reqs, max_parallel).iter().enumerate() {
            if !*ok {
                continue;
            }
            let t = &targets[pom_owners[req_i]];
            if let Ok(repo_file) = m2_join(m2_cache, &format!("{}.repo", t.pom_rel)) {
                let _ = write_cached(&repo_file, &t.repo);
            }
            let count = meta_fetched.fetch_add(1, Ordering::Relaxed) + 1;
            update_progress(
                progress,
                format!("meta {count}: {}-{}", t.artifact, t.version),
            );
        }

        // Follow available-at redirects (cached or just fetched).
        let mut next_frontier: Vec<(String, String, String, usize)> = Vec::new();
        for t in &targets {
            if t.depth >= 4 {
                continue;
            }
            if let Ok(text) = fs::read_to_string(&t.module_cache) {
                if let Some((ag, am, av)) = extract_redirect_target(&text, platform) {
                    next_frontier.push((ag, am, av, t.depth + 1));
                }
            }
        }
        frontier = next_frontier;
    }
    Ok(())
}

fn prefetch_meta_wave(
    wave: &[DepSpec],
    repos: &[String],
    m2_cache: &Path,
    meta_fetched: &AtomicUsize,
    progress: Option<&Arc<Mutex<String>>>,
    platform: VariantPlatform,
) -> Result<(), String> {
    let to_fetch: Vec<&DepSpec> = wave
        .iter()
        .filter(|dep| {
            if !coordinate_is_safe(&dep.group, &dep.artifact, &dep.version) {
                return false;
            }
            let g_path = dep.group.replace('.', "/");
            let mod_p = m2_cache.join(format!(
                "{g_path}/{}/{}/{}-{}.module",
                dep.artifact, dep.version, dep.artifact, dep.version
            ));
            let pom_p = m2_cache.join(format!(
                "{g_path}/{}/{}/{}-{}.pom",
                dep.artifact, dep.version, dep.artifact, dep.version
            ));
            if pom_p.is_file() {
                return false;
            }
            if mod_p.is_file() {
                return !fs::read_to_string(&mod_p)
                    .ok()
                    .is_some_and(|t| module_has_usable_variant(&t, platform));
            }
            true
        })
        .collect();

    if to_fetch.is_empty() {
        return Ok(());
    }

    // Batch primary-repository metadata requests into `curl --parallel`
    // processes; the thread pool below then only handles leftovers (secondary
    // repos, transient retries, invalid responses).
    prefetch_meta_batched(&to_fetch, repos, m2_cache, meta_fetched, progress, platform)?;

    let next_idx = AtomicUsize::new(0);
    let workers = to_fetch.len().min(cpu_worker_count(META_WORKERS));
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let abort = AtomicBool::new(false);

    thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                if abort.load(Ordering::Relaxed) {
                    break;
                }
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                if idx >= to_fetch.len() {
                    break;
                }
                let dep = to_fetch[idx];
                if let Err(err) = prefetch_one_meta(
                    &dep.group,
                    &dep.artifact,
                    &dep.version,
                    repos,
                    m2_cache,
                    meta_fetched,
                    progress,
                    platform,
                    0,
                ) {
                    if let Ok(mut g) = first_err.lock() {
                        if g.is_none() {
                            *g = Some(err);
                        }
                    }
                    abort.store(true, Ordering::Relaxed);
                    break;
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().ok().flatten() {
        return Err(err);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn prefetch_one_meta(
    group: &str,
    artifact: &str,
    version: &str,
    repos: &[String],
    m2_cache: &Path,
    meta_fetched: &AtomicUsize,
    progress: Option<&Arc<Mutex<String>>>,
    platform: VariantPlatform,
    depth: usize,
) -> Result<(), String> {
    if depth > 4 {
        return Ok(());
    }
    validate_maven_coord(group, artifact, version)?;
    let g_path = group.replace('.', "/");
    let module_rel = format!("{g_path}/{artifact}/{version}/{artifact}-{version}.module");
    let module_cache = m2_join(m2_cache, &module_rel)?;
    let pom_rel = format!("{g_path}/{artifact}/{version}/{artifact}-{version}.pom");
    let pom_cache = m2_join(m2_cache, &pom_rel)?;

    if module_cache.is_file() {
        if let Ok(text) = fs::read_to_string(&module_cache) {
            if let Some((ag, am, av)) = extract_redirect_target(&text, platform) {
                return prefetch_one_meta(
                    &ag,
                    &am,
                    &av,
                    repos,
                    m2_cache,
                    meta_fetched,
                    progress,
                    platform,
                    depth + 1,
                );
            }
            if module_has_usable_variant(&text, platform) || pom_cache.is_file() {
                return Ok(());
            }
        }
    } else if pom_cache.is_file() {
        return Ok(());
    }

    let count = meta_fetched.fetch_add(1, Ordering::Relaxed) + 1;
    update_progress(progress, format!("meta {count}: {artifact}-{version}"));

    let ordered = ordered_repos_for(group, repos);
    let mut last_net_err: Option<String> = None;

    for repo in ordered {
        let base = repo.trim_end_matches('/');
        if !module_cache.is_file() {
            let mod_url = format!("{base}/{module_rel}");
            match curl_get_text_resilient(&mod_url) {
                FetchTextOutcome::Found(body) => {
                    let _ = write_cached(&module_cache, &body);
                    if let Ok(repo_file) = m2_join(m2_cache, &format!("{module_rel}.repo")) {
                        let _ = write_cached(&repo_file, repo);
                    }
                    if let Some((ag, am, av)) = extract_redirect_target(&body, platform) {
                        return prefetch_one_meta(
                            &ag,
                            &am,
                            &av,
                            repos,
                            m2_cache,
                            meta_fetched,
                            progress,
                            platform,
                            depth + 1,
                        );
                    }
                    if module_has_usable_variant(&body, platform) {
                        return Ok(());
                    }
                    // Module exists (e.g. KMP metadata like kotlin-stdlib-common) without a
                    // direct JVM/Android runtime variant -> fall through to fetch its .pom.
                }
                FetchTextOutcome::NetworkError(e) => {
                    last_net_err = Some(e);
                }
                FetchTextOutcome::NotFound => {}
            }
        }

        let pom_url = format!("{base}/{pom_rel}");
        match curl_get_text_resilient(&pom_url) {
            FetchTextOutcome::Found(body) => {
                let _ = write_cached(&pom_cache, &body);
                if let Ok(repo_file) = m2_join(m2_cache, &format!("{pom_rel}.repo")) {
                    let _ = write_cached(&repo_file, repo);
                }
                return Ok(());
            }
            FetchTextOutcome::NetworkError(e) => {
                last_net_err = Some(e);
            }
            FetchTextOutcome::NotFound => {}
        }
    }

    if let Some(err) = last_net_err {
        return Err(format!(
            "network error resolving {group}:{artifact}:{version}: {err}"
        ));
    }
    Ok(())
}

fn module_has_usable_variant(module_json: &str, platform: VariantPlatform) -> bool {
    let Ok(doc) = parse_json(module_json) else {
        return false;
    };
    let Some(variants) = doc.get("variants").and_then(|v| v.as_array()) else {
        return false;
    };
    select_runtime_variant(variants, platform).is_some()
}

fn extract_redirect_target(
    module_json: &str,
    platform: VariantPlatform,
) -> Option<(String, String, String)> {
    let doc = parse_json(module_json).ok()?;
    let variants = doc.get("variants")?.as_array()?;
    let variant = select_runtime_variant(variants, platform)?;
    let avail = variant.get("available-at")?;
    let ag = avail.get_str("group")?.to_string();
    let am = avail.get_str("module")?.to_string();
    let av = avail.get_str("version")?.to_string();
    Some((ag, am, av))
}

/// Orders repositories so Google Maven artifacts hit `dl.google.com` first and
/// general JVM/Kotlin libraries hit `repo.maven.apache.org` first (avoiding wasted 404 roundtrips).
pub fn ordered_repos_for<'a>(group: &str, repos: &'a [String]) -> Vec<&'a String> {
    let prefer_google = group.starts_with("androidx.")
        || group.starts_with("com.google.android.")
        || group.starts_with("com.android.")
        || group.starts_with("android.arch.")
        || group.starts_with("com.google.firebase");
    let mut primary = Vec::with_capacity(repos.len());
    let mut secondary = Vec::with_capacity(repos.len());
    for r in repos {
        let is_google = r.contains("dl.google.com");
        let is_central = r.contains("repo.maven.apache.org") || r.contains("repo1.maven.org");
        if (prefer_google && is_google) || (!prefer_google && is_central) {
            primary.push(r);
        } else {
            secondary.push(r);
        }
    }
    primary.extend(secondary);
    primary
}

struct DownloadJob {
    label: String,
    url: String,
    dest: PathBuf,
    /// Checksum from Maven `.module` metadata, when known.
    expected: Option<ExpectedChecksum>,
    /// Whether to fall back to fetching a `.sha256`/`.sha1` sidecar when no
    /// `expected` checksum is known. Lockfile-driven downloads set this to
    /// false because `try_load_lockfile` verifies the lockfile SHA-256 itself.
    check_sidecar: bool,
    /// Provenance recorded in the lockfile row; when set it overrides the
    /// download-time label (the lockfile SHA-256 check is the verification).
    provenance_hint: Option<String>,
}

fn download_jobs_parallel(
    jobs: &[DownloadJob],
    progress: Option<&Arc<Mutex<String>>>,
) -> Result<HashMap<PathBuf, String>, String> {
    let total = jobs.len();
    let next_idx = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    let workers = total.min(cpu_worker_count(DOWNLOAD_WORKERS));
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let sources: Vec<Mutex<Option<String>>> = (0..total).map(|_| Mutex::new(None)).collect();
    let started = Instant::now();
    let standalone = if progress.is_none() {
        Some(StatusLine::start(format!("downloads 0/{total}")))
    } else {
        None
    };
    let standalone_sink = standalone.as_ref().map(|line| line.detail_sink());
    let sink = progress.or(standalone_sink.as_ref());

    update_progress(sink, format!("downloads 0/{total}"));
    let abort = AtomicBool::new(false);

    thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                if abort.load(Ordering::Relaxed) {
                    break;
                }
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                if idx >= total {
                    break;
                }
                let job = &jobs[idx];
                match download_to_file_resilient(
                    &job.url,
                    &job.dest,
                    job.expected.as_ref(),
                    job.check_sidecar,
                ) {
                    Ok((_, source)) => {
                        let source = job.provenance_hint.clone().unwrap_or(source);
                        if let Ok(mut slot) = sources[idx].lock() {
                            *slot = Some(source);
                        }
                        let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                        update_progress(sink, format!("downloads {n}/{total}: {}", job.label));
                    }
                    Err(err) => {
                        if let Ok(mut g) = first_err.lock() {
                            if g.is_none() {
                                *g = Some(err);
                            }
                        }
                        abort.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().ok().flatten() {
        if let Some(line) = standalone {
            let done = done.load(Ordering::Relaxed);
            line.finish(
                false,
                &format!(
                    "downloads stopped at {done}/{total} files  ·  {}",
                    fmt_duration(started.elapsed())
                ),
            );
        }
        return Err(err);
    }
    if let Some(line) = standalone {
        line.finish(
            true,
            &format!(
                "downloads {total}/{total} files  ·  {}",
                fmt_duration(started.elapsed())
            ),
        );
    }
    let mut out = HashMap::with_capacity(jobs.len());
    for (idx, job) in jobs.iter().enumerate() {
        let source = sources[idx]
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .unwrap_or_else(|| CHECKSUM_SOURCE_UNVERIFIED.to_string());
        out.insert(job.dest.clone(), source);
    }
    Ok(out)
}

fn is_bundled_kotlin_stdlib(group: &str, artifact: &str, version: &str, bundled: &str) -> bool {
    if group != "org.jetbrains.kotlin" {
        return false;
    }
    if artifact == "kotlin-stdlib-jdk7" || artifact == "kotlin-stdlib-jdk8" {
        return true;
    }
    if artifact == "kotlin-stdlib" || artifact == "kotlin-stdlib-common" {
        // Prefer kotlinc's bundled stdlib whenever the dependency asks for <= bundled version.
        return cmp_versions(version, bundled) != std::cmp::Ordering::Greater;
    }
    false
}

struct ResolveCtx<'a> {
    repos: &'a [String],
    m2_cache: &'a Path,
    constraints: &'a mut HashMap<(String, String), String>,
    offline: bool,
    meta_fetched: &'a AtomicUsize,
    progress: Option<&'a Arc<Mutex<String>>>,
    platform: VariantPlatform,
}

fn fetch_artifact_meta(
    group: &str,
    artifact: &str,
    version: &str,
    ctx: &mut ResolveCtx<'_>,
    redirect_depth: usize,
) -> Result<Option<ArtifactMeta>, String> {
    if redirect_depth > 4 {
        return Err(format!(
            "Too many available-at redirects for {group}:{artifact}:{version}"
        ));
    }
    validate_maven_coord(group, artifact, version)?;

    let g_path = group.replace('.', "/");
    let module_rel = format!("{g_path}/{artifact}/{version}/{artifact}-{version}.module");
    let module_cache = m2_join(ctx.m2_cache, &module_rel)?;
    let pom_rel = format!("{g_path}/{artifact}/{version}/{artifact}-{version}.pom");
    let pom_cache = m2_join(ctx.m2_cache, &pom_rel)?;

    if !module_cache.is_file() && !pom_cache.is_file() && !ctx.offline {
        prefetch_one_meta(
            group,
            artifact,
            version,
            ctx.repos,
            ctx.m2_cache,
            ctx.meta_fetched,
            ctx.progress,
            ctx.platform,
            redirect_depth,
        )?;
    }

    let (module_json_opt, matched_repo) = if module_cache.is_file() {
        let text = fs::read_to_string(&module_cache).ok();
        let repo_file = m2_join(ctx.m2_cache, &format!("{module_rel}.repo"))?;
        let repo = fs::read_to_string(&repo_file)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                recover_repo_for_cached(
                    group,
                    &module_rel,
                    ctx.repos,
                    ctx.m2_cache,
                    &repo_file,
                    ctx.offline,
                )
            });
        (text, repo)
    } else {
        (None, None)
    };

    if let (Some(json_text), Some(repo)) = (module_json_opt, matched_repo) {
        let doc = parse_json(&json_text).map_err(|e| {
            format!("failed to parse .module for {group}:{artifact}:{version}: {e}")
        })?;
        if let Some(variants) = doc.get("variants").and_then(|v| v.as_array()) {
            if let Some(variant) = select_runtime_variant(variants, ctx.platform) {
                if let Some(cs) = variant
                    .get("dependencyConstraints")
                    .and_then(|v| v.as_array())
                {
                    for c in cs {
                        if let (Some(cg), Some(ca)) = (c.get_str("group"), c.get_str("module")) {
                            if let Some(cv) = extract_gmm_version(c.get("version")) {
                                let key = (cg.to_string(), ca.to_string());
                                let update = ctx
                                    .constraints
                                    .get(&key)
                                    .map(|cur| {
                                        cmp_versions(&cv, cur) == std::cmp::Ordering::Greater
                                    })
                                    .unwrap_or(true);
                                if update {
                                    ctx.constraints.insert(key, cv);
                                }
                            }
                        }
                    }
                }

                // Follow KMP `available-at` redirect (used by AndroidX Compose, Material 3, Runtime, UI).
                if let Some(avail) = variant.get("available-at") {
                    if let (Some(ag), Some(am), Some(av)) = (
                        avail.get_str("group"),
                        avail.get_str("module"),
                        avail.get_str("version"),
                    ) {
                        let mut extra_deps = extract_gmm_deps(variant);
                        let inner = fetch_artifact_meta(ag, am, av, ctx, redirect_depth + 1)?;
                        return Ok(inner.map(|mut m| {
                            m.deps.append(&mut extra_deps);
                            m
                        }));
                    }
                }

                let deps = extract_gmm_deps(variant);
                if let Some(files) = variant.get("files").and_then(|v| v.as_array()) {
                    for f in files {
                        let Some(f_url) = f.get_str("url") else {
                            continue;
                        };
                        let ext = if f_url.ends_with(".aar") {
                            "aar"
                        } else if f_url.ends_with(".jar") {
                            "jar"
                        } else {
                            continue;
                        };
                        let full_url = format!(
                            "{}/{g_path}/{artifact}/{version}/{f_url}",
                            repo.trim_end_matches('/')
                        );
                        return Ok(Some(ArtifactMeta {
                            ext: ext.to_string(),
                            url: full_url,
                            deps,
                            checksum: checksum_from_module_file(f),
                        }));
                    }
                }

                // Platform/BOM variant with no files: propagate constraints only.
                return Ok(None);
            }
        }
    }

    // Fallback: Maven pom.xml
    let (pom_opt, matched_repo) = if pom_cache.is_file() {
        let text = fs::read_to_string(&pom_cache).ok();
        let repo_file = m2_join(ctx.m2_cache, &format!("{pom_rel}.repo"))?;
        let repo = fs::read_to_string(&repo_file)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                recover_repo_for_cached(
                    group,
                    &pom_rel,
                    ctx.repos,
                    ctx.m2_cache,
                    &repo_file,
                    ctx.offline,
                )
            });
        (text, repo)
    } else if !ctx.offline {
        let mut found = (None, None);
        for repo in ordered_repos_for(group, ctx.repos) {
            let pom_url = format!("{}/{pom_rel}", repo.trim_end_matches('/'));
            if let FetchTextOutcome::Found(body) = curl_get_text_resilient(&pom_url) {
                let _ = write_cached(&pom_cache, &body);
                if let Ok(repo_file) = m2_join(ctx.m2_cache, &format!("{pom_rel}.repo")) {
                    let _ = write_cached(&repo_file, repo);
                }
                found = (Some(body), Some(repo.to_string()));
                break;
            }
        }
        found
    } else {
        (None, None)
    };

    if let (Some(pom_xml), Some(repo)) = (pom_opt, matched_repo) {
        let packaging = extract_xml_tag(&pom_xml, "packaging").unwrap_or_else(|| "jar".to_string());
        if packaging == "pom" {
            return Ok(None);
        }
        let ext = if packaging == "aar" { "aar" } else { "jar" };
        let deps = parse_pom_deps(&pom_xml, version);
        let url = format!(
            "{}/{g_path}/{artifact}/{version}/{artifact}-{version}.{ext}",
            repo.trim_end_matches('/')
        );
        return Ok(Some(ArtifactMeta {
            ext: ext.to_string(),
            url,
            deps,
            checksum: None,
        }));
    }

    if ctx.offline {
        return Err(format!(
            "offline mode: {group}:{artifact}:{version} not found in local m2 cache (run 'rbuild deps' online first)"
        ));
    }

    Err(format!(
        "Could not resolve {group}:{artifact}:{version} from any configured repository"
    ))
}

fn recover_repo_for_cached(
    group: &str,
    rel_path: &str,
    repos: &[String],
    _m2_cache: &Path,
    repo_file: &Path,
    offline: bool,
) -> Option<String> {
    let ordered = ordered_repos_for(group, repos);
    if !offline {
        for repo in &ordered {
            let url = format!("{}/{rel_path}", repo.trim_end_matches('/'));
            if let FetchTextOutcome::Found(_) = curl_get_text_resilient(&url) {
                let _ = write_cached(repo_file, repo);
                return Some((*repo).clone());
            }
        }
    }
    ordered.first().map(|r| (*r).clone())
}

fn select_runtime_variant(variants: &[JsonValue], platform: VariantPlatform) -> Option<&JsonValue> {
    let mut best: Option<(i32, &JsonValue)> = None;
    for v in variants {
        let name = v.get_str("name").unwrap_or("");
        let attrs = v.get("attributes");
        let usage = attrs
            .and_then(|a| a.get_str("org.gradle.usage"))
            .unwrap_or("");
        let cat = attrs
            .and_then(|a| a.get_str("org.gradle.category"))
            .unwrap_or("");
        let jvm_env = attrs
            .and_then(|a| a.get_str("org.gradle.jvm.environment"))
            .unwrap_or("");
        let build_type = attrs
            .and_then(|a| a.get_str("com.android.build.api.attributes.BuildTypeAttr"))
            .unwrap_or("");
        let kt_plat = attrs
            .and_then(|a| a.get_str("org.jetbrains.kotlin.platform.type"))
            .unwrap_or("");

        // Reject documentation, sources, metadata, lint, native-only variants.
        if name.contains("Sources")
            || name.contains("sources")
            || name.contains("Javadoc")
            || name.contains("javadoc")
            || name.contains("Metadata")
            || cat == "documentation"
            || usage == "kotlin-metadata"
            || usage == "library-version-metadata"
            || usage == "java-api"
            || kt_plat == "native"
            || kt_plat == "js"
            || kt_plat == "wasm"
            || jvm_env == "non-jvm"
        {
            continue;
        }
        if usage != "java-runtime" && usage != "kotlin-runtime" {
            continue;
        }
        if build_type == "debug" {
            continue;
        }

        let mut score = 0i32;
        if cat == "library" {
            score += 20;
        }
        match platform {
            VariantPlatform::Android => {
                match jvm_env {
                    "android" => score += 50,
                    "standard-jvm" => score += 20,
                    "" => score += 10,
                    _ => {}
                }
                match kt_plat {
                    "androidJvm" => score += 40,
                    "jvm" => score += 10,
                    _ => {}
                }
            }
            VariantPlatform::HostJvm => {
                match jvm_env {
                    "standard-jvm" => score += 50,
                    "android" => score += 20,
                    "" => score += 10,
                    _ => {}
                }
                match kt_plat {
                    "jvm" => score += 40,
                    "androidJvm" => score += 10,
                    _ => {}
                }
            }
        }
        if build_type == "release" || name.contains("release") || name.contains("Release") {
            score += 15;
        }
        if v.get("files")
            .and_then(|f| f.as_array())
            .map(|a| !a.is_empty())
            .unwrap_or(false)
        {
            score += 5;
        }

        match best {
            Some((best_score, _)) if score <= best_score => {}
            _ => best = Some((score, v)),
        }
    }
    best.map(|(_, v)| v)
}

fn extract_gmm_deps(variant: &JsonValue) -> Vec<DepSpec> {
    let mut deps = Vec::new();
    let Some(arr) = variant.get("dependencies").and_then(|d| d.as_array()) else {
        return deps;
    };
    for d in arr {
        let Some(g) = d.get_str("group") else {
            continue;
        };
        let Some(m) = d.get_str("module") else {
            continue;
        };
        let ver = extract_gmm_version(d.get("version")).unwrap_or_default();
        if !coordinate_is_safe(g, m, &ver) {
            continue;
        }
        deps.push(DepSpec {
            group: g.to_string(),
            artifact: m.to_string(),
            version: ver,
        });
    }
    deps
}

fn extract_gmm_version(v: Option<&JsonValue>) -> Option<String> {
    let obj = v?;
    obj.get_str("strictly")
        .or_else(|| obj.get_str("requires"))
        .or_else(|| obj.get_str("prefers"))
        .map(|s| s.to_string())
}

/// Removes `<!-- ... -->` comments so tag searches never match inside them.
fn strip_xml_comments(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    loop {
        match rest.find("<!--") {
            Some(start) => {
                out.push_str(&rest[..start]);
                match rest[start + 4..].find("-->") {
                    Some(end) => {
                        rest = &rest[start + 4 + end + 3..];
                    }
                    None => break, // unterminated comment: drop the remainder
                }
            }
            None => {
                out.push_str(rest);
                break;
            }
        }
    }
    out
}

/// Returns the inner text of the first `<open>...</close>` block, if present.
fn extract_xml_block(xml: &str, open: &str, close: &str) -> Option<String> {
    let start = xml.find(open)? + open.len();
    let end = xml[start..].find(close)? + start;
    Some(xml[start..end].to_string())
}

/// Removes the first `<open>...</close>` block from `xml` (no-op if absent).
fn remove_first_xml_block(xml: &str, open: &str, close: &str) -> String {
    let Some(start) = xml.find(open) else {
        return xml.to_string();
    };
    let Some(end_rel) = xml[start..].find(close) else {
        return xml.to_string();
    };
    let end = start + end_rel + close.len();
    let mut out = String::with_capacity(xml.len() - (end - start));
    out.push_str(&xml[..start]);
    out.push_str(&xml[end..]);
    out
}

/// Finds the closing `>` of a tag starting at `s` (which begins just after
/// `<`), ignoring `>` inside quoted attribute values. Returns its index.
fn find_xml_tag_end(s: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (idx, ch) in s.char_indices() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch == '>' => return Some(idx),
            _ => {}
        }
    }
    None
}

fn parse_pom_deps(pom_xml: &str, project_version: &str) -> Vec<DepSpec> {
    let mut out = Vec::new();
    let props = parse_pom_properties(pom_xml);
    // Direct <project><dependencies> only: ignore comments, the
    // <dependencyManagement> block, and <profiles> blocks.
    let cleaned = strip_xml_comments(pom_xml);
    let without_dm = remove_first_xml_block(
        &cleaned,
        "<dependencyManagement>",
        "</dependencyManagement>",
    );
    let without_profiles = remove_first_xml_block(&without_dm, "<profiles>", "</profiles>");
    let Some(block_owned) =
        extract_xml_block(&without_profiles, "<dependencies>", "</dependencies>")
    else {
        return out;
    };
    let block = block_owned.as_str();
    let mut cursor = 0;
    while let Some(s) = block[cursor..].find("<dependency>") {
        let start = cursor + s;
        let Some(e) = block[start..].find("</dependency>") else {
            break;
        };
        let chunk = &block[start..start + e];
        cursor = start + e + "</dependency>".len();

        let scope = extract_xml_tag(chunk, "scope").unwrap_or_else(|| "compile".to_string());
        if scope == "test" || scope == "provided" || scope == "system" {
            continue;
        }
        if extract_xml_tag(chunk, "optional").as_deref() == Some("true") {
            continue;
        }
        let Some(g) = extract_xml_tag(chunk, "groupId") else {
            continue;
        };
        let Some(a) = extract_xml_tag(chunk, "artifactId") else {
            continue;
        };
        let raw_v = extract_xml_tag(chunk, "version").unwrap_or_default();
        let v = expand_pom_prop(&raw_v, project_version, &props);
        if !coordinate_is_safe(&g, &a, &v) {
            continue;
        }
        out.push(DepSpec {
            group: g,
            artifact: a,
            version: v,
        });
    }
    out
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    // Search a comment-stripped copy so commented-out tags never match.
    let cleaned = strip_xml_comments(xml);
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = cleaned.find(&open)? + open.len();
    let e = cleaned[s..].find(&close)?;
    Some(cleaned[s..s + e].trim().to_string())
}

/// Resolves managed `(group, artifact) -> version` mappings from a Maven BOM coordinate
/// (`group:artifact:version`), checking configured ecosystem repos and caching POMs under shared `m2`.
pub fn resolve_bom_versions(
    coord: &str,
    cache_root: &Path,
) -> Result<HashMap<(String, String), String>, String> {
    let parts: Vec<&str> = coord.split(':').collect();
    if parts.len() != 3 {
        return Err(format!("invalid BOM coordinate '{coord}'"));
    }
    validate_maven_coord(parts[0], parts[1], parts[2])
        .map_err(|e| format!("invalid BOM coordinate '{coord}': {e}"))?;
    let m2_cache = shared_cache_dir().join("m2");
    fs::create_dir_all(&m2_cache)
        .map_err(|e| format!("failed to create {}: {e}", m2_cache.display()))?;
    let legacy_m2 = cache_root.join("m2");
    let bom_rel = format!(
        "{}/{}/{}/{}-{}.pom",
        parts[0].replace('.', "/"),
        parts[1],
        parts[2],
        parts[1],
        parts[2]
    );
    let _ = try_seed_from_legacy_m2(&legacy_m2, &m2_cache, &bom_rel);
    let repos = ecosystem_versions().default_repos.clone();
    let mut out = HashMap::new();
    resolve_bom_recursive(parts[0], parts[1], parts[2], &repos, &m2_cache, &mut out, 0)?;
    Ok(out)
}

fn resolve_bom_recursive(
    group: &str,
    artifact: &str,
    version: &str,
    repos: &[String],
    m2_cache: &Path,
    out: &mut HashMap<(String, String), String>,
    depth: usize,
) -> Result<(), String> {
    if depth > 3 {
        eprintln!(
            "warning: ignoring imported BOM {group}:{artifact}:{version}: import depth exceeds 3"
        );
        return Ok(());
    }
    validate_maven_coord(group, artifact, version)?;
    let rel = format!(
        "{}/{artifact}/{version}/{artifact}-{version}.pom",
        group.replace('.', "/")
    );
    let cached = m2_join(m2_cache, &rel)?;
    let pom_xml = if cached.is_file() {
        fs::read_to_string(&cached)
            .map_err(|e| format!("failed to read {}: {e}", cached.display()))?
    } else {
        let mut found = None;
        for repo in ordered_repos_for(group, repos) {
            let url = format!("{}/{rel}", repo.trim_end_matches('/'));
            if let FetchTextOutcome::Found(body) = curl_get_text_resilient(&url) {
                let _ = write_cached(&cached, &body);
                found = Some(body);
                break;
            }
        }
        found.ok_or_else(|| format!("BOM POM not found: {group}:{artifact}:{version}"))?
    };

    let props = parse_pom_properties(&pom_xml);
    let cleaned = strip_xml_comments(&pom_xml);
    let Some(dm_block_owned) = extract_xml_block(
        &cleaned,
        "<dependencyManagement>",
        "</dependencyManagement>",
    ) else {
        return Ok(());
    };
    let dm_block = dm_block_owned.as_str();
    let mut cursor = 0;
    while let Some(s) = dm_block[cursor..].find("<dependency>") {
        let start = cursor + s;
        let Some(e) = dm_block[start..].find("</dependency>") else {
            break;
        };
        let chunk = &dm_block[start..start + e];
        cursor = start + e + "</dependency>".len();

        let Some(g) = extract_xml_tag(chunk, "groupId") else {
            continue;
        };
        let Some(a) = extract_xml_tag(chunk, "artifactId") else {
            continue;
        };
        let Some(raw_v) = extract_xml_tag(chunk, "version") else {
            continue;
        };
        let v = expand_pom_prop(&raw_v, version, &props);
        if v.contains("${") || v.is_empty() {
            continue;
        }
        let scope = extract_xml_tag(chunk, "scope").unwrap_or_default();
        if scope == "import" {
            if !coordinate_is_safe(&g, &a, &v) {
                eprintln!("warning: ignoring unsafe imported BOM coordinate {g}:{a}:{v}");
                continue;
            }
            if let Err(e) = resolve_bom_recursive(&g, &a, &v, repos, m2_cache, out, depth + 1) {
                eprintln!("warning: ignoring imported BOM {g}:{a}:{v}: {e}");
            }
        } else {
            out.entry((g, a)).or_insert(v);
        }
    }
    Ok(())
}

fn parse_pom_properties(pom_xml: &str) -> HashMap<String, String> {
    let mut props = HashMap::new();
    let cleaned = strip_xml_comments(pom_xml);

    // Expose the <parent> version under the usual Maven property names so
    // ${project.parent.version} / ${parent.version} can be expanded.
    if let Some(parent_block) = extract_xml_block(&cleaned, "<parent>", "</parent>") {
        if let Some(parent_version) = extract_xml_tag(&parent_block, "version") {
            if !parent_version.is_empty() {
                props.insert("project.parent.version".to_string(), parent_version.clone());
                props.insert("parent.version".to_string(), parent_version);
            }
        }
    }

    let Some(block_owned) = extract_xml_block(&cleaned, "<properties>", "</properties>") else {
        return props;
    };
    let block = block_owned.as_str();
    let mut cursor = 0;
    while let Some(lt) = block[cursor..].find('<') {
        let start = cursor + lt + 1;
        let after_lt = &block[start..];
        if after_lt.starts_with('/') {
            cursor = start + 1;
            continue;
        }
        if after_lt.starts_with('!') {
            // Comment remnants or `<!...>` declarations: skip the whole
            // construct instead of advancing a single byte into it.
            if after_lt.starts_with("!--") {
                match block[start..].find("-->") {
                    Some(end) => cursor = start + end + 3,
                    None => break,
                }
            } else {
                match find_xml_tag_end(after_lt) {
                    Some(rel) => cursor = start + rel + 1,
                    None => break,
                }
            }
            continue;
        }
        let Some(gt) = find_xml_tag_end(after_lt) else {
            break;
        };
        let tag_raw = block[start..start + gt].trim();
        if tag_raw.ends_with('/') {
            // Self-closing property tag: no value to record.
            cursor = start + gt + 1;
            continue;
        }
        let tag = tag_raw
            .split(|c: char| c.is_whitespace() || c == '/')
            .next()
            .unwrap_or("")
            .trim();
        if tag.is_empty() {
            cursor = start + gt + 1;
            continue;
        }
        let close = format!("</{tag}>");
        let val_start = start + gt + 1;
        let Some(val_end_rel) = block[val_start..].find(&close) else {
            cursor = val_start;
            continue;
        };
        let val = block[val_start..val_start + val_end_rel].trim();
        props.insert(tag.to_string(), val.to_string());
        cursor = val_start + val_end_rel + close.len();
    }
    props
}

/// Expands every `${...}` placeholder in `raw`, resolving the innermost
/// placeholder first (handles nested forms like `${${name}}`), then
/// re-scanning so chained property values (`${a}` -> `${b}` -> `1.0`) and
/// embedded placeholders (`prefix-${v}-suffix`) are fully expanded.
/// `${project.version}`/`${pom.version}` map to `project_version`; parent
/// versions come from `props` (see `parse_pom_properties`). Unknown names
/// are left untouched. Iteration is bounded to avoid cycles.
fn expand_pom_prop(raw: &str, project_version: &str, props: &HashMap<String, String>) -> String {
    let mut current = raw.to_string();
    for _ in 0..16 {
        let Some(close_rel) = current.find('}') else {
            break;
        };
        let before = &current[..close_rel];
        let Some(open_rel) = before.rfind("${") else {
            break;
        };
        let name = &current[open_rel + 2..close_rel];
        let replacement = match name {
            "project.version" | "pom.version" => Some(project_version.to_string()),
            _ => props.get(name).cloned(),
        };
        let Some(replacement) = replacement else {
            break; // unknown placeholder: leave the text as-is
        };
        let mut next = String::with_capacity(current.len());
        next.push_str(&current[..open_rel]);
        next.push_str(&replacement);
        next.push_str(&current[close_rel + 1..]);
        if next == current {
            break;
        }
        current = next;
    }
    current
}

#[cfg(test)]
fn format_bytes(bytes: u64) -> String {
    if bytes >= 1_048_576 {
        format!("{:.1} MB", bytes as f64 / 1_048_576.0)
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{bytes} B")
    }
}

pub fn is_transient_curl_exit(code: Option<i32>) -> bool {
    matches!(code, Some(7 | 18 | 28 | 35 | 52 | 55 | 56 | 92))
}

fn should_fallback_http11(code: Option<i32>) -> bool {
    matches!(code, Some(35 | 56 | 92))
}

/// Fetches a URL as text using the same resilient curl behavior as dependency resolution.
/// Returns `Ok(None)` on HTTP 404 and `Err` on transport/other failures.
pub fn fetch_url_text(url: &str) -> Result<Option<String>, String> {
    match curl_get_text_resilient(url) {
        FetchTextOutcome::Found(body) => Ok(Some(body)),
        FetchTextOutcome::NotFound => Ok(None),
        FetchTextOutcome::NetworkError(err) => Err(err),
    }
}

fn curl_get_text_resilient(url: &str) -> FetchTextOutcome {
    let mut use_http11 = false;
    let mut use_ipv4 = false;
    let mut last_err = String::new();
    for attempt in 0..MAX_META_ATTEMPTS {
        let mut cmd = Command::new("curl");
        cmd.args([
            "-fsSL",
            "--connect-timeout",
            "6",
            "--max-time",
            "20",
            "--proto",
            "=http,https",
            "--proto-redir",
            "=http,https",
        ]);
        if use_http11 {
            cmd.arg("--http1.1");
        }
        if use_ipv4 {
            cmd.arg("-4");
        }
        cmd.arg("--").arg(url);
        let out = match cmd.output() {
            Ok(o) => o,
            Err(e) => return FetchTextOutcome::NetworkError(format!("failed to spawn curl: {e}")),
        };
        if out.status.success() {
            return match String::from_utf8(out.stdout) {
                Ok(s) => FetchTextOutcome::Found(s),
                Err(e) => FetchTextOutcome::NetworkError(format!(
                    "invalid UTF-8 in response from {url}: {e}"
                )),
            };
        }
        let code = out.status.code();
        // HTTP 404 / 4xx from `-f` -> definitely absent from this repository.
        if code == Some(22) {
            return FetchTextOutcome::NotFound;
        }
        last_err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        if last_err.is_empty() {
            last_err = format!("curl exit {:?}", code);
        }
        if !is_transient_curl_exit(code) || attempt + 1 >= MAX_META_ATTEMPTS {
            return FetchTextOutcome::NetworkError(last_err);
        }
        if should_fallback_http11(code) {
            use_http11 = true;
        }
        if code == Some(28) {
            use_ipv4 = true;
        } else if use_ipv4 && code == Some(7) {
            use_ipv4 = false;
        }
        thread::sleep(Duration::from_millis(350 * (attempt as u64 + 1)));
    }
    FetchTextOutcome::NetworkError(last_err)
}

fn run_curl_download(
    url: &str,
    tmp: &Path,
    resume: bool,
    force_http11: bool,
    force_ipv4: bool,
) -> Result<(Option<i32>, String), String> {
    let mut cmd = Command::new("curl");
    cmd.args([
        "-fsSL",
        "--connect-timeout",
        "10",
        "--speed-limit",
        "4096",
        "--speed-time",
        "25",
        "--max-time",
        "120",
        "--proto",
        "=http,https",
        "--proto-redir",
        "=http,https",
    ]);
    if force_http11 {
        cmd.arg("--http1.1");
    }
    if force_ipv4 {
        cmd.arg("-4");
    }
    if resume {
        cmd.args(["-C", "-"]);
    }
    cmd.arg("-o").arg(tmp).arg("--").arg(url);

    let out = cmd
        .output()
        .map_err(|e| format!("failed to spawn curl for {url}: {e}"))?;
    if out.status.success() {
        Ok((Some(0), String::new()))
    } else {
        Ok((
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    }
}

fn try_seed_from_legacy_m2(legacy_m2: &Path, shared_m2: &Path, rel_path: &str) -> bool {
    if legacy_m2 == shared_m2 {
        return false;
    }
    let Ok(src) = m2_join(legacy_m2, rel_path) else {
        return false;
    };
    if !src.is_file() {
        return false;
    }
    let Ok(dst) = m2_join(shared_m2, rel_path) else {
        return false;
    };
    if dst.is_file() {
        return true;
    }
    if let Some(parent) = dst.parent() {
        if fs::create_dir_all(parent).is_err() {
            return false;
        }
    }
    if fs::hard_link(&src, &dst).is_ok() {
        return true;
    }
    let tid = format!("{:?}", thread::current().id())
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>();
    let tmp = PathBuf::from(format!(
        "{}.seed.{}.{tid}",
        dst.display(),
        std::process::id()
    ));
    if fs::copy(&src, &tmp).is_ok() && fs::rename(&tmp, &dst).is_ok() {
        return true;
    }
    let _ = fs::remove_file(&tmp);
    dst.is_file()
}

/// Minimal streaming SHA-1 (for Maven `.sha1` checksum sidecars; the crate
/// otherwise only needs SHA-256).
struct Sha1 {
    state: [u32; 5],
    buf: [u8; 64],
    buf_len: usize,
    total_len: u64,
}

impl Sha1 {
    fn new() -> Self {
        Self {
            state: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
            buf: [0u8; 64],
            buf_len: 0,
            total_len: 0,
        }
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (
            self.state[0],
            self.state[1],
            self.state[2],
            self.state[3],
            self.state[4],
        );
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        self.state[0] = self.state[0].wrapping_add(a);
        self.state[1] = self.state[1].wrapping_add(b);
        self.state[2] = self.state[2].wrapping_add(c);
        self.state[3] = self.state[3].wrapping_add(d);
        self.state[4] = self.state[4].wrapping_add(e);
    }

    fn update(&mut self, mut data: &[u8]) {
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

    fn finish_hex(mut self) -> String {
        let bit_len = self.total_len * 8;
        self.update(&[0x80]);
        if self.buf_len > 56 {
            let pad_end = self.buf_len;
            self.buf[pad_end..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        self.compress(&block);
        let mut out = String::with_capacity(40);
        for word in self.state {
            use std::fmt::Write;
            let _ = write!(&mut out, "{word:08x}");
        }
        out
    }
}

fn sha1_file(path: &Path) -> Result<String, String> {
    let mut file =
        fs::File::open(path).map_err(|e| format!("failed to open {}: {e}", path.display()))?;
    let mut h = Sha1::new();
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

/// Validates a hex digest string of the expected length.
fn is_valid_hex_digest(digest: &str, hex_len: usize) -> bool {
    digest.len() == hex_len && digest.chars().all(|c| c.is_ascii_hexdigit())
}

/// Extracts the hex digest (first whitespace-separated token) from a Maven
/// checksum sidecar body, validating its length and alphabet.
fn parse_checksum_sidecar(body: &str, hex_len: usize) -> Option<String> {
    let token = body.split_whitespace().next()?;
    if is_valid_hex_digest(token, hex_len) {
        Some(token.to_ascii_lowercase())
    } else {
        None
    }
}

/// Extracts the published checksum of an artifact from its Gradle Module
/// Metadata `files[]` entry (`sha256`, else `sha1`). `None` when the module
/// omits both or they are malformed.
fn checksum_from_module_file(file: &JsonValue) -> Option<ExpectedChecksum> {
    if let Some(v) = file.get_str("sha256") {
        if is_valid_hex_digest(v, 64) {
            return Some(ExpectedChecksum {
                algo: "sha256",
                hex: v.to_ascii_lowercase(),
            });
        }
    }
    if let Some(v) = file.get_str("sha1") {
        if is_valid_hex_digest(v, 40) {
            return Some(ExpectedChecksum {
                algo: "sha1",
                hex: v.to_ascii_lowercase(),
            });
        }
    }
    None
}

/// Verifies a downloaded file against an expected digest.
fn verify_expected_checksum(path: &Path, expected: &ExpectedChecksum) -> Result<(), String> {
    let actual = if expected.algo == "sha256" {
        sha256_file(path)?
    } else {
        sha1_file(path)?
    };
    if actual != expected.hex {
        return Err(format!(
            "expected {} {}, got {actual}",
            expected.algo, expected.hex
        ));
    }
    Ok(())
}

/// Number of consecutive sidecar 404s a host must return (with no prior
/// success for that suffix) before probes for that host+suffix are skipped.
/// Maven Central never publishes `.sha256`; Google Maven publishes it for most
/// artifacts but 404s a few old ones, so a single 404 must not disable the
/// host-wide probe.
const SIDECAR_MISS_THRESHOLD: u32 = 3;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct SidecarHostState {
    not_found: u32,
    found: bool,
}

impl SidecarHostState {
    fn disabled(&self) -> bool {
        !self.found && self.not_found >= SIDECAR_MISS_THRESHOLD
    }
}

/// Per-process checksum sidecar availability per `"<host>|<suffix>"`.
fn sidecar_host_states() -> &'static Mutex<HashMap<String, SidecarHostState>> {
    static CACHE: std::sync::OnceLock<Mutex<HashMap<String, SidecarHostState>>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn checksum_host(url: &str) -> &str {
    let after_scheme = url.split("://").nth(1).unwrap_or(url);
    after_scheme.split('/').next().unwrap_or(after_scheme)
}

/// Sidecar suffixes worth trying for `url` given hosts already known to
/// lack them.
fn sidecar_suffixes_for(
    url: &str,
    states: &HashMap<String, SidecarHostState>,
) -> Vec<(&'static str, &'static str, usize)> {
    let host = checksum_host(url);
    [(".sha256", "sha256", 64usize), (".sha1", "sha1", 40usize)]
        .into_iter()
        .filter(|(suffix, _, _)| {
            !states
                .get(&format!("{host}|{suffix}"))
                .is_some_and(SidecarHostState::disabled)
        })
        .collect()
}

/// True when a cached artifact file is absent or does not match the expected checksum.
fn cached_artifact_needs_download(path: &Path, expected: Option<&ExpectedChecksum>) -> bool {
    if !path.is_file() {
        return true;
    }
    match expected {
        Some(exp) => verify_expected_checksum(path, exp).is_err(),
        None => false,
    }
}

/// Fetches the expected checksum for `url` from the Maven `.sha256` (else
/// `.sha1`) sidecar of the same repository. `None` when the repository does
/// not publish one (or it cannot be fetched).
fn fetch_expected_checksum(url: &str) -> Option<(&'static str, String)> {
    let host = checksum_host(url).to_string();
    let to_try = {
        let states = sidecar_host_states()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        sidecar_suffixes_for(url, &states)
    };
    for (suffix, algo, hex_len) in to_try {
        match curl_get_text_resilient(&format!("{url}{suffix}")) {
            FetchTextOutcome::Found(body) => {
                if let Some(hex) = parse_checksum_sidecar(&body, hex_len) {
                    record_sidecar_result(&host, suffix, true);
                    return Some((algo, hex));
                }
            }
            FetchTextOutcome::NotFound => record_sidecar_result(&host, suffix, false),
            FetchTextOutcome::NetworkError(_) => {}
        }
    }
    None
}

fn record_sidecar_result(host: &str, suffix: &str, found: bool) {
    let mut states = sidecar_host_states()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let entry = states.entry(format!("{host}|{suffix}")).or_default();
    if found {
        entry.found = true;
        entry.not_found = 0;
    } else {
        entry.not_found = entry.not_found.saturating_add(1);
    }
}

/// Verifies a freshly downloaded file against its repository checksum
/// sidecar when one exists. A mismatch is a hard error.
fn verify_download_checksum(url: &str, path: &Path) -> Result<Option<&'static str>, String> {
    let Some((algo, expected)) = fetch_expected_checksum(url) else {
        return Ok(None);
    };
    let actual = if algo == "sha256" {
        sha256_file(path)?
    } else {
        sha1_file(path)?
    };
    if actual != expected {
        return Err(format!(
            "checksum mismatch for {url}: expected {algo} {expected}, got {actual}"
        ));
    }
    Ok(Some(if algo == "sha256" {
        "sidecar-sha256"
    } else {
        "sidecar-sha1"
    }))
}

/// Removes `.part.*` temp files for `dest` left by earlier (crashed) runs,
/// keeping only the current attempt's temp file.
fn cleanup_stale_part_files(dest: &Path, current_tmp: &Path) {
    let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return;
    };
    let Some(stem) = dest.file_name().and_then(|s| s.to_str()) else {
        return;
    };
    let prefix = format!("{stem}.part.");
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path == current_tmp {
            continue;
        }
        if entry.file_name().to_string_lossy().starts_with(&prefix) {
            let _ = fs::remove_file(&path);
        }
    }
}

fn download_to_file_resilient(
    url: &str,
    dest: &Path,
    expected: Option<&ExpectedChecksum>,
    check_sidecar: bool,
) -> Result<(u64, String), String> {
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    let tid = format!("{:?}", thread::current().id())
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>();
    let tmp = PathBuf::from(format!(
        "{}.part.{}.{tid}",
        dest.display(),
        std::process::id()
    ));
    cleanup_stale_part_files(dest, &tmp);
    let mut force_http11 = false;
    let mut force_ipv4 = false;
    let mut last_code = None;
    let mut last_msg = String::new();

    for attempt in 0..MAX_DOWNLOAD_ATTEMPTS {
        let resumed = tmp.is_file();
        let (mut code, mut msg) = run_curl_download(url, &tmp, resumed, force_http11, force_ipv4)?;
        if resumed && (code == Some(33) || msg.contains("416")) {
            let _ = fs::remove_file(&tmp);
            (code, msg) = run_curl_download(url, &tmp, false, force_http11, force_ipv4)?;
        }
        if code == Some(0) {
            // Verify the content before the artifact is committed to the cache:
            // prefer the checksum published in `.module` metadata; otherwise
            // (when enabled) fall back to the repository checksum sidecar.
            let source_result: Result<String, String> = if let Some(exp) = expected {
                match verify_expected_checksum(&tmp, exp) {
                    Ok(()) => Ok(module_source(exp.algo)),
                    Err(e) => Err(format!("checksum mismatch for {url}: {e}")),
                }
            } else if check_sidecar {
                match verify_download_checksum(url, &tmp) {
                    Ok(Some(label)) => Ok(label.to_string()),
                    Ok(None) => Ok(CHECKSUM_SOURCE_UNVERIFIED.to_string()),
                    Err(e) => Err(e),
                }
            } else {
                // Lockfile-driven download: the lockfile SHA-256 comparison
                // in `try_load_lockfile` is the verification step.
                Ok("lockfile".to_string())
            };
            let source = match source_result {
                Ok(s) => s,
                Err(e) => {
                    let _ = fs::remove_file(&tmp);
                    return Err(e);
                }
            };
            let size = fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
            if let Err(e) = fs::rename(&tmp, dest) {
                let _ = fs::remove_file(&tmp);
                return Err(format!("failed to finalize {}: {e}", dest.display()));
            }
            return Ok((size, source));
        }

        last_code = code;
        last_msg = msg;

        if !is_transient_curl_exit(code) {
            let _ = fs::remove_file(&tmp);
            break;
        }
        if should_fallback_http11(code) {
            force_http11 = true;
        }
        if code == Some(28) {
            force_ipv4 = true;
        } else if force_ipv4 && code == Some(7) {
            force_ipv4 = false;
        }
        if attempt + 1 < MAX_DOWNLOAD_ATTEMPTS {
            let delay_ms = [600u64, 1500, 3000, 5000]
                .get(attempt)
                .copied()
                .unwrap_or(5000);
            thread::sleep(Duration::from_millis(delay_ms));
        }
    }

    if !is_transient_curl_exit(last_code) {
        let _ = fs::remove_file(&tmp);
    }
    let code_str = last_code.map_or_else(|| "signal".to_string(), |c| c.to_string());
    if last_msg.trim().is_empty() {
        Err(format!("download failed for {url} (exit {code_str})"))
    } else {
        Err(format!("download failed for {url}: {}", last_msg.trim()))
    }
}

fn write_cached(path: &Path, body: &str) -> Result<(), String> {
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
    if let Err(e) = fs::write(&tmp, body) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to write {}: {e}", tmp.display()));
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to finalize {}: {e}", path.display())
    })
}

/// True when the lockfile's header names exactly this roots key. A mismatch
/// (roots/repos/excludes/bundled Kotlin changed) means the lockfile is stale
/// and may be regenerated; a match means load failures must fail the build.
fn lockfile_roots_key_matches(lockfile: &Path, expected_roots_key: &str) -> bool {
    let Ok(mut file) = fs::File::open(lockfile) else {
        return false;
    };
    let mut first_line = String::new();
    let mut buf = [0u8; 512];
    // Read just the first line (header is short) without loading the file.
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let text = String::from_utf8_lossy(&buf[..n]);
                match text.find('\n') {
                    Some(pos) => {
                        first_line.push_str(&text[..pos]);
                        break;
                    }
                    None => first_line.push_str(&text),
                }
                if first_line.len() > 512 {
                    break;
                }
            }
            Err(_) => return false,
        }
    }
    let header = first_line.trim();
    header == format!("# rbuild-lock-v1 roots={expected_roots_key}")
        || header == format!("# rbuild-lock-v2 roots={expected_roots_key}")
}

#[allow(clippy::too_many_arguments)]
fn try_load_lockfile(
    lockfile: &Path,
    expected_roots_key: &str,
    m2_cache: &Path,
    legacy_m2: Option<&Path>,
    offline: bool,
    progress: Option<&Arc<Mutex<String>>>,
    require_checksums: bool,
) -> Result<Vec<ResolvedArtifact>, String> {
    let text = fs::read_to_string(lockfile).map_err(|e| format!("failed to read lockfile: {e}"))?;
    let mut lines = text.lines();
    let header = lines.next().ok_or("empty lockfile")?;
    let header = header.trim();
    if header != format!("# rbuild-lock-v1 roots={expected_roots_key}")
        && header != format!("# rbuild-lock-v2 roots={expected_roots_key}")
    {
        return Err("lockfile roots changed".to_string());
    }
    struct LockEntry {
        group: String,
        artifact: String,
        version: String,
        url: String,
        sha256: String,
        ext: String,
        local_path: PathBuf,
        checksum_source: String,
    }
    let mut entries = Vec::new();
    let mut missing_jobs = Vec::new();
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('|').collect();
        if cols.len() != 4 && cols.len() != 5 {
            return Err("malformed lockfile entry".to_string());
        }
        let (ga, version) = cols[0].split_once('=').ok_or("malformed lockfile coord")?;
        let (group, artifact) = ga.split_once(':').ok_or("malformed lockfile g:a")?;
        let url = cols[1];
        let sha256 = cols[2];
        let ext = cols[3];
        // v2 rows carry verification provenance; v1 rows predate it.
        let checksum_source = if cols.len() == 5 {
            if !valid_checksum_source(cols[4]) {
                return Err(format!(
                    "malformed lockfile entry '{trimmed}': unknown checksum provenance '{}'",
                    cols[4]
                ));
            }
            cols[4].to_string()
        } else {
            CHECKSUM_SOURCE_LEGACY_LOCKFILE.to_string()
        };
        validate_maven_coord(group, artifact, version)
            .map_err(|e| format!("malformed lockfile entry '{trimmed}': {e}"))?;
        if ext.is_empty() || ext.len() > 16 || !ext.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(format!(
                "malformed lockfile entry '{trimmed}': unsafe extension"
            ));
        }
        let rel = artifact_cache_rel_path(group, artifact, version, ext, url);
        let local_path = m2_join(m2_cache, &rel)?;
        if !local_path.is_file() {
            if let Some(leg) = legacy_m2 {
                let _ = try_seed_from_legacy_m2(leg, m2_cache, &rel);
            }
        }
        if !local_path.is_file() {
            if offline {
                return Err(format!(
                    "offline mode: missing cached artifact {group}:{artifact}:{version}"
                ));
            }
            missing_jobs.push(DownloadJob {
                label: format!("{artifact}-{version}.{ext}"),
                url: url.to_string(),
                dest: local_path.clone(),
                expected: None,
                // The lockfile's own SHA-256 is checked after download.
                check_sidecar: false,
                provenance_hint: Some(checksum_source.clone()),
            });
        }
        entries.push(LockEntry {
            group: group.to_string(),
            artifact: artifact.to_string(),
            version: version.to_string(),
            url: url.to_string(),
            sha256: sha256.to_string(),
            ext: ext.to_string(),
            local_path,
            checksum_source,
        });
    }

    if !missing_jobs.is_empty() {
        download_jobs_parallel(&missing_jobs, progress)?;
    }

    let paths: Vec<&Path> = entries.iter().map(|e| e.local_path.as_path()).collect();
    let actual_hashes = sha256_files_parallel(&paths)?;
    let mut out = Vec::with_capacity(entries.len());
    for (e, actual_sha) in entries.into_iter().zip(actual_hashes) {
        if actual_sha != e.sha256 {
            return Err(format!(
                "SHA-256 mismatch for {}:{}:{}: expected {}, got {actual_sha}",
                e.group, e.artifact, e.version, e.sha256
            ));
        }
        out.push(ResolvedArtifact {
            group: e.group,
            artifact: e.artifact,
            version: e.version,
            ext: e.ext,
            url: e.url,
            sha256: e.sha256,
            local_path: e.local_path,
            checksum_source: e.checksum_source,
        });
    }
    warn_unverified_artifacts(&out);
    enforce_require_checksums(&out, require_checksums)?;
    Ok(out)
}

fn sha256_files_parallel(paths: &[&Path]) -> Result<Vec<String>, String> {
    if paths.len() < 8 {
        return paths.iter().map(|p| sha256_file(p)).collect();
    }
    let workers = cpu_worker_count(8).min(paths.len());
    let next_idx = AtomicUsize::new(0);
    let slots: Vec<Mutex<Option<String>>> = (0..paths.len()).map(|_| Mutex::new(None)).collect();
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let abort = AtomicBool::new(false);
    thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                if abort.load(Ordering::Relaxed) {
                    break;
                }
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                if idx >= paths.len() {
                    break;
                }
                match sha256_file(paths[idx]) {
                    Ok(digest) => {
                        if let Ok(mut slot) = slots[idx].lock() {
                            *slot = Some(digest);
                        }
                    }
                    Err(err) => {
                        if let Ok(mut g) = first_err.lock() {
                            if g.is_none() {
                                *g = Some(err);
                            }
                        }
                        abort.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            });
        }
    });
    if let Some(err) = first_err.into_inner().ok().flatten() {
        return Err(err);
    }
    let mut hashes = Vec::with_capacity(paths.len());
    for (idx, p) in paths.iter().enumerate() {
        let h = slots[idx]
            .lock()
            .ok()
            .and_then(|mut g| g.take())
            .ok_or_else(|| format!("internal error: missing sha256 for {}", p.display()))?;
        hashes.push(h);
    }
    Ok(hashes)
}

fn write_lockfile(
    lockfile: &Path,
    roots_key: &str,
    artifacts: &[ResolvedArtifact],
) -> Result<(), String> {
    let mut out = format!("# rbuild-lock-v2 roots={roots_key}\n");
    for a in artifacts {
        let source = if valid_checksum_source(&a.checksum_source) {
            a.checksum_source.as_str()
        } else {
            CHECKSUM_SOURCE_UNVERIFIED
        };
        out.push_str(&format!(
            "{}:{}={}|{}|{}|{}|{}\n",
            a.group, a.artifact, a.version, a.url, a.sha256, a.ext, source
        ));
    }
    write_file_atomic(lockfile, out.as_bytes())
}

fn split_version_core_and_pre(s: &str) -> (&str, Option<&str>) {
    match s.split_once('-') {
        Some((core, pre)) => (core, Some(pre)),
        None => (s, None),
    }
}

fn prerelease_rank(pre: &str) -> (u8, u32, &str) {
    let lower = pre.to_ascii_lowercase();
    let (tier, rest) = if let Some(r) = lower.strip_prefix("dev") {
        (0u8, r)
    } else if let Some(r) = lower.strip_prefix("snapshot") {
        (0u8, r)
    } else if let Some(r) = lower.strip_prefix("alpha") {
        (1u8, r)
    } else if let Some(r) = lower.strip_prefix("beta") {
        (2u8, r)
    } else if let Some(r) = lower.strip_prefix("rc") {
        (3u8, r)
    } else {
        (2u8, lower.as_str())
    };
    let digits: String = rest
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let num = digits.parse::<u32>().unwrap_or(0);
    (tier, num, pre)
}

pub fn cmp_versions(a: &str, b: &str) -> std::cmp::Ordering {
    let (a_core, a_pre) = split_version_core_and_pre(a);
    let (b_core, b_pre) = split_version_core_and_pre(b);
    let parse_core = |s: &str| -> Vec<u32> {
        s.split(['.', '_'])
            .filter_map(|p| p.parse::<u32>().ok())
            .collect()
    };
    let pa = parse_core(a_core);
    let pb = parse_core(b_core);
    let len = pa.len().max(pb.len());
    for i in 0..len {
        let xa = *pa.get(i).unwrap_or(&0);
        let xb = *pb.get(i).unwrap_or(&0);
        match xa.cmp(&xb) {
            std::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    // Same numeric core: stable release (None) always outranks pre-release (Some).
    match (a_pre, b_pre) {
        (None, None) => a.cmp(b),
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (Some(_), None) => std::cmp::Ordering::Less,
        (Some(ap), Some(bp)) => prerelease_rank(ap).cmp(&prerelease_rank(bp)),
    }
}

pub fn is_excluded(group: &str, artifact: &str, excludes: &[String]) -> bool {
    excludes.iter().any(|rule| {
        let Some((eg, ea)) = rule.split_once(':') else {
            return false;
        };
        let g_match = eg == "*" || eg == group;
        let a_match = ea == "*" || ea == artifact;
        g_match && a_match
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, Write};

    /// Minimal loopback HTTP/1.1 stub for exercising curl-based fetch paths offline.
    struct HttpStub {
        base_url: String,
        requests: Arc<Mutex<Vec<String>>>,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
    }

    impl HttpStub {
        fn start(routes: HashMap<String, (u16, String)>) -> Self {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind stub");
            listener.set_nonblocking(true).expect("nonblocking");
            let port = listener.local_addr().unwrap().port();
            let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
            let stop = Arc::new(AtomicBool::new(false));
            let routes = Arc::new(routes);
            let reqs = requests.clone();
            let stop_flag = stop.clone();
            let handle = thread::spawn(move || {
                while !stop_flag.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                            let mut reader = match stream.try_clone() {
                                Ok(s) => std::io::BufReader::new(s),
                                Err(_) => continue,
                            };
                            let mut request_line = String::new();
                            if reader.read_line(&mut request_line).unwrap_or(0) == 0 {
                                continue;
                            }
                            loop {
                                let mut h = String::new();
                                match reader.read_line(&mut h) {
                                    Ok(0) | Err(_) => break,
                                    Ok(_) => {
                                        if h.trim().is_empty() {
                                            break;
                                        }
                                    }
                                }
                            }
                            let path = request_line
                                .split_whitespace()
                                .nth(1)
                                .unwrap_or("")
                                .to_string();
                            reqs.lock().unwrap().push(path.clone());
                            let (status, body) = routes
                                .get(&path)
                                .cloned()
                                .unwrap_or((404, "not found".to_string()));
                            let reason = match status {
                                200 => "OK",
                                404 => "Not Found",
                                _ => "Error",
                            };
                            let resp = format!(
                                "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            );
                            let _ = stream.write_all(resp.as_bytes());
                            let _ = stream.flush();
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            });
            Self {
                base_url: format!("http://127.0.0.1:{port}"),
                requests,
                stop,
                handle: Some(handle),
            }
        }

        fn stop(mut self) -> Vec<String> {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
            self.requests.lock().unwrap().clone()
        }
    }

    #[test]
    fn batch_fetch_maps_results_by_request_index() {
        let dir = std::env::temp_dir().join(format!("rbuild_batch_fetch_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut routes = HashMap::new();
        routes.insert("/ok1".to_string(), (200u16, "body-one".to_string()));
        routes.insert("/ok2".to_string(), (200u16, "body-two".to_string()));
        let stub = HttpStub::start(routes);
        let base = stub.base_url.clone();
        let requests = vec![
            BatchFetchRequest {
                url: format!("{base}/ok1"),
                dest: dir.join("one.txt"),
            },
            BatchFetchRequest {
                url: format!("{base}/missing"),
                dest: dir.join("missing.txt"),
            },
            BatchFetchRequest {
                url: format!("{base}/ok2"),
                dest: dir.join("two.txt"),
            },
        ];
        let results = fetch_urls_batch(&requests, 4);
        assert_eq!(results, vec![true, false, true]);
        assert_eq!(fs::read_to_string(dir.join("one.txt")).unwrap(), "body-one");
        assert_eq!(fs::read_to_string(dir.join("two.txt")).unwrap(), "body-two");
        assert!(!dir.join("missing.txt").exists());
        let leftovers: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with('.'))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");
        let seen = stub.stop();
        assert_eq!(
            seen.len(),
            3,
            "expected exactly 3 HTTP requests, got {seen:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prefetch_meta_wave_batches_modules_poms_and_redirects() {
        let dir =
            std::env::temp_dir().join(format!("rbuild_batch_prefetch_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let m2 = dir.join("m2");
        fs::create_dir_all(&m2).unwrap();

        let usable_module = r#"{"variants":[{"name":"release","attributes":{"org.gradle.usage":"java-runtime","org.gradle.category":"library"},"files":[{"name":"a.aar","url":"a.aar"}]}]}"#;
        let redirect_module = r#"{"variants":[{"name":"release","attributes":{"org.gradle.usage":"java-runtime","org.gradle.category":"library"},"available-at":{"group":"com.example","module":"target","version":"2.0.0"}}]}"#;
        let mut routes = HashMap::new();
        routes.insert(
            "/com/example/ok/1.0.0/ok-1.0.0.module".to_string(),
            (200u16, usable_module.to_string()),
        );
        routes.insert(
            "/com/example/pomonly/1.0.0/pomonly-1.0.0.pom".to_string(),
            (
                200u16,
                "<project><packaging>aar</packaging></project>".to_string(),
            ),
        );
        routes.insert(
            "/com/example/redir/1.0.0/redir-1.0.0.module".to_string(),
            (200u16, redirect_module.to_string()),
        );
        routes.insert(
            "/com/example/target/2.0.0/target-2.0.0.module".to_string(),
            (200u16, usable_module.to_string()),
        );
        let stub = HttpStub::start(routes);
        let repos = vec![stub.base_url.clone()];
        let wave = vec![
            DepSpec {
                group: "com.example".to_string(),
                artifact: "ok".to_string(),
                version: "1.0.0".to_string(),
            },
            DepSpec {
                group: "com.example".to_string(),
                artifact: "pomonly".to_string(),
                version: "1.0.0".to_string(),
            },
            DepSpec {
                group: "com.example".to_string(),
                artifact: "redir".to_string(),
                version: "1.0.0".to_string(),
            },
        ];
        let meta_fetched = AtomicUsize::new(0);
        prefetch_meta_wave(
            &wave,
            &repos,
            &m2,
            &meta_fetched,
            None,
            VariantPlatform::Android,
        )
        .expect("prefetch");
        assert_eq!(meta_fetched.load(Ordering::Relaxed), 4);
        assert!(m2.join("com/example/ok/1.0.0/ok-1.0.0.module").is_file());
        assert!(m2
            .join("com/example/ok/1.0.0/ok-1.0.0.module.repo")
            .is_file());
        assert!(m2
            .join("com/example/pomonly/1.0.0/pomonly-1.0.0.pom")
            .is_file());
        assert!(m2
            .join("com/example/pomonly/1.0.0/pomonly-1.0.0.pom.repo")
            .is_file());
        assert!(m2
            .join("com/example/redir/1.0.0/redir-1.0.0.module")
            .is_file());
        assert!(m2
            .join("com/example/target/2.0.0/target-2.0.0.module")
            .is_file());
        // No POMs fetched for usable or redirect modules.
        assert!(!m2.join("com/example/ok/1.0.0/ok-1.0.0.pom").exists());
        assert!(!m2.join("com/example/redir/1.0.0/redir-1.0.0.pom").exists());
        let seen = stub.stop();
        // Only the batched requests: ok module, pomonly module (404) + pom, redir module, target module.
        assert_eq!(seen.len(), 5, "unexpected extra per-URL requests: {seen:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn extracts_checksum_from_module_file() {
        let sha256 = "a".repeat(64);
        let file = parse_json(&format!(
            r#"{{"name":"a.aar","sha256":"{}","sha1":"{}"}}"#,
            sha256.to_uppercase(),
            "b".repeat(40)
        ))
        .unwrap();
        let cs = checksum_from_module_file(&file).expect("sha256 checksum");
        assert_eq!(cs.algo, "sha256");
        assert_eq!(cs.hex, sha256);

        let sha1 = "c".repeat(40);
        let file = parse_json(&format!(r#"{{"name":"a.jar","sha1":"{sha1}"}}"#)).unwrap();
        let cs = checksum_from_module_file(&file).expect("sha1 checksum");
        assert_eq!(cs.algo, "sha1");
        assert_eq!(cs.hex, sha1);

        // Malformed sha256 falls back to sha1; malformed everything yields None.
        let file = parse_json(&format!(r#"{{"sha256":"not-hex","sha1":"{sha1}"}}"#)).unwrap();
        assert_eq!(checksum_from_module_file(&file).unwrap().algo, "sha1");
        let file = parse_json(r#"{"sha256":"abc","sha1":"zzz"}"#).unwrap();
        assert!(checksum_from_module_file(&file).is_none());
    }

    #[test]
    fn download_verifies_module_checksum_and_aborts_on_mismatch() {
        let dir = std::env::temp_dir().join(format!("rbuild_dl_verif_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let body = "hello artifact payload";
        let mut routes = HashMap::new();
        routes.insert("/artifact.bin".to_string(), (200u16, body.to_string()));
        let stub = HttpStub::start(routes);
        let url = format!("{}/artifact.bin", stub.base_url);

        // Matching metadata checksum: file committed, one HTTP request (no sidecar).
        let dest_ok = dir.join("ok.bin");
        let expected = ExpectedChecksum {
            algo: "sha256",
            hex: sha256_bytes(body.as_bytes()),
        };
        let (size, source) = download_to_file_resilient(&url, &dest_ok, Some(&expected), true)
            .expect("download with matching checksum");
        assert_eq!(size, body.len() as u64);
        assert_eq!(source, "module-sha256");
        assert_eq!(fs::read_to_string(&dest_ok).unwrap(), body);

        // Mismatched metadata checksum: hard error, no committed file, no temp leftover.
        let dest_bad = dir.join("bad.bin");
        let wrong = ExpectedChecksum {
            algo: "sha256",
            hex: "0".repeat(64),
        };
        let err = download_to_file_resilient(&url, &dest_bad, Some(&wrong), true)
            .expect_err("mismatch must fail");
        assert!(err.contains("checksum mismatch"), "{err}");
        assert!(err.contains("expected sha256"), "{err}");
        assert!(!dest_bad.exists());
        let leftovers: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != "ok.bin")
            .collect();
        assert!(leftovers.is_empty(), "leftover files: {leftovers:?}");
        let seen = stub.stop();
        assert_eq!(seen.len(), 2, "expected no sidecar requests: {seen:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cached_artifact_checksum_validation_detects_mismatch() {
        let dir = std::env::temp_dir().join(format!(
            "rbuild_cached_artifact_check_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("lib.jar");
        fs::write(&file, b"fresh-content").unwrap();
        let good = ExpectedChecksum {
            algo: "sha256",
            hex: sha256_bytes(b"fresh-content"),
        };
        let bad = ExpectedChecksum {
            algo: "sha256",
            hex: sha256_bytes(b"stale-content"),
        };
        assert!(!cached_artifact_needs_download(&file, Some(&good)));
        assert!(cached_artifact_needs_download(&file, Some(&bad)));
        // No expected checksum: an existing file is trusted.
        assert!(!cached_artifact_needs_download(&file, None));
        // Missing file always needs download.
        assert!(cached_artifact_needs_download(
            &dir.join("missing.jar"),
            None
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compares_semantic_versions() {
        assert_eq!(
            cmp_versions("1.15.0", "1.12.0"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(cmp_versions("2.5.0", "2.2.20"), std::cmp::Ordering::Greater);
        assert_eq!(cmp_versions("1.9.0", "1.10.0"), std::cmp::Ordering::Less);
        assert_eq!(
            cmp_versions("1.7.0", "1.7.0-alpha01"),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            cmp_versions("1.7.0-rc01", "1.7.0"),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            cmp_versions("1.7.0-alpha02", "1.7.0-beta01"),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            cmp_versions("1.7.0-alpha02", "1.7.0-alpha10"),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            cmp_versions("1.7.0-beta02", "1.7.0-rc01"),
            std::cmp::Ordering::Less
        );
    }

    #[test]
    fn selects_android_runtime_over_api_and_sources() {
        let gmm = r#"[
            {"name":"androidApiElements","attributes":{"org.gradle.usage":"java-api","org.gradle.category":"library","org.gradle.jvm.environment":"android"},"files":[{"name":"x.aar","url":"x.aar"}]},
            {"name":"androidSourcesElements","attributes":{"org.gradle.usage":"java-runtime","org.gradle.category":"documentation"},"files":[{"name":"x-sources.jar","url":"x-sources.jar"}]},
            {"name":"androidRuntimeElements","attributes":{"org.gradle.usage":"java-runtime","org.gradle.category":"library","org.gradle.jvm.environment":"android"},"files":[{"name":"x.aar","url":"x.aar"}]}
        ]"#;
        let v = parse_json(gmm).expect("parse");
        let arr = v.as_array().unwrap();
        let chosen = select_runtime_variant(arr, VariantPlatform::Android).expect("chosen");
        assert_eq!(chosen.get_str("name"), Some("androidRuntimeElements"));
    }

    #[test]
    fn host_jvm_preference_picks_standard_jvm_variant_and_jre_cache_name() {
        let gmm = r#"[
            {"name":"jreRuntimeElements","attributes":{"org.gradle.usage":"java-runtime","org.gradle.category":"library","org.gradle.jvm.environment":"standard-jvm"},"files":[{"name":"guava-33.6.0-jre.jar","url":"guava-33.6.0-jre.jar"}]},
            {"name":"androidRuntimeElements","attributes":{"org.gradle.usage":"java-runtime","org.gradle.category":"library","org.gradle.jvm.environment":"android"},"files":[{"name":"guava-33.6.0-android.jar","url":"../33.6.0-android/guava-33.6.0-android.jar"}]}
        ]"#;
        let v = parse_json(gmm).expect("parse");
        let arr = v.as_array().unwrap();
        let android = select_runtime_variant(arr, VariantPlatform::Android).expect("android");
        assert_eq!(android.get_str("name"), Some("androidRuntimeElements"));
        let host = select_runtime_variant(arr, VariantPlatform::HostJvm).expect("host");
        assert_eq!(host.get_str("name"), Some("jreRuntimeElements"));

        // Cache path uses the URL file name so the jre/android jars of the same
        // coordinate never overwrite each other.
        assert_eq!(
            artifact_cache_rel_path(
                "com.google.guava",
                "guava",
                "33.6.0-jre",
                "jar",
                "https://repo.maven.apache.org/maven2/com/google/guava/guava/33.6.0-jre/../33.6.0-android/guava-33.6.0-android.jar"
            ),
            "com/google/guava/guava/33.6.0-jre/guava-33.6.0-android.jar"
        );
        assert_eq!(
            artifact_cache_rel_path(
                "com.google.guava",
                "guava",
                "33.6.0-jre",
                "jar",
                "https://repo.maven.apache.org/maven2/com/google/guava/guava/33.6.0-jre/guava-33.6.0-jre.jar"
            ),
            "com/google/guava/guava/33.6.0-jre/guava-33.6.0-jre.jar"
        );
        // Unsafe/empty URL names fall back to the canonical name.
        assert_eq!(
            artifact_cache_rel_path("com.example", "lib", "1.0", "jar", "https://example.com/"),
            "com/example/lib/1.0/lib-1.0.jar"
        );
        assert_eq!(
            artifact_cache_rel_path("com.example", "lib", "1.0", "jar", "https://example.com/.."),
            "com/example/lib/1.0/lib-1.0.jar"
        );
    }

    #[test]
    fn formats_human_readable_byte_sizes() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(2_621_440), "2.5 MB");
    }

    #[test]
    fn orders_google_and_central_repos_smartly_per_group() {
        let repos = vec![
            "https://dl.google.com/dl/android/maven2".to_string(),
            "https://repo.maven.apache.org/maven2".to_string(),
        ];
        let g_first = ordered_repos_for("androidx.activity", &repos);
        assert!(g_first[0].contains("dl.google.com"));

        let m_first = ordered_repos_for("org.jetbrains.kotlinx", &repos);
        assert!(m_first[0].contains("repo.maven.apache.org"));
    }

    #[test]
    fn classifies_tls_and_http2_curl_exits_as_transient() {
        assert!(is_transient_curl_exit(Some(56))); // Unexpected TLS EOF
        assert!(is_transient_curl_exit(Some(35))); // SSL connect error
        assert!(is_transient_curl_exit(Some(92))); // HTTP/2 stream error
        assert!(is_transient_curl_exit(Some(28))); // Operation timeout
        assert!(!is_transient_curl_exit(Some(22))); // HTTP 404
    }

    #[test]
    fn detects_unusable_kmp_common_module_for_pom_fallback() {
        let stdlib_common_module = r#"{
            "variants": [
                {
                    "name": "stdlibCommonElements",
                    "attributes": { "org.gradle.category": "library" },
                    "files": [{"name": "kotlin-stdlib-common-1.9.24.jar", "url": "kotlin-stdlib-common-1.9.24.jar"}]
                }
            ]
        }"#;
        assert!(!module_has_usable_variant(
            stdlib_common_module,
            VariantPlatform::Android
        ));
    }

    #[test]
    fn matches_dependency_exclusion_rules() {
        let rules = vec![
            "com.google.guava:listenablefuture".to_string(),
            "org.hamcrest:*".to_string(),
            "*:legacy-support-v4".to_string(),
        ];
        assert!(is_excluded("com.google.guava", "listenablefuture", &rules));
        assert!(!is_excluded("com.google.guava", "guava", &rules));
        assert!(is_excluded("org.hamcrest", "hamcrest-core", &rules));
        assert!(is_excluded(
            "com.android.support",
            "legacy-support-v4",
            &rules
        ));
        assert!(!is_excluded("androidx.core", "core-ktx", &rules));
    }

    #[test]
    fn seeds_shared_m2_from_legacy_cache() {
        let base = std::env::temp_dir().join(format!("rbuild_seed_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let legacy = base.join("legacy-m2");
        let shared = base.join("shared-m2");
        let rel = "com/example/foo/1.0.0/foo-1.0.0.jar";
        let src = legacy.join(rel);
        fs::create_dir_all(src.parent().unwrap()).unwrap();
        fs::write(&src, b"jar-bytes-v1").unwrap();

        assert!(try_seed_from_legacy_m2(&legacy, &shared, rel));
        assert_eq!(fs::read(shared.join(rel)).unwrap(), b"jar-bytes-v1");
        assert!(!try_seed_from_legacy_m2(
            &legacy,
            &shared,
            "com/example/missing.jar"
        ));
        assert!(!try_seed_from_legacy_m2(&shared, &shared, rel));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn offline_meta_resolves_cached_pom_without_repo_sidecar() {
        let base =
            std::env::temp_dir().join(format!("rbuild_missing_repo_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let pom_path = base.join("com/example/demo/1.0.0/demo-1.0.0.pom");
        fs::create_dir_all(pom_path.parent().unwrap()).unwrap();
        fs::write(&pom_path, "<project><packaging>jar</packaging></project>").unwrap();

        let repos = vec!["https://repo.maven.apache.org/maven2".to_string()];
        let mut constraints = HashMap::new();
        let meta_fetched = AtomicUsize::new(0);
        let mut ctx = ResolveCtx {
            repos: &repos,
            m2_cache: &base,
            constraints: &mut constraints,
            offline: true,
            meta_fetched: &meta_fetched,
            progress: None,
            platform: VariantPlatform::Android,
        };
        let meta = fetch_artifact_meta("com.example", "demo", "1.0.0", &mut ctx, 0)
            .expect("resolve")
            .expect("meta");
        assert_eq!(meta.ext, "jar");
        assert!(meta.url.ends_with("/com/example/demo/1.0.0/demo-1.0.0.jar"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn sha1_file_matches_known_vectors() {
        let base = std::env::temp_dir().join(format!("rbuild_sha1_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let cases: &[(&[u8], &str)] = &[
            (b"", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            (b"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
            ),
        ];
        for (idx, (data, expected)) in cases.iter().enumerate() {
            let p = base.join(format!("case{idx}.bin"));
            fs::write(&p, data).unwrap();
            assert_eq!(sha1_file(&p).unwrap(), *expected);
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn maven_paths_reject_traversal() {
        let base = Path::new("/tmp/m2");
        assert!(m2_join(base, "com/example/foo/1.0/foo-1.0.jar").is_ok());
        for bad in [
            "../evil.jar",
            "com/../../evil.jar",
            "/abs/evil.jar",
            "com/./evil.jar",
        ] {
            assert!(m2_join(base, bad).is_err(), "expected rejection of {bad}");
        }
        assert!(coordinate_is_safe("androidx.core", "core-ktx", "1.15.0"));
        assert!(!coordinate_is_safe("../../evil", "x", "1.0"));
        assert!(!coordinate_is_safe("com.example", "../evil", "1.0"));
        assert!(!coordinate_is_safe("com.example", "foo", "../../1.0"));
        assert!(!coordinate_is_safe("com.example", "foo", "1.0/../../x"));
        assert!(!coordinate_is_safe("com.example", "foo\\bar", "1.0"));
        assert!(!coordinate_is_safe("com.example", "foo", "/abs"));
        assert!(coordinate_is_safe("com.example", "foo", "")); // filled later
    }

    #[test]
    fn parses_checksum_sidecars() {
        assert_eq!(
            parse_checksum_sidecar("ABCDEF0123  foo.jar\n", 10).as_deref(),
            Some("abcdef0123")
        );
        assert_eq!(parse_checksum_sidecar("abc", 40), None);
        assert_eq!(parse_checksum_sidecar("zzzz", 4), None);
        assert_eq!(parse_checksum_sidecar("", 64), None);
    }

    #[test]
    fn skips_known_missing_sidecar_suffixes_per_host() {
        let url = "https://repo.maven.apache.org/maven2/a/b/1.0/b-1.0.jar";
        assert_eq!(checksum_host(url), "repo.maven.apache.org");
        let mut states: HashMap<String, SidecarHostState> = HashMap::new();
        let suffixes = |u: &str, s: &HashMap<String, SidecarHostState>| -> Vec<&'static str> {
            sidecar_suffixes_for(u, s)
                .into_iter()
                .map(|(suffix, _, _)| suffix)
                .collect()
        };
        assert_eq!(suffixes(url, &states), vec![".sha256", ".sha1"]);

        // A single 404 (or two) does not disable .sha256 for the host.
        for count in 1..=2u32 {
            states.insert(
                "repo.maven.apache.org|.sha256".to_string(),
                SidecarHostState {
                    not_found: count,
                    found: false,
                },
            );
            assert_eq!(
                suffixes(url, &states),
                vec![".sha256", ".sha1"],
                "after {count} 404(s)"
            );
        }
        // Three 404s with no prior success disables the probe for that host+suffix.
        states.insert(
            "repo.maven.apache.org|.sha256".to_string(),
            SidecarHostState {
                not_found: SIDECAR_MISS_THRESHOLD,
                found: false,
            },
        );
        assert_eq!(suffixes(url, &states), vec![".sha1"]);

        // Once a host has served the suffix successfully, later 404s (e.g. old
        // Google Maven artifacts) never disable it.
        states.insert(
            "dl.google.com|.sha256".to_string(),
            SidecarHostState {
                not_found: 99,
                found: true,
            },
        );
        let google = "https://dl.google.com/dl/android/maven2/a/b/1.0/b-1.0.aar";
        assert_eq!(suffixes(google, &states), vec![".sha256", ".sha1"]);
        // Other hosts are unaffected.
        let other = "https://example.org/maven2/a/b/1.0/b-1.0.aar";
        assert_eq!(suffixes(other, &states), vec![".sha256", ".sha1"]);
    }

    #[test]
    fn pom_parsing_ignores_comments_dm_and_profiles() {
        let pom = r#"<project>
          <!-- <dependencies><dependency><groupId>bad</groupId><artifactId>bad</artifactId><version>1</version></dependency></dependencies> -->
          <dependencyManagement><dependencies>
            <dependency><groupId>managed</groupId><artifactId>only</artifactId><version>9.9</version></dependency>
          </dependencies></dependencyManagement>
          <profiles><profile><dependencies>
            <dependency><groupId>prof</groupId><artifactId>only</artifactId><version>8.8</version></dependency>
          </dependencies></profile></profiles>
          <dependencies>
            <dependency><groupId>real</groupId><artifactId>dep</artifactId><version>${ver}</version></dependency>
            <dependency><groupId>../evil</groupId><artifactId>dep</artifactId><version>1.0</version></dependency>
          </dependencies>
          <properties><ver>1.2.3</ver></properties>
        </project>"#;
        let deps = parse_pom_deps(pom, "0.0");
        assert_eq!(deps.len(), 1, "{deps:?}");
        assert_eq!(deps[0].group, "real");
        assert_eq!(deps[0].version, "1.2.3");
        // Properties: commented fake tag must not be recorded.
        let props = parse_pom_properties(
            "<properties><!-- <ver>0.0</ver> --><ver>1.2.3</ver></properties>",
        );
        assert_eq!(props.get("ver").map(|s| s.as_str()), Some("1.2.3"));
    }

    #[test]
    fn expand_pom_prop_handles_chained_nested_and_parent() {
        let mut props = HashMap::new();
        props.insert("a".to_string(), "${b}".to_string());
        props.insert("b".to_string(), "2.0".to_string());
        props.insert("name".to_string(), "a".to_string());
        assert_eq!(expand_pom_prop("${a}", "9.9", &props), "2.0");
        assert_eq!(expand_pom_prop("${${name}}", "9.9", &props), "2.0");
        assert_eq!(expand_pom_prop("v-${b}-x", "9.9", &props), "v-2.0-x");
        assert_eq!(expand_pom_prop("${project.version}", "9.9", &props), "9.9");
        assert_eq!(expand_pom_prop("${pom.version}", "9.9", &props), "9.9");
        assert_eq!(expand_pom_prop("${unknown}", "9.9", &props), "${unknown}");
        // Parent version exposed via parse_pom_properties.
        let pom = "<project><parent><groupId>p</groupId><artifactId>p</artifactId><version>3.4.5</version></parent></project>";
        let pprops = parse_pom_properties(pom);
        assert_eq!(
            expand_pom_prop("${project.parent.version}", "9.9", &pprops),
            "3.4.5"
        );
        assert_eq!(
            expand_pom_prop("${parent.version}", "9.9", &pprops),
            "3.4.5"
        );
    }

    #[test]
    fn lockfile_provenance_roundtrip_and_legacy_compat() {
        let base = std::env::temp_dir().join(format!("rbuild_lock_prov_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let m2 = base.join("m2");
        let url = "https://example.com/com/example/foo/1.0/foo-1.0.jar";
        let rel = artifact_cache_rel_path("com.example", "foo", "1.0", "jar", url);
        let cached = m2.join(&rel);
        fs::create_dir_all(cached.parent().unwrap()).unwrap();
        let payload = b"prov-jar-bytes";
        fs::write(&cached, payload).unwrap();
        let sha = sha256_bytes(payload);
        let lock = base.join("rbuild.lock");
        let artifact = ResolvedArtifact {
            group: "com.example".to_string(),
            artifact: "foo".to_string(),
            version: "1.0".to_string(),
            ext: "jar".to_string(),
            url: url.to_string(),
            sha256: sha.clone(),
            local_path: cached.clone(),
            checksum_source: "sidecar-sha256".to_string(),
        };
        write_lockfile(&lock, "testkey", std::slice::from_ref(&artifact)).unwrap();
        let text = fs::read_to_string(&lock).unwrap();
        assert!(
            text.starts_with("# rbuild-lock-v2 roots=testkey\n"),
            "{text}"
        );
        assert!(text.trim_end().ends_with("|sidecar-sha256"), "{text}");
        assert!(lockfile_roots_key_matches(&lock, "testkey"));

        let loaded =
            try_load_lockfile(&lock, "testkey", &m2, None, true, None, false).expect("v2 load");
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].checksum_source, "sidecar-sha256");
        // Strict mode accepts a verified provenance.
        let strict_ok = try_load_lockfile(&lock, "testkey", &m2, None, true, None, true)
            .expect("v2 strict load");
        assert_eq!(strict_ok[0].checksum_source, "sidecar-sha256");

        // Legacy v1 lockfiles (4 columns) still load, tagged legacy, but fail strict mode.
        let legacy =
            format!("# rbuild-lock-v1 roots=testkey\ncom.example:foo=1.0|{url}|{sha}|jar\n");
        fs::write(&lock, legacy).unwrap();
        assert!(lockfile_roots_key_matches(&lock, "testkey"));
        let loaded =
            try_load_lockfile(&lock, "testkey", &m2, None, true, None, false).expect("v1 load");
        assert_eq!(loaded[0].checksum_source, CHECKSUM_SOURCE_LEGACY_LOCKFILE);
        let err = try_load_lockfile(&lock, "testkey", &m2, None, true, None, true)
            .expect_err("strict must reject legacy provenance");
        assert!(err.contains("--require-checksums"), "{err}");

        // Unknown provenance values are rejected, never silently trusted.
        let bogus = format!(
            "# rbuild-lock-v2 roots=testkey\ncom.example:foo=1.0|{url}|{sha}|jar|made-up\n"
        );
        fs::write(&lock, bogus).unwrap();
        let err = try_load_lockfile(&lock, "testkey", &m2, None, true, None, false)
            .expect_err("bogus provenance");
        assert!(err.contains("provenance"), "{err}");

        assert!(valid_checksum_source("module-sha1"));
        assert!(!valid_checksum_source("sha256"));
        assert!(!valid_checksum_source(""));
        let unverified = ResolvedArtifact {
            checksum_source: CHECKSUM_SOURCE_UNVERIFIED.to_string(),
            ..artifact.clone()
        };
        assert!(enforce_require_checksums(&[unverified], false).is_ok());
        let unverified2 = ResolvedArtifact {
            checksum_source: CHECKSUM_SOURCE_UNVERIFIED.to_string(),
            ..artifact.clone()
        };
        let err = enforce_require_checksums(&[unverified2], true).expect_err("strict");
        assert!(err.contains("--require-checksums"), "{err}");
        assert!(enforce_require_checksums(&[artifact], true).is_ok());
        let _ = fs::remove_dir_all(&base);
    }
}
