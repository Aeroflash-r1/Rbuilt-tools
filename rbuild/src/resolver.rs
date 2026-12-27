use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::cas::{sha256_bytes, sha256_file, shared_cache_dir};
use crate::json::{parse_json, JsonValue};
use crate::ui::{fmt_duration, StatusLine};
use crate::versions::{cpu_worker_count, ecosystem_versions};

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
}

#[derive(Debug, Clone)]
struct DepSpec {
    group: String,
    artifact: String,
    version: String,
}

#[derive(Debug, Clone)]
struct ArtifactMeta {
    ext: String,
    url: String,
    deps: Vec<DepSpec>,
}

#[derive(Debug, Clone)]
enum FetchTextOutcome {
    Found(String),
    NotFound,
    NetworkError(String),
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
        None,
    )
}

/// Same as `resolve_dependencies_offline`, reporting wave metadata/download status into `progress`
/// so a live terminal spinner can render single-line status cleanly without output races.
#[allow(dead_code)]
pub fn resolve_dependencies_with_progress(
    roots: &[String],
    repos: &[String],
    cache_root: &Path,
    lockfile_path: &Path,
    bundled_kotlin_version: &str,
    offline: bool,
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
    progress: Option<&Arc<Mutex<String>>>,
) -> Result<Vec<ResolvedArtifact>, String> {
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

    // Fast path: reuse rbuild.lock if root specs, repos, and excludes match!
    let mut key_src = format!("{}\n{}", effective_repos.join(","), roots.join("\n"));
    if !excludes.is_empty() {
        key_src.push_str("\n--exclude--\n");
        key_src.push_str(&excludes.join("\n"));
    }
    let roots_key = sha256_bytes(key_src.as_bytes());
    if lockfile_path.is_file() {
        if let Ok(locked) = try_load_lockfile(
            lockfile_path,
            &roots_key,
            &m2_cache,
            Some(&legacy_m2),
            offline,
            progress,
        ) {
            return Ok(locked);
        }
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
            prefetch_meta_wave(&wave, &effective_repos, &m2_cache, &meta_fetched, progress)?;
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
    for ((group, artifact), version) in &selected_versions {
        let Some(meta) = artifacts_meta.get(&(group.clone(), artifact.clone())) else {
            continue;
        };
        if meta.url.is_empty() {
            continue;
        }
        let rel_file = format!(
            "{}/{}/{}/{}-{}.{}",
            group.replace('.', "/"),
            artifact,
            version,
            artifact,
            version,
            meta.ext
        );
        let local_path = m2_cache.join(&rel_file);
        if !local_path.is_file() {
            let _ = try_seed_from_legacy_m2(&legacy_m2, &m2_cache, &rel_file);
        }
        if !local_path.is_file() {
            if offline {
                return Err(format!(
                    "offline mode: missing cached artifact {group}:{artifact}:{version} ({})",
                    local_path.display()
                ));
            }
            missing_jobs.push(DownloadJob {
                label: format!("{artifact}-{version}.{}", meta.ext),
                url: meta.url.clone(),
                dest: local_path.clone(),
            });
        }
        pending.push((group, artifact, version, meta, local_path));
    }

    if !missing_jobs.is_empty() {
        download_jobs_parallel(&missing_jobs, progress)?;
    }

    let paths: Vec<&Path> = pending.iter().map(|(_, _, _, _, p)| p.as_path()).collect();
    let hashes = sha256_files_parallel(&paths)?;
    let mut resolved = Vec::with_capacity(pending.len());
    for ((group, artifact, version, meta, local_path), sha256) in pending.into_iter().zip(hashes) {
        resolved.push(ResolvedArtifact {
            group: group.to_string(),
            artifact: artifact.to_string(),
            version: version.to_string(),
            ext: meta.ext.clone(),
            url: meta.url.clone(),
            sha256,
            local_path,
        });
    }

    write_lockfile(lockfile_path, &roots_key, &resolved)?;
    Ok(resolved)
}

fn prefetch_meta_wave(
    wave: &[DepSpec],
    repos: &[String],
    m2_cache: &Path,
    meta_fetched: &AtomicUsize,
    progress: Option<&Arc<Mutex<String>>>,
) -> Result<(), String> {
    let to_fetch: Vec<&DepSpec> = wave
        .iter()
        .filter(|dep| {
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
                    .is_some_and(|t| module_has_usable_variant(&t));
            }
            true
        })
        .collect();

    if to_fetch.is_empty() {
        return Ok(());
    }

    let next_idx = AtomicUsize::new(0);
    let workers = to_fetch.len().min(cpu_worker_count(META_WORKERS));
    let first_err: Mutex<Option<String>> = Mutex::new(None);

    thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                if first_err.lock().map(|g| g.is_some()).unwrap_or(false) {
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
                    0,
                ) {
                    if let Ok(mut g) = first_err.lock() {
                        if g.is_none() {
                            *g = Some(err);
                        }
                    }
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
    depth: usize,
) -> Result<(), String> {
    if depth > 4 {
        return Ok(());
    }
    let g_path = group.replace('.', "/");
    let module_rel = format!("{g_path}/{artifact}/{version}/{artifact}-{version}.module");
    let module_cache = m2_cache.join(&module_rel);
    let pom_rel = format!("{g_path}/{artifact}/{version}/{artifact}-{version}.pom");
    let pom_cache = m2_cache.join(&pom_rel);

    if module_cache.is_file() {
        if let Ok(text) = fs::read_to_string(&module_cache) {
            if let Some((ag, am, av)) = extract_redirect_target(&text) {
                return prefetch_one_meta(
                    &ag,
                    &am,
                    &av,
                    repos,
                    m2_cache,
                    meta_fetched,
                    progress,
                    depth + 1,
                );
            }
            if module_has_usable_variant(&text) || pom_cache.is_file() {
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
                    let _ = write_cached(&m2_cache.join(format!("{module_rel}.repo")), repo);
                    if let Some((ag, am, av)) = extract_redirect_target(&body) {
                        return prefetch_one_meta(
                            &ag,
                            &am,
                            &av,
                            repos,
                            m2_cache,
                            meta_fetched,
                            progress,
                            depth + 1,
                        );
                    }
                    if module_has_usable_variant(&body) {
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
                let _ = write_cached(&m2_cache.join(format!("{pom_rel}.repo")), repo);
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

fn module_has_usable_variant(module_json: &str) -> bool {
    let Ok(doc) = parse_json(module_json) else {
        return false;
    };
    let Some(variants) = doc.get("variants").and_then(|v| v.as_array()) else {
        return false;
    };
    select_android_runtime_variant(variants).is_some()
}

fn extract_redirect_target(module_json: &str) -> Option<(String, String, String)> {
    let doc = parse_json(module_json).ok()?;
    let variants = doc.get("variants")?.as_array()?;
    let variant = select_android_runtime_variant(variants)?;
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
}

fn download_jobs_parallel(
    jobs: &[DownloadJob],
    progress: Option<&Arc<Mutex<String>>>,
) -> Result<(), String> {
    let total = jobs.len();
    let next_idx = AtomicUsize::new(0);
    let done = AtomicUsize::new(0);
    let workers = total.min(cpu_worker_count(DOWNLOAD_WORKERS));
    let first_err: Mutex<Option<String>> = Mutex::new(None);
    let started = Instant::now();
    let standalone = if progress.is_none() {
        Some(StatusLine::start(format!("downloads 0/{total}")))
    } else {
        None
    };
    let standalone_sink = standalone.as_ref().map(|line| line.detail_sink());
    let sink = progress.or(standalone_sink.as_ref());

    update_progress(sink, format!("downloads 0/{total}"));

    thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                if first_err.lock().map(|g| g.is_some()).unwrap_or(false) {
                    break;
                }
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                if idx >= total {
                    break;
                }
                let job = &jobs[idx];
                match download_to_file_resilient(&job.url, &job.dest) {
                    Ok(_) => {
                        let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                        update_progress(sink, format!("downloads {n}/{total}: {}", job.label));
                    }
                    Err(err) => {
                        if let Ok(mut g) = first_err.lock() {
                            if g.is_none() {
                                *g = Some(err);
                            }
                        }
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
    Ok(())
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

    let g_path = group.replace('.', "/");
    let module_rel = format!("{g_path}/{artifact}/{version}/{artifact}-{version}.module");
    let module_cache = ctx.m2_cache.join(&module_rel);
    let pom_rel = format!("{g_path}/{artifact}/{version}/{artifact}-{version}.pom");
    let pom_cache = ctx.m2_cache.join(&pom_rel);

    if !module_cache.is_file() && !pom_cache.is_file() && !ctx.offline {
        prefetch_one_meta(
            group,
            artifact,
            version,
            ctx.repos,
            ctx.m2_cache,
            ctx.meta_fetched,
            ctx.progress,
            redirect_depth,
        )?;
    }

    let (module_json_opt, matched_repo) = if module_cache.is_file() {
        let text = fs::read_to_string(&module_cache).ok();
        let repo_file = ctx.m2_cache.join(format!("{module_rel}.repo"));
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
            if let Some(variant) = select_android_runtime_variant(variants) {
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
        let repo_file = ctx.m2_cache.join(format!("{pom_rel}.repo"));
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
                let _ = write_cached(&ctx.m2_cache.join(format!("{pom_rel}.repo")), repo);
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

fn select_android_runtime_variant(variants: &[JsonValue]) -> Option<&JsonValue> {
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
        if jvm_env == "android" {
            score += 50;
        } else if jvm_env == "standard-jvm" {
            score += 20;
        } else if jvm_env.is_empty() {
            score += 10;
        }
        if kt_plat == "androidJvm" {
            score += 40;
        } else if kt_plat == "jvm" {
            score += 10;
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

fn parse_pom_deps(pom_xml: &str, project_version: &str) -> Vec<DepSpec> {
    let mut out = Vec::new();
    let props = parse_pom_properties(pom_xml);
    let Some(deps_start) = pom_xml.find("<dependencies>") else {
        return out;
    };
    let rest = &pom_xml[deps_start..];
    let Some(deps_end) = rest.find("</dependencies>") else {
        return out;
    };
    let block = &rest[..deps_end];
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
        out.push(DepSpec {
            group: g,
            artifact: a,
            version: v,
        });
    }
    out
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = xml.find(&open)? + open.len();
    let e = xml[s..].find(&close)?;
    Some(xml[s..s + e].trim().to_string())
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
        return Ok(());
    }
    let rel = format!(
        "{}/{artifact}/{version}/{artifact}-{version}.pom",
        group.replace('.', "/")
    );
    let cached = m2_cache.join(&rel);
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
    let Some(dm_start) = pom_xml.find("<dependencyManagement>") else {
        return Ok(());
    };
    let rest = &pom_xml[dm_start..];
    let Some(dm_end) = rest.find("</dependencyManagement>") else {
        return Ok(());
    };
    let dm_block = &rest[..dm_end];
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
            let _ = resolve_bom_recursive(&g, &a, &v, repos, m2_cache, out, depth + 1);
        } else {
            out.entry((g, a)).or_insert(v);
        }
    }
    Ok(())
}

fn parse_pom_properties(pom_xml: &str) -> HashMap<String, String> {
    let mut props = HashMap::new();
    let Some(ps) = pom_xml.find("<properties>") else {
        return props;
    };
    let rest = &pom_xml[ps + "<properties>".len()..];
    let Some(pe) = rest.find("</properties>") else {
        return props;
    };
    let block = &rest[..pe];
    let mut cursor = 0;
    while let Some(lt) = block[cursor..].find('<') {
        let start = cursor + lt + 1;
        if block[start..].starts_with('/') || block[start..].starts_with('!') {
            cursor = start + 1;
            continue;
        }
        let Some(gt) = block[start..].find('>') else {
            break;
        };
        let tag = block[start..start + gt].trim();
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

fn expand_pom_prop(raw: &str, project_version: &str, props: &HashMap<String, String>) -> String {
    if raw == "${project.version}" {
        return project_version.to_string();
    }
    if let Some(name) = raw.strip_prefix("${").and_then(|s| s.strip_suffix('}')) {
        if let Some(v) = props.get(name) {
            return v.clone();
        }
    }
    raw.to_string()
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
        cmd.args(["-fsSL", "--connect-timeout", "6", "--max-time", "20"]);
        if use_http11 {
            cmd.arg("--http1.1");
        }
        if use_ipv4 {
            cmd.arg("-4");
        }
        cmd.arg(url);
        let out = match cmd.output() {
            Ok(o) => o,
            Err(e) => return FetchTextOutcome::NetworkError(format!("failed to spawn curl: {e}")),
        };
        if out.status.success() {
            return match String::from_utf8(out.stdout) {
                Ok(s) => FetchTextOutcome::Found(s),
                Err(_) => FetchTextOutcome::NotFound,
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
    cmd.arg("-o").arg(tmp).arg(url);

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
    let src = legacy_m2.join(rel_path);
    if !src.is_file() {
        return false;
    }
    let dst = shared_m2.join(rel_path);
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

fn download_to_file_resilient(url: &str, dest: &Path) -> Result<u64, String> {
    if let Some(parent) = dest.parent() {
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
            let size = fs::metadata(&tmp).map(|m| m.len()).unwrap_or(0);
            fs::rename(&tmp, dest)
                .map_err(|e| format!("failed to finalize {}: {e}", dest.display()))?;
            return Ok(size);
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
    if let Some(parent) = path.parent() {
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
    fs::write(&tmp, body).map_err(|e| format!("failed to write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("failed to finalize {}: {e}", path.display())
    })
}

fn try_load_lockfile(
    lockfile: &Path,
    expected_roots_key: &str,
    m2_cache: &Path,
    legacy_m2: Option<&Path>,
    offline: bool,
    progress: Option<&Arc<Mutex<String>>>,
) -> Result<Vec<ResolvedArtifact>, String> {
    let text = fs::read_to_string(lockfile).map_err(|e| format!("failed to read lockfile: {e}"))?;
    let mut lines = text.lines();
    let header = lines.next().ok_or("empty lockfile")?;
    let expected_header = format!("# rbuild-lock-v1 roots={expected_roots_key}");
    if header.trim() != expected_header {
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
    }
    let mut entries = Vec::new();
    let mut missing_jobs = Vec::new();
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('|').collect();
        if cols.len() != 4 {
            return Err("malformed lockfile entry".to_string());
        }
        let (ga, version) = cols[0].split_once('=').ok_or("malformed lockfile coord")?;
        let (group, artifact) = ga.split_once(':').ok_or("malformed lockfile g:a")?;
        let url = cols[1];
        let sha256 = cols[2];
        let ext = cols[3];
        let rel = format!(
            "{}/{}/{}/{}-{}.{}",
            group.replace('.', "/"),
            artifact,
            version,
            artifact,
            version,
            ext
        );
        let local_path = m2_cache.join(&rel);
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
        });
    }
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
    thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                if first_err.lock().map(|g| g.is_some()).unwrap_or(false) {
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
    let mut out = format!("# rbuild-lock-v1 roots={roots_key}\n");
    for a in artifacts {
        out.push_str(&format!(
            "{}:{}={}|{}|{}|{}\n",
            a.group, a.artifact, a.version, a.url, a.sha256, a.ext
        ));
    }
    fs::write(lockfile, out).map_err(|e| format!("failed to write {}: {e}", lockfile.display()))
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
        let chosen = select_android_runtime_variant(arr).expect("chosen");
        assert_eq!(chosen.get_str("name"), Some("androidRuntimeElements"));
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
        assert!(!module_has_usable_variant(stdlib_common_module));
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
        };
        let meta = fetch_artifact_meta("com.example", "demo", "1.0.0", &mut ctx, 0)
            .expect("resolve")
            .expect("meta");
        assert_eq!(meta.ext, "jar");
        assert!(meta.url.ends_with("/com/example/demo/1.0.0/demo-1.0.0.jar"));
        let _ = fs::remove_dir_all(&base);
    }
}
