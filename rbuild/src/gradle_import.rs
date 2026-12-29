use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use crate::config::{parse_workspace_toml, to_kotlin_type, BuildConfigField};
use crate::resolver::resolve_bom_versions;

#[derive(Debug, Default)]
struct Catalog {
    versions: HashMap<String, String>,
    libraries: HashMap<String, String>,
    versionless: HashMap<String, String>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ParsedBuildType {
    name: String,
    base: Option<String>,
    application_id_suffix: Option<String>,
    version_name_suffix: Option<String>,
    shrink: Option<bool>,
    signing_config: Option<String>,
    manifest_placeholders: Vec<(String, String)>,
    build_config_fields: Vec<BuildConfigField>,
}

impl ParsedBuildType {
    fn is_empty_builtin(&self) -> bool {
        (self.name == "debug" || self.name == "release")
            && self.application_id_suffix.is_none()
            && self.version_name_suffix.is_none()
            && self.shrink.is_none()
            && self.manifest_placeholders.is_empty()
            && self.build_config_fields.is_empty()
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct ParsedFlavor {
    name: String,
    dimension: Option<String>,
    application_id_suffix: Option<String>,
    version_name_suffix: Option<String>,
    target_sdk: Option<u32>,
    min_sdk: Option<u32>,
    manifest_placeholders: Vec<(String, String)>,
    build_config_fields: Vec<BuildConfigField>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSigning {
    store_file: String,
    key_alias: String,
    store_password_env: String,
    key_password_env: String,
}

#[derive(Debug, Default)]
struct ParsedGradleModule {
    name: String,
    dir: String,
    is_library: bool,
    is_wear: bool,
    package: String,
    namespace: Option<String>,
    min_sdk: u32,
    target_sdk: u32,
    compile_sdk: Option<String>,
    build_tools: Option<String>,
    jvm_target: Option<String>,
    version_code: u32,
    version_name: String,
    compose: bool,
    serialization: bool,
    parcelize: bool,
    view_binding: bool,
    google_services: bool,
    compiler_plugins: Vec<String>,
    bytecode_transforms: Vec<String>,
    project_deps: Vec<String>,
    external_deps: Vec<String>,
    debug_external_deps: Vec<String>,
    release_external_deps: Vec<String>,
    exclude: Vec<String>,
    proguard_files: Vec<String>,
    packaging_excludes: Vec<String>,
    ksp_deps: Vec<String>,
    ksp_args: Vec<String>,
    kotlin_dir: String,
    c_stl: Option<String>,
    build_types: Vec<ParsedBuildType>,
    flavors: Vec<ParsedFlavor>,
    signing: Option<ParsedSigning>,
}

pub struct ImportReport {
    pub out_path: std::path::PathBuf,
    pub modules_imported: usize,
    pub deps_imported: usize,
    pub warnings: Vec<String>,
}

/// Classifies Gradle import warnings by whether they can change the built APK.
/// Informational notes (skipped non-Android modules, resolved BOMs, test/lint-only
/// settings, and shrinkResource flag explanations) are folded by the CLI, while
/// signing, dependency, resource, and bytecode-affecting warnings stay visible.
pub fn import_warning_changes_apk(warning: &str) -> bool {
    let lower = warning.to_ascii_lowercase();
    if lower.contains("skipped :")
        || lower.contains("resolved bom ")
        || lower.contains("isshrinkresources")
    {
        return false;
    }
    const HARMLESS_SETTINGS: &[&str] = &[
        "lint",
        "lintoptions",
        "testoptions",
        "testimplementation",
        "androidtestimplementation",
        "testinstrumentationrunner",
        "publishing",
    ];
    for setting in HARMLESS_SETTINGS {
        if lower.contains(&format!("unsupported setting '{setting}'")) {
            return false;
        }
    }
    true
}

/// Imports an existing Gradle Android project (`settings.gradle(.kts)`, `gradle/libs.versions.toml`,
/// module `build.gradle(.kts)`) and writes a validated `rbuild.toml`.
pub fn import_gradle_project(project_dir: &Path, force: bool) -> Result<ImportReport, String> {
    let out_path = project_dir.join("rbuild.toml");
    if out_path.exists() && !force {
        return Err(format!(
            "{} already exists (pass --force to overwrite)",
            out_path.display()
        ));
    }

    let mut warnings = Vec::new();
    let settings_text = fs::read_to_string(project_dir.join("settings.gradle.kts"))
        .or_else(|_| fs::read_to_string(project_dir.join("settings.gradle")))
        .unwrap_or_default();

    let ws_name =
        extract_assigned_string(&settings_text, "rootProject.name").unwrap_or_else(|| {
            project_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("imported-app")
                .to_string()
        });

    let (mut included, skipped_includes) = parse_included_modules_with_skipped(&settings_text);
    for bad in &skipped_includes {
        warnings.push(format!(
            "skipped unsafe module path '{bad}' (must be relative and inside the project)"
        ));
    }
    if included.is_empty() {
        if project_dir.join("app/build.gradle.kts").is_file()
            || project_dir.join("app/build.gradle").is_file()
        {
            included.push("app".to_string());
        } else if project_dir.join("build.gradle.kts").is_file()
            || project_dir.join("build.gradle").is_file()
        {
            included.push(".".to_string());
        } else {
            return Err(format!(
                "No Gradle modules found in {} (expected settings.gradle.kts or app/build.gradle.kts)",
                project_dir.display()
            ));
        }
    }

    let catalog = fs::read_to_string(project_dir.join("gradle/libs.versions.toml"))
        .map(|s| parse_version_catalog(&s))
        .unwrap_or_default();

    let cache_root = project_dir.join(".rbuild-cache");
    let mut modules = Vec::new();
    let mut total_deps = 0usize;
    let mut used_module_names: HashSet<String> = HashSet::new();
    for rel in included {
        if !is_safe_module_rel(&rel) {
            warnings.push(format!(
                "skipped unsafe module path '{rel}' (must be relative and inside the project)"
            ));
            continue;
        }
        let mod_dir = if rel == "." {
            project_dir.to_path_buf()
        } else {
            project_dir.join(&rel)
        };
        let build_file = if mod_dir.join("build.gradle.kts").is_file() {
            mod_dir.join("build.gradle.kts")
        } else if mod_dir.join("build.gradle").is_file() {
            mod_dir.join("build.gradle")
        } else {
            warnings.push(format!("skipped :{rel} (no build.gradle[.kts] found)"));
            continue;
        };
        let text = fs::read_to_string(&build_file)
            .map_err(|e| format!("failed to read {}: {e}", build_file.display()))?;
        if !is_android_module(&text) {
            warnings.push(format!("skipped :{rel} (not an Android module)"));
            continue;
        }
        let base_name = if rel == "." {
            ws_name.clone()
        } else {
            rel.rsplit('/').next().unwrap_or(&rel).to_string()
        };
        let name = unique_module_name(&base_name, &rel, &mut used_module_names);
        let parsed = parse_gradle_module(
            &name,
            &rel,
            &mod_dir,
            &text,
            &catalog,
            &cache_root,
            &mut warnings,
        );
        total_deps += parsed.external_deps.len()
            + parsed.debug_external_deps.len()
            + parsed.release_external_deps.len();
        modules.push(parsed);
    }

    if modules.is_empty() {
        return Err("No importable Android modules found".to_string());
    }

    let toml = render_rbuild_toml(&ws_name, &modules);
    // Self-check generated config through rbuild's own TOML parser!
    parse_workspace_toml(&toml, project_dir, &out_path)
        .map_err(|e| format!("generated rbuild.toml failed validation: {e}"))?;

    fs::write(&out_path, toml)
        .map_err(|e| format!("failed to write {}: {e}", out_path.display()))?;

    Ok(ImportReport {
        out_path,
        modules_imported: modules.len(),
        deps_imported: total_deps,
        warnings,
    })
}

/// True when a Gradle module path (relative to the project root, as produced
/// from `include(":a:b")` -> `a/b`) stays strictly inside the project tree.
/// Rejects absolute paths, `..`/`.` segments, backslashes, and control chars.
fn is_safe_module_rel(rel: &str) -> bool {
    if rel == "." {
        return true;
    }
    if rel.is_empty()
        || rel.contains('\\')
        || rel.contains('\0')
        || rel.chars().any(|c| (c as u32) < 0x20)
        || rel.starts_with('/')
        || Path::new(rel).is_absolute()
    {
        return false;
    }
    rel.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Parses `include(...)` entries, returning `(safe module paths, rejected paths)`.
/// Traversal/absolute paths are rejected at parse time.
fn parse_included_modules_with_skipped(settings_text: &str) -> (Vec<String>, Vec<String>) {
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    for line in settings_text.lines() {
        let t = strip_line_comment(line).trim();
        if !(t.starts_with("include(") || t.starts_with("include ")) {
            continue;
        }
        for q in extract_quoted_strings(t) {
            let cleaned = q.trim_start_matches(':').replace(':', "/");
            if cleaned.is_empty() {
                continue;
            }
            if !is_safe_module_rel(&cleaned) {
                if !skipped.contains(&cleaned) {
                    skipped.push(cleaned);
                }
                continue;
            }
            if !out.contains(&cleaned) {
                out.push(cleaned);
            }
        }
    }
    (out, skipped)
}

#[cfg(test)]
fn parse_included_modules(settings_text: &str) -> Vec<String> {
    parse_included_modules_with_skipped(settings_text).0
}

/// Lexically normalizes a path (resolves `.` and `..` without touching the
/// filesystem). Returns None if `..` would climb above the path's root.
fn normalize_path_lexical(path: &Path) -> Option<std::path::PathBuf> {
    use std::path::{Component, PathBuf};
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::Normal(s) => out.push(s),
        }
    }
    Some(out)
}

/// Resolves `rel` against `base` and returns the lexical result only if it
/// stays within `root` (so `../keystore.properties` from `root/app` is fine,
/// but `../../evil.properties` or an absolute path is rejected).
fn resolve_within(root: &Path, base: &Path, rel: &str) -> Option<std::path::PathBuf> {
    if rel.is_empty()
        || rel.contains('\\')
        || rel.contains('\0')
        || rel.chars().any(|c| (c as u32) < 0x20)
        || rel.starts_with('/')
        || Path::new(rel).is_absolute()
    {
        return None;
    }
    let root_norm = normalize_path_lexical(root)?;
    let resolved = normalize_path_lexical(&base.join(rel))?;
    if resolved.starts_with(&root_norm) {
        Some(resolved)
    } else {
        None
    }
}

/// Sanitizes a candidate module name for `[modules.<name>]` (alphanumeric,
/// `_`, `-` only).
fn sanitize_module_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-');
    if trimmed.is_empty() {
        "module".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Chooses a unique module name: the last path segment if unused, otherwise a
/// qualified name derived from the full relative path (`feature-login`), with a
/// numeric suffix as a last resort.
fn unique_module_name(base: &str, rel: &str, used: &mut HashSet<String>) -> String {
    let base_clean = sanitize_module_name(base);
    let candidate = if !used.contains(&base_clean) {
        base_clean
    } else {
        let qualified = sanitize_module_name(&rel.replace('/', "-"));
        if !used.contains(&qualified) {
            qualified
        } else {
            let mut n = 2usize;
            loop {
                let c = format!("{qualified}-{n}");
                if !used.contains(&c) {
                    break c;
                }
                n += 1;
            }
        }
    };
    used.insert(candidate.clone());
    candidate
}

fn collect_release_signing_ref(text: &str) -> Option<String> {
    let mut in_bt = false;
    let mut bt_depth = 0i32;
    let mut cur_name: Option<String> = None;
    let mut cur_depth = 0i32;
    let mut release_ref: Option<String> = None;

    for raw in text.lines() {
        let t = strip_line_comment(raw).trim();
        if t.is_empty() {
            continue;
        }
        let opens = t.chars().filter(|&c| c == '{').count() as i32;
        let closes = t.chars().filter(|&c| c == '}').count() as i32;

        if !in_bt {
            if t == "buildTypes {" || t.starts_with("buildTypes {") || t.starts_with("buildTypes{")
            {
                in_bt = true;
                bt_depth = opens - closes;
                if bt_depth <= 0 {
                    in_bt = false;
                }
            }
            continue;
        }

        if cur_name.is_none() && bt_depth == 1 && opens > 0 {
            if let Some(name) = parse_build_type_header(t) {
                if name == "release" {
                    if let Some(sc) = parse_signing_config_ref(t) {
                        release_ref = Some(sc);
                    }
                }
                cur_depth = opens - closes;
                bt_depth += opens - closes;
                if cur_depth > 0 {
                    cur_name = Some(name);
                }
                if bt_depth <= 0 {
                    in_bt = false;
                    cur_name = None;
                }
                continue;
            }
        }

        if let Some(ref name) = cur_name {
            if name == "release" {
                if let Some(sc) = parse_signing_config_ref(t) {
                    release_ref = Some(sc);
                }
            }
            cur_depth += opens - closes;
            if cur_depth <= 0 {
                cur_name = None;
            }
        }

        bt_depth += opens - closes;
        if bt_depth <= 0 {
            in_bt = false;
            cur_name = None;
        }
    }
    release_ref
}

#[derive(Debug, Default, Clone)]
struct ParsedSigningEntry {
    name: String,
    store_file: Option<String>,
    key_alias: Option<String>,
    store_password_env: Option<String>,
    key_password_env: Option<String>,
    had_non_env_store_pass: bool,
    had_non_env_key_pass: bool,
    used_root_project_path: bool,
    referenced_keystore_props: bool,
    missing_props_key: Option<String>,
}

fn load_keystore_properties(
    text: &str,
    mod_dir: &Path,
    project_dir: &Path,
) -> HashMap<String, String> {
    let mut props = HashMap::new();
    let mut candidate_names = Vec::new();

    for line in text.lines() {
        if line.contains(".properties") {
            for q in extract_quoted_strings(line) {
                if q.ends_with(".properties") {
                    candidate_names.push(q);
                }
            }
        }
    }
    candidate_names.push("keystore.properties".to_string());
    candidate_names.push("signing.properties".to_string());

    for name in &candidate_names {
        // Only read property files resolved inside the project root:
        // absolute paths and `..` escapes are rejected (a leading `../` is
        // allowed when it resolves from mod_dir to somewhere inside the project).
        let mut candidates: Vec<std::path::PathBuf> = Vec::new();
        let mut push_cand = |p: Option<std::path::PathBuf>| {
            if let Some(p) = p {
                if !candidates.contains(&p) {
                    candidates.push(p);
                }
            }
        };
        if name.starts_with("../") {
            push_cand(resolve_within(project_dir, mod_dir, name));
            push_cand(resolve_within(project_dir, project_dir, name));
        } else {
            push_cand(resolve_within(project_dir, project_dir, name));
            push_cand(resolve_within(project_dir, mod_dir, name));
            push_cand(resolve_within(project_dir, &project_dir.join("app"), name));
        }
        drop(push_cand);
        for cand in &candidates {
            if cand.is_file() {
                if let Ok(content) = fs::read_to_string(cand) {
                    for line in content.lines() {
                        let t = line.trim();
                        if t.is_empty() || t.starts_with('#') || t.starts_with('!') {
                            continue;
                        }
                        if let Some((k, v)) = t.split_once('=').or_else(|| t.split_once(':')) {
                            props.insert(k.trim().to_string(), v.trim().to_string());
                        }
                    }
                    if !props.is_empty() {
                        return props;
                    }
                }
            }
        }
    }
    props
}

fn extract_key_rhs<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let t = strip_line_comment(line).trim();
    let rest = t.strip_prefix(key)?;
    if !has_key_boundary(rest) {
        return None;
    }
    let rest = rest.trim_start();
    Some(rest.strip_prefix('=').unwrap_or(rest).trim())
}

fn extract_env_var_name(rhs: &str) -> Option<String> {
    for pat in ["System.getenv(", "providers.environmentVariable("] {
        if let Some(idx) = rhs.find(pat) {
            let after = &rhs[idx + pat.len()..];
            if let Some(q) = extract_quoted_strings(after).into_iter().next() {
                if !q.is_empty() && q.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    return Some(q);
                }
            }
        }
    }
    None
}

fn normalize_signing_store_path(mod_rel: &str, raw_path: &str, root_relative: bool) -> String {
    let cleaned = raw_path
        .strip_prefix("$rootDir/")
        .or_else(|| raw_path.strip_prefix("${rootDir}/"))
        .or_else(|| raw_path.strip_prefix("$projectDir/"))
        .or_else(|| raw_path.strip_prefix("${projectDir}/"))
        .unwrap_or(raw_path)
        .replace('\\', "/");
    let has_root_prefix = raw_path.starts_with("$rootDir/") || raw_path.starts_with("${rootDir}/");
    let joined = if Path::new(&cleaned).is_absolute()
        || root_relative
        || has_root_prefix
        || mod_rel == "."
    {
        cleaned
    } else {
        format!("{}/{cleaned}", mod_rel.trim_end_matches('/'))
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in joined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if !parts.is_empty() && *parts.last().unwrap() != ".." {
                    parts.pop();
                } else if !joined.starts_with('/') {
                    parts.push("..");
                }
            }
            other => parts.push(other),
        }
    }
    if joined.starts_with('/') {
        format!("/{}", parts.join("/"))
    } else if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

fn apply_signing_entry_line(
    entry: &mut ParsedSigningEntry,
    line: &str,
    props: &HashMap<String, String>,
) {
    if let Some(rhs) = extract_key_rhs(line, "storeFile") {
        if rhs.contains("rootProject") || rhs.contains("$rootDir") || rhs.contains("${rootDir}") {
            entry.used_root_project_path = true;
        }
        if rhs.contains("keystoreProperties")
            || rhs.contains("keystoreProps")
            || rhs.contains("signingProps")
            || rhs.contains("signingProperties")
            || rhs.contains("properties[")
            || rhs.contains("props[")
        {
            entry.referenced_keystore_props = true;
            let qs = extract_quoted_strings(rhs);
            let prop_key = qs
                .into_iter()
                .next()
                .unwrap_or_else(|| "storeFile".to_string());
            if let Some(val) = props
                .get(&prop_key)
                .or_else(|| props.get("storeFile"))
                .or_else(|| props.get("store_file"))
                .or_else(|| props.get("store"))
            {
                entry.store_file = Some(val.clone());
            } else {
                entry.missing_props_key = Some(prop_key);
            }
        } else if let Some(q) = extract_quoted_strings(rhs).into_iter().next() {
            if !q.is_empty() {
                entry.store_file = Some(q);
            }
        }
    }
    if let Some(rhs) = extract_key_rhs(line, "keyAlias") {
        if rhs.contains("keystoreProperties")
            || rhs.contains("keystoreProps")
            || rhs.contains("signingProps")
            || rhs.contains("signingProperties")
            || rhs.contains("properties[")
            || rhs.contains("props[")
        {
            entry.referenced_keystore_props = true;
            let qs = extract_quoted_strings(rhs);
            let prop_key = qs
                .into_iter()
                .next()
                .unwrap_or_else(|| "keyAlias".to_string());
            if let Some(val) = props
                .get(&prop_key)
                .or_else(|| props.get("keyAlias"))
                .or_else(|| props.get("key_alias"))
                .or_else(|| props.get("alias"))
            {
                entry.key_alias = Some(val.clone());
            } else {
                entry.missing_props_key = Some(prop_key);
            }
        } else if let Some(alias) = extract_assigned_string(line, "keyAlias") {
            if !alias.is_empty() {
                entry.key_alias = Some(alias);
            }
        }
    }
    if let Some(rhs) = extract_key_rhs(line, "storePassword") {
        if let Some(env_name) = extract_env_var_name(rhs) {
            entry.store_password_env = Some(env_name);
        } else if !rhs.is_empty() {
            entry.had_non_env_store_pass = true;
        }
    }
    if let Some(rhs) = extract_key_rhs(line, "keyPassword") {
        if let Some(env_name) = extract_env_var_name(rhs) {
            entry.key_password_env = Some(env_name);
        } else if !rhs.is_empty() {
            entry.had_non_env_key_pass = true;
        }
    }
}

fn parse_release_signing(
    text: &str,
    mod_name: &str,
    mod_rel: &str,
    mod_dir: &Path,
    project_dir: &Path,
    is_library: bool,
    warnings: &mut Vec<String>,
) -> Option<ParsedSigning> {
    let release_ref = collect_release_signing_ref(text);
    let mut entries: Vec<ParsedSigningEntry> = Vec::new();
    let mut saw_signing_configs = false;
    let mut in_sc = false;
    let mut sc_depth = 0i32;
    let mut cur_name: Option<String> = None;
    let mut cur_depth = 0i32;

    let keystore_props = load_keystore_properties(text, mod_dir, project_dir);

    for raw in text.lines() {
        let t = strip_line_comment(raw).trim();
        if t.is_empty() {
            continue;
        }
        let opens = t.chars().filter(|&c| c == '{').count() as i32;
        let closes = t.chars().filter(|&c| c == '}').count() as i32;

        if !in_sc {
            if t == "signingConfigs {"
                || t.starts_with("signingConfigs {")
                || t.starts_with("signingConfigs{")
            {
                saw_signing_configs = true;
                in_sc = true;
                sc_depth = opens - closes;
                if sc_depth <= 0 {
                    in_sc = false;
                }
            }
            continue;
        }

        if cur_name.is_none() && sc_depth == 1 && opens > 0 {
            if let Some(name) = parse_build_type_header(t) {
                let mut entry = entries
                    .iter()
                    .position(|x| x.name == name)
                    .map(|idx| entries.remove(idx))
                    .unwrap_or_else(|| ParsedSigningEntry {
                        name: name.clone(),
                        ..ParsedSigningEntry::default()
                    });
                apply_signing_entry_line(&mut entry, t, &keystore_props);
                cur_depth = opens - closes;
                sc_depth += opens - closes;
                entries.push(entry);
                if cur_depth > 0 {
                    cur_name = Some(name);
                }
                if sc_depth <= 0 {
                    in_sc = false;
                    cur_name = None;
                }
                continue;
            }
        }

        if let Some(ref name) = cur_name {
            if let Some(entry) = entries.iter_mut().find(|x| &x.name == name) {
                apply_signing_entry_line(entry, t, &keystore_props);
            }
            cur_depth += opens - closes;
            if cur_depth <= 0 {
                cur_name = None;
            }
        }

        sc_depth += opens - closes;
        if sc_depth <= 0 {
            in_sc = false;
            cur_name = None;
        }
    }

    if is_library {
        return None;
    }

    if let Some(ref target) = release_ref {
        if target == "debug" {
            warnings.push(format!(
                ":{mod_name}: release buildType signingConfig referenced debug keystore (ignored; configure release [signing])"
            ));
            return None;
        }
    }

    let chosen_name = release_ref.as_deref().unwrap_or("release");
    let chosen = entries.iter().find(|e| e.name == chosen_name).or_else(|| {
        if release_ref.is_none() {
            entries.iter().find(|e| e.name != "debug")
        } else {
            None
        }
    });

    let Some(entry) = chosen else {
        if saw_signing_configs || release_ref.is_some() {
            warnings.push(format!(
                ":{mod_name}: signingConfigs did not define a complete release signing entry (ignored)"
            ));
        }
        return None;
    };

    let (Some(raw_store), Some(alias)) = (&entry.store_file, &entry.key_alias) else {
        if entry.referenced_keystore_props {
            let key_info = entry
                .missing_props_key
                .as_deref()
                .unwrap_or("storeFile / keyAlias");
            warnings.push(format!(
                ":{mod_name}: signingConfigs '{}' references keystoreProperties, but keystore.properties was not found or key '{key_info}' missing",
                entry.name
            ));
        } else {
            warnings.push(format!(
                ":{mod_name}: signingConfigs '{}' missing storeFile or keyAlias (ignored)",
                entry.name
            ));
        }
        return None;
    };

    let store_password_env = entry
        .store_password_env
        .clone()
        .unwrap_or_else(|| "RBUILD_STORE_PASSWORD".to_string());
    let key_password_env = entry
        .key_password_env
        .clone()
        .unwrap_or_else(|| "RBUILD_KEY_PASSWORD".to_string());

    if entry.had_non_env_store_pass || entry.had_non_env_key_pass || entry.referenced_keystore_props
    {
        warnings.push(format!(
            ":{mod_name}: signing passwords in Gradle/keystoreProperties are not copied to rbuild.toml; provide them via {store_password_env} and {key_password_env} environment variables"
        ));
    }

    let root_relative =
        entry.used_root_project_path || (mod_rel != "." && project_dir.join(raw_store).is_file());
    let store_file = normalize_signing_store_path(mod_rel, raw_store, root_relative);

    Some(ParsedSigning {
        store_file,
        key_alias: alias.clone(),
        store_password_env,
        key_password_env,
    })
}

fn is_android_module(text: &str) -> bool {
    if text.contains("android.application")
        || text.contains("android.library")
        || text.contains("com.android.application")
        || text.contains("com.android.library")
    {
        return true;
    }
    text.lines().any(|line| {
        let t = strip_line_comment(line).trim();
        t == "android {" || t.starts_with("android {") || t.starts_with("android{")
    })
}

fn parse_ksp_args(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_ksp = false;
    let mut depth = 0i32;
    for line in text.lines() {
        let t = strip_line_comment(line).trim();
        if !in_ksp {
            if (t == "ksp {" || t.starts_with("ksp {") || t.starts_with("ksp{")) && t.contains('{')
            {
                in_ksp = true;
                depth = t.chars().filter(|&c| c == '{').count() as i32
                    - t.chars().filter(|&c| c == '}').count() as i32;
                if let Some(arg) = parse_ksp_arg_call(t) {
                    if !out.contains(&arg) {
                        out.push(arg);
                    }
                }
                if depth <= 0 {
                    in_ksp = false;
                }
            }
            continue;
        }
        if let Some(arg) = parse_ksp_arg_call(t) {
            if !out.contains(&arg) {
                out.push(arg);
            }
        }
        depth += t.chars().filter(|&c| c == '{').count() as i32;
        depth -= t.chars().filter(|&c| c == '}').count() as i32;
        if depth <= 0 {
            in_ksp = false;
        }
    }
    out
}

fn parse_ksp_arg_call(line: &str) -> Option<String> {
    let idx = line.find("arg(")?;
    let qs = extract_quoted_strings(&line[idx + 4..]);
    if qs.len() >= 2 {
        let val = qs[1]
            .strip_prefix("$projectDir/")
            .or_else(|| qs[1].strip_prefix("${projectDir}/"))
            .unwrap_or(&qs[1]);
        Some(format!("{}={val}", qs[0]))
    } else {
        None
    }
}

fn parse_build_type_header(line: &str) -> Option<String> {
    let t = line.trim();
    if !t.contains('{') {
        return None;
    }
    let head = t.split('{').next()?.trim();
    for fn_prefix in [
        "getByName(",
        "named(",
        "create(",
        "register(",
        "maybeCreate(",
    ] {
        if let Some(rest) = head.strip_prefix(fn_prefix) {
            let name = extract_quoted_strings(rest).into_iter().next()?;
            if !name.is_empty() {
                return Some(name);
            }
        }
    }
    if !head.is_empty()
        && head
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        && !matches!(
            head,
            "if" | "else" | "for" | "while" | "when" | "all" | "configureEach"
        )
    {
        return Some(head.to_string());
    }
    None
}

fn parse_build_config_field_line(line: &str) -> Option<BuildConfigField> {
    if !line_has_token(line, "buildConfigField") {
        return None;
    }
    let qs = extract_quoted_strings(line);
    if qs.len() >= 3 {
        let field_type = to_kotlin_type(&qs[0]);
        let name = qs[1].clone();
        let mut raw_val = qs[2].clone();
        if raw_val.starts_with("\\\"") && raw_val.ends_with("\\\"") && raw_val.len() >= 4 {
            raw_val = format!("\"{}\"", &raw_val[2..raw_val.len() - 2]);
        }
        return Some(BuildConfigField {
            field_type,
            name,
            value: raw_val,
        });
    }
    None
}

fn parse_manifest_placeholder_line(line: &str) -> Option<Vec<(String, String)>> {
    if !line_has_token(line, "manifestPlaceholders") {
        return None;
    }
    let mut out = Vec::new();
    if let Some(bracket_idx) = line.find('[') {
        if let Some(close_idx) = line[bracket_idx..].find(']') {
            let key_str = &line[bracket_idx + 1..bracket_idx + close_idx];
            if let Some(key) = extract_quoted_strings(key_str).into_iter().next() {
                if let Some((_, rhs)) = line.split_once('=') {
                    if let Some(val) = extract_quoted_strings(rhs).into_iter().next() {
                        out.push((key, val));
                        return Some(out);
                    }
                }
            }
        }
    }
    let qs = extract_quoted_strings(line);
    if qs.len() >= 2 {
        out.push((qs[0].clone(), qs[1].clone()));
        return Some(out);
    }
    None
}

fn apply_build_type_line(bt: &mut ParsedBuildType, line: &str) {
    if let Some(suffix) = extract_assigned_string(line, "applicationIdSuffix") {
        bt.application_id_suffix = Some(suffix);
    }
    if let Some(suffix) = extract_assigned_string(line, "versionNameSuffix") {
        bt.version_name_suffix = Some(suffix);
    }
    if let Some(b) = extract_assigned_bool(line, "isMinifyEnabled")
        .or_else(|| extract_assigned_bool(line, "minifyEnabled"))
    {
        bt.shrink = Some(b);
    }
    if line.contains("initWith") {
        if line.contains("release") {
            bt.base = Some("release".to_string());
        } else if line.contains("debug") {
            bt.base = Some("debug".to_string());
        }
    }
    if let Some(sc) = parse_signing_config_ref(line) {
        bt.signing_config = Some(sc);
    }
    if let Some(bcf) = parse_build_config_field_line(line) {
        if let Some(existing) = bt
            .build_config_fields
            .iter_mut()
            .find(|f| f.name == bcf.name)
        {
            *existing = bcf;
        } else {
            bt.build_config_fields.push(bcf);
        }
    }
    if let Some(ph) = parse_manifest_placeholder_line(line) {
        for (k, v) in ph {
            if let Some(existing) = bt.manifest_placeholders.iter_mut().find(|(ek, _)| ek == &k) {
                existing.1 = v;
            } else {
                bt.manifest_placeholders.push((k, v));
            }
        }
    }
}

fn parse_signing_config_ref(line: &str) -> Option<String> {
    if !line_has_token(line, "signingConfig") {
        return None;
    }
    let idx = line.find("signingConfig")?;
    let rhs = line[idx + "signingConfig".len()..].trim();
    let rhs = rhs.strip_prefix('=').unwrap_or(rhs).trim();
    let sc_idx = rhs.find("signingConfigs")?;
    let after = &rhs[sc_idx + "signingConfigs".len()..];
    if let Some(rest) = after.strip_prefix('[') {
        return extract_quoted_strings(rest)
            .into_iter()
            .next()
            .filter(|s| !s.is_empty());
    }
    let after_dot = after.strip_prefix('.')?;
    for fn_prefix in ["getByName(", "named(", "maybeCreate(", "findByName("] {
        if let Some(rest) = after_dot.strip_prefix(fn_prefix) {
            return extract_quoted_strings(rest)
                .into_iter()
                .next()
                .filter(|s| !s.is_empty());
        }
    }
    let ident: String = after_dot
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    if ident.is_empty() {
        None
    } else {
        Some(ident)
    }
}

fn parse_build_types(text: &str) -> Vec<ParsedBuildType> {
    let mut out: Vec<ParsedBuildType> = Vec::new();
    let mut in_bt = false;
    let mut bt_depth = 0i32;
    let mut cur_name: Option<String> = None;
    let mut cur_depth = 0i32;

    for raw in text.lines() {
        let t = strip_line_comment(raw).trim();
        if t.is_empty() {
            continue;
        }
        let opens = t.chars().filter(|&c| c == '{').count() as i32;
        let closes = t.chars().filter(|&c| c == '}').count() as i32;

        if !in_bt {
            if t == "buildTypes {" || t.starts_with("buildTypes {") || t.starts_with("buildTypes{")
            {
                in_bt = true;
                bt_depth = opens - closes;
                if bt_depth <= 0 {
                    in_bt = false;
                }
            }
            continue;
        }

        if cur_name.is_none() && bt_depth == 1 && opens > 0 {
            if let Some(name) = parse_build_type_header(t) {
                let mut bt = out
                    .iter()
                    .position(|x| x.name == name)
                    .map(|idx| out.remove(idx))
                    .unwrap_or_else(|| ParsedBuildType {
                        name: name.clone(),
                        ..ParsedBuildType::default()
                    });
                apply_build_type_line(&mut bt, t);
                cur_depth = opens - closes;
                bt_depth += opens - closes;
                if cur_depth <= 0 {
                    out.push(bt);
                } else {
                    out.push(bt);
                    cur_name = Some(name);
                }
                if bt_depth <= 0 {
                    in_bt = false;
                    cur_name = None;
                }
                continue;
            }
        }

        if let Some(ref name) = cur_name {
            if let Some(bt) = out.iter_mut().find(|x| &x.name == name) {
                apply_build_type_line(bt, t);
            }
            cur_depth += opens - closes;
            if cur_depth <= 0 {
                cur_name = None;
            }
        }

        bt_depth += opens - closes;
        if bt_depth <= 0 {
            in_bt = false;
            cur_name = None;
        }
    }

    out.retain(|bt| !bt.is_empty_builtin());
    out
}

fn apply_flavor_line(fl: &mut ParsedFlavor, line: &str) {
    if let Some(suffix) = extract_assigned_string(line, "applicationIdSuffix") {
        fl.application_id_suffix = Some(suffix);
    }
    if let Some(suffix) = extract_assigned_string(line, "versionNameSuffix") {
        fl.version_name_suffix = Some(suffix);
    }
    if let Some(sdk) = extract_assigned_u32(line, "targetSdk")
        .or_else(|| extract_assigned_u32(line, "targetSdkVersion"))
    {
        fl.target_sdk = Some(sdk);
    }
    if let Some(sdk) =
        extract_assigned_u32(line, "minSdk").or_else(|| extract_assigned_u32(line, "minSdkVersion"))
    {
        fl.min_sdk = Some(sdk);
    }
    if let Some(dim) = extract_assigned_string(line, "dimension") {
        fl.dimension = Some(dim);
    }
    if let Some(bcf) = parse_build_config_field_line(line) {
        if let Some(existing) = fl
            .build_config_fields
            .iter_mut()
            .find(|f| f.name == bcf.name)
        {
            *existing = bcf;
        } else {
            fl.build_config_fields.push(bcf);
        }
    }
    if let Some(ph) = parse_manifest_placeholder_line(line) {
        for (k, v) in ph {
            if let Some(existing) = fl.manifest_placeholders.iter_mut().find(|(ek, _)| ek == &k) {
                existing.1 = v;
            } else {
                fl.manifest_placeholders.push((k, v));
            }
        }
    }
}

fn parse_product_flavors(text: &str) -> Vec<ParsedFlavor> {
    let mut out: Vec<ParsedFlavor> = Vec::new();
    let mut in_flavors = false;
    let mut fl_depth = 0i32;
    let mut cur_name: Option<String> = None;
    let mut cur_depth = 0i32;

    for raw in text.lines() {
        let t = strip_line_comment(raw).trim();
        if t.is_empty() {
            continue;
        }
        let opens = t.chars().filter(|&c| c == '{').count() as i32;
        let closes = t.chars().filter(|&c| c == '}').count() as i32;

        if !in_flavors {
            if t == "productFlavors {"
                || t.starts_with("productFlavors {")
                || t.starts_with("productFlavors{")
            {
                in_flavors = true;
                fl_depth = opens - closes;
                if fl_depth <= 0 {
                    in_flavors = false;
                }
            }
            continue;
        }

        if cur_name.is_none() && fl_depth == 1 && opens > 0 {
            if let Some(name) = parse_build_type_header(t) {
                let mut fl = out
                    .iter()
                    .position(|x| x.name == name)
                    .map(|idx| out.remove(idx))
                    .unwrap_or_else(|| ParsedFlavor {
                        name: name.clone(),
                        ..ParsedFlavor::default()
                    });
                apply_flavor_line(&mut fl, t);
                cur_depth = opens - closes;
                fl_depth += opens - closes;
                if cur_depth <= 0 {
                    out.push(fl);
                } else {
                    out.push(fl);
                    cur_name = Some(name);
                }
                if fl_depth <= 0 {
                    in_flavors = false;
                    cur_name = None;
                }
                continue;
            }
        }

        if let Some(ref name) = cur_name {
            if let Some(fl) = out.iter_mut().find(|x| &x.name == name) {
                apply_flavor_line(fl, t);
            }
            cur_depth += opens - closes;
            if cur_depth <= 0 {
                cur_name = None;
            }
        }

        fl_depth += opens - closes;
        if fl_depth <= 0 {
            in_flavors = false;
            cur_name = None;
        }
    }

    out
}

fn collect_workspace_flavors(modules: &[ParsedGradleModule]) -> Vec<ParsedFlavor> {
    let mut merged: Vec<ParsedFlavor> = Vec::new();
    for pass_apps in [true, false] {
        for m in modules {
            if m.is_library == pass_apps {
                continue;
            }
            for fl in &m.flavors {
                if let Some(existing) = merged.iter_mut().find(|x| x.name == fl.name) {
                    if existing.application_id_suffix.is_none() {
                        existing.application_id_suffix = fl.application_id_suffix.clone();
                    }
                    if existing.version_name_suffix.is_none() {
                        existing.version_name_suffix = fl.version_name_suffix.clone();
                    }
                    if existing.target_sdk.is_none() {
                        existing.target_sdk = fl.target_sdk;
                    }
                    if existing.min_sdk.is_none() {
                        existing.min_sdk = fl.min_sdk;
                    }
                    for f in &fl.build_config_fields {
                        if !existing
                            .build_config_fields
                            .iter()
                            .any(|ef| ef.name == f.name)
                        {
                            existing.build_config_fields.push(f.clone());
                        }
                    }
                    for (k, v) in &fl.manifest_placeholders {
                        if !existing.manifest_placeholders.iter().any(|(ek, _)| ek == k) {
                            existing.manifest_placeholders.push((k.clone(), v.clone()));
                        }
                    }
                } else {
                    merged.push(fl.clone());
                }
            }
        }
    }
    merged
}

fn render_flavors_toml(out: &mut String, flavors: &[ParsedFlavor]) {
    for fl in flavors {
        out.push_str(&format!("\n[flavors.{}]\n", fl.name));
        if let Some(ref s) = fl.application_id_suffix {
            out.push_str(&format!("application_id_suffix = \"{s}\"\n"));
        }
        if let Some(ref s) = fl.version_name_suffix {
            out.push_str(&format!("version_name_suffix = \"{s}\"\n"));
        }
        if let Some(sdk) = fl.target_sdk {
            out.push_str(&format!("target_sdk = {sdk}\n"));
        }
        if let Some(sdk) = fl.min_sdk {
            out.push_str(&format!("min_sdk = {sdk}\n"));
        }
        if !fl.manifest_placeholders.is_empty() {
            let items: Vec<String> = fl
                .manifest_placeholders
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            out.push_str(&format!(
                "manifest_placeholders = [{}]\n",
                join_quoted(&items)
            ));
        }
        if !fl.build_config_fields.is_empty() {
            let items: Vec<String> = fl
                .build_config_fields
                .iter()
                .map(|f| format!("{} {} = {}", f.field_type, f.name, f.value))
                .collect();
            out.push_str(&format!(
                "build_config_fields = [{}]\n",
                join_quoted(&items)
            ));
        }
    }
}

fn collect_workspace_build_types(modules: &[ParsedGradleModule]) -> Vec<ParsedBuildType> {
    let mut merged: Vec<ParsedBuildType> = Vec::new();
    // Prefer app modules first so library buildTypes never shadow app suffixes.
    for pass_apps in [true, false] {
        for m in modules {
            if m.is_library == pass_apps {
                continue;
            }
            for bt in &m.build_types {
                if let Some(existing) = merged.iter_mut().find(|x| x.name == bt.name) {
                    if existing.base.is_none() {
                        existing.base = bt.base.clone();
                    }
                    if existing.application_id_suffix.is_none() {
                        existing.application_id_suffix = bt.application_id_suffix.clone();
                    }
                    if existing.version_name_suffix.is_none() {
                        existing.version_name_suffix = bt.version_name_suffix.clone();
                    }
                    if existing.shrink.is_none() {
                        existing.shrink = bt.shrink;
                    }
                    for f in &bt.build_config_fields {
                        if !existing
                            .build_config_fields
                            .iter()
                            .any(|ef| ef.name == f.name)
                        {
                            existing.build_config_fields.push(f.clone());
                        }
                    }
                    for (k, v) in &bt.manifest_placeholders {
                        if !existing.manifest_placeholders.iter().any(|(ek, _)| ek == k) {
                            existing.manifest_placeholders.push((k.clone(), v.clone()));
                        }
                    }
                } else {
                    merged.push(bt.clone());
                }
            }
        }
    }
    merged
}

fn render_build_types_toml(out: &mut String, build_types: &[ParsedBuildType]) {
    for bt in build_types {
        if bt.is_empty_builtin() {
            continue;
        }
        out.push_str(&format!("\n[build_types.{}]\n", bt.name));
        if bt.name != "debug" && bt.name != "release" {
            let base = bt.base.as_deref().unwrap_or(if bt.shrink == Some(true) {
                "release"
            } else {
                "debug"
            });
            out.push_str(&format!("base = \"{base}\"\n"));
        }
        if let Some(ref s) = bt.application_id_suffix {
            out.push_str(&format!("application_id_suffix = \"{s}\"\n"));
        }
        if let Some(ref s) = bt.version_name_suffix {
            out.push_str(&format!("version_name_suffix = \"{s}\"\n"));
        }
        if let Some(shrink) = bt.shrink {
            out.push_str(&format!("shrink = {shrink}\n"));
        }
        if !bt.manifest_placeholders.is_empty() {
            let items: Vec<String> = bt
                .manifest_placeholders
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            out.push_str(&format!(
                "manifest_placeholders = [{}]\n",
                join_quoted(&items)
            ));
        }
        if !bt.build_config_fields.is_empty() {
            let items: Vec<String> = bt
                .build_config_fields
                .iter()
                .map(|f| format!("{} {} = {}", f.field_type, f.name, f.value))
                .collect();
            out.push_str(&format!(
                "build_config_fields = [{}]\n",
                join_quoted(&items)
            ));
        }
    }
}

fn parse_version_catalog(toml: &str) -> Catalog {
    let mut cat = Catalog::default();
    let mut section = String::new();
    for line in toml.lines() {
        let t = line.split('#').next().unwrap_or("").trim();
        if t.is_empty() {
            continue;
        }
        if t.starts_with('[') && t.ends_with(']') {
            section = t[1..t.len() - 1].trim().to_string();
            continue;
        }
        let Some((k, v)) = t.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if section == "versions" {
            if let Some(s) = unquote(val) {
                cat.versions.insert(key.replace('-', "."), s.to_string());
                cat.versions.insert(key.to_string(), s.to_string());
            }
        } else if section == "libraries" {
            if let Some(coord) = unquote(val) {
                if coord.matches(':').count() == 1 {
                    cat.versionless
                        .insert(key.replace('-', "."), coord.to_string());
                } else {
                    cat.libraries
                        .insert(key.replace('-', "."), coord.to_string());
                }
            } else if val.starts_with('{') && val.ends_with('}') {
                let inner = &val[1..val.len() - 1];
                let mut module = None;
                let mut group = None;
                let mut name = None;
                let mut version = None;
                let mut version_ref = None;
                for part in inner.split(',') {
                    if let Some((pk, pv)) = part.split_once('=') {
                        let pk = pk.trim();
                        let pv = unquote(pv.trim()).unwrap_or("");
                        match pk {
                            "module" => module = Some(pv.to_string()),
                            "group" => group = Some(pv.to_string()),
                            "name" => name = Some(pv.to_string()),
                            "version" => version = Some(pv.to_string()),
                            "version.ref" => version_ref = Some(pv.to_string()),
                            _ => {}
                        }
                    }
                }
                let ga = module.or_else(|| Some(format!("{}:{}", group?, name?)));
                if let Some(ga) = ga {
                    let ver = version.or_else(|| {
                        let vr = version_ref?;
                        cat.versions
                            .get(&vr)
                            .or_else(|| cat.versions.get(&vr.replace('-', ".")))
                            .cloned()
                    });
                    if let Some(ver) = ver {
                        cat.libraries
                            .insert(key.replace('-', "."), format!("{ga}:{ver}"));
                    } else {
                        cat.versionless.insert(key.replace('-', "."), ga);
                    }
                }
            }
        }
    }
    cat
}

fn parse_gradle_module(
    name: &str,
    dir: &str,
    mod_dir: &Path,
    text: &str,
    catalog: &Catalog,
    cache_root: &Path,
    warnings: &mut Vec<String>,
) -> ParsedGradleModule {
    let is_library = text.contains("android.library")
        || text.contains("com.android.library")
        || text.contains("library)");

    let namespace = extract_assigned_string(text, "namespace");
    let app_id = extract_assigned_string(text, "applicationId");
    let package = app_id
        .or_else(|| namespace.clone())
        .unwrap_or_else(|| format!("com.example.{name}"));

    let min_sdk = extract_assigned_u32(text, "minSdk")
        .or_else(|| extract_assigned_u32(text, "minSdkVersion"))
        .unwrap_or_else(|| crate::versions::ecosystem_versions().default_min_sdk);
    let target_sdk = extract_assigned_u32(text, "targetSdk")
        .or_else(|| extract_assigned_u32(text, "targetSdkVersion"))
        .unwrap_or_else(|| crate::versions::ecosystem_versions().default_target_sdk);
    let compile_sdk = parse_compile_sdk_gradle(text);
    if compile_sdk.is_none()
        && text.lines().map(|l| strip_line_comment(l).trim()).any(|t| {
            t.starts_with("compileSdk ")
                || t.starts_with("compileSdk=")
                || t.starts_with("compileSdk =")
                || t.starts_with("compileSdkVersion")
                || t.starts_with("compileSdkPreview")
        })
    {
        warnings.push(format!(
            ":{name}: could not parse numeric compileSdk (using highest installed platform unless set in rbuild.toml)"
        ));
    }
    let build_tools = extract_assigned_string(text, "buildToolsVersion");
    let jvm_target = parse_jvm_target(text);
    let version_code = extract_assigned_u32(text, "versionCode").unwrap_or(1);
    let version_name =
        extract_assigned_string(text, "versionName").unwrap_or_else(|| "1.0".to_string());

    let compose = text.contains("compose = true")
        || text.contains("compose true")
        || text.contains("kotlin.compose");
    let serialization = text.contains("kotlin.serialization")
        || text.contains("plugin.serialization")
        || text.contains("kotlinx-serialization");
    let parcelize = text.contains("kotlin-parcelize")
        || text.contains("plugin.parcelize")
        || text.contains("kotlin.parcelize");
    let view_binding = parse_view_binding_gradle(text);
    let google_services =
        text.contains("com.google.gms.google-services") || text.contains("google.services");
    let mut compiler_plugins = Vec::new();
    if text.contains("kotlin-allopen")
        || text.contains("plugin.allopen")
        || text.contains("kotlin.allopen")
    {
        compiler_plugins.push("allopen".to_string());
    }
    if text.contains("kotlin-noarg")
        || text.contains("plugin.noarg")
        || text.contains("kotlin.noarg")
    {
        compiler_plugins.push("noarg".to_string());
    }

    let manifest_text =
        fs::read_to_string(mod_dir.join("src/main/AndroidManifest.xml")).unwrap_or_default();
    let is_wear = manifest_text.contains("android.hardware.type.watch");

    let kotlin_dir = if mod_dir.join("src/main/kotlin").is_dir() {
        "src/main/kotlin".to_string()
    } else if mod_dir.join("src/main/java").is_dir() {
        "src/main/java".to_string()
    } else {
        "src/main/kotlin".to_string()
    };

    let project_dir = if dir == "." {
        mod_dir
    } else {
        mod_dir.parent().unwrap_or(mod_dir)
    };

    // First pass: resolve any platform(...) / enforcedPlatform(...) BOM coordinates,
    // including when assigned to a `val` / `def` or passed directly to implementation/api.
    let mut bom_versions: HashMap<(String, String), String> = HashMap::new();
    let mut bom_vars: HashSet<String> = HashSet::new();

    for line in text.lines() {
        let t = strip_line_comment(line).trim();
        if t.is_empty() {
            continue;
        }
        if t.contains("platform(") || t.contains("enforcedPlatform(") {
            if let Some((lhs, _)) = t.split_once('=') {
                let lhs = lhs.trim();
                let var_name = lhs
                    .strip_prefix("val ")
                    .or_else(|| lhs.strip_prefix("var "))
                    .or_else(|| lhs.strip_prefix("def "))
                    .unwrap_or(lhs)
                    .trim();
                if !var_name.is_empty()
                    && var_name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    bom_vars.insert(var_name.to_string());
                }
            }
            let bom_coord = if let Some(libs_idx) = t.find("libs.") {
                let alias = extract_libs_alias(&t[libs_idx + 5..]);
                catalog.libraries.get(&alias.replace('-', ".")).cloned()
            } else {
                extract_quoted_strings(t)
                    .into_iter()
                    .find(|q| q.matches(':').count() == 2)
            };
            if let Some(coord) = bom_coord {
                match resolve_bom_versions(&coord, cache_root) {
                    Ok(map) => {
                        warnings.push(format!(
                            ":{name}: resolved BOM {coord} ({} managed artifacts)",
                            map.len()
                        ));
                        for (k, v) in map {
                            bom_versions.entry(k).or_insert(v);
                        }
                    }
                    Err(e) => warnings.push(format!(":{name}: could not resolve BOM {coord}: {e}")),
                }
            }
        }
    }

    let mut project_deps = Vec::new();
    let mut external_deps = Vec::new();
    let mut debug_external_deps = Vec::new();
    let mut release_external_deps = Vec::new();
    let mut ksp_deps = Vec::new();

    let mut in_dependencies = false;
    let mut dep_depth = 0i32;

    for line in text.lines() {
        let t = strip_line_comment(line).trim();
        if t.is_empty() {
            continue;
        }

        let opens = t.chars().filter(|&c| c == '{').count() as i32;
        let closes = t.chars().filter(|&c| c == '}').count() as i32;

        if !in_dependencies {
            if t == "dependencies {"
                || t.starts_with("dependencies {")
                || t.starts_with("dependencies{")
            {
                in_dependencies = true;
                dep_depth = opens - closes;
                if dep_depth <= 0 {
                    in_dependencies = false;
                } else {
                    continue;
                }
            } else {
                continue;
            }
        } else {
            dep_depth += opens - closes;
            if dep_depth <= 0 {
                in_dependencies = false;
                if t == "}" {
                    continue;
                }
            }
        }

        if t == "}" || t == "{" {
            continue;
        }

        let normalized = normalize_quoted_config_line(t);
        let t = normalized.as_deref().unwrap_or(t);

        let is_ksp = (t.starts_with("ksp(") || t.starts_with("ksp ")) && !t.contains('{');
        let is_dep_line = is_ksp
            || t.starts_with("implementation(")
            || t.starts_with("implementation ")
            || t.starts_with("api(")
            || t.starts_with("api ")
            || t.starts_with("compileOnly(")
            || t.starts_with("compileOnly ")
            || t.starts_with("runtimeOnly(")
            || t.starts_with("runtimeOnly ")
            || t.starts_with("debugImplementation(")
            || t.starts_with("debugImplementation ")
            || t.starts_with("releaseImplementation(")
            || t.starts_with("releaseImplementation ")
            || t.starts_with("releaseApi(")
            || t.starts_with("releaseApi ")
            || (in_dependencies
                && (t.contains("implementation")
                    || t.contains("api")
                    || t.contains("compileOnly")
                    || t.contains("runtimeOnly")
                    || t.contains("ksp")));

        if !is_dep_line {
            continue;
        }

        if t.contains("platform(") || t.contains("enforcedPlatform(") {
            continue;
        }

        let mut references_bom_var = false;
        for bv in &bom_vars {
            if line_has_token(t, bv) {
                references_bom_var = true;
                break;
            }
        }
        if references_bom_var {
            continue;
        }

        if is_ksp {
            let mut handled_ksp = false;
            if let Some(libs_idx) = t.find("libs.") {
                let alias = extract_libs_alias(&t[libs_idx + 5..]);
                let normalized = alias.replace('-', ".");
                if let Some(coord) = catalog.libraries.get(&normalized) {
                    if !ksp_deps.contains(coord) {
                        ksp_deps.push(coord.clone());
                    }
                    handled_ksp = true;
                } else {
                    warnings.push(format!(":{name}: unresolved KSP alias 'libs.{alias}'"));
                    handled_ksp = true;
                }
            } else if let Some(q) = extract_quoted_strings(t).into_iter().next() {
                if q.matches(':').count() >= 2 {
                    if !ksp_deps.contains(&q) {
                        ksp_deps.push(q);
                    }
                    handled_ksp = true;
                }
            }
            if !handled_ksp {
                warnings.push(format!(":{name}: unhandled KSP dependency line '{t}'"));
            }
            continue;
        }

        if let Some(idx) = t.find("project(") {
            let sub = &t[idx..];
            if let Some(q) = extract_quoted_strings(sub).into_iter().next() {
                let dep_name = q
                    .trim_start_matches(':')
                    .rsplit(':')
                    .next()
                    .unwrap_or(&q)
                    .to_string();
                if !dep_name.is_empty() && !project_deps.contains(&dep_name) {
                    project_deps.push(dep_name);
                }
            } else {
                warnings.push(format!(":{name}: could not parse project dependency '{t}'"));
            }
            continue;
        }

        let is_debug_dep = t.starts_with("debugImplementation(")
            || t.starts_with("debugImplementation ")
            || t.starts_with("debugApi(")
            || t.starts_with("debugApi ");
        let is_release_dep = t.starts_with("releaseImplementation(")
            || t.starts_with("releaseImplementation ")
            || t.starts_with("releaseApi(")
            || t.starts_with("releaseApi ");
        let mut push_dep = |coord: String| {
            if is_debug_dep {
                if !external_deps.contains(&coord) && !debug_external_deps.contains(&coord) {
                    debug_external_deps.push(coord);
                }
            } else if is_release_dep {
                if !external_deps.contains(&coord) && !release_external_deps.contains(&coord) {
                    release_external_deps.push(coord);
                }
            } else {
                debug_external_deps.retain(|d| d != &coord);
                release_external_deps.retain(|d| d != &coord);
                if !external_deps.contains(&coord) {
                    external_deps.push(coord);
                }
            }
        };

        let mut handled_dep = false;
        if let Some(libs_idx) = t.find("libs.") {
            let alias = extract_libs_alias(&t[libs_idx + 5..]);
            let normalized = alias.replace('-', ".");
            if let Some(coord) = catalog.libraries.get(&normalized) {
                if coord.matches(':').count() == 1 {
                    if let Some((g, a)) = coord.split_once(':') {
                        if let Some(ver) = bom_versions.get(&(g.to_string(), a.to_string())) {
                            push_dep(format!("{coord}:{ver}"));
                            handled_dep = true;
                        } else {
                            warnings.push(format!(
                                ":{name}: versionless dependency '{coord}' (libs.{alias}) had no version in resolved BOMs"
                            ));
                            handled_dep = true;
                        }
                    }
                } else {
                    push_dep(coord.clone());
                    handled_dep = true;
                }
            } else if let Some(ga) = catalog.versionless.get(&normalized) {
                if let Some((g, a)) = ga.split_once(':') {
                    if let Some(ver) = bom_versions.get(&(g.to_string(), a.to_string())) {
                        push_dep(format!("{ga}:{ver}"));
                        handled_dep = true;
                    } else {
                        warnings.push(format!(
                            ":{name}: versionless dependency '{ga}' (libs.{alias}) had no version in resolved BOMs"
                        ));
                        handled_dep = true;
                    }
                }
            } else {
                warnings.push(format!(":{name}: unresolved catalog alias 'libs.{alias}'"));
                handled_dep = true;
            }
        } else if let Some(q) = extract_quoted_strings(t).into_iter().next() {
            if q.matches(':').count() >= 2 {
                push_dep(q);
                handled_dep = true;
            } else if q.matches(':').count() == 1 {
                if let Some((g, a)) = q.split_once(':') {
                    if let Some(ver) = bom_versions.get(&(g.to_string(), a.to_string())) {
                        push_dep(format!("{q}:{ver}"));
                        handled_dep = true;
                    } else {
                        warnings.push(format!(
                            ":{name}: versionless dependency '{q}' had no version in resolved BOMs"
                        ));
                        handled_dep = true;
                    }
                }
            }
        }

        if !handled_dep
            && !t.starts_with("testImplementation")
            && !t.starts_with("androidTestImplementation")
        {
            warnings.push(format!(
                ":{name}: unhandled dependency line '{t}' (not imported)"
            ));
        }
    }

    let ksp_args = parse_ksp_args(text);
    let build_types = parse_build_types(text);
    let flavors = parse_product_flavors(text);
    let signing =
        parse_release_signing(text, name, dir, mod_dir, project_dir, is_library, warnings);
    let exclude = parse_excludes(text, name, warnings);
    let proguard_files = parse_proguard_files(text);
    let packaging_excludes = parse_packaging_excludes(text);
    let c_stl = parse_android_stl(text);
    collect_unsupported_warnings(text, name, warnings);
    let db_layouts =
        crate::view_binding::detect_data_binding_layouts(&mod_dir.join("src/main/res"));
    if !db_layouts.is_empty() {
        warnings.push(format!(
            ":{name}: detected {} Data Binding <layout> XML file(s) (unsupported — convert to View Binding or Compose)",
            db_layouts.len()
        ));
    }

    let mut bytecode_transforms = Vec::new();
    let uses_hilt = text.contains("dagger.hilt.android")
        || text.contains("hilt.android")
        || external_deps
            .iter()
            .chain(debug_external_deps.iter())
            .chain(release_external_deps.iter())
            .chain(ksp_deps.iter())
            .any(|d| {
                let dl = d.to_ascii_lowercase();
                dl.contains("hilt-android")
                    || dl.contains("hilt-compiler")
                    || dl.contains("com.google.dagger:hilt")
            });
    if uses_hilt {
        bytecode_transforms.push("hilt".to_string());
        if is_library {
            warnings.push(format!(
                ":{name}: Hilt detected — enabled bytecode_transforms = [\"hilt\"]; if KSP hilt-compiler is used with multi-module @AggregatedDeps or if a generated Hilt_* base is missing, use explicit @AndroidEntryPoint(Hilt_YourClass::class) or add hilt-compiler to ksp_deps"
            ));
        } else {
            warnings.push(format!(
                ":{name}: Hilt detected — enabled bytecode_transforms = [\"hilt\"] (replaces Hilt Gradle ASM plugin; ensure com.google.dagger:hilt-compiler is in ksp_deps instead of kapt)"
            ));
        }
    }

    ParsedGradleModule {
        name: name.to_string(),
        dir: dir.to_string(),
        is_library,
        is_wear,
        package,
        namespace,
        min_sdk,
        target_sdk,
        compile_sdk,
        build_tools,
        jvm_target,
        version_code,
        version_name,
        compose,
        serialization,
        parcelize,
        view_binding,
        google_services,
        compiler_plugins,
        bytecode_transforms,
        project_deps,
        external_deps,
        debug_external_deps,
        release_external_deps,
        exclude,
        proguard_files,
        packaging_excludes,
        ksp_deps,
        ksp_args,
        kotlin_dir,
        c_stl,
        build_types,
        flavors,
        signing,
    }
}

fn extract_named_arg(line: &str, key: &str) -> Option<String> {
    let mut search = line;
    while let Some(pos) = search.find(key) {
        let before_ok = pos == 0
            || !search.as_bytes()[pos - 1].is_ascii_alphanumeric()
                && search.as_bytes()[pos - 1] != b'_';
        let after = &search[pos + key.len()..];
        let trimmed = after.trim_start();
        if before_ok && (trimmed.starts_with('=') || trimmed.starts_with(':')) {
            let rhs = trimmed[1..].trim_start();
            if let Some(q) = extract_quoted_strings(rhs).into_iter().next() {
                return Some(q);
            }
        }
        search = &search[pos + key.len()..];
    }
    None
}

fn parse_exclude_line(line: &str) -> Option<String> {
    let has_exclude = line.starts_with("exclude(")
        || line.starts_with("exclude ")
        || line.contains(".exclude(")
        || line.contains(".exclude ")
        || line.contains("*.exclude ")
        || line.contains("*.exclude(");
    if !has_exclude {
        return None;
    }
    let idx = line.find("exclude")?;
    let args = &line[idx + "exclude".len()..];
    let group = extract_named_arg(args, "group");
    let module = extract_named_arg(args, "module");
    match (group, module) {
        (Some(g), Some(m)) if !g.is_empty() && !m.is_empty() => Some(format!("{g}:{m}")),
        (Some(g), None) if !g.is_empty() => Some(format!("{g}:*")),
        (None, Some(m)) if !m.is_empty() => Some(format!("*:{m}")),
        _ => None,
    }
}

fn parse_excludes(text: &str, mod_name: &str, warnings: &mut Vec<String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_deps = false;
    let mut deps_depth = 0i32;
    let mut warned_per_dep = false;

    for raw in text.lines() {
        let t = strip_line_comment(raw).trim();
        if t.is_empty() {
            continue;
        }
        let opens = t.chars().filter(|&c| c == '{').count() as i32;
        let closes = t.chars().filter(|&c| c == '}').count() as i32;

        if !in_deps
            && (t == "dependencies {"
                || t.starts_with("dependencies {")
                || t.starts_with("dependencies{"))
        {
            in_deps = true;
            deps_depth = opens - closes;
            if deps_depth <= 0 {
                in_deps = false;
            }
            continue;
        }

        if let Some(rule) = parse_exclude_line(t) {
            if !out.contains(&rule) {
                out.push(rule);
            }
            if in_deps && !warned_per_dep {
                warnings.push(format!(
                    ":{mod_name}: per-dependency exclude imported as module-wide exclude"
                ));
                warned_per_dep = true;
            }
        }

        if in_deps {
            deps_depth += opens - closes;
            if deps_depth <= 0 {
                in_deps = false;
            }
        }
    }
    out
}

fn line_has_token(line: &str, token: &str) -> bool {
    let mut rest = line;
    while let Some(idx) = rest.find(token) {
        let before_ok = idx == 0
            || (!rest.as_bytes()[idx - 1].is_ascii_alphanumeric()
                && rest.as_bytes()[idx - 1] != b'_');
        let after = &rest[idx + token.len()..];
        let after_ok = after
            .as_bytes()
            .first()
            .map(|b| !b.is_ascii_alphanumeric() && *b != b'_')
            .unwrap_or(true);
        if before_ok && after_ok {
            return true;
        }
        rest = &rest[idx + token.len()..];
    }
    false
}

fn collect_unsupported_warnings(text: &str, mod_name: &str, warnings: &mut Vec<String>) {
    const UNSUPPORTED_TOKENS: &[&str] = &[
        "lint",
        "lintOptions",
        "testOptions",
        "splits",
        "bundle",
        "externalNativeBuild",
        "cmake",
        "ndkBuild",
        "ndk",
        "ndkVersion",
        "abiFilters",
        "sourceSets",
        "buildscript",
        "allprojects",
        "subprojects",
        "publishing",
        "compileOptions",
        "kotlinOptions",
        "compilerOptions",
        "sourceCompatibility",
        "targetCompatibility",
        "freeCompilerArgs",
        "isDebuggable",
        "debuggable",
        "isJniDebuggable",
        "jniDebuggable",
        "isPseudoLocalesEnabled",
        "pseudoLocalesEnabled",
        "consumerProguardFiles",
        "resValue",
        "resConfigs",
        "resourceConfigurations",
        "matchingFallbacks",
        "testInstrumentationRunner",
        "multiDexEnabled",
        "isCoreLibraryDesugaringEnabled",
        "coreLibraryDesugaringEnabled",
        "vectorDrawables",
        "compileSdkExtension",
        "dataBinding",
        "aidl",
        "renderScript",
        "shaders",
        "resolutionStrategy",
        "testImplementation",
        "androidTestImplementation",
        "annotationProcessor",
        "kapt",
        "coreLibraryDesugaring",
        "useLibrary",
    ];
    let mut seen = Vec::new();
    for raw in text.lines() {
        let t = strip_line_comment(raw).trim();
        if t.is_empty() {
            continue;
        }
        let check_line = t;
        for &tok in UNSUPPORTED_TOKENS {
            if seen.contains(&tok) {
                continue;
            }
            if line_has_token(check_line, tok) {
                if tok == "dataBinding" && extract_assigned_bool(check_line, tok) == Some(false) {
                    continue;
                }
                seen.push(tok);
                warnings.push(format!(
                    ":{mod_name}: unsupported setting '{tok}' (ignored)"
                ));
            }
        }
        if !seen.contains(&"buildConfig=false")
            && extract_assigned_bool(check_line, "buildConfig") == Some(false)
        {
            seen.push("buildConfig=false");
            warnings.push(format!(
                ":{mod_name}: unsupported setting 'buildConfig = false' (ignored)"
            ));
        }
        if !seen.contains(&"apply from")
            && (check_line.starts_with("apply(from") || check_line.starts_with("apply from"))
        {
            seen.push("apply from");
            warnings.push(format!(
                ":{mod_name}: unsupported setting 'apply from' (ignored)"
            ));
        }
        if !seen.contains(&"tasks")
            && (check_line.starts_with("tasks.register")
                || check_line.starts_with("tasks.named")
                || check_line.starts_with("tasks.withType"))
        {
            seen.push("tasks");
            warnings.push(format!(
                ":{mod_name}: unsupported setting 'tasks' (ignored)"
            ));
        }
    }
    collect_apk_setting_warnings(text, mod_name, warnings);
}

fn parse_view_binding_gradle(text: &str) -> bool {
    let mut in_vb_block = false;
    let mut vb_depth = 0i32;
    for raw in text.lines() {
        let t = strip_line_comment(raw).trim();
        if t.is_empty() {
            continue;
        }
        let opens = t.chars().filter(|&c| c == '{').count() as i32;
        let closes = t.chars().filter(|&c| c == '}').count() as i32;
        if line_has_token(t, "viewBinding") {
            if let Some(val) = extract_assigned_bool(t, "viewBinding") {
                return val;
            }
            if opens > closes {
                in_vb_block = true;
                vb_depth = opens - closes;
                continue;
            }
        }
        if in_vb_block {
            if let Some(val) = extract_assigned_bool(t, "enable")
                .or_else(|| extract_assigned_bool(t, "enabled"))
                .or_else(|| extract_assigned_bool(t, "isEnabled"))
            {
                return val;
            }
            vb_depth += opens - closes;
            if vb_depth <= 0 {
                in_vb_block = false;
            }
        }
    }
    false
}

fn parse_jvm_target(text: &str) -> Option<String> {
    for raw in text.lines() {
        let t = strip_line_comment(raw).trim();
        if !line_has_token(t, "jvmTarget") {
            continue;
        }
        if let Some(q) = extract_quoted_strings(t).into_iter().next() {
            let norm = q.trim().trim_start_matches("1.");
            if !norm.is_empty() && norm.chars().all(|c| c.is_ascii_digit()) {
                return Some(if q.trim().starts_with("1.") {
                    q.trim().to_string()
                } else {
                    norm.to_string()
                });
            }
        }
        if let Some(idx) = t.find("JVM_") {
            let ver: String = t[idx + 4..]
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '_')
                .collect();
            let ver = ver.replace('_', ".");
            if !ver.is_empty() {
                return Some(ver);
            }
        }
    }
    None
}

fn collect_apk_setting_warnings(text: &str, mod_name: &str, warnings: &mut Vec<String>) {
    // 1. isShrinkResources / shrinkResources
    let mut shrink_res_seen = false;
    for raw in text.lines() {
        let t = strip_line_comment(raw).trim();
        if shrink_res_seen {
            break;
        }
        if line_has_token(t, "isShrinkResources") || line_has_token(t, "shrinkResources") {
            let val = extract_assigned_bool(t, "isShrinkResources")
                .or_else(|| extract_assigned_bool(t, "shrinkResources"));
            match val {
                Some(true) => warnings.push(format!(
                    ":{mod_name}: isShrinkResources = true runs automatically with --shrink on build-tools 36+ (no separate flag)"
                )),
                Some(false) => warnings.push(format!(
                    ":{mod_name}: isShrinkResources = false is ignored when --shrink is enabled (R8 shrinks resources on build-tools 36+)"
                )),
                None => warnings.push(format!(
                    ":{mod_name}: isShrinkResources/shrinkResources has no separate flag (runs with --shrink on build-tools 36+)"
                )),
            }
            shrink_res_seen = true;
        }
    }

    // Custom proguardFiles and non-META-INF packaging excludes are imported into
    // rbuild.toml (proguard_files / packaging_excludes) and applied directly.
}

fn parse_proguard_files(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_paren_call = false;
    let mut paren_depth = 0i32;
    for raw in text.lines() {
        let t = strip_line_comment(raw).trim();
        if t.is_empty() {
            continue;
        }
        let start = !in_paren_call
            && (line_has_token(t, "proguardFiles") || line_has_token(t, "proguardFile"));
        if !start && !in_paren_call {
            continue;
        }
        for q in extract_quoted_strings(t) {
            let norm = q.trim();
            if norm.is_empty()
                || norm.starts_with("proguard-android")
                || norm == "proguard-rules.pro"
            {
                continue;
            }
            if !out.iter().any(|existing: &String| existing == norm) {
                out.push(norm.to_string());
            }
        }
        let opens = t.chars().filter(|&c| c == '(').count() as i32;
        let closes = t.chars().filter(|&c| c == ')').count() as i32;
        if start {
            if opens > closes {
                in_paren_call = true;
                paren_depth = opens - closes;
            }
        } else {
            paren_depth += opens - closes;
            if paren_depth <= 0 {
                in_paren_call = false;
                paren_depth = 0;
            }
        }
    }
    out
}

fn parse_packaging_excludes(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_packaging = false;
    let mut pkg_depth = 0i32;
    for raw in text.lines() {
        let t = strip_line_comment(raw).trim();
        if t.is_empty() {
            continue;
        }
        let opens = t.chars().filter(|&c| c == '{').count() as i32;
        let closes = t.chars().filter(|&c| c == '}').count() as i32;
        if !in_packaging {
            if t.starts_with("packaging {")
                || t.starts_with("packaging{")
                || t.starts_with("packagingOptions {")
                || t.starts_with("packagingOptions{")
            {
                in_packaging = true;
                pkg_depth = opens - closes;
                if pkg_depth <= 0 {
                    in_packaging = false;
                }
            }
            continue;
        }
        if line_has_token(t, "excludes") || line_has_token(t, "exclude") {
            for pat in extract_quoted_strings(t) {
                let norm = pat.trim().trim_start_matches('/');
                if norm.is_empty() || norm.starts_with("META-INF/") || norm == "META-INF" {
                    continue;
                }
                if !out.iter().any(|existing: &String| existing == norm) {
                    out.push(norm.to_string());
                }
            }
        }
        pkg_depth += opens - closes;
        if pkg_depth <= 0 {
            in_packaging = false;
        }
    }
    out
}

fn parse_android_stl(text: &str) -> Option<String> {
    for raw in text.lines() {
        let t = strip_line_comment(raw).trim();
        if t.is_empty() {
            continue;
        }
        if let Some(idx) = t.find("ANDROID_STL=") {
            let after = &t[idx + "ANDROID_STL=".len()..];
            let val: String = after
                .chars()
                .take_while(|c| {
                    !c.is_whitespace() && *c != '"' && *c != '\'' && *c != ',' && *c != ')'
                })
                .collect();
            let norm = match val.trim().to_ascii_lowercase().as_str() {
                "c++_static" => Some("c++_static".to_string()),
                "c++_shared" => Some("c++_shared".to_string()),
                "none" => Some("none".to_string()),
                _ => None,
            };
            if norm.is_some() {
                return norm;
            }
        }
    }
    None
}

fn render_rbuild_toml(ws_name: &str, modules: &[ParsedGradleModule]) -> String {
    let mut out = String::new();
    if modules.len() == 1 && modules[0].dir == "." {
        let m = &modules[0];
        out.push_str(&format!("name = \"{}\"\n", m.name));
        out.push_str(&format!("package = \"{}\"\n", m.package));
        if let Some(ref ns) = m.namespace {
            if ns != &m.package {
                out.push_str(&format!("namespace = \"{ns}\"\n"));
            }
        }
        out.push_str(&format!(
            "target = \"{}\"\n",
            if m.is_wear { "wear" } else { "phone" }
        ));
        out.push_str(&format!("min_sdk = {}\n", m.min_sdk));
        out.push_str(&format!("target_sdk = {}\n", m.target_sdk));
        if let Some(ref csdk) = m.compile_sdk {
            out.push_str(&format_compile_sdk_toml(csdk));
        }
        if let Some(ref bt) = m.build_tools {
            out.push_str(&format!("build_tools = \"{bt}\"\n"));
        }
        if let Some(ref jt) = m.jvm_target {
            out.push_str(&format!("jvm_target = \"{jt}\"\n"));
        }
        out.push_str(&format!("version_code = {}\n", m.version_code));
        out.push_str(&format!("version_name = \"{}\"\n", m.version_name));
        out.push_str(&format!("compose = {}\n", m.compose));
        if m.serialization {
            out.push_str("serialization = true\n");
        }
        if m.parcelize {
            out.push_str("parcelize = true\n");
        }
        if m.view_binding {
            out.push_str("view_binding = true\n");
        }
        if m.google_services {
            out.push_str("google_services = true\n");
        }
        if !m.compiler_plugins.is_empty() {
            out.push_str(&format!(
                "compiler_plugins = [{}]\n",
                join_quoted(&m.compiler_plugins)
            ));
        }
        if !m.bytecode_transforms.is_empty() {
            out.push_str(&format!(
                "bytecode_transforms = [{}]\n",
                join_quoted(&m.bytecode_transforms)
            ));
        }
        if m.kotlin_dir != "src/main/kotlin" {
            out.push_str(&format!("kotlin_dir = \"{}\"\n", m.kotlin_dir));
        }
        if !m.ksp_deps.is_empty() {
            out.push_str(&format!("ksp_deps = [{}]\n", join_quoted(&m.ksp_deps)));
        }
        if !m.ksp_args.is_empty() {
            out.push_str(&format!("ksp_args = [{}]\n", join_quoted(&m.ksp_args)));
        }
        if !m.external_deps.is_empty() {
            out.push_str(&format!(
                "external_deps = [{}]\n",
                join_quoted(&m.external_deps)
            ));
        }
        if !m.debug_external_deps.is_empty() {
            out.push_str(&format!(
                "debug_external_deps = [{}]\n",
                join_quoted(&m.debug_external_deps)
            ));
        }
        if !m.release_external_deps.is_empty() {
            out.push_str(&format!(
                "release_external_deps = [{}]\n",
                join_quoted(&m.release_external_deps)
            ));
        }
        if !m.exclude.is_empty() {
            out.push_str(&format!("exclude = [{}]\n", join_quoted(&m.exclude)));
        }
        if !m.proguard_files.is_empty() {
            out.push_str(&format!(
                "proguard_files = [{}]\n",
                join_quoted(&m.proguard_files)
            ));
        }
        if !m.packaging_excludes.is_empty() {
            out.push_str(&format!(
                "packaging_excludes = [{}]\n",
                join_quoted(&m.packaging_excludes)
            ));
        }
        if let Some(ref stl) = m.c_stl {
            if stl != "c++_static" {
                out.push_str(&format!("c_stl = \"{stl}\"\n"));
            }
        }
        if let Some(ref s) = m.signing {
            render_signing_toml(&mut out, s);
        }
        render_flavors_toml(&mut out, &collect_workspace_flavors(modules));
        render_build_types_toml(&mut out, &collect_workspace_build_types(modules));
        return out;
    }

    out.push_str("[workspace]\n");
    out.push_str(&format!("name = \"{ws_name}\"\n"));
    for m in modules {
        out.push_str(&format!("\n[modules.{}]\n", m.name));
        out.push_str(&format!(
            "type = \"{}\"\n",
            if m.is_library { "library" } else { "app" }
        ));
        if !m.is_library {
            out.push_str(&format!(
                "target = \"{}\"\n",
                if m.is_wear { "wear" } else { "phone" }
            ));
        }
        if m.dir != m.name {
            out.push_str(&format!("path = \"{}\"\n", m.dir));
        }
        out.push_str(&format!("package = \"{}\"\n", m.package));
        if let Some(ref ns) = m.namespace {
            if ns != &m.package {
                out.push_str(&format!("namespace = \"{ns}\"\n"));
            }
        }
        out.push_str(&format!("min_sdk = {}\n", m.min_sdk));
        out.push_str(&format!("target_sdk = {}\n", m.target_sdk));
        if let Some(ref csdk) = m.compile_sdk {
            out.push_str(&format_compile_sdk_toml(csdk));
        }
        if let Some(ref bt) = m.build_tools {
            out.push_str(&format!("build_tools = \"{bt}\"\n"));
        }
        if let Some(ref jt) = m.jvm_target {
            out.push_str(&format!("jvm_target = \"{jt}\"\n"));
        }
        if !m.is_library {
            out.push_str(&format!("version_code = {}\n", m.version_code));
            out.push_str(&format!("version_name = \"{}\"\n", m.version_name));
        }
        if m.compose {
            out.push_str("compose = true\n");
        }
        if m.serialization {
            out.push_str("serialization = true\n");
        }
        if m.parcelize {
            out.push_str("parcelize = true\n");
        }
        if m.view_binding {
            out.push_str("view_binding = true\n");
        }
        if m.google_services {
            out.push_str("google_services = true\n");
        }
        if !m.compiler_plugins.is_empty() {
            out.push_str(&format!(
                "compiler_plugins = [{}]\n",
                join_quoted(&m.compiler_plugins)
            ));
        }
        if !m.bytecode_transforms.is_empty() {
            out.push_str(&format!(
                "bytecode_transforms = [{}]\n",
                join_quoted(&m.bytecode_transforms)
            ));
        }
        if m.kotlin_dir != "src/main/kotlin" {
            out.push_str(&format!("kotlin_dir = \"{}\"\n", m.kotlin_dir));
        }
        if !m.project_deps.is_empty() {
            out.push_str(&format!("deps = [{}]\n", join_quoted(&m.project_deps)));
        }
        if !m.ksp_deps.is_empty() {
            out.push_str(&format!("ksp_deps = [{}]\n", join_quoted(&m.ksp_deps)));
        }
        if !m.ksp_args.is_empty() {
            out.push_str(&format!("ksp_args = [{}]\n", join_quoted(&m.ksp_args)));
        }
        if !m.external_deps.is_empty() {
            out.push_str(&format!(
                "external_deps = [{}]\n",
                join_quoted(&m.external_deps)
            ));
        }
        if !m.debug_external_deps.is_empty() {
            out.push_str(&format!(
                "debug_external_deps = [{}]\n",
                join_quoted(&m.debug_external_deps)
            ));
        }
        if !m.release_external_deps.is_empty() {
            out.push_str(&format!(
                "release_external_deps = [{}]\n",
                join_quoted(&m.release_external_deps)
            ));
        }
        if !m.exclude.is_empty() {
            out.push_str(&format!("exclude = [{}]\n", join_quoted(&m.exclude)));
        }
        if !m.proguard_files.is_empty() {
            out.push_str(&format!(
                "proguard_files = [{}]\n",
                join_quoted(&m.proguard_files)
            ));
        }
        if !m.packaging_excludes.is_empty() {
            out.push_str(&format!(
                "packaging_excludes = [{}]\n",
                join_quoted(&m.packaging_excludes)
            ));
        }
        if let Some(ref stl) = m.c_stl {
            if stl != "c++_static" {
                out.push_str(&format!("c_stl = \"{stl}\"\n"));
            }
        }
    }
    if let Some(s) = modules
        .iter()
        .filter(|m| !m.is_library)
        .find_map(|m| m.signing.as_ref())
    {
        render_signing_toml(&mut out, s);
    }
    render_flavors_toml(&mut out, &collect_workspace_flavors(modules));
    render_build_types_toml(&mut out, &collect_workspace_build_types(modules));
    out
}

fn render_signing_toml(out: &mut String, s: &ParsedSigning) {
    out.push_str("\n[signing]\n");
    out.push_str(&format!("store_file = \"{}\"\n", s.store_file));
    out.push_str(&format!("key_alias = \"{}\"\n", s.key_alias));
    out.push_str(&format!(
        "store_password_env = \"{}\"\n",
        s.store_password_env
    ));
    out.push_str(&format!("key_password_env = \"{}\"\n", s.key_password_env));
}

fn join_quoted(items: &[String]) -> String {
    items
        .iter()
        .map(|s| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
        .collect::<Vec<_>>()
        .join(", ")
}

fn strip_line_comment(line: &str) -> &str {
    let mut in_dq = false;
    let mut in_sq = false;
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                if (in_dq || in_sq) && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
            }
            b'"' if !in_sq => in_dq = !in_dq,
            b'\'' if !in_dq => in_sq = !in_sq,
            b'/' if !in_dq && !in_sq && i + 1 < bytes.len() && bytes[i + 1] == b'/' => {
                return &line[..i];
            }
            _ => {}
        }
        i += 1;
    }
    line
}

fn unquote(s: &str) -> Option<&str> {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        Some(&s[1..s.len() - 1])
    } else {
        None
    }
}

/// Kotlin DSL allows quoting configuration names, for example
/// `"ksp"(libs.androidx.room.compiler)` or `"implementation"("g:a:1")`.
/// Normalize the leading quoted configuration to the unquoted call form so the
/// dependency parser treats it exactly like `ksp(...)` / `implementation(...)`.
fn normalize_quoted_config_line(line: &str) -> Option<String> {
    let trimmed = line.trim_start();
    let quote = match trimmed.as_bytes().first().copied()? {
        b'"' => '"',
        b'\'' => '\'',
        _ => return None,
    };
    let rest = &trimmed[1..];
    let end = rest.find(quote)?;
    let cfg = &rest[..end];
    if cfg.is_empty() || !cfg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return None;
    }
    let after = rest[end + 1..].trim_start();
    let inner = after.strip_prefix('(')?;
    Some(format!("{cfg}({inner}"))
}

fn extract_quoted_strings(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let q = chars[i];
        if q == '"' || q == '\'' {
            let start = i + 1;
            i += 1;
            while i < chars.len() {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 2;
                    continue;
                }
                if chars[i] == q {
                    break;
                }
                i += 1;
            }
            if i < chars.len() {
                let val: String = chars[start..i].iter().collect();
                out.push(val);
            }
        }
        i += 1;
    }
    out
}

fn has_key_boundary(rest: &str) -> bool {
    match rest.chars().next() {
        None => false,
        Some(c) => c.is_ascii_whitespace() || c == '=' || c == '(',
    }
}

fn extract_assigned_string(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let t = strip_line_comment(line).trim();
        if let Some(rest) = t.strip_prefix(key) {
            if !has_key_boundary(rest) {
                continue;
            }
            let rest = rest.trim_start();
            if let Some(val) = rest.strip_prefix('=') {
                if let Some(q) = extract_quoted_strings(val).into_iter().next() {
                    return Some(q);
                }
            } else if let Some(q) = extract_quoted_strings(rest).into_iter().next() {
                return Some(q);
            }
        }
    }
    None
}

fn extract_assigned_bool(text: &str, key: &str) -> Option<bool> {
    for line in text.lines() {
        let t = strip_line_comment(line).trim();
        if let Some(rest) = t.strip_prefix(key) {
            if !has_key_boundary(rest) {
                continue;
            }
            let rhs = rest.trim_start().strip_prefix('=').unwrap_or(rest).trim();
            if rhs.starts_with("true") {
                return Some(true);
            }
            if rhs.starts_with("false") {
                return Some(false);
            }
        }
    }
    None
}

fn extract_assigned_u32(text: &str, key: &str) -> Option<u32> {
    for line in text.lines() {
        let t = strip_line_comment(line).trim();
        if let Some(rest) = t.strip_prefix(key) {
            if !has_key_boundary(rest) {
                continue;
            }
            let rest = rest.trim_start();
            let rhs = rest.strip_prefix('=').unwrap_or(rest).trim();
            let digits: String = rhs.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !digits.is_empty() {
                return digits.parse::<u32>().ok();
            }
        }
    }
    None
}

fn extract_libs_alias(rest: &str) -> String {
    rest.chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '_' || *c == '-')
        .collect()
}

fn format_compile_sdk_toml(sdk: &str) -> String {
    if sdk.chars().all(|c| c.is_ascii_digit()) {
        format!("compile_sdk = {sdk}\n")
    } else {
        format!("compile_sdk = \"{sdk}\"\n")
    }
}

fn parse_compile_sdk_gradle(text: &str) -> Option<String> {
    if let Some(n) = extract_assigned_u32(text, "compileSdk")
        .or_else(|| extract_assigned_u32(text, "compileSdkVersion"))
    {
        return Some(n.to_string());
    }
    for raw in text.lines() {
        let t = strip_line_comment(raw).trim();
        if !t.starts_with("compileSdk") && !t.starts_with("compileSdkVersion") {
            continue;
        }
        // AGP 9 syntax: compileSdk = release(36) or compileSdk = release(36, 1)
        if let Some(idx) = t.find("release(") {
            let rest = &t[idx + 8..];
            if let Some(end) = rest.find(')') {
                let args: Vec<&str> = rest[..end].split(',').map(str::trim).collect();
                if let Some(maj) = args.first().and_then(|s| s.parse::<u32>().ok()) {
                    if let Some(min) = args.get(1).and_then(|s| s.parse::<u32>().ok()) {
                        return Some(if min > 0 {
                            format!("{maj}.{min}")
                        } else {
                            maj.to_string()
                        });
                    }
                    return Some(maj.to_string());
                }
            }
        }
        // Quoted minor version: compileSdk = "36.1" or compileSdkVersion "36.1"
        if let Some(q) = extract_quoted_strings(t).into_iter().next() {
            let norm = q.trim().strip_prefix("android-").unwrap_or(q.trim());
            if crate::config::parse_sdk_major_minor(norm).is_some() {
                return Some(norm.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_version_catalog_and_gradle_kts_module() {
        let catalog = parse_version_catalog(
            r#"
            [versions]
            activityCompose = "1.13.1"
            material3 = "1.5.0"

            [libraries]
            androidx-activity-compose = { group = "androidx.activity", name = "activity-compose", version.ref = "activityCompose" }
            androidx-material3 = { module = "androidx.compose.material3:material3", version.ref = "material3" }
            "#,
        );
        let kts = r#"
            plugins {
                id("com.android.application")
                id("org.jetbrains.kotlin.plugin.compose")
            }
            android {
                namespace = "dev.demo"
                defaultConfig {
                    applicationId = "dev.demo.app"
                    minSdk = 26
                    targetSdk = 37
                    versionCode = 7
                    versionName = "1.2.3"
                }
                buildFeatures { compose = true }
            }
            dependencies {
                implementation(project(":core"))
                implementation(libs.androidx.activity.compose)
                implementation(libs.androidx.material3)
                implementation("androidx.core:core-ktx:1.15.0")
            }
        "#;
        let mut warnings = Vec::new();
        let m = parse_gradle_module(
            "app",
            "app",
            Path::new("/nonexistent"),
            kts,
            &catalog,
            Path::new("/nonexistent-cache"),
            &mut warnings,
        );
        assert_eq!(m.package, "dev.demo.app");
        assert_eq!(m.min_sdk, 26);
        assert_eq!(m.version_code, 7);
        assert!(m.compose);
        assert_eq!(m.project_deps, vec!["core"]);
        assert_eq!(
            m.external_deps,
            vec![
                "androidx.activity:activity-compose:1.13.1",
                "androidx.compose.material3:material3:1.5.0",
                "androidx.core:core-ktx:1.15.0"
            ]
        );
        assert!(warnings.is_empty());
    }

    #[test]
    fn parses_settings_includes() {
        let s = r#"
            rootProject.name = "MyCompanion"
            include(":core", ":phone", ":wear")
        "#;
        assert_eq!(parse_included_modules(s), vec!["core", "phone", "wear"]);
    }

    #[test]
    fn rejects_traversal_and_absolute_module_paths() {
        let s = r#"
            include(":app", ":../evil", ":/etc/passwd", ":feature:login", ":a/../../b", ":evil\\win")
        "#;
        assert_eq!(parse_included_modules(s), vec!["app", "feature/login"]);
        assert!(!is_safe_module_rel("../evil"));
        assert!(!is_safe_module_rel("/abs"));
        assert!(!is_safe_module_rel("a/../../b"));
        assert!(!is_safe_module_rel("a\\b"));
        assert!(is_safe_module_rel("."));
        assert!(is_safe_module_rel("feature/login"));
    }

    #[test]
    fn properties_resolution_stays_inside_project_root() {
        let root = Path::new("/tmp/proj");
        let app = Path::new("/tmp/proj/app");
        assert_eq!(
            resolve_within(root, app, "../keystore.properties"),
            Some(std::path::PathBuf::from("/tmp/proj/keystore.properties"))
        );
        assert_eq!(
            resolve_within(root, root, "keystore.properties"),
            Some(std::path::PathBuf::from("/tmp/proj/keystore.properties"))
        );
        // Escaping the project root is rejected.
        assert_eq!(resolve_within(root, root, "../keystore.properties"), None);
        assert_eq!(resolve_within(root, app, "../../evil.properties"), None);
        assert_eq!(
            resolve_within(root, app, "a/../../../evil.properties"),
            None
        );
        assert_eq!(resolve_within(root, app, "/etc/evil.properties"), None);
        assert_eq!(resolve_within(root, app, "..\\evil.properties"), None);
        // `a/../../x` from proj/app resolves to proj/x (still inside the project).
        assert_eq!(
            resolve_within(root, app, "a/../../x.properties"),
            Some(std::path::PathBuf::from("/tmp/proj/x.properties"))
        );
    }

    #[test]
    fn nested_modules_with_same_leaf_name_get_unique_names() {
        let mut used = HashSet::new();
        assert_eq!(
            unique_module_name("login", "feature/login", &mut used),
            "login"
        );
        assert_eq!(
            unique_module_name("login", "admin/login", &mut used),
            "admin-login"
        );
        assert_eq!(
            unique_module_name("login", "other/login", &mut used),
            "other-login"
        );
        // A root module named like a leaf collides cleanly too.
        let mut used2 = HashSet::new();
        assert_eq!(unique_module_name("MyApp", ".", &mut used2), "MyApp");
        assert_eq!(
            unique_module_name("MyApp", "feature/MyApp", &mut used2),
            "feature-MyApp"
        );
        assert_eq!(unique_module_name("bad name", "x/y", &mut used), "bad-name");
    }

    #[test]
    fn import_gradle_skips_unsafe_modules_and_disambiguates_nested_names() {
        let temp =
            std::env::temp_dir().join(format!("rbuild_test_gradle_nested_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp);
        fs::create_dir_all(temp.join("feature/login")).unwrap();
        fs::create_dir_all(temp.join("admin/login")).unwrap();
        fs::create_dir_all(temp.join("../rbuild-evil-outside")).unwrap();
        fs::write(
            temp.join("settings.gradle.kts"),
            r#"
            rootProject.name = "nestedapp"
            include(":feature:login", ":admin:login", ":../rbuild-evil-outside")
            "#,
        )
        .unwrap();
        let app_build = r#"
            plugins { id("com.android.library") }
            android { namespace = "com.example.nested" }
        "#;
        fs::write(temp.join("feature/login/build.gradle.kts"), app_build).unwrap();
        fs::write(temp.join("admin/login/build.gradle.kts"), app_build).unwrap();
        let report = import_gradle_project(&temp, true).expect("import");
        assert!(report
            .warnings
            .iter()
            .any(|w| w.contains("skipped unsafe module path")));
        let raw = fs::read_to_string(temp.join("rbuild.toml")).unwrap();
        assert!(raw.contains("[modules.login]"), "{raw}");
        assert!(raw.contains("[modules.admin-login]"), "{raw}");
        assert!(!raw.contains("evil"), "{raw}");
        let _ = fs::remove_dir_all(&temp);
        let _ = fs::remove_dir_all(temp.parent().unwrap().join("rbuild-evil-outside"));
    }

    #[test]
    fn parses_ksp_and_skips_non_android_modules() {
        let catalog = parse_version_catalog(
            r#"
            [versions]
            room = "2.7.0"
            [libraries]
            androidx-room-compiler = { group = "androidx.room", name = "room-compiler", version.ref = "room" }
            "#,
        );
        let app_kts = r#"
            plugins {
                id("com.android.application")
                id("org.jetbrains.kotlin.plugin.serialization")
            }
            ksp {
                arg("room.schemaLocation", "$projectDir/schemas")
            }
            dependencies {
                ksp(libs.androidx.room.compiler)
            }
        "#;
        let server_kts = r#"
            plugins {
                kotlin("jvm")
            }
            dependencies {
                implementation("io.ktor:ktor-server-core-jvm:3.0.0")
            }
        "#;
        assert!(is_android_module(app_kts));
        assert!(!is_android_module(server_kts));
        let mut warnings = Vec::new();
        let m = parse_gradle_module(
            "app",
            "app",
            Path::new("/nonexistent"),
            app_kts,
            &catalog,
            Path::new("/nonexistent-cache"),
            &mut warnings,
        );
        assert!(m.serialization);
        assert_eq!(m.ksp_deps, vec!["androidx.room:room-compiler:2.7.0"]);
        assert_eq!(m.ksp_args, vec!["room.schemaLocation=schemas"]);
        assert!(warnings.is_empty());
    }

    #[test]
    fn detects_parcelize_google_services_and_allopen_in_gradle_import() {
        let catalog = parse_version_catalog("");
        let app_kts = r#"
            plugins {
                id("com.android.application")
                id("kotlin-parcelize")
                id("com.google.gms.google-services")
                id("org.jetbrains.kotlin.plugin.allopen")
            }
            android {
                namespace = "dev.plugins.demo"
                defaultConfig {
                    applicationId = "dev.plugins.demo"
                    minSdk = 26
                    targetSdk = 35
                }
            }
        "#;
        let mut warnings = Vec::new();
        let m = parse_gradle_module(
            "app",
            "app",
            Path::new("/nonexistent"),
            app_kts,
            &catalog,
            Path::new("/nonexistent-cache"),
            &mut warnings,
        );
        assert!(m.parcelize);
        assert!(m.google_services);
        assert_eq!(m.compiler_plugins, vec!["allopen"]);
        let rendered = render_rbuild_toml("demo", &[m]);
        assert!(rendered.contains("parcelize = true"));
        assert!(rendered.contains("google_services = true"));
        assert!(rendered.contains("compiler_plugins = [\"allopen\"]"));
    }

    #[test]
    fn imports_build_types_suffixes_and_ignores_suffix_for_application_id() {
        let catalog = parse_version_catalog("");
        let app_kts = r#"
            plugins {
                id("com.android.application")
            }
            android {
                namespace = "com.example.wearsic"
                defaultConfig {
                    minSdk = 26
                    targetSdk = 35
                    versionCode = 1
                    versionName = "1.0"
                }
                buildTypes {
                    debug {
                        applicationIdSuffix = ".test"
                        versionNameSuffix = "-dev"
                    }
                    release {
                        isMinifyEnabled = true
                    }
                    create("staging") {
                        initWith(getByName("release"))
                        applicationIdSuffix = ".staging"
                        isMinifyEnabled = false
                    }
                }
            }
        "#;
        let mut warnings = Vec::new();
        let m = parse_gradle_module(
            "app",
            "app",
            Path::new("/nonexistent"),
            app_kts,
            &catalog,
            Path::new("/nonexistent-cache"),
            &mut warnings,
        );
        // Must NOT pick ".test" from applicationIdSuffix as the package!
        assert_eq!(m.package, "com.example.wearsic");
        assert_eq!(m.version_name, "1.0");
        assert_eq!(m.build_types.len(), 3);

        let rendered = render_rbuild_toml("wearsic", &[m]);
        assert!(rendered.contains("[build_types.debug]"));
        assert!(rendered.contains("application_id_suffix = \".test\""));
        assert!(rendered.contains("version_name_suffix = \"-dev\""));
        assert!(rendered.contains("[build_types.release]"));
        assert!(rendered.contains("shrink = true"));
        assert!(rendered.contains("[build_types.staging]"));
        assert!(rendered.contains("base = \"release\""));
        assert!(rendered.contains("application_id_suffix = \".staging\""));
        assert!(rendered.contains("shrink = false"));

        // Verify emitted TOML parses cleanly through rbuild's own parser.
        let ws = parse_workspace_toml(
            &rendered,
            Path::new("/tmp/wearsic"),
            Path::new("rbuild.toml"),
        )
        .expect("generated rbuild.toml parses cleanly");
        assert_eq!(ws.build_types.len(), 3);
    }

    #[test]
    fn imports_groovy_dsl_build_types_and_get_by_name() {
        let catalog = parse_version_catalog("");
        let groovy = r#"
            apply plugin: 'com.android.application'
            android {
                namespace 'com.demo.groovy'
                buildTypes {
                    getByName("debug") {
                        applicationIdSuffix ".test"
                    }
                    release {
                        minifyEnabled true
                    }
                }
            }
        "#;
        let mut warnings = Vec::new();
        let m = parse_gradle_module(
            "app",
            "app",
            Path::new("/nonexistent"),
            groovy,
            &catalog,
            Path::new("/nonexistent-cache"),
            &mut warnings,
        );
        assert_eq!(m.package, "com.demo.groovy");
        let rendered = render_rbuild_toml("groovy", &[m]);
        assert!(rendered.contains("[build_types.debug]"));
        assert!(rendered.contains("application_id_suffix = \".test\""));
        assert!(rendered.contains("[build_types.release]"));
        assert!(rendered.contains("shrink = true"));
    }

    #[test]
    fn keeps_namespace_separate_from_application_id_and_parses_excludes_and_warnings() {
        let catalog = parse_version_catalog("");
        let app_kts = r#"
            plugins {
                id("com.android.application")
            }
            android {
                namespace = "com.example.core.ns"
                defaultConfig {
                    applicationId = "com.example.app"
                    minSdk = 26
                    targetSdk = 35
                    testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
                }
                buildFeatures {
                    viewBinding = true
                }
                buildTypes {
                    debug {
                        applicationIdSuffix = ".test"
                        isShrinkResources = true
                    }
                }
                productFlavors {
                    create("free") {}
                }
                signingConfigs {
                    create("release") {}
                }
            }
            configurations.all {
                exclude(group = "com.google.guava", module = "listenablefuture")
                exclude(group = "org.hamcrest")
            }
            dependencies {
                implementation("androidx.core:core-ktx:1.15.0") {
                    exclude(module = "legacy-support-v4")
                }
                testImplementation("junit:junit:4.13.2")
            }
        "#;
        let mut warnings = Vec::new();
        let m = parse_gradle_module(
            "app",
            "app",
            Path::new("/nonexistent"),
            app_kts,
            &catalog,
            Path::new("/nonexistent-cache"),
            &mut warnings,
        );
        assert_eq!(m.package, "com.example.app");
        assert_eq!(m.namespace.as_deref(), Some("com.example.core.ns"));
        assert_eq!(
            m.exclude,
            vec![
                "com.google.guava:listenablefuture",
                "org.hamcrest:*",
                "*:legacy-support-v4",
            ]
        );
        assert!(warnings
            .iter()
            .any(|w| w.contains("per-dependency exclude")));
        assert!(m.flavors.iter().any(|f| f.name == "free"));
        assert!(m.view_binding);
        assert!(warnings.iter().any(|w| w.contains("signingConfigs")));
        assert!(!warnings.iter().any(|w| w.contains("viewBinding")));
        assert!(warnings.iter().any(|w| w.contains("isShrinkResources")));
        assert!(warnings
            .iter()
            .any(|w| w.contains("testInstrumentationRunner")));
        assert!(warnings.iter().any(|w| w.contains("testImplementation")));

        let rendered = render_rbuild_toml("sep", &[m]);
        assert!(rendered.contains("package = \"com.example.app\""));
        assert!(rendered.contains("namespace = \"com.example.core.ns\""));
        assert!(rendered.contains("view_binding = true"));
        assert!(rendered.contains(
            "exclude = [\"com.google.guava:listenablefuture\", \"org.hamcrest:*\", \"*:legacy-support-v4\"]"
        ));
        assert!(rendered.contains("application_id_suffix = \".test\""));
        assert!(rendered.contains("[flavors.free]"));

        let ws = parse_workspace_toml(&rendered, Path::new("/tmp/sep"), Path::new("rbuild.toml"))
            .expect("roundtrip parses cleanly");
        assert_eq!(ws.modules[0].package, "com.example.app");
        assert_eq!(ws.modules[0].namespace, "com.example.core.ns");
        assert_eq!(ws.modules[0].exclude.len(), 3);
    }

    #[test]
    fn imports_release_signing_with_env_vars_only_and_never_copies_passwords() {
        let catalog = parse_version_catalog("");
        let app_kts = r#"
            plugins {
                id("com.android.application")
            }
            android {
                namespace = "com.example.signed"
                defaultConfig {
                    applicationId = "com.example.signed"
                    minSdk = 26
                    targetSdk = 36
                }
                signingConfigs {
                    create("release") {
                        storeFile = file("../keys/upload.jks")
                        keyAlias = "upload"
                        storePassword = System.getenv("CI_STORE_PW")
                        keyPassword = providers.environmentVariable("CI_KEY_PW").orNull
                    }
                }
                buildTypes {
                    release {
                        signingConfig = signingConfigs.getByName("release")
                        isMinifyEnabled = true
                    }
                }
            }
        "#;
        let mut warnings = Vec::new();
        let m = parse_gradle_module(
            "app",
            "app",
            Path::new("/nonexistent"),
            app_kts,
            &catalog,
            Path::new("/nonexistent-cache"),
            &mut warnings,
        );
        let signing = m.signing.as_ref().expect("imported signing");
        assert_eq!(signing.store_file, "keys/upload.jks");
        assert_eq!(signing.key_alias, "upload");
        assert_eq!(signing.store_password_env, "CI_STORE_PW");
        assert_eq!(signing.key_password_env, "CI_KEY_PW");
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");

        let rendered = render_rbuild_toml("signed", &[m]);
        assert!(rendered.contains("[signing]"));
        assert!(rendered.contains("store_file = \"keys/upload.jks\""));
        assert!(rendered.contains("store_password_env = \"CI_STORE_PW\""));
        assert!(rendered.contains("key_password_env = \"CI_KEY_PW\""));

        let ws = parse_workspace_toml(
            &rendered,
            Path::new("/tmp/signed"),
            Path::new("rbuild.toml"),
        )
        .expect("roundtrip parses cleanly");
        let ws_sign = ws.signing.expect("workspace signing");
        assert_eq!(ws_sign.store_file, Path::new("/tmp/signed/keys/upload.jks"));
        assert_eq!(ws_sign.store_password_env, "CI_STORE_PW");
        assert_eq!(ws_sign.key_password_env, "CI_KEY_PW");

        // Literal passwords or Gradle properties must NEVER be copied into rbuild.toml.
        let unsafe_groovy = r#"
            apply plugin: 'com.android.application'
            android {
                namespace 'com.example.unsafe'
                signingConfigs {
                    release {
                        storeFile file('upload.keystore')
                        keyAlias 'mykey'
                        storePassword 'super-secret-literal'
                        keyPassword findProperty('KEY_PASS')
                    }
                }
                buildTypes {
                    release {
                        signingConfig signingConfigs.release
                    }
                }
            }
        "#;
        let mut unsafe_warnings = Vec::new();
        let m2 = parse_gradle_module(
            "app",
            "app",
            Path::new("/nonexistent"),
            unsafe_groovy,
            &catalog,
            Path::new("/nonexistent-cache"),
            &mut unsafe_warnings,
        );
        let rendered2 = render_rbuild_toml("unsafe", &[m2]);
        assert!(!rendered2.contains("super-secret-literal"));
        assert!(!rendered2.contains("findProperty"));
        assert!(rendered2.contains("store_file = \"app/upload.keystore\""));
        assert!(rendered2.contains("store_password_env = \"RBUILD_STORE_PASSWORD\""));
        assert!(rendered2.contains("key_password_env = \"RBUILD_KEY_PASSWORD\""));
        assert!(unsafe_warnings
            .iter()
            .any(|w| w.contains("not copied to rbuild.toml")));
    }

    #[test]
    fn test_1_imports_versionless_dependencies_managed_by_bom_including_in_val() {
        let temp = std::env::temp_dir().join(format!("rbuild_test_bom_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp);
        let m2_dir = temp.join("m2/androidx/compose/compose-bom/2024.10.01");
        fs::create_dir_all(&m2_dir).expect("m2 dir");
        let pom_content = r#"<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>androidx.compose</groupId>
  <artifactId>compose-bom</artifactId>
  <version>2024.10.01</version>
  <packaging>pom</packaging>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>androidx.compose.ui</groupId>
        <artifactId>ui</artifactId>
        <version>1.7.5</version>
      </dependency>
      <dependency>
        <groupId>androidx.compose.material3</groupId>
        <artifactId>material3</artifactId>
        <version>1.3.1</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>"#;
        fs::write(m2_dir.join("compose-bom-2024.10.01.pom"), pom_content).expect("pom write");
        std::env::set_var("RBUILD_SHARED_CACHE", &temp);

        let catalog = parse_version_catalog(
            r#"
            [libraries]
            compose-bom = "androidx.compose:compose-bom:2024.10.01"
            androidx-compose-ui = { module = "androidx.compose.ui:ui" }
            "#,
        );
        let kts = r#"
            plugins {
                id("com.android.application")
            }
            val composeBom = platform(libs.compose.bom)
            dependencies {
                implementation(composeBom)
                implementation(libs.androidx.compose.ui)
                implementation("androidx.compose.material3:material3")
            }
        "#;
        let mut warnings = Vec::new();
        let m = parse_gradle_module("app", "app", &temp, kts, &catalog, &temp, &mut warnings);
        assert!(
            m.external_deps
                .contains(&"androidx.compose.ui:ui:1.7.5".to_string()),
            "external_deps missing compose.ui: {:?}",
            m.external_deps
        );
        assert!(
            m.external_deps
                .contains(&"androidx.compose.material3:material3:1.3.1".to_string()),
            "external_deps missing material3: {:?}",
            m.external_deps
        );
        assert!(warnings
            .iter()
            .any(|w| w.contains("resolved BOM androidx.compose:compose-bom:2024.10.01")));
        let _ = fs::remove_dir_all(&temp);
    }

    #[test]
    fn test_2_imports_product_flavors_with_target_sdk_and_suffixes_and_how_to_choose_flavor() {
        let catalog = parse_version_catalog("");
        let kts = r#"
            android {
                namespace = "com.minehost.app"
                defaultConfig {
                    applicationId = "com.minehost.app"
                    minSdk = 24
                    targetSdk = 34
                    versionName = "1.0.0"
                }
                flavorDimensions += "tier"
                productFlavors {
                    create("demo") {
                        dimension = "tier"
                        applicationIdSuffix = ".demo"
                        versionNameSuffix = "-demo"
                        targetSdk = 33
                        minSdk = 21
                        buildConfigField("boolean", "IS_DEMO", "true")
                    }
                    create("full") {
                        dimension = "tier"
                        applicationIdSuffix = ".full"
                        versionNameSuffix = "-full"
                        targetSdk = 35
                        minSdk = 26
                        buildConfigField("boolean", "IS_DEMO", "false")
                        buildConfigField("int", "MAX_SERVERS", "50")
                    }
                }
            }
        "#;
        let mut warnings = Vec::new();
        let m = parse_gradle_module(
            "app",
            "app",
            Path::new("/nonexistent"),
            kts,
            &catalog,
            Path::new("/nonexistent-cache"),
            &mut warnings,
        );
        assert_eq!(m.flavors.len(), 2);
        let demo_fl = m
            .flavors
            .iter()
            .find(|f| f.name == "demo")
            .expect("demo flavor");
        assert_eq!(demo_fl.application_id_suffix.as_deref(), Some(".demo"));
        assert_eq!(demo_fl.version_name_suffix.as_deref(), Some("-demo"));
        assert_eq!(demo_fl.target_sdk, Some(33));
        assert_eq!(demo_fl.min_sdk, Some(21));

        let rendered = render_rbuild_toml("minehost", &[m]);
        assert!(rendered.contains("[flavors.demo]"));
        assert!(rendered.contains("target_sdk = 33"));
        assert!(rendered.contains("min_sdk = 21"));
        assert!(rendered.contains("application_id_suffix = \".demo\""));
        assert!(rendered.contains("version_name_suffix = \"-demo\""));
        assert!(rendered.contains("[flavors.full]"));
        assert!(rendered.contains("target_sdk = 35"));
        assert!(rendered.contains("min_sdk = 26"));
        assert!(rendered.contains("application_id_suffix = \".full\""));
        assert!(rendered.contains("version_name_suffix = \"-full\""));

        let ws = parse_workspace_toml(
            &rendered,
            Path::new("/tmp/minehost"),
            Path::new("rbuild.toml"),
        )
        .expect("workspace parses cleanly");
        let target_module = &ws.modules[0];

        // Choosing flavor "full" (e.g. `rbuild build --flavor full`)
        let variant_full =
            crate::config::resolve_variant(&ws, target_module, "debug", Some("full"))
                .expect("resolve full variant");
        assert_eq!(variant_full.flavor_name.as_deref(), Some("full"));
        assert_eq!(variant_full.application_id, "com.minehost.app.full");
        assert_eq!(variant_full.version_name, "1.0.0-full");
        assert_eq!(variant_full.target_sdk, 35);
        assert_eq!(variant_full.min_sdk, 26);
        assert!(variant_full
            .build_config_fields
            .iter()
            .any(|f| f.name == "MAX_SERVERS" && f.field_type == "Int" && f.value == "50"));

        // Choosing flavor "demo" (e.g. `rbuild build --flavor demo`)
        let variant_demo =
            crate::config::resolve_variant(&ws, target_module, "debug", Some("demo"))
                .expect("resolve demo variant");
        assert_eq!(variant_demo.flavor_name.as_deref(), Some("demo"));
        assert_eq!(variant_demo.application_id, "com.minehost.app.demo");
        assert_eq!(variant_demo.target_sdk, 33);
        assert_eq!(variant_demo.min_sdk, 21);
    }

    #[test]
    fn test_3_converts_java_types_in_build_config_field_to_kotlin_types() {
        let catalog = parse_version_catalog("");
        let kts = r#"
            android {
                namespace = "com.minehost.app"
                productFlavors {
                    create("qa") {
                        buildConfigField("boolean", "FEATURE_ENABLED", "true")
                        buildConfigField("int", "PORT", "8080")
                        buildConfigField("long", "TIMEOUT_MS", "5000L")
                        buildConfigField("float", "SCALE_FACTOR", "1.5f")
                        buildConfigField("double", "LATITUDE", "37.7749")
                        buildConfigField("String", "API_URL", "\"https://api.minehost.com\"")
                        buildConfigField("java.lang.String", "BACKUP_URL", "\"https://backup.minehost.com\"")
                    }
                }
            }
        "#;
        let mut warnings = Vec::new();
        let m = parse_gradle_module(
            "app",
            "app",
            Path::new("/nonexistent"),
            kts,
            &catalog,
            Path::new("/nonexistent-cache"),
            &mut warnings,
        );
        let qa = m
            .flavors
            .iter()
            .find(|f| f.name == "qa")
            .expect("qa flavor");
        let fields = &qa.build_config_fields;
        assert_eq!(
            fields
                .iter()
                .find(|f| f.name == "FEATURE_ENABLED")
                .unwrap()
                .field_type,
            "Boolean"
        );
        assert_eq!(
            fields.iter().find(|f| f.name == "PORT").unwrap().field_type,
            "Int"
        );
        assert_eq!(
            fields
                .iter()
                .find(|f| f.name == "TIMEOUT_MS")
                .unwrap()
                .field_type,
            "Long"
        );
        assert_eq!(
            fields
                .iter()
                .find(|f| f.name == "SCALE_FACTOR")
                .unwrap()
                .field_type,
            "Float"
        );
        assert_eq!(
            fields
                .iter()
                .find(|f| f.name == "LATITUDE")
                .unwrap()
                .field_type,
            "Double"
        );
        assert_eq!(
            fields
                .iter()
                .find(|f| f.name == "API_URL")
                .unwrap()
                .field_type,
            "String"
        );
        assert_eq!(
            fields
                .iter()
                .find(|f| f.name == "BACKUP_URL")
                .unwrap()
                .field_type,
            "String"
        );

        let rendered = render_rbuild_toml("minehost", &[m]);
        let ws = parse_workspace_toml(
            &rendered,
            Path::new("/tmp/minehost"),
            Path::new("rbuild.toml"),
        )
        .expect("workspace parses cleanly");
        let target_module = &ws.modules[0];
        let variant = crate::config::resolve_variant(&ws, target_module, "debug", Some("qa"))
            .expect("resolve qa variant");

        let temp = std::env::temp_dir().join(format!("rbuild_test_bc_qa_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp);
        let gen_path = crate::codegen::generate_build_config_with_variant(
            target_module,
            crate::config::BuildType::Debug,
            Some(&variant),
            &temp,
        )
        .expect("generate build config");

        let kt_source = fs::read_to_string(gen_path).expect("read BuildConfig.kt");
        assert!(kt_source.contains("const val FEATURE_ENABLED: Boolean = true"));
        assert!(kt_source.contains("const val PORT: Int = 8080"));
        assert!(kt_source.contains("const val TIMEOUT_MS: Long = 5000L"));
        assert!(kt_source.contains("const val SCALE_FACTOR: Float = 1.5f"));
        assert!(kt_source.contains("const val LATITUDE: Double = 37.7749"));
        assert!(kt_source.contains("const val API_URL: String = \"https://api.minehost.com\""));
        assert!(
            kt_source.contains("const val BACKUP_URL: String = \"https://backup.minehost.com\"")
        );
        let _ = fs::remove_dir_all(&temp);
    }

    #[test]
    fn test_4_reads_signing_store_file_and_alias_from_keystore_properties_safely() {
        let temp =
            std::env::temp_dir().join(format!("rbuild_test_keystore_prop_{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp);
        fs::create_dir_all(&temp).unwrap();
        let props_content = "storeFile=keys/minehost-release.jks\nkeyAlias=minehost_key\nstorePassword=super_secret_store_pw\nkeyPassword=super_secret_key_pw\n";
        fs::write(temp.join("keystore.properties"), props_content)
            .expect("write keystore.properties");

        let catalog = parse_version_catalog("");
        let kts = r#"
            plugins {
                id("com.android.application")
            }
            android {
                namespace = "com.minehost.app"
                signingConfigs {
                    create("release") {
                        storeFile = file(keystoreProperties["storeFile"])
                        keyAlias = keystoreProperties["keyAlias"] as String
                        storePassword = keystoreProperties["storePassword"] as String
                        keyPassword = keystoreProperties["keyPassword"] as String
                    }
                }
                buildTypes {
                    release {
                        signingConfig = signingConfigs.getByName("release")
                    }
                }
            }
        "#;
        let mut warnings = Vec::new();
        let m = parse_gradle_module("app", "app", &temp, kts, &catalog, &temp, &mut warnings);
        let signing = m.signing.as_ref().expect("signing must be parsed");
        assert_eq!(signing.store_file, "app/keys/minehost-release.jks");
        assert_eq!(signing.key_alias, "minehost_key");
        assert_eq!(signing.store_password_env, "RBUILD_STORE_PASSWORD");
        assert_eq!(signing.key_password_env, "RBUILD_KEY_PASSWORD");

        let rendered = render_rbuild_toml("minehost", &[m]);
        // Critical: never copy plaintext passwords into rbuild.toml
        assert!(!rendered.contains("super_secret_store_pw"));
        assert!(!rendered.contains("super_secret_key_pw"));
        assert!(rendered.contains("store_file = \"app/keys/minehost-release.jks\""));
        assert!(rendered.contains("key_alias = \"minehost_key\""));
        assert!(rendered.contains("store_password_env = \"RBUILD_STORE_PASSWORD\""));
        assert!(rendered.contains("key_password_env = \"RBUILD_KEY_PASSWORD\""));
        assert!(warnings.iter().any(|w| w.contains(
            "signing passwords in Gradle/keystoreProperties are not copied to rbuild.toml"
        )));
        let _ = fs::remove_dir_all(&temp);
    }

    #[test]
    fn test_5_never_drops_dependencies_silently_and_warns_on_unresolved_or_unhandled() {
        let catalog = parse_version_catalog("");
        let kts = r#"
            dependencies {
                implementation("com.example.unmanaged:versionless-lib")
                implementation(files("libs/unsupported.jar"))
            }
        "#;
        let mut warnings = Vec::new();
        let _m = parse_gradle_module(
            "app",
            "app",
            Path::new("/nonexistent"),
            kts,
            &catalog,
            Path::new("/nonexistent-cache"),
            &mut warnings,
        );
        assert!(
            warnings.iter().any(|w| w.contains("versionless dependency 'com.example.unmanaged:versionless-lib' had no version in resolved BOMs")),
            "expected warning for versionless unmanaged dependency, got: {warnings:?}"
        );
        assert!(
            warnings.iter().any(|w| w.contains(
                "unhandled dependency line 'implementation(files(\"libs/unsupported.jar\"))'"
            )),
            "expected warning for unhandled dependency line, got: {warnings:?}"
        );
    }

    #[test]
    fn keeps_debug_implementation_deps_debug_only_and_out_of_release() {
        let catalog = parse_version_catalog(
            r#"
            [versions]
            coreKtx = "1.15.0"
            uiTooling = "1.7.8"
            [libraries]
            androidx-core-ktx = { group = "androidx.core", name = "core-ktx", version.ref = "coreKtx" }
            androidx-compose-ui-tooling = { group = "androidx.compose.ui", name = "ui-tooling", version.ref = "uiTooling" }
            "#,
        );
        let kts = r#"
            android {
                namespace = "com.example.app"
                defaultConfig {
                    applicationId = "com.example.app"
                }
            }
            dependencies {
                implementation(libs.androidx.core.ktx)
                debugImplementation(libs.androidx.compose.ui.tooling)
                debugImplementation("com.squareup.leakcanary:leakcanary-android:2.14")
            }
        "#;
        let mut warnings = Vec::new();
        let m = parse_gradle_module(
            "app",
            "app",
            Path::new("/nonexistent"),
            kts,
            &catalog,
            Path::new("/nonexistent-cache"),
            &mut warnings,
        );
        assert_eq!(m.external_deps, vec!["androidx.core:core-ktx:1.15.0"]);
        assert_eq!(
            m.debug_external_deps,
            vec![
                "androidx.compose.ui:ui-tooling:1.7.8",
                "com.squareup.leakcanary:leakcanary-android:2.14"
            ]
        );
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");

        let rendered = render_rbuild_toml("demo", &[m]);
        assert!(rendered.contains("debug_external_deps = ["));
        let ws = parse_workspace_toml(&rendered, Path::new("/tmp/demo"), Path::new("rbuild.toml"))
            .expect("rendered rbuild.toml parses cleanly");
        let refs: Vec<_> = ws.modules.iter().collect();

        let debug_roots =
            crate::pipeline::collect_external_deps(&refs, crate::config::BuildType::Debug);
        assert!(debug_roots.contains(&"androidx.core:core-ktx:1.15.0".to_string()));
        assert!(debug_roots.contains(&"androidx.compose.ui:ui-tooling:1.7.8".to_string()));
        assert!(
            debug_roots.contains(&"com.squareup.leakcanary:leakcanary-android:2.14".to_string())
        );

        let release_roots =
            crate::pipeline::collect_external_deps(&refs, crate::config::BuildType::Release);
        assert_eq!(release_roots, vec!["androidx.core:core-ktx:1.15.0"]);
    }

    #[test]
    fn imports_compile_sdk_and_build_tools_and_fails_with_sdkmanager_when_missing() {
        let catalog = parse_version_catalog("");
        let kts = r#"
            android {
                namespace = "com.example.sdkpin"
                compileSdk = 35
                buildToolsVersion = "35.0.0"
                defaultConfig {
                    applicationId = "com.example.sdkpin"
                    minSdk = 24
                    targetSdk = 35
                }
            }
        "#;
        let mut warnings = Vec::new();
        let m = parse_gradle_module(
            "app",
            "app",
            Path::new("/nonexistent"),
            kts,
            &catalog,
            Path::new("/nonexistent-cache"),
            &mut warnings,
        );
        assert_eq!(m.compile_sdk.as_deref(), Some("35"));
        assert_eq!(m.build_tools.as_deref(), Some("35.0.0"));
        assert!(
            warnings.is_empty(),
            "unexpected warnings for compileSdk/buildToolsVersion: {warnings:?}"
        );

        let rendered = render_rbuild_toml("sdkpin", &[m]);
        assert!(rendered.contains("compile_sdk = 35"));
        assert!(rendered.contains("build_tools = \"35.0.0\""));
        let ws = parse_workspace_toml(
            &rendered,
            Path::new("/tmp/sdkpin"),
            Path::new("rbuild.toml"),
        )
        .expect("rendered rbuild.toml parses cleanly");
        let (req_plat, req_bt) = crate::config::resolve_project_sdk_requirements(&ws, Some("app"));
        assert_eq!(req_plat.as_deref(), Some("android-35"));
        assert_eq!(req_bt.as_deref(), Some("35.0.0"));

        // Fake SDK containing a newer build-tools (36.0.0) and newer platform (android-36)
        // but missing the project's requested build-tools 35.0.0 and android-35.
        let fake_sdk = std::env::temp_dir().join(format!("rbuild_sdk_pin_{}", std::process::id()));
        let _ = fs::remove_dir_all(&fake_sdk);
        fs::create_dir_all(fake_sdk.join("build-tools/36.0.0")).unwrap();
        fs::create_dir_all(fake_sdk.join("platforms/android-36")).unwrap();
        fs::write(fake_sdk.join("platforms/android-36/android.jar"), b"jar").unwrap();

        let overrides = crate::config::CliOverrides {
            sdk_root: Some(fake_sdk.clone()),
            ..Default::default()
        };
        let bt_err = crate::config::discover_toolchain_for(
            &overrides,
            req_plat.as_deref(),
            req_bt.as_deref(),
        )
        .unwrap_err();
        assert!(
            bt_err.contains("sdkmanager \"build-tools;35.0.0\""),
            "expected sdkmanager build-tools hint, got: {bt_err}"
        );

        fs::create_dir_all(fake_sdk.join("build-tools/35.0.0")).unwrap();
        let plat_err = crate::config::discover_toolchain_for(
            &overrides,
            req_plat.as_deref(),
            req_bt.as_deref(),
        )
        .unwrap_err();
        assert!(
            plat_err.contains("sdkmanager \"platforms;android-35\""),
            "expected sdkmanager platforms hint, got: {plat_err}"
        );
        let _ = fs::remove_dir_all(&fake_sdk);
    }

    #[test]
    fn imports_jvm_target_and_warns_specifically_on_apk_settings() {
        let catalog = parse_version_catalog("");
        let kts = r#"
            android {
                namespace = "com.example.apkcfg"
                kotlinOptions {
                    jvmTarget = "17"
                }
                buildTypes {
                    release {
                        isMinifyEnabled = true
                        isShrinkResources = true
                        proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro", "custom-keep.pro")
                    }
                }
                packaging {
                    resources {
                        excludes += "/META-INF/{AL2.0,LGPL2.1}"
                        excludes += "lib/x86/libunused.so"
                    }
                }
            }
        "#;
        let mut warnings = Vec::new();
        let m = parse_gradle_module(
            "app",
            "app",
            Path::new("/nonexistent"),
            kts,
            &catalog,
            Path::new("/nonexistent-cache"),
            &mut warnings,
        );
        assert_eq!(m.jvm_target.as_deref(), Some("17"));
        assert_eq!(m.proguard_files, vec!["custom-keep.pro".to_string()]);
        assert_eq!(
            m.packaging_excludes,
            vec!["lib/x86/libunused.so".to_string()]
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("isShrinkResources = true") && w.contains("--shrink")),
            "expected specific isShrinkResources warning, got: {warnings:?}"
        );
        assert!(
            !warnings.iter().any(|w| w.contains("custom-keep.pro")),
            "supported custom proguardFile should not warn: {warnings:?}"
        );
        assert!(
            !warnings
                .iter()
                .any(|w| w.contains("custom proguardFile 'proguard-rules.pro'")),
            "should not warn that proguard-rules.pro is ignored: {warnings:?}"
        );
        assert!(
            !warnings.iter().any(|w| w.contains("lib/x86/libunused.so")),
            "supported non-META-INF packaging exclude should not warn: {warnings:?}"
        );
        assert!(
            !warnings
                .iter()
                .any(|w| w.contains("packaging exclude '/META-INF")),
            "should not warn on META-INF exclude: {warnings:?}"
        );

        let rendered = render_rbuild_toml("apkcfg", &[m]);
        assert!(rendered.contains("jvm_target = \"17\""));
        assert!(rendered.contains("proguard_files = [\"custom-keep.pro\"]"));
        assert!(rendered.contains("packaging_excludes = [\"lib/x86/libunused.so\"]"));
        let ws = parse_workspace_toml(
            &rendered,
            Path::new("/tmp/apkcfg"),
            Path::new("rbuild.toml"),
        )
        .expect("rendered rbuild.toml parses cleanly");
        assert_eq!(ws.modules[0].effective_jvm_target(), "17");
        assert_eq!(
            ws.modules[0].proguard_files,
            vec!["custom-keep.pro".to_string()]
        );
        assert_eq!(
            ws.modules[0].packaging_excludes,
            vec!["lib/x86/libunused.so".to_string()]
        );
    }

    #[test]
    fn imports_multiple_proguard_files_and_packaging_excludes_round_trip() {
        let catalog = parse_version_catalog("");
        let kts = r#"
            android {
                namespace = "com.example.multi"
                buildTypes {
                    release {
                        proguardFiles(
                            getDefaultProguardFile("proguard-android-optimize.txt"),
                            "proguard-rules.pro",
                            "keep-models.pro",
                            "rules/extra.pro"
                        )
                        proguardFile("keep-models.pro")
                    }
                }
                packagingOptions {
                    excludes += "/META-INF/LICENSE.md"
                    excludes += "/assets/debug/**"
                    exclude("lib/armeabi-v7a/*.so")
                }
            }
        "#;
        let mut warnings = Vec::new();
        let m = parse_gradle_module(
            "app",
            "app",
            Path::new("/nonexistent"),
            kts,
            &catalog,
            Path::new("/nonexistent-cache"),
            &mut warnings,
        );
        assert_eq!(
            m.proguard_files,
            vec!["keep-models.pro".to_string(), "rules/extra.pro".to_string()]
        );
        assert_eq!(
            m.packaging_excludes,
            vec![
                "assets/debug/**".to_string(),
                "lib/armeabi-v7a/*.so".to_string()
            ]
        );
        assert!(!warnings.iter().any(|w| w.contains("proguardFile")));
        assert!(!warnings.iter().any(|w| w.contains("packaging exclude")));
    }

    #[test]
    fn isolates_release_implementation_and_parses_minor_and_release_fn_compile_sdk() {
        let catalog = parse_version_catalog("");
        let kts = r#"
            android {
                namespace = "com.example.rel"
                compileSdk = release(36, 1)
                defaultConfig {
                    applicationId = "com.example.rel"
                    minSdk = 24
                    targetSdk = 36
                }
            }
            dependencies {
                implementation("androidx.core:core-ktx:1.15.0")
                debugImplementation("com.squareup.leakcanary:leakcanary-android:2.14")
                releaseImplementation("com.squareup.leakcanary:leakcanary-android-no-op:2.14")
                releaseApi("com.example:rel-api:1.0.0")
            }
        "#;
        let mut warnings = Vec::new();
        let m = parse_gradle_module(
            "app",
            "app",
            Path::new("/nonexistent"),
            kts,
            &catalog,
            Path::new("/nonexistent-cache"),
            &mut warnings,
        );
        assert_eq!(m.compile_sdk.as_deref(), Some("36.1"));
        assert_eq!(
            m.release_external_deps,
            vec![
                "com.squareup.leakcanary:leakcanary-android-no-op:2.14",
                "com.example:rel-api:1.0.0"
            ]
        );
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");

        let rendered = render_rbuild_toml("rel", &[m]);
        assert!(rendered.contains("compile_sdk = \"36.1\""));
        assert!(rendered.contains("release_external_deps = ["));
        let ws = parse_workspace_toml(&rendered, Path::new("/tmp/rel"), Path::new("rbuild.toml"))
            .expect("rendered rbuild.toml parses cleanly");
        let refs: Vec<_> = ws.modules.iter().collect();

        let debug_roots =
            crate::pipeline::collect_external_deps(&refs, crate::config::BuildType::Debug);
        assert!(
            debug_roots.contains(&"com.squareup.leakcanary:leakcanary-android:2.14".to_string())
        );
        assert!(!debug_roots
            .contains(&"com.squareup.leakcanary:leakcanary-android-no-op:2.14".to_string()));
        assert!(!debug_roots.contains(&"com.example:rel-api:1.0.0".to_string()));

        let release_roots =
            crate::pipeline::collect_external_deps(&refs, crate::config::BuildType::Release);
        assert!(
            !release_roots.contains(&"com.squareup.leakcanary:leakcanary-android:2.14".to_string())
        );
        assert!(release_roots
            .contains(&"com.squareup.leakcanary:leakcanary-android-no-op:2.14".to_string()));
        assert!(release_roots.contains(&"com.example:rel-api:1.0.0".to_string()));

        let (req_plat, _) = crate::config::resolve_project_sdk_requirements(&ws, Some("app"));
        assert_eq!(req_plat.as_deref(), Some("android-36.1"));

        // Verify library > app compileSdk warning
        let mut lib_mod = ws.modules[0].clone();
        lib_mod.name = "lib".to_string();
        lib_mod.compile_sdk = Some("37".to_string());
        let app_mod = &ws.modules[0];
        let mismatch =
            crate::config::check_library_compile_sdk_mismatch(app_mod, &[&lib_mod, app_mod]);
        assert_eq!(mismatch.len(), 1);
        assert!(mismatch[0].contains("37") && mismatch[0].contains("36.1"));

        // Also check single-arg release(36) and quoted "36.1"
        assert_eq!(
            parse_compile_sdk_gradle("compileSdk = release(36)").as_deref(),
            Some("36")
        );
        assert_eq!(
            parse_compile_sdk_gradle("compileSdk = \"36.1\"").as_deref(),
            Some("36.1")
        );
    }

    #[test]
    fn imports_android_stl_argument_into_c_stl() {
        let gradle = r#"
            plugins { id("com.android.application") }
            android {
                namespace = "com.example.nativeapp"
                compileSdk = 36
                defaultConfig {
                    applicationId = "com.example.nativeapp"
                    minSdk = 24
                    targetSdk = 36
                    externalNativeBuild {
                        cmake {
                            arguments("-DANDROID_STL=c++_shared")
                        }
                    }
                }
            }
        "#;
        let mut warnings = Vec::new();
        let cat = Catalog::default();
        let m = parse_gradle_module(
            "app",
            ".",
            Path::new("/tmp/nativeapp"),
            gradle,
            &cat,
            Path::new("/tmp/cache"),
            &mut warnings,
        );
        assert_eq!(m.c_stl.as_deref(), Some("c++_shared"));
        let rendered = render_rbuild_toml("nativeapp", &[m]);
        assert!(rendered.contains("c_stl = \"c++_shared\""));
        let ws = parse_workspace_toml(
            &rendered,
            Path::new("/tmp/nativeapp"),
            Path::new("rbuild.toml"),
        )
        .unwrap();
        assert_eq!(ws.modules[0].c_stl, crate::config::CppStl::Shared);
    }

    #[test]
    fn imports_hilt_plugin_and_deps_into_bytecode_transforms_with_guidance() {
        let gradle = r#"
            plugins {
                id("com.android.application")
                id("com.google.dagger.hilt.android")
            }
            android {
                namespace = "com.example.hiltapp"
                compileSdk = 36
                defaultConfig {
                    applicationId = "com.example.hiltapp"
                    minSdk = 24
                    targetSdk = 36
                }
            }
            dependencies {
                implementation("com.google.dagger:hilt-android:2.55")
                ksp("com.google.dagger:hilt-compiler:2.55")
            }
        "#;
        let mut warnings = Vec::new();
        let cat = Catalog::default();
        let m = parse_gradle_module(
            "app",
            ".",
            Path::new("/tmp/hiltapp"),
            gradle,
            &cat,
            Path::new("/tmp/cache"),
            &mut warnings,
        );
        assert_eq!(m.bytecode_transforms, vec!["hilt".to_string()]);
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("bytecode_transforms = [\"hilt\"]")),
            "expected Hilt guidance warning, got: {warnings:?}"
        );

        let rendered = render_rbuild_toml("hiltapp", &[m]);
        assert!(rendered.contains("bytecode_transforms = [\"hilt\"]"));
        let ws = parse_workspace_toml(
            &rendered,
            Path::new("/tmp/hiltapp"),
            Path::new("rbuild.toml"),
        )
        .unwrap();
        assert_eq!(ws.modules[0].bytecode_transforms, vec!["hilt".to_string()]);
    }

    #[test]
    fn imports_groovy_view_binding_block_and_warns_on_data_binding_layout() {
        let base = std::env::temp_dir().join("rbuild_test_import_vb");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("src/main/res/layout")).unwrap();
        fs::write(
            base.join("src/main/res/layout/item_row.xml"),
            "<layout><LinearLayout /></layout>",
        )
        .unwrap();
        let groovy = r#"
            plugins { id 'com.android.application' }
            android {
                namespace 'com.example.vb'
                compileSdk 36
                defaultConfig {
                    applicationId 'com.example.vb'
                }
                viewBinding {
                    enabled = true
                }
            }
        "#;
        let mut warnings = Vec::new();
        let cat = Catalog::default();
        let m = parse_gradle_module("app", ".", &base, groovy, &cat, &base, &mut warnings);
        assert!(m.view_binding);
        assert!(warnings.iter().any(|w| w.contains("Data Binding <layout>")));
        let rendered = render_rbuild_toml("vb", &[m]);
        assert!(rendered.contains("view_binding = true"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn imports_quoted_ksp_and_variant_configurations() {
        let catalog = parse_version_catalog(
            r#"
            [versions]
            room = "2.7.0"
            moshi = "1.15.2"
            [libraries]
            androidx-room-compiler = { group = "androidx.room", name = "room-compiler", version.ref = "room" }
            moshi-kotlin-codegen = { group = "com.squareup.moshi", name = "moshi-kotlin-codegen", version.ref = "moshi" }
            "#,
        );
        let app_kts = r#"
            plugins { id("com.android.application") }
            android {
                namespace = "com.example.quoted"
                compileSdk = 36
                defaultConfig {
                    applicationId = "com.example.quoted"
                    minSdk = 24
                    targetSdk = 36
                }
            }
            dependencies {
                "implementation"("androidx.core:core-ktx:1.15.0")
                "debugImplementation"("com.squareup.leakcanary:leakcanary-android:2.14")
                "ksp"(libs.androidx.room.compiler)
                "ksp"(libs.moshi.kotlin.codegen)
                "ksp"("com.google.devtools.ksp:symbol-processing-api:2.3.16")
            }
        "#;
        let mut warnings = Vec::new();
        let m = parse_gradle_module(
            "app",
            ".",
            Path::new("/nonexistent"),
            app_kts,
            &catalog,
            Path::new("/nonexistent-cache"),
            &mut warnings,
        );
        assert_eq!(
            m.external_deps,
            vec!["androidx.core:core-ktx:1.15.0".to_string()]
        );
        assert_eq!(
            m.debug_external_deps,
            vec!["com.squareup.leakcanary:leakcanary-android:2.14".to_string()]
        );
        assert_eq!(
            m.ksp_deps,
            vec![
                "androidx.room:room-compiler:2.7.0".to_string(),
                "com.squareup.moshi:moshi-kotlin-codegen:1.15.2".to_string(),
                "com.google.devtools.ksp:symbol-processing-api:2.3.16".to_string()
            ]
        );
        assert!(
            !m.external_deps
                .iter()
                .any(|d| d.contains("room-compiler") || d.contains("moshi-kotlin-codegen")),
            "ksp processors leaked into external_deps: {:?}",
            m.external_deps
        );
        assert!(
            !warnings.iter().any(|w| w.contains("unhandled KSP")),
            "unexpected KSP warning: {warnings:?}"
        );

        let rendered = render_rbuild_toml("quoted", &[m]);
        assert!(rendered.contains(
            "ksp_deps = [\"androidx.room:room-compiler:2.7.0\", \"com.squareup.moshi:moshi-kotlin-codegen:1.15.2\", \"com.google.devtools.ksp:symbol-processing-api:2.3.16\"]"
        ));
        assert!(rendered.contains(
            "debug_external_deps = [\"com.squareup.leakcanary:leakcanary-android:2.14\"]"
        ));
    }

    #[test]
    fn classifies_import_warnings_by_apk_impact() {
        let apk_changers = [
            ":app: signingConfigs 'release' missing storeFile or keyAlias (ignored)",
            ":app: unresolved catalog alias 'libs.missing'",
            ":app: unsupported setting 'buildConfig = false' (ignored)",
            ":app: unsupported setting 'apply from' (ignored)",
            ":app: detected 2 Data Binding <layout> XML file(s) (unsupported — convert to View Binding or Compose)",
            ":app: Hilt detected — enabled bytecode_transforms = [\"hilt\"] (replaces Hilt Gradle ASM plugin; ensure com.google.dagger:hilt-compiler is in ksp_deps instead of kapt)",
            ":app: per-dependency exclude imported as module-wide exclude",
            ":app: could not resolve BOM com.example:bom:1.0: network error",
            ":app: could not parse numeric compileSdk (using highest installed platform unless set in rbuild.toml)",
        ];
        for warning in apk_changers {
            assert!(
                import_warning_changes_apk(warning),
                "expected APK-affecting warning: {warning}"
            );
        }

        let harmless = [
            "skipped :benchmark (not an Android module)",
            "skipped :docs (no build.gradle[.kts] found)",
            ":app: resolved BOM androidx.compose:compose-bom:2025.01.00 (42 managed artifacts)",
            ":app: isShrinkResources = true runs automatically with --shrink on build-tools 36+ (no separate flag)",
            ":app: unsupported setting 'testInstrumentationRunner' (ignored)",
            ":app: unsupported setting 'testImplementation' (ignored)",
            ":app: unsupported setting 'lint' (ignored)",
            ":app: unsupported setting 'publishing' (ignored)",
        ];
        for warning in harmless {
            assert!(
                !import_warning_changes_apk(warning),
                "expected harmless warning: {warning}"
            );
        }
    }
}
