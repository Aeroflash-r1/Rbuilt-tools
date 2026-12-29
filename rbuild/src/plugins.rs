use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::cas::CasCache;
use crate::config::{ModuleConfig, Toolchain, WorkspaceConfig};
use crate::json::{parse_json, JsonValue};
use crate::ndk::{probe_ndk, NdkHostCompat, NdkProbe};
use crate::resolver::resolve_dependencies_offline_for_host;
use crate::ui::format_command_failure;
use crate::versions::{ecosystem_versions, user_config_dir, write_file_atomic};

/// Where a declarative plugin pack was discovered from.
/// Project-local packs live in the (potentially untrusted) project tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PluginSource {
    #[default]
    UserConfig,
    EnvDir,
    ProjectLocal,
}

/// Declarative plugin pack loaded from `rbuild-plugin.toml`.
///
/// Plugins live in `<project>/plugins/<id>/`, `$RBUILD_PLUGINS_DIR/<id>/`, or
/// `~/.config/rbuild/plugins/<id>/` and bundle compiler plugins, Maven deps, KSP processors,
/// and lifecycle hooks into one reusable ID enabled via `compiler_plugins = ["<id>"]`.
#[derive(Debug, Clone, Default)]
pub struct PluginManifest {
    pub id: String,
    pub version: String,
    pub description: String,
    pub min_rbuild_version: Option<String>,
    pub compiler_plugins: Vec<String>,
    pub plugin_args: Vec<String>,
    pub external_deps: Vec<String>,
    pub ksp_deps: Vec<String>,
    pub pre_build: Vec<String>,
    pub post_build: Vec<String>,
    pub bytecode_transforms: Vec<String>,
    pub plugin_dir: PathBuf,
    pub source: PluginSource,
}

impl PluginManifest {
    fn expand_vars(&self, s: &str) -> String {
        s.replace("${PLUGIN_DIR}", &self.plugin_dir.display().to_string())
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_toml_string(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    let inner = s
        .strip_prefix('"')
        .and_then(|x| x.strip_suffix('"'))
        .ok_or_else(|| format!("expected double-quoted string, got '{s}'"))?;
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

fn parse_toml_string_array(raw: &str) -> Result<Vec<String>, String> {
    let s = raw.trim();
    let inner = s
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .ok_or_else(|| format!("expected string array '[...]', got '{s}'"))?
        .trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut in_quotes = false;
    let mut escaped = false;
    let mut start = 0usize;
    for (idx, ch) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => escaped = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                let item = inner[start..idx].trim();
                if !item.is_empty() {
                    out.push(parse_toml_string(item)?);
                }
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        out.push(parse_toml_string(tail)?);
    }
    Ok(out)
}

/// Parses a declarative `rbuild-plugin.toml` manifest. Unknown keys are ignored for
/// forward compatibility with future `rbuild` releases.
pub fn parse_plugin_manifest(raw: &str, plugin_dir: &Path) -> Result<PluginManifest, String> {
    let mut pm = PluginManifest {
        plugin_dir: plugin_dir.to_path_buf(),
        ..PluginManifest::default()
    };
    let mut section = String::new();
    let mut pending_key: Option<String> = None;
    let mut pending_buf = String::new();

    for line in raw.lines() {
        let trimmed = strip_toml_comment(line).trim();
        if trimmed.is_empty() {
            continue;
        }
        let (key, val_owned) = if let Some(pk) = pending_key.take() {
            pending_buf.push(' ');
            pending_buf.push_str(trimmed);
            if trimmed.contains(']') {
                (pk, std::mem::take(&mut pending_buf))
            } else {
                pending_key = Some(pk);
                continue;
            }
        } else {
            if let Some(sec) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                section = sec.trim().to_ascii_lowercase();
                continue;
            }
            let Some((k, v)) = trimmed.split_once('=') else {
                continue;
            };
            let k = k.trim().to_string();
            let v = v.trim();
            if v.starts_with('[') && !v.contains(']') {
                pending_key = Some(k);
                pending_buf = v.to_string();
                continue;
            }
            (k, v.to_string())
        };

        let val = val_owned.trim();
        match (section.as_str(), key.as_str()) {
            ("" | "plugin", "id") => pm.id = parse_toml_string(val)?,
            ("" | "plugin", "version") => pm.version = parse_toml_string(val)?,
            ("" | "plugin", "description") => pm.description = parse_toml_string(val)?,
            ("" | "plugin", "min_rbuild_version") => {
                let s = parse_toml_string(val)?;
                if !s.is_empty() {
                    pm.min_rbuild_version = Some(s);
                }
            }
            ("" | "plugin" | "compiler", "compiler_plugins") => {
                pm.compiler_plugins = parse_toml_string_array(val)?;
            }
            ("" | "plugin" | "compiler", "plugin_args") => {
                pm.plugin_args = parse_toml_string_array(val)?;
            }
            ("" | "plugin" | "deps" | "dependencies", "external_deps") => {
                pm.external_deps = parse_toml_string_array(val)?;
            }
            ("" | "plugin" | "deps" | "dependencies", "ksp_deps") => {
                pm.ksp_deps = parse_toml_string_array(val)?;
            }
            ("" | "plugin" | "hooks", "pre_build") => {
                pm.pre_build = parse_toml_string_array(val)?;
            }
            ("" | "plugin" | "hooks", "post_build") => {
                pm.post_build = parse_toml_string_array(val)?;
            }
            ("" | "plugin" | "compiler" | "hooks" | "bytecode", "bytecode_transforms") => {
                pm.bytecode_transforms = parse_toml_string_array(val)?;
            }
            _ => {}
        }
    }

    if pending_key.is_some() {
        return Err(format!(
            "unterminated array in {}/rbuild-plugin.toml",
            plugin_dir.display()
        ));
    }
    if pm.id.trim().is_empty() {
        if let Some(dir_name) = plugin_dir.file_name().and_then(|s| s.to_str()) {
            pm.id = dir_name.to_string();
        }
    }
    if pm.id.trim().is_empty() {
        return Err(format!(
            "plugin manifest at {}/rbuild-plugin.toml is missing 'id'",
            plugin_dir.display()
        ));
    }
    if pm.version.trim().is_empty() {
        pm.version = "0.1.0".to_string();
    }
    Ok(pm)
}

fn insert_plugin_manifest(
    pm: PluginManifest,
    out: &mut BTreeMap<String, PluginManifest>,
    warnings: &mut Vec<String>,
) {
    let id = pm.id.to_ascii_lowercase();
    if pm.source == PluginSource::ProjectLocal {
        if let Some(prev) = out.get(&id) {
            if prev.source != PluginSource::ProjectLocal {
                let prev_label = match prev.source {
                    PluginSource::UserConfig => "user config",
                    PluginSource::EnvDir => "RBUILD_PLUGINS_DIR",
                    PluginSource::ProjectLocal => "project-local",
                };
                warnings.push(format!(
                    "project-local plugin '{}' ({}) shadows global plugin '{}' from {} ({})",
                    pm.id,
                    pm.plugin_dir.display(),
                    prev.id,
                    prev_label,
                    prev.plugin_dir.display()
                ));
            }
        }
    }
    out.insert(id, pm);
}

fn scan_plugin_root(
    root: &Path,
    source: PluginSource,
    out: &mut BTreeMap<String, PluginManifest>,
    warnings: &mut Vec<String>,
) {
    if !root.is_dir() {
        return;
    }
    let direct = root.join("rbuild-plugin.toml");
    if direct.is_file() {
        if let Ok(raw) = fs::read_to_string(&direct) {
            if let Ok(mut pm) = parse_plugin_manifest(&raw, root) {
                pm.source = source;
                insert_plugin_manifest(pm, out, warnings);
            }
        }
        return;
    }
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    for dir in dirs {
        let mf = dir.join("rbuild-plugin.toml");
        if mf.is_file() {
            if let Ok(raw) = fs::read_to_string(&mf) {
                if let Ok(mut pm) = parse_plugin_manifest(&raw, &dir) {
                    pm.source = source;
                    insert_plugin_manifest(pm, out, warnings);
                }
            }
        }
    }
}

/// Discovers declarative `rbuild-plugin.toml` packs from user config, `$RBUILD_PLUGINS_DIR`,
/// and `<project_dir>/plugins/` (later sources override earlier ones with the same ID).
/// Also returns warnings, e.g. when a project-local pack shadows a global plugin ID.
pub fn discover_declarative_plugins_with_warnings(
    project_dir: &Path,
) -> (BTreeMap<String, PluginManifest>, Vec<String>) {
    let mut found = BTreeMap::new();
    let mut warnings = Vec::new();
    if let Some(cfg_dir) = user_config_dir() {
        scan_plugin_root(
            &cfg_dir.join("plugins"),
            PluginSource::UserConfig,
            &mut found,
            &mut warnings,
        );
    }
    if let Some(env_dirs) = std::env::var_os("RBUILD_PLUGINS_DIR") {
        for p in std::env::split_paths(&env_dirs) {
            scan_plugin_root(&p, PluginSource::EnvDir, &mut found, &mut warnings);
        }
    }
    scan_plugin_root(
        &project_dir.join("plugins"),
        PluginSource::ProjectLocal,
        &mut found,
        &mut warnings,
    );
    (found, warnings)
}

/// Discovers declarative `rbuild-plugin.toml` packs (see `discover_declarative_plugins_with_warnings`).
pub fn discover_declarative_plugins(project_dir: &Path) -> BTreeMap<String, PluginManifest> {
    discover_declarative_plugins_with_warnings(project_dir).0
}

fn push_unique(dst: &mut Vec<String>, item: String) {
    if !item.trim().is_empty() && !dst.contains(&item) {
        dst.push(item);
    }
}

/// Expands declarative plugin pack IDs listed in module `compiler_plugins` into concrete
/// `external_deps`, `ksp_deps`, `compiler_plugins`, `plugin_args`, `pre_build`, and `post_build`.
///
/// Executable entries from project-local packs (`<project>/plugins/*`: `pre_build`/`post_build`
/// shell hooks and non-builtin `bytecode_transforms` shell commands) are skipped unless
/// `allow_local_hooks` is true (CLI `--allow-hooks`). Skipped entries are reported as warnings.
/// Returns `(expanded workspace, warnings)`.
pub fn expand_workspace_plugins_with_options(
    ws: &WorkspaceConfig,
    project_dir: &Path,
    allow_local_hooks: bool,
) -> (WorkspaceConfig, Vec<String>) {
    let (packs, mut warnings) = discover_declarative_plugins_with_warnings(project_dir);
    if packs.is_empty() {
        return (ws.clone(), warnings);
    }
    let mut expanded = ws.clone();
    for m in &mut expanded.modules {
        let mut new_cp = Vec::new();
        for entry in &m.compiler_plugins {
            let key = entry.trim().to_ascii_lowercase();
            if let Some(pack) = packs.get(&key) {
                let gate_exec = pack.source == PluginSource::ProjectLocal && !allow_local_hooks;
                for dep in &pack.external_deps {
                    push_unique(&mut m.external_deps, pack.expand_vars(dep));
                }
                for kd in &pack.ksp_deps {
                    push_unique(&mut m.ksp_deps, pack.expand_vars(kd));
                }
                for cp in &pack.compiler_plugins {
                    push_unique(&mut new_cp, pack.expand_vars(cp));
                }
                for pa in &pack.plugin_args {
                    push_unique(&mut m.plugin_args, pack.expand_vars(pa));
                }
                for h in &pack.pre_build {
                    let expanded_h = pack.expand_vars(h);
                    if gate_exec {
                        warnings.push(format!(
                            "project-local plugin '{}' pre_build hook skipped (pass --allow-hooks to run): {}",
                            pack.id, expanded_h
                        ));
                    } else {
                        m.pre_build.push(expanded_h);
                    }
                }
                for h in &pack.post_build {
                    let expanded_h = pack.expand_vars(h);
                    if gate_exec {
                        warnings.push(format!(
                            "project-local plugin '{}' post_build hook skipped (pass --allow-hooks to run): {}",
                            pack.id, expanded_h
                        ));
                    } else {
                        m.post_build.push(expanded_h);
                    }
                }
                for bt in &pack.bytecode_transforms {
                    let expanded_bt = pack.expand_vars(bt);
                    let is_builtin_transform = expanded_bt.trim().eq_ignore_ascii_case("hilt");
                    if gate_exec && !is_builtin_transform {
                        warnings.push(format!(
                            "project-local plugin '{}' bytecode transform skipped (pass --allow-hooks to run): {}",
                            pack.id, expanded_bt
                        ));
                    } else {
                        push_unique(&mut m.bytecode_transforms, expanded_bt);
                    }
                }
            } else {
                push_unique(&mut new_cp, entry.clone());
            }
        }
        m.compiler_plugins = new_cp;
    }
    (expanded, warnings)
}

/// Expands plugin packs with project-local hooks/transforms disabled (the safe default).
pub fn expand_workspace_plugins(ws: &WorkspaceConfig, project_dir: &Path) -> WorkspaceConfig {
    expand_workspace_plugins_with_options(ws, project_dir, false).0
}

/// Scaffolds a reusable declarative plugin pack at `<project_dir>/plugins/<id>/`.
pub fn scaffold_plugin(project_dir: &Path, raw_id: &str, force: bool) -> Result<PathBuf, String> {
    let id = raw_id.trim().to_ascii_lowercase();
    if id.is_empty()
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(format!(
            "invalid plugin id '{raw_id}' (use lowercase letters, digits, '-' or '_')"
        ));
    }
    let plugin_dir = project_dir.join("plugins").join(&id);
    let manifest_path = plugin_dir.join("rbuild-plugin.toml");
    if manifest_path.exists() && !force {
        return Err(format!(
            "plugin '{}' already exists at {} (pass --force to overwrite)",
            id,
            manifest_path.display()
        ));
    }
    let hook_path = plugin_dir.join("scripts").join("hook.sh");
    let manifest = format!(
        r#"# Declarative rbuild plugin pack — enable in rbuild.toml with:
#   compiler_plugins = ["{id}"]
[plugin]
id = "{id}"
version = "0.1.0"
description = "Custom rbuild plugin pack '{id}'"
min_rbuild_version = "{}"

[compiler]
# Built-in names (e.g. "allopen"), local JARs ("${{PLUGIN_DIR}}/lib/my.jar"),
# or Maven coordinates ("group:artifact:version").
compiler_plugins = []
plugin_args = []

[dependencies]
external_deps = []
ksp_deps = []

[hooks]
# ${{PLUGIN_DIR}} expands to this plugin's absolute directory.
pre_build = ["sh ${{PLUGIN_DIR}}/scripts/hook.sh pre"]
post_build = []

[bytecode]
# Optional opt-in .class transforms ("hilt" or custom shell command using RBUILD_CLASSES_IN/OUT).
# bytecode_transforms = []
"#,
        env!("CARGO_PKG_VERSION")
    );
    let hook = r#"#!/bin/sh
set -eu
PHASE="${1:-pre}"
echo "[plugin] phase=${PHASE} module=${RBUILD_MODULE:-unknown} variant=${RBUILD_VARIANT:-unknown}"
"#;
    write_file_atomic(&manifest_path, manifest.as_bytes())?;
    write_file_atomic(&hook_path, hook.as_bytes())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(&hook_path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o755);
            let _ = fs::set_permissions(&hook_path, perms);
        }
    }
    Ok(plugin_dir)
}

#[derive(Debug, Clone, Copy)]
pub struct BuiltinPluginSpec {
    pub id: &'static str,
    pub jars: &'static [&'static str],
    pub runtime_jars: &'static [&'static str],
    pub description: &'static str,
}

pub const BUILTIN_COMPILER_PLUGINS: &[BuiltinPluginSpec] = &[
    BuiltinPluginSpec {
        id: "compose",
        jars: &["compose-compiler-plugin.jar"],
        runtime_jars: &[],
        description: "Jetpack Compose compiler plugin (Kotlin 2.0+ bundled)",
    },
    BuiltinPluginSpec {
        id: "serialization",
        jars: &[
            "kotlinx-serialization-compiler-plugin.jar",
            "kotlin-serialization-compiler-plugin.jar",
        ],
        runtime_jars: &[],
        description: "kotlinx.serialization @Serializable codegen plugin",
    },
    BuiltinPluginSpec {
        id: "parcelize",
        jars: &["parcelize-compiler.jar"],
        runtime_jars: &["parcelize-runtime.jar"],
        description: "Kotlin @Parcelize Android Parcelable generator",
    },
    BuiltinPluginSpec {
        id: "allopen",
        jars: &["allopen-compiler-plugin.jar"],
        runtime_jars: &[],
        description: "Kotlin All-Open compiler plugin (configure via plugin_args)",
    },
    BuiltinPluginSpec {
        id: "noarg",
        jars: &["noarg-compiler-plugin.jar"],
        runtime_jars: &[],
        description: "Kotlin No-Arg constructor compiler plugin",
    },
    BuiltinPluginSpec {
        id: "sam-with-receiver",
        jars: &["sam-with-receiver-compiler-plugin.jar"],
        runtime_jars: &[],
        description: "Kotlin SAM-with-receiver compiler plugin",
    },
    BuiltinPluginSpec {
        id: "atomicfu",
        jars: &["atomicfu-compiler-plugin.jar"],
        runtime_jars: &[],
        description: "kotlinx.atomicfu compiler transformer plugin",
    },
    BuiltinPluginSpec {
        id: "lombok",
        jars: &["lombok-compiler-plugin.jar"],
        runtime_jars: &[],
        description: "Kotlin Lombok interoperability compiler plugin",
    },
    BuiltinPluginSpec {
        id: "assignment",
        jars: &["assignment-compiler-plugin.jar"],
        runtime_jars: &[],
        description: "Kotlin overloaded assignment (=) compiler plugin",
    },
    BuiltinPluginSpec {
        id: "power-assert",
        jars: &["power-assert-compiler-plugin.jar"],
        runtime_jars: &[],
        description: "Kotlin Power-Assert diagrammed assertions plugin",
    },
];

pub fn find_builtin_plugin(name: &str) -> Option<&'static BuiltinPluginSpec> {
    let norm = name.trim().to_ascii_lowercase();
    BUILTIN_COMPILER_PLUGINS.iter().find(|spec| {
        spec.id == norm
            || (norm == "kotlin-parcelize" && spec.id == "parcelize")
            || (norm == "kotlin-allopen" && spec.id == "allopen")
            || (norm == "kotlin-noarg" && spec.id == "noarg")
            || (norm == "kotlin-serialization" && spec.id == "serialization")
    })
}

/// Scans `kotlinc/lib/` for bundled Kotlin compiler plugin JARs and runtime companions.
pub fn discover_kotlinc_plugins(lib_dir: &Path) -> BTreeMap<String, PathBuf> {
    let mut found = BTreeMap::new();
    for spec in BUILTIN_COMPILER_PLUGINS {
        for jar_name in spec.jars {
            let p = lib_dir.join(jar_name);
            if p.is_file() {
                found.insert(spec.id.to_string(), p);
                break;
            }
        }
        for rt_name in spec.runtime_jars {
            let p = lib_dir.join(rt_name);
            if p.is_file() {
                found.insert(format!("{}:runtime", spec.id), p);
                break;
            }
        }
    }
    found
}

#[derive(Debug, Clone, Default)]
pub struct ResolvedCompilerPlugins {
    pub plugin_jars: Vec<PathBuf>,
    pub runtime_jars: Vec<PathBuf>,
    pub plugin_args: Vec<String>,
    pub tags: Vec<String>,
}

/// Resolves built-in plugins (`parcelize = true`, `compiler_plugins = [...]`), local `.jar` plugins,
/// and Maven-coordinated compiler plugins (`group:artifact:version`) into `-Xplugin=` inputs.
pub fn resolve_module_compiler_plugins(
    module: &ModuleConfig,
    project_dir: &Path,
    toolchain: &Toolchain,
    cas: &CasCache,
    existing_dep_jars: &[PathBuf],
    offline: bool,
) -> Result<ResolvedCompilerPlugins, String> {
    let mut out = ResolvedCompilerPlugins::default();
    let mut maven_coords = Vec::new();
    let mut wanted: Vec<String> = module.compiler_plugins.clone();

    if module.parcelize && !wanted.iter().any(|w| w.eq_ignore_ascii_case("parcelize")) {
        wanted.push("parcelize".to_string());
    }

    for entry in &wanted {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(spec) = find_builtin_plugin(trimmed) {
            if matches!(spec.id, "compose" | "serialization") {
                // Handled by dedicated `compose` / `serialization` flags so options stay consistent.
                continue;
            }
            let jar_path = toolchain.compiler_plugins.get(spec.id).ok_or_else(|| {
                format!(
                    "module '{}' requests compiler plugin '{}', but {} was not found next to kotlinc",
                    module.name,
                    spec.id,
                    spec.jars.join(" / ")
                )
            })?;
            if !out.plugin_jars.contains(jar_path) {
                out.plugin_jars.push(jar_path.clone());
                out.tags.push(format!("+{}", spec.id));
            }
            if let Some(rt_jar) = toolchain
                .compiler_plugins
                .get(&format!("{}:runtime", spec.id))
            {
                let already_present = existing_dep_jars.iter().any(|j| {
                    let fname = j
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    fname.contains("parcelize-runtime")
                });
                if !already_present && !out.runtime_jars.contains(rt_jar) {
                    out.runtime_jars.push(rt_jar.clone());
                }
            }
        } else if looks_like_maven_coord(trimmed) {
            if !maven_coords.contains(&trimmed.to_string()) {
                maven_coords.push(trimmed.to_string());
            }
        } else {
            let p = Path::new(trimmed);
            let resolved = if p.is_absolute() {
                p.to_path_buf()
            } else {
                project_dir.join(p)
            };
            if !resolved.is_file() {
                return Err(format!(
                    "module '{}' compiler plugin JAR not found: {}",
                    module.name,
                    resolved.display()
                ));
            }
            if !out.plugin_jars.contains(&resolved) {
                let short = resolved
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("plugin");
                out.plugin_jars.push(resolved.clone());
                out.tags.push(format!("+{short}"));
            }
        }
    }

    if !maven_coords.is_empty() {
        let lockfile = project_dir.join(format!("rbuild-plugins-{}.lock", module.name));
        let resolved = resolve_dependencies_offline_for_host(
            &maven_coords,
            &module.repos,
            cas.root(),
            &lockfile,
            &toolchain.kotlinc_fingerprint,
            offline,
        )?;
        let mut pushed_jar = false;
        for art in &resolved {
            if art.ext == "jar" && !out.plugin_jars.contains(&art.local_path) {
                out.plugin_jars.push(art.local_path.clone());
                pushed_jar = true;
            }
        }
        if !pushed_jar {
            return Err(format!(
                "module '{}' compiler plugin coordinate(s) {:?} resolved no JAR files",
                module.name, maven_coords
            ));
        }
        out.tags.push(format!("+{}plug", maven_coords.len()));
    }

    for arg in &module.plugin_args {
        let t = arg.trim();
        if !t.is_empty() {
            out.plugin_args.push(t.to_string());
        }
    }

    Ok(out)
}

pub fn looks_like_maven_coord(s: &str) -> bool {
    !s.contains('/')
        && !s.contains('\\')
        && !s.ends_with(".jar")
        && s.split(':').filter(|p| !p.is_empty()).count() >= 3
}

pub fn append_resolved_plugin_args(args: &mut Vec<String>, resolved: &ResolvedCompilerPlugins) {
    for jar in &resolved.plugin_jars {
        args.push(format!("-Xplugin={}", jar.display()));
    }
    for pa in &resolved.plugin_args {
        args.push("-P".to_string());
        args.push(pa.clone());
    }
}

/// Runs `pre_build` or `post_build` shell hooks with normalized `RBUILD_*` environment variables.
#[allow(clippy::too_many_arguments)]
pub fn run_build_hooks(
    phase: &str,
    commands: &[String],
    project_dir: &Path,
    out_dir: &Path,
    module_name: &str,
    variant_label: &str,
    build_type: &str,
    application_id: &str,
    artifact: Option<&Path>,
) -> Result<(), String> {
    for (idx, raw_cmd) in commands.iter().enumerate() {
        let trimmed = raw_cmd.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg(trimmed)
            .current_dir(project_dir)
            .env("RBUILD_PROJECT_DIR", project_dir)
            .env("RBUILD_OUT_DIR", out_dir)
            .env("RBUILD_MODULE", module_name)
            .env("RBUILD_VARIANT", variant_label)
            .env("RBUILD_BUILD_TYPE", build_type)
            .env("RBUILD_APPLICATION_ID", application_id);
        if let Some(art) = artifact {
            cmd.env("RBUILD_ARTIFACT", art);
        }
        let label = format!("hook {phase}#{}", idx + 1);
        let output = cmd
            .output()
            .map_err(|e| format!("{label} failed to spawn sh: {e}"))?;
        if !output.status.success() {
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return Err(format_command_failure(
                &label,
                &output.status.to_string(),
                &combined,
                Some(out_dir),
            ));
        }
    }
    Ok(())
}

/// Locates `google-services.json` for a module when `google_services` is enabled.
pub fn resolve_google_services_json(module: &ModuleConfig, project_dir: &Path) -> Option<PathBuf> {
    if let Some(ref p) = module.google_services_json {
        return Some(p.clone());
    }
    if !module.google_services {
        return None;
    }
    let module_root = module
        .manifest
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .unwrap_or(project_dir);
    let candidates = [
        module_root.join("google-services.json"),
        project_dir.join("google-services.json"),
    ];
    for c in candidates {
        if c.is_file() {
            return Some(c);
        }
    }
    Some(module_root.join("google-services.json"))
}

/// Parses `google-services.json` and emits Android `values.xml` resources matching `package_name`.
pub fn generate_google_services_xml(
    json_path: &Path,
    package_name: &str,
) -> Result<String, String> {
    let raw = fs::read_to_string(json_path)
        .map_err(|e| format!("failed to read {}: {e}", json_path.display()))?;
    let root = parse_json(&raw).map_err(|e| format!("invalid {}: {e}", json_path.display()))?;

    let project_info = root.get("project_info");
    let clients = root
        .get("client")
        .and_then(|v| v.as_array())
        .ok_or_else(|| format!("{}: missing 'client' array", json_path.display()))?;

    let mut available_pkgs = Vec::new();
    let mut matched: Option<&JsonValue> = None;
    for client in clients {
        if let Some(pkg) = client
            .get("client_info")
            .and_then(|ci| ci.get("android_client_info"))
            .and_then(|ai| ai.get_str("package_name"))
        {
            available_pkgs.push(pkg.to_string());
            if pkg == package_name {
                matched = Some(client);
                break;
            }
        }
    }
    let client = matched.ok_or_else(|| {
        format!(
            "{}: no client matches package_name '{}' (found: {})",
            json_path.display(),
            package_name,
            if available_pkgs.is_empty() {
                "<none>".to_string()
            } else {
                available_pkgs.join(", ")
            }
        )
    })?;

    let mut entries: Vec<(&'static str, String)> = Vec::new();
    if let Some(pi) = project_info {
        if let Some(v) = pi.get_str("firebase_url") {
            entries.push(("firebase_database_url", v.to_string()));
        }
        if let Some(v) = pi.get_str("project_number") {
            entries.push(("gcm_defaultSenderId", v.to_string()));
        }
        if let Some(v) = pi.get_str("project_id") {
            entries.push(("project_id", v.to_string()));
        }
        if let Some(v) = pi.get_str("storage_bucket") {
            entries.push(("google_storage_bucket", v.to_string()));
        }
    }

    if let Some(app_id) = client
        .get("client_info")
        .and_then(|ci| ci.get_str("mobilesdk_app_id"))
    {
        entries.push(("google_app_id", app_id.to_string()));
    }

    if let Some(api_key) = client
        .get("api_key")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|obj| obj.get_str("current_key"))
    {
        entries.push(("google_api_key", api_key.to_string()));
        entries.push(("google_crash_reporting_api_key", api_key.to_string()));
    }

    if let Some(oauth_clients) = client.get("oauth_client").and_then(|v| v.as_array()) {
        // client_type == 3 is Web Client ID (default_web_client_id for Google Sign-In / Firebase Auth)
        for oc in oauth_clients {
            let is_web = oc
                .get("client_type")
                .and_then(|v| match v {
                    JsonValue::Number(n) => Some((*n - 3.0).abs() < 0.01),
                    _ => None,
                })
                .unwrap_or(false);
            if is_web {
                if let Some(cid) = oc.get_str("client_id") {
                    entries.push(("default_web_client_id", cid.to_string()));
                    break;
                }
            }
        }
    }

    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n");
    for (name, val) in entries {
        xml.push_str(&format!(
            "    <string name=\"{name}\" translatable=\"false\">{}</string>\n",
            escape_xml(&val)
        ));
    }
    xml.push_str("</resources>\n");
    Ok(xml)
}

fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("\\'"),
            _ => out.push(ch),
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompatLevel {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone)]
pub struct CompatCheck {
    pub level: CompatLevel,
    pub area: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct ToolchainVersions {
    pub kotlin: Option<(u32, u32, u32)>,
    pub kotlin_raw: String,
    pub r8: Option<(u32, u32, u32)>,
    pub r8_raw: String,
    pub r8_supports_resources: bool,
    pub build_tools: Option<(u32, u32, u32)>,
    pub platform_api: Option<u32>,
    pub aapt2_raw: String,
    pub java_raw: String,
}

pub fn parse_semver_triplet(raw: &str) -> Option<(u32, u32, u32)> {
    for token in raw.split(|c: char| !c.is_ascii_digit() && c != '.') {
        let trimmed = token.trim_matches('.');
        if trimmed.is_empty() || !trimmed.contains('.') {
            continue;
        }
        let mut parts = trimmed.split('.');
        let maj = parts.next()?.parse::<u32>().ok()?;
        let min = parts.next()?.parse::<u32>().ok()?;
        let pat = parts
            .next()
            .and_then(|p| p.parse::<u32>().ok())
            .unwrap_or(0);
        return Some((maj, min, pat));
    }
    None
}

pub fn probe_toolchain_versions(tc: &Toolchain) -> ToolchainVersions {
    let r8_raw = tc
        .d8_jar
        .as_ref()
        .and_then(|jar| {
            Command::new(&tc.java)
                .arg("-cp")
                .arg(jar)
                .arg("com.android.tools.r8.R8")
                .arg("--version")
                .output()
                .ok()
        })
        .map(|o| {
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string()
        })
        .unwrap_or_else(|| "not found".to_string());

    let r8_supports_resources = tc
        .d8_jar
        .as_ref()
        .and_then(|jar| {
            Command::new(&tc.java)
                .arg("-cp")
                .arg(jar)
                .arg("com.android.tools.r8.R8")
                .arg("--help")
                .output()
                .ok()
        })
        .map(|o| {
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
            .contains("--android-resources")
        })
        .unwrap_or(false);

    let aapt2_raw = Command::new(&tc.aapt2)
        .arg("version")
        .output()
        .ok()
        .map(|o| {
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            )
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string()
        })
        .unwrap_or_else(|| "unknown".to_string());

    let java_raw = Command::new(&tc.java)
        .arg("-version")
        .output()
        .ok()
        .map(|o| {
            format!(
                "{}{}",
                String::from_utf8_lossy(&o.stderr),
                String::from_utf8_lossy(&o.stdout)
            )
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_string()
        })
        .unwrap_or_else(|| "unknown".to_string());

    let platform_api = tc
        .platform_name
        .strip_prefix("android-")
        .and_then(|s| s.split('.').next())
        .and_then(|n| n.parse::<u32>().ok());

    ToolchainVersions {
        kotlin: parse_semver_triplet(&tc.kotlinc_fingerprint),
        kotlin_raw: tc.kotlinc_fingerprint.clone(),
        r8: parse_semver_triplet(&r8_raw),
        r8_raw,
        r8_supports_resources,
        build_tools: parse_semver_triplet(&tc.build_tools_version),
        platform_api,
        aapt2_raw,
        java_raw,
    }
}

pub fn evaluate_compatibility(
    tc: &Toolchain,
    versions: &ToolchainVersions,
    ws: Option<&WorkspaceConfig>,
    project_dir: Option<&Path>,
    only_module: Option<&str>,
) -> Vec<CompatCheck> {
    let mut checks = Vec::new();

    let eco = ecosystem_versions();

    // 1. Kotlin vs R8 metadata version compatibility
    match (versions.kotlin, versions.r8) {
        (Some((kmaj, kmin, _)), Some((rmaj, rmin, _))) => {
            if kmaj == 2 && kmin >= 2 && rmaj < eco.min_r8_for_kotlin_2_2 {
                checks.push(CompatCheck {
                    level: CompatLevel::Warn,
                    area: "kotlin×r8".to_string(),
                    message: format!(
                        "kotlinc {} paired with R8 {}.{} (pre-{}.x): expect Kotlin metadata warnings in release R8 builds; upgrade build-tools or override min_r8_for_kotlin_2_2 in versions.toml",
                        versions.kotlin_raw, rmaj, rmin, eco.min_r8_for_kotlin_2_2
                    ),
                });
            } else {
                checks.push(CompatCheck {
                    level: CompatLevel::Pass,
                    area: "kotlin×r8".to_string(),
                    message: format!("kotlinc {} + {}", versions.kotlin_raw, versions.r8_raw),
                });
            }
        }
        (_, None) => checks.push(CompatCheck {
            level: CompatLevel::Warn,
            area: "kotlin×r8".to_string(),
            message: "d8.jar (R8) missing from build-tools; --release shrinking unavailable"
                .to_string(),
        }),
        _ => {}
    }

    // 2. Resource shrinking (--android-resources)
    if versions.r8_supports_resources {
        checks.push(CompatCheck {
            level: CompatLevel::Pass,
            area: "res-shrink".to_string(),
            message: format!(
                "R8 --android-resources + aapt2 convert supported (build-tools {})",
                tc.build_tools_version
            ),
        });
    } else {
        checks.push(CompatCheck {
            level: CompatLevel::Warn,
            area: "res-shrink".to_string(),
            message: format!(
                "build-tools {} lacks R8 --android-resources (dead assets/res will not be stripped; install build-tools 36+)",
                tc.build_tools_version
            ),
        });
    }

    // 3. 16 KB page alignment support
    if let Some((bt_maj, _, _)) = versions.build_tools {
        if bt_maj >= eco.min_build_tools_16k {
            checks.push(CompatCheck {
                level: CompatLevel::Pass,
                area: "16k-align".to_string(),
                message: format!(
                    "zipalign -P 16 supported (build-tools {})",
                    tc.build_tools_version
                ),
            });
        } else {
            checks.push(CompatCheck {
                level: CompatLevel::Warn,
                area: "16k-align".to_string(),
                message: format!(
                    "build-tools {} (< {}) may lack reliable zipalign -P 16 support",
                    tc.build_tools_version, eco.min_build_tools_16k
                ),
            });
        }
    }

    // 4. KSP2 compatibility
    let ksp_coord = eco.ksp2_runtime_coord();
    if let Some((kmaj, _, _)) = versions.kotlin {
        if kmaj >= 2 {
            checks.push(CompatCheck {
                level: CompatLevel::Pass,
                area: "ksp2".to_string(),
                message: format!(
                    "KSP2 ({}) matches Kotlin {}",
                    eco.ksp2_version, versions.kotlin_raw
                ),
            });
        } else {
            checks.push(CompatCheck {
                level: CompatLevel::Warn,
                area: "ksp2".to_string(),
                message: format!(
                    "kotlinc {} is 1.x; KSP2 {} targets Kotlin 2.x metadata",
                    versions.kotlin_raw, ksp_coord
                ),
            });
        }
    }

    // 4b. NDK host/Termux compatibility (when NDK is configured or present)
    if let Some(ref ndk_dir) = tc.ndk_dir {
        let has_any_ndk = ws
            .map(|w| {
                w.modules
                    .iter()
                    .any(|m| m.c_dir.is_dir() || m.rust_dir.join("Cargo.toml").is_file())
            })
            .unwrap_or(false);
        let probe = probe_ndk(ndk_dir);
        checks.push(ndk_compat_check(ndk_dir, &probe, has_any_ndk));
    }

    // 5. Module-level plugin + SDK checks when a workspace is loaded
    if let (Some(ws), Some(pdir)) = (ws, project_dir) {
        if !ws.pre_build.is_empty() || !ws.post_build.is_empty() {
            checks.push(CompatCheck {
                level: CompatLevel::Pass,
                area: "hooks".to_string(),
                message: format!(
                    "workspace hooks: {} pre_build, {} post_build",
                    ws.pre_build.len(),
                    ws.post_build.len()
                ),
            });
        }
        for m in &ws.modules {
            if let Some(only) = only_module {
                if m.name != only {
                    continue;
                }
            }
            let prefix = format!(":{}", m.name);
            if let Some(papi) = versions.platform_api {
                if m.target_sdk > papi {
                    checks.push(CompatCheck {
                        level: CompatLevel::Warn,
                        area: prefix.clone(),
                        message: format!(
                            "target_sdk ({}) > compile platform {} ({papi})",
                            m.target_sdk, tc.platform_name
                        ),
                    });
                }
            }
            if m.compose {
                if tc.compose_plugin.is_some() {
                    checks.push(CompatCheck {
                        level: CompatLevel::Pass,
                        area: prefix.clone(),
                        message: "compose plugin ready".to_string(),
                    });
                } else {
                    checks.push(CompatCheck {
                        level: CompatLevel::Fail,
                        area: prefix.clone(),
                        message: "compose = true, but compose-compiler-plugin.jar missing"
                            .to_string(),
                    });
                }
            }
            if m.serialization {
                let has_rt = m
                    .external_deps
                    .iter()
                    .any(|d| d.contains("kotlinx-serialization"));
                if tc.serialization_plugin.is_none() {
                    checks.push(CompatCheck {
                        level: CompatLevel::Fail,
                        area: prefix.clone(),
                        message: "serialization = true, but serialization compiler plugin missing"
                            .to_string(),
                    });
                } else if !has_rt {
                    checks.push(CompatCheck {
                        level: CompatLevel::Warn,
                        area: prefix.clone(),
                        message: "serialization = true, but no kotlinx-serialization-* runtime dep listed"
                            .to_string(),
                    });
                } else {
                    checks.push(CompatCheck {
                        level: CompatLevel::Pass,
                        area: prefix.clone(),
                        message: "serialization plugin + runtime dep OK".to_string(),
                    });
                }
            }
            if m.parcelize || m.compiler_plugins.iter().any(|p| p == "parcelize") {
                if tc.compiler_plugins.contains_key("parcelize")
                    && tc.compiler_plugins.contains_key("parcelize:runtime")
                {
                    checks.push(CompatCheck {
                        level: CompatLevel::Pass,
                        area: prefix.clone(),
                        message: "parcelize plugin + runtime ready".to_string(),
                    });
                } else {
                    checks.push(CompatCheck {
                        level: CompatLevel::Fail,
                        area: prefix.clone(),
                        message:
                            "parcelize enabled, but parcelize-compiler.jar / parcelize-runtime.jar missing"
                                .to_string(),
                    });
                }
            }
            let decl_plugins = discover_declarative_plugins(pdir);
            for p in &m.compiler_plugins {
                if let Some(pack) = decl_plugins.get(&p.trim().to_ascii_lowercase()) {
                    checks.push(CompatCheck {
                        level: CompatLevel::Pass,
                        area: prefix.clone(),
                        message: format!(
                            "declarative plugin pack '{}@{}' ready ({} ext, {} ksp, {} hook{})",
                            pack.id,
                            pack.version,
                            pack.external_deps.len(),
                            pack.ksp_deps.len(),
                            pack.pre_build.len() + pack.post_build.len(),
                            if pack.pre_build.len() + pack.post_build.len() == 1 {
                                ""
                            } else {
                                "s"
                            }
                        ),
                    });
                } else if let Some(spec) = find_builtin_plugin(p) {
                    if !tc.compiler_plugins.contains_key(spec.id) {
                        checks.push(CompatCheck {
                            level: CompatLevel::Fail,
                            area: prefix.clone(),
                            message: format!(
                                "compiler_plugins entry '{}' missing from kotlinc/lib",
                                spec.id
                            ),
                        });
                    } else {
                        checks.push(CompatCheck {
                            level: CompatLevel::Pass,
                            area: prefix.clone(),
                            message: format!("compiler plugin '{}' available", spec.id),
                        });
                    }
                } else if looks_like_maven_coord(p) {
                    checks.push(CompatCheck {
                        level: CompatLevel::Pass,
                        area: prefix.clone(),
                        message: format!("maven compiler plugin '{p}' configured"),
                    });
                } else {
                    let path = if Path::new(p).is_absolute() {
                        PathBuf::from(p)
                    } else {
                        pdir.join(p)
                    };
                    if path.is_file() {
                        checks.push(CompatCheck {
                            level: CompatLevel::Pass,
                            area: prefix.clone(),
                            message: format!("local compiler plugin '{p}' found"),
                        });
                    } else {
                        checks.push(CompatCheck {
                            level: CompatLevel::Fail,
                            area: prefix.clone(),
                            message: format!(
                                "local compiler plugin JAR or pack not found: {}",
                                path.display()
                            ),
                        });
                    }
                }
            }
            for pa in &m.plugin_args {
                if !pa.starts_with("plugin:") {
                    checks.push(CompatCheck {
                        level: CompatLevel::Warn,
                        area: prefix.clone(),
                        message: format!("plugin_args '{pa}' does not start with 'plugin:<id>:'"),
                    });
                }
            }
            if m.google_services || m.google_services_json.is_some() {
                if let Some(gs_path) = resolve_google_services_json(m, pdir) {
                    if gs_path.is_file() {
                        match generate_google_services_xml(&gs_path, &m.package) {
                            Ok(_) => checks.push(CompatCheck {
                                level: CompatLevel::Pass,
                                area: prefix.clone(),
                                message: format!(
                                    "google-services.json matched '{}' cleanly",
                                    m.package
                                ),
                            }),
                            Err(err) => checks.push(CompatCheck {
                                level: CompatLevel::Fail,
                                area: prefix.clone(),
                                message: err,
                            }),
                        }
                    } else {
                        checks.push(CompatCheck {
                            level: CompatLevel::Fail,
                            area: prefix.clone(),
                            message: format!(
                                "google_services enabled, but file not found: {}",
                                gs_path.display()
                            ),
                        });
                    }
                }
            }
            let has_ndk_code = m.c_dir.is_dir() || m.rust_dir.join("Cargo.toml").is_file();
            if has_ndk_code && tc.ndk_dir.is_none() {
                checks.push(CompatCheck {
                    level: CompatLevel::Fail,
                    area: prefix.clone(),
                    message: "native C++/Rust sources present, but Android NDK was not found"
                        .to_string(),
                });
            }
            let expanded_ws = expand_workspace_plugins(ws, pdir);
            let eff_mod = expanded_ws
                .modules
                .iter()
                .find(|em| em.name == m.name)
                .unwrap_or(m);
            if !eff_mod.bytecode_transforms.is_empty() {
                checks.push(CompatCheck {
                    level: CompatLevel::Pass,
                    area: prefix.clone(),
                    message: format!(
                        "bytecode_transforms configured ({})",
                        eff_mod.bytecode_transforms.join(", ")
                    ),
                });
            }
            let has_hilt_dep = eff_mod
                .external_deps
                .iter()
                .chain(eff_mod.debug_external_deps.iter())
                .chain(eff_mod.release_external_deps.iter())
                .chain(eff_mod.ksp_deps.iter())
                .any(|d| {
                    let dl = d.to_ascii_lowercase();
                    dl.contains("hilt-android")
                        || dl.contains("hilt-compiler")
                        || dl.contains("com.google.dagger:hilt")
                });
            let has_hilt_transform = eff_mod.bytecode_transforms.iter().any(|t| {
                let tl = t.trim().to_ascii_lowercase();
                tl == "hilt" || tl.contains("hilt")
            }) || expanded_ws.modules.iter().any(|om| {
                om.bytecode_transforms.iter().any(|t| {
                    let tl = t.trim().to_ascii_lowercase();
                    tl == "hilt" || tl.contains("hilt")
                })
            });
            if has_hilt_dep && !has_hilt_transform {
                checks.push(CompatCheck {
                    level: CompatLevel::Warn,
                    area: prefix.clone(),
                    message: "Hilt dependency detected without bytecode_transforms = [\"hilt\"]; add bytecode_transforms = [\"hilt\"] (with KSP hilt-compiler) or use explicit @AndroidEntryPoint(Hilt_YourClass::class) inheritance".to_string(),
                });
            }
            if eff_mod.view_binding {
                let db_layouts = crate::view_binding::detect_data_binding_layouts(&m.res_dir);
                if db_layouts.is_empty() {
                    checks.push(CompatCheck {
                        level: CompatLevel::Pass,
                        area: prefix,
                        message: "view_binding enabled (pure-Rust XML -> *Binding.java)"
                            .to_string(),
                    });
                } else {
                    checks.push(CompatCheck {
                        level: CompatLevel::Warn,
                        area: prefix,
                        message: format!(
                            "view_binding enabled, but {} layout(s) use unsupported Data Binding <layout> root tags",
                            db_layouts.len()
                        ),
                    });
                }
            }
        }
    }

    checks
}

pub fn ndk_compat_check(ndk_dir: &Path, probe: &NdkProbe, has_ndk_code: bool) -> CompatCheck {
    let rev = probe.revision.as_deref().unwrap_or("unknown-rev");
    let tag = probe.selected_tag.as_deref().unwrap_or("none");
    match &probe.host_compat {
        NdkHostCompat::Compatible => CompatCheck {
            level: CompatLevel::Pass,
            area: "ndk".to_string(),
            message: format!("NDK {rev} (prebuilt {tag}) host-compatible"),
        },
        NdkHostCompat::TermuxGlibcBinary { interp } => CompatCheck {
            level: CompatLevel::Warn,
            area: "ndk".to_string(),
            message: format!(
                "NDK {rev} prebuilt '{tag}' links glibc ({interp}); Termux uses bionic — run with glibc-runner/proot or use a bionic Termux NDK (e.g. lzhiyong/termux-ndk)"
            ),
        },
        NdkHostCompat::ArchMismatch {
            host_arch,
            binary_machine,
        } => {
            let avail = if probe.prebuilt_tags.is_empty() {
                String::new()
            } else {
                format!(" [installed: {}]", probe.prebuilt_tags.join(", "))
            };
            CompatCheck {
                level: if has_ndk_code {
                    CompatLevel::Fail
                } else {
                    CompatLevel::Warn
                },
                area: "ndk".to_string(),
                message: format!(
                    "NDK {rev} prebuilt '{tag}' ELF machine 0x{binary_machine:04X} does not match host '{host_arch}'{avail} (for ARM64 Termux use NDK r31+ linux-aarch64 or a bionic ARM64 NDK)"
                ),
            }
        }
        NdkHostCompat::MissingPrebuilt => CompatCheck {
            level: if has_ndk_code {
                CompatLevel::Fail
            } else {
                CompatLevel::Warn
            },
            area: "ndk".to_string(),
            message: format!(
                "NDK at {} has no toolchains/llvm/prebuilt/*/bin directory",
                ndk_dir.display()
            ),
        },
    }
}

pub fn print_plugins_command(
    tc: &Toolchain,
    ws: Option<&WorkspaceConfig>,
    project_dir: Option<&Path>,
    only_module: Option<&str>,
) -> Result<(), String> {
    let versions = probe_toolchain_versions(tc);
    println!("rbuild plugins & compatibility");
    println!(
        "  toolchain : kotlinc {} · {} · build-tools {} ({}) · {}",
        versions.kotlin_raw,
        versions.java_raw,
        tc.build_tools_version,
        versions.r8_raw,
        tc.platform_name
    );

    println!("\nBundled Kotlin compiler plugins (kotlinc/lib):");
    for spec in BUILTIN_COMPILER_PLUGINS {
        if let Some(p) = tc.compiler_plugins.get(spec.id) {
            let fname = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("plugin.jar");
            println!("  [ok] {:<18} {:<40} {}", spec.id, fname, spec.description);
        } else {
            println!(
                "  [--] {:<18} {:<40} {}",
                spec.id, "not installed", spec.description
            );
        }
    }

    let eco = ecosystem_versions();
    println!("\nBuilt-in pipeline extensions:");
    println!(
        "  [ok] ksp2               KSP2 standalone processor ({})",
        eco.ksp2_runtime_coord()
    );
    println!("  [ok] google-services    google_services = true (JSON -> res/values XML)");
    println!("  [ok] compiler_plugins   Built-in names, JAR paths, Maven coords, or plugin packs");
    println!("  [ok] hooks              [hooks] pre_build / post_build shell commands");
    println!(
        "  [ok] view_binding       Pure-Rust layout XML -> *Binding.java (view_binding = true)"
    );
    println!(
        "  [ok] bytecode_transforms Built-in 'hilt' superclass rewriter + external .class hooks"
    );
    println!(
        "  [{}] ndk-native         C/C++ & Cargo Rust .so ({})",
        if tc.ndk_dir.is_some() { "ok" } else { "--" },
        tc.ndk_dir
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "no NDK found".to_string())
    );
    if let Some(ref src) = eco.override_source {
        println!(
            "  [ok] versions.toml      override active: {}",
            src.display()
        );
    } else {
        println!(
            "  [--] versions.toml      built-in defaults (jvm={}, target_sdk={}, ksp2={})",
            eco.jvm_target, eco.default_target_sdk, eco.ksp2_version
        );
    }

    if let Some(pdir) = project_dir {
        let (decl, plugin_warnings) = discover_declarative_plugins_with_warnings(pdir);
        for w in &plugin_warnings {
            println!("  [WARN] {w}");
        }
        println!("\nDeclarative plugin packs (rbuild-plugin.toml):");
        if decl.is_empty() {
            println!("  (none discovered — run 'rbuild plugin-new <name>' to create one)");
        } else {
            for pack in decl.values() {
                let source = match pack.source {
                    PluginSource::UserConfig => "user",
                    PluginSource::EnvDir => "env",
                    PluginSource::ProjectLocal => "project",
                };
                println!(
                    "  [ok] {:<18} {:<10} {} ({source})",
                    pack.id, pack.version, pack.description
                );
            }
        }
    }

    if let Some(ws) = ws {
        let expanded_ws = project_dir
            .map(|pdir| expand_workspace_plugins(ws, pdir))
            .unwrap_or_else(|| ws.clone());
        println!("\nWorkspace '{}' modules:", ws.name);
        for m in &expanded_ws.modules {
            if let Some(only) = only_module {
                if m.name != only {
                    continue;
                }
            }
            let mut active = Vec::new();
            if m.compose {
                active.push("compose".to_string());
            }
            if m.serialization {
                active.push("serialization".to_string());
            }
            if m.parcelize {
                active.push("parcelize".to_string());
            }
            if m.view_binding {
                active.push("view-binding".to_string());
            }
            if m.google_services || m.google_services_json.is_some() {
                active.push("google-services".to_string());
            }
            if !m.ksp_deps.is_empty() {
                active.push(format!("ksp({})", m.ksp_deps.len()));
            }
            for cp in &m.compiler_plugins {
                active.push(cp.clone());
            }
            if !m.bytecode_transforms.is_empty() {
                active.push(format!("bytecode({})", m.bytecode_transforms.join(",")));
            }
            if !m.pre_build.is_empty() || !m.post_build.is_empty() {
                active.push(format!(
                    "hooks({}/{})",
                    m.pre_build.len(),
                    m.post_build.len()
                ));
            }
            println!(
                "  :{:<14} {}",
                m.name,
                if active.is_empty() {
                    "(none)".to_string()
                } else {
                    active.join(", ")
                }
            );
        }
    }

    let checks = evaluate_compatibility(tc, &versions, ws, project_dir, only_module);
    println!("\nCompatibility checks:");
    let mut fails = 0usize;
    let mut warns = 0usize;
    for c in &checks {
        let tag = match c.level {
            CompatLevel::Pass => "PASS",
            CompatLevel::Warn => {
                warns += 1;
                "WARN"
            }
            CompatLevel::Fail => {
                fails += 1;
                "FAIL"
            }
        };
        println!("  [{tag}] {:<12} {}", c.area, c.message);
    }
    println!(
        "\nSummary: {} check(s), {warns} warning(s), {fails} failure(s)",
        checks.len()
    );
    if fails > 0 {
        return Err(format!("{fails} compatibility check(s) failed"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_semver_triplets_from_tool_outputs() {
        assert_eq!(parse_semver_triplet("2.5.0"), Some((2, 5, 0)));
        assert_eq!(
            parse_semver_triplet("R8 9.2.4-dev (build 084a8912)"),
            Some((9, 2, 4))
        );
        assert_eq!(parse_semver_triplet("37.0.0"), Some((37, 0, 0)));
        assert_eq!(parse_semver_triplet("no version"), None);
    }

    #[test]
    fn detects_builtin_and_maven_plugin_entries() {
        assert_eq!(
            find_builtin_plugin("kotlin-parcelize").unwrap().id,
            "parcelize"
        );
        assert_eq!(find_builtin_plugin("allopen").unwrap().id, "allopen");
        assert!(looks_like_maven_coord(
            "dev.zacsweers.redacted:redacted-compiler-plugin:1.10.0"
        ));
        assert!(!looks_like_maven_coord("libs/custom-plugin.jar"));
        assert!(!looks_like_maven_coord("parcelize"));
    }

    #[test]
    fn generates_google_services_values_xml_for_matching_package() {
        let base = std::env::temp_dir().join("rbuild_test_gs");
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let json_path = base.join("google-services.json");
        fs::write(
            &json_path,
            r#"{
              "project_info": {
                "project_number": "1234567890",
                "firebase_url": "https://demo.firebaseio.com",
                "project_id": "demo-app",
                "storage_bucket": "demo-app.appspot.com"
              },
              "client": [
                {
                  "client_info": {
                    "mobilesdk_app_id": "1:1234567890:android:abcdef1234",
                    "android_client_info": { "package_name": "com.example.demo" }
                  },
                  "oauth_client": [
                    { "client_id": "web-client-id.apps.googleusercontent.com", "client_type": 3 }
                  ],
                  "api_key": [
                    { "current_key": "AIzaDemoKey&Test" }
                  ]
                }
              ]
            }"#,
        )
        .unwrap();

        let xml = generate_google_services_xml(&json_path, "com.example.demo").unwrap();
        assert!(xml.contains("<string name=\"google_app_id\" translatable=\"false\">1:1234567890:android:abcdef1234</string>"));
        assert!(xml.contains(
            "<string name=\"gcm_defaultSenderId\" translatable=\"false\">1234567890</string>"
        ));
        assert!(xml.contains("<string name=\"default_web_client_id\" translatable=\"false\">web-client-id.apps.googleusercontent.com</string>"));
        assert!(xml.contains(
            "<string name=\"google_api_key\" translatable=\"false\">AIzaDemoKey&amp;Test</string>"
        ));

        let err = generate_google_services_xml(&json_path, "com.other.app").unwrap_err();
        assert!(err.contains("com.example.demo"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn parses_declarative_plugin_manifest_with_multiline_arrays() {
        let raw = r#"
            [plugin]
            id = "demo-lint"
            version = "1.2.3"
            description = "Demo build plugin"
            future_unknown_key = "ignored cleanly"

            [compiler]
            compiler_plugins = [
                "allopen",
                "${PLUGIN_DIR}/lib/demo.jar",
            ]
            plugin_args = ["plugin:org.jetbrains.kotlin.allopen:annotation=com.example.Open"]

            [dependencies]
            external_deps = ["com.example:runtime:1.0.0"]
            ksp_deps = ["com.example:processor:1.0.0"]

            [hooks]
            pre_build = ["sh ${PLUGIN_DIR}/scripts/hook.sh pre"]
            post_build = []
        "#;
        let dir = PathBuf::from("/tmp/plugins/demo-lint");
        let pm = parse_plugin_manifest(raw, &dir).unwrap();
        assert_eq!(pm.id, "demo-lint");
        assert_eq!(pm.version, "1.2.3");
        assert_eq!(pm.compiler_plugins.len(), 2);
        assert_eq!(pm.external_deps, vec!["com.example:runtime:1.0.0"]);
        assert_eq!(pm.ksp_deps, vec!["com.example:processor:1.0.0"]);
        assert_eq!(
            pm.expand_vars(&pm.pre_build[0]),
            "sh /tmp/plugins/demo-lint/scripts/hook.sh pre"
        );
    }

    #[test]
    fn scaffolds_and_discovers_plugin_pack() {
        let base = std::env::temp_dir().join("rbuild_test_plugin_scaffold");
        let _ = fs::remove_dir_all(&base);
        let dir = scaffold_plugin(&base, "analytics-pack", false).unwrap();
        assert!(dir.join("rbuild-plugin.toml").is_file());
        assert!(dir.join("scripts/hook.sh").is_file());
        let found = discover_declarative_plugins(&base);
        assert!(found.contains_key("analytics-pack"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn gates_project_local_plugin_hooks_and_warns_on_shadowing() {
        let base =
            std::env::temp_dir().join(format!("rbuild_test_plugin_gate_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let global_root = base.join("global-plugins");
        let project_root = base.join("project");
        let global_pack = global_root.join("shared-pack");
        let local_pack = project_root.join("plugins/shared-pack");
        fs::create_dir_all(&global_pack).unwrap();
        fs::create_dir_all(&local_pack).unwrap();
        let manifest = |hook: &str| {
            format!(
                r#"
[plugin]
id = "shared-pack"
version = "1.0.0"

[hooks]
pre_build = ["{hook}"]
post_build = ["{hook} post"]
"#
            )
        };
        fs::write(
            global_pack.join("rbuild-plugin.toml"),
            manifest("echo global"),
        )
        .unwrap();
        fs::write(
            local_pack.join("rbuild-plugin.toml"),
            manifest("echo local"),
        )
        .unwrap();

        // Scan global then project-local into the same map: warn about shadowing.
        let mut found = BTreeMap::new();
        let mut scan_warnings = Vec::new();
        scan_plugin_root(
            &global_root,
            PluginSource::UserConfig,
            &mut found,
            &mut scan_warnings,
        );
        scan_plugin_root(
            &project_root.join("plugins"),
            PluginSource::ProjectLocal,
            &mut found,
            &mut scan_warnings,
        );
        assert_eq!(
            found.get("shared-pack").unwrap().source,
            PluginSource::ProjectLocal
        );
        assert!(
            scan_warnings.iter().any(|w| {
                w.contains("project-local plugin 'shared-pack'")
                    && w.contains("shadows global plugin 'shared-pack'")
            }),
            "expected shadow warning, got {scan_warnings:?}"
        );

        let ws_toml = r#"
name = "app"
package = "com.example.app"
compiler_plugins = ["shared-pack"]
"#;
        let ws =
            crate::config::parse_workspace_toml(ws_toml, &project_root, Path::new("rbuild.toml"))
                .unwrap();

        // Default (no --allow-hooks): project-local hooks are skipped with warnings.
        let (gated, gated_warnings) =
            expand_workspace_plugins_with_options(&ws, &project_root, false);
        assert!(gated.modules[0].pre_build.is_empty());
        assert!(gated.modules[0].post_build.is_empty());
        assert!(
            gated_warnings
                .iter()
                .any(|w| w.contains("pre_build hook skipped") && w.contains("--allow-hooks")),
            "{gated_warnings:?}"
        );
        assert!(
            gated_warnings
                .iter()
                .any(|w| w.contains("post_build hook skipped") && w.contains("--allow-hooks")),
            "{gated_warnings:?}"
        );

        // With --allow-hooks: hooks are expanded.
        let (allowed, allowed_warnings) =
            expand_workspace_plugins_with_options(&ws, &project_root, true);
        assert_eq!(allowed.modules[0].pre_build, vec!["echo local".to_string()]);
        assert_eq!(
            allowed.modules[0].post_build,
            vec!["echo local post".to_string()]
        );
        assert!(allowed_warnings.is_empty(), "{allowed_warnings:?}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn formats_ndk_compat_checks_for_termux_glibc_and_arch_mismatch() {
        let p_glibc = NdkProbe {
            revision: Some("31.0.13000000".to_string()),
            prebuilt_tags: vec!["linux-aarch64".to_string()],
            selected_tag: Some("linux-aarch64".to_string()),
            clang_interp: Some("/lib/ld-linux-aarch64.so.1".to_string()),
            host_compat: NdkHostCompat::TermuxGlibcBinary {
                interp: "/lib/ld-linux-aarch64.so.1".to_string(),
            },
        };
        let chk = ndk_compat_check(Path::new("/opt/ndk"), &p_glibc, true);
        assert_eq!(chk.level, CompatLevel::Warn);
        assert!(chk.message.contains("glibc"));
        assert!(chk.message.contains("bionic"));

        let p_mismatch = NdkProbe {
            revision: Some("27.0.12077973".to_string()),
            prebuilt_tags: vec!["linux-x86_64".to_string()],
            selected_tag: Some("linux-x86_64".to_string()),
            clang_interp: None,
            host_compat: NdkHostCompat::ArchMismatch {
                host_arch: "aarch64".to_string(),
                binary_machine: 0x3E,
            },
        };
        let chk_fail = ndk_compat_check(Path::new("/opt/ndk"), &p_mismatch, true);
        assert_eq!(chk_fail.level, CompatLevel::Fail);
        assert!(chk_fail.message.contains("linux-aarch64"));
        assert!(chk_fail.message.contains("linux-x86_64"));
    }

    #[test]
    fn expands_plugin_pack_bytecode_transforms_and_warns_on_missing_hilt_transform() {
        let base = std::env::temp_dir().join("rbuild_test_plugin_bytecode");
        let _ = fs::remove_dir_all(&base);
        let plug_dir = base.join("plugins/hilt-pack");
        fs::create_dir_all(&plug_dir).unwrap();
        fs::write(
            plug_dir.join("rbuild-plugin.toml"),
            r#"
[plugin]
id = "hilt-pack"
version = "1.0.0"

[dependencies]
external_deps = ["com.google.dagger:hilt-android:2.55"]
ksp_deps = ["com.google.dagger:hilt-compiler:2.55"]

[bytecode]
bytecode_transforms = ["hilt", "sh ${PLUGIN_DIR}/extra.sh"]
"#,
        )
        .unwrap();

        let raw_toml = r#"
name = "app"
package = "com.example.hilt"
external_deps = ["com.google.dagger:hilt-android:2.55"]
"#;
        let ws_no_tr =
            crate::config::parse_workspace_toml(raw_toml, &base, Path::new("rbuild.toml")).unwrap();
        let tc = Toolchain {
            sdk_root: PathBuf::from("/sdk"),
            build_tools_version: "36.0.0".into(),
            build_tools_dir: PathBuf::from("/sdk/build-tools/36.0.0"),
            platform_name: "android-36".into(),
            android_jar: PathBuf::from("android.jar"),
            aapt2: PathBuf::from("aapt2"),
            d8: PathBuf::from("d8"),
            d8_jar: None,
            zipalign: PathBuf::from("zipalign"),
            apksigner: PathBuf::from("apksigner"),
            apksigner_jar: None,
            java: PathBuf::from("java"),
            javac: PathBuf::from("javac"),
            jar: PathBuf::from("jar"),
            jarsigner: PathBuf::from("jarsigner"),
            keytool: PathBuf::from("keytool"),
            kotlinc: PathBuf::from("kotlinc"),
            kotlin_stdlib: PathBuf::from("kotlin-stdlib.jar"),
            kotlin_compiler_jar: None,
            compose_plugin: None,
            serialization_plugin: None,
            compiler_plugins: BTreeMap::new(),
            kotlinc_fingerprint: "2.5.0".into(),
            ndk_dir: None,
        };
        let versions = ToolchainVersions {
            kotlin: Some((2, 5, 0)),
            kotlin_raw: "2.5.0".into(),
            r8: Some((9, 0, 0)),
            r8_raw: "9.0".into(),
            r8_supports_resources: true,
            build_tools: Some((36, 0, 0)),
            platform_api: Some(36),
            aapt2_raw: "aapt2 2.19".into(),
            java_raw: "17".into(),
        };
        let checks_warn =
            evaluate_compatibility(&tc, &versions, Some(&ws_no_tr), Some(&base), None);
        assert!(
            checks_warn
                .iter()
                .any(|c| c.level == CompatLevel::Warn && c.message.contains("bytecode_transforms")),
            "expected Hilt warning, got: {checks_warn:?}"
        );

        let raw_pack = r#"
name = "app"
package = "com.example.hilt"
compiler_plugins = ["hilt-pack"]
"#;
        let ws_pack =
            crate::config::parse_workspace_toml(raw_pack, &base, Path::new("rbuild.toml")).unwrap();
        // Without --allow-hooks, custom shell transforms from project-local packs are skipped
        // (the built-in 'hilt' transform is pure Rust and stays enabled).
        let (gated, gated_warnings) = expand_workspace_plugins_with_options(&ws_pack, &base, false);
        assert_eq!(
            gated.modules[0].bytecode_transforms,
            vec!["hilt".to_string()]
        );
        assert!(
            gated_warnings
                .iter()
                .any(|w| w.contains("bytecode transform skipped") && w.contains("--allow-hooks")),
            "expected --allow-hooks warning, got {gated_warnings:?}"
        );
        // With --allow-hooks, the shell transform is kept.
        let (expanded, _) = expand_workspace_plugins_with_options(&ws_pack, &base, true);
        assert_eq!(expanded.modules[0].bytecode_transforms.len(), 2);
        assert_eq!(expanded.modules[0].bytecode_transforms[0], "hilt");
        assert!(expanded.modules[0].bytecode_transforms[1].ends_with("/plugins/hilt-pack/extra.sh"));

        let checks_ok = evaluate_compatibility(&tc, &versions, Some(&ws_pack), Some(&base), None);
        assert!(
            !checks_ok
                .iter()
                .any(|c| c.level == CompatLevel::Warn && c.message.contains("Hilt dependency")),
            "unexpected Hilt warning with plugin pack enabled: {checks_ok:?}"
        );
        assert!(checks_ok
            .iter()
            .any(|c| c.level == CompatLevel::Pass && c.message.contains("bytecode_transforms")));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn evaluates_view_binding_compat_and_warns_on_data_binding() {
        let base = std::env::temp_dir().join("rbuild_test_plugin_vb");
        let _ = fs::remove_dir_all(&base);
        let layout_dir = base.join("src/main/res/layout");
        fs::create_dir_all(&layout_dir).unwrap();
        fs::write(
            layout_dir.join("activity_main.xml"),
            r#"<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android" android:id="@+id/root"/>"#,
        )
        .unwrap();

        let raw = r#"
name = "vb"
package = "com.example.vb"
view_binding = true
"#;
        let ws = crate::config::parse_workspace_toml(raw, &base, Path::new("rbuild.toml")).unwrap();
        let tc = Toolchain {
            sdk_root: PathBuf::from("/sdk"),
            build_tools_version: "36.0.0".into(),
            build_tools_dir: PathBuf::from("/sdk/build-tools/36.0.0"),
            platform_name: "android-36".into(),
            android_jar: PathBuf::from("android.jar"),
            aapt2: PathBuf::from("aapt2"),
            d8: PathBuf::from("d8"),
            d8_jar: None,
            zipalign: PathBuf::from("zipalign"),
            apksigner: PathBuf::from("apksigner"),
            apksigner_jar: None,
            java: PathBuf::from("java"),
            javac: PathBuf::from("javac"),
            jar: PathBuf::from("jar"),
            jarsigner: PathBuf::from("jarsigner"),
            keytool: PathBuf::from("keytool"),
            kotlinc: PathBuf::from("kotlinc"),
            kotlin_stdlib: PathBuf::from("kotlin-stdlib.jar"),
            kotlin_compiler_jar: None,
            compose_plugin: None,
            serialization_plugin: None,
            compiler_plugins: BTreeMap::new(),
            kotlinc_fingerprint: "2.5.0".into(),
            ndk_dir: None,
        };
        let versions = ToolchainVersions {
            kotlin: Some((2, 5, 0)),
            kotlin_raw: "2.5.0".into(),
            r8: Some((9, 0, 0)),
            r8_raw: "9.0".into(),
            r8_supports_resources: true,
            build_tools: Some((36, 0, 0)),
            platform_api: Some(36),
            aapt2_raw: "aapt2 2.19".into(),
            java_raw: "17".into(),
        };

        let checks_ok = evaluate_compatibility(&tc, &versions, Some(&ws), Some(&base), None);
        assert!(
            checks_ok
                .iter()
                .any(|c| c.level == CompatLevel::Pass && c.message.contains("view_binding enabled")),
            "expected view_binding pass check, got: {checks_ok:?}"
        );

        fs::write(
            layout_dir.join("db_row.xml"),
            r#"<layout xmlns:android="http://schemas.android.com/apk/res/android"><TextView android:id="@+id/label"/></layout>"#,
        )
        .unwrap();
        let checks_warn = evaluate_compatibility(&tc, &versions, Some(&ws), Some(&base), None);
        assert!(
            checks_warn.iter().any(
                |c| c.level == CompatLevel::Warn && c.message.contains("Data Binding <layout>")
            ),
            "expected Data Binding warning check, got: {checks_warn:?}"
        );

        let _ = fs::remove_dir_all(&base);
    }
}
