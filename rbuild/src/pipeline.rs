use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::aab::assemble_aab;
use crate::aar::extract_aar;
use crate::bytecode::{run_bytecode_transforms, BytecodeTransformContext};
use crate::cas::{hash_file_into, sha256_bytes, sha256_file, shared_cache_dir, CasCache, Sha256};
use crate::class_abi;
use crate::codegen::generate_build_config_with_variant;
use crate::config::{
    check_library_compile_sdk_mismatch, resolve_variant, BuildType, ModuleConfig, ModuleKind,
    ResolvedSigning, SigningConfig, Toolchain, WorkspaceConfig,
};
use crate::d8_batch::{
    d8_batch_cache_key, plan_d8_batches, run_d8_batch, run_d8_classes_incremental, run_d8_dex,
    run_warm_sign, run_warm_verify, D8BatchJob, D8DexRequest, D8JarItem, WarmSignRequest,
    D8_ISOLATED_JAR_BYTES, D8_MAX_BATCH_BYTES, D8_MAX_BATCH_JARS,
};
use crate::deflate::DeflateLevel;
use crate::ksp::{ksp_cache_tag, run_ksp2, KspRequest};
use crate::kt_daemon::{
    compile_incremental_with_daemon, compile_with_daemon, ensure_daemon_running,
    format_compiled_files_summary, IcCompileOutcome, IncrementalKotlinRequest,
};
use crate::manifest::validate_manifest;
use crate::manifest_merge::merge_manifests_with_variant;
use crate::ndk::{build_module_native, check_elf_16k_alignment, ELF_PAGE_SIZE_16K};
use crate::plugins::{
    append_resolved_plugin_args, expand_workspace_plugins_with_options,
    generate_google_services_xml, resolve_google_services_json, resolve_module_compiler_plugins,
    run_build_hooks,
};
use crate::resolver::{resolve_dependencies_with_excludes_require, VariantPlatform};
use crate::ui::{fmt_bytes, format_command_failure, LiveProgress};
use crate::versions::{
    cpu_worker_count, detect_available_ram_mb, jvm_heap_arg_for, memory_budget, JvmHeapProfile,
    MemoryMode, MEMORY_STOP_DAEMONS_AVAIL_MB,
};
use crate::view_binding::{classpath_has_androidx_viewbinding, generate_view_bindings};
use crate::workspace::{resolve_build_order, validate_workspace_policies};
use crate::zip_append::append_files_to_apk_with_level;

#[derive(Debug, Clone, Copy)]
pub struct BuildOptions<'a> {
    pub build_type: BuildType,
    pub build_type_name: Option<&'a str>,
    pub flavor: Option<&'a str>,
    pub bundle: bool,
    pub shrink: bool,
    pub use_daemon: bool,
    pub offline: bool,
    pub signing_override: Option<&'a SigningConfig>,
    pub compose_reports_dir: Option<&'a Path>,
    /// Allow project-local plugin packs to run shell hooks / custom bytecode transforms.
    pub allow_hooks: bool,
    /// Fail the build if any resolved artifact lacks a verifiable checksum
    /// (`--require-checksums` / `RBUILD_REQUIRE_CHECKSUMS=1`).
    pub require_checksums: bool,
}

pub struct StageReport {
    pub label: String,
    pub duration: Duration,
    pub cache_hit: bool,
}

pub struct BuildResult {
    pub artifact_path: PathBuf,
    pub artifact_bytes: u64,
    pub total_duration: Duration,
    pub stages: Vec<StageReport>,
    pub warnings: Vec<String>,
    pub verify_output: String,
    pub application_id: String,
}

fn collect_files(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("failed to list {}: {e}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to read dir entry in {}: {e}", dir.display()))?;
    entries.sort_by_key(|e| e.path());
    for entry in entries {
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, ext, out)?;
        } else if ext.is_empty() || path.extension().and_then(|s| s.to_str()) == Some(ext) {
            out.push(path);
        }
    }
    Ok(())
}

fn collect_mapped_dir(
    root: &Path,
    zip_prefix: &str,
    out: &mut BTreeMap<String, PathBuf>,
) -> Result<(), String> {
    if !root.is_dir() {
        return Ok(());
    }
    let mut files = Vec::new();
    collect_files(root, "", &mut files)?;
    for f in files {
        let rel = f
            .strip_prefix(root)
            .unwrap_or(&f)
            .to_string_lossy()
            .replace('\\', "/");
        out.insert(format!("{zip_prefix}/{rel}"), f);
    }
    Ok(())
}

fn collect_ksp_resources(
    res_dir: &Path,
    pg_out: &mut Vec<(String, PathBuf)>,
    extra_out: &mut Vec<(String, PathBuf)>,
) -> Result<(), String> {
    if !res_dir.is_dir() {
        return Ok(());
    }
    let mut rfiles = Vec::new();
    collect_files(res_dir, "", &mut rfiles)?;
    for rf in rfiles {
        let rel = rf
            .strip_prefix(res_dir)
            .unwrap_or(&rf)
            .to_string_lossy()
            .replace('\\', "/");
        if rel.starts_with("META-INF/proguard/") || rel.starts_with("META-INF/com.android.tools/") {
            pg_out.push((rel, rf));
        } else {
            extra_out.push((rel, rf));
        }
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    if !src.is_dir() {
        return Ok(());
    }
    let mut files = Vec::new();
    collect_files(src, "", &mut files)?;
    for f in files {
        let rel = f.strip_prefix(src).unwrap_or(&f);
        let dest = dst.join(rel);
        if let Some(parent) = dest.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        fs::copy(&f, &dest)
            .map_err(|e| format!("failed to copy {} -> {}: {e}", f.display(), dest.display()))?;
    }
    Ok(())
}

fn hash_dir_files(hasher: &mut Sha256, prefix: &str, dir: &Path, ext: &str) -> Result<(), String> {
    let mut files = Vec::new();
    collect_files(dir, ext, &mut files)?;
    for f in files {
        let rel = f
            .strip_prefix(dir)
            .unwrap_or(&f)
            .to_string_lossy()
            .into_owned();
        hash_file_into(hasher, &format!("{prefix}/{rel}"), &f)?;
    }
    Ok(())
}

/// Same as `hash_dir_files`, and also records each file's plain content SHA-256
/// (keyed by absolutized path) while the bytes are already in memory, so the
/// incremental compiler does not need to re-read and re-hash every `.kt` file.
fn hash_dir_files_with_ic_hashes(
    hasher: &mut Sha256,
    prefix: &str,
    dir: &Path,
    ext: &str,
    ic_hashes: &mut HashMap<String, String>,
) -> Result<(), String> {
    let mut files = Vec::new();
    collect_files(dir, ext, &mut files)?;
    for f in files {
        let rel = f
            .strip_prefix(dir)
            .unwrap_or(&f)
            .to_string_lossy()
            .into_owned();
        hash_kt_file_for_cas_and_ic(hasher, &format!("{prefix}/{rel}"), &f, ic_hashes)?;
    }
    Ok(())
}

fn hash_kt_file_for_cas_and_ic(
    hasher: &mut Sha256,
    label: &str,
    path: &Path,
    ic_hashes: &mut HashMap<String, String>,
) -> Result<(), String> {
    let content_sha = crate::cas::hash_file_into_with_content_sha256(hasher, label, path)?;
    ic_hashes.insert(
        crate::config::absolutize_path(path).display().to_string(),
        content_sha,
    );
    Ok(())
}

fn collect_kt_sources(module: &ModuleConfig, out: &mut Vec<PathBuf>) -> Result<(), String> {
    collect_files(&module.kotlin_dir, "kt", out)?;
    if module.java_dir != module.kotlin_dir {
        collect_files(&module.java_dir, "kt", out)?;
    }
    Ok(())
}

fn hash_kt_sources(
    hasher: &mut Sha256,
    module: &ModuleConfig,
    ic_hashes: &mut HashMap<String, String>,
) -> Result<(), String> {
    hash_dir_files_with_ic_hashes(hasher, "kt", &module.kotlin_dir, "kt", ic_hashes)?;
    if module.java_dir != module.kotlin_dir {
        hash_dir_files_with_ic_hashes(hasher, "java-kt", &module.java_dir, "kt", ic_hashes)?;
    }
    Ok(())
}

fn format_kt_stage_label(
    name: &str,
    compose: bool,
    serialization: bool,
    plugin_tags: &[String],
    used_daemon: bool,
    used_ic: bool,
    compiled_summary: Option<&str>,
) -> String {
    let mut tags: Vec<&str> = Vec::new();
    if compose {
        tags.push("+compose");
    }
    if serialization {
        tags.push("+serial");
    }
    for pt in plugin_tags {
        if !tags.contains(&pt.as_str()) {
            tags.push(pt.as_str());
        }
    }
    if used_daemon {
        tags.push(if used_ic { "daemon+ic" } else { "daemon" });
    }
    if let Some(s) = compiled_summary {
        tags.push(s);
    }
    if tags.is_empty() {
        format!("kotlinc :{name}")
    } else {
        format!("kotlinc :{name} ({})", tags.join(", "))
    }
}

fn run_cmd(label: &str, cmd: &mut Command) -> Result<String, String> {
    run_cmd_logged(label, cmd, None)
}

/// Per-stream cap on captured tool output; excess is counted and noted.
const MAX_CMD_OUTPUT_BYTES: u64 = 1024 * 1024;

fn read_capped_output<R: Read + Send + 'static>(
    mut reader: R,
) -> thread::JoinHandle<(Vec<u8>, u64)> {
    thread::spawn(move || {
        let mut retained: Vec<u8> = Vec::new();
        let mut total: u64 = 0;
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    total += n as u64;
                    if (retained.len() as u64) < MAX_CMD_OUTPUT_BYTES {
                        let room = (MAX_CMD_OUTPUT_BYTES as usize).saturating_sub(retained.len());
                        retained.extend_from_slice(&buf[..n.min(room)]);
                    }
                }
                Err(_) => break,
            }
        }
        (retained, total)
    })
}

/// Runs `cmd` capturing stdout+stderr (each capped at `MAX_CMD_OUTPUT_BYTES`),
/// returning the exit status and combined output without formatting failures.
fn run_cmd_captured(
    label: &str,
    cmd: &mut Command,
) -> Result<(std::process::ExitStatus, String), String> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("{label} failed to spawn {:?}: {e}", cmd.get_program()))?;
    let stdout_handle = child.stdout.take().map(read_capped_output);
    let stderr_handle = child.stderr.take().map(read_capped_output);
    let status = child
        .wait()
        .map_err(|e| format!("{label} failed to wait for {:?}: {e}", cmd.get_program()))?;
    let (stdout_bytes, stdout_total) = stdout_handle
        .map(|h| h.join().unwrap_or_default())
        .unwrap_or_default();
    let (stderr_bytes, stderr_total) = stderr_handle
        .map(|h| h.join().unwrap_or_default())
        .unwrap_or_default();
    let mut combined = String::from_utf8_lossy(&stdout_bytes).into_owned();
    if stdout_total > MAX_CMD_OUTPUT_BYTES {
        combined.push_str(&format!(
            "\n... ({label} stdout truncated after {MAX_CMD_OUTPUT_BYTES} of {stdout_total} bytes)\n"
        ));
    }
    combined.push_str(&String::from_utf8_lossy(&stderr_bytes));
    if stderr_total > MAX_CMD_OUTPUT_BYTES {
        combined.push_str(&format!(
            "\n... ({label} stderr truncated after {MAX_CMD_OUTPUT_BYTES} of {stderr_total} bytes)\n"
        ));
    }
    Ok((status, combined))
}

fn run_cmd_logged(
    label: &str,
    cmd: &mut Command,
    out_dir: Option<&Path>,
) -> Result<String, String> {
    let (status, combined) = run_cmd_captured(label, cmd)?;
    if !status.success() {
        return Err(format_command_failure(
            label,
            &status.to_string(),
            &combined,
            out_dir,
        ));
    }
    Ok(combined)
}

/// Extracts the option name from R8's `Unknown option: --flag` error output,
/// used to detect CLI flag drift after an R8 upgrade.
fn r8_unknown_option(raw_output: &str) -> Option<String> {
    for line in raw_output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Unknown option:") {
            let flag = rest.trim();
            if !flag.is_empty() {
                return Some(flag.to_string());
            }
        }
    }
    None
}

fn r8_supports_android_resources(
    java: &Path,
    d8_jar: &Path,
    build_tools_version: &str,
    cas_root: &Path,
) -> bool {
    static MEM_CACHE: OnceLock<Mutex<HashMap<String, bool>>> = OnceLock::new();
    let cache = MEM_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    // Fingerprint by JAR contents (not just path+version) so a replaced or
    // patched d8.jar at the same path cannot reuse a stale probe result.
    let jar_fingerprint = sha256_file(d8_jar).unwrap_or_else(|_| match fs::metadata(d8_jar) {
        Ok(m) => format!("meta-{}-{:?}", m.len(), m.modified().ok()),
        Err(_) => "missing".to_string(),
    });
    let cache_key = format!(
        "{}|{build_tools_version}|{jar_fingerprint}",
        d8_jar.display()
    );
    if let Ok(guard) = cache.lock() {
        if let Some(&v) = guard.get(&cache_key) {
            return v;
        }
    }

    let safe_bt: String = build_tools_version
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let jar_fp_short: String = jar_fingerprint.chars().take(16).collect();
    let disk_marker = cas_root
        .join("worker")
        .join(format!("r8-res-probe-{safe_bt}-{jar_fp_short}.txt"));
    if let Ok(raw) = fs::read_to_string(&disk_marker) {
        let supported = raw.trim() == "1";
        if let Ok(mut guard) = cache.lock() {
            guard.insert(cache_key, supported);
        }
        return supported;
    }

    let supported = Command::new(java)
        .arg("-Xmx256m")
        .arg("-cp")
        .arg(d8_jar)
        .arg("com.android.tools.r8.R8")
        .arg("--help")
        .output()
        .map(|out| {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            text.contains("--android-resources")
        })
        .unwrap_or(false);

    if let Some(parent) = disk_marker.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(&disk_marker, if supported { "1" } else { "0" });
    if let Ok(mut guard) = cache.lock() {
        guard.insert(cache_key, supported);
    }
    supported
}

fn extract_r8_warnings(output: &str) -> Vec<String> {
    const MAX_WARNINGS: usize = 20;
    const META_MARKER: &str = "Provided Metadata instance has version";
    let mut seen = BTreeSet::new();
    let mut meta_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut dup_meta_inf = 0usize;
    let mut saw_meta_parse_banner = false;
    let mut out = Vec::new();
    let mut dropped = 0usize;
    for raw in output.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(pos) = line.find(META_MARKER) {
            let reason = line[pos..].to_string();
            *meta_counts.entry(reason).or_insert(0) += 1;
            continue;
        }
        if line.contains("An error occurred when parsing kotlin metadata") {
            saw_meta_parse_banner = true;
            continue;
        }
        if line.contains("Resource 'META-INF/") && line.contains("already exists") {
            dup_meta_inf += 1;
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let is_warn = lower.starts_with("warning:") || lower.starts_with("warning in ");
        if is_warn && seen.insert(line.to_string()) {
            if out.len() < MAX_WARNINGS {
                out.push(format!("r8: {line}"));
            } else {
                dropped += 1;
            }
        }
    }
    if dropped > 0 {
        out.push(format!("r8: ... and {dropped} more warning(s)"));
    }
    if dup_meta_inf > 0 {
        out.push(format!(
            "r8: {dup_meta_inf} duplicate META-INF resource warning(s) ignored"
        ));
    }
    for (reason, count) in meta_counts {
        if count == 1 {
            out.push(format!("r8: {reason}"));
        } else {
            out.push(format!("r8: {count} classes: {reason}"));
        }
    }
    if saw_meta_parse_banner && out.iter().all(|w| !w.contains(META_MARKER)) {
        out.push(
            "r8: Kotlin metadata version mismatch (update build-tools/R8 to match kotlinc)"
                .to_string(),
        );
    }
    out
}

fn debug_keystore_path(project_dir: &Path) -> PathBuf {
    if let Some(cfg_dir) = crate::versions::user_config_dir() {
        return cfg_dir.join("debug.keystore");
    }
    project_dir.join(".rbuild").join("debug.keystore")
}

fn set_owner_only_permissions(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

fn ensure_debug_keystore(toolchain: &Toolchain, project_dir: &Path) -> Result<PathBuf, String> {
    let ks = debug_keystore_path(project_dir);
    if ks.is_file() {
        set_owner_only_permissions(&ks);
        return Ok(ks);
    }
    if let Some(parent) = ks.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    // Pass the (well-known debug) password via a 0600 password file instead
    // of argv, where any local process could read it from /proc.
    let pass_file = {
        let stem = ks
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("debug.keystore");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        match ks.parent().filter(|p| !p.as_os_str().is_empty()) {
            Some(parent) => parent.join(format!(".{stem}.pass.{}.{nanos}", std::process::id())),
            None => PathBuf::from(format!(".{stem}.pass.{}.{nanos}", std::process::id())),
        }
    };
    let write_result = {
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::OpenOptionsExt;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&pass_file)
                .and_then(|mut f| f.write_all(b"android\n"))
        }
        #[cfg(not(unix))]
        {
            fs::write(&pass_file, b"android\n")
        }
    };
    if let Err(e) = write_result {
        let _ = fs::remove_file(&pass_file);
        return Err(format!(
            "failed to create keystore password file {}: {e}",
            pass_file.display()
        ));
    }
    let mut cmd = Command::new(&toolchain.keytool);
    cmd.args(["-genkeypair", "-v", "-keystore"])
        .arg(&ks)
        .args(["-storepass:file"]);
    cmd.arg(&pass_file)
        .args(["-alias", "androiddebugkey", "-keypass:file"]);
    cmd.arg(&pass_file).args([
        "-keyalg",
        "RSA",
        "-keysize",
        "2048",
        "-validity",
        "10000",
        "-dname",
        "CN=Android Debug,O=rbuild,C=US",
    ]);
    let result = run_cmd("keytool", &mut cmd);
    let _ = fs::remove_file(&pass_file);
    result?;
    set_owner_only_permissions(&ks);
    Ok(ks)
}

fn resolve_signing_for_build(
    build_type: BuildType,
    signing_override: Option<&SigningConfig>,
    ws_signing: Option<&SigningConfig>,
    toolchain: &Toolchain,
    project_dir: &Path,
) -> Result<ResolvedSigning, String> {
    let active_signing = match build_type {
        BuildType::Release => signing_override.or(ws_signing),
        BuildType::Debug => signing_override,
    };
    match active_signing {
        Some(cfg) => cfg.resolve(),
        None => {
            if build_type == BuildType::Release {
                return Err(
                    "release builds cannot use the debug keystore; configure [signing] in rbuild.toml or pass --ks <path> --ks-alias <alias>"
                        .to_string(),
                );
            }
            let ks = ensure_debug_keystore(toolchain, project_dir)?;
            Ok(ResolvedSigning {
                store_file: ks,
                key_alias: "androiddebugkey".to_string(),
                store_password: "android".to_string(),
                key_password: "android".to_string(),
                is_debug: true,
            })
        }
    }
}

fn build_compose_args(
    args: &mut Vec<String>,
    module: &ModuleConfig,
    toolchain: &Toolchain,
    build_type: BuildType,
    reports_dir: Option<&Path>,
) -> Result<(), String> {
    if !module.compose {
        return Ok(());
    }
    let plugin = toolchain.compose_plugin.as_ref().ok_or_else(|| {
        format!(
            "module '{}' sets compose = true, but compose-compiler-plugin.jar was not found next to kotlinc",
            module.name
        )
    })?;
    let source_info = matches!(build_type, BuildType::Debug);
    args.push(format!("-Xplugin={}", plugin.display()));
    args.push("-P".to_string());
    args.push(format!(
        "plugin:androidx.compose.compiler.plugins.kotlin:sourceInformation={source_info}"
    ));
    if let Some(dir) = reports_dir {
        fs::create_dir_all(dir).map_err(|e| {
            format!(
                "failed to create Compose reports dir {}: {e}",
                dir.display()
            )
        })?;
        args.push("-P".to_string());
        args.push(format!(
            "plugin:androidx.compose.compiler.plugins.kotlin:reportsDestination={}",
            dir.display()
        ));
        args.push("-P".to_string());
        args.push(format!(
            "plugin:androidx.compose.compiler.plugins.kotlin:metricsDestination={}",
            dir.display()
        ));
    }
    Ok(())
}

fn build_serialization_args(
    args: &mut Vec<String>,
    module: &ModuleConfig,
    toolchain: &Toolchain,
) -> Result<(), String> {
    if !module.serialization {
        return Ok(());
    }
    let plugin = toolchain.serialization_plugin.as_ref().ok_or_else(|| {
        format!(
            "module '{}' sets serialization = true, but kotlinx-serialization-compiler-plugin.jar was not found next to kotlinc",
            module.name
        )
    })?;
    args.push(format!("-Xplugin={}", plugin.display()));
    Ok(())
}

/// Compiles Kotlin sources via the warm resident Kotlin daemon when enabled and available,
/// falling back cleanly to the `kotlinc` CLI otherwise. Returns `true` if daemon was used.
pub(crate) fn run_kotlinc_shared(
    label: &str,
    args: &[String],
    toolchain: &Toolchain,
    cas: &CasCache,
    use_daemon: bool,
    warnings: &mut Vec<String>,
) -> Result<bool, String> {
    run_kotlinc(label, args, toolchain, cas, use_daemon, None, warnings)
}

fn run_kotlinc(
    label: &str,
    args: &[String],
    toolchain: &Toolchain,
    cas: &CasCache,
    use_daemon: bool,
    out_dir: Option<&Path>,
    warnings: &mut Vec<String>,
) -> Result<bool, String> {
    if use_daemon && toolchain.kotlin_compiler_jar.is_some() {
        match ensure_daemon_running(toolchain, cas.root()) {
            Ok(state) => match compile_with_daemon(&state, args) {
                Ok(_) => return Ok(true),
                Err(err) if err.starts_with("kotlinc daemon exited with") => {
                    let (status_line, body) = err.split_once('\n').unwrap_or((&err, ""));
                    return Err(format_command_failure(label, status_line, body, out_dir));
                }
                Err(err) => {
                    warnings.push(format!(
                        "Kotlin daemon unavailable ({err}); fell back to kotlinc CLI"
                    ));
                }
            },
            Err(err) => {
                warnings.push(format!(
                    "Kotlin daemon unavailable ({err}); fell back to kotlinc CLI"
                ));
            }
        }
    }
    let mut cmd = Command::new(&toolchain.kotlinc);
    for a in args {
        cmd.arg(a);
    }
    run_cmd_logged(label, &mut cmd, out_dir)?;
    Ok(false)
}

struct KotlincRunInfo {
    used_daemon: bool,
    used_ic: bool,
    compiled_summary: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn run_kotlinc_maybe_ic(
    label: &str,
    target_id: &str,
    project_dir: &Path,
    out_classes_dir: &Path,
    kt_sources: &[PathBuf],
    flags: &[String],
    cp_hash: &str,
    flags_hash: &str,
    toolchain: &Toolchain,
    cas: &CasCache,
    use_daemon: bool,
    allow_ic: bool,
    out_dir: Option<&Path>,
    warnings: &mut Vec<String>,
    ic_source_hashes: Option<&HashMap<String, String>>,
) -> Result<KotlincRunInfo, String> {
    if allow_ic && use_daemon && cas.is_enabled() && toolchain.kotlin_compiler_jar.is_some() {
        match compile_incremental_with_daemon(IncrementalKotlinRequest {
            label,
            target_id,
            project_dir,
            out_classes_dir,
            kt_sources,
            flags,
            cp_hash,
            flags_hash,
            toolchain,
            cache_root: cas.root(),
            precomputed_hashes: ic_source_hashes,
        }) {
            Ok(IcCompileOutcome::Compiled {
                incremental,
                compiled_files,
                fallback_reason,
                timings_ms,
            }) => {
                if let Some(reason) = fallback_reason {
                    warnings.push(format!("{label}: fell back to full compile ({reason})"));
                }
                if std::env::var_os("RBUILD_PROFILE_IC").is_some_and(|v| v != "0" && !v.is_empty())
                {
                    let parts: Vec<String> = timings_ms
                        .iter()
                        .map(|(k, ms)| format!("{k}={ms}ms"))
                        .collect();
                    eprintln!("  [ic-profile {label}] {}", parts.join(" "));
                }
                let summary = format_compiled_files_summary(&compiled_files, kt_sources.len());
                return Ok(KotlincRunInfo {
                    used_daemon: true,
                    used_ic: incremental,
                    compiled_summary: Some(summary),
                });
            }
            Ok(IcCompileOutcome::CompiledOnDaemon { fallback_reason }) => {
                warnings.push(format!(
                    "{label}: incremental Kotlin unavailable ({fallback_reason}); fell back to full compile on daemon"
                ));
                return Ok(KotlincRunInfo {
                    used_daemon: true,
                    used_ic: false,
                    compiled_summary: Some(format!("full {} files", kt_sources.len())),
                });
            }
            Ok(IcCompileOutcome::FallbackUnavailable(reason)) => {
                warnings.push(format!(
                    "{label}: incremental Kotlin unavailable ({reason}); fell back to full compile"
                ));
            }
            Err(err)
                if err.starts_with("kotlinc daemon exited with")
                    || err.contains("] kotlinc daemon exited with") =>
            {
                let stripped = err
                    .split_once("] ")
                    .filter(|(p, r)| {
                        p.starts_with('[') && r.starts_with("kotlinc daemon exited with")
                    })
                    .map(|(_, r)| r)
                    .unwrap_or(err.as_str());
                let (status_line, body) = stripped.split_once('\n').unwrap_or((stripped, ""));
                return Err(format_command_failure(label, status_line, body, out_dir));
            }
            Err(err) => return Err(err),
        }
    }
    let mut full_args = flags.to_vec();
    full_args.push("-d".to_string());
    full_args.push(out_classes_dir.display().to_string());
    for src in kt_sources {
        full_args.push(src.display().to_string());
    }
    let used_daemon = run_kotlinc(
        label, &full_args, toolchain, cas, use_daemon, out_dir, warnings,
    )?;
    Ok(KotlincRunInfo {
        used_daemon,
        used_ic: false,
        compiled_summary: Some(format!("full {} files", kt_sources.len())),
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DexClassManifest {
    bt_version: String,
    min_sdk: u32,
    build_type: String,
    cp_hash: String,
    classes: std::collections::BTreeMap<String, String>,
}

impl DexClassManifest {
    fn parse(raw: &str) -> Option<Self> {
        let mut lines = raw.lines();
        if lines.next()?.trim() != "dex-manifest-v1" {
            return None;
        }
        let bt_version = lines.next()?.strip_prefix("bt=")?.trim().to_string();
        let min_sdk = lines
            .next()?
            .strip_prefix("min_sdk=")?
            .trim()
            .parse::<u32>()
            .ok()?;
        let build_type = lines.next()?.strip_prefix("mode=")?.trim().to_string();
        let cp_hash = lines.next()?.strip_prefix("cp=")?.trim().to_string();
        let mut classes = std::collections::BTreeMap::new();
        for line in lines {
            if line.trim().is_empty() {
                continue;
            }
            let (hash, rel) = line.split_once('|')?;
            classes.insert(rel.to_string(), hash.to_string());
        }
        Some(Self {
            bt_version,
            min_sdk,
            build_type,
            cp_hash,
            classes,
        })
    }

    fn serialize(&self) -> String {
        let mut out = format!(
            "dex-manifest-v1\nbt={}\nmin_sdk={}\nmode={}\ncp={}\n",
            self.bt_version, self.min_sdk, self.build_type, self.cp_hash
        );
        for (rel, hash) in &self.classes {
            out.push_str(hash);
            out.push('|');
            out.push_str(rel);
            out.push('\n');
        }
        out
    }
}

#[derive(Debug, PartialEq, Eq)]
struct DexClassDiff {
    incremental_possible: bool,
    invalidated_reason: Option<String>,
    changed: Vec<String>,
    removed: Vec<String>,
}

fn compute_dex_class_diff(
    prev: Option<&DexClassManifest>,
    bt_version: &str,
    min_sdk: u32,
    build_type: &str,
    cp_hash: &str,
    current: &std::collections::BTreeMap<String, String>,
    per_class_dir: &Path,
) -> DexClassDiff {
    let Some(prev) = prev else {
        return DexClassDiff {
            incremental_possible: false,
            invalidated_reason: None,
            changed: current.keys().cloned().collect(),
            removed: Vec::new(),
        };
    };
    let reason = if prev.bt_version != bt_version {
        Some("build-tools version changed".to_string())
    } else if prev.min_sdk != min_sdk {
        Some("minSdk changed".to_string())
    } else if prev.build_type != build_type {
        Some("build type changed".to_string())
    } else if prev.cp_hash != cp_hash {
        Some("desugar classpath changed".to_string())
    } else {
        None
    };
    if reason.is_some() {
        return DexClassDiff {
            incremental_possible: false,
            invalidated_reason: reason,
            changed: current.keys().cloned().collect(),
            removed: Vec::new(),
        };
    }
    let mut changed = Vec::new();
    for (rel, hash) in current {
        let dex_path = class_rel_to_dex_path(per_class_dir, rel);
        match prev.classes.get(rel) {
            Some(old) if old == hash && dex_path.is_file() => {}
            _ => changed.push(rel.clone()),
        }
    }
    let mut removed = Vec::new();
    for old_rel in prev.classes.keys() {
        if !current.contains_key(old_rel) {
            removed.push(old_rel.clone());
        }
    }
    DexClassDiff {
        incremental_possible: true,
        invalidated_reason: None,
        changed,
        removed,
    }
}

fn class_rel_to_dex_path(per_class_dir: &Path, rel_class: &str) -> PathBuf {
    let stem = rel_class.strip_suffix(".class").unwrap_or(rel_class);
    per_class_dir.join(format!("{stem}.dex"))
}

type ClassRelMap = std::collections::BTreeMap<String, (PathBuf, String)>;

fn collect_classes_by_pkg_rel(roots: &[PathBuf]) -> Result<(ClassRelMap, Vec<PathBuf>), String> {
    let mut by_rel = std::collections::BTreeMap::new();
    let mut ordered = Vec::new();
    for root in roots {
        if !root.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        collect_files(root, "class", &mut files)?;
        files.sort();
        for f in files {
            if let Ok(rel) = f.strip_prefix(root) {
                let rel_str = rel.to_string_lossy().replace('\\', "/");
                let hash = sha256_file(&f)?;
                by_rel.insert(rel_str, (f.clone(), hash));
                ordered.push(f);
            }
        }
    }
    ordered.sort();
    Ok((by_rel, ordered))
}

#[allow(clippy::too_many_arguments)]
fn run_d8_app_maybe_incremental(
    target_id: &str,
    class_roots: &[PathBuf],
    libs: &[PathBuf],
    classpath: &[PathBuf],
    out_dex_dir: &Path,
    min_sdk: u32,
    build_type: BuildType,
    merge_intermediate: bool,
    cp_hash: &str,
    toolchain: &Toolchain,
    cas: &CasCache,
    fallback_work_dir: &Path,
    use_daemon: bool,
    warnings: &mut Vec<String>,
) -> Result<(bool, String), String> {
    let (by_rel, all_files) = collect_classes_by_pkg_rel(class_roots)?;
    let total = all_files.len();
    if min_sdk < 24 {
        warnings.push(format!(
            "d8 app: incremental per-class dexing requires minSdk >= 24 (got {min_sdk}); running full d8"
        ));
        let used_daemon = run_d8_dex(D8DexRequest {
            inputs: &all_files,
            libs,
            classpath,
            out_dir: out_dex_dir,
            min_sdk,
            build_type,
            intermediate: merge_intermediate,
            toolchain,
            cache_root: cas.root(),
            use_daemon,
        })?;
        let dtag = if used_daemon { ", daemon" } else { "" };
        return Ok((used_daemon, format!("d8 app ({total} classes{dtag})")));
    }

    let ic_dir = if cas.is_enabled() {
        cas.root().join("dex-classes").join(target_id)
    } else {
        fallback_work_dir.join("class-dex")
    };
    let _dex_cache_lock = crate::lock::FileLock::acquire(
        &cas.root()
            .join("dex-classes")
            .join(format!("{target_id}.lock")),
        &format!("app dex cache {target_id}"),
        Some(std::time::Duration::from_secs(300)),
    )?;
    let per_class_dir = ic_dir.join("dex");
    let manifest_path = ic_dir.join("dex-manifest.txt");

    let current_hashes: std::collections::BTreeMap<String, String> = by_rel
        .iter()
        .map(|(k, (_, h))| (k.clone(), h.clone()))
        .collect();
    let prev_manifest = fs::read_to_string(&manifest_path)
        .ok()
        .and_then(|s| DexClassManifest::parse(&s));

    let diff = compute_dex_class_diff(
        prev_manifest.as_ref(),
        &toolchain.build_tools_version,
        min_sdk,
        build_type.as_str(),
        cp_hash,
        &current_hashes,
        &per_class_dir,
    );

    let is_inc = diff.incremental_possible;
    if !is_inc {
        if let Some(reason) = &diff.invalidated_reason {
            warnings.push(format!(
                "d8 app: per-class dex cache invalidated ({reason}); re-dexing all {total} classes"
            ));
        }
        let _ = fs::remove_dir_all(&ic_dir);
    }
    fs::create_dir_all(&per_class_dir)
        .map_err(|e| format!("mkdir {} failed: {e}", per_class_dir.display()))?;

    for rem in &diff.removed {
        let stale = class_rel_to_dex_path(&per_class_dir, rem);
        if stale.exists() {
            let _ = fs::remove_file(&stale);
        }
    }

    let changed_inputs: Vec<PathBuf> = diff
        .changed
        .iter()
        .filter_map(|rel| by_rel.get(rel).map(|(p, _)| p.clone()))
        .collect();

    let mut used_daemon = false;
    if !changed_inputs.is_empty() {
        let step_res = run_d8_classes_incremental(D8DexRequest {
            inputs: &changed_inputs,
            libs,
            classpath,
            out_dir: &per_class_dir,
            min_sdk,
            build_type,
            intermediate: true,
            toolchain,
            cache_root: cas.root(),
            use_daemon,
        });
        match step_res {
            Ok(d) => used_daemon = d,
            Err(err) => {
                let first = err.lines().find(|l| !l.trim().is_empty()).unwrap_or(&err);
                warnings.push(format!(
                    "d8 app: incremental per-class dexing failed ({first}); falling back to full d8"
                ));
                let _ = fs::remove_dir_all(&ic_dir);
                let _ = fs::remove_dir_all(out_dex_dir);
                let used = run_d8_dex(D8DexRequest {
                    inputs: &all_files,
                    libs,
                    classpath,
                    out_dir: out_dex_dir,
                    min_sdk,
                    build_type,
                    intermediate: merge_intermediate,
                    toolchain,
                    cache_root: cas.root(),
                    use_daemon,
                })?;
                let dtag = if used { ", daemon" } else { "" };
                return Ok((used, format!("d8 app ({total} classes{dtag})")));
            }
        }
    }

    let mut per_dex_files = Vec::new();
    collect_files(&per_class_dir, "dex", &mut per_dex_files)?;
    per_dex_files.sort();
    if per_dex_files.is_empty() && !all_files.is_empty() {
        warnings.push(
            "d8 app: per-class dex cache produced no .dex files; falling back to full d8"
                .to_string(),
        );
        let _ = fs::remove_dir_all(&ic_dir);
        let used = run_d8_dex(D8DexRequest {
            inputs: &all_files,
            libs,
            classpath,
            out_dir: out_dex_dir,
            min_sdk,
            build_type,
            intermediate: merge_intermediate,
            toolchain,
            cache_root: cas.root(),
            use_daemon,
        })?;
        let dtag = if used { ", daemon" } else { "" };
        return Ok((used, format!("d8 app ({total} classes{dtag})")));
    }

    let _ = fs::remove_dir_all(out_dex_dir);
    let merge_used = run_d8_dex(D8DexRequest {
        inputs: &per_dex_files,
        libs: &[],
        classpath: &[],
        out_dir: out_dex_dir,
        min_sdk,
        build_type,
        intermediate: merge_intermediate,
        toolchain,
        cache_root: cas.root(),
        use_daemon,
    })?;
    used_daemon |= merge_used;

    let manifest = DexClassManifest {
        bt_version: toolchain.build_tools_version.clone(),
        min_sdk,
        build_type: build_type.as_str().to_string(),
        cp_hash: cp_hash.to_string(),
        classes: current_hashes,
    };
    let _ = fs::write(&manifest_path, manifest.serialize());

    let label = if is_inc {
        let dtag = if used_daemon { ", daemon+ic" } else { ", ic" };
        format!("d8 app ({}/{total} changed{dtag})", changed_inputs.len())
    } else {
        let dtag = if used_daemon { ", daemon" } else { "" };
        format!("d8 app ({total} classes{dtag})")
    };
    Ok((used_daemon, label))
}

fn should_separate_lib_dex(build_type: BuildType, shrink: bool, min_sdk: u32) -> bool {
    build_type == BuildType::Debug && !shrink && min_sdk >= 21
}

pub(crate) fn collect_external_deps(
    modules: &[&ModuleConfig],
    build_type: BuildType,
) -> Vec<String> {
    let mut ext_roots = Vec::new();
    for m in modules {
        for d in &m.external_deps {
            if !ext_roots.contains(d) {
                ext_roots.push(d.clone());
            }
        }
        if build_type == BuildType::Debug {
            for d in &m.debug_external_deps {
                if !ext_roots.contains(d) {
                    ext_roots.push(d.clone());
                }
            }
        } else if build_type == BuildType::Release {
            for d in &m.release_external_deps {
                if !ext_roots.contains(d) {
                    ext_roots.push(d.clone());
                }
            }
        }
    }
    ext_roots
}

fn dex_file_sort_key(path: &Path) -> (u32, String) {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .to_string();
    let num = if name == "classes.dex" {
        1
    } else if let Some(rest) = name
        .strip_prefix("classes")
        .and_then(|s| s.strip_suffix(".dex"))
    {
        rest.parse::<u32>().unwrap_or(u32::MAX)
    } else {
        u32::MAX
    };
    (num, name)
}

fn collect_sorted_dex_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    collect_files(dir, "dex", &mut files)?;
    files.sort_by_key(|a| dex_file_sort_key(a));
    Ok(files)
}

fn sequential_dex_name(index_one_based: usize) -> String {
    if index_one_based == 1 {
        "classes.dex".to_string()
    } else {
        format!("classes{index_one_based}.dex")
    }
}

fn assemble_separate_dex_dir(
    app_dex_files: &[PathBuf],
    lib_dex_files: &[PathBuf],
    out_dex_dir: &Path,
) -> Result<usize, String> {
    if out_dex_dir.exists() {
        fs::remove_dir_all(out_dex_dir)
            .map_err(|e| format!("failed to clear {}: {e}", out_dex_dir.display()))?;
    }
    fs::create_dir_all(out_dex_dir)
        .map_err(|e| format!("failed to create {}: {e}", out_dex_dir.display()))?;
    let mut idx = 1usize;
    for src in app_dex_files.iter().chain(lib_dex_files.iter()) {
        let dest = out_dex_dir.join(sequential_dex_name(idx));
        if fs::hard_link(src, &dest).is_err() {
            fs::copy(src, &dest).map_err(|e| {
                format!(
                    "failed to copy dex {} -> {}: {e}",
                    src.display(),
                    dest.display()
                )
            })?;
        }
        idx += 1;
    }
    Ok(idx - 1)
}

/// Rejects values that are not a single safe path component (module names,
/// variant slugs). Such values are joined onto work/output directories that
/// are later recursively deleted, so traversal here is arbitrary deletion.
fn validate_path_component(value: &str, what: &str) -> Result<(), String> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.contains('/')
        || value.contains('\\')
        || value.contains('\0')
        || value.chars().any(|c| (c as u32) < 0x20)
    {
        return Err(format!(
            "invalid {what} '{value}': must be a single path component without separators"
        ));
    }
    Ok(())
}

/// Verifies `child` is exactly `parent/<one normal component>` before a
/// recursive delete is performed on it.
fn ensure_single_child(parent: &Path, child: &Path, what: &str) -> Result<(), String> {
    let rel = child.strip_prefix(parent).map_err(|_| {
        format!(
            "{what} {} is not under {}",
            child.display(),
            parent.display()
        )
    })?;
    let mut comps = rel.components();
    let ok = matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none();
    if !ok {
        return Err(format!(
            "{what} {} is not a single directory under {}",
            child.display(),
            parent.display()
        ));
    }
    Ok(())
}

/// Rejects argument values that would be parsed as CLI options by external
/// tools (signing/zipalign inputs, aliases, keystore paths).
fn validate_cli_arg(value: &Path, what: &str) -> Result<(), String> {
    if value.as_os_str().to_string_lossy().starts_with('-') {
        return Err(format!(
            "{what} '{}' starts with '-'; prefix it with './' or use an absolute path",
            value.display()
        ));
    }
    Ok(())
}

fn validate_cli_text_arg(value: &str, what: &str) -> Result<(), String> {
    if value.starts_with('-') {
        return Err(format!("{what} '{value}' starts with '-'"));
    }
    Ok(())
}

/// Removes project-defined shell hooks and custom bytecode transforms when
/// `--allow-hooks` / `RBUILD_ALLOW_HOOKS=1` was not passed, returning the
/// filtered workspace plus one warning per skipped entry.
fn gate_config_exec_surfaces(
    ws: &WorkspaceConfig,
    allow_hooks: bool,
) -> (WorkspaceConfig, Vec<String>) {
    if allow_hooks {
        return (ws.clone(), Vec::new());
    }
    let mut gated = ws.clone();
    let mut warnings = Vec::new();
    for cmd in gated.pre_build.drain(..) {
        if !cmd.trim().is_empty() {
            warnings.push(format!(
                "workspace pre_build hook skipped (pass --allow-hooks to run): {cmd}"
            ));
        }
    }
    for cmd in gated.post_build.drain(..) {
        if !cmd.trim().is_empty() {
            warnings.push(format!(
                "workspace post_build hook skipped (pass --allow-hooks to run): {cmd}"
            ));
        }
    }
    for m in &mut gated.modules {
        for cmd in m.pre_build.drain(..) {
            if !cmd.trim().is_empty() {
                warnings.push(format!(
                    "module '{}' pre_build hook skipped (pass --allow-hooks to run): {cmd}",
                    m.name
                ));
            }
        }
        for cmd in m.post_build.drain(..) {
            if !cmd.trim().is_empty() {
                warnings.push(format!(
                    "module '{}' post_build hook skipped (pass --allow-hooks to run): {cmd}",
                    m.name
                ));
            }
        }
        let mut kept_transforms = Vec::new();
        for tr in m.bytecode_transforms.drain(..) {
            if tr.trim().is_empty() {
                continue;
            }
            if tr.trim().eq_ignore_ascii_case("hilt") {
                kept_transforms.push(tr);
            } else {
                warnings.push(format!(
                    "module '{}' bytecode transform skipped (pass --allow-hooks to run): {tr}",
                    m.name
                ));
            }
        }
        m.bytecode_transforms = kept_transforms;
    }
    (gated, warnings)
}

/// Result of the backgroundable `d8 libs` stage.
struct LibDexOutcome {
    all_jars_for_dex: Vec<PathBuf>,
    lib_dex_dirs: Vec<PathBuf>,
    lib_dex_keys: Vec<String>,
    stage: StageReport,
}

/// Join handle for the `d8 libs` stage when it is overlapped with the Kotlin
/// compilation stages. Dropping the handle cancels the worker and joins it so
/// early build errors never leak a writer into the work/cache directories.
struct BackgroundDex {
    handle: Option<thread::JoinHandle<Result<LibDexOutcome, String>>>,
    cancel: Arc<AtomicBool>,
}

impl BackgroundDex {
    fn is_finished(&self) -> bool {
        self.handle.as_ref().is_some_and(|h| h.is_finished())
    }

    fn join(mut self) -> Result<LibDexOutcome, String> {
        let Some(handle) = self.handle.take() else {
            return Err("background d8 libs job missing".to_string());
        };
        match handle.join() {
            Ok(res) => res,
            Err(_) => Err("d8 libs worker panicked".to_string()),
        }
    }
}

impl Drop for BackgroundDex {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.cancel.store(true, Ordering::Relaxed);
            if cfg!(test) {
                // Unit tests clean up temporary directories right after a
                // build returns, so wait for the worker deterministically.
                let _ = handle.join();
            }
            // In production, an early build error detaches the worker: it
            // checks the cancel flag before starting new work or publishing
            // cache entries, and writes only to a per-invocation directory.
        }
    }
}

/// Whether independent stages (D8 library dexing + Kotlin compilation) may run
/// concurrently. Decided by the process memory budget (normal mode requires
/// at least 2048 MiB available and 4 GB total RAM); `RBUILD_PARALLEL_STAGES`
/// overrides the decision.
fn parallel_stages_enabled() -> bool {
    memory_budget().parallel_stages
}

/// Safety valve: if memory was tight during/after the build, stop idle build
/// daemons (KSP first, then D8, then Kotlin) so the device stays responsive.
/// Daemons restart on demand at the next build.
fn maybe_release_daemons_under_pressure(cache_root: &Path, warnings: &mut Vec<String>) {
    if cfg!(test) {
        return;
    }
    let budget = memory_budget();
    let avail_now = detect_available_ram_mb();
    let under_pressure = budget.stop_daemons_after_build
        || avail_now.is_some_and(|mb| mb < MEMORY_STOP_DAEMONS_AVAIL_MB);
    if !under_pressure {
        return;
    }
    let mut stopped: Vec<&str> = Vec::new();
    if crate::ksp::stop_ksp_daemon(cache_root).unwrap_or(false) {
        stopped.push("KSP");
    }
    if detect_available_ram_mb().is_some_and(|mb| mb < MEMORY_STOP_DAEMONS_AVAIL_MB)
        && crate::d8_batch::stop_d8_daemon(cache_root).unwrap_or(false)
    {
        stopped.push("D8");
    }
    if detect_available_ram_mb().is_some_and(|mb| mb < MEMORY_STOP_DAEMONS_AVAIL_MB)
        && crate::kt_daemon::stop_daemon(cache_root).unwrap_or(false)
    {
        stopped.push("Kotlin");
    }
    if !stopped.is_empty() {
        warnings.push(format!(
            "low memory ({} MiB available): stopped idle {} daemon(s) to free RAM; the next build restarts them on demand",
            avail_now.unwrap_or(0),
            stopped.join("/")
        ));
    }
}

/// Dexes all library JARs (external deps, compiler-plugin runtime JARs, and the
/// Kotlin stdlib) into per-batch DEX directories, reusing the shared action
/// cache. Pure with respect to UI state so it can run concurrently with the
/// Kotlin compilation stages.
#[allow(clippy::too_many_arguments)]
fn dex_library_jars(
    dep_jars: &[PathBuf],
    extra_runtime_jars: &[PathBuf],
    known_jar_sha: &HashMap<PathBuf, String>,
    toolchain: &Toolchain,
    cas: &CasCache,
    lib_dex_root: &Path,
    work_dir: &Path,
    min_sdk: u32,
    build_type: BuildType,
    use_daemon: bool,
    mut detail: Option<Arc<Mutex<String>>>,
    cancel: &AtomicBool,
) -> Result<LibDexOutcome, String> {
    let t_lib = Instant::now();
    let mut all_jars_for_dex = dep_jars.to_vec();
    all_jars_for_dex.extend(extra_runtime_jars.iter().cloned());
    all_jars_for_dex.push(toolchain.kotlin_stdlib.clone());

    let total_jars = all_jars_for_dex.len();
    let mut lib_dex_dirs: Vec<PathBuf> = Vec::with_capacity(total_jars);
    let mut lib_dex_keys: Vec<String> = Vec::with_capacity(total_jars);
    let mut uncached_items: Vec<D8JarItem> = Vec::new();
    let mut cached_jars = 0usize;
    let set_detail = |detail: &mut Option<Arc<Mutex<String>>>, msg: String| {
        if let Some(d) = detail {
            if let Ok(mut guard) = d.lock() {
                *guard = msg;
            }
        }
    };
    set_detail(&mut detail, format!("0/{total_jars} jars"));
    if cancel.load(Ordering::Relaxed) {
        return Err("d8 library dexing cancelled".to_string());
    }
    let unhashed: Vec<(usize, PathBuf)> = all_jars_for_dex
        .iter()
        .enumerate()
        .filter_map(|(i, p)| (!known_jar_sha.contains_key(p)).then_some((i, p.clone())))
        .collect();
    let mut computed_shas: HashMap<usize, String> = HashMap::new();
    if !unhashed.is_empty() {
        let workers = cpu_worker_count(8).min(unhashed.len());
        let cursor = AtomicUsize::new(0);
        let hash_results: Vec<Result<Vec<(usize, String)>, String>> = thread::scope(|s| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let cursor = &cursor;
                let unhashed = &unhashed;
                handles.push(s.spawn(move || {
                    let mut local = Vec::new();
                    loop {
                        let pos = cursor.fetch_add(1, Ordering::Relaxed);
                        if pos >= unhashed.len() {
                            break;
                        }
                        let (idx, ref p) = unhashed[pos];
                        local.push((idx, sha256_file(p)?));
                    }
                    Ok::<_, String>(local)
                }));
            }
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err("jar hash worker panicked".to_string()))
                })
                .collect()
        });
        for res in hash_results {
            for (idx, sha) in res? {
                computed_shas.insert(idx, sha);
            }
        }
    }
    let shared_dex_cas =
        CasCache::new(shared_cache_dir(), cas.is_enabled()).with_remote(cas.remote_config());
    let check_shared_then_local = |key: &str, dest: &Path| -> Result<bool, String> {
        if shared_dex_cas.restore_dir(key, dest)? {
            return Ok(true);
        }
        if shared_dex_cas.root() != cas.root() && cas.restore_dir(key, dest)? {
            let _ = shared_dex_cas.store_dir(key, dest);
            return Ok(true);
        }
        Ok(false)
    };
    for (idx, jar_path) in all_jars_for_dex.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return Err("d8 library dexing cancelled".to_string());
        }
        let jar_sha = match known_jar_sha.get(jar_path) {
            Some(s) => s.clone(),
            None => computed_shas[&idx].clone(),
        };
        let single_item = D8JarItem {
            jar_path: jar_path.clone(),
            jar_sha: jar_sha.clone(),
            size_bytes: fs::metadata(jar_path)
                .map_err(|e| format!("failed to stat {}: {e}", jar_path.display()))?
                .len(),
        };
        let single_key = d8_batch_cache_key(
            &toolchain.build_tools_version,
            build_type,
            min_sdk,
            std::slice::from_ref(&single_item),
        );
        let single_dest = lib_dex_root.join(&jar_sha[..16]);
        if check_shared_then_local(&single_key, &single_dest)? {
            lib_dex_dirs.push(single_dest);
            lib_dex_keys.push(single_key);
            cached_jars += 1;
            set_detail(&mut detail, format!("{cached_jars}/{total_jars} jars"));
        } else {
            uncached_items.push(single_item);
        }
    }
    let planned_batches = plan_d8_batches(
        &uncached_items,
        D8_MAX_BATCH_BYTES,
        D8_MAX_BATCH_JARS,
        D8_ISOLATED_JAR_BYTES,
    );
    let mut misses: Vec<(String, D8BatchJob)> = Vec::new();
    for batch in planned_batches {
        let batch_key =
            d8_batch_cache_key(&toolchain.build_tools_version, build_type, min_sdk, &batch);
        let dest = if batch.len() == 1 {
            lib_dex_root.join(&batch[0].jar_sha[..16])
        } else {
            lib_dex_root.join(format!("batch-{}", &batch_key[..16]))
        };
        // Single-JAR misses were already checked above against the exact same key.
        let batch_hit = batch.len() > 1 && check_shared_then_local(&batch_key, &dest)?;
        if !batch_hit {
            misses.push((
                batch_key.clone(),
                D8BatchJob {
                    jar_paths: batch.into_iter().map(|i| i.jar_path).collect(),
                    out_dir: dest.clone(),
                },
            ));
        }
        lib_dex_dirs.push(dest);
        lib_dex_keys.push(batch_key);
    }
    lib_dex_keys.sort();
    let miss_batch_count = misses.len();
    let mut used_d8_daemon = false;
    if !misses.is_empty() {
        if cancel.load(Ordering::Relaxed) {
            return Err("d8 library dexing cancelled".to_string());
        }
        let jobs: Vec<D8BatchJob> = misses
            .iter()
            .map(|(_, j)| D8BatchJob {
                jar_paths: j.jar_paths.clone(),
                out_dir: j.out_dir.clone(),
            })
            .collect();
        let cached_before_dex = cached_jars;
        let detail_for_progress = detail.clone();
        let d8_progress = move |done: usize, _total: usize| {
            let overall = (cached_before_dex + done).min(total_jars);
            if let Some(d) = &detail_for_progress {
                if let Ok(mut d) = d.lock() {
                    *d = format!("{overall}/{total_jars} jars");
                }
            }
        };
        used_d8_daemon = run_d8_batch(
            &jobs,
            min_sdk,
            build_type,
            toolchain,
            cas.root(),
            work_dir,
            use_daemon,
            Some(&d8_progress),
        )?;
        if cancel.load(Ordering::Relaxed) {
            return Err("d8 library dexing cancelled".to_string());
        }
        for (key, job) in &misses {
            shared_dex_cas.store_dir(key, &job.out_dir)?;
        }
    }
    let dur = t_lib.elapsed();
    let stage = if miss_batch_count > 0 {
        let dtag = if used_d8_daemon { ", daemon" } else { "" };
        let bword = if miss_batch_count == 1 {
            "batch"
        } else {
            "batches"
        };
        let label = format!("d8 libs ({total_jars} jars, {miss_batch_count} {bword}{dtag})");
        StageReport {
            label,
            duration: dur,
            cache_hit: false,
        }
    } else {
        let label = format!("d8 libs ({total_jars} jars)");
        StageReport {
            label,
            duration: dur,
            cache_hit: !all_jars_for_dex.is_empty(),
        }
    };
    Ok(LibDexOutcome {
        all_jars_for_dex,
        lib_dex_dirs,
        lib_dex_keys,
        stage,
    })
}

/// Output of the timed KSP2 stage for one module.
struct KspStageOutput {
    kotlin_sources: Vec<PathBuf>,
    java_sources: Vec<PathBuf>,
    classes_dir: Option<PathBuf>,
    stage: StageReport,
}

/// Runs KSP2 as its own reported stage for a module, returning generated
/// Kotlin/Java sources and class outputs.
#[allow(clippy::too_many_arguments)]
fn run_module_ksp_stage(
    module: &ModuleConfig,
    project_dir: &Path,
    toolchain: &Toolchain,
    cas: &CasCache,
    offline: bool,
    gen_dir: &PathBuf,
    java_roots: &mut Vec<PathBuf>,
    r_classes: Option<&Path>,
    dep_jars: &[PathBuf],
    runtime_jars: &[PathBuf],
    lib_cp_dirs: &[PathBuf],
    out_base_dir: &Path,
    ksp_res_key: &str,
    ksp_proguard_files: &mut Vec<(String, PathBuf)>,
    ksp_res_extras: &mut Vec<(String, PathBuf)>,
    use_daemon: bool,
    ui: &mut LiveProgress,
) -> Result<KspStageOutput, String> {
    let mut ksp_cp = vec![
        toolchain.android_jar.clone(),
        toolchain.kotlin_stdlib.clone(),
    ];
    if let Some(r) = r_classes {
        ksp_cp.push(r.to_path_buf());
    }
    ksp_cp.extend(dep_jars.iter().cloned());
    ksp_cp.extend(runtime_jars.iter().cloned());
    ksp_cp.extend(lib_cp_dirs.iter().cloned());

    ui.start_stage(&format!("ksp :{}", module.name));
    let t_ksp = Instant::now();
    let effective_use_daemon = use_daemon && memory_budget().ksp_daemon;
    let ksp_out = run_ksp2(KspRequest {
        module,
        project_dir,
        gen_source_roots: std::slice::from_ref(gen_dir),
        java_source_roots: java_roots,
        classpath: &ksp_cp,
        out_base_dir,
        cache_root: cas.root(),
        toolchain,
        offline,
        use_daemon: effective_use_daemon,
    })?;
    let mut kotlin_sources = Vec::new();
    collect_files(&ksp_out.kotlin_dir, "kt", &mut kotlin_sources)?;
    let mut java_sources = Vec::new();
    collect_files(&ksp_out.java_dir, "java", &mut java_sources)?;
    let classes_dir = ksp_out
        .classes_dir
        .is_dir()
        .then(|| ksp_out.classes_dir.clone());
    if ksp_out.resources_dir.is_dir() {
        cas.store_dir(ksp_res_key, &ksp_out.resources_dir)?;
        collect_ksp_resources(&ksp_out.resources_dir, ksp_proguard_files, ksp_res_extras)?;
    }
    if ksp_out.java_dir.is_dir() {
        java_roots.push(ksp_out.java_dir);
    }
    let dur = t_ksp.elapsed();
    let label = format!(
        "ksp :{} ({} kt, {} java)",
        module.name,
        kotlin_sources.len(),
        java_sources.len()
    );
    ui.finish_stage(&label, dur, false);
    Ok(KspStageOutput {
        kotlin_sources,
        java_sources,
        classes_dir,
        stage: StageReport {
            label,
            duration: dur,
            cache_hit: false,
        },
    })
}

pub fn build_workspace_target(
    ws: &WorkspaceConfig,
    project_dir: &Path,
    target_name: &str,
    opts: BuildOptions<'_>,
    toolchain: &Toolchain,
    cas: &CasCache,
    out_dir: &Path,
) -> Result<BuildResult, String> {
    let mut ui = LiveProgress::new();
    let mut res = build_workspace_target_inner(
        ws,
        project_dir,
        target_name,
        opts,
        toolchain,
        cas,
        out_dir,
        &mut ui,
    );
    if res.is_err() {
        ui.fail_active();
    }
    if let Ok(ref mut result) = res {
        maybe_release_daemons_under_pressure(cas.root(), &mut result.warnings);
    }
    res
}

#[allow(clippy::too_many_arguments)]
fn build_workspace_target_inner(
    ws: &WorkspaceConfig,
    project_dir: &Path,
    target_name: &str,
    opts: BuildOptions<'_>,
    toolchain: &Toolchain,
    cas: &CasCache,
    out_dir: &Path,
    ui: &mut LiveProgress,
) -> Result<BuildResult, String> {
    let total_start = Instant::now();
    let mut stages = Vec::new();
    let mut warnings = Vec::new();
    let build_type = opts.build_type;

    // Single memory-policy snapshot for this build: determines whether stages
    // may overlap, whether KSP uses a resident daemon, worker limits, daemon
    // heap caps, and daemon idle timeouts.
    let budget = memory_budget();
    if !budget.ksp_daemon {
        // In constrained/critical memory modes avoid keeping a third resident JVM.
        let _ = crate::ksp::stop_ksp_daemon(cas.root());
    }
    if budget.mode != MemoryMode::Normal {
        warnings.push(format!(
            "{} mode ({} MiB available): {} stages, KSP {}, {} workers",
            budget.mode.as_str(),
            budget.available_mb.unwrap_or(0),
            if budget.parallel_stages {
                "parallel"
            } else {
                "sequential"
            },
            if budget.ksp_daemon { "daemon" } else { "CLI" },
            budget.max_workers
        ));
    }

    // Project-defined exec surfaces (workspace/module `[hooks]` and shell
    // `bytecode_transforms` in rbuild.toml) share the same opt-in gate as
    // project-local plugin packs. The built-in `hilt` transform is pure Rust
    // and always allowed.
    let (raw_ws, hook_warnings) = gate_config_exec_surfaces(ws, opts.allow_hooks);
    let (expanded_ws, plugin_warnings) =
        expand_workspace_plugins_with_options(&raw_ws, project_dir, opts.allow_hooks);
    warnings.extend(hook_warnings);
    warnings.extend(plugin_warnings);
    let ws = &expanded_ws;

    validate_workspace_policies(ws)?;
    let order = resolve_build_order(ws, target_name)?;
    let by_name: HashMap<&str, &ModuleConfig> =
        ws.modules.iter().map(|m| (m.name.as_str(), m)).collect();

    validate_path_component(target_name, "target module name")?;
    for name in &order {
        validate_path_component(name, "module name")?;
    }

    let target_module = *by_name
        .get(target_name)
        .ok_or_else(|| format!("target module '{target_name}' not found"))?;
    if target_module.kind != ModuleKind::App {
        return Err(format!(
            "module '{target_name}' is a library; specify an app module to build an APK/AAB"
        ));
    }

    let bt_name = opts.build_type_name.unwrap_or_else(|| build_type.as_str());
    let variant = resolve_variant(ws, target_module, bt_name, opts.flavor)?;
    // Validate release signing (or --ks override) up front so missing keystores/env vars fail immediately.
    let resolved_signing = resolve_signing_for_build(
        build_type,
        opts.signing_override,
        ws.signing.as_ref(),
        toolchain,
        project_dir,
    )?;
    let variant_slug = match &variant.flavor_name {
        Some(fl) => format!("{fl}-{}", variant.build_type_name),
        None => variant.build_type_name.clone(),
    };
    validate_path_component(&variant_slug, "variant name")?;

    let work_label = format!(
        "{variant_slug}-{}-{}",
        if opts.bundle { "aab" } else { "apk" },
        if opts.shrink { "r8" } else { "d8" }
    );
    let build_lock_path = out_dir.join("work").join(format!(".{work_label}.lock"));
    let _build_lock = crate::lock::FileLock::acquire(
        &build_lock_path,
        &format!("build :{target_name} ({work_label})"),
        None,
    )?;
    let work_root = out_dir.join("work").join(&work_label);
    ensure_single_child(&out_dir.join("work"), &work_root, "work directory")?;
    if work_root.exists() {
        fs::remove_dir_all(&work_root)
            .map_err(|e| format!("failed to clear {}: {e}", work_root.display()))?;
    }
    fs::create_dir_all(&work_root)
        .map_err(|e| format!("failed to create {}: {e}", work_root.display()))?;
    let app_work = work_root.join(&target_module.name);

    let mut header_tags = vec![
        toolchain.platform_name.clone(),
        format!("bt {}", toolchain.build_tools_version),
    ];
    if !cas.is_enabled() {
        header_tags.push("no-cache".to_string());
    }
    if opts.offline {
        header_tags.push("offline".to_string());
    }
    if let Some(remote) = cas.remote_summary() {
        header_tags.push(remote);
    }
    ui.header(&format!(
        ":{}  {} · {} · {}  ({})",
        target_module.name,
        variant_slug,
        if opts.bundle { "aab" } else { "apk" },
        if opts.shrink { "r8" } else { "d8" },
        header_tags.join(", ")
    ));

    // Pre-build lifecycle hooks (workspace hooks first, then modules in build order)
    let mod_pre_count: usize = order
        .iter()
        .filter_map(|n| by_name.get(n.as_str()))
        .map(|m| m.pre_build.len())
        .sum();
    let total_pre_hooks = ws.pre_build.len() + mod_pre_count;
    if total_pre_hooks > 0 {
        let t = Instant::now();
        let label = format!("pre-build hooks ({total_pre_hooks})");
        ui.start_stage(&label);
        if !ws.pre_build.is_empty() {
            run_build_hooks(
                "pre_build",
                &ws.pre_build,
                project_dir,
                out_dir,
                &target_module.name,
                &variant_slug,
                build_type.as_str(),
                &variant.application_id,
                None,
            )?;
        }
        for mod_name in &order {
            let m = *by_name.get(mod_name.as_str()).ok_or_else(|| {
                format!("internal error: module '{mod_name}' is in the build order but missing from the workspace")
            })?;
            if !m.pre_build.is_empty() {
                run_build_hooks(
                    "pre_build",
                    &m.pre_build,
                    project_dir,
                    out_dir,
                    &m.name,
                    &variant_slug,
                    build_type.as_str(),
                    &variant.application_id,
                    None,
                )?;
            }
        }
        let dur = t.elapsed();
        ui.finish_stage(&label, dur, false);
        stages.push(StageReport {
            label,
            duration: dur,
            cache_hit: false,
        });
    }

    // Collect external Maven dependencies across all modules in the build order.
    let mut ordered_modules: Vec<&ModuleConfig> = Vec::with_capacity(order.len());
    for name in &order {
        ordered_modules.push(
            *by_name.get(name.as_str()).ok_or_else(|| {
                format!("internal error: module '{name}' is in the build order but missing from the workspace")
            })?,
        );
    }
    warnings.extend(check_library_compile_sdk_mismatch(
        target_module,
        &ordered_modules,
    ));
    for m in &ordered_modules {
        if m.kind == ModuleKind::Library && m.view_binding && m.res_dir.is_dir() {
            warnings.push(format!(
                ":{}: view_binding = true on library modules is not separately linked; move layouts into :app or use findViewById in :{}",
                m.name, m.name
            ));
        }
    }
    let ext_roots = collect_external_deps(&ordered_modules, build_type);
    let mut excludes = Vec::new();
    let mut repos = Vec::new();
    for m in &ordered_modules {
        for ex in &m.exclude {
            if !excludes.contains(ex) {
                excludes.push(ex.clone());
            }
        }
        for r in &m.repos {
            if !repos.contains(r) {
                repos.push(r.clone());
            }
        }
    }

    let mut dep_jars: Vec<PathBuf> = Vec::new();
    let mut dep_hashes: Vec<String> = Vec::new();
    let mut known_jar_sha: HashMap<PathBuf, String> = HashMap::new();
    let mut aar_manifests: Vec<(String, PathBuf)> = Vec::new();
    let mut aar_res_entries: Vec<(String, PathBuf)> = Vec::new();
    let mut aar_proguard_files: Vec<PathBuf> = Vec::new();
    let mut aar_assets_dirs: Vec<PathBuf> = Vec::new();
    let mut aar_jni_dirs: Vec<PathBuf> = Vec::new();
    let mut ksp_proguard_files: Vec<(String, PathBuf)> = Vec::new();
    let mut ksp_res_extras: Vec<(String, PathBuf)> = Vec::new();
    let mut aar_packages: BTreeSet<String> = BTreeSet::new();

    if !ext_roots.is_empty() {
        let t = Instant::now();
        ui.start_stage("resolve dependencies");
        let progress_sink = ui.detail_sink();
        let lockfile = project_dir.join("rbuild.lock");
        let resolved = resolve_dependencies_with_excludes_require(
            &ext_roots,
            &excludes,
            &repos,
            cas.root(),
            &lockfile,
            &toolchain.kotlinc_fingerprint,
            opts.offline,
            VariantPlatform::Android,
            Some(&progress_sink),
            opts.require_checksums,
        )?;
        let unverified_count = resolved
            .iter()
            .filter(|a| a.checksum_source == "unverified" || a.checksum_source == "legacy-lockfile")
            .count();
        if unverified_count > 0 {
            warnings.push(format!(
                "{unverified_count} artifact(s) loaded without checksum verification (see details above; pass --require-checksums to fail)"
            ));
        }
        let aar_count = resolved.iter().filter(|a| a.ext == "aar").count();
        let jar_count = resolved.iter().filter(|a| a.ext == "jar").count();
        let dur = t.elapsed();
        let label = format!("resolve ({aar_count} aar, {jar_count} jar)");
        ui.finish_stage(&label, dur, false);
        stages.push(StageReport {
            label,
            duration: dur,
            cache_hit: false,
        });

        let t_aar = Instant::now();
        ui.start_stage(&format!("unpack AARs ({aar_count})"));
        let aar_root = cas.root().join("aar-unpacked");
        let aar_indices: Vec<usize> = resolved
            .iter()
            .enumerate()
            .filter_map(|(i, art)| (art.ext == "aar").then_some(i))
            .collect();
        let mut unpacked_slots: Vec<Option<crate::aar::ExtractedAar>> =
            (0..resolved.len()).map(|_| None).collect();
        if !aar_indices.is_empty() {
            let workers = cpu_worker_count(8).min(aar_indices.len());
            let cursor = AtomicUsize::new(0);
            let done_cnt = AtomicUsize::new(0);
            let detail_sink = ui.detail_sink();
            let results: Vec<Result<(usize, crate::aar::ExtractedAar), String>> =
                thread::scope(|s| {
                    let mut handles = Vec::with_capacity(workers);
                    for _ in 0..workers {
                        let cursor = &cursor;
                        let done_cnt = &done_cnt;
                        let aar_indices = &aar_indices;
                        let resolved = &resolved;
                        let aar_root = &aar_root;
                        let jar_bin = &toolchain.jar;
                        let sink = &detail_sink;
                        handles.push(s.spawn(move || {
                            let mut local = Vec::new();
                            loop {
                                let pos = cursor.fetch_add(1, Ordering::Relaxed);
                                if pos >= aar_indices.len() {
                                    break;
                                }
                                let idx = aar_indices[pos];
                                let art = &resolved[idx];
                                let unpack_dir = aar_root.join(&art.sha256[..16]);
                                let extracted = extract_aar(&art.local_path, &unpack_dir, jar_bin)?;
                                let n = done_cnt.fetch_add(1, Ordering::Relaxed) + 1;
                                if aar_indices.len() >= 4 {
                                    if let Ok(mut d) = sink.lock() {
                                        *d = format!("{n}/{}: {}", aar_indices.len(), art.artifact);
                                    }
                                }
                                local.push((idx, extracted));
                            }
                            Ok::<_, String>(local)
                        }));
                    }
                    let mut combined = Vec::new();
                    for h in handles {
                        match h.join() {
                            Ok(Ok(batch)) => {
                                for pair in batch {
                                    combined.push(Ok(pair));
                                }
                            }
                            Ok(Err(e)) => combined.push(Err(e)),
                            Err(_) => combined.push(Err("AAR unpack worker panicked".to_string())),
                        }
                    }
                    combined
                });
            for res in results {
                let (idx, extracted) = res?;
                unpacked_slots[idx] = Some(extracted);
            }
        }
        for (idx, art) in resolved.iter().enumerate() {
            dep_hashes.push(format!(
                "{}:{}:{}={}",
                art.group, art.artifact, art.version, art.sha256
            ));
            if art.ext == "jar" {
                known_jar_sha.insert(art.local_path.clone(), art.sha256.clone());
                dep_jars.push(art.local_path.clone());
            } else if let Some(extracted) = unpacked_slots[idx].take() {
                dep_jars.extend(extracted.classes_jars);
                if let Some(pg) = extracted.proguard_rules {
                    aar_proguard_files.push(pg);
                }
                let pkg = extracted.package.unwrap_or_default();
                if let Some(mf) = extracted.manifest {
                    aar_manifests.push((pkg.clone(), mf));
                }
                if let Some(res_dir) = extracted.res_dir {
                    if !pkg.is_empty()
                        && (pkg != target_module.namespace || extracted.r_txt.is_some())
                    {
                        aar_packages.insert(pkg);
                    }
                    aar_res_entries.push((art.sha256.clone(), res_dir));
                }
                if let Some(assets_dir) = extracted.assets_dir {
                    aar_assets_dirs.push(assets_dir);
                }
                if let Some(jni_dir) = extracted.jni_dir {
                    aar_jni_dirs.push(jni_dir);
                }
            }
        }
        let dur_aar = t_aar.elapsed();
        let label_aar = format!("unpack AARs ({aar_count})");
        ui.finish_stage(&label_aar, dur_aar, false);
        stages.push(StageReport {
            label: label_aar,
            duration: dur_aar,
            cache_hit: false,
        });
    }

    // Build shared library modules first.
    let mut lib_class_dirs: HashMap<String, PathBuf> = HashMap::new();
    let mut lib_hashes: HashMap<String, String> = HashMap::new();
    let mut lib_abi_hashes: HashMap<String, String> = HashMap::new();
    let mut extra_runtime_jars: Vec<PathBuf> = Vec::new();
    let mut extra_runtime_hashes: Vec<String> = Vec::new();
    let ext_cp: Vec<String> = dep_jars.iter().map(|p| p.display().to_string()).collect();

    // Resolve compiler plugins for every module up front (this only resolves JARs,
    // no compilation) so the complete runtime-JAR set is known before library dexing.
    // Library modules first, then the app, preserving the historical runtime-JAR order.
    let mut lib_resolved_plugs: HashMap<String, crate::plugins::ResolvedCompilerPlugins> =
        HashMap::new();
    for mod_name in &order {
        let module = *by_name.get(mod_name.as_str()).ok_or_else(|| {
            format!("internal error: module '{mod_name}' is in the build order but missing from the workspace")
        })?;
        if module.kind == ModuleKind::App {
            continue;
        }
        let rp = resolve_module_compiler_plugins(
            module,
            project_dir,
            toolchain,
            cas,
            &dep_jars,
            opts.offline,
        )?;
        for rt in &rp.runtime_jars {
            if !extra_runtime_jars.contains(rt) {
                extra_runtime_jars.push(rt.clone());
                extra_runtime_hashes.push(sha256_file(rt)?);
            }
        }
        lib_resolved_plugs.insert(module.name.clone(), rp);
    }
    let app_resolved_plugs = resolve_module_compiler_plugins(
        target_module,
        project_dir,
        toolchain,
        cas,
        &dep_jars,
        opts.offline,
    )?;
    for rt in &app_resolved_plugs.runtime_jars {
        if !extra_runtime_jars.contains(rt) {
            extra_runtime_jars.push(rt.clone());
            extra_runtime_hashes.push(sha256_file(rt)?);
        }
    }

    // Start library DEXing in the background for non-shrink builds: it only depends
    // on resolved dependency JARs + plugin runtime JARs + the Kotlin stdlib, so it can
    // run concurrently with manifest/aapt2/javac/Kotlin compilation.
    // Per-invocation directory: a background D8 worker detached after an early
    // compile error can only write into its own directory, never one a later
    // build reads.
    let lib_dex_root = app_work.join(format!(
        "lib-dex-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let total_dex_jars = dep_jars.len() + extra_runtime_jars.len() + 1;
    let background_lib_dex: Option<BackgroundDex> = if !opts.shrink && parallel_stages_enabled() {
        let dep_jars_bg = dep_jars.clone();
        let extra_runtime_jars_bg = extra_runtime_jars.clone();
        let known_jar_sha_bg = known_jar_sha.clone();
        let toolchain_bg = toolchain.clone();
        let cas_bg = cas.clone();
        let lib_dex_root_bg = lib_dex_root.clone();
        let app_work_bg = app_work.clone();
        let min_sdk = target_module.min_sdk;
        let use_daemon = opts.use_daemon;
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let handle = thread::spawn(move || {
            dex_library_jars(
                &dep_jars_bg,
                &extra_runtime_jars_bg,
                &known_jar_sha_bg,
                &toolchain_bg,
                &cas_bg,
                &lib_dex_root_bg,
                &app_work_bg,
                min_sdk,
                build_type,
                use_daemon,
                None,
                &cancel_bg,
            )
        });
        Some(BackgroundDex {
            handle: Some(handle),
            cancel,
        })
    } else {
        None
    };

    for mod_name in &order {
        let module = *by_name.get(mod_name.as_str()).ok_or_else(|| {
                format!("internal error: module '{mod_name}' is in the build order but missing from the workspace")
            })?;
        if module.kind == ModuleKind::App {
            continue;
        }
        let mod_work = work_root.join(&module.name);
        let gen_dir = mod_work.join("gen");
        let classes_dir = mod_work.join("classes");
        fs::create_dir_all(&gen_dir).map_err(|e| format!("mkdir failed: {e}"))?;
        let bc_file =
            generate_build_config_with_variant(module, build_type, Some(&variant), &gen_dir)?;
        let resolved_plugs = lib_resolved_plugs.remove(&module.name).ok_or_else(|| {
            format!(
                "internal error: resolved compiler plugins missing for library module '{}'",
                module.name
            )
        })?;

        let mut h = Sha256::new();
        h.update(b"stage=lib-kotlinc-v3\0");
        h.update(toolchain.kotlinc_fingerprint.as_bytes());
        h.update(toolchain.platform_name.as_bytes());
        h.update(module.effective_jvm_target().as_bytes());
        h.update(build_type.as_str().as_bytes());
        h.update(if module.compose {
            b"compose=1"
        } else {
            b"compose=0"
        });
        h.update(if module.serialization {
            b"serial=1"
        } else {
            b"serial=0"
        });
        h.update(if module.parcelize {
            b"parcelize=1"
        } else {
            b"parcelize=0"
        });
        for pj in &resolved_plugs.plugin_jars {
            hash_file_into(&mut h, &pj.to_string_lossy(), pj)?;
        }
        for rt in &resolved_plugs.runtime_jars {
            hash_file_into(&mut h, &rt.to_string_lossy(), rt)?;
        }
        for pa in &resolved_plugs.plugin_args {
            h.update(pa.as_bytes());
            h.update(b"\0");
        }
        h.update(ksp_cache_tag(module).as_bytes());
        let mut ic_source_hashes: HashMap<String, String> = HashMap::new();
        hash_kt_file_for_cas_and_ic(&mut h, "BuildConfig.kt", &bc_file, &mut ic_source_hashes)?;
        hash_kt_sources(&mut h, module, &mut ic_source_hashes)?;
        hash_dir_files(&mut h, "java", &module.java_dir, "java")?;
        for dep in &module.deps {
            if let Some(dh) = lib_abi_hashes.get(dep) {
                h.update(dep.as_bytes());
                h.update(dh.as_bytes());
            }
        }
        for dh in &dep_hashes {
            h.update(dh.as_bytes());
        }
        let key = h.finish_hex();

        let ksp_res_key = format!("{key}-ksp-res");
        let mut t = Instant::now();
        let hit = cas.restore_dir(&key, &classes_dir)?;
        let mut used_daemon = false;
        let mut used_ic = false;
        let mut compiled_summary: Option<String> = None;
        if hit {
            ui.start_stage(&format!("kotlinc :{}", module.name));
            if !module.ksp_deps.is_empty() {
                let ksp_res_dir = mod_work.join("ksp-res");
                if cas.restore_dir(&ksp_res_key, &ksp_res_dir)? {
                    collect_ksp_resources(
                        &ksp_res_dir,
                        &mut ksp_proguard_files,
                        &mut ksp_res_extras,
                    )?;
                }
            }
        } else {
            fs::create_dir_all(&classes_dir).map_err(|e| format!("mkdir failed: {e}"))?;
            let mut java_roots = Vec::new();
            if module.java_dir.is_dir() {
                java_roots.push(module.java_dir.clone());
            }
            let (ksp_kt_sources, ksp_java_sources, ksp_classes_dir) = if !module.ksp_deps.is_empty()
            {
                let lib_cp_dirs: Vec<PathBuf> = module
                    .deps
                    .iter()
                    .filter_map(|dep| lib_class_dirs.get(dep).cloned())
                    .collect();
                let ksp_stage = run_module_ksp_stage(
                    module,
                    project_dir,
                    toolchain,
                    cas,
                    opts.offline,
                    &gen_dir,
                    &mut java_roots,
                    None,
                    &dep_jars,
                    &resolved_plugs.runtime_jars,
                    &lib_cp_dirs,
                    &mod_work.join("ksp"),
                    &ksp_res_key,
                    &mut ksp_proguard_files,
                    &mut ksp_res_extras,
                    opts.use_daemon,
                    ui,
                )?;
                stages.push(ksp_stage.stage);
                (
                    ksp_stage.kotlin_sources,
                    ksp_stage.java_sources,
                    ksp_stage.classes_dir,
                )
            } else {
                (Vec::new(), Vec::new(), None)
            };
            ui.start_stage(&format!("kotlinc :{}", module.name));
            t = Instant::now();

            let mut kt_sources = vec![bc_file];
            collect_kt_sources(module, &mut kt_sources)?;
            kt_sources.extend(ksp_kt_sources);
            let mut java_sources = Vec::new();
            collect_files(&module.java_dir, "java", &mut java_sources)?;
            java_sources.extend(ksp_java_sources);

            let mut cp_parts = vec![
                toolchain.android_jar.display().to_string(),
                toolchain.kotlin_stdlib.display().to_string(),
            ];
            cp_parts.extend(ext_cp.iter().cloned());
            for rt in &resolved_plugs.runtime_jars {
                cp_parts.push(rt.display().to_string());
            }
            for dep in &module.deps {
                if let Some(dir) = lib_class_dirs.get(dep) {
                    cp_parts.push(dir.display().to_string());
                }
            }
            let mut flags = vec![
                "-jvm-target".to_string(),
                module.effective_jvm_target(),
                "-no-stdlib".to_string(),
                "-module-name".to_string(),
                module.name.clone(),
                "-Xuse-fast-jar-file-system".to_string(),
                "-classpath".to_string(),
                cp_parts.join(":"),
            ];
            if !java_roots.is_empty() {
                let joined_j: Vec<String> =
                    java_roots.iter().map(|p| p.display().to_string()).collect();
                flags.push(format!("-Xjava-source-roots={}", joined_j.join(",")));
            }
            build_compose_args(&mut flags, module, toolchain, build_type, None)?;
            build_serialization_args(&mut flags, module, toolchain)?;
            append_resolved_plugin_args(&mut flags, &resolved_plugs);

            let mut cp_h = Sha256::new();
            cp_h.update(toolchain.kotlinc_fingerprint.as_bytes());
            cp_h.update(toolchain.platform_name.as_bytes());
            for rt in &resolved_plugs.runtime_jars {
                hash_file_into(&mut cp_h, &rt.to_string_lossy(), rt)?;
            }
            for dep in &module.deps {
                if let Some(dh) = lib_abi_hashes.get(dep) {
                    cp_h.update(dep.as_bytes());
                    cp_h.update(dh.as_bytes());
                }
            }
            for dh in &dep_hashes {
                cp_h.update(dh.as_bytes());
            }
            let cp_hash = cp_h.finish_hex();

            let mut fl_h = Sha256::new();
            fl_h.update(build_type.as_str().as_bytes());
            fl_h.update(ksp_cache_tag(module).as_bytes());
            for f in &flags {
                fl_h.update(f.as_bytes());
                fl_h.update(b"\0");
            }
            for js in &java_sources {
                hash_file_into(&mut fl_h, &js.to_string_lossy(), js)?;
            }
            let flags_hash = fl_h.finish_hex();

            let target_id = sha256_bytes(
                format!(
                    "ic-v1|{}|lib|{}|{}",
                    variant_slug, module.name, toolchain.kotlinc_fingerprint
                )
                .as_bytes(),
            )[..16]
                .to_string();

            let kt_detail = ui.detail_sink();
            if let Ok(mut d) = kt_detail.lock() {
                *d = format!("{} files", kt_sources.len());
            }
            let kt_info = run_kotlinc_maybe_ic(
                &format!("kotlinc :{}", module.name),
                &target_id,
                project_dir,
                &classes_dir,
                &kt_sources,
                &flags,
                &cp_hash,
                &flags_hash,
                toolchain,
                cas,
                opts.use_daemon,
                true,
                Some(out_dir),
                &mut warnings,
                Some(&ic_source_hashes),
            )?;
            used_daemon = kt_info.used_daemon;
            used_ic = kt_info.used_ic;
            compiled_summary = kt_info.compiled_summary;
            if let Some(ref kc) = ksp_classes_dir {
                copy_dir_recursive(kc, &classes_dir)?;
            }
            if !java_sources.is_empty() {
                cp_parts.push(classes_dir.display().to_string());
                let argfile = mod_work.join("javac-lib.args");
                let lines: Vec<String> = java_sources
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                fs::write(&argfile, lines.join("\n"))
                    .map_err(|e| format!("failed to write javac argfile: {e}"))?;
                let mut cmd = Command::new(&toolchain.javac);
                cmd.arg("--release")
                    .arg(module.effective_jvm_target())
                    .arg("-classpath")
                    .arg(cp_parts.join(":"))
                    .arg("-d")
                    .arg(&classes_dir)
                    .arg(format!("@{}", argfile.display()));
                run_cmd_logged(&format!("javac :{}", module.name), &mut cmd, Some(out_dir))?;
            }
            cas.store_dir(&key, &classes_dir)?;
        }
        let dur = t.elapsed();
        let label = format_kt_stage_label(
            &module.name,
            module.compose,
            module.serialization,
            &resolved_plugs.tags,
            used_daemon,
            used_ic,
            compiled_summary.as_deref(),
        );
        ui.finish_stage(&label, dur, hit);
        stages.push(StageReport {
            label,
            duration: dur,
            cache_hit: hit,
        });
        let own_abi = class_abi::hash_classes_dir_abi(&classes_dir)?;
        let mut abi_h = Sha256::new();
        abi_h.update(b"lib-abi-v1\0");
        abi_h.update(own_abi.as_bytes());
        for dep in &module.deps {
            if let Some(dah) = lib_abi_hashes.get(dep) {
                abi_h.update(b"\0");
                abi_h.update(dep.as_bytes());
                abi_h.update(b"=");
                abi_h.update(dah.as_bytes());
            }
        }
        lib_hashes.insert(module.name.clone(), key);
        lib_abi_hashes.insert(module.name.clone(), abi_h.finish_hex());
        lib_class_dirs.insert(module.name.clone(), classes_dir);
    }

    let merged_manifest = app_work.join("AndroidManifest.xml");
    let compiled_res = app_work.join("res-flat");
    let link_dir = app_work.join("link");
    let gen_dir = app_work.join("gen");
    let r_classes = app_work.join("r-classes");
    let kt_classes = app_work.join("kt-classes");
    let mut dex_dir = app_work.join("dex");

    // Stage: Merge manifests + validate Wear/Phone rules
    {
        let t = Instant::now();
        let label = format!("manifest merge :{}", target_module.name);
        ui.start_stage(&label);
        let aar_refs: Vec<(String, &Path)> = aar_manifests
            .iter()
            .map(|(pkg, p)| (pkg.clone(), p.as_path()))
            .collect();
        merge_manifests_with_variant(
            &target_module.manifest,
            &target_module.namespace,
            &variant.application_id,
            &variant.manifest_placeholders,
            &aar_refs,
            &merged_manifest,
        )?;
        let w = validate_manifest(
            &merged_manifest,
            &target_module.namespace,
            target_module.target,
        )?;
        warnings.extend(w);
        let dur = t.elapsed();
        ui.finish_stage(&label, dur, false);
        stages.push(StageReport {
            label,
            duration: dur,
            cache_hit: false,
        });
    }

    // Stage: Compile AAR resources (each AAR cached individually by its SHA-256!)
    let mut aar_flat_files: Vec<PathBuf> = Vec::new();
    let mut aar_res_keys: Vec<String> = Vec::new();
    if !aar_res_entries.is_empty() {
        let t = Instant::now();
        let label = format!("aapt2 compile AARs ({})", aar_res_entries.len());
        ui.start_stage(&label);
        let aar_flat_root = app_work.join("aar-res-flat");
        let total_aar_res = aar_res_entries.len();
        let mut misses: Vec<(usize, String, PathBuf, PathBuf)> = Vec::new();
        let mut keys_by_idx: Vec<String> = Vec::with_capacity(total_aar_res);
        let mut dests_by_idx: Vec<PathBuf> = Vec::with_capacity(total_aar_res);
        for (idx, (sha, res_dir)) in aar_res_entries.iter().enumerate() {
            let mut h = Sha256::new();
            h.update(b"stage=aar-aapt2-compile\0");
            h.update(toolchain.build_tools_version.as_bytes());
            h.update(sha.as_bytes());
            let key = h.finish_hex();
            let dest = aar_flat_root.join(&sha[..16]);
            let hit = cas.restore_dir(&key, &dest)?;
            if !hit {
                misses.push((idx, key.clone(), res_dir.clone(), dest.clone()));
            }
            keys_by_idx.push(key);
            dests_by_idx.push(dest);
        }
        let all_hits = misses.is_empty();
        if !misses.is_empty() {
            let workers = cpu_worker_count(8).min(misses.len());
            let cursor = AtomicUsize::new(0);
            let done_cnt = AtomicUsize::new(0);
            let detail_sink = ui.detail_sink();
            let miss_total = misses.len();
            let results: Vec<Result<(), String>> = thread::scope(|s| {
                let mut handles = Vec::with_capacity(workers);
                for _ in 0..workers {
                    let cursor = &cursor;
                    let done_cnt = &done_cnt;
                    let misses = &misses;
                    let aapt2 = &toolchain.aapt2;
                    let sink = &detail_sink;
                    handles.push(s.spawn(move || {
                        loop {
                            let pos = cursor.fetch_add(1, Ordering::Relaxed);
                            if pos >= misses.len() {
                                break;
                            }
                            let (_, key, res_dir, dest) = &misses[pos];
                            fs::create_dir_all(dest).map_err(|e| format!("mkdir failed: {e}"))?;
                            let mut cmd = Command::new(aapt2);
                            cmd.arg("compile")
                                .arg("--dir")
                                .arg(res_dir)
                                .arg("-o")
                                .arg(dest);
                            run_cmd_logged("aapt2 compile AAR", &mut cmd, Some(out_dir))?;
                            cas.store_dir(key, dest)?;
                            let n = done_cnt.fetch_add(1, Ordering::Relaxed) + 1;
                            if miss_total >= 4 {
                                if let Ok(mut d) = sink.lock() {
                                    *d = format!("{n}/{miss_total} compiled");
                                }
                            }
                        }
                        Ok::<_, String>(())
                    }));
                }
                handles
                    .into_iter()
                    .map(|h| {
                        h.join()
                            .unwrap_or_else(|_| Err("aapt2 compile worker panicked".to_string()))
                    })
                    .collect()
            });
            for r in results {
                r?;
            }
        }
        for (idx, dest) in dests_by_idx.iter().enumerate() {
            collect_files(dest, "flat", &mut aar_flat_files)?;
            aar_res_keys.push(keys_by_idx[idx].clone());
        }
        let dur = t.elapsed();
        ui.finish_stage(&label, dur, all_hits);
        stages.push(StageReport {
            label,
            duration: dur,
            cache_hit: all_hits,
        });
    }

    // Stage: aapt2 compile app resources (cached)
    let mut app_flat_files = Vec::new();
    if target_module.res_dir.is_dir() {
        let mut h = Sha256::new();
        h.update(b"stage=aapt2-compile\0");
        h.update(toolchain.build_tools_version.as_bytes());
        hash_dir_files(&mut h, "res", &target_module.res_dir, "")?;
        let key = h.finish_hex();

        let t = Instant::now();
        let label = format!("aapt2 compile :{}", target_module.name);
        ui.start_stage(&label);
        let hit = cas.restore_dir(&key, &compiled_res)?;
        if !hit {
            fs::create_dir_all(&compiled_res).map_err(|e| format!("mkdir failed: {e}"))?;
            let mut cmd = Command::new(&toolchain.aapt2);
            cmd.arg("compile")
                .arg("--dir")
                .arg(&target_module.res_dir)
                .arg("-o")
                .arg(&compiled_res);
            run_cmd_logged("aapt2 compile", &mut cmd, Some(out_dir))?;
            cas.store_dir(&key, &compiled_res)?;
        }
        collect_files(&compiled_res, "flat", &mut app_flat_files)?;
        let dur = t.elapsed();
        ui.finish_stage(&label, dur, hit);
        stages.push(StageReport {
            label,
            duration: dur,
            cache_hit: hit,
        });
    }

    // Stage: google-services.json -> values/google_services.xml -> compiled .flat (cached)
    if let Some(gs_json) = resolve_google_services_json(target_module, project_dir) {
        if !gs_json.is_file() {
            return Err(format!(
                "module '{}' enables google_services, but {} was not found",
                target_module.name,
                gs_json.display()
            ));
        }
        let gs_xml = generate_google_services_xml(&gs_json, &variant.application_id)?;
        let mut h = Sha256::new();
        h.update(b"stage=google-services-v1\0");
        h.update(toolchain.build_tools_version.as_bytes());
        h.update(gs_xml.as_bytes());
        let gs_key = h.finish_hex();

        let gs_flat_dir = app_work.join("gs-res-flat");
        let t = Instant::now();
        let label = format!("google-services :{}", target_module.name);
        ui.start_stage(&label);
        let hit = cas.restore_dir(&gs_key, &gs_flat_dir)?;
        if !hit {
            let gs_res_values = app_work.join("gs-res").join("values");
            fs::create_dir_all(&gs_res_values).map_err(|e| format!("mkdir failed: {e}"))?;
            fs::write(gs_res_values.join("google_services.xml"), &gs_xml)
                .map_err(|e| format!("failed to write google_services.xml: {e}"))?;
            fs::create_dir_all(&gs_flat_dir).map_err(|e| format!("mkdir failed: {e}"))?;
            let mut cmd = Command::new(&toolchain.aapt2);
            cmd.arg("compile")
                .arg("--dir")
                .arg(app_work.join("gs-res"))
                .arg("-o")
                .arg(&gs_flat_dir);
            run_cmd_logged("aapt2 compile google-services", &mut cmd, Some(out_dir))?;
            cas.store_dir(&gs_key, &gs_flat_dir)?;
        }
        collect_files(&gs_flat_dir, "flat", &mut app_flat_files)?;
        let dur = t.elapsed();
        ui.finish_stage(&label, dur, hit);
        stages.push(StageReport {
            label,
            duration: dur,
            cache_hit: hit,
        });
    }

    // Stage: aapt2 link (binary APK or --proto-format for AAB, plus --proguard keep rules)
    let base_apk = link_dir.join("base.apk");
    let link_gen = link_dir.join("gen");
    let aapt_pg_rules = link_dir.join("aapt_rules.pro");
    {
        let mut h = Sha256::new();
        h.update(b"stage=aapt2-link-v4\0");
        h.update(if opts.bundle { b"proto=1" } else { b"proto=0" });
        h.update(toolchain.build_tools_version.as_bytes());
        h.update(toolchain.platform_name.as_bytes());
        h.update(&variant.min_sdk.to_le_bytes());
        h.update(&variant.target_sdk.to_le_bytes());
        h.update(&target_module.version_code.to_le_bytes());
        h.update(variant.version_name.as_bytes());
        h.update(variant.application_id.as_bytes());
        hash_file_into(&mut h, "AndroidManifest.xml", &merged_manifest)?;
        for flat in &app_flat_files {
            let rel = flat
                .strip_prefix(&compiled_res)
                .or_else(|_| flat.strip_prefix(&app_work))
                .unwrap_or(flat);
            hash_file_into(&mut h, &rel.to_string_lossy(), flat)?;
        }
        for k in &aar_res_keys {
            h.update(k.as_bytes());
        }
        for p in &aar_packages {
            h.update(p.as_bytes());
        }
        let key = h.finish_hex();

        let t = Instant::now();
        let label = format!("aapt2 link{}", if opts.bundle { " (--proto)" } else { "" });
        ui.start_stage(&label);
        let hit = cas.restore_dir(&key, &link_dir)?;
        if !hit {
            fs::create_dir_all(&link_gen).map_err(|e| format!("mkdir failed: {e}"))?;
            let mut cmd = Command::new(&toolchain.aapt2);
            cmd.arg("link")
                .arg("--non-final-ids")
                .arg("-o")
                .arg(&base_apk)
                .arg("-I")
                .arg(&toolchain.android_jar)
                .arg("--manifest")
                .arg(&merged_manifest)
                .arg("--java")
                .arg(&link_gen)
                .arg("--proguard")
                .arg(&aapt_pg_rules)
                .arg("--min-sdk-version")
                .arg(variant.min_sdk.to_string())
                .arg("--target-sdk-version")
                .arg(variant.target_sdk.to_string())
                .arg("--version-code")
                .arg(target_module.version_code.to_string())
                .arg("--version-name")
                .arg(&variant.version_name)
                .arg("--auto-add-overlay");
            if variant.application_id != target_module.namespace {
                cmd.arg("--rename-manifest-package")
                    .arg(&variant.application_id);
            }
            if opts.bundle {
                cmd.arg("--proto-format");
            }
            if !aar_packages.is_empty() {
                let extra: Vec<&str> = aar_packages.iter().map(|s| s.as_str()).collect();
                cmd.arg("--extra-packages").arg(extra.join(":"));
            }
            if !aar_flat_files.is_empty() || !app_flat_files.is_empty() {
                // Pass AAR resources via -R overlay flags first so newer libraries (e.g. media3-session)
                // can override older transitive ones (e.g. androidx.media), and app resources last.
                for p in aar_flat_files.iter().chain(app_flat_files.iter()) {
                    cmd.arg("-R").arg(p);
                }
            }
            run_cmd_logged("aapt2 link", &mut cmd, Some(out_dir))?;
            cas.store_dir(&key, &link_dir)?;
        }
        let dur = t.elapsed();
        ui.finish_stage(&label, dur, hit);
        stages.push(StageReport {
            label,
            duration: dur,
            cache_hit: hit,
        });
    }

    // Stage: javac R.java (app + AAR packages, cached)
    let mut r_java_files = Vec::new();
    collect_files(&link_gen, "java", &mut r_java_files)?;
    if !r_java_files.is_empty() {
        let mut h = Sha256::new();
        h.update(b"stage=javac-r\0");
        h.update(toolchain.platform_name.as_bytes());
        for jf in &r_java_files {
            let rel = jf.strip_prefix(&link_gen).unwrap_or(jf);
            hash_file_into(&mut h, &rel.to_string_lossy(), jf)?;
        }
        let key = h.finish_hex();

        let t = Instant::now();
        let label = format!("javac R ({} files)", r_java_files.len());
        ui.start_stage(&label);
        let hit = cas.restore_dir(&key, &r_classes)?;
        if !hit {
            fs::create_dir_all(&r_classes).map_err(|e| format!("mkdir failed: {e}"))?;
            let argfile = app_work.join("javac-r.args");
            let lines: Vec<String> = r_java_files
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            fs::write(&argfile, lines.join("\n"))
                .map_err(|e| format!("failed to write javac argfile: {e}"))?;
            let mut cmd = Command::new(&toolchain.javac);
            cmd.arg("-J-XX:TieredStopAtLevel=1")
                .arg("-J-XX:+UseSerialGC")
                .arg("-proc:none")
                .arg("-nowarn")
                .arg("--release")
                .arg(target_module.effective_jvm_target())
                .arg("-classpath")
                .arg(&toolchain.android_jar)
                .arg("-d")
                .arg(&r_classes)
                .arg(format!("@{}", argfile.display()));
            run_cmd_logged("javac R.java", &mut cmd, Some(out_dir))?;
            cas.store_dir(&key, &r_classes)?;
        }
        let dur = t.elapsed();
        ui.finish_stage(&label, dur, hit);
        stages.push(StageReport {
            label,
            duration: dur,
            cache_hit: hit,
        });
    }

    // Stage: BuildConfig.kt codegen
    let bc_file =
        generate_build_config_with_variant(target_module, build_type, Some(&variant), &gen_dir)?;

    // Stage: Pure-Rust View Binding codegen (res/layout*/*.xml -> <namespace>.databinding.*Binding.java)
    let vb_gen_dir: Option<PathBuf> = if target_module.view_binding {
        let vb_dir = app_work.join("view-binding");
        let has_androidx_vb = classpath_has_androidx_viewbinding(&dep_jars);
        let mut h = Sha256::new();
        h.update(b"stage=view-binding-v1\0");
        h.update(target_module.namespace.as_bytes());
        h.update(if has_androidx_vb {
            b"vb-if=1"
        } else {
            b"vb-if=0"
        });
        if target_module.res_dir.is_dir() {
            if let Ok(entries) = fs::read_dir(&target_module.res_dir) {
                let mut layout_dirs: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.is_dir()
                            && p.file_name()
                                .and_then(|s| s.to_str())
                                .is_some_and(|n| n == "layout" || n.starts_with("layout-"))
                    })
                    .collect();
                layout_dirs.sort();
                for ldir in layout_dirs {
                    let tag = ldir
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("layout");
                    hash_dir_files(&mut h, tag, &ldir, "xml")?;
                }
            }
        }
        let key = h.finish_hex();

        let t_vb = Instant::now();
        ui.start_stage(&format!("view-binding :{}", target_module.name));
        let hit = cas.restore_dir(&key, &vb_dir)?;
        let generated_cnt = if !hit {
            let rep = generate_view_bindings(
                &target_module.res_dir,
                &target_module.namespace,
                &vb_dir,
                has_androidx_vb,
            )?;
            cas.store_dir(&key, &vb_dir)?;
            rep.classes_generated
        } else {
            let mut existing = Vec::new();
            collect_files(&vb_dir, "java", &mut existing)?;
            existing.len()
        };
        let dur = t_vb.elapsed();
        let label = format!(
            "view-binding :{} ({} class{})",
            target_module.name,
            generated_cnt,
            if generated_cnt == 1 { "" } else { "es" }
        );
        ui.finish_stage(&label, dur, hit);
        stages.push(StageReport {
            label,
            duration: dur,
            cache_hit: hit,
        });
        (generated_cnt > 0).then_some(vb_dir)
    } else {
        None
    };

    // Stage: app kotlinc (+ Compose / Serialization / Parcelize / generic -Xplugin + KSP2 + mixed Java, cached)
    {
        let resolved_plugs = &app_resolved_plugs;

        let mut h = Sha256::new();
        h.update(b"stage=app-kotlinc-v3\0");
        h.update(toolchain.kotlinc_fingerprint.as_bytes());
        h.update(toolchain.platform_name.as_bytes());
        h.update(target_module.effective_jvm_target().as_bytes());
        h.update(build_type.as_str().as_bytes());
        h.update(if target_module.compose {
            b"compose=1"
        } else {
            b"compose=0"
        });
        h.update(if target_module.serialization {
            b"serial=1"
        } else {
            b"serial=0"
        });
        h.update(if target_module.parcelize {
            b"parcelize=1"
        } else {
            b"parcelize=0"
        });
        h.update(if target_module.view_binding {
            b"view_binding=1"
        } else {
            b"view_binding=0"
        });
        for pj in &resolved_plugs.plugin_jars {
            hash_file_into(&mut h, &pj.to_string_lossy(), pj)?;
        }
        for rt in &resolved_plugs.runtime_jars {
            hash_file_into(&mut h, &rt.to_string_lossy(), rt)?;
        }
        for pa in &resolved_plugs.plugin_args {
            h.update(pa.as_bytes());
            h.update(b"\0");
        }
        h.update(ksp_cache_tag(target_module).as_bytes());
        let mut ic_source_hashes: HashMap<String, String> = HashMap::new();
        hash_kt_file_for_cas_and_ic(&mut h, "BuildConfig.kt", &bc_file, &mut ic_source_hashes)?;
        hash_kt_sources(&mut h, target_module, &mut ic_source_hashes)?;
        hash_dir_files(&mut h, "java", &target_module.java_dir, "java")?;
        if let Some(ref vb) = vb_gen_dir {
            hash_dir_files(&mut h, "vb", vb, "java")?;
        }
        hash_dir_files(&mut h, "r", &r_classes, "class")?;
        for dep in &target_module.deps {
            if let Some(dh) = lib_abi_hashes.get(dep) {
                h.update(dep.as_bytes());
                h.update(dh.as_bytes());
            }
        }
        for dh in &dep_hashes {
            h.update(dh.as_bytes());
        }
        let key = h.finish_hex();

        let ksp_res_key = format!("{key}-ksp-res");
        let mut t = Instant::now();
        // Force a fresh kotlinc run when --compose-reports is requested so reports/metrics are emitted on disk.
        let want_reports = opts.compose_reports_dir.is_some() && target_module.compose;
        let hit = if want_reports {
            false
        } else {
            cas.restore_dir(&key, &kt_classes)?
        };
        let mut used_daemon = false;
        let mut used_ic = false;
        let mut compiled_summary: Option<String> = None;
        if hit {
            ui.start_stage(&format!("kotlinc :{}", target_module.name));
            if !target_module.ksp_deps.is_empty() {
                let ksp_res_dir = app_work.join("ksp-res");
                if cas.restore_dir(&ksp_res_key, &ksp_res_dir)? {
                    collect_ksp_resources(
                        &ksp_res_dir,
                        &mut ksp_proguard_files,
                        &mut ksp_res_extras,
                    )?;
                }
            }
        } else {
            fs::create_dir_all(&kt_classes).map_err(|e| format!("mkdir failed: {e}"))?;
            let mut java_roots = Vec::new();
            if target_module.java_dir.is_dir() {
                java_roots.push(target_module.java_dir.clone());
            }
            if let Some(ref vb) = vb_gen_dir {
                java_roots.push(vb.clone());
            }
            let (ksp_kt_sources, ksp_java_sources, ksp_classes_dir) =
                if !target_module.ksp_deps.is_empty() {
                    let lib_cp_dirs: Vec<PathBuf> = order
                        .iter()
                        .filter_map(|dep| lib_class_dirs.get(dep).cloned())
                        .collect();
                    let ksp_stage = run_module_ksp_stage(
                        target_module,
                        project_dir,
                        toolchain,
                        cas,
                        opts.offline,
                        &gen_dir,
                        &mut java_roots,
                        Some(&r_classes),
                        &dep_jars,
                        &resolved_plugs.runtime_jars,
                        &lib_cp_dirs,
                        &app_work.join("ksp"),
                        &ksp_res_key,
                        &mut ksp_proguard_files,
                        &mut ksp_res_extras,
                        opts.use_daemon,
                        ui,
                    )?;
                    stages.push(ksp_stage.stage);
                    (
                        ksp_stage.kotlin_sources,
                        ksp_stage.java_sources,
                        ksp_stage.classes_dir,
                    )
                } else {
                    (Vec::new(), Vec::new(), None)
                };
            ui.start_stage(&format!("kotlinc :{}", target_module.name));
            t = Instant::now();

            let mut kt_sources = vec![bc_file];
            collect_kt_sources(target_module, &mut kt_sources)?;
            kt_sources.extend(ksp_kt_sources);
            let mut java_sources = Vec::new();
            collect_files(&target_module.java_dir, "java", &mut java_sources)?;
            if let Some(ref vb) = vb_gen_dir {
                collect_files(vb, "java", &mut java_sources)?;
            }
            java_sources.extend(ksp_java_sources);

            let mut cp_parts = vec![
                toolchain.android_jar.display().to_string(),
                toolchain.kotlin_stdlib.display().to_string(),
                r_classes.display().to_string(),
            ];
            cp_parts.extend(ext_cp.iter().cloned());
            for rt in &resolved_plugs.runtime_jars {
                cp_parts.push(rt.display().to_string());
            }
            for dep in &order {
                if let Some(dir) = lib_class_dirs.get(dep) {
                    cp_parts.push(dir.display().to_string());
                }
            }
            let mut flags = vec![
                "-jvm-target".to_string(),
                target_module.effective_jvm_target(),
                "-no-stdlib".to_string(),
                "-module-name".to_string(),
                target_module.name.clone(),
                "-Xuse-fast-jar-file-system".to_string(),
                "-classpath".to_string(),
                cp_parts.join(":"),
            ];
            if !java_roots.is_empty() {
                let joined_j: Vec<String> =
                    java_roots.iter().map(|p| p.display().to_string()).collect();
                flags.push(format!("-Xjava-source-roots={}", joined_j.join(",")));
            }
            let mod_reports_dir = opts
                .compose_reports_dir
                .map(|d| d.join(&target_module.name));
            build_compose_args(
                &mut flags,
                target_module,
                toolchain,
                build_type,
                mod_reports_dir.as_deref(),
            )?;
            build_serialization_args(&mut flags, target_module, toolchain)?;
            append_resolved_plugin_args(&mut flags, resolved_plugs);

            let mut cp_h = Sha256::new();
            cp_h.update(toolchain.kotlinc_fingerprint.as_bytes());
            cp_h.update(toolchain.platform_name.as_bytes());
            hash_dir_files(&mut cp_h, "r", &r_classes, "class")?;
            for rt in &resolved_plugs.runtime_jars {
                hash_file_into(&mut cp_h, &rt.to_string_lossy(), rt)?;
            }
            for dep in &target_module.deps {
                if let Some(dh) = lib_abi_hashes.get(dep) {
                    cp_h.update(dep.as_bytes());
                    cp_h.update(dh.as_bytes());
                }
            }
            for dh in &dep_hashes {
                cp_h.update(dh.as_bytes());
            }
            let cp_hash = cp_h.finish_hex();

            let mut fl_h = Sha256::new();
            fl_h.update(build_type.as_str().as_bytes());
            fl_h.update(ksp_cache_tag(target_module).as_bytes());
            for f in &flags {
                fl_h.update(f.as_bytes());
                fl_h.update(b"\0");
            }
            for js in &java_sources {
                hash_file_into(&mut fl_h, &js.to_string_lossy(), js)?;
            }
            let flags_hash = fl_h.finish_hex();

            let target_id = sha256_bytes(
                format!(
                    "ic-v1|{}|app|{}|{}",
                    variant_slug, target_module.name, toolchain.kotlinc_fingerprint
                )
                .as_bytes(),
            )[..16]
                .to_string();

            let kt_detail = ui.detail_sink();
            if let Ok(mut d) = kt_detail.lock() {
                *d = format!("{} files", kt_sources.len());
            }
            let kt_info = run_kotlinc_maybe_ic(
                &format!("kotlinc :{}", target_module.name),
                &target_id,
                project_dir,
                &kt_classes,
                &kt_sources,
                &flags,
                &cp_hash,
                &flags_hash,
                toolchain,
                cas,
                opts.use_daemon,
                !want_reports,
                Some(out_dir),
                &mut warnings,
                Some(&ic_source_hashes),
            )?;
            used_daemon = kt_info.used_daemon;
            used_ic = kt_info.used_ic;
            compiled_summary = kt_info.compiled_summary;
            if let Some(ref kc) = ksp_classes_dir {
                copy_dir_recursive(kc, &kt_classes)?;
            }
            if !java_sources.is_empty() {
                cp_parts.push(kt_classes.display().to_string());
                let argfile = app_work.join("javac-app.args");
                let lines: Vec<String> = java_sources
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect();
                fs::write(&argfile, lines.join("\n"))
                    .map_err(|e| format!("failed to write javac argfile: {e}"))?;
                let mut cmd = Command::new(&toolchain.javac);
                cmd.arg("--release")
                    .arg(target_module.effective_jvm_target())
                    .arg("-classpath")
                    .arg(cp_parts.join(":"))
                    .arg("-d")
                    .arg(&kt_classes)
                    .arg(format!("@{}", argfile.display()));
                run_cmd_logged(
                    &format!("javac :{}", target_module.name),
                    &mut cmd,
                    Some(out_dir),
                )?;
            }
            if !want_reports {
                cas.store_dir(&key, &kt_classes)?;
            }
        }
        let dur = t.elapsed();
        let label = format_kt_stage_label(
            &target_module.name,
            target_module.compose,
            target_module.serialization,
            &resolved_plugs.tags,
            used_daemon,
            used_ic,
            compiled_summary.as_deref(),
        );
        ui.finish_stage(&label, dur, hit);
        stages.push(StageReport {
            label,
            duration: dur,
            cache_hit: hit,
        });
    }

    // Stage: Opt-in JVM bytecode transformations (e.g. "hilt" superclass rewriter, ASM hooks).
    let mut all_bytecode_transforms: Vec<String> = Vec::new();
    for m in &ordered_modules {
        for tr in &m.bytecode_transforms {
            let trimmed = tr.trim();
            if !trimmed.is_empty() && !all_bytecode_transforms.iter().any(|x| x == trimmed) {
                all_bytecode_transforms.push(trimmed.to_string());
            }
        }
    }
    let transformed_class_root: Option<PathBuf> = if !all_bytecode_transforms.is_empty() {
        let bc_in = app_work.join("bytecode-in");
        let bc_out = app_work.join("bytecode-out");
        let mut h = Sha256::new();
        h.update(b"stage=bytecode-v1\0");
        h.update(toolchain.kotlinc_fingerprint.as_bytes());
        h.update(toolchain.platform_name.as_bytes());
        h.update(variant_slug.as_bytes());
        for tr in &all_bytecode_transforms {
            h.update(tr.as_bytes());
            h.update(b"\0");
            for tok in tr.split_whitespace() {
                let p = if Path::new(tok).is_absolute() {
                    PathBuf::from(tok)
                } else {
                    project_dir.join(tok)
                };
                if p.is_file() {
                    hash_file_into(&mut h, tok, &p)?;
                }
            }
        }
        for dep in &order {
            if let Some(dir) = lib_class_dirs.get(dep) {
                hash_dir_files(&mut h, &format!("lib:{dep}"), dir, "class")?;
            }
        }
        hash_dir_files(&mut h, "app", &kt_classes, "class")?;
        for dh in &dep_hashes {
            h.update(dh.as_bytes());
        }
        for rh in &extra_runtime_hashes {
            h.update(rh.as_bytes());
        }
        let key = h.finish_hex();

        let summary_names: Vec<&str> = all_bytecode_transforms
            .iter()
            .map(|s| {
                if s.eq_ignore_ascii_case("hilt") {
                    "hilt"
                } else {
                    "custom"
                }
            })
            .collect();
        let stage_title = format!("bytecode ({})", summary_names.join("+"));
        let t_bc = Instant::now();
        ui.start_stage(&stage_title);
        let hit = cas.restore_dir(&key, &bc_out)?;
        let mut rewritten_note = String::new();
        if !hit {
            if bc_in.exists() {
                fs::remove_dir_all(&bc_in)
                    .map_err(|e| format!("failed to clear {}: {e}", bc_in.display()))?;
            }
            fs::create_dir_all(&bc_in)
                .map_err(|e| format!("failed to create {}: {e}", bc_in.display()))?;
            for dep in &order {
                if let Some(dir) = lib_class_dirs.get(dep) {
                    copy_dir_recursive(dir, &bc_in)?;
                }
            }
            copy_dir_recursive(&kt_classes, &bc_in)?;

            let mut bc_cp = vec![
                toolchain.android_jar.clone(),
                toolchain.kotlin_stdlib.clone(),
                r_classes.clone(),
            ];
            bc_cp.extend(dep_jars.iter().cloned());
            bc_cp.extend(extra_runtime_jars.iter().cloned());

            let report = run_bytecode_transforms(
                &all_bytecode_transforms,
                &bc_in,
                &bc_out,
                &BytecodeTransformContext {
                    project_dir,
                    out_dir,
                    module_name: &target_module.name,
                    variant_label: &variant_slug,
                    build_type: build_type.as_str(),
                    application_id: &variant.application_id,
                    classpath: &bc_cp,
                },
            )?;
            warnings.extend(report.warnings);
            if report.rewritten_classes > 0 {
                rewritten_note = format!(", {} rewritten", report.rewritten_classes);
            }
            cas.store_dir(&key, &bc_out)?;
        }
        let dur = t_bc.elapsed();
        let label = format!("bytecode ({}{rewritten_note})", summary_names.join("+"));
        ui.finish_stage(&label, dur, hit);
        stages.push(StageReport {
            label,
            duration: dur,
            cache_hit: hit,
        });
        Some(bc_out)
    } else {
        None
    };

    // Collect app + local library class files.
    let mut all_class_files = Vec::new();
    collect_files(&r_classes, "class", &mut all_class_files)?;
    if let Some(ref bc_root) = transformed_class_root {
        collect_files(bc_root, "class", &mut all_class_files)?;
    } else {
        collect_files(&kt_classes, "class", &mut all_class_files)?;
        for dep in &order {
            if let Some(dir) = lib_class_dirs.get(dep) {
                collect_files(dir, "class", &mut all_class_files)?;
            }
        }
    }
    all_class_files.sort();

    let mut r8_shrunk_base: Option<PathBuf> = None;

    if opts.shrink {
        // Stage: R8 shrinking / optimization / obfuscation + resource shrinking + mapping export
        let d8_jar = toolchain.d8_jar.as_ref().ok_or_else(|| {
            "R8 shrinking requested, but build-tools lib/d8.jar was not found".to_string()
        })?;
        let baseline_pg = app_work.join("rbuild-baseline.pro");
        let mod_root = target_module
            .manifest
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent());
        let app_pg = mod_root
            .map(|p| p.join("proguard-rules.pro"))
            .filter(|p| p.is_file());
        let custom_pg_files = resolve_custom_proguard_files(target_module, mod_root)?;
        let r8_out_dir = app_work.join("r8-out");
        let r8_dex_dir = r8_out_dir.join("dex");
        let r8_map_file = r8_out_dir.join("mapping.txt");
        let r8_shrunk_apk = r8_out_dir.join("shrunk-base.apk");
        let rule_count = aar_proguard_files.len()
            + ksp_proguard_files.len()
            + usize::from(aapt_pg_rules.is_file())
            + usize::from(app_pg.is_some())
            + custom_pg_files.len();

        let mut h = Sha256::new();
        h.update(b"stage=r8-v6\0");
        h.update(if opts.bundle { b"aab=1" } else { b"aab=0" });
        h.update(toolchain.build_tools_version.as_bytes());
        h.update(toolchain.platform_name.as_bytes());
        h.update(toolchain.kotlinc_fingerprint.as_bytes());
        h.update(&target_module.min_sdk.to_le_bytes());
        if base_apk.is_file() {
            hash_file_into(&mut h, "base.apk", &base_apk)?;
        }
        for cf in &all_class_files {
            let rel = cf.strip_prefix(&work_root).unwrap_or(cf);
            hash_file_into(&mut h, &rel.to_string_lossy(), cf)?;
        }
        for dh in &dep_hashes {
            h.update(dh.as_bytes());
        }
        for rh in &extra_runtime_hashes {
            h.update(rh.as_bytes());
        }
        if aapt_pg_rules.is_file() {
            hash_file_into(&mut h, "aapt_rules.pro", &aapt_pg_rules)?;
        }
        for pg in &aar_proguard_files {
            hash_file_into(&mut h, &pg.to_string_lossy(), pg)?;
        }
        for (rel, pg) in &ksp_proguard_files {
            hash_file_into(&mut h, rel, pg)?;
        }
        if let Some(ref apg) = app_pg {
            hash_file_into(&mut h, "proguard-rules.pro", apg)?;
        }
        for (rel, cpg) in &custom_pg_files {
            hash_file_into(&mut h, rel, cpg)?;
        }
        let key = h.finish_hex();

        let t = Instant::now();
        ui.start_stage(&format!("r8 shrink ({rule_count} pro rules)"));
        let hit = cas.restore_dir(&key, &r8_out_dir)?;
        let mut res_note = String::new();
        if !hit {
            fs::create_dir_all(&r8_dex_dir).map_err(|e| format!("mkdir failed: {e}"))?;
            // Mirrors safe proguard-android-optimize.txt defaults without stripping Log.* silently.
            let baseline_rules = "\
                -dontwarn **\n\
                -allowaccessmodification\n\
                -dontusemixedcaseclassnames\n\
                -dontskipnonpubliclibraryclasses\n\
                -repackageclasses ''\n\
                -keepattributes *Annotation*,Signature,InnerClasses,EnclosingMethod,SourceFile,LineNumberTable\n\
                -keep class kotlin.Metadata { *; }\n\
            ";
            fs::write(&baseline_pg, baseline_rules)
                .map_err(|e| format!("failed to write baseline proguard rules: {e}"))?;

            let use_r8_res = base_apk.is_file()
                && r8_supports_android_resources(
                    &toolchain.java,
                    d8_jar,
                    &toolchain.build_tools_version,
                    cas.root(),
                );
            let proto_in = if opts.bundle {
                base_apk.clone()
            } else {
                app_work.join("base-proto.apk")
            };
            let proto_out = if opts.bundle {
                r8_shrunk_apk.clone()
            } else {
                app_work.join("shrunk-proto.apk")
            };
            if use_r8_res && !opts.bundle {
                let mut conv_in = Command::new(&toolchain.aapt2);
                conv_in
                    .arg("convert")
                    .arg("--output-format")
                    .arg("proto")
                    .arg("-o")
                    .arg(&proto_in)
                    .arg(&base_apk);
                run_cmd_logged("aapt2 convert (proto)", &mut conv_in, Some(out_dir))?;
            }

            let build_r8_args = |use_map: bool, use_res: bool| -> Vec<String> {
                let mut args: Vec<String> = vec![
                    jvm_heap_arg_for(JvmHeapProfile::R8),
                    "-cp".to_string(),
                    d8_jar.display().to_string(),
                    "com.android.tools.r8.R8".to_string(),
                    "--release".to_string(),
                    "--min-api".to_string(),
                    target_module.min_sdk.to_string(),
                    "--lib".to_string(),
                    toolchain.android_jar.display().to_string(),
                    "--output".to_string(),
                    r8_dex_dir.display().to_string(),
                ];
                if use_map {
                    args.push("--pg-map-output".to_string());
                    args.push(r8_map_file.display().to_string());
                }
                args.push("--pg-conf".to_string());
                args.push(baseline_pg.display().to_string());
                if use_res {
                    args.push("--android-resources".to_string());
                    args.push(proto_in.display().to_string());
                    args.push(proto_out.display().to_string());
                }
                if aapt_pg_rules.is_file() {
                    args.push("--pg-conf".to_string());
                    args.push(aapt_pg_rules.display().to_string());
                }
                for pg in &aar_proguard_files {
                    args.push("--pg-conf".to_string());
                    args.push(pg.display().to_string());
                }
                for (_, pg) in &ksp_proguard_files {
                    args.push("--pg-conf".to_string());
                    args.push(pg.display().to_string());
                }
                if let Some(ref apg) = app_pg {
                    args.push("--pg-conf".to_string());
                    args.push(apg.display().to_string());
                }
                for (_, cpg) in &custom_pg_files {
                    args.push("--pg-conf".to_string());
                    args.push(cpg.display().to_string());
                }
                for cf in &all_class_files {
                    args.push(cf.display().to_string());
                }
                for j in &dep_jars {
                    args.push(j.display().to_string());
                }
                for j in &extra_runtime_jars {
                    args.push(j.display().to_string());
                }
                args.push(toolchain.kotlin_stdlib.display().to_string());
                args
            };
            // Retries without optional R8 CLI flags if an upstream R8 rejects
            // them as unknown options (CLI drift after a toolchain update).
            let mut effective_r8_res = use_r8_res;
            let mut effective_r8_map = true;
            let r8_out = loop {
                let mut cmd = Command::new(&toolchain.java);
                cmd.args(build_r8_args(effective_r8_map, effective_r8_res));
                match run_cmd_captured("r8", &mut cmd)? {
                    (status, output) if status.success() => break output,
                    (status, output) => {
                        let unknown = r8_unknown_option(&output).map(|f| f.to_ascii_lowercase());
                        let drop_res =
                            effective_r8_res && unknown.as_deref() == Some("--android-resources");
                        let drop_map =
                            effective_r8_map && unknown.as_deref() == Some("--pg-map-output");
                        if !drop_res && !drop_map {
                            return Err(format_command_failure(
                                "r8",
                                &status.to_string(),
                                &output,
                                Some(out_dir),
                            ));
                        }
                        if drop_res {
                            warnings.push(
                                "r8: this R8 rejected --android-resources; retrying without resource shrinking"
                                    .to_string(),
                            );
                            effective_r8_res = false;
                            let _ = fs::remove_file(&proto_out);
                        }
                        if drop_map {
                            warnings.push(
                                "r8: this R8 rejected --pg-map-output; retrying without mapping output"
                                    .to_string(),
                            );
                            effective_r8_map = false;
                        }
                        let _ = fs::remove_dir_all(&r8_dex_dir);
                        fs::create_dir_all(&r8_dex_dir)
                            .map_err(|e| format!("mkdir failed: {e}"))?;
                    }
                }
            };
            warnings.extend(extract_r8_warnings(&r8_out));

            if effective_r8_res && !opts.bundle && proto_out.is_file() {
                let mut conv_out = Command::new(&toolchain.aapt2);
                conv_out
                    .arg("convert")
                    .arg("--output-format")
                    .arg("binary")
                    .arg("--enable-compact-entries");
                if target_module.min_sdk >= 32 {
                    conv_out.arg("--enable-sparse-encoding");
                }
                conv_out.arg("-o").arg(&r8_shrunk_apk).arg(&proto_out);
                run_cmd_logged("aapt2 convert (binary)", &mut conv_out, Some(out_dir))?;
                // Also shorten resource paths cleanly (safe; does not rename resource entries).
                let opt_tmp = app_work.join("opt-base.apk");
                let mut opt_cmd = Command::new(&toolchain.aapt2);
                opt_cmd
                    .arg("optimize")
                    .arg("--enable-compact-entries")
                    .arg("--shorten-resource-paths");
                if target_module.min_sdk >= 32 {
                    opt_cmd.arg("--enable-sparse-encoding");
                }
                opt_cmd.arg("-o").arg(&opt_tmp).arg(&r8_shrunk_apk);
                match run_cmd_logged("aapt2 optimize", &mut opt_cmd, Some(out_dir)) {
                    Ok(_) if opt_tmp.is_file() => {
                        if let Err(e) = fs::rename(&opt_tmp, &r8_shrunk_apk) {
                            warnings.push(format!(
                                "r8: failed to replace shrunk APK with optimized output: {e}"
                            ));
                            let _ = fs::remove_file(&opt_tmp);
                        }
                    }
                    Ok(_) => {
                        warnings.push(
                            "r8: aapt2 optimize produced no output; keeping unoptimized shrunk APK"
                                .to_string(),
                        );
                    }
                    Err(e) => {
                        warnings.push(format!(
                            "r8: aapt2 optimize failed; keeping unoptimized shrunk APK: {e}"
                        ));
                        let _ = fs::remove_file(&opt_tmp);
                    }
                }
            } else if !opts.bundle && base_apk.is_file() {
                let mut opt_cmd = Command::new(&toolchain.aapt2);
                opt_cmd
                    .arg("optimize")
                    .arg("--enable-compact-entries")
                    .arg("--shorten-resource-paths");
                if target_module.min_sdk >= 32 {
                    opt_cmd.arg("--enable-sparse-encoding");
                }
                opt_cmd.arg("-o").arg(&r8_shrunk_apk).arg(&base_apk);
                if let Err(e) = run_cmd_logged("aapt2 optimize", &mut opt_cmd, Some(out_dir)) {
                    warnings.push(format!("r8: aapt2 optimize failed: {e}"));
                    let _ = fs::remove_file(&r8_shrunk_apk);
                }
                warnings.push(format!(
                    "r8: build-tools {} R8 did not apply --android-resources (missing or rejected); resource shrinking skipped",
                    toolchain.build_tools_version
                ));
            }

            cas.store_dir(&key, &r8_out_dir)?;
        }

        if r8_shrunk_apk.is_file() {
            let orig_sz = fs::metadata(&base_apk).map(|m| m.len()).unwrap_or(0);
            let new_sz = fs::metadata(&r8_shrunk_apk).map(|m| m.len()).unwrap_or(0);
            if orig_sz > new_sz {
                res_note = format!(", res -{}", fmt_bytes(orig_sz - new_sz));
            }
            r8_shrunk_base = Some(r8_shrunk_apk);
        }
        if r8_map_file.is_file() {
            fs::create_dir_all(out_dir)
                .map_err(|e| format!("failed to create {}: {e}", out_dir.display()))?;
            let mapping_dest =
                out_dir.join(format!("{}-{variant_slug}-mapping.txt", target_module.name));
            fs::copy(&r8_map_file, &mapping_dest)
                .map_err(|e| format!("failed to copy mapping.txt: {e}"))?;
        }
        dex_dir = r8_dex_dir;

        let dur = t.elapsed();
        let label = format!("r8 shrink ({rule_count} pro rules{res_note})");
        ui.finish_stage(&label, dur, hit);
        stages.push(StageReport {
            label,
            duration: dur,
            cache_hit: hit,
        });
    } else {
        // Incremental per-JAR dex caching + fast dex merge!
        // In parallel mode the `d8 libs` stage was started before Kotlin compilation
        // and has been running concurrently; join it now and report its stage line.
        let outcome = if let Some(bg) = background_lib_dex {
            if !bg.is_finished() {
                ui.start_stage(&format!("d8 libs ({total_dex_jars} jars)"));
            }
            bg.join()?
        } else {
            ui.start_stage(&format!("d8 libs ({total_dex_jars} jars)"));
            let detail = ui.detail_sink();
            dex_library_jars(
                &dep_jars,
                &extra_runtime_jars,
                &known_jar_sha,
                toolchain,
                cas,
                &lib_dex_root,
                &app_work,
                target_module.min_sdk,
                build_type,
                opts.use_daemon,
                Some(detail),
                &AtomicBool::new(false),
            )?
        };
        let dur = outcome.stage.duration;
        ui.finish_stage(&outcome.stage.label, dur, outcome.stage.cache_hit);
        stages.push(StageReport {
            label: outcome.stage.label,
            duration: dur,
            cache_hit: outcome.stage.cache_hit,
        });
        let all_jars_for_dex = outcome.all_jars_for_dex;
        let lib_dex_dirs = outcome.lib_dex_dirs;
        let lib_dex_keys = outcome.lib_dex_keys;

        // Shared action cache helpers reused by library dex merging below.
        let shared_dex_cas =
            CasCache::new(shared_cache_dir(), cas.is_enabled()).with_remote(cas.remote_config());
        let check_shared_then_local = |key: &str, dest: &Path| -> Result<bool, String> {
            if shared_dex_cas.restore_dir(key, dest)? {
                return Ok(true);
            }
            if shared_dex_cas.root() != cas.root() && cas.restore_dir(key, dest)? {
                let _ = shared_dex_cas.store_dir(key, dest);
                return Ok(true);
            }
            Ok(false)
        };

        let mut lib_dex_inputs: Vec<PathBuf> = Vec::new();
        for dest in &lib_dex_dirs {
            let mut jar_dex = Vec::new();
            collect_files(dest, "dex", &mut jar_dex)?;
            lib_dex_inputs.extend(jar_dex);
        }

        let app_dex_dir = app_work.join("app-dex");

        if should_separate_lib_dex(build_type, opts.shrink, target_module.min_sdk) {
            // Separate library DEX path (Debug + minSdk >= 21):
            // 1) Merge external library DEXes once, keyed purely on library inputs (CAS hit on app edits).
            let mut lib_merged_dex_files: Vec<PathBuf> = Vec::new();
            if !lib_dex_inputs.is_empty() {
                let lib_merged_dir = app_work.join("lib-merged-dex");
                let mut lib_merge_h = Sha256::new();
                lib_merge_h.update(b"stage=lib-dex-merge-v1\0");
                lib_merge_h.update(toolchain.build_tools_version.as_bytes());
                lib_merge_h.update(build_type.as_str().as_bytes());
                lib_merge_h.update(&target_module.min_sdk.to_le_bytes());
                for k in &lib_dex_keys {
                    lib_merge_h.update(k.as_bytes());
                }
                let lib_merge_key = lib_merge_h.finish_hex();

                let t_lib_merge = Instant::now();
                ui.start_stage(&format!("d8 libs merge ({} dex)", lib_dex_inputs.len()));
                let lib_merge_hit = check_shared_then_local(&lib_merge_key, &lib_merged_dir)?;
                let mut lib_merge_used_daemon = false;
                if !lib_merge_hit {
                    lib_merge_used_daemon = run_d8_dex(D8DexRequest {
                        inputs: &lib_dex_inputs,
                        libs: std::slice::from_ref(&toolchain.android_jar),
                        classpath: &[],
                        out_dir: &lib_merged_dir,
                        min_sdk: target_module.min_sdk,
                        build_type,
                        intermediate: false,
                        toolchain,
                        cache_root: cas.root(),
                        use_daemon: opts.use_daemon,
                    })?;
                    shared_dex_cas.store_dir(&lib_merge_key, &lib_merged_dir)?;
                }
                lib_merged_dex_files = collect_sorted_dex_files(&lib_merged_dir)?;
                let dur = t_lib_merge.elapsed();
                let label = format!(
                    "d8 libs merge ({} -> {} dex{})",
                    lib_dex_inputs.len(),
                    lib_merged_dex_files.len(),
                    if lib_merge_used_daemon {
                        ", daemon"
                    } else {
                        ""
                    }
                );
                ui.finish_stage(&label, dur, lib_merge_hit);
                stages.push(StageReport {
                    label,
                    duration: dur,
                    cache_hit: lib_merge_hit,
                });
            }

            // 2) Compile app + local module classes into standalone final DEX(es) with library classpath.
            let app_dex_key = {
                let mut h = Sha256::new();
                h.update(b"stage=app-dex-sep-v1\0");
                h.update(toolchain.build_tools_version.as_bytes());
                h.update(build_type.as_str().as_bytes());
                h.update(&target_module.min_sdk.to_le_bytes());
                for dh in &dep_hashes {
                    h.update(dh.as_bytes());
                }
                for rh in &extra_runtime_hashes {
                    h.update(rh.as_bytes());
                }
                for cf in &all_class_files {
                    let rel = cf.strip_prefix(&work_root).unwrap_or(cf);
                    hash_file_into(&mut h, &rel.to_string_lossy(), cf)?;
                }
                h.finish_hex()
            };
            let cp_hash = {
                let mut h = Sha256::new();
                h.update(toolchain.platform_name.as_bytes());
                for dh in &dep_hashes {
                    h.update(dh.as_bytes());
                }
                for rh in &extra_runtime_hashes {
                    h.update(rh.as_bytes());
                }
                h.finish_hex()
            };
            let class_roots = if let Some(ref bc_root) = transformed_class_root {
                vec![r_classes.clone(), bc_root.clone()]
            } else {
                let mut roots = vec![r_classes.clone(), kt_classes.clone()];
                for dep in &order {
                    if let Some(dir) = lib_class_dirs.get(dep) {
                        roots.push(dir.clone());
                    }
                }
                roots
            };
            let dex_target_id = sha256_bytes(
                format!("dex-sep-v1|{}|{}", variant_slug, target_module.name).as_bytes(),
            )[..16]
                .to_string();
            let t_app_dex = Instant::now();
            ui.start_stage(&format!("d8 app ({} classes)", all_class_files.len()));
            let app_dex_hit = cas.restore_dir(&app_dex_key, &app_dex_dir)?;
            let label = if !app_dex_hit {
                let (_used_daemon, lbl) = run_d8_app_maybe_incremental(
                    &dex_target_id,
                    &class_roots,
                    std::slice::from_ref(&toolchain.android_jar),
                    &all_jars_for_dex,
                    &app_dex_dir,
                    target_module.min_sdk,
                    build_type,
                    false,
                    &cp_hash,
                    toolchain,
                    cas,
                    &app_work,
                    opts.use_daemon,
                    &mut warnings,
                )?;
                cas.store_dir(&app_dex_key, &app_dex_dir)?;
                lbl
            } else {
                format!("d8 app ({} classes)", all_class_files.len())
            };
            let dur = t_app_dex.elapsed();
            ui.finish_stage(&label, dur, app_dex_hit);
            stages.push(StageReport {
                label,
                duration: dur,
                cache_hit: app_dex_hit,
            });

            // 3) Pack app DEX + pre-merged library DEXes sequentially without re-merging libraries.
            let app_dex_files = collect_sorted_dex_files(&app_dex_dir)?;
            let t_pack = Instant::now();
            let total_dex =
                assemble_separate_dex_dir(&app_dex_files, &lib_merged_dex_files, &dex_dir)?;
            let dur = t_pack.elapsed();
            let label = format!(
                "dex pack ({} app + {} lib -> {total_dex})",
                app_dex_files.len(),
                lib_merged_dex_files.len()
            );
            ui.finish_stage(&label, dur, false);
            stages.push(StageReport {
                label,
                duration: dur,
                cache_hit: false,
            });
        } else {
            // Combined D8 merge path (minSdk < 21 or Release without R8 shrink).
            let app_dex_key = {
                let mut h = Sha256::new();
                h.update(b"stage=app-dex-v1\0");
                h.update(toolchain.build_tools_version.as_bytes());
                h.update(build_type.as_str().as_bytes());
                h.update(&target_module.min_sdk.to_le_bytes());
                for cf in &all_class_files {
                    let rel = cf.strip_prefix(&work_root).unwrap_or(cf);
                    hash_file_into(&mut h, &rel.to_string_lossy(), cf)?;
                }
                h.finish_hex()
            };
            let class_roots = if let Some(ref bc_root) = transformed_class_root {
                vec![r_classes.clone(), bc_root.clone()]
            } else {
                let mut roots = vec![r_classes.clone(), kt_classes.clone()];
                for dep in &order {
                    if let Some(dir) = lib_class_dirs.get(dep) {
                        roots.push(dir.clone());
                    }
                }
                roots
            };
            let dex_target_id = sha256_bytes(
                format!("dex-comb-v1|{}|{}", variant_slug, target_module.name).as_bytes(),
            )[..16]
                .to_string();
            let t_app_dex = Instant::now();
            ui.start_stage(&format!("d8 app ({} classes)", all_class_files.len()));
            let app_dex_hit = cas.restore_dir(&app_dex_key, &app_dex_dir)?;
            let label = if !app_dex_hit {
                let (_used_daemon, lbl) = run_d8_app_maybe_incremental(
                    &dex_target_id,
                    &class_roots,
                    &[],
                    &[],
                    &app_dex_dir,
                    target_module.min_sdk,
                    build_type,
                    true,
                    "none",
                    toolchain,
                    cas,
                    &app_work,
                    opts.use_daemon,
                    &mut warnings,
                )?;
                cas.store_dir(&app_dex_key, &app_dex_dir)?;
                lbl
            } else {
                format!("d8 app ({} classes)", all_class_files.len())
            };
            let dur = t_app_dex.elapsed();
            ui.finish_stage(&label, dur, app_dex_hit);
            stages.push(StageReport {
                label,
                duration: dur,
                cache_hit: app_dex_hit,
            });

            let app_dex_files = collect_sorted_dex_files(&app_dex_dir)?;

            // Fast dex merge!
            let mut merge_h = Sha256::new();
            merge_h.update(b"stage=dex-merge-v1\0");
            merge_h.update(toolchain.build_tools_version.as_bytes());
            merge_h.update(build_type.as_str().as_bytes());
            merge_h.update(&target_module.min_sdk.to_le_bytes());
            merge_h.update(app_dex_key.as_bytes());
            for k in &lib_dex_keys {
                merge_h.update(k.as_bytes());
            }
            let merge_key = merge_h.finish_hex();

            let t_merge = Instant::now();
            let total_merge_in = app_dex_files.len() + lib_dex_inputs.len();
            ui.start_stage(&format!("d8 merge ({total_merge_in} dex)"));
            let merge_hit = cas.restore_dir(&merge_key, &dex_dir)?;
            let mut merge_used_daemon = false;
            if !merge_hit {
                let mut merge_inputs = app_dex_files.clone();
                merge_inputs.extend(lib_dex_inputs.iter().cloned());
                merge_used_daemon = run_d8_dex(D8DexRequest {
                    inputs: &merge_inputs,
                    libs: &[],
                    classpath: &[],
                    out_dir: &dex_dir,
                    min_sdk: target_module.min_sdk,
                    build_type,
                    intermediate: false,
                    toolchain,
                    cache_root: cas.root(),
                    use_daemon: opts.use_daemon,
                })?;
                cas.store_dir(&merge_key, &dex_dir)?;
            }
            let dur = t_merge.elapsed();
            let label = format!(
                "d8 merge ({total_merge_in} dex{})",
                if merge_used_daemon { ", daemon" } else { "" }
            );
            ui.finish_stage(&label, dur, merge_hit);
            stages.push(StageReport {
                label,
                duration: dur,
                cache_hit: merge_hit,
            });
        }
    }

    let dex_files = collect_sorted_dex_files(&dex_dir)?;
    if dex_files.is_empty() {
        return Err("dexer produced no .dex files".to_string());
    }

    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed to create {}: {e}", out_dir.display()))?;

    // Compile optional NDK C/C++ & Rust native libraries (.so) across dependency order.
    let mut native_lib_dirs: Vec<PathBuf> = Vec::new();
    for mod_name in &order {
        let m = *by_name.get(mod_name.as_str()).ok_or_else(|| {
                format!("internal error: module '{mod_name}' is in the build order but missing from the workspace")
            })?;
        let t_nat = Instant::now();
        if let Some((dir, count, hit)) = build_module_native(
            m,
            build_type,
            toolchain,
            cas,
            &work_root.join(mod_name),
            opts.offline,
        )? {
            native_lib_dirs.push(dir);
            let dur = t_nat.elapsed();
            let label = format!("ndk :{} ({count} .so)", m.name);
            ui.finish_stage(&label, dur, hit);
            stages.push(StageReport {
                label,
                duration: dur,
                cache_hit: hit,
            });
        }
    }

    // Collect merged assets/, native jniLibs/, NDK .so outputs, and KSP2 generated resources.
    let mut extra_map: BTreeMap<String, PathBuf> = BTreeMap::new();
    for dir in &aar_assets_dirs {
        collect_mapped_dir(dir, "assets", &mut extra_map)?;
    }
    for dir in &aar_jni_dirs {
        collect_mapped_dir(dir, "lib", &mut extra_map)?;
    }
    for (rel, rf) in ksp_res_extras {
        extra_map.insert(rel, rf);
    }
    for mod_name in &order {
        let m = *by_name.get(mod_name.as_str()).ok_or_else(|| {
                format!("internal error: module '{mod_name}' is in the build order but missing from the workspace")
            })?;
        collect_mapped_dir(&m.assets_dir, "assets", &mut extra_map)?;
        collect_mapped_dir(&m.jni_libs_dir, "lib", &mut extra_map)?;
    }
    for dir in &native_lib_dirs {
        collect_mapped_dir(dir, "lib", &mut extra_map)?;
    }
    let mut pkg_excludes: Vec<&str> = Vec::new();
    for mod_name in &order {
        let m = *by_name.get(mod_name.as_str()).ok_or_else(|| {
                format!("internal error: module '{mod_name}' is in the build order but missing from the workspace")
            })?;
        for pat in &m.packaging_excludes {
            pkg_excludes.push(pat.as_str());
        }
    }
    if !pkg_excludes.is_empty() {
        filter_packaging_excludes(&mut extra_map, &pkg_excludes);
    }

    if target_module.page_align_16k {
        let t_chk = Instant::now();
        let mut checked_so = 0usize;
        for (zip_name, path) in &extra_map {
            if zip_name.starts_with("lib/") && zip_name.ends_with(".so") {
                checked_so += 1;
                let data = fs::read(path)
                    .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
                match check_elf_16k_alignment(&data) {
                    Ok(align) if align < ELF_PAGE_SIZE_16K => {
                        warnings.push(format!(
                            "native lib '{zip_name}' PT_LOAD p_align={align} < 16384 (not 16 KB aligned)"
                        ));
                    }
                    Err(reason) => {
                        warnings.push(format!(
                            "could not verify ELF alignment of '{zip_name}': {reason}"
                        ));
                    }
                    Ok(_) => {}
                }
            }
        }
        if checked_so > 0 {
            let dur = t_chk.elapsed();
            let label = format!("16k elf check ({checked_so} .so)");
            ui.finish_stage(&label, dur, false);
            stages.push(StageReport {
                label,
                duration: dur,
                cache_hit: false,
            });
        }
    }

    let extra_entries: Vec<(String, PathBuf)> = extra_map.into_iter().collect();

    if opts.bundle {
        let final_aab = out_dir.join(format!("{}-{variant_slug}.aab", target_module.name));
        let t_aab = Instant::now();
        ui.start_stage(&format!(
            "aab pack ({} dex, {} extra)",
            dex_files.len(),
            extra_entries.len()
        ));
        // Assemble/sign/verify in the work dir and only rename to the final
        // path once verified, so a signing failure never leaves a partial
        // or unsigned artifact at the output path.
        let unsigned_aab = app_work.join("unsigned.aab");
        let signed_aab = app_work.join("signed.aab");
        assemble_aab(
            r8_shrunk_base.as_deref().unwrap_or(&base_apk),
            &dex_files,
            &extra_entries,
            &app_work.join("aab-stage"),
            &toolchain.jar,
            &unsigned_aab,
        )?;
        let dur_aab = t_aab.elapsed();
        let label_aab = format!(
            "aab pack ({} dex, {} extra)",
            dex_files.len(),
            extra_entries.len()
        );
        ui.finish_stage(&label_aab, dur_aab, false);
        stages.push(StageReport {
            label: label_aab,
            duration: dur_aab,
            cache_hit: false,
        });

        let t_sign = Instant::now();
        let label_sign = if resolved_signing.is_debug {
            "jarsigner sign".to_string()
        } else {
            "jarsigner sign (custom ks)".to_string()
        };
        ui.start_stage(&label_sign);
        validate_cli_arg(&resolved_signing.store_file, "keystore path")?;
        validate_cli_text_arg(&resolved_signing.key_alias, "key alias")?;
        validate_cli_arg(&unsigned_aab, "unsigned AAB path")?;
        validate_cli_arg(&signed_aab, "signed AAB path")?;
        let mut cmd = Command::new(&toolchain.jarsigner);
        cmd.arg("-keystore")
            .arg(&resolved_signing.store_file)
            .arg("-storepass:env")
            .arg("RBUILD_TMP_STORE_PASS")
            .arg("-keypass:env")
            .arg("RBUILD_TMP_KEY_PASS")
            .arg("-signedjar")
            .arg(&signed_aab)
            .arg(&unsigned_aab)
            .arg(&resolved_signing.key_alias)
            .env("RBUILD_TMP_STORE_PASS", &resolved_signing.store_password)
            .env("RBUILD_TMP_KEY_PASS", &resolved_signing.key_password);
        run_cmd_logged("jarsigner", &mut cmd, Some(out_dir))?;
        let dur_sign = t_sign.elapsed();
        ui.finish_stage(&label_sign, dur_sign, false);
        stages.push(StageReport {
            label: label_sign,
            duration: dur_sign,
            cache_hit: false,
        });

        let t_ver = Instant::now();
        ui.start_stage("jarsigner verify");
        validate_cli_arg(&signed_aab, "signed AAB path")?;
        let mut vcmd = Command::new(&toolchain.jarsigner);
        vcmd.arg("-verify").arg(&signed_aab);
        let verify_output = run_cmd_logged("jarsigner verify", &mut vcmd, Some(out_dir))?;
        let dur_ver = t_ver.elapsed();
        ui.finish_stage("jarsigner verify", dur_ver, false);
        stages.push(StageReport {
            label: "jarsigner verify".to_string(),
            duration: dur_ver,
            cache_hit: false,
        });

        // Verified: commit to the final output path.
        fs::rename(&signed_aab, &final_aab)
            .map_err(|e| format!("failed to finalize signed AAB {}: {e}", final_aab.display()))?;

        let artifact_bytes = fs::metadata(&final_aab)
            .map_err(|e| format!("failed to stat {}: {e}", final_aab.display()))?
            .len();
        let total_post = target_module.post_build.len() + ws.post_build.len();
        if total_post > 0 {
            let t_post = Instant::now();
            let label = format!("post-build hooks ({total_post})");
            ui.start_stage(&label);
            if !target_module.post_build.is_empty() {
                run_build_hooks(
                    "post_build",
                    &target_module.post_build,
                    project_dir,
                    out_dir,
                    &target_module.name,
                    &variant_slug,
                    build_type.as_str(),
                    &variant.application_id,
                    Some(&final_aab),
                )?;
            }
            if !ws.post_build.is_empty() {
                run_build_hooks(
                    "post_build",
                    &ws.post_build,
                    project_dir,
                    out_dir,
                    &target_module.name,
                    &variant_slug,
                    build_type.as_str(),
                    &variant.application_id,
                    Some(&final_aab),
                )?;
            }
            let dur = t_post.elapsed();
            ui.finish_stage(&label, dur, false);
            stages.push(StageReport {
                label,
                duration: dur,
                cache_hit: false,
            });
        }
        return Ok(BuildResult {
            artifact_path: final_aab,
            artifact_bytes,
            total_duration: total_start.elapsed(),
            stages,
            warnings,
            verify_output,
            application_id: variant.application_id.clone(),
        });
    }

    // APK path: pure-Rust ZIP append -> zipalign -> apksigner sign -> apksigner verify
    let pack_base_apk = r8_shrunk_base.as_deref().unwrap_or(&base_apk);
    let unaligned_apk = app_work.join("unaligned.apk");
    {
        let t = Instant::now();
        ui.start_stage(&format!(
            "zip pack ({} dex, {} extra)",
            dex_files.len(),
            extra_entries.len()
        ));
        let mut entries = Vec::new();
        for dex in &dex_files {
            let name = dex
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or_else(|| "Invalid dex file name".to_string())?
                .to_string();
            entries.push((name, dex.clone()));
        }
        entries.extend(extra_entries.iter().cloned());
        let deflate_level = if build_type == BuildType::Release || opts.shrink {
            DeflateLevel::Best
        } else {
            DeflateLevel::Fast
        };
        let stats =
            append_files_to_apk_with_level(pack_base_apk, &unaligned_apk, &entries, deflate_level)?;
        let level_tag = match deflate_level {
            DeflateLevel::Fast => "fast",
            DeflateLevel::Best => "best",
        };
        let label = if stats.deflated_entries > 0 && stats.raw_bytes > 0 {
            let saved_pct = 100.0 * (1.0 - (stats.packed_bytes as f64 / stats.raw_bytes as f64));
            format!(
                "zip pack ({} dex, {} extra, {level_tag} -{saved_pct:.0}%)",
                dex_files.len(),
                extra_entries.len()
            )
        } else {
            format!(
                "zip pack ({} dex, {} extra)",
                dex_files.len(),
                extra_entries.len()
            )
        };
        let dur = t.elapsed();
        ui.finish_stage(&label, dur, false);
        stages.push(StageReport {
            label,
            duration: dur,
            cache_hit: false,
        });
    }

    let final_apk = out_dir.join(format!("{}-{variant_slug}.apk", target_module.name));
    // Align/sign/verify in the work dir; the final path is only populated
    // by renaming the verified signed APK, so failures never leave a
    // partial or unsigned artifact at the output path.
    let aligned_apk = app_work.join("aligned.apk");
    let signed_tmp = app_work.join("signed.apk");
    {
        let t = Instant::now();
        let label = if target_module.page_align_16k {
            "zipalign (16k)".to_string()
        } else {
            "zipalign".to_string()
        };
        ui.start_stage(&label);
        validate_cli_arg(&unaligned_apk, "zipalign input path")?;
        validate_cli_arg(&aligned_apk, "zipalign output path")?;
        let mut cmd = Command::new(&toolchain.zipalign);
        cmd.arg("-f");
        if target_module.page_align_16k {
            cmd.arg("-P").arg("16");
        } else {
            cmd.arg("-p");
        }
        cmd.arg("4").arg(&unaligned_apk).arg(&aligned_apk);
        run_cmd_logged("zipalign", &mut cmd, Some(out_dir))?;
        let dur = t.elapsed();
        ui.finish_stage(&label, dur, false);
        stages.push(StageReport {
            label,
            duration: dur,
            cache_hit: false,
        });
    }

    {
        let t = Instant::now();
        ui.start_stage("apksigner sign");
        validate_cli_arg(&resolved_signing.store_file, "keystore path")?;
        validate_cli_text_arg(&resolved_signing.key_alias, "key alias")?;
        validate_cli_arg(&aligned_apk, "APK path to sign")?;
        validate_cli_arg(&signed_tmp, "signed APK path")?;
        let warm_signed = run_warm_sign(WarmSignRequest {
            in_apk: &aligned_apk,
            out_apk: &signed_tmp,
            store_file: &resolved_signing.store_file,
            store_password: &resolved_signing.store_password,
            key_alias: &resolved_signing.key_alias,
            key_password: &resolved_signing.key_password,
            min_sdk: target_module.min_sdk,
            toolchain,
            cache_root: cas.root(),
            use_daemon: opts.use_daemon,
        })?;
        if !warm_signed {
            let mut cmd = Command::new(&toolchain.apksigner);
            cmd.arg("sign")
                .arg("--ks")
                .arg(&resolved_signing.store_file)
                .arg("--ks-pass")
                .arg("env:RBUILD_TMP_STORE_PASS")
                .arg("--key-pass")
                .arg("env:RBUILD_TMP_KEY_PASS")
                .arg("--ks-key-alias")
                .arg(&resolved_signing.key_alias)
                .arg("--out")
                .arg(&signed_tmp)
                .arg(&aligned_apk)
                .env("RBUILD_TMP_STORE_PASS", &resolved_signing.store_password)
                .env("RBUILD_TMP_KEY_PASS", &resolved_signing.key_password);
            run_cmd_logged("apksigner sign", &mut cmd, Some(out_dir))?;
        }
        let label = match (warm_signed, resolved_signing.is_debug) {
            (true, true) => "apksigner sign (daemon)",
            (true, false) => "apksigner sign (daemon, ks)",
            (false, true) => "apksigner sign",
            (false, false) => "apksigner sign (custom ks)",
        };
        let dur = t.elapsed();
        ui.finish_stage(label, dur, false);
        stages.push(StageReport {
            label: label.to_string(),
            duration: dur,
            cache_hit: false,
        });
    }

    let verify_output = {
        let t = Instant::now();
        ui.start_stage("apksigner verify");
        validate_cli_arg(&signed_tmp, "signed APK path")?;
        let warm_out = run_warm_verify(&signed_tmp, toolchain, cas.root(), opts.use_daemon)?;
        let (out, warm_verified) = match warm_out {
            Some(report) => (report, true),
            None => {
                let mut cmd = Command::new(&toolchain.apksigner);
                cmd.arg("verify")
                    .arg("--verbose")
                    .arg("--print-certs")
                    .arg(&signed_tmp);
                (
                    run_cmd_logged("apksigner verify", &mut cmd, Some(out_dir))?,
                    false,
                )
            }
        };
        let dur = t.elapsed();
        let label = if warm_verified {
            "apksigner verify (daemon)".to_string()
        } else {
            "apksigner verify".to_string()
        };
        ui.finish_stage(&label, dur, false);
        stages.push(StageReport {
            label,
            duration: dur,
            cache_hit: false,
        });
        out
    };

    // Verified: commit to the final output path.
    fs::rename(&signed_tmp, &final_apk)
        .map_err(|e| format!("failed to finalize signed APK {}: {e}", final_apk.display()))?;

    let artifact_bytes = fs::metadata(&final_apk)
        .map_err(|e| format!("failed to stat {}: {e}", final_apk.display()))?
        .len();

    let total_post = target_module.post_build.len() + ws.post_build.len();
    if total_post > 0 {
        let t_post = Instant::now();
        let label = format!("post-build hooks ({total_post})");
        ui.start_stage(&label);
        if !target_module.post_build.is_empty() {
            run_build_hooks(
                "post_build",
                &target_module.post_build,
                project_dir,
                out_dir,
                &target_module.name,
                &variant_slug,
                build_type.as_str(),
                &variant.application_id,
                Some(&final_apk),
            )?;
        }
        if !ws.post_build.is_empty() {
            run_build_hooks(
                "post_build",
                &ws.post_build,
                project_dir,
                out_dir,
                &target_module.name,
                &variant_slug,
                build_type.as_str(),
                &variant.application_id,
                Some(&final_apk),
            )?;
        }
        let dur = t_post.elapsed();
        ui.finish_stage(&label, dur, false);
        stages.push(StageReport {
            label,
            duration: dur,
            cache_hit: false,
        });
    }

    Ok(BuildResult {
        artifact_path: final_apk,
        artifact_bytes,
        total_duration: total_start.elapsed(),
        stages,
        warnings,
        verify_output,
        application_id: variant.application_id.clone(),
    })
}

fn resolve_custom_proguard_files(
    module: &ModuleConfig,
    mod_root: Option<&Path>,
) -> Result<Vec<(String, PathBuf)>, String> {
    let mut out = Vec::with_capacity(module.proguard_files.len());
    for entry in &module.proguard_files {
        let p = Path::new(entry);
        let resolved = if p.is_absolute() {
            p.to_path_buf()
        } else if let Some(root) = mod_root {
            root.join(p)
        } else {
            p.to_path_buf()
        };
        if !resolved.is_file() {
            return Err(format!(
                ":{} custom proguard file not found: {}",
                module.name,
                resolved.display()
            ));
        }
        out.push((entry.clone(), resolved));
    }
    Ok(out)
}

fn filter_packaging_excludes(extra_map: &mut BTreeMap<String, PathBuf>, patterns: &[&str]) {
    extra_map.retain(|zip_name, _| {
        !patterns
            .iter()
            .any(|pat| matches_packaging_exclude(zip_name, pat))
    });
}

fn matches_packaging_exclude(path: &str, pattern: &str) -> bool {
    let norm_path = path.trim_start_matches('/').replace('\\', "/");
    let norm_pat = pattern.trim().trim_start_matches('/').replace('\\', "/");
    if norm_pat.is_empty() {
        return false;
    }
    let p_segs: Vec<&str> = norm_path.split('/').collect();
    let pat_segs: Vec<&str> = norm_pat.split('/').collect();
    match_segments(&p_segs, &pat_segs)
}

fn match_segments(path: &[&str], pat: &[&str]) -> bool {
    if pat.is_empty() {
        return path.is_empty();
    }
    if pat[0] == "**" {
        if match_segments(path, &pat[1..]) {
            return true;
        }
        return !path.is_empty() && match_segments(&path[1..], pat);
    }
    if path.is_empty() {
        return false;
    }
    match_single_segment(path[0], pat[0]) && match_segments(&path[1..], &pat[1..])
}

fn match_single_segment(text: &str, pat: &str) -> bool {
    let t = text.as_bytes();
    let p = pat.as_bytes();
    let (mut ti, mut pi) = (0usize, 0usize);
    let mut star_idx: Option<usize> = None;
    let mut match_idx = 0usize;
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_idx = Some(pi);
            match_idx = ti;
            pi += 1;
        } else if let Some(si) = star_idx {
            pi = si + 1;
            match_idx += 1;
            ti = match_idx;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, Write};

    #[test]
    fn separates_lib_dex_only_for_debug_min_sdk_21_plus() {
        assert!(should_separate_lib_dex(BuildType::Debug, false, 21));
        assert!(should_separate_lib_dex(BuildType::Debug, false, 24));
        assert!(!should_separate_lib_dex(BuildType::Debug, false, 19));
        assert!(!should_separate_lib_dex(BuildType::Debug, true, 24));
        assert!(!should_separate_lib_dex(BuildType::Release, false, 24));
        assert!(!should_separate_lib_dex(BuildType::Release, true, 24));
    }

    #[test]
    fn sorts_and_packs_separate_dex_files_sequentially() {
        let base = std::env::temp_dir().join("rbuild_test_sep_dex");
        let _ = fs::remove_dir_all(&base);
        let app_dir = base.join("app");
        let lib_dir = base.join("lib");
        let out_dir = base.join("out");
        fs::create_dir_all(&app_dir).unwrap();
        fs::create_dir_all(&lib_dir).unwrap();

        fs::write(app_dir.join("classes.dex"), b"app1").unwrap();
        fs::write(lib_dir.join("classes.dex"), b"lib1").unwrap();
        fs::write(lib_dir.join("classes10.dex"), b"lib10").unwrap();
        fs::write(lib_dir.join("classes2.dex"), b"lib2").unwrap();

        let app_sorted = collect_sorted_dex_files(&app_dir).unwrap();
        let lib_sorted = collect_sorted_dex_files(&lib_dir).unwrap();
        assert_eq!(
            lib_sorted
                .iter()
                .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
                .collect::<Vec<_>>(),
            vec!["classes.dex", "classes2.dex", "classes10.dex"]
        );

        let count = assemble_separate_dex_dir(&app_sorted, &lib_sorted, &out_dir).unwrap();
        assert_eq!(count, 4);
        assert_eq!(fs::read(out_dir.join("classes.dex")).unwrap(), b"app1");
        assert_eq!(fs::read(out_dir.join("classes2.dex")).unwrap(), b"lib1");
        assert_eq!(fs::read(out_dir.join("classes3.dex")).unwrap(), b"lib2");
        assert_eq!(fs::read(out_dir.join("classes4.dex")).unwrap(), b"lib10");
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn extracts_deduplicated_r8_warnings_and_metadata_notice() {
        let log = "\
            Info: Some benign line\n\
            Warning: An error occurred when parsing kotlin metadata. This normally happens...\n\
            Warning: Resource 'META-INF/MANIFEST.MF' already exists.\n\
            Warning: Resource 'META-INF/proguard/coroutines.pro' already exists.\n\
            Warning: Missing class com.foo.Bar\n\
            Warning: Missing class com.foo.Bar\n\
            Info: Class A has malformed kotlin.metadata(): Provided Metadata instance has version 2.5.0, while maximum supported version is 2.4.0.\n\
            Info: Class B has malformed kotlin.metadata(): Provided Metadata instance has version 2.5.0, while maximum supported version is 2.4.0.\n\
            Warning in app.jar:Baz.class: unexpected attribute\n\
        ";
        let warns = extract_r8_warnings(log);
        assert_eq!(
            warns,
            vec![
                "r8: Warning: Missing class com.foo.Bar",
                "r8: Warning in app.jar:Baz.class: unexpected attribute",
                "r8: 2 duplicate META-INF resource warning(s) ignored",
                "r8: 2 classes: Provided Metadata instance has version 2.5.0, while maximum supported version is 2.4.0.",
            ]
        );
    }

    #[test]
    fn debug_keystore_lives_outside_out_dir_and_survives_clean() {
        let base = std::env::temp_dir().join("rbuild_test_ks_outside_out");
        let _ = fs::remove_dir_all(&base);
        let out_dir = base.join("out");
        fs::create_dir_all(&out_dir).unwrap();

        let ks = debug_keystore_path(&base);
        assert!(
            !ks.starts_with(&out_dir),
            "debug keystore must live outside out/: {}",
            ks.display()
        );
        assert!(
            !ks.starts_with(base.join(".rbuild-cache")),
            "debug keystore must live outside .rbuild-cache/: {}",
            ks.display()
        );

        let _ = fs::remove_dir_all(&out_dir);
        assert!(!out_dir.exists());
        assert_eq!(debug_keystore_path(&base), ks);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn r8_unknown_option_is_detected() {
        let raw =
            "Error in Command line:\nUnknown option: --android-resources\nCompilation failed\n";
        assert_eq!(
            r8_unknown_option(raw).as_deref(),
            Some("--android-resources")
        );
        assert_eq!(
            r8_unknown_option("Unknown option: --pg-map-output").as_deref(),
            Some("--pg-map-output")
        );
        assert_eq!(r8_unknown_option("Error: bad input"), None);
        assert_eq!(r8_unknown_option(""), None);
    }

    #[test]
    fn kotlin_daemon_protocol_error_falls_back_to_kotlinc_cli() {
        let base = std::env::temp_dir().join(format!("rbuild_kt_fallback_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let cli_log = base.join("kotlinc-args.log");
        let fake_kotlinc = base.join("fake-kotlinc.sh");
        fs::write(
            &fake_kotlinc,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit 0\n",
                cli_log.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&fake_kotlinc, fs::Permissions::from_mode(0o755)).unwrap();
        }

        // Fake daemon: PING succeeds, every compile request gets a bogus reply.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind fake daemon");
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_flag = stop.clone();
        let daemon_handle = thread::spawn(move || {
            for _ in 0..64 {
                if stop_flag.load(Ordering::Relaxed) {
                    break;
                }
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let mut writer = match stream.try_clone() {
                            Ok(s) => s,
                            Err(_) => continue,
                        };
                        let mut reader = std::io::BufReader::new(stream);
                        let mut token_line = String::new();
                        if reader.read_line(&mut token_line).unwrap_or(0) == 0 {
                            continue;
                        }
                        let mut cmd = String::new();
                        if reader.read_line(&mut cmd).unwrap_or(0) == 0 {
                            continue;
                        }
                        let reply = if cmd.trim() == "PING" {
                            format!("OK\n{}\n", std::process::id())
                        } else {
                            "GARBAGE\n".to_string()
                        };
                        let _ = writer.write_all(reply.as_bytes());
                        let _ = writer.flush();
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let cache_root = base.join("cache");
        let worker_dir = cache_root.join("worker");
        fs::create_dir_all(&worker_dir).unwrap();
        fs::write(
            worker_dir.join("kt-daemon.state"),
            format!("{port}\n{}\ntok\nfp-test\nproto=6\n", std::process::id()),
        )
        .unwrap();

        let tc = Toolchain {
            sdk_root: base.clone(),
            build_tools_version: "36.0.0".to_string(),
            build_tools_dir: base.clone(),
            platform_name: "android-36".to_string(),
            android_jar: base.join("android.jar"),
            aapt2: PathBuf::from("/bin/false"),
            d8: PathBuf::from("/bin/false"),
            d8_jar: None,
            zipalign: PathBuf::from("/bin/false"),
            apksigner: PathBuf::from("/bin/false"),
            apksigner_jar: None,
            java: PathBuf::from("/bin/false"),
            javac: PathBuf::from("/bin/false"),
            jar: PathBuf::from("/bin/false"),
            jarsigner: PathBuf::from("/bin/false"),
            keytool: PathBuf::from("/bin/false"),
            kotlinc: fake_kotlinc.clone(),
            kotlin_stdlib: base.join("kotlin-stdlib.jar"),
            kotlin_compiler_jar: Some(base.join("kotlin-compiler.jar")),
            compose_plugin: None,
            serialization_plugin: None,
            compiler_plugins: std::collections::BTreeMap::new(),
            kotlinc_fingerprint: "fp-test".to_string(),
            ndk_dir: None,
        };

        let st = crate::kt_daemon::daemon_status(&cache_root);
        assert!(st.is_some(), "fake kt daemon must answer PING");

        let src = base.join("Main.kt");
        fs::write(&src, "fun main() {}").unwrap();
        let out_classes = base.join("classes");
        // `run_kotlinc_maybe_ic` uses `cas.root()` as the daemon cache root.
        let cas = CasCache::new(cache_root.clone(), true);
        let flags = vec!["-jvm-target".to_string(), "11".to_string()];
        let mut warnings = Vec::new();
        let info = run_kotlinc_maybe_ic(
            "kotlinc :test",
            "target-id",
            &base,
            &out_classes,
            std::slice::from_ref(&src),
            &flags,
            "cp",
            "fl",
            &tc,
            &cas,
            true,
            true,
            None,
            &mut warnings,
            None,
        )
        .expect("daemon protocol failure must fall back to kotlinc CLI");
        assert!(!info.used_daemon);
        assert!(!info.used_ic);
        assert!(
            warnings.iter().any(|w| {
                w.contains("incremental Kotlin unavailable") && w.contains("daemon protocol error")
            }),
            "expected IC daemon fallback warning, got {warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("fell back to kotlinc CLI")),
            "expected kotlinc CLI fallback warning, got {warnings:?}"
        );
        let logged = fs::read_to_string(&cli_log).expect("kotlinc CLI must have been invoked");
        assert!(logged.contains("-jvm-target"), "{logged}");
        assert!(logged.contains("Main.kt"), "{logged}");

        stop.store(true, Ordering::Relaxed);
        let _ = daemon_handle.join();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cas_and_ic_hash_helper_records_absolutized_content_hash() {
        let dir =
            std::env::temp_dir().join(format!("rbuild_hash_kt_helper_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("Sample.kt");
        let content = b"fun main() = println(\"hi\")";
        fs::write(&src, content).unwrap();
        let mut hasher = Sha256::new();
        let mut ic_hashes: HashMap<String, String> = HashMap::new();
        hash_kt_file_for_cas_and_ic(&mut hasher, "kt/Sample.kt", &src, &mut ic_hashes)
            .expect("hash");
        let key = crate::config::absolutize_path(&src).display().to_string();
        assert_eq!(ic_hashes.len(), 1);
        assert_eq!(
            ic_hashes.get(&key).map(String::as_str),
            Some(sha256_bytes(content).as_str())
        );
        // The framed CAS hash is identical to the plain helper.
        let mut expected = Sha256::new();
        hash_file_into(&mut expected, "kt/Sample.kt", &src).unwrap();
        assert_eq!(hasher.finish_hex(), expected.finish_hex());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn path_components_and_cli_args_reject_traversal_and_dash_values() {
        assert!(validate_path_component("app", "module name").is_ok());
        assert!(validate_path_component("free-debug", "variant name").is_ok());
        for bad in ["", ".", "..", "../evil", "a/b", "a\\b", "/abs", "a\0b"] {
            assert!(
                validate_path_component(bad, "module name").is_err(),
                "expected rejection of {bad:?}"
            );
        }
        let work = Path::new("/tmp/out/work");
        assert!(ensure_single_child(work, &work.join("debug-apk-d8"), "work directory").is_ok());
        assert!(ensure_single_child(work, &work.join("../evil"), "work directory").is_err());
        assert!(ensure_single_child(work, &work.join("a/b"), "work directory").is_err());
        assert!(ensure_single_child(work, Path::new("/etc"), "work directory").is_err());
        assert!(validate_cli_arg(Path::new("out/app.apk"), "path").is_ok());
        assert!(validate_cli_arg(Path::new("-evil.apk"), "path").is_err());
        assert!(validate_cli_text_arg("androiddebugkey", "alias").is_ok());
        assert!(validate_cli_text_arg("-alias", "alias").is_err());
    }

    #[test]
    fn dex_class_manifest_detects_changed_removed_and_invalidated() {
        let base = std::env::temp_dir().join("rbuild_test_dex_class_diff");
        let _ = fs::remove_dir_all(&base);
        let dex_dir = base.join("dex");
        fs::create_dir_all(dex_dir.join("pkg")).unwrap();
        fs::write(dex_dir.join("pkg/A.dex"), b"a").unwrap();
        fs::write(dex_dir.join("pkg/B.dex"), b"b").unwrap();

        let mut prev_classes = std::collections::BTreeMap::new();
        prev_classes.insert("pkg/A.class".to_string(), "h1".to_string());
        prev_classes.insert("pkg/B.class".to_string(), "h2".to_string());
        prev_classes.insert("pkg/Old.class".to_string(), "h3".to_string());
        let m = DexClassManifest {
            bt_version: "36.0.0".to_string(),
            min_sdk: 26,
            build_type: "debug".to_string(),
            cp_hash: "cp1".to_string(),
            classes: prev_classes,
        };
        let parsed = DexClassManifest::parse(&m.serialize()).expect("parse manifest");

        let mut next = std::collections::BTreeMap::new();
        next.insert("pkg/A.class".to_string(), "h1".to_string()); // unchanged + A.dex exists
        next.insert("pkg/B.class".to_string(), "h2_new".to_string()); // modified
        next.insert("pkg/New.class".to_string(), "h4".to_string()); // added

        let diff =
            compute_dex_class_diff(Some(&parsed), "36.0.0", 26, "debug", "cp1", &next, &dex_dir);
        assert!(diff.incremental_possible);
        assert_eq!(diff.changed, vec!["pkg/B.class", "pkg/New.class"]);
        assert_eq!(diff.removed, vec!["pkg/Old.class"]);

        let cp_diff =
            compute_dex_class_diff(Some(&parsed), "36.0.0", 26, "debug", "cp2", &next, &dex_dir);
        assert!(!cp_diff.incremental_possible);
        assert_eq!(
            cp_diff.invalidated_reason.as_deref(),
            Some("desugar classpath changed")
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn release_build_refuses_debug_keystore_and_validates_signing() {
        let base =
            std::env::temp_dir().join(format!("rbuild_test_rel_sign_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let fake_ks = base.join("upload.jks");
        fs::write(&fake_ks, b"dummy-ks").unwrap();

        let tc = Toolchain {
            sdk_root: base.clone(),
            build_tools_dir: base.clone(),
            build_tools_version: "37.0.0".to_string(),
            platform_name: "android-37.0".to_string(),
            android_jar: base.join("android.jar"),
            aapt2: PathBuf::from("/bin/true"),
            d8: PathBuf::from("/bin/true"),
            d8_jar: None,
            zipalign: PathBuf::from("/bin/true"),
            apksigner: PathBuf::from("/bin/true"),
            apksigner_jar: None,
            java: PathBuf::from("java"),
            javac: PathBuf::from("javac"),
            jar: PathBuf::from("jar"),
            jarsigner: PathBuf::from("jarsigner"),
            keytool: PathBuf::from("keytool"),
            kotlinc: PathBuf::from("kotlinc"),
            kotlin_stdlib: base.join("kotlin-stdlib.jar"),
            kotlin_compiler_jar: None,
            compose_plugin: None,
            serialization_plugin: None,
            compiler_plugins: std::collections::BTreeMap::new(),
            kotlinc_fingerprint: "2.5.0".to_string(),
            ndk_dir: None,
        };

        let err =
            resolve_signing_for_build(BuildType::Release, None, None, &tc, &base).unwrap_err();
        assert!(
            err.contains("cannot use the debug keystore"),
            "unexpected error: {err}"
        );

        let store_var = format!("RBUILD_TEST_SIGN_STORE_{}", std::process::id());
        let key_var = format!("RBUILD_TEST_SIGN_KEY_{}", std::process::id());
        let cfg = SigningConfig {
            store_file: fake_ks.clone(),
            key_alias: "upload".to_string(),
            store_password_env: store_var.clone(),
            key_password_env: key_var.clone(),
        };

        // Release fails when env var is missing.
        let err_env = resolve_signing_for_build(BuildType::Release, None, Some(&cfg), &tc, &base)
            .unwrap_err();
        assert!(err_env.contains(&store_var));

        // Debug does not require release [signing] env vars unless --ks override is passed.
        let dbg_override_err =
            resolve_signing_for_build(BuildType::Debug, Some(&cfg), None, &tc, &base).unwrap_err();
        assert!(dbg_override_err.contains(&store_var));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn packaging_exclude_glob_matches_exact_star_and_doublestar() {
        assert!(matches_packaging_exclude(
            "lib/x86/libunused.so",
            "lib/x86/libunused.so"
        ));
        assert!(matches_packaging_exclude(
            "lib/x86/libunused.so",
            "/lib/x86/libunused.so"
        ));
        assert!(matches_packaging_exclude(
            "lib/armeabi-v7a/libfoo.so",
            "lib/armeabi-v7a/*.so"
        ));
        assert!(!matches_packaging_exclude(
            "lib/armeabi-v7a/sub/libfoo.so",
            "lib/armeabi-v7a/*.so"
        ));
        assert!(matches_packaging_exclude(
            "assets/debug/sub/info.json",
            "assets/debug/**"
        ));
        assert!(matches_packaging_exclude(
            "assets/debug/top.txt",
            "assets/debug/**"
        ));
        assert!(!matches_packaging_exclude(
            "assets/release/top.txt",
            "assets/debug/**"
        ));
        assert!(matches_packaging_exclude(
            "assets/a/b/debug.txt",
            "**/debug.txt"
        ));
        assert!(matches_packaging_exclude("debug.txt", "**/debug.txt"));
        assert!(!matches_packaging_exclude(
            "lib/arm64-v8a/libapp.so",
            "lib/x86/*.so"
        ));

        let mut map = BTreeMap::new();
        map.insert("lib/x86/libbad.so".to_string(), PathBuf::from("a"));
        map.insert("lib/arm64-v8a/libgood.so".to_string(), PathBuf::from("b"));
        map.insert("assets/debug/mock.json".to_string(), PathBuf::from("c"));
        map.insert("assets/data.json".to_string(), PathBuf::from("d"));
        filter_packaging_excludes(&mut map, &["lib/x86/*.so", "assets/debug/**"]);
        let keys: Vec<&str> = map.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["assets/data.json", "lib/arm64-v8a/libgood.so"]);
    }

    #[test]
    fn resolve_custom_proguard_files_errors_when_missing_and_resolves_existing() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("rbuild-pg-test-{nanos}"));
        fs::create_dir_all(base.join("rules")).unwrap();
        let keep = base.join("rules/keep.pro");
        fs::write(&keep, "-keep class demo.** { *; }\n").unwrap();

        let make_mod = |files: Vec<String>| ModuleConfig {
            name: "app".to_string(),
            kind: ModuleKind::App,
            target: crate::config::AppTarget::Phone,
            package: "com.example.pg".to_string(),
            namespace: "com.example.pg".to_string(),
            min_sdk: 26,
            target_sdk: 36,
            compile_sdk: None,
            build_tools: None,
            jvm_target: None,
            version_code: 1,
            version_name: "1.0".to_string(),
            compose: false,
            serialization: false,
            parcelize: false,
            view_binding: false,
            compiler_plugins: vec![],
            plugin_args: vec![],
            google_services: false,
            google_services_json: None,
            pre_build: vec![],
            post_build: vec![],
            bytecode_transforms: vec![],
            deps: vec![],
            external_deps: vec![],
            debug_external_deps: vec![],
            release_external_deps: vec![],
            exclude: vec![],
            proguard_files: files,
            packaging_excludes: vec![],
            ksp_deps: vec![],
            ksp_args: vec![],
            repos: vec![],
            manifest: base.join("src/main/AndroidManifest.xml"),
            res_dir: base.join("src/main/res"),
            kotlin_dir: base.join("src/main/kotlin"),
            java_dir: base.join("src/main/java"),
            assets_dir: base.join("src/main/assets"),
            jni_libs_dir: base.join("src/main/jniLibs"),
            c_dir: base.join("src/main/cpp"),
            rust_dir: base.join("src/main/rust"),
            native_lib: "native-lib".to_string(),
            abis: vec!["arm64-v8a".to_string()],
            page_align_16k: true,
            c_stl: crate::config::CppStl::Static,
        };

        let ok =
            resolve_custom_proguard_files(&make_mod(vec!["rules/keep.pro".into()]), Some(&base))
                .expect("existing proguard file resolves");
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].1, keep);

        let err = resolve_custom_proguard_files(&make_mod(vec!["missing.pro".into()]), Some(&base))
            .unwrap_err();
        assert!(err.contains("missing.pro"), "unexpected error: {err}");

        let _ = fs::remove_dir_all(&base);
    }

    fn apk_ttf_entries(apk: &Path) -> Vec<(String, String)> {
        let out = Command::new("unzip")
            .arg("-Z1")
            .arg(apk)
            .output()
            .expect("unzip -Z1");
        assert!(
            out.status.success(),
            "unzip -Z1 failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let mut names: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| l.ends_with(".ttf"))
            .map(str::to_string)
            .collect();
        names.sort();
        names
            .into_iter()
            .map(|name| {
                let data = Command::new("unzip")
                    .arg("-p")
                    .arg(apk)
                    .arg(&name)
                    .output()
                    .expect("unzip -p");
                assert!(
                    data.status.success(),
                    "unzip -p {name} failed: {}",
                    String::from_utf8_lossy(&data.stderr)
                );
                (name, sha256_bytes(&data.stdout))
            })
            .collect()
    }

    #[test]
    fn font_resources_survive_r8_resource_shrinking() {
        let Ok(tc) = crate::config::discover_toolchain(&crate::config::CliOverrides::default())
        else {
            if std::env::var_os("RBUILD_REQUIRE_IC_TESTS").is_some() {
                panic!(
                    "toolchain not found while RBUILD_REQUIRE_IC_TESTS is set (font shrink test)"
                );
            }
            return;
        };
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let base =
            std::env::temp_dir().join(format!("rbuild_font_shrink_{}_{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let proj = base.join("project");
        fs::create_dir_all(proj.join("src/main/res/font")).unwrap();
        fs::create_dir_all(proj.join("src/main/res/values")).unwrap();
        fs::create_dir_all(proj.join("src/main/kotlin/com/example/fonttest")).unwrap();

        let font_a = b"FONT_A_UNIQUE_BYTES_0123456789".to_vec();
        let font_b = b"FONT_B_UNIQUE_BYTES_abcdefghij".to_vec();
        let font_unused = b"FONT_UNUSED_UNIQUE_BYTES_XYZ".to_vec();
        let hash_a = sha256_bytes(&font_a);
        let hash_b = sha256_bytes(&font_b);
        let hash_unused = sha256_bytes(&font_unused);
        fs::write(proj.join("src/main/res/font/font_a.ttf"), &font_a).unwrap();
        fs::write(proj.join("src/main/res/font/font_b.ttf"), &font_b).unwrap();
        fs::write(proj.join("src/main/res/font/font_unused.ttf"), &font_unused).unwrap();
        fs::write(
            proj.join("src/main/res/values/strings.xml"),
            r#"<?xml version="1.0" encoding="utf-8"?>
<resources><string name="app_name">Font Test</string></resources>
"#,
        )
        .unwrap();
        fs::write(
            proj.join("src/main/AndroidManifest.xml"),
            r#"<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.fonttest">
    <application android:label="@string/app_name">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
"#,
        )
        .unwrap();
        fs::write(
            proj.join("src/main/kotlin/com/example/fonttest/MainActivity.kt"),
            r#"package com.example.fonttest

import android.app.Activity
import android.os.Bundle

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val a = R.font.font_a
        val b = R.font.font_b
        title = "$a $b"
    }
}
"#,
        )
        .unwrap();
        let toml = r#"[workspace]
name = "fonttest"

[modules.app]
type = "app"
target = "phone"
path = "."
package = "com.example.fonttest"
min_sdk = 26
target_sdk = 36
version_code = 1
version_name = "1.0"
compose = false
manifest = "src/main/AndroidManifest.xml"
res_dir = "src/main/res"
kotlin_dir = "src/main/kotlin"
java_dir = "src/main/java"

[build_types.minified]
base = "debug"
shrink = true
"#;
        let ws = crate::config::parse_workspace_toml(toml, &proj, Path::new("rbuild.toml"))
            .expect("parse font fixture");

        let ks = base.join("font-test.jks");
        let ks_out = Command::new(&tc.keytool)
            .args(["-genkeypair", "-noprompt", "-keystore"])
            .arg(&ks)
            .args([
                "-storepass",
                "android",
                "-keypass",
                "android",
                "-alias",
                "androiddebugkey",
                "-keyalg",
                "RSA",
                "-keysize",
                "2048",
                "-validity",
                "10000",
                "-dname",
                "CN=rbuild font test",
            ])
            .output()
            .expect("keytool");
        assert!(
            ks_out.status.success(),
            "keytool failed: {}",
            String::from_utf8_lossy(&ks_out.stderr)
        );

        let store_env = format!("RBUILD_FONT_TEST_STORE_{}", std::process::id());
        let key_env = format!("RBUILD_FONT_TEST_KEY_{}", std::process::id());
        std::env::set_var(&store_env, "android");
        std::env::set_var(&key_env, "android");
        let signing = SigningConfig {
            store_file: ks,
            key_alias: "androiddebugkey".to_string(),
            store_password_env: store_env.clone(),
            key_password_env: key_env.clone(),
        };

        let cas_root = base.join("cas");
        let cas = CasCache::new(cas_root.clone(), true);
        let out_dir = base.join("out");

        let debug_opts = BuildOptions {
            build_type: BuildType::Debug,
            build_type_name: Some("debug"),
            flavor: None,
            bundle: false,
            shrink: false,
            use_daemon: true,
            offline: false,
            signing_override: Some(&signing),
            compose_reports_dir: None,
            allow_hooks: false,
            require_checksums: false,
        };
        let debug_res = build_workspace_target(&ws, &proj, "app", debug_opts, &tc, &cas, &out_dir)
            .expect("debug fixture build");
        let debug_fonts = apk_ttf_entries(&debug_res.artifact_path);
        assert_eq!(
            debug_fonts.len(),
            3,
            "debug APK must keep all fonts, got {debug_fonts:?}"
        );
        for expected in [&hash_a, &hash_b, &hash_unused] {
            assert!(
                debug_fonts.iter().any(|(_, h)| h == expected),
                "debug APK missing font hash {expected}"
            );
        }

        let min_opts = BuildOptions {
            build_type: BuildType::Debug,
            build_type_name: Some("minified"),
            flavor: None,
            bundle: false,
            shrink: true,
            use_daemon: true,
            offline: false,
            signing_override: Some(&signing),
            compose_reports_dir: None,
            allow_hooks: false,
            require_checksums: false,
        };
        let min_res = build_workspace_target(&ws, &proj, "app", min_opts, &tc, &cas, &out_dir)
            .expect("minified fixture build");
        let min_fonts = apk_ttf_entries(&min_res.artifact_path);
        assert!(
            min_fonts.iter().any(|(_, h)| h == &hash_a),
            "referenced font_a was removed by resource shrinking: {min_fonts:?}"
        );
        assert!(
            min_fonts.iter().any(|(_, h)| h == &hash_b),
            "referenced font_b was removed by resource shrinking: {min_fonts:?}"
        );
        assert!(
            !min_fonts.iter().any(|(_, h)| h == &hash_unused),
            "unreferenced font_unused must be removed by resource shrinking: {min_fonts:?}"
        );
        let path_a = min_fonts
            .iter()
            .find(|(_, h)| h == &hash_a)
            .map(|(n, _)| n.as_str())
            .unwrap();
        assert_ne!(
            path_a, "res/font/font_a.ttf",
            "expected optimized APK to shorten font resource path"
        );

        let saved_pt = base.join("first-minified.apk");
        fs::copy(&min_res.artifact_path, &saved_pt).unwrap();
        let min_res_cached =
            build_workspace_target(&ws, &proj, "app", min_opts, &tc, &cas, &out_dir)
                .expect("cached minified fixture build");
        assert!(
            min_res_cached
                .stages
                .iter()
                .any(|s| s.label.starts_with("r8 shrink") && s.cache_hit),
            "expected cached R8 stage on unchanged minified build"
        );
        let cached_fonts = apk_ttf_entries(&min_res_cached.artifact_path);
        assert_eq!(
            min_fonts, cached_fonts,
            "cached minified build changed font resources"
        );

        let nocache_cas = CasCache::new(base.join("cas-nocache"), false);
        let nocache_out = base.join("out-nocache");
        let min_res_nocache =
            build_workspace_target(&ws, &proj, "app", min_opts, &tc, &nocache_cas, &nocache_out)
                .expect("non-cached minified fixture build");
        let nocache_fonts = apk_ttf_entries(&min_res_nocache.artifact_path);
        assert_eq!(
            min_fonts, nocache_fonts,
            "cached and non-cached minified builds differ"
        );

        let _ = crate::kt_daemon::stop_daemon(&cas_root);
        let _ = crate::d8_batch::stop_d8_daemon(&cas_root);
        let _ = crate::kt_daemon::stop_daemon(&base.join("cas-nocache"));
        let _ = crate::d8_batch::stop_d8_daemon(&base.join("cas-nocache"));
        std::env::remove_var(&store_env);
        std::env::remove_var(&key_env);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn parallel_stages_flag_parsing() {
        assert_eq!(crate::versions::parse_bool_flag("1"), Some(true));
        assert_eq!(crate::versions::parse_bool_flag("true"), Some(true));
        assert_eq!(crate::versions::parse_bool_flag("YES"), Some(true));
        assert_eq!(crate::versions::parse_bool_flag("0"), Some(false));
        assert_eq!(crate::versions::parse_bool_flag("false"), Some(false));
        assert_eq!(crate::versions::parse_bool_flag("no"), Some(false));
        assert_eq!(crate::versions::parse_bool_flag("maybe"), None);
        assert_eq!(crate::versions::parse_bool_flag(""), None);
    }

    #[test]
    fn config_hooks_and_custom_transforms_require_allow_hooks() {
        let toml = r#"[workspace]
name = "demo"
[hooks]
pre_build = ["echo ws"]
post_build = ["echo ws-post"]
[modules.app]
type = "app"
package = "com.example.demo"
pre_build = ["echo app"]
post_build = ["echo app-post"]
bytecode_transforms = ["hilt", "sh custom.sh"]
"#;
        let ws = crate::config::parse_workspace_toml(
            toml,
            Path::new("/tmp/proj"),
            Path::new("rbuild.toml"),
        )
        .expect("parse");
        let (gated, warnings) = gate_config_exec_surfaces(&ws, false);
        assert!(gated.pre_build.is_empty());
        assert!(gated.post_build.is_empty());
        assert!(gated.modules[0].pre_build.is_empty());
        assert!(gated.modules[0].post_build.is_empty());
        assert_eq!(
            gated.modules[0].bytecode_transforms,
            vec!["hilt".to_string()]
        );
        assert_eq!(warnings.len(), 5);
        assert!(warnings
            .iter()
            .any(|w| w.contains("workspace pre_build hook skipped")));
        assert!(warnings
            .iter()
            .any(|w| w.contains("module 'app' bytecode transform skipped")));
        let (allowed, allowed_warnings) = gate_config_exec_surfaces(&ws, true);
        assert!(allowed_warnings.is_empty());
        assert_eq!(allowed.pre_build, vec!["echo ws".to_string()]);
        assert_eq!(allowed.modules[0].bytecode_transforms.len(), 2);
    }
}
