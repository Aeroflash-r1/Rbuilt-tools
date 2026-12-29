use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::config::{absolutize_path, ModuleConfig, Toolchain};
use crate::resolver::resolve_dependencies_offline_for_host;
use crate::versions::{ecosystem_versions, jvm_heap_arg};

#[allow(dead_code)]
pub const DEFAULT_KSP2_VERSION: &str = crate::versions::DEFAULT_KSP2_VERSION;
#[allow(dead_code)]
pub const DEFAULT_KSP2_RUNTIME_COORD: &str = crate::versions::DEFAULT_KSP2_RUNTIME_COORD;

/// Hilt KSP processor option: `AndroidEntryPointMetadata` requires the
/// `value` of `@AndroidEntryPoint` / `@HiltAndroidApp` when this is not set.
/// The Hilt Gradle plugin normally injects that value via an ASM transform;
/// rbuild instead rewrites the superclass in its post-compile bytecode stage,
/// so Hilt's KSP pass must skip the annotation-value validation.
pub const HILT_DISABLE_SUPERCLASS_VALIDATION_KEY: &str =
    "dagger.hilt.android.internal.disableAndroidSuperclassValidation";
pub const HILT_DISABLE_SUPERCLASS_VALIDATION_OPT: &str =
    "dagger.hilt.android.internal.disableAndroidSuperclassValidation=true";

/// True when the module's `ksp_deps` includes the Hilt compiler, so the
/// Hilt superclass-validation bypass option should be injected.
pub fn module_uses_hilt_ksp(module: &ModuleConfig) -> bool {
    module.ksp_deps.iter().any(|d| {
        let lower = d.trim().to_ascii_lowercase();
        lower.starts_with("com.google.dagger:hilt-compiler:")
            || lower == "com.google.dagger:hilt-compiler"
            || lower.starts_with("com.google.dagger:hilt-android-compiler:")
            || lower == "com.google.dagger:hilt-android-compiler"
    })
}

/// Builds the `-processor-options` list for KSP2: user `ksp_args` first, plus
/// Hilt's superclass-validation bypass when `hilt-compiler` is in use and the
/// user did not set that option explicitly.
fn ksp_processor_options(module: &ModuleConfig) -> Vec<String> {
    let mut opts: Vec<String> = module
        .ksp_args
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    if module_uses_hilt_ksp(module)
        && !module
            .ksp_args
            .iter()
            .any(|(k, _)| k == HILT_DISABLE_SUPERCLASS_VALIDATION_KEY)
    {
        opts.push(HILT_DISABLE_SUPERCLASS_VALIDATION_OPT.to_string());
    }
    opts
}

pub struct KspOutputs {
    pub kotlin_dir: PathBuf,
    pub java_dir: PathBuf,
    pub resources_dir: PathBuf,
    pub classes_dir: PathBuf,
}

pub struct KspRequest<'a> {
    pub module: &'a ModuleConfig,
    pub project_dir: &'a Path,
    pub gen_source_roots: &'a [PathBuf],
    pub java_source_roots: &'a [PathBuf],
    pub classpath: &'a [PathBuf],
    pub out_base_dir: &'a Path,
    pub cache_root: &'a Path,
    pub toolchain: &'a Toolchain,
    pub offline: bool,
}

/// Runs official standalone KSP2 (`com.google.devtools.ksp.cmdline.KSPJvmMain`)
/// for a module declaring `ksp_deps`, resolving both the KSP2 Analysis API engine
/// and the user's symbol processor artifacts via `rbuild`'s own resolver.
pub fn run_ksp2(req: KspRequest<'_>) -> Result<KspOutputs, String> {
    let eco = ecosystem_versions();
    let runtime_lock = req.cache_root.join("ksp2-runtime.lock");
    let runtime_arts = resolve_dependencies_offline_for_host(
        &[eco.ksp2_runtime_coord()],
        &req.module.repos,
        req.cache_root,
        &runtime_lock,
        &req.toolchain.kotlinc_fingerprint,
        req.offline,
    )?;
    let proc_lock = req
        .project_dir
        .join(format!("rbuild-ksp-{}.lock", req.module.name));
    let proc_arts = resolve_dependencies_offline_for_host(
        &req.module.ksp_deps,
        &req.module.repos,
        req.cache_root,
        &proc_lock,
        &req.toolchain.kotlinc_fingerprint,
        req.offline,
    )?;

    let mut runtime_cp: Vec<String> = runtime_arts
        .iter()
        .filter(|a| a.ext == "jar")
        .map(|a| absolutize_path(&a.local_path).display().to_string())
        .collect();
    if runtime_cp.is_empty() {
        return Err("KSP2 runtime resolved no JARs".to_string());
    }
    runtime_cp.push(
        absolutize_path(&req.toolchain.kotlin_stdlib)
            .display()
            .to_string(),
    );
    if let Some(lib_dir) = req.toolchain.kotlin_stdlib.parent() {
        let ann = lib_dir.join("annotations-13.0.jar");
        if ann.is_file() {
            runtime_cp.push(absolutize_path(&ann).display().to_string());
        }
    }
    let proc_cp: Vec<String> = proc_arts
        .iter()
        .filter(|a| a.ext == "jar")
        .map(|a| absolutize_path(&a.local_path).display().to_string())
        .collect();
    if proc_cp.is_empty() {
        return Err(format!(
            "module '{}' ksp_deps resolved no processor JARs",
            req.module.name
        ));
    }

    // KSP resolves generated-file paths relative to the project base dir, so every
    // path handed to it must share the same (absolute) root even when the user
    // invoked rbuild with a relative project path like `rbuild build samples/app`.
    let out_base_dir = absolutize_path(req.out_base_dir);
    let project_base_dir = absolutize_path(req.project_dir);
    let kotlin_dir = out_base_dir.join("kotlin");
    let java_dir = out_base_dir.join("java");
    let resources_dir = out_base_dir.join("resources");
    let classes_dir = out_base_dir.join("classes");
    let caches_dir = out_base_dir.join("caches");
    for d in [
        &kotlin_dir,
        &java_dir,
        &resources_dir,
        &classes_dir,
        &caches_dir,
    ] {
        fs::create_dir_all(d).map_err(|e| format!("failed to create {}: {e}", d.display()))?;
    }

    let mut source_roots: Vec<String> = Vec::new();
    if req.module.kotlin_dir.is_dir() {
        source_roots.push(
            absolutize_path(&req.module.kotlin_dir)
                .display()
                .to_string(),
        );
    }
    if req.module.java_dir != req.module.kotlin_dir && req.module.java_dir.is_dir() {
        source_roots.push(absolutize_path(&req.module.java_dir).display().to_string());
    }
    for r in req.gen_source_roots {
        if r.is_dir() {
            source_roots.push(absolutize_path(r).display().to_string());
        }
    }

    let java_roots: Vec<String> = req
        .java_source_roots
        .iter()
        .filter(|d| d.is_dir())
        .map(|d| absolutize_path(d).display().to_string())
        .collect();

    let libs: Vec<String> = req
        .classpath
        .iter()
        .map(|p| absolutize_path(p).display().to_string())
        .collect();

    let mut cmd = Command::new(&req.toolchain.java);
    cmd.arg(jvm_heap_arg())
        .arg("-cp")
        .arg(runtime_cp.join(":"))
        .arg("com.google.devtools.ksp.cmdline.KSPJvmMain")
        .arg(format!("-module-name={}", req.module.name))
        .arg(format!("-jvm-target={}", req.module.effective_jvm_target()))
        .arg(format!("-language-version={}", eco.ksp_language_version))
        .arg(format!("-api-version={}", eco.ksp_api_version))
        .arg(format!("-source-roots={}", source_roots.join(":")))
        .arg(format!("-libraries={}", libs.join(":")))
        .arg(format!("-project-base-dir={}", project_base_dir.display()))
        .arg(format!("-output-base-dir={}", out_base_dir.display()))
        .arg(format!("-caches-dir={}", caches_dir.display()))
        .arg(format!("-class-output-dir={}", classes_dir.display()))
        .arg(format!("-kotlin-output-dir={}", kotlin_dir.display()))
        .arg(format!("-java-output-dir={}", java_dir.display()))
        .arg(format!("-resource-output-dir={}", resources_dir.display()))
        .arg("-incremental=false");

    if !java_roots.is_empty() {
        cmd.arg(format!("-java-source-roots={}", java_roots.join(":")));
    }
    if let Some(jdk_home) = req
        .toolchain
        .javac
        .parent()
        .and_then(|p| p.parent())
        .filter(|p| p.is_dir())
    {
        cmd.arg(format!("-jdk-home={}", absolutize_path(jdk_home).display()));
    }
    let opts = ksp_processor_options(req.module);
    if !opts.is_empty() {
        cmd.arg(format!("-processor-options={}", opts.join(":")));
    }
    // Positional argument: colon-separated processor classpath.
    cmd.arg(proc_cp.join(":"));

    let out = cmd
        .output()
        .map_err(|e| format!("failed to spawn KSP2 ({}): {e}", eco.ksp2_version))?;
    if !out.status.success() {
        return Err(format!(
            "[ksp2 :{}] exited with {}\nstdout:\n{}\nstderr:\n{}",
            req.module.name,
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
    }

    Ok(KspOutputs {
        kotlin_dir,
        java_dir,
        resources_dir,
        classes_dir,
    })
}

/// Computes a deterministic hash input representing KSP2 version + processor coordinates + options.
pub fn ksp_cache_tag(module: &ModuleConfig) -> String {
    let eco = ecosystem_versions();
    let mut s = format!(
        "ksp2={}|lang={}|api={}|jvm={}\0",
        eco.ksp2_version,
        eco.ksp_language_version,
        eco.ksp_api_version,
        module.effective_jvm_target()
    );
    for d in &module.ksp_deps {
        s.push_str(d);
        s.push('\n');
    }
    for (k, v) in &module.ksp_args {
        s.push_str(&format!("{k}={v}\n"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AppTarget, ModuleKind};

    #[test]
    fn cache_tag_includes_version_deps_and_args() {
        let m = ModuleConfig {
            name: "app".to_string(),
            kind: ModuleKind::App,
            target: AppTarget::Phone,
            package: "dev.rbuild.app".to_string(),
            namespace: "dev.rbuild.app".to_string(),
            min_sdk: 24,
            target_sdk: 37,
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
            proguard_files: vec![],
            packaging_excludes: vec![],
            ksp_deps: vec!["androidx.room:room-compiler:2.7.0".to_string()],
            ksp_args: vec![("room.schemaLocation".to_string(), "schemas".to_string())],
            repos: vec![],
            manifest: PathBuf::from("AndroidManifest.xml"),
            res_dir: PathBuf::from("res"),
            kotlin_dir: PathBuf::from("kotlin"),
            java_dir: PathBuf::from("java"),
            assets_dir: PathBuf::from("assets"),
            jni_libs_dir: PathBuf::from("jniLibs"),
            c_dir: PathBuf::from("cpp"),
            rust_dir: PathBuf::from("rust"),
            native_lib: "native-lib".to_string(),
            abis: vec!["arm64-v8a".to_string()],
            page_align_16k: true,
            c_stl: crate::config::CppStl::Static,
        };
        let tag = ksp_cache_tag(&m);
        assert!(tag.contains("ksp2=2.3.16"));
        assert!(tag.contains("room-compiler:2.7.0"));
        assert!(tag.contains("room.schemaLocation=schemas"));
        // Non-Hilt modules get no Hilt option injected.
        assert_eq!(
            ksp_processor_options(&m),
            vec!["room.schemaLocation=schemas".to_string()]
        );

        // Hilt modules automatically get the superclass-validation bypass option.
        let mut hm = m.clone();
        hm.ksp_deps = vec!["com.google.dagger:hilt-compiler:2.61".to_string()];
        hm.ksp_args = vec![];
        assert!(module_uses_hilt_ksp(&hm));
        assert_eq!(
            ksp_processor_options(&hm),
            vec![HILT_DISABLE_SUPERCLASS_VALIDATION_OPT.to_string()]
        );
        // Explicit user option wins (no duplicate injected).
        hm.ksp_args = vec![(
            HILT_DISABLE_SUPERCLASS_VALIDATION_KEY.to_string(),
            "false".to_string(),
        )];
        assert_eq!(
            ksp_processor_options(&hm),
            vec![format!("{HILT_DISABLE_SUPERCLASS_VALIDATION_KEY}=false")]
        );
        // Old artifact name is also recognized; non-Hilt koordinates are not.
        hm.ksp_deps = vec!["com.google.dagger:hilt-android-compiler:2.51".to_string()];
        hm.ksp_args = vec![];
        assert_eq!(
            ksp_processor_options(&hm),
            vec![HILT_DISABLE_SUPERCLASS_VALIDATION_OPT.to_string()]
        );
    }
}
