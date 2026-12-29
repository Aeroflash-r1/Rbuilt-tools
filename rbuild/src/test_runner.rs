use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::aar::extract_aar;
use crate::cas::CasCache;
use crate::codegen::generate_build_config;
use crate::config::{BuildType, ModuleConfig, Toolchain, WorkspaceConfig};
use crate::pipeline::run_kotlinc_shared;
use crate::resolver::{resolve_dependencies_offline, resolve_dependencies_offline_for_host};
use crate::workspace::resolve_build_order;

const JUNIT_COORDS: &[&str] = &["junit:junit:4.13.2"];

pub struct TestReport {
    pub module: String,
    pub test_classes: usize,
    pub duration: Duration,
    pub output: String,
}

fn find_test_dir(module: &ModuleConfig) -> Option<PathBuf> {
    // Derive src/test/kotlin (or src/test/java) from module.kotlin_dir (.../src/main/kotlin).
    let main_dir = module.kotlin_dir.parent()?;
    let src_dir = main_dir.parent()?;
    for cand in ["test/kotlin", "test/java"] {
        let p = src_dir.join(cand);
        if p.is_dir() {
            return Some(p);
        }
    }
    None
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
    for e in entries {
        let p = e.path();
        if p.is_dir() {
            collect_files(&p, ext, out)?;
        } else if p.extension().and_then(|s| s.to_str()) == Some(ext) {
            out.push(p);
        }
    }
    Ok(())
}

/// Runs local JVM unit tests (`src/test/kotlin` or `src/test/java`) using JUnit 4
/// resolved directly through `rbuild`'s own Maven resolver — zero Gradle required.
pub fn run_unit_tests(
    ws: &WorkspaceConfig,
    project_dir: &Path,
    only_module: Option<&str>,
    toolchain: &Toolchain,
    cas: &CasCache,
    use_daemon: bool,
    offline: bool,
) -> Result<Vec<TestReport>, String> {
    let candidates: Vec<&ModuleConfig> = match only_module {
        Some(name) => vec![ws
            .modules
            .iter()
            .find(|m| m.name == name)
            .ok_or_else(|| format!("module '{name}' not found"))?],
        None => ws.modules.iter().collect(),
    };

    let mut targets: Vec<(&ModuleConfig, PathBuf)> = Vec::new();
    for m in candidates {
        if let Some(td) = find_test_dir(m) {
            let mut kt = Vec::new();
            collect_files(&td, "kt", &mut kt)?;
            let mut jv = Vec::new();
            collect_files(&td, "java", &mut jv)?;
            if !kt.is_empty() || !jv.is_empty() {
                targets.push((m, td));
            }
        }
    }
    if targets.is_empty() {
        return Err("No unit test sources found in src/test/kotlin or src/test/java".to_string());
    }

    // Resolve JUnit once into CAS cache.
    let junit_lock = cas.root().join("junit.lock");
    let junit_arts = resolve_dependencies_offline_for_host(
        &JUNIT_COORDS
            .iter()
            .map(|s| (*s).to_string())
            .collect::<Vec<_>>(),
        &[],
        cas.root(),
        &junit_lock,
        &toolchain.kotlinc_fingerprint,
        offline,
    )?;
    let junit_jars: Vec<String> = junit_arts
        .iter()
        .filter(|a| a.ext == "jar")
        .map(|a| a.local_path.display().to_string())
        .collect();

    let by_name: HashMap<&str, &ModuleConfig> =
        ws.modules.iter().map(|m| (m.name.as_str(), m)).collect();
    let mut reports = Vec::new();

    for (module, test_dir) in targets {
        let start = Instant::now();
        let order = resolve_build_order(ws, &module.name)?;
        let work_dir = project_dir.join("out").join("test").join(&module.name);
        if work_dir.exists() {
            let _ = fs::remove_dir_all(&work_dir);
        }
        fs::create_dir_all(&work_dir)
            .map_err(|e| format!("failed to create {}: {e}", work_dir.display()))?;

        // Collect external deps for this module and its local deps.
        let mut ext_roots = Vec::new();
        let mut repos = Vec::new();
        for name in &order {
            let m = *by_name.get(name.as_str()).expect("in order");
            for d in m.external_deps.iter().chain(&m.debug_external_deps) {
                if !ext_roots.contains(d) {
                    ext_roots.push(d.clone());
                }
            }
            for r in &m.repos {
                if !repos.contains(r) {
                    repos.push(r.clone());
                }
            }
        }
        let mut dep_jars: Vec<String> = Vec::new();
        if !ext_roots.is_empty() {
            let lockfile = project_dir.join("rbuild.lock");
            let resolved = resolve_dependencies_offline(
                &ext_roots,
                &repos,
                cas.root(),
                &lockfile,
                &toolchain.kotlinc_fingerprint,
                offline,
            )?;
            let aar_root = cas.root().join("aar-unpacked");
            for art in &resolved {
                if art.ext == "jar" {
                    dep_jars.push(art.local_path.display().to_string());
                } else if art.ext == "aar" {
                    let unpack_dir = aar_root.join(&art.sha256[..16]);
                    let ex = extract_aar(&art.local_path, &unpack_dir, &toolchain.jar)?;
                    for j in ex.classes_jars {
                        dep_jars.push(j.display().to_string());
                    }
                }
            }
        }

        let mut warnings = Vec::new();
        let mut class_dirs: Vec<PathBuf> = Vec::new();
        // Compile main sources in topological order (deps first, then target module).
        for mod_name in &order {
            let m = *by_name.get(mod_name.as_str()).expect("in order");
            let gen_dir = work_dir.join("gen").join(mod_name);
            let cls_dir = work_dir.join("classes").join(mod_name);
            fs::create_dir_all(&gen_dir).map_err(|e| e.to_string())?;
            fs::create_dir_all(&cls_dir).map_err(|e| e.to_string())?;
            let bc = generate_build_config(m, BuildType::Debug, &gen_dir)?;

            let mut srcs = vec![bc];
            collect_files(&m.kotlin_dir, "kt", &mut srcs)?;

            let resolved_plugs = crate::plugins::resolve_module_compiler_plugins(
                m,
                project_dir,
                toolchain,
                cas,
                &[],
                offline,
            )?;
            let mut cp = vec![
                toolchain.android_jar.display().to_string(),
                toolchain.kotlin_stdlib.display().to_string(),
            ];
            cp.extend(dep_jars.iter().cloned());
            for rj in &resolved_plugs.runtime_jars {
                cp.push(rj.display().to_string());
            }
            for cd in &class_dirs {
                cp.push(cd.display().to_string());
            }

            let mut args = vec![
                "-jvm-target".to_string(),
                "11".to_string(),
                "-no-stdlib".to_string(),
                "-classpath".to_string(),
                cp.join(":"),
                "-d".to_string(),
                cls_dir.display().to_string(),
            ];
            if m.compose {
                if let Some(ref plugin) = toolchain.compose_plugin {
                    args.push(format!("-Xplugin={}", plugin.display()));
                    args.push("-P".to_string());
                    args.push(
                        "plugin:androidx.compose.compiler.plugins.kotlin:sourceInformation=true"
                            .to_string(),
                    );
                }
            }
            if m.serialization {
                if let Some(ref plugin) = toolchain.serialization_plugin {
                    args.push(format!("-Xplugin={}", plugin.display()));
                }
            }
            crate::plugins::append_resolved_plugin_args(&mut args, &resolved_plugs);
            for s in &srcs {
                args.push(s.display().to_string());
            }
            run_kotlinc_shared(
                &format!("kotlinc main :{mod_name}"),
                &args,
                toolchain,
                cas,
                use_daemon,
                &mut warnings,
            )?;
            class_dirs.push(cls_dir);
        }

        // Compile test sources.
        let test_classes_dir = work_dir.join("test-classes");
        fs::create_dir_all(&test_classes_dir).map_err(|e| e.to_string())?;
        let mut test_kt = Vec::new();
        collect_files(&test_dir, "kt", &mut test_kt)?;
        let mut cp = vec![
            toolchain.android_jar.display().to_string(),
            toolchain.kotlin_stdlib.display().to_string(),
        ];
        cp.extend(dep_jars.iter().cloned());
        cp.extend(junit_jars.iter().cloned());
        for cd in &class_dirs {
            cp.push(cd.display().to_string());
        }

        let mut targs = vec![
            "-jvm-target".to_string(),
            "11".to_string(),
            "-no-stdlib".to_string(),
            "-classpath".to_string(),
            cp.join(":"),
            "-d".to_string(),
            test_classes_dir.display().to_string(),
        ];
        for s in &test_kt {
            targs.push(s.display().to_string());
        }
        run_kotlinc_shared(
            &format!("kotlinc test :{}", module.name),
            &targs,
            toolchain,
            cas,
            use_daemon,
            &mut warnings,
        )?;

        // Discover *Test.class (excluding inner classes with '$').
        let mut test_cls_files = Vec::new();
        collect_files(&test_classes_dir, "class", &mut test_cls_files)?;
        let mut fqcn_list = Vec::new();
        for cf in test_cls_files {
            let rel = cf.strip_prefix(&test_classes_dir).unwrap_or(&cf);
            let rel_str = rel.to_string_lossy();
            let stem = rel_str.trim_end_matches(".class");
            if !stem.contains('$') && stem.ends_with("Test") {
                fqcn_list.push(stem.replace(['/', '\\'], "."));
            }
        }
        if fqcn_list.is_empty() {
            return Err(format!(
                "No *Test classes compiled for module '{}'",
                module.name
            ));
        }

        // Execute JUnit 4!
        let mut run_cp = vec![
            test_classes_dir.display().to_string(),
            toolchain.kotlin_stdlib.display().to_string(),
        ];
        run_cp.extend(junit_jars.iter().cloned());
        run_cp.extend(dep_jars.iter().cloned());
        for cd in &class_dirs {
            run_cp.push(cd.display().to_string());
        }
        run_cp.push(toolchain.android_jar.display().to_string());

        let mut cmd = Command::new(&toolchain.java);
        cmd.arg("-cp")
            .arg(run_cp.join(":"))
            .arg("org.junit.runner.JUnitCore");
        for fqcn in &fqcn_list {
            cmd.arg(fqcn);
        }
        let out = cmd
            .output()
            .map_err(|e| format!("failed to spawn JUnitCore: {e}"))?;
        let combined = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        if !out.status.success() {
            return Err(format!("unit tests FAILED in :{}\n{combined}", module.name));
        }

        reports.push(TestReport {
            module: module.name.clone(),
            test_classes: fqcn_list.len(),
            duration: start.elapsed(),
            output: combined.trim().to_string(),
        });
    }

    Ok(reports)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module_at(project: &Path) -> ModuleConfig {
        let toml = "name = \"demo\"\npackage = \"com.example.demo\"\n";
        let mut ws =
            crate::config::parse_workspace_toml(toml, project, &project.join("rbuild.toml"))
                .expect("parse demo module");
        ws.modules.remove(0)
    }

    fn tmp_project(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rbuild_test_runner_{}_{}_{tag}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("src/main/kotlin")).unwrap();
        dir
    }

    #[test]
    fn find_test_dir_prefers_kotlin_then_java_then_none() {
        let project = tmp_project("find");
        let module = module_at(&project);

        assert_eq!(find_test_dir(&module), None);

        let java_test = project.join("src/test/java");
        fs::create_dir_all(&java_test).unwrap();
        assert_eq!(find_test_dir(&module), Some(java_test));

        let kotlin_test = project.join("src/test/kotlin");
        fs::create_dir_all(&kotlin_test).unwrap();
        assert_eq!(find_test_dir(&module), Some(kotlin_test));

        let _ = fs::remove_dir_all(&project);
    }

    #[test]
    fn find_test_dir_derives_from_custom_kotlin_dir() {
        let project = tmp_project("custom");
        let mut module = module_at(&project);
        // Non-default layout: <project>/app/src/main/kotlin
        let custom_main = project.join("app/src/main/kotlin");
        fs::create_dir_all(&custom_main).unwrap();
        module.kotlin_dir = custom_main;
        let custom_test = project.join("app/src/test/kotlin");
        fs::create_dir_all(&custom_test).unwrap();
        assert_eq!(find_test_dir(&module), Some(custom_test));
        let _ = fs::remove_dir_all(&project);
    }

    #[test]
    fn collect_files_recurses_and_filters_by_extension() {
        let project = tmp_project("collect");
        let root = project.join("src/test/kotlin/com/example");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("BTest.kt"), "class BTest").unwrap();
        fs::write(root.join("ATest.kt"), "class ATest").unwrap();
        fs::write(root.join("notes.txt"), "ignore").unwrap();
        fs::write(root.join("sub/CTest.kt"), "class CTest").unwrap();
        fs::write(root.join("sub/DTest.java"), "class DTest").unwrap();

        let mut kt = Vec::new();
        collect_files(&root, "kt", &mut kt).unwrap();
        let names: Vec<String> = kt
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["ATest.kt", "BTest.kt", "CTest.kt"]);

        let mut java = Vec::new();
        collect_files(&root, "java", &mut java).unwrap();
        assert_eq!(java.len(), 1);
        assert!(java[0].ends_with("DTest.java"));

        // Missing directory is an empty collection, not an error.
        let mut missing = Vec::new();
        collect_files(&project.join("does-not-exist"), "kt", &mut missing).unwrap();
        assert!(missing.is_empty());
        let _ = fs::remove_dir_all(&project);
    }
}
