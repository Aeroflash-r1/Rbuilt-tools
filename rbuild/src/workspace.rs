use std::collections::{HashMap, HashSet};

use crate::config::{AppTarget, ModuleKind, WorkspaceConfig};

/// Maximum accepted Android `versionCode` (Google Play limit).
const MAX_VERSION_CODE: u32 = 2_100_000_000;

/// Rejects duplicate module names, which would otherwise silently collapse in
/// the name-keyed build order and dependency resolution.
fn validate_unique_module_names(ws: &WorkspaceConfig) -> Result<(), String> {
    let mut seen: HashSet<&str> = HashSet::new();
    for m in &ws.modules {
        if !seen.insert(m.name.as_str()) {
            return Err(format!(
                "duplicate module name '{}': each module in the workspace must have a unique name",
                m.name
            ));
        }
    }
    Ok(())
}

/// Returns all transitive dependencies + `target_name` in topological build order
/// (libraries first, target app last). Detects missing deps and dependency cycles.
pub fn resolve_build_order(ws: &WorkspaceConfig, target_name: &str) -> Result<Vec<String>, String> {
    validate_unique_module_names(ws)?;
    let by_name: HashMap<&str, usize> = ws
        .modules
        .iter()
        .enumerate()
        .map(|(i, m)| (m.name.as_str(), i))
        .collect();

    if !by_name.contains_key(target_name) {
        let names: Vec<_> = ws.modules.iter().map(|m| m.name.as_str()).collect();
        return Err(format!(
            "unknown module '{target_name}'. Available modules: {}",
            names.join(", ")
        ));
    }

    let mut visiting = HashSet::new();
    let mut visited = HashSet::new();
    let mut order = Vec::new();

    fn visit<'a>(
        name: &'a str,
        ws: &'a WorkspaceConfig,
        by_name: &HashMap<&'a str, usize>,
        visiting: &mut HashSet<&'a str>,
        visited: &mut HashSet<&'a str>,
        order: &mut Vec<String>,
    ) -> Result<(), String> {
        if visited.contains(name) {
            return Ok(());
        }
        if !visiting.insert(name) {
            return Err(format!(
                "dependency cycle detected involving module '{name}'"
            ));
        }
        let idx = *by_name
            .get(name)
            .ok_or_else(|| format!("missing dependency module '{name}'"))?;
        let module = &ws.modules[idx];
        for dep in &module.deps {
            let dep_idx = by_name
                .get(dep.as_str())
                .ok_or_else(|| format!("module '{name}' depends on unknown module '{dep}'"))?;
            if ws.modules[*dep_idx].kind != ModuleKind::Library {
                return Err(format!(
                    "module '{name}' cannot depend on app module '{dep}'; only library dependencies are allowed"
                ));
            }
            visit(dep.as_str(), ws, by_name, visiting, visited, order)?;
        }
        visiting.remove(name);
        visited.insert(name);
        order.push(name.to_string());
        Ok(())
    }

    visit(
        target_name,
        ws,
        &by_name,
        &mut visiting,
        &mut visited,
        &mut order,
    )?;
    Ok(order)
}

/// Validates workspace-wide Google Play rules across phone and Wear OS app modules,
/// plus unique module names and valid/unique app version codes.
pub fn validate_workspace_policies(ws: &WorkspaceConfig) -> Result<(), String> {
    validate_unique_module_names(ws)?;
    let mut seen_app_versions: Vec<(&str, AppTarget, u32)> = Vec::new();
    for m in &ws.modules {
        if m.kind != ModuleKind::App {
            continue;
        }
        if m.version_code == 0 || m.version_code > MAX_VERSION_CODE {
            return Err(format!(
                "module '{}' has invalid version_code {} (must be between 1 and {})",
                m.name, m.version_code, MAX_VERSION_CODE
            ));
        }
        for (other_name, other_target, other_ver) in &seen_app_versions {
            if *other_ver != m.version_code {
                continue;
            }
            if *other_target != m.target {
                return Err(format!(
                    "Wear OS / Phone version_code collision: '{}' ({:?}) and '{}' ({:?}) both use version_code = {}. Google Play requires distinct version codes across form factors.",
                    other_name, other_target, m.name, m.target, m.version_code
                ));
            }
            return Err(format!(
                "duplicate version_code collision: '{}' and '{}' both use version_code = {}. Each app module must have a unique version_code.",
                other_name, m.name, m.version_code
            ));
        }
        seen_app_versions.push((m.name.as_str(), m.target, m.version_code));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ModuleConfig;
    use std::path::PathBuf;

    fn mk_mod(
        name: &str,
        kind: ModuleKind,
        target: AppTarget,
        ver: u32,
        deps: &[&str],
    ) -> ModuleConfig {
        ModuleConfig {
            name: name.to_string(),
            kind,
            target,
            package: format!("dev.rbuild.{name}"),
            namespace: format!("dev.rbuild.{name}"),
            min_sdk: 24,
            target_sdk: 37,
            compile_sdk: None,
            build_tools: None,
            jvm_target: None,
            version_code: ver,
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
            deps: deps.iter().map(|s| s.to_string()).collect(),
            external_deps: vec![],
            debug_external_deps: vec![],
            release_external_deps: vec![],
            exclude: vec![],
            proguard_files: vec![],
            packaging_excludes: vec![],
            ksp_deps: vec![],
            ksp_args: vec![],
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
        }
    }

    #[test]
    fn topological_order_resolves_libraries_first() {
        let ws = WorkspaceConfig {
            name: "demo".to_string(),
            modules: vec![
                mk_mod("app", ModuleKind::App, AppTarget::Phone, 100, &["ui"]),
                mk_mod("ui", ModuleKind::Library, AppTarget::Phone, 1, &["core"]),
                mk_mod("core", ModuleKind::Library, AppTarget::Phone, 1, &[]),
            ],
            signing: None,
            flavors: vec![],
            build_types: vec![],
            pre_build: vec![],
            post_build: vec![],
        };
        let order = resolve_build_order(&ws, "app").expect("order");
        assert_eq!(order, vec!["core", "ui", "app"]);
    }

    #[test]
    fn detects_dependency_cycle() {
        let ws = WorkspaceConfig {
            name: "cyc".to_string(),
            modules: vec![
                mk_mod("a", ModuleKind::Library, AppTarget::Phone, 1, &["b"]),
                mk_mod("b", ModuleKind::Library, AppTarget::Phone, 1, &["a"]),
            ],
            signing: None,
            flavors: vec![],
            build_types: vec![],
            pre_build: vec![],
            post_build: vec![],
        };
        let err = resolve_build_order(&ws, "a").unwrap_err();
        assert!(err.contains("cycle"));
    }

    fn workspace_with(modules: Vec<ModuleConfig>) -> WorkspaceConfig {
        WorkspaceConfig {
            name: "t".to_string(),
            modules,
            signing: None,
            flavors: vec![],
            build_types: vec![],
            pre_build: vec![],
            post_build: vec![],
        }
    }

    #[test]
    fn rejects_duplicate_module_names() {
        let ws = workspace_with(vec![
            mk_mod("app", ModuleKind::App, AppTarget::Phone, 1, &[]),
            mk_mod("app", ModuleKind::Library, AppTarget::Phone, 1, &[]),
        ]);
        let err = validate_workspace_policies(&ws).unwrap_err();
        assert!(err.contains("duplicate module name 'app'"), "{err}");
        let err2 = resolve_build_order(&ws, "app").unwrap_err();
        assert!(err2.contains("duplicate module name 'app'"), "{err2}");
    }

    #[test]
    fn rejects_duplicate_and_invalid_version_codes() {
        // Same-target duplicate version_code.
        let ws = workspace_with(vec![
            mk_mod("phoneA", ModuleKind::App, AppTarget::Phone, 5, &[]),
            mk_mod("phoneB", ModuleKind::App, AppTarget::Phone, 5, &[]),
        ]);
        let err = validate_workspace_policies(&ws).unwrap_err();
        assert!(err.contains("duplicate version_code collision"), "{err}");

        // Zero and out-of-range version codes.
        let ws_zero = workspace_with(vec![mk_mod(
            "app",
            ModuleKind::App,
            AppTarget::Phone,
            0,
            &[],
        )]);
        assert!(validate_workspace_policies(&ws_zero)
            .unwrap_err()
            .contains("invalid version_code 0"));
        let ws_big = workspace_with(vec![mk_mod(
            "app",
            ModuleKind::App,
            AppTarget::Phone,
            MAX_VERSION_CODE + 1,
            &[],
        )]);
        assert!(validate_workspace_policies(&ws_big)
            .unwrap_err()
            .contains("invalid version_code"));

        // Distinct version codes pass, including libraries sharing numbers.
        let ws_ok = workspace_with(vec![
            mk_mod("phone", ModuleKind::App, AppTarget::Phone, 100, &["lib"]),
            mk_mod("wear", ModuleKind::App, AppTarget::Wear, 200, &["lib"]),
            mk_mod("lib", ModuleKind::Library, AppTarget::Phone, 100, &[]),
        ]);
        assert!(validate_workspace_policies(&ws_ok).is_ok());
    }

    #[test]
    fn rejects_phone_wear_version_code_collision() {
        let ws = WorkspaceConfig {
            name: "pw".to_string(),
            modules: vec![
                mk_mod("phone", ModuleKind::App, AppTarget::Phone, 100, &[]),
                mk_mod("wear", ModuleKind::App, AppTarget::Wear, 100, &[]),
            ],
            signing: None,
            flavors: vec![],
            build_types: vec![],
            pre_build: vec![],
            post_build: vec![],
        };
        let err = validate_workspace_policies(&ws).unwrap_err();
        assert!(err.contains("version_code collision"));
    }
}
