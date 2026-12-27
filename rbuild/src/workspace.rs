use std::collections::{HashMap, HashSet};

use crate::config::{AppTarget, ModuleKind, WorkspaceConfig};

/// Returns all transitive dependencies + `target_name` in topological build order
/// (libraries first, target app last). Detects missing deps and dependency cycles.
pub fn resolve_build_order(ws: &WorkspaceConfig, target_name: &str) -> Result<Vec<String>, String> {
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

/// Validates workspace-wide Google Play rules across phone and Wear OS app modules.
pub fn validate_workspace_policies(ws: &WorkspaceConfig) -> Result<(), String> {
    let mut seen_app_versions: Vec<(&str, AppTarget, u32)> = Vec::new();
    for m in &ws.modules {
        if m.kind != ModuleKind::App {
            continue;
        }
        for (other_name, other_target, other_ver) in &seen_app_versions {
            if *other_target != m.target && *other_ver == m.version_code {
                return Err(format!(
                    "Wear OS / Phone version_code collision: '{}' ({:?}) and '{}' ({:?}) both use version_code = {}. Google Play requires distinct version codes across form factors.",
                    other_name, other_target, m.name, m.target, m.version_code
                ));
            }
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
