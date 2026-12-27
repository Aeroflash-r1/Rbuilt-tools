use crate::versions::ecosystem_versions;
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModuleKind {
    App,
    Library,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppTarget {
    Phone,
    Wear,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildType {
    Debug,
    Release,
}

impl BuildType {
    pub fn as_str(self) -> &'static str {
        match self {
            BuildType::Debug => "debug",
            BuildType::Release => "release",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CppStl {
    #[default]
    Static,
    Shared,
    None,
}

impl CppStl {
    pub fn as_str(self) -> &'static str {
        match self {
            CppStl::Static => "c++_static",
            CppStl::Shared => "c++_shared",
            CppStl::None => "none",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "c++_static" | "static" => Ok(CppStl::Static),
            "c++_shared" | "shared" => Ok(CppStl::Shared),
            "none" => Ok(CppStl::None),
            other => Err(format!(
                "invalid c_stl '{other}' (expected 'c++_static', 'c++_shared', or 'none')"
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ModuleConfig {
    pub name: String,
    pub kind: ModuleKind,
    pub target: AppTarget,
    pub package: String,
    pub namespace: String,
    pub min_sdk: u32,
    pub target_sdk: u32,
    pub compile_sdk: Option<String>,
    pub build_tools: Option<String>,
    pub jvm_target: Option<String>,
    pub version_code: u32,
    pub version_name: String,
    pub compose: bool,
    pub serialization: bool,
    pub parcelize: bool,
    pub view_binding: bool,
    pub compiler_plugins: Vec<String>,
    pub plugin_args: Vec<String>,
    pub google_services: bool,
    pub google_services_json: Option<PathBuf>,
    pub pre_build: Vec<String>,
    pub post_build: Vec<String>,
    pub bytecode_transforms: Vec<String>,
    pub deps: Vec<String>,
    pub external_deps: Vec<String>,
    pub debug_external_deps: Vec<String>,
    pub release_external_deps: Vec<String>,
    pub exclude: Vec<String>,
    pub proguard_files: Vec<String>,
    pub packaging_excludes: Vec<String>,
    pub ksp_deps: Vec<String>,
    pub ksp_args: Vec<(String, String)>,
    pub repos: Vec<String>,
    pub manifest: PathBuf,
    pub res_dir: PathBuf,
    pub kotlin_dir: PathBuf,
    pub java_dir: PathBuf,
    pub assets_dir: PathBuf,
    pub jni_libs_dir: PathBuf,
    pub c_dir: PathBuf,
    pub rust_dir: PathBuf,
    pub native_lib: String,
    pub abis: Vec<String>,
    pub page_align_16k: bool,
    pub c_stl: CppStl,
}

impl ModuleConfig {
    pub fn effective_jvm_target(&self) -> String {
        self.jvm_target
            .clone()
            .unwrap_or_else(|| ecosystem_versions().jvm_target.clone())
    }
}

#[derive(Debug, Clone)]
pub struct SigningConfig {
    pub store_file: PathBuf,
    pub key_alias: String,
    pub store_password_env: String,
    pub key_password_env: String,
}

#[derive(Debug, Clone)]
pub struct ResolvedSigning {
    pub store_file: PathBuf,
    pub key_alias: String,
    pub store_password: String,
    pub key_password: String,
    pub is_debug: bool,
}

impl SigningConfig {
    pub fn resolve(&self) -> Result<ResolvedSigning, String> {
        if !self.store_file.is_file() {
            return Err(format!(
                "signing keystore not found: {}",
                self.store_file.display()
            ));
        }
        let store_password = env::var(&self.store_password_env).map_err(|_| {
            format!(
                "missing signing store password env var '{}'",
                self.store_password_env
            )
        })?;
        let key_password = env::var(&self.key_password_env).map_err(|_| {
            format!(
                "missing signing key password env var '{}'",
                self.key_password_env
            )
        })?;
        Ok(ResolvedSigning {
            store_file: self.store_file.clone(),
            key_alias: self.key_alias.clone(),
            store_password,
            key_password,
            is_debug: false,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildConfigField {
    pub field_type: String,
    pub name: String,
    pub value: String,
}

#[derive(Debug, Clone, Default)]
pub struct VariantConfig {
    pub name: String,
    pub base: Option<BuildType>,
    pub application_id_suffix: Option<String>,
    pub version_name_suffix: Option<String>,
    pub target_sdk: Option<u32>,
    pub min_sdk: Option<u32>,
    pub shrink: Option<bool>,
    pub manifest_placeholders: Vec<(String, String)>,
    pub build_config_fields: Vec<BuildConfigField>,
}

#[derive(Debug, Clone)]
pub struct ResolvedVariant {
    pub base_build_type: BuildType,
    pub build_type_name: String,
    pub flavor_name: Option<String>,
    pub application_id: String,
    pub version_name: String,
    pub target_sdk: u32,
    pub min_sdk: u32,
    pub shrink_default: bool,
    pub manifest_placeholders: Vec<(String, String)>,
    pub build_config_fields: Vec<BuildConfigField>,
}

impl ResolvedVariant {
    pub fn label(&self) -> String {
        match &self.flavor_name {
            Some(fl) => {
                let mut chars = self.build_type_name.chars();
                let cap_bt = match chars.next() {
                    Some(c) => format!("{}{}", c.to_ascii_uppercase(), chars.as_str()),
                    None => self.build_type_name.clone(),
                };
                format!("{fl}{cap_bt}")
            }
            None => self.build_type_name.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct WorkspaceConfig {
    pub name: String,
    pub modules: Vec<ModuleConfig>,
    pub signing: Option<SigningConfig>,
    pub flavors: Vec<VariantConfig>,
    pub build_types: Vec<VariantConfig>,
    pub pre_build: Vec<String>,
    pub post_build: Vec<String>,
}

pub fn resolve_variant(
    ws: &WorkspaceConfig,
    module: &ModuleConfig,
    build_type_name: &str,
    flavor_name: Option<&str>,
) -> Result<ResolvedVariant, String> {
    let custom_bt = ws.build_types.iter().find(|b| b.name == build_type_name);
    let base_build_type = match custom_bt {
        Some(bt) => bt.base.unwrap_or(if build_type_name == "release" {
            BuildType::Release
        } else {
            BuildType::Debug
        }),
        None => match build_type_name {
            "debug" => BuildType::Debug,
            "release" => BuildType::Release,
            other => {
                return Err(format!(
                    "unknown build type '{other}' (expected 'debug', 'release', or a [build_types.{other}] section)"
                ));
            }
        },
    };

    let flavor = match flavor_name {
        Some(name) => Some(ws.flavors.iter().find(|f| f.name == name).ok_or_else(|| {
            format!("unknown flavor '{name}' (define [flavors.{name}] in rbuild.toml)")
        })?),
        None => None,
    };

    let mut application_id = module.package.clone();
    let mut version_name = module.version_name.clone();
    let mut target_sdk = module.target_sdk;
    let mut min_sdk = module.min_sdk;
    let mut manifest_placeholders: Vec<(String, String)> = Vec::new();
    let mut build_config_fields: Vec<BuildConfigField> = Vec::new();
    let mut shrink_default = matches!(base_build_type, BuildType::Release);

    for layer in [flavor, custom_bt].into_iter().flatten() {
        if let Some(ref suf) = layer.application_id_suffix {
            application_id.push_str(suf);
        }
        if let Some(ref suf) = layer.version_name_suffix {
            version_name.push_str(suf);
        }
        if let Some(sdk) = layer.target_sdk {
            target_sdk = sdk;
        }
        if let Some(sdk) = layer.min_sdk {
            min_sdk = sdk;
        }
        if let Some(s) = layer.shrink {
            shrink_default = s;
        }
        for (k, v) in &layer.manifest_placeholders {
            if let Some(existing) = manifest_placeholders.iter_mut().find(|(ek, _)| ek == k) {
                existing.1 = v.clone();
            } else {
                manifest_placeholders.push((k.clone(), v.clone()));
            }
        }
        for field in &layer.build_config_fields {
            if let Some(existing) = build_config_fields
                .iter_mut()
                .find(|ef| ef.name == field.name)
            {
                *existing = field.clone();
            } else {
                build_config_fields.push(field.clone());
            }
        }
    }

    Ok(ResolvedVariant {
        base_build_type,
        build_type_name: build_type_name.to_string(),
        flavor_name: flavor_name.map(|s| s.to_string()),
        application_id,
        version_name,
        target_sdk,
        min_sdk,
        shrink_default,
        manifest_placeholders,
        build_config_fields,
    })
}

/// Converts Java types (boolean, int, long, float, double, byte, short, char, String) to Kotlin types.
pub fn to_kotlin_type(field_type: &str) -> String {
    match field_type.trim() {
        "boolean" | "Boolean" => "Boolean".to_string(),
        "int" | "Integer" | "Int" => "Int".to_string(),
        "long" | "Long" => "Long".to_string(),
        "float" | "Float" => "Float".to_string(),
        "double" | "Double" => "Double".to_string(),
        "byte" | "Byte" => "Byte".to_string(),
        "short" | "Short" => "Short".to_string(),
        "char" | "Character" | "Char" => "Char".to_string(),
        "string" | "String" | "java.lang.String" => "String".to_string(),
        other => other.to_string(),
    }
}

#[derive(Debug, Clone)]
pub struct Toolchain {
    pub sdk_root: PathBuf,
    pub build_tools_version: String,
    pub build_tools_dir: PathBuf,
    pub platform_name: String,
    pub android_jar: PathBuf,
    pub aapt2: PathBuf,
    pub d8: PathBuf,
    pub d8_jar: Option<PathBuf>,
    pub zipalign: PathBuf,
    pub apksigner: PathBuf,
    pub apksigner_jar: Option<PathBuf>,
    pub java: PathBuf,
    pub javac: PathBuf,
    pub jar: PathBuf,
    pub jarsigner: PathBuf,
    pub keytool: PathBuf,
    pub kotlinc: PathBuf,
    pub kotlin_stdlib: PathBuf,
    pub kotlin_compiler_jar: Option<PathBuf>,
    pub compose_plugin: Option<PathBuf>,
    pub serialization_plugin: Option<PathBuf>,
    pub compiler_plugins: BTreeMap<String, PathBuf>,
    pub kotlinc_fingerprint: String,
    pub ndk_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, Default)]
pub struct CliOverrides {
    pub sdk_root: Option<PathBuf>,
    pub build_tools: Option<String>,
    pub platform: Option<String>,
    pub kotlinc: Option<PathBuf>,
    pub ndk_dir: Option<PathBuf>,
}

#[derive(Default)]
struct RawModule {
    name: String,
    kind: Option<String>,
    target: Option<String>,
    package: Option<String>,
    namespace: Option<String>,
    min_sdk: Option<u32>,
    target_sdk: Option<u32>,
    compile_sdk: Option<String>,
    build_tools: Option<String>,
    jvm_target: Option<String>,
    version_code: Option<u32>,
    version_name: Option<String>,
    compose: Option<bool>,
    serialization: Option<bool>,
    parcelize: Option<bool>,
    view_binding: Option<bool>,
    compiler_plugins: Vec<String>,
    plugin_args: Vec<String>,
    google_services: Option<bool>,
    google_services_json: Option<String>,
    pre_build: Vec<String>,
    post_build: Vec<String>,
    bytecode_transforms: Vec<String>,
    deps: Vec<String>,
    external_deps: Vec<String>,
    debug_external_deps: Vec<String>,
    release_external_deps: Vec<String>,
    exclude: Vec<String>,
    proguard_files: Vec<String>,
    packaging_excludes: Vec<String>,
    ksp_deps: Vec<String>,
    ksp_args: Vec<(String, String)>,
    repos: Vec<String>,
    path: Option<String>,
    manifest: Option<String>,
    res_dir: Option<String>,
    kotlin_dir: Option<String>,
    java_dir: Option<String>,
    assets_dir: Option<String>,
    jni_libs_dir: Option<String>,
    c_dir: Option<String>,
    rust_dir: Option<String>,
    native_lib: Option<String>,
    abis: Vec<String>,
    page_align_16k: Option<bool>,
    c_stl: Option<String>,
}

pub fn load_workspace(project_dir: &Path) -> Result<WorkspaceConfig, String> {
    let config_path = project_dir.join("rbuild.toml");
    let raw = fs::read_to_string(&config_path)
        .map_err(|e| format!("failed to read {}: {e}", config_path.display()))?;
    parse_workspace_toml(&raw, project_dir, &config_path)
}

pub fn parse_workspace_toml(
    raw: &str,
    project_dir: &Path,
    config_path: &Path,
) -> Result<WorkspaceConfig, String> {
    let mut current_section: Option<String> = None;
    let mut ws_name: Option<String> = None;
    let mut sign_store: Option<String> = None;
    let mut sign_alias: Option<String> = None;
    let mut sign_store_env: Option<String> = None;
    let mut sign_key_env: Option<String> = None;
    let mut top_module = RawModule::default();
    let mut named_modules: Vec<RawModule> = Vec::new();
    let mut flavors: Vec<VariantConfig> = Vec::new();
    let mut build_types: Vec<VariantConfig> = Vec::new();
    let mut ws_pre_build: Vec<String> = Vec::new();
    let mut ws_post_build: Vec<String> = Vec::new();
    let mut has_module_sections = false;

    for (idx, line) in raw.lines().enumerate() {
        let trimmed = strip_comment(line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let sec = trimmed[1..trimmed.len() - 1].trim().to_string();
            if let Some(mod_name) = sec.strip_prefix("modules.") {
                has_module_sections = true;
                let mod_name = mod_name.trim().trim_matches('"');
                if mod_name.is_empty() {
                    return Err(format!(
                        "{}:{}: empty module name in section [{sec}]",
                        config_path.display(),
                        idx + 1
                    ));
                }
                named_modules.push(RawModule {
                    name: mod_name.to_string(),
                    ..RawModule::default()
                });
            } else if let Some(fl_name) = sec.strip_prefix("flavors.") {
                let fl_name = fl_name.trim().trim_matches('"');
                if fl_name.is_empty() {
                    return Err(format!(
                        "{}:{}: empty flavor name in section [{sec}]",
                        config_path.display(),
                        idx + 1
                    ));
                }
                flavors.push(VariantConfig {
                    name: fl_name.to_string(),
                    ..VariantConfig::default()
                });
            } else if let Some(bt_name) = sec.strip_prefix("build_types.") {
                let bt_name = bt_name.trim().trim_matches('"');
                if bt_name.is_empty() {
                    return Err(format!(
                        "{}:{}: empty build type name in section [{sec}]",
                        config_path.display(),
                        idx + 1
                    ));
                }
                build_types.push(VariantConfig {
                    name: bt_name.to_string(),
                    ..VariantConfig::default()
                });
            } else if sec != "workspace" && sec != "signing" && sec != "hooks" {
                return Err(format!(
                    "{}:{}: unknown section '[{sec}]'",
                    config_path.display(),
                    idx + 1
                ));
            }
            current_section = Some(sec);
            continue;
        }

        let (key, value) = trimmed.split_once('=').ok_or_else(|| {
            format!(
                "{}:{}: expected key = value, got '{trimmed}'",
                config_path.display(),
                idx + 1
            )
        })?;
        let key = key.trim();
        let val = value.trim();

        match current_section.as_deref() {
            Some("workspace") => match key {
                "name" => ws_name = Some(parse_string(val, config_path, idx + 1)?),
                other => {
                    return Err(format!(
                        "{}:{}: unknown key '{other}' in [workspace]",
                        config_path.display(),
                        idx + 1
                    ));
                }
            },
            Some("hooks") => match key {
                "pre_build" => ws_pre_build = parse_string_array(val, config_path, idx + 1)?,
                "post_build" => ws_post_build = parse_string_array(val, config_path, idx + 1)?,
                other => {
                    return Err(format!(
                        "{}:{}: unknown key '{other}' in [hooks]",
                        config_path.display(),
                        idx + 1
                    ));
                }
            },
            Some("signing") => match key {
                "store_file" => sign_store = Some(parse_string(val, config_path, idx + 1)?),
                "key_alias" => sign_alias = Some(parse_string(val, config_path, idx + 1)?),
                "store_password_env" => {
                    sign_store_env = Some(parse_string(val, config_path, idx + 1)?)
                }
                "key_password_env" => sign_key_env = Some(parse_string(val, config_path, idx + 1)?),
                other => {
                    return Err(format!(
                        "{}:{}: unknown key '{other}' in [signing]",
                        config_path.display(),
                        idx + 1
                    ));
                }
            },
            Some(sec) if sec.starts_with("modules.") => {
                let m = named_modules.last_mut().expect("module pushed");
                apply_module_field(m, key, val, config_path, idx + 1)?;
            }
            Some(sec) if sec.starts_with("flavors.") => {
                let v = flavors.last_mut().expect("flavor pushed");
                apply_variant_field(v, key, val, config_path, idx + 1, false)?;
            }
            Some(sec) if sec.starts_with("build_types.") => {
                let v = build_types.last_mut().expect("build_type pushed");
                apply_variant_field(v, key, val, config_path, idx + 1, true)?;
            }
            None => {
                apply_module_field(&mut top_module, key, val, config_path, idx + 1)?;
            }
            Some(sec) => {
                return Err(format!(
                    "{}:{}: unexpected key in section [{sec}]",
                    config_path.display(),
                    idx + 1
                ));
            }
        }
    }

    let modules = if has_module_sections {
        let mut built = Vec::with_capacity(named_modules.len());
        for rm in named_modules {
            built.push(finalize_module(rm, project_dir, config_path, false)?);
        }
        built
    } else {
        vec![finalize_module(top_module, project_dir, config_path, true)?]
    };

    let signing = if let Some(sf) = sign_store {
        let p = PathBuf::from(&sf);
        let store_file = if p.is_absolute() {
            p
        } else {
            project_dir.join(p)
        };
        let key_alias = sign_alias
            .ok_or_else(|| format!("{}: [signing] missing 'key_alias'", config_path.display()))?;
        let store_password_env =
            sign_store_env.unwrap_or_else(|| "RBUILD_STORE_PASSWORD".to_string());
        let key_password_env = sign_key_env.unwrap_or_else(|| "RBUILD_KEY_PASSWORD".to_string());
        Some(SigningConfig {
            store_file,
            key_alias,
            store_password_env,
            key_password_env,
        })
    } else {
        None
    };

    let name = ws_name
        .or_else(|| modules.first().map(|m| m.name.clone()))
        .unwrap_or_else(|| "rbuild-project".to_string());

    Ok(WorkspaceConfig {
        name,
        modules,
        signing,
        flavors,
        build_types,
        pre_build: ws_pre_build,
        post_build: ws_post_build,
    })
}

fn apply_variant_field(
    v: &mut VariantConfig,
    key: &str,
    val: &str,
    path: &Path,
    line: usize,
    is_build_type: bool,
) -> Result<(), String> {
    match key {
        "base" if is_build_type => {
            let s = parse_string(val, path, line)?;
            v.base = match s.as_str() {
                "debug" => Some(BuildType::Debug),
                "release" => Some(BuildType::Release),
                other => {
                    return Err(format!(
                        "{}:{}: invalid base '{other}' (expected 'debug' or 'release')",
                        path.display(),
                        line
                    ));
                }
            };
        }
        "application_id_suffix" => {
            v.application_id_suffix = Some(parse_string(val, path, line)?);
        }
        "version_name_suffix" => {
            v.version_name_suffix = Some(parse_string(val, path, line)?);
        }
        "shrink" | "minify" => {
            v.shrink = Some(parse_bool(val, path, line)?);
        }
        "target_sdk" => {
            v.target_sdk = Some(parse_u32(val, path, line)?);
        }
        "min_sdk" => {
            v.min_sdk = Some(parse_u32(val, path, line)?);
        }
        "manifest_placeholders" => {
            for item in parse_string_array(val, path, line)? {
                let (k, pv) = item.split_once('=').ok_or_else(|| {
                    format!(
                        "{}:{}: manifest placeholder '{item}' must be 'KEY=VALUE'",
                        path.display(),
                        line
                    )
                })?;
                v.manifest_placeholders
                    .push((k.trim().to_string(), pv.trim().to_string()));
            }
        }
        "build_config_fields" => {
            for item in parse_string_array(val, path, line)? {
                let (lhs, rhs) = item.split_once('=').ok_or_else(|| {
                    format!(
                        "{}:{}: build_config_field '{item}' must be 'TYPE NAME = VALUE'",
                        path.display(),
                        line
                    )
                })?;
                let mut parts = lhs.split_whitespace();
                let field_type = parts.next().ok_or_else(|| {
                    format!(
                        "{}:{}: missing type in build_config_field '{item}'",
                        path.display(),
                        line
                    )
                })?;
                let name = parts.next().ok_or_else(|| {
                    format!(
                        "{}:{}: missing name in build_config_field '{item}'",
                        path.display(),
                        line
                    )
                })?;
                v.build_config_fields.push(BuildConfigField {
                    field_type: to_kotlin_type(field_type),
                    name: name.to_string(),
                    value: rhs.trim().to_string(),
                });
            }
        }
        other => {
            return Err(format!(
                "{}:{}: unknown key '{other}' in variant section",
                path.display(),
                line
            ));
        }
    }
    Ok(())
}

fn apply_module_field(
    m: &mut RawModule,
    key: &str,
    val: &str,
    path: &Path,
    line: usize,
) -> Result<(), String> {
    match key {
        "name" => m.name = parse_string(val, path, line)?,
        "type" => m.kind = Some(parse_string(val, path, line)?),
        "target" => m.target = Some(parse_string(val, path, line)?),
        "package" => m.package = Some(parse_string(val, path, line)?),
        "namespace" => m.namespace = Some(parse_string(val, path, line)?),
        "min_sdk" => m.min_sdk = Some(parse_u32(val, path, line)?),
        "target_sdk" => m.target_sdk = Some(parse_u32(val, path, line)?),
        "compile_sdk" => m.compile_sdk = Some(parse_compile_sdk_toml(val, path, line)?),
        "build_tools" => m.build_tools = Some(parse_string(val, path, line)?),
        "jvm_target" => m.jvm_target = Some(parse_string(val, path, line)?),
        "version_code" => m.version_code = Some(parse_u32(val, path, line)?),
        "version_name" => m.version_name = Some(parse_string(val, path, line)?),
        "compose" => m.compose = Some(parse_bool(val, path, line)?),
        "serialization" => m.serialization = Some(parse_bool(val, path, line)?),
        "parcelize" => m.parcelize = Some(parse_bool(val, path, line)?),
        "view_binding" | "viewbinding" => m.view_binding = Some(parse_bool(val, path, line)?),
        "compiler_plugins" | "plugins" => {
            m.compiler_plugins = parse_string_array(val, path, line)?;
        }
        "plugin_args" => m.plugin_args = parse_string_array(val, path, line)?,
        "google_services" => m.google_services = Some(parse_bool(val, path, line)?),
        "google_services_json" => {
            m.google_services_json = Some(parse_string(val, path, line)?);
        }
        "pre_build" => m.pre_build = parse_string_array(val, path, line)?,
        "post_build" => m.post_build = parse_string_array(val, path, line)?,
        "bytecode_transforms" | "bytecode_transform" | "asm_transforms" => {
            m.bytecode_transforms = parse_string_array(val, path, line)?;
        }
        "deps" => m.deps = parse_string_array(val, path, line)?,
        "external_deps" | "dependencies" => m.external_deps = parse_string_array(val, path, line)?,
        "debug_external_deps" => m.debug_external_deps = parse_string_array(val, path, line)?,
        "release_external_deps" => m.release_external_deps = parse_string_array(val, path, line)?,
        "exclude" | "excludes" => m.exclude = parse_string_array(val, path, line)?,
        "proguard_files" => m.proguard_files = parse_string_array(val, path, line)?,
        "packaging_excludes" => m.packaging_excludes = parse_string_array(val, path, line)?,
        "ksp" | "ksp_deps" => m.ksp_deps = parse_string_array(val, path, line)?,
        "ksp_args" => {
            for item in parse_string_array(val, path, line)? {
                let (k, v) = item.split_once('=').ok_or_else(|| {
                    format!(
                        "{}:{}: ksp_args entry '{item}' must be 'KEY=VALUE'",
                        path.display(),
                        line
                    )
                })?;
                m.ksp_args
                    .push((k.trim().to_string(), v.trim().to_string()));
            }
        }
        "repos" => m.repos = parse_string_array(val, path, line)?,
        "path" => m.path = Some(parse_string(val, path, line)?),
        "manifest" => m.manifest = Some(parse_string(val, path, line)?),
        "res_dir" => m.res_dir = Some(parse_string(val, path, line)?),
        "kotlin_dir" => m.kotlin_dir = Some(parse_string(val, path, line)?),
        "java_dir" => m.java_dir = Some(parse_string(val, path, line)?),
        "assets_dir" => m.assets_dir = Some(parse_string(val, path, line)?),
        "jni_libs_dir" => m.jni_libs_dir = Some(parse_string(val, path, line)?),
        "c_dir" | "cpp_dir" => m.c_dir = Some(parse_string(val, path, line)?),
        "rust_dir" => m.rust_dir = Some(parse_string(val, path, line)?),
        "native_lib" => m.native_lib = Some(parse_string(val, path, line)?),
        "abis" | "ndk_abis" => m.abis = parse_string_array(val, path, line)?,
        "page_align_16k" => m.page_align_16k = Some(parse_bool(val, path, line)?),
        "c_stl" | "ndk_stl" => m.c_stl = Some(parse_string(val, path, line)?),
        other => {
            return Err(format!(
                "{}:{}: unknown key '{other}' in rbuild.toml",
                path.display(),
                line
            ));
        }
    }
    Ok(())
}

fn finalize_module(
    rm: RawModule,
    workspace_dir: &Path,
    config_path: &Path,
    single_module_mode: bool,
) -> Result<ModuleConfig, String> {
    let name = if rm.name.is_empty() {
        return Err(format!("{}: missing module 'name'", config_path.display()));
    } else {
        rm.name
    };
    let kind = match rm.kind.as_deref().unwrap_or("app") {
        "app" => ModuleKind::App,
        "library" | "lib" => ModuleKind::Library,
        other => {
            return Err(format!(
                "{}: module '{name}' has invalid type '{other}' (expected 'app' or 'library')",
                config_path.display()
            ));
        }
    };
    let target = match rm.target.as_deref().unwrap_or("phone") {
        "phone" | "android" => AppTarget::Phone,
        "wear" | "wearos" => AppTarget::Wear,
        other => {
            return Err(format!(
                "{}: module '{name}' has invalid target '{other}' (expected 'phone' or 'wear')",
                config_path.display()
            ));
        }
    };
    let (package, namespace) = match (rm.package, rm.namespace) {
        (Some(pkg), Some(ns)) => (pkg, ns),
        (Some(pkg), None) => (pkg.clone(), pkg),
        (None, Some(ns)) => (ns.clone(), ns),
        (None, None) => {
            return Err(format!(
                "{}: module '{name}' missing 'package'",
                config_path.display()
            ));
        }
    };
    let eco = crate::versions::ecosystem_versions();
    let min_sdk = rm.min_sdk.unwrap_or(eco.default_min_sdk);
    let target_sdk = rm.target_sdk.unwrap_or(eco.default_target_sdk);
    let version_code = rm.version_code.unwrap_or(1);
    let version_name = rm.version_name.unwrap_or_else(|| "1.0".to_string());
    let compose = rm.compose.unwrap_or(false);
    let serialization = rm.serialization.unwrap_or(false);
    let parcelize = rm.parcelize.unwrap_or(false);
    let view_binding = rm.view_binding.unwrap_or(false);
    let google_services = rm.google_services.unwrap_or(false);

    let root_dir = if single_module_mode {
        workspace_dir.to_path_buf()
    } else if let Some(rel) = rm.path {
        workspace_dir.join(rel)
    } else {
        workspace_dir.join(&name)
    };
    let google_services_json = rm.google_services_json.map(|rel| {
        let p = PathBuf::from(&rel);
        if p.is_absolute() {
            p
        } else {
            root_dir.join(p)
        }
    });

    let manifest = root_dir.join(
        rm.manifest
            .unwrap_or_else(|| "src/main/AndroidManifest.xml".to_string()),
    );
    let res_dir = root_dir.join(rm.res_dir.unwrap_or_else(|| "src/main/res".to_string()));
    let kotlin_dir = root_dir.join(
        rm.kotlin_dir
            .unwrap_or_else(|| "src/main/kotlin".to_string()),
    );

    let java_dir = root_dir.join(rm.java_dir.unwrap_or_else(|| "src/main/java".to_string()));
    let assets_dir = root_dir.join(
        rm.assets_dir
            .unwrap_or_else(|| "src/main/assets".to_string()),
    );
    let jni_libs_dir = root_dir.join(
        rm.jni_libs_dir
            .unwrap_or_else(|| "src/main/jniLibs".to_string()),
    );
    let c_dir = root_dir.join(rm.c_dir.unwrap_or_else(|| "src/main/cpp".to_string()));
    let rust_dir = root_dir.join(rm.rust_dir.unwrap_or_else(|| "src/main/rust".to_string()));
    let native_lib = rm.native_lib.unwrap_or_else(|| "native-lib".to_string());
    let abis = if rm.abis.is_empty() {
        vec!["arm64-v8a".to_string()]
    } else {
        rm.abis
    };
    let page_align_16k = rm.page_align_16k.unwrap_or(true);
    let c_stl = match rm.c_stl {
        Some(raw) => CppStl::parse(&raw)
            .map_err(|e| format!("{}: module '{name}': {e}", config_path.display()))?,
        None => CppStl::Static,
    };

    Ok(ModuleConfig {
        name,
        kind,
        target,
        package,
        namespace,
        min_sdk,
        target_sdk,
        compile_sdk: rm.compile_sdk,
        build_tools: rm.build_tools,
        jvm_target: rm.jvm_target,
        version_code,
        version_name,
        compose,
        serialization,
        parcelize,
        view_binding,
        compiler_plugins: rm.compiler_plugins,
        plugin_args: rm.plugin_args,
        google_services,
        google_services_json,
        pre_build: rm.pre_build,
        post_build: rm.post_build,
        bytecode_transforms: rm.bytecode_transforms,
        deps: rm.deps,
        external_deps: rm.external_deps,
        debug_external_deps: rm.debug_external_deps,
        release_external_deps: rm.release_external_deps,
        exclude: rm.exclude,
        proguard_files: rm.proguard_files,
        packaging_excludes: rm.packaging_excludes,
        ksp_deps: rm.ksp_deps,
        ksp_args: rm.ksp_args,
        repos: rm.repos,
        manifest,
        res_dir,
        kotlin_dir,
        java_dir,
        assets_dir,
        jni_libs_dir,
        c_dir,
        rust_dir,
        native_lib,
        abis,
        page_align_16k,
        c_stl,
    })
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut prev_escape = false;
    for (i, ch) in line.char_indices() {
        if prev_escape {
            prev_escape = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => prev_escape = true,
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..i],
            _ => {}
        }
    }
    line
}

fn parse_string(val: &str, path: &Path, line: usize) -> Result<String, String> {
    if !(val.len() >= 2 && val.starts_with('"') && val.ends_with('"')) {
        return Err(format!(
            "{}:{}: expected quoted string, got '{val}'",
            path.display(),
            line
        ));
    }
    let inner = &val[1..val.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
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
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_bool(val: &str, path: &Path, line: usize) -> Result<bool, String> {
    match val {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(format!(
            "{}:{}: expected true or false, got '{val}'",
            path.display(),
            line
        )),
    }
}

fn parse_u32(val: &str, path: &Path, line: usize) -> Result<u32, String> {
    val.parse::<u32>()
        .map_err(|_| format!("{}:{}: expected integer, got '{val}'", path.display(), line))
}

fn parse_string_array(val: &str, path: &Path, line: usize) -> Result<Vec<String>, String> {
    if !(val.starts_with('[') && val.ends_with(']')) {
        return Err(format!(
            "{}:{}: expected array [...], got '{val}'",
            path.display(),
            line
        ));
    }
    let inner = val[1..val.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut prev_escape = false;
    for (idx, ch) in inner.char_indices() {
        if prev_escape {
            prev_escape = false;
            continue;
        }
        match ch {
            '\\' if in_quotes => prev_escape = true,
            '"' => in_quotes = !in_quotes,
            ',' if !in_quotes => {
                out.push(parse_string(inner[start..idx].trim(), path, line)?);
                start = idx + 1;
            }
            _ => {}
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        out.push(parse_string(tail, path, line)?);
    }
    Ok(out)
}

fn parse_compile_sdk_toml(val: &str, path: &Path, line: usize) -> Result<String, String> {
    let trimmed = val.trim();
    let raw = if trimmed.starts_with('"') {
        parse_string(trimmed, path, line)?
    } else {
        parse_u32(trimmed, path, line)?.to_string()
    };
    let norm = raw.trim().strip_prefix("android-").unwrap_or(raw.trim());
    if parse_sdk_major_minor(norm).is_none() {
        return Err(format!(
            "{}:{}: invalid compile_sdk '{raw}' (expected integer like 36 or minor version like \"36.1\")",
            path.display(),
            line
        ));
    }
    Ok(norm.to_string())
}

pub fn parse_sdk_major_minor(sdk: &str) -> Option<(u32, u32)> {
    let s = sdk.trim().strip_prefix("android-").unwrap_or(sdk.trim());
    if let Some((maj, min)) = s.split_once('.') {
        let maj_n = maj.parse::<u32>().ok()?;
        let min_n = min.parse::<u32>().ok()?;
        Some((maj_n, min_n))
    } else {
        Some((s.parse::<u32>().ok()?, 0))
    }
}

pub fn resolve_project_sdk_requirements(
    ws: &WorkspaceConfig,
    target_module: Option<&str>,
) -> (Option<String>, Option<String>) {
    let pick_mod = |pred: &dyn Fn(&ModuleConfig) -> bool| ws.modules.iter().find(|m| pred(m));
    let selected = target_module
        .and_then(|name| pick_mod(&|m| m.name == name))
        .or_else(|| pick_mod(&|m| m.kind == ModuleKind::App))
        .or_else(|| ws.modules.first());
    let platform = selected
        .and_then(|m| m.compile_sdk.as_deref())
        .or_else(|| ws.modules.iter().find_map(|m| m.compile_sdk.as_deref()))
        .map(|sdk| format!("android-{sdk}"));
    let build_tools = selected
        .and_then(|m| m.build_tools.clone())
        .or_else(|| ws.modules.iter().find_map(|m| m.build_tools.clone()));
    (platform, build_tools)
}

/// Emits clear warnings when any library dependency pins a higher `compile_sdk`
/// than the selected target app module (since one `android.jar` is used per build).
pub fn check_library_compile_sdk_mismatch(
    target: &ModuleConfig,
    ordered_deps: &[&ModuleConfig],
) -> Vec<String> {
    let mut warnings = Vec::new();
    let Some(app_sdk_str) = target.compile_sdk.as_deref() else {
        return warnings;
    };
    let Some(app_sdk) = parse_sdk_major_minor(app_sdk_str) else {
        return warnings;
    };
    for m in ordered_deps {
        if m.name == target.name {
            continue;
        }
        if let Some(lib_sdk_str) = m.compile_sdk.as_deref() {
            if let Some(lib_sdk) = parse_sdk_major_minor(lib_sdk_str) {
                if lib_sdk > app_sdk {
                    warnings.push(format!(
                        ":{} declares compile_sdk {lib_sdk_str}, which is higher than :{} compile_sdk {app_sdk_str} (building with android-{app_sdk_str})",
                        m.name, target.name
                    ));
                }
            }
        }
    }
    warnings
}

pub fn discover_toolchain(overrides: &CliOverrides) -> Result<Toolchain, String> {
    discover_toolchain_for(overrides, None, None)
}

pub fn discover_toolchain_for(
    overrides: &CliOverrides,
    required_platform: Option<&str>,
    required_build_tools: Option<&str>,
) -> Result<Toolchain, String> {
    let sdk_root = overrides
        .sdk_root
        .clone()
        .or_else(|| env::var_os("ANDROID_SDK_ROOT").map(PathBuf::from))
        .or_else(|| env::var_os("ANDROID_HOME").map(PathBuf::from))
        .ok_or_else(|| {
            "Android SDK not found. Set ANDROID_SDK_ROOT (or ANDROID_HOME) or pass --sdk <path>."
                .to_string()
        })?;

    if !sdk_root.is_dir() {
        return Err(format!(
            "Android SDK directory does not exist: {}",
            sdk_root.display()
        ));
    }

    let explicit_build_tools = overrides
        .build_tools
        .clone()
        .or_else(|| env::var("RBUILD_BUILD_TOOLS").ok())
        .or_else(|| required_build_tools.map(str::to_string));
    let build_tools_version = match explicit_build_tools {
        Some(ref v) => {
            let dir = sdk_root.join("build-tools").join(v);
            if !dir.is_dir() {
                return Err(format!(
                    "build-tools '{v}' not found at {}.\nInstall it with: sdkmanager \"build-tools;{v}\"",
                    dir.display()
                ));
            }
            v.clone()
        }
        None => pick_highest_dir(&sdk_root.join("build-tools"), "")?
            .ok_or_else(|| format!("No build-tools found in {}/build-tools", sdk_root.display()))?,
    };
    let build_tools_dir = sdk_root.join("build-tools").join(&build_tools_version);

    let explicit_platform = overrides
        .platform
        .clone()
        .or_else(|| env::var("RBUILD_PLATFORM").ok())
        .or_else(|| required_platform.map(str::to_string));
    let platform_name = match explicit_platform {
        Some(v) => v,
        None => pick_highest_dir(&sdk_root.join("platforms"), "android-")?
            .ok_or_else(|| format!("No platforms found in {}/platforms", sdk_root.display()))?,
    };
    let android_jar = sdk_root
        .join("platforms")
        .join(&platform_name)
        .join("android.jar");
    if !android_jar.is_file() {
        return Err(format!(
            "platform '{platform_name}' (android.jar) not found at {}.\nInstall it with: sdkmanager \"platforms;{platform_name}\"",
            android_jar.display()
        ));
    }

    // Native ELF tools: skip SDK binaries built for a different CPU arch (e.g. x86_64 SDK on ARM64 Termux).
    let aapt2 = find_host_compatible_tool(&build_tools_dir, "aapt2")?;
    let zipalign = find_host_compatible_tool(&build_tools_dir, "zipalign")?;
    // JVM wrapper scripts work on any CPU architecture.
    let d8 = find_tool_in_dir_or_path(&build_tools_dir, "d8")?;
    let apksigner = find_tool_in_dir_or_path(&build_tools_dir, "apksigner")?;

    let d8_jar_candidate = build_tools_dir.join("lib").join("d8.jar");
    let d8_jar = d8_jar_candidate.is_file().then_some(d8_jar_candidate);
    let apksigner_jar_candidate = build_tools_dir.join("lib").join("apksigner.jar");
    let apksigner_jar = apksigner_jar_candidate
        .is_file()
        .then_some(apksigner_jar_candidate);
    let java = find_jdk_tool("java")?;
    let javac = find_jdk_tool("javac")?;
    let jar = find_jdk_tool("jar")?;
    let jarsigner = find_jdk_tool("jarsigner")?;
    let keytool = find_jdk_tool("keytool")?;

    let kotlinc = match overrides
        .kotlinc
        .clone()
        .or_else(|| env::var_os("KOTLINC").map(PathBuf::from))
    {
        Some(p) if p.is_file() => p,
        Some(p) => return Err(format!("kotlinc not found at {}", p.display())),
        None => find_in_path("kotlinc").ok_or_else(|| {
            "kotlinc not found in PATH. Install Kotlin compiler or set KOTLINC.".to_string()
        })?,
    };

    let kotlin = resolve_kotlin_home(&kotlinc)?;
    let ndk_dir = discover_ndk_dir(&sdk_root, overrides.ndk_dir.as_deref())?;

    Ok(Toolchain {
        sdk_root,
        build_tools_version,
        build_tools_dir,
        platform_name,
        android_jar,
        aapt2,
        d8,
        d8_jar,
        zipalign,
        apksigner,
        apksigner_jar,
        java,
        javac,
        jar,
        jarsigner,
        keytool,
        kotlinc,
        kotlin_stdlib: kotlin.stdlib,
        kotlin_compiler_jar: kotlin.compiler_jar,
        compose_plugin: kotlin.compose_plugin,
        serialization_plugin: kotlin.serialization_plugin,
        compiler_plugins: kotlin.compiler_plugins,
        kotlinc_fingerprint: kotlin.fingerprint,
        ndk_dir,
    })
}

fn discover_ndk_dir(sdk_root: &Path, cli_ndk: Option<&Path>) -> Result<Option<PathBuf>, String> {
    if let Some(p) = cli_ndk {
        if !p.is_dir() {
            return Err(format!("NDK directory not found: {}", p.display()));
        }
        return Ok(Some(p.to_path_buf()));
    }
    for var in ["ANDROID_NDK_HOME", "ANDROID_NDK_ROOT"] {
        if let Some(p) = env::var_os(var).map(PathBuf::from) {
            if p.is_dir() {
                return Ok(Some(p));
            }
        }
    }
    let ndk_parent = sdk_root.join("ndk");
    if let Some(best) = pick_highest_dir(&ndk_parent, "")? {
        return Ok(Some(ndk_parent.join(best)));
    }
    let bundle = sdk_root.join("ndk-bundle");
    if bundle.is_dir() {
        return Ok(Some(bundle));
    }
    Ok(None)
}

pub(crate) fn is_elf_machine_compatible(e_machine: u16) -> bool {
    match env::consts::ARCH {
        "x86_64" => e_machine == 0x3E,
        "aarch64" => e_machine == 0xB7,
        "arm" => e_machine == 0x28,
        "x86" => e_machine == 0x03,
        _ => true,
    }
}

/// Checks ELF e_machine header so ARM64 Termux skips incompatible x86_64 SDK binaries
/// and falls back cleanly to Termux's native ARM64 package on PATH.
pub(crate) fn is_elf_compatible_with_host(path: &Path) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    if bytes.len() < 20 || &bytes[0..4] != b"\x7fELF" {
        // Non-ELF (e.g., shell script wrapper) is assumed portable.
        return true;
    }
    let e_machine = u16::from_le_bytes([bytes[18], bytes[19]]);
    is_elf_machine_compatible(e_machine)
}

fn find_host_compatible_tool(dir: &Path, name: &str) -> Result<PathBuf, String> {
    let candidate = dir.join(name);
    if candidate.is_file() && is_elf_compatible_with_host(&candidate) {
        return Ok(candidate);
    }
    if let Some(p) = find_in_path(name) {
        if is_elf_compatible_with_host(&p) {
            return Ok(p);
        }
    }
    Err(format!(
        "No {}-compatible '{name}' binary found in {} or PATH",
        env::consts::ARCH,
        dir.display()
    ))
}

fn find_tool_in_dir_or_path(dir: &Path, name: &str) -> Result<PathBuf, String> {
    let candidate = dir.join(name);
    if candidate.is_file() {
        return Ok(candidate);
    }
    if let Some(p) = find_in_path(name) {
        return Ok(p);
    }
    Err(format!(
        "Required tool '{name}' not found in {} or PATH",
        dir.display()
    ))
}

fn find_jdk_tool(name: &str) -> Result<PathBuf, String> {
    if let Some(java_home) = env::var_os("JAVA_HOME") {
        let candidate = PathBuf::from(java_home).join("bin").join(name);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }
    find_in_path(name).ok_or_else(|| {
        format!("JDK tool '{name}' not found. Set JAVA_HOME or add JDK bin/ to PATH.")
    })
}

pub(crate) fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

struct KotlinHome {
    stdlib: PathBuf,
    compiler_jar: Option<PathBuf>,
    compose_plugin: Option<PathBuf>,
    serialization_plugin: Option<PathBuf>,
    compiler_plugins: BTreeMap<String, PathBuf>,
    fingerprint: String,
}

fn resolve_kotlin_home(kotlinc: &Path) -> Result<KotlinHome, String> {
    let canonical = fs::canonicalize(kotlinc)
        .map_err(|e| format!("failed to canonicalize {}: {e}", kotlinc.display()))?;
    let bin_dir = canonical
        .parent()
        .ok_or_else(|| "Could not resolve kotlinc bin directory".to_string())?;
    let home_dir = bin_dir
        .parent()
        .ok_or_else(|| "Could not resolve kotlinc home directory".to_string())?;
    let lib_dir = home_dir.join("lib");
    let stdlib = lib_dir.join("kotlin-stdlib.jar");
    if !stdlib.is_file() {
        return Err(format!(
            "kotlin-stdlib.jar not found next to kotlinc at {}",
            stdlib.display()
        ));
    }
    let compiler_candidate = lib_dir.join("kotlin-compiler.jar");
    let compiler_jar = compiler_candidate.is_file().then_some(compiler_candidate);
    let compiler_plugins = crate::plugins::discover_kotlinc_plugins(&lib_dir);
    let compose_plugin = compiler_plugins.get("compose").cloned();
    let serialization_plugin = compiler_plugins.get("serialization").cloned();
    let build_txt = fs::read_to_string(home_dir.join("build.txt"))
        .unwrap_or_else(|_| stdlib.display().to_string());
    Ok(KotlinHome {
        stdlib,
        compiler_jar,
        compose_plugin,
        serialization_plugin,
        compiler_plugins,
        fingerprint: build_txt.trim().to_string(),
    })
}

type VersionKey = (Vec<u32>, u8, u32);

fn parse_version_key(name: &str, prefix: &str) -> Option<VersionKey> {
    let rest = name.strip_prefix(prefix)?;
    if rest.is_empty() {
        return None;
    }
    let (core, suffix) = match rest.split_once('-') {
        Some((c, s)) => (c, Some(s)),
        None => (rest, None),
    };
    let mut parts = Vec::new();
    for segment in core.split('.') {
        let n = segment.parse::<u32>().ok()?;
        parts.push(n);
    }
    let (tier, ext_num) = match suffix {
        None => (4u8, 0u32),
        Some(s) => {
            let low = s.to_ascii_lowercase();
            let digits: String = low
                .chars()
                .skip_while(|c| !c.is_ascii_digit())
                .take_while(|c| c.is_ascii_digit())
                .collect();
            let n = digits.parse::<u32>().unwrap_or(0);
            if low.starts_with("ext") {
                (3u8, n)
            } else if low.starts_with("rc") {
                (2u8, n)
            } else if low.starts_with("beta") {
                (1u8, n)
            } else {
                (0u8, n)
            }
        }
    };
    Some((parts, tier, ext_num))
}

pub(crate) fn pick_highest_dir(parent: &Path, prefix: &str) -> Result<Option<String>, String> {
    if !parent.is_dir() {
        return Ok(None);
    }
    let mut best: Option<(VersionKey, String)> = None;
    let entries =
        fs::read_dir(parent).map_err(|e| format!("failed to read {}: {e}", parent.display()))?;
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if !entry.path().is_dir() {
            continue;
        }
        if let Some(key) = parse_version_key(name, prefix) {
            match &best {
                Some((best_key, _)) if &key <= best_key => {}
                _ => best = Some((key, name.to_string())),
            }
        }
    }
    Ok(best.map(|(_, name)| name))
}

/// Converts any relative or dot-containing path into a normalized absolute path
/// without requiring the target file or directory to exist on disk.
pub fn absolutize_path(p: &Path) -> PathBuf {
    use std::path::Component;
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(p)
    };
    let mut normalized = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::Prefix(pref) => normalized.push(pref.as_os_str()),
            Component::RootDir => normalized.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(
                    normalized.components().next_back(),
                    Some(Component::Normal(_))
                ) {
                    normalized.pop();
                } else if !normalized.has_root() {
                    normalized.push(Component::ParentDir.as_os_str());
                }
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    if normalized.as_os_str().is_empty() {
        joined
    } else {
        normalized
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_legacy_single_module_toml() {
        let toml = r#"
        name = "hello-rbuild"
        package = "dev.rbuild.hello"
        min_sdk = 24
        target_sdk = 37
        "#;
        let ws = parse_workspace_toml(toml, Path::new("/tmp/app"), Path::new("rbuild.toml"))
            .expect("parse");
        assert_eq!(ws.modules.len(), 1);
        assert_eq!(ws.modules[0].name, "hello-rbuild");
        assert_eq!(ws.modules[0].kind, ModuleKind::App);
        assert_eq!(ws.modules[0].target, AppTarget::Phone);
    }

    #[test]
    fn parses_multi_module_phone_wear_workspace() {
        let toml = r#"
        [workspace]
        name = "companion"

        [modules.core]
        type = "library"
        package = "dev.rbuild.core"

        [modules.phone]
        type = "app"
        target = "phone"
        package = "dev.rbuild.phone"
        version_code = 100
        deps = ["core"]

        [modules.wear]
        type = "app"
        target = "wear"
        package = "dev.rbuild.wear"
        version_code = 200
        compose = true
        deps = ["core"]
        "#;
        let ws = parse_workspace_toml(toml, Path::new("/tmp/ws"), Path::new("rbuild.toml"))
            .expect("parse");
        assert_eq!(ws.name, "companion");
        assert_eq!(ws.modules.len(), 3);
        assert_eq!(ws.modules[0].kind, ModuleKind::Library);
        assert_eq!(ws.modules[1].deps, vec!["core"]);
        assert_eq!(ws.modules[2].target, AppTarget::Wear);
        assert!(ws.modules[2].compose);
    }

    #[test]
    fn parses_signing_section_and_rejects_missing_env() {
        let toml = r#"
        [workspace]
        name = "signed-app"

        [signing]
        store_file = "keys/upload.jks"
        key_alias = "upload"
        store_password_env = "RBUILD_TEST_MISSING_STORE_PASS_M8"
        key_password_env = "RBUILD_TEST_MISSING_KEY_PASS_M8"

        [modules.app]
        type = "app"
        target = "phone"
        package = "dev.rbuild.signed"
        "#;
        let ws = parse_workspace_toml(toml, Path::new("/tmp/ws"), Path::new("rbuild.toml"))
            .expect("parse");
        let signing = ws.signing.expect("signing config");
        assert_eq!(signing.store_file, Path::new("/tmp/ws/keys/upload.jks"));
        assert_eq!(signing.key_alias, "upload");
        assert_eq!(
            signing.store_password_env,
            "RBUILD_TEST_MISSING_STORE_PASS_M8"
        );
        assert_eq!(signing.key_password_env, "RBUILD_TEST_MISSING_KEY_PASS_M8");
        let err = signing.resolve().unwrap_err();
        assert!(
            err.contains("keystore not found"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn parses_flavors_and_build_types_and_resolves_variant() {
        let toml = r#"
        [workspace]
        name = "variants-demo"

        [flavors.pro]
        application_id_suffix = ".pro"
        version_name_suffix = "-pro"
        manifest_placeholders = ["appLabel=Demo Pro", "scheme=demopro"]
        build_config_fields = ["Boolean IS_PRO = true", "String API_HOST = \"https://api.pro\""]

        [build_types.staging]
        base = "release"
        application_id_suffix = ".staging"
        version_name_suffix = "-stg"
        shrink = false
        manifest_placeholders = ["appLabel=Demo Staging"]
        build_config_fields = ["String API_HOST = \"https://stg.pro\""]

        [modules.app]
        type = "app"
        target = "phone"
        package = "dev.rbuild.demo"
        version_name = "1.0"
        "#;
        let ws = parse_workspace_toml(toml, Path::new("/tmp/ws"), Path::new("rbuild.toml"))
            .expect("parse");
        let v = resolve_variant(&ws, &ws.modules[0], "staging", Some("pro")).expect("variant");
        assert_eq!(v.label(), "proStaging");
        assert_eq!(v.base_build_type, BuildType::Release);
        assert_eq!(v.application_id, "dev.rbuild.demo.pro.staging");
        assert_eq!(v.version_name, "1.0-pro-stg");
        assert!(!v.shrink_default);
        assert_eq!(
            v.manifest_placeholders,
            vec![
                ("appLabel".to_string(), "Demo Staging".to_string()),
                ("scheme".to_string(), "demopro".to_string()),
            ]
        );
        assert_eq!(v.build_config_fields.len(), 2);
        assert_eq!(v.build_config_fields[0].name, "IS_PRO");
        assert_eq!(v.build_config_fields[1].value, "\"https://stg.pro\"");
    }

    #[test]
    fn absolutize_path_removes_relative_and_dot_segments() {
        let dot = absolutize_path(Path::new("."));
        assert!(dot.is_absolute());
        assert_eq!(dot, env::current_dir().unwrap());

        let rel = absolutize_path(Path::new("./out/work/../work/BuildConfig.kt"));
        assert!(rel.is_absolute());
        assert!(rel.ends_with("out/work/BuildConfig.kt"));
        assert!(!rel.to_string_lossy().contains("/./"));
        assert!(!rel.to_string_lossy().contains(".."));

        let abs = absolutize_path(Path::new("/a/b/../c/./d.kt"));
        assert_eq!(abs, PathBuf::from("/a/c/d.kt"));
    }

    #[test]
    fn parses_c_stl_and_defaults_to_static() {
        let def_ws = parse_workspace_toml(
            "name = \"app\"\npackage = \"com.example.stl\"\n",
            Path::new("/tmp/stl"),
            Path::new("rbuild.toml"),
        )
        .unwrap();
        assert_eq!(def_ws.modules[0].c_stl, CppStl::Static);

        let shared_ws = parse_workspace_toml(
            "name = \"app\"\npackage = \"com.example.stl\"\nc_stl = \"c++_shared\"\n",
            Path::new("/tmp/stl"),
            Path::new("rbuild.toml"),
        )
        .unwrap();
        assert_eq!(shared_ws.modules[0].c_stl, CppStl::Shared);

        let none_ws = parse_workspace_toml(
            "name = \"app\"\npackage = \"com.example.stl\"\nndk_stl = \"none\"\n",
            Path::new("/tmp/stl"),
            Path::new("rbuild.toml"),
        )
        .unwrap();
        assert_eq!(none_ws.modules[0].c_stl, CppStl::None);

        assert!(parse_workspace_toml(
            "name = \"app\"\npackage = \"com.example.stl\"\nc_stl = \"gnustl_static\"\n",
            Path::new("/tmp/stl"),
            Path::new("rbuild.toml"),
        )
        .is_err());
    }

    #[test]
    fn parses_bytecode_transforms_in_rbuild_toml() {
        let ws = parse_workspace_toml(
            "name = \"app\"\npackage = \"com.example.hilt\"\nbytecode_transforms = [\"hilt\"]\nview_binding = true\n",
            Path::new("/tmp/hilt"),
            Path::new("rbuild.toml"),
        )
        .unwrap();
        assert_eq!(ws.modules[0].bytecode_transforms, vec!["hilt".to_string()]);
        assert!(ws.modules[0].view_binding);
    }
}
