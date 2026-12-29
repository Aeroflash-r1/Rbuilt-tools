mod aab;
mod aar;
mod adb;
mod bytecode;
mod cas;
mod class_abi;
mod codegen;
mod config;
mod d8_batch;
mod deflate;
mod gradle_import;
mod init;
mod json;
mod ksp;
mod kt_daemon;
mod lock;
mod manifest;
mod manifest_merge;
mod ndk;
mod pipeline;
mod plugins;
mod resolver;
mod test_runner;
mod timings;
mod ui;
mod update;
mod versions;
mod view_binding;
mod watch;
mod workspace;
mod zip_append;

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use adb::{install_apk, launch_app};
use cas::{CasCache, RemoteCasConfig};
use config::{
    discover_toolchain, discover_toolchain_for, load_workspace, resolve_project_sdk_requirements,
    resolve_variant, BuildType, CliOverrides, ModuleKind, SigningConfig, Toolchain,
    WorkspaceConfig,
};
use d8_batch::{d8_daemon_status, ensure_d8_daemon_running, stop_d8_daemon};
use gradle_import::{import_gradle_project, import_warning_changes_apk};
use init::{init_project, InitOptions};
use ksp::{ksp_daemon_status, stop_ksp_daemon};
use kt_daemon::{daemon_status, ensure_daemon_running, stop_daemon};
use manifest::validate_manifest;
use pipeline::{build_workspace_target, BuildOptions, BuildResult};
use resolver::{resolve_dependencies_with_excludes_require, VariantPlatform};
use test_runner::run_unit_tests;
use timings::write_chrome_trace;
use watch::snapshot_workspace;
use workspace::{resolve_build_order, validate_workspace_policies};

const VERSION: &str = env!("CARGO_PKG_VERSION");

struct CliArgs {
    cmd: String,
    sub_arg: Option<String>,
    project_dir: PathBuf,
    module: Option<String>,
    out_dir: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    clean_shared_cache: bool,
    update_check: bool,
    versions_file: Option<PathBuf>,
    build_type: BuildType,
    build_type_name: Option<String>,
    flavor: Option<String>,
    compose_reports: Option<PathBuf>,
    timings_path: Option<PathBuf>,
    bundle: bool,
    shrink: Option<bool>,
    no_cache: bool,
    no_daemon: bool,
    allow_hooks: bool,
    require_checksums: bool,
    offline: bool,
    remote_cache: Option<String>,
    remote_cache_push: bool,
    force: bool,
    init_phone: bool,
    init_wear: bool,
    init_compose: bool,
    init_package: Option<String>,
    init_name: Option<String>,
    run_tests: bool,
    do_install: bool,
    max_cycles: Option<usize>,
    ks: Option<PathBuf>,
    ks_alias: Option<String>,
    ks_pass_env: Option<String>,
    key_pass_env: Option<String>,
    json_output: bool,
    profile: bool,
    overrides: CliOverrides,
}

fn print_usage() {
    let st = ui::Style::stderr();
    eprintln!(
        "{}",
        st.banner(
            &format!("rbuild {VERSION}"),
            "pure-Rust Android & Wear OS build system"
        )
    );
    eprintln!("{}", st.rule());

    eprintln!("\n{}", st.section("Build & Run"));
    let build_cmds = [
        (
            "build",
            "[dir] [options]",
            "Build APK or AAB for target app",
        ),
        (
            "watch",
            "[dir] [options]",
            "Rebuild automatically on file changes",
        ),
        (
            "install",
            "[dir] [options]",
            "Build and install APK via adb",
        ),
        ("run", "[dir] [options]", "Build, install, and launch app"),
        ("test", "[dir] [options]", "Run fast local JVM unit tests"),
        (
            "clean",
            "[dir] [--cache] [--shared-cache]",
            "Remove build outputs, project cache, or shared cache",
        ),
    ];
    for (cmd, args, desc) in build_cmds {
        eprintln!(
            "  {}  {} {}",
            st.bold(&format!("{cmd:<13}")),
            st.dim(&format!("{args:<24}")),
            desc
        );
    }

    eprintln!("\n{}", st.section("Inspect & Toolchain"));
    let inspect_cmds = [
        (
            "check",
            "[dir] [--module <name>]",
            "Validate workspace and manifest rules",
        ),
        (
            "graph",
            "[dir] [--module <name>]",
            "Show module dependency tree & variants",
        ),
        (
            "deps",
            "[dir] [--offline]",
            "Resolve and lock external Maven artifacts",
        ),
        (
            "plugins",
            "[dir] [--module <name>]",
            "Inspect compiler plugins & compat matrix",
        ),
        (
            "plugin-new",
            "<name> [dir] [--force]",
            "Scaffold a declarative plugin pack",
        ),
        (
            "daemon",
            "<start|status|stop>",
            "Manage warm Kotlin, D8 & KSP JVM daemons",
        ),
        (
            "doctor",
            "[--json]",
            "Diagnose SDK, NDK, JDK, and host tuning",
        ),
        (
            "update",
            "[--check] [--versions-file <path>]",
            "Check or update Android SDK tools and version defaults",
        ),
        ("version", "", "Show rbuild version and host target"),
    ];
    for (cmd, args, desc) in inspect_cmds {
        eprintln!(
            "  {}  {} {}",
            st.bold(&format!("{cmd:<13}")),
            st.dim(&format!("{args:<24}")),
            desc
        );
    }

    eprintln!("\n{}", st.section("Project Setup"));
    eprintln!(
        "  {}  {}",
        st.bold(&format!("{:<13}", "init")),
        st.dim("[dir] [--phone] [--wear] [--compose] [--package <pkg>] [--name <name>] [--force]")
    );
    eprintln!(
        "  {}  {} {}",
        st.bold(&format!("{:<13}", "import-gradle")),
        st.dim(&format!("{:<24}", "[dir] [--force]")),
        st.dim("Import existing Gradle Android workspace")
    );

    eprintln!("\n{}", st.section("Common Build Options"));
    let flags = [
        (
            "--module, -m <name>",
            "Target a specific app or library module",
        ),
        ("--flavor <name>", "Product flavor from [flavors.<name>]"),
        (
            "--build-type <name>",
            "debug, release, or custom [build_types.<name>]",
        ),
        ("--release / --debug", "Select release or debug build type"),
        ("--bundle | --aab", "Assemble an Android App Bundle (.aab)"),
        (
            "--shrink | --no-shrink",
            "Enable or disable R8 shrinking & resource shrinking",
        ),
        (
            "--offline",
            "Forbid network access; use rbuild.lock & shared cache (RBUILD_OFFLINE=1)",
        ),
        (
            "--no-daemon | --no-cache",
            "Bypass persistent JVM daemons or action CAS cache",
        ),
        (
            "--allow-hooks",
            "Allow project-defined & project-local plugin shell hooks / transforms",
        ),
        (
            "--require-checksums",
            "Fail if any artifact lacks a verifiable checksum (RBUILD_REQUIRE_CHECKSUMS=1)",
        ),
        (
            "--remote-cache <url>",
            "HTTPS remote CAS base URL; HTTP only on loopback (RBUILD_REMOTE_CACHE)",
        ),
        (
            "--remote-cache-push",
            "Upload local CAS misses to remote CAS",
        ),
        (
            "--compose-reports <dir>",
            "Emit Compose compiler stability reports",
        ),
        ("--timings <path>", "Write Chrome Trace Event JSON profile"),
        (
            "--profile",
            "Print per-stage/category timings, cache hits, and memory metrics",
        ),
        ("--out <dir>", "Override output directory (default: ./out)"),
        (
            "--check",
            "For `update`: only report available SDK/tool updates",
        ),
        (
            "--versions-file <path>",
            "For `update`: versions.toml path (default: user config)",
        ),
    ];
    for (flag, desc) in flags {
        eprintln!("  {}  {}", st.accent(&format!("{flag:<25}")), desc);
    }

    eprintln!("\n{}", st.section("Signing & Toolchain Overrides"));
    let sys_flags = [
        (
            "--ks <path>",
            "Release keystore file (with --ks-alias <alias>)",
        ),
        (
            "--ks-pass-env <VAR>",
            "Env var for store password (default: RBUILD_STORE_PASSWORD)",
        ),
        (
            "--key-pass-env <VAR>",
            "Env var for key password (default: RBUILD_KEY_PASSWORD)",
        ),
        (
            "--sdk <path>",
            "Android SDK root (overrides ANDROID_SDK_ROOT)",
        ),
        (
            "--ndk <path>",
            "Android NDK root (overrides ANDROID_NDK_HOME)",
        ),
        (
            "--build-tools <ver>",
            "Build-tools version (overrides auto-pick)",
        ),
        (
            "--platform <name>",
            "Platform name, e.g. android-37.2 (overrides auto-pick)",
        ),
        (
            "--kotlinc <path>",
            "Path to kotlinc binary (overrides KOTLINC / PATH)",
        ),
    ];
    for (flag, desc) in sys_flags {
        eprintln!("  {}  {}", st.accent(&format!("{flag:<25}")), desc);
    }
}

fn parse_args(args: &[String]) -> Result<CliArgs, String> {
    let help_first = args.first().is_some_and(|a| a == "-h" || a == "--help");
    let cmd = match args.first() {
        Some(_) if help_first => "help".to_string(),
        Some(a) => a.clone(),
        None => return Err("Missing command.".to_string()),
    };
    let mut sub_arg = None;
    let mut project_dir = PathBuf::from(".");
    let mut module = None;
    let mut out_dir = None;
    let mut cache_dir = None;
    let mut clean_shared_cache = false;
    let mut update_check = false;
    let mut versions_file = None;
    let mut build_type = BuildType::Debug;
    let mut build_type_name = None;
    let mut flavor = None;
    let mut compose_reports = None;
    let mut timings_path = None;
    let mut bundle = false;
    let mut shrink = None;
    let mut no_cache = false;
    let mut no_daemon = false;
    let mut allow_hooks = env::var("RBUILD_ALLOW_HOOKS").is_ok_and(|v| v == "1" || v == "true");
    let mut require_checksums =
        env::var("RBUILD_REQUIRE_CHECKSUMS").is_ok_and(|v| v == "1" || v == "true");
    let mut offline = env::var("RBUILD_OFFLINE").is_ok_and(|v| v == "1" || v == "true");
    let mut remote_cache = env::var("RBUILD_REMOTE_CACHE")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut remote_cache_push =
        env::var("RBUILD_REMOTE_CACHE_PUSH").is_ok_and(|v| v == "1" || v == "true");
    let mut force = false;
    let mut init_phone = false;
    let mut init_wear = false;
    let mut init_compose = false;
    let mut init_package = None;
    let mut init_name = None;
    let mut run_tests = false;
    let mut do_install = false;
    let mut max_cycles = None;
    let mut ks = None;
    let mut ks_alias = None;
    let mut ks_pass_env = None;
    let mut key_pass_env = None;
    let mut json_output = false;
    let mut profile = false;
    let mut overrides = CliOverrides::default();
    let mut positional_taken = false;

    let mut i = if help_first { 2 } else { 1 };
    while i < args.len() {
        match args[i].as_str() {
            "--module" | "-m" => {
                i += 1;
                module = Some(args.get(i).ok_or("--module requires a name")?.clone());
            }
            "--flavor" => {
                i += 1;
                flavor = Some(args.get(i).ok_or("--flavor requires a name")?.clone());
            }
            "--build-type" => {
                i += 1;
                build_type_name = Some(args.get(i).ok_or("--build-type requires a name")?.clone());
            }
            "--compose-reports" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or("--compose-reports requires a directory")?;
                compose_reports = Some(PathBuf::from(v));
            }
            "--timings" => {
                i += 1;
                let v = args.get(i).ok_or("--timings requires a JSON file path")?;
                timings_path = Some(PathBuf::from(v));
            }
            "--release" => {
                build_type = BuildType::Release;
                build_type_name = Some("release".to_string());
            }
            "--debug" => {
                build_type = BuildType::Debug;
                build_type_name = Some("debug".to_string());
            }
            "--bundle" | "--aab" => bundle = true,
            "--shrink" | "--r8" => shrink = Some(true),
            "--no-shrink" => shrink = Some(false),
            "--no-cache" => no_cache = true,
            "--no-daemon" => no_daemon = true,
            "--allow-hooks" => allow_hooks = true,
            "--require-checksums" => require_checksums = true,
            "--offline" => offline = true,
            "--remote-cache" => {
                i += 1;
                remote_cache = Some(
                    args.get(i)
                        .ok_or("--remote-cache requires a base URL")?
                        .clone(),
                );
            }
            "--remote-cache-push" => remote_cache_push = true,
            "--force" => force = true,
            "--phone" => init_phone = true,
            "--wear" => init_wear = true,
            "--compose" => init_compose = true,
            "--package" => {
                i += 1;
                init_package = Some(
                    args.get(i)
                        .ok_or("--package requires a package name")?
                        .clone(),
                );
            }
            "--name" => {
                i += 1;
                init_name = Some(args.get(i).ok_or("--name requires a project name")?.clone());
            }
            "--test" => run_tests = true,
            "--install" => do_install = true,
            "--json" => json_output = true,
            "--profile" => profile = true,
            "--cache" => {}
            "--shared-cache" => clean_shared_cache = true,
            "--check" => update_check = true,
            "--versions-file" => {
                i += 1;
                let v = args.get(i).ok_or("--versions-file requires a path")?;
                versions_file = Some(PathBuf::from(v));
            }
            "--max-cycles" => {
                i += 1;
                let v = args.get(i).ok_or("--max-cycles requires a number")?;
                let n = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --max-cycles value '{v}'"))?;
                max_cycles = Some(n);
            }
            "--ks" => {
                i += 1;
                let v = args.get(i).ok_or("--ks requires a keystore path")?;
                ks = Some(PathBuf::from(v));
            }
            "--ks-alias" => {
                i += 1;
                ks_alias = Some(args.get(i).ok_or("--ks-alias requires an alias")?.clone());
            }
            "--ks-pass-env" => {
                i += 1;
                ks_pass_env = Some(
                    args.get(i)
                        .ok_or("--ks-pass-env requires an env var name")?
                        .clone(),
                );
            }
            "--key-pass-env" => {
                i += 1;
                key_pass_env = Some(
                    args.get(i)
                        .ok_or("--key-pass-env requires an env var name")?
                        .clone(),
                );
            }
            "--cache-dir" => {
                i += 1;
                let v = args.get(i).ok_or("--cache-dir requires a directory")?;
                cache_dir = Some(PathBuf::from(v));
            }
            "--out" => {
                i += 1;
                let v = args.get(i).ok_or("--out requires a directory")?;
                out_dir = Some(PathBuf::from(v));
            }
            "--sdk" => {
                i += 1;
                let v = args.get(i).ok_or("--sdk requires a path")?;
                overrides.sdk_root = Some(PathBuf::from(v));
            }
            "--ndk" => {
                i += 1;
                let v = args.get(i).ok_or("--ndk requires a path")?;
                overrides.ndk_dir = Some(PathBuf::from(v));
            }
            "--build-tools" => {
                i += 1;
                let v = args.get(i).ok_or("--build-tools requires a version")?;
                overrides.build_tools = Some(v.clone());
            }
            "--platform" => {
                i += 1;
                let v = args
                    .get(i)
                    .ok_or("--platform requires a name (e.g. android-37.2)")?;
                overrides.platform = Some(v.clone());
            }
            "--kotlinc" => {
                i += 1;
                let v = args.get(i).ok_or("--kotlinc requires a path")?;
                overrides.kotlinc = Some(PathBuf::from(v));
            }
            "-h" | "--help" => {
                return Ok(CliArgs {
                    cmd: "help".to_string(),
                    sub_arg,
                    project_dir,
                    module,
                    out_dir,
                    cache_dir,
                    clean_shared_cache,
                    update_check,
                    versions_file,
                    build_type,
                    build_type_name,
                    flavor,
                    compose_reports,
                    timings_path,
                    bundle,
                    shrink,
                    no_cache,
                    no_daemon,
                    allow_hooks,
                    require_checksums,
                    offline,
                    remote_cache,
                    remote_cache_push,
                    force,
                    init_phone,
                    init_wear,
                    init_compose,
                    init_package,
                    init_name,
                    run_tests,
                    do_install,
                    max_cycles,
                    ks,
                    ks_alias,
                    ks_pass_env,
                    key_pass_env,
                    json_output,
                    profile,
                    overrides,
                });
            }
            flag if flag.starts_with('-') => {
                return Err(format!("Unknown flag: {flag}"));
            }
            pos => {
                if (cmd == "daemon" || cmd == "plugin-new") && sub_arg.is_none() {
                    sub_arg = Some(pos.to_string());
                } else if positional_taken {
                    return Err(format!("Unexpected argument: {pos}"));
                } else {
                    project_dir = PathBuf::from(pos);
                    positional_taken = true;
                }
            }
        }
        i += 1;
    }

    Ok(CliArgs {
        cmd,
        sub_arg,
        project_dir,
        module,
        out_dir,
        cache_dir,
        clean_shared_cache,
        update_check,
        versions_file,
        build_type,
        build_type_name,
        flavor,
        compose_reports,
        timings_path,
        bundle,
        shrink,
        no_cache,
        no_daemon,
        allow_hooks,
        require_checksums,
        offline,
        remote_cache,
        remote_cache_push,
        force,
        init_phone,
        init_wear,
        init_compose,
        init_package,
        init_name,
        run_tests,
        do_install,
        max_cycles,
        ks,
        ks_alias,
        ks_pass_env,
        key_pass_env,
        json_output,
        profile,
        overrides,
    })
}

fn build_signing_override(cli: &CliArgs) -> Result<Option<SigningConfig>, String> {
    match &cli.ks {
        Some(store_file) => {
            let key_alias = cli
                .ks_alias
                .clone()
                .ok_or_else(|| "--ks requires --ks-alias <alias>".to_string())?;
            Ok(Some(SigningConfig {
                store_file: store_file.clone(),
                key_alias,
                store_password_env: cli
                    .ks_pass_env
                    .clone()
                    .unwrap_or_else(|| "RBUILD_STORE_PASSWORD".to_string()),
                key_password_env: cli
                    .key_pass_env
                    .clone()
                    .unwrap_or_else(|| "RBUILD_KEY_PASSWORD".to_string()),
            }))
        }
        None => {
            if cli.ks_alias.is_some() || cli.ks_pass_env.is_some() || cli.key_pass_env.is_some() {
                return Err(
                    "signing flags (--ks-alias/--ks-pass-env/--key-pass-env) require --ks <path>"
                        .to_string(),
                );
            }
            Ok(None)
        }
    }
}

fn make_variant_opts<'a>(
    ws: &WorkspaceConfig,
    target_name: &str,
    cli: &'a CliArgs,
    signing_override: Option<&'a SigningConfig>,
    bundle: bool,
) -> Result<(BuildOptions<'a>, String), String> {
    let module = ws
        .modules
        .iter()
        .find(|m| m.name == target_name)
        .ok_or_else(|| format!("module '{target_name}' not found"))?;
    let bt_name = cli
        .build_type_name
        .as_deref()
        .unwrap_or_else(|| cli.build_type.as_str());
    let variant = resolve_variant(ws, module, bt_name, cli.flavor.as_deref())?;
    let shrink = cli.shrink.unwrap_or(variant.shrink_default);
    let opts = BuildOptions {
        build_type: variant.base_build_type,
        build_type_name: Some(bt_name),
        flavor: cli.flavor.as_deref(),
        bundle,
        shrink,
        use_daemon: !cli.no_daemon,
        offline: cli.offline,
        signing_override,
        compose_reports_dir: cli.compose_reports.as_deref(),
        allow_hooks: cli.allow_hooks,
        require_checksums: cli.require_checksums,
    };
    Ok((opts, variant.label()))
}

fn build_cas_cache(cache_root: PathBuf, cli: &CliArgs) -> CasCache {
    let remote = cli.remote_cache.as_ref().map(|url| RemoteCasConfig {
        base_url: url.clone(),
        push: cli.remote_cache_push,
        offline: cli.offline,
    });
    CasCache::new(cache_root, !cli.no_cache).with_remote(remote)
}

fn slowest_stage(stages: &[pipeline::StageReport]) -> Option<(&str, Duration)> {
    stages
        .iter()
        .max_by_key(|s| s.duration)
        .map(|s| (s.label.as_str(), s.duration))
}

fn print_build_summary(
    _target_name: &str,
    _variant_label: &str,
    _opts: BuildOptions<'_>,
    _tc: &Toolchain,
    cas: &CasCache,
    res: &BuildResult,
    profile: bool,
) {
    let hits = res.stages.iter().filter(|s| s.cache_hit).count();
    ui::print_warnings(&res.warnings);
    let mut badges = Vec::new();
    let v2 = res
        .verify_output
        .contains("scheme (APK Signature Scheme v2): true");
    let v3 = res
        .verify_output
        .contains("scheme (APK Signature Scheme v3): true");
    if v2 && v3 {
        badges.push("Signed v2+v3");
    } else if res.verify_output.contains("Verifies") {
        badges.push("Verified");
    } else if res.verify_output.contains("jar verified") {
        badges.push("JAR verified");
    }
    if res
        .stages
        .iter()
        .any(|s| s.label.starts_with("zipalign (16k)"))
    {
        badges.push("16 KB aligned");
    }
    ui::print_build_footer(
        &res.artifact_path,
        res.artifact_bytes,
        res.total_duration,
        hits,
        res.stages.len(),
        &badges.join(" · "),
        &res.application_id,
        slowest_stage(&res.stages),
    );
    if profile {
        timings::print_build_profile(res, cas.root());
    }
    if let Ok(freed) = cas::prune_shared_cache() {
        if freed > 0 {
            let st = ui::Style::stderr();
            eprintln!(
                "    {} {}",
                st.dim("pruned"),
                st.dim(&format!("{} from shared cache", ui::fmt_bytes(freed)))
            );
        }
    }
}

fn print_module_tree(
    ws: &WorkspaceConfig,
    mod_name: &str,
    prefix: &str,
    is_last: bool,
    is_root: bool,
) {
    let Some(m) = ws.modules.iter().find(|m| m.name == mod_name) else {
        return;
    };
    let st = ui::Style::stdout();
    let kind_tag = match m.kind {
        ModuleKind::App => "app",
        ModuleKind::Library => "lib",
    };
    let connector = if is_root {
        ""
    } else if is_last {
        "└─ "
    } else {
        "├─ "
    };
    let compose_tag = if m.compose { ", compose" } else { "" };
    let ksp_tag = if m.ksp_deps.is_empty() {
        String::new()
    } else {
        format!(", {} ksp", m.ksp_deps.len())
    };
    let parcelize_tag = if m.parcelize { ", parcelize" } else { "" };
    let vb_tag = if m.view_binding { ", view-binding" } else { "" };
    let gs_tag = if m.google_services || m.google_services_json.is_some() {
        ", google-services"
    } else {
        ""
    };
    let meta = format!(
        "[{kind_tag}, {:?}, v{}{compose_tag}{parcelize_tag}{vb_tag}{gs_tag}, {} ext{ksp_tag}]",
        m.target,
        m.version_code,
        m.external_deps.len()
    );
    println!(
        "{}{}{}",
        st.dim(&format!("{prefix}{connector}")),
        st.accent(&format!(":{mod_name}")),
        st.dim(&format!(" {meta}"))
    );
    let child_prefix = if is_root {
        prefix.to_string()
    } else if is_last {
        format!("{prefix}   ")
    } else {
        format!("{prefix}│  ")
    };
    for (idx, dep) in m.deps.iter().enumerate() {
        let last = idx + 1 == m.deps.len();
        print_module_tree(ws, dep, &child_prefix, last, false);
    }
}

fn default_cache_dir(project_dir: &Path) -> PathBuf {
    env::var_os("RBUILD_CACHE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| project_dir.join(".rbuild-cache"))
}

fn run() -> Result<(), String> {
    let raw_args: Vec<String> = env::args().skip(1).collect();
    if raw_args.is_empty() {
        print_usage();
        return Ok(());
    }
    let clean_cache = raw_args.iter().any(|a| a == "--cache");
    let cli = parse_args(&raw_args)?;
    if cli.require_checksums {
        // Propagate to host-side resolutions (KSP processors, compiler
        // plugins, unit tests) that share this process's resolver.
        env::set_var("RBUILD_REQUIRE_CHECKSUMS", "1");
    }

    match cli.cmd.as_str() {
        "help" => {
            print_usage();
            Ok(())
        }
        "version" | "--version" | "-V" => {
            let st = ui::Style::stdout();
            println!(
                "{} {}",
                st.brand(&format!("rbuild {VERSION}")),
                st.dim(&format!("({}/{})", env::consts::OS, env::consts::ARCH))
            );
            Ok(())
        }
        "doctor" => {
            let tc = discover_toolchain(&cli.overrides)?;
            let eco = versions::ecosystem_versions();
            let cpu_workers = versions::cpu_worker_count(8);
            let jvm_heap = versions::jvm_heap_arg();
            let ram_mb = versions::detect_total_ram_mb();
            let mem_budget = versions::memory_budget();
            let versions_info = plugins::probe_toolchain_versions(&tc);
            let ws_opt = if cli.project_dir.join("rbuild.toml").is_file() {
                load_workspace(&cli.project_dir).ok()
            } else {
                None
            };
            let checks = plugins::evaluate_compatibility(
                &tc,
                &versions_info,
                ws_opt.as_ref(),
                ws_opt.as_ref().map(|_| cli.project_dir.as_path()),
                cli.module.as_deref(),
            );
            let ndk_probe = tc.ndk_dir.as_deref().map(ndk::probe_ndk);
            if cli.json_output {
                fn esc(s: &str) -> String {
                    s.replace('\\', "\\\\")
                        .replace('"', "\\\"")
                        .replace('\n', "\\n")
                        .replace('\r', "")
                }
                let ram_json = ram_mb
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "null".to_string());
                let ov_json = eco
                    .override_source
                    .as_ref()
                    .map(|p| format!("\"{}\"", esc(&p.display().to_string())))
                    .unwrap_or_else(|| "null".to_string());
                let ndk_json = tc
                    .ndk_dir
                    .as_ref()
                    .map(|p| format!("\"{}\"", esc(&p.display().to_string())))
                    .unwrap_or_else(|| "null".to_string());
                let ndk_rev_json = ndk_probe
                    .as_ref()
                    .and_then(|p| p.revision.as_ref())
                    .map(|r| format!("\"{}\"", esc(r)))
                    .unwrap_or_else(|| "null".to_string());
                let ndk_tag_json = ndk_probe
                    .as_ref()
                    .and_then(|p| p.selected_tag.as_ref())
                    .map(|t| format!("\"{}\"", esc(t)))
                    .unwrap_or_else(|| "null".to_string());
                let ndk_compat_json = ndk_probe
                    .as_ref()
                    .map(|p| match &p.host_compat {
                        ndk::NdkHostCompat::Compatible => "\"compatible\"",
                        ndk::NdkHostCompat::TermuxGlibcBinary { .. } => "\"termux_glibc\"",
                        ndk::NdkHostCompat::ArchMismatch { .. } => "\"arch_mismatch\"",
                        ndk::NdkHostCompat::MissingPrebuilt => "\"missing_prebuilt\"",
                    })
                    .unwrap_or("null");
                let mut checks_json = String::from("[");
                for (idx, c) in checks.iter().enumerate() {
                    if idx > 0 {
                        checks_json.push(',');
                    }
                    let lvl = match c.level {
                        plugins::CompatLevel::Pass => "pass",
                        plugins::CompatLevel::Warn => "warn",
                        plugins::CompatLevel::Fail => "fail",
                    };
                    checks_json.push_str(&format!(
                        "{{\"level\":\"{lvl}\",\"area\":\"{}\",\"message\":\"{}\"}}",
                        esc(&c.area),
                        esc(&c.message)
                    ));
                }
                checks_json.push(']');
                let shared_cache = cas::shared_cache_dir();
                let avail_json = mem_budget
                    .available_mb
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "null".to_string());
                println!(
                    "{{\"version\":\"{}\",\"os\":\"{}\",\"arch\":\"{}\",\"cpu_workers\":{cpu_workers},\"jvm_heap\":\"{}\",\"total_ram_mb\":{ram_json},\"available_ram_mb\":{avail_json},\"memory_mode\":\"{}\",\"parallel_stages\":{},\"ksp_daemon\":{},\"d8_threads\":{},\"shared_cache\":\"{}\",\"versions_override\":{ov_json},\"sdk_root\":\"{}\",\"build_tools\":\"{}\",\"platform\":\"{}\",\"kotlinc\":\"{}\",\"r8\":\"{}\",\"r8_supports_resources\":{},\"aapt2\":\"{}\",\"ndk\":{ndk_json},\"ndk_revision\":{ndk_rev_json},\"ndk_prebuilt\":{ndk_tag_json},\"ndk_host_compat\":{ndk_compat_json},\"compat_checks\":{checks_json}}}",
                    esc(VERSION),
                    esc(env::consts::OS),
                    esc(env::consts::ARCH),
                    esc(&jvm_heap),
                    mem_budget.mode.as_str(),
                    mem_budget.parallel_stages,
                    mem_budget.ksp_daemon,
                    mem_budget.d8_threads,
                    esc(&shared_cache.display().to_string()),
                    esc(&tc.sdk_root.display().to_string()),
                    esc(&tc.build_tools_version),
                    esc(&tc.platform_name),
                    esc(&tc.kotlinc_fingerprint),
                    esc(&versions_info.r8_raw),
                    versions_info.r8_supports_resources,
                    esc(&versions_info.aapt2_raw),
                );
                return Ok(());
            }

            let st = ui::Style::stdout();
            let kv = |k: &str, v: &str| {
                println!("  {}  {}", st.dim(&format!("{k:<15}")), v);
            };
            println!(
                "{}",
                st.banner(
                    &format!("rbuild {VERSION} doctor"),
                    "environment & toolchain diagnostics"
                )
            );
            println!("{}", st.rule());

            println!("\n{}", st.section("Host & Cache"));
            kv(
                "host",
                &format!(
                    "{}/{} ({cpu_workers} workers, heap {jvm_heap}{})",
                    env::consts::OS,
                    env::consts::ARCH,
                    ram_mb.map(|m| format!(", RAM {m} MiB")).unwrap_or_default()
                ),
            );
            kv("memory budget", &mem_budget.summary());
            kv(
                "shared cache",
                &format!("{} (m2 + dex)", cas::shared_cache_dir().display()),
            );
            kv(
                "versions cfg",
                &eco.override_source
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| {
                        format!(
                            "built-in defaults (jvm={}, target_sdk={}, ksp2={})",
                            eco.jvm_target, eco.default_target_sdk, eco.ksp2_version
                        )
                    }),
            );

            println!("\n{}", st.section("Android SDK & Build Tools"));
            kv("sdk root", &tc.sdk_root.display().to_string());
            kv(
                "build tools",
                &format!(
                    "{} ({})",
                    tc.build_tools_version,
                    tc.build_tools_dir.display()
                ),
            );
            kv(
                "platform",
                &format!("{} ({})", tc.platform_name, tc.android_jar.display()),
            );
            kv(
                "aapt2",
                &format!(
                    "{}  {}",
                    tc.aapt2.display(),
                    st.dim(&format!("({})", versions_info.aapt2_raw))
                ),
            );
            kv("d8", &tc.d8.display().to_string());
            kv(
                "r8 (d8.jar)",
                &tc.d8_jar
                    .as_ref()
                    .map(|p| {
                        format!(
                            "{}  {}",
                            p.display(),
                            st.dim(&format!("({})", versions_info.r8_raw))
                        )
                    })
                    .unwrap_or_else(|| st.warn("not found")),
            );
            kv("zipalign", &tc.zipalign.display().to_string());
            kv("apksigner", &tc.apksigner.display().to_string());
            kv(
                "apksig jar",
                &tc.apksigner_jar
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| st.warn("not found")),
            );

            println!("\n{}", st.section("JVM & Kotlin Toolchain"));
            kv("java", &tc.java.display().to_string());
            kv("javac", &tc.javac.display().to_string());
            kv("jar", &tc.jar.display().to_string());
            kv("jarsigner", &tc.jarsigner.display().to_string());
            kv("keytool", &tc.keytool.display().to_string());
            kv(
                "kotlinc",
                &format!(
                    "{}  {}",
                    tc.kotlinc.display(),
                    st.dim(&format!("({})", tc.kotlinc_fingerprint))
                ),
            );
            kv("kotlin-stdlib", &tc.kotlin_stdlib.display().to_string());
            kv(
                "kt-compiler",
                &tc.kotlin_compiler_jar
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| st.warn("not found")),
            );
            kv(
                "compose-plug",
                &tc.compose_plugin
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| st.dim("not installed")),
            );
            kv(
                "serial-plug",
                &tc.serialization_plugin
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| st.dim("not installed")),
            );
            let mut plugin_names: Vec<&str> = tc
                .compiler_plugins
                .keys()
                .filter(|k| !k.ends_with(":runtime"))
                .map(|s| s.as_str())
                .collect();
            plugin_names.sort_unstable();
            kv(
                "kt-plugins",
                &format!(
                    "{} bundled ({})",
                    plugin_names.len(),
                    if plugin_names.is_empty() {
                        "none".to_string()
                    } else {
                        plugin_names.join(", ")
                    }
                ),
            );
            kv(
                "ndk",
                &match (&tc.ndk_dir, &ndk_probe) {
                    (Some(p), Some(probe)) => {
                        let rev = probe.revision.as_deref().unwrap_or("unknown");
                        let tag = probe.selected_tag.as_deref().unwrap_or("none");
                        let interp = probe
                            .clang_interp
                            .as_deref()
                            .map(|i| format!(", interp {i}"))
                            .unwrap_or_default();
                        format!("{} (rev {}, prebuilt {}{interp})", p.display(), rev, tag)
                    }
                    (Some(p), None) => p.display().to_string(),
                    (None, _) => st.dim("not found"),
                },
            );

            println!("\n{}", st.section("Compatibility Checks"));
            let mut warns = 0usize;
            let mut fails = 0usize;
            for c in &checks {
                let tag = match c.level {
                    plugins::CompatLevel::Pass => st.tag_pass("PASS"),
                    plugins::CompatLevel::Warn => {
                        warns += 1;
                        st.tag_warn("WARN")
                    }
                    plugins::CompatLevel::Fail => {
                        fails += 1;
                        st.tag_fail("FAIL")
                    }
                };
                println!("  {tag} {:<12} {}", st.bold(&c.area), c.message);
            }
            println!("\n{}", st.rule());
            let summary_icon = if fails > 0 {
                st.err("✗")
            } else if warns > 0 {
                st.warn("▲")
            } else {
                st.ok("✓")
            };
            println!(
                "  {summary_icon} Ready ({} checks, {warns} warning(s), {fails} failure(s))",
                checks.len()
            );
            Ok(())
        }
        "plugins" => {
            let tc = discover_toolchain(&cli.overrides)?;
            let ws = if cli.project_dir.join("rbuild.toml").is_file() {
                Some(load_workspace(&cli.project_dir)?)
            } else {
                None
            };
            plugins::print_plugins_command(
                &tc,
                ws.as_ref(),
                Some(&cli.project_dir),
                cli.module.as_deref(),
            )
        }
        "plugin-new" => {
            let name = cli.sub_arg.as_deref().ok_or_else(|| {
                "Usage: rbuild plugin-new <name> [project_dir] [--force]".to_string()
            })?;
            let dir = plugins::scaffold_plugin(&cli.project_dir, name, cli.force)?;
            let st = ui::Style::stdout();
            let norm = name.trim().to_ascii_lowercase();
            println!(
                "{} Created declarative plugin pack {} -> {}",
                st.ok("✓"),
                st.bold(&norm),
                st.accent(&dir.display().to_string())
            );
            println!(
                "  {} enable in rbuild.toml: compiler_plugins = [\"{}\"]",
                st.dim("hint:"),
                norm
            );
            Ok(())
        }
        "update" => {
            update::run_update(
                cli.update_check,
                cli.overrides.sdk_root.as_deref(),
                cli.versions_file.as_deref(),
                cli.offline,
            )?;
            Ok(())
        }
        "daemon" => {
            let st = ui::Style::stdout();
            let cache_root = cli
                .cache_dir
                .unwrap_or_else(|| default_cache_dir(&cli.project_dir));
            match cli.sub_arg.as_deref().unwrap_or("status") {
                "start" => {
                    let tc = discover_toolchain(&cli.overrides)?;
                    let kst = ensure_daemon_running(&tc, &cache_root)?;
                    println!(
                        "{} Kotlin daemon running {}",
                        st.ok("✓"),
                        st.dim(&format!(
                            "(pid={}, port={}, kotlin={})",
                            kst.pid, kst.port, kst.fingerprint
                        ))
                    );
                    if tc.d8_jar.is_some() {
                        let dst = ensure_d8_daemon_running(&tc, &cache_root)?;
                        println!(
                            "{} D8 daemon running     {}",
                            st.ok("✓"),
                            st.dim(&format!(
                                "(pid={}, port={}, build-tools={})",
                                dst.pid, dst.port, dst.build_tools_version
                            ))
                        );
                    }
                    Ok(())
                }
                "status" => {
                    match daemon_status(&cache_root) {
                        Some(kst) => println!(
                            "{} Kotlin daemon running {}",
                            st.tag_pass("ON"),
                            st.dim(&format!(
                                "(pid={}, port={}, kotlin={})",
                                kst.pid, kst.port, kst.fingerprint
                            ))
                        ),
                        None => println!("{} Kotlin daemon stopped", st.tag_muted("OFF")),
                    }
                    match d8_daemon_status(&cache_root) {
                        Some(dst) => println!(
                            "{} D8 daemon running     {}",
                            st.tag_pass("ON"),
                            st.dim(&format!(
                                "(pid={}, port={}, build-tools={})",
                                dst.pid, dst.port, dst.build_tools_version
                            ))
                        ),
                        None => println!("{} D8 daemon stopped", st.tag_muted("OFF")),
                    }
                    match ksp_daemon_status(&cache_root) {
                        Some(kst) => println!(
                            "{} KSP daemon running    {}",
                            st.tag_pass("ON"),
                            st.dim(&format!(
                                "(pid={}, port={}, proto={})",
                                kst.pid,
                                kst.port,
                                if kst.proto_ok { "8" } else { "?" }
                            ))
                        ),
                        None => println!("{} KSP daemon stopped", st.tag_muted("OFF")),
                    }
                    Ok(())
                }
                "stop" => {
                    let kt = stop_daemon(&cache_root)?;
                    let d8 = stop_d8_daemon(&cache_root)?;
                    let ksp = stop_ksp_daemon(&cache_root)?;
                    if kt {
                        println!("{} Kotlin daemon stopped", st.ok("✓"));
                    } else {
                        println!("{} Kotlin daemon was not running", st.dim("·"));
                    }
                    if d8 {
                        println!("{} D8 daemon stopped", st.ok("✓"));
                    } else {
                        println!("{} D8 daemon was not running", st.dim("·"));
                    }
                    if ksp {
                        println!("{} KSP daemon stopped", st.ok("✓"));
                    } else {
                        println!("{} KSP daemon was not running", st.dim("·"));
                    }
                    Ok(())
                }
                other => Err(format!(
                    "Unknown daemon action '{other}' (expected start|status|stop)"
                )),
            }
        }
        "install" | "run" => {
            let signing_override = build_signing_override(&cli)?;
            let should_launch = cli.cmd == "run";
            let ws = load_workspace(&cli.project_dir)?;
            let (req_platform, req_bt) =
                resolve_project_sdk_requirements(&ws, cli.module.as_deref());
            let tc =
                discover_toolchain_for(&cli.overrides, req_platform.as_deref(), req_bt.as_deref())?;
            let out_dir = cli
                .out_dir
                .clone()
                .unwrap_or_else(|| cli.project_dir.join("out"));
            let cache_root = cli
                .cache_dir
                .clone()
                .unwrap_or_else(|| default_cache_dir(&cli.project_dir));
            let cas = build_cas_cache(cache_root, &cli);
            let target_name = match cli.module {
                Some(ref name) => name.clone(),
                None => ws
                    .modules
                    .iter()
                    .find(|m| m.kind == ModuleKind::App)
                    .map(|m| m.name.clone())
                    .ok_or_else(|| "No app modules defined in rbuild.toml".to_string())?,
            };
            let (opts, _label) =
                make_variant_opts(&ws, &target_name, &cli, signing_override.as_ref(), false)?;
            let pkg = ws
                .modules
                .iter()
                .find(|m| m.name == target_name)
                .map(|m| m.package.clone())
                .ok_or_else(|| format!("module '{target_name}' not found"))?;
            let res = build_workspace_target(
                &ws,
                &cli.project_dir,
                &target_name,
                opts,
                &tc,
                &cas,
                &out_dir,
            )?;
            println!(
                "Built {} ({} bytes) in {:.2} s",
                res.artifact_path.display(),
                res.artifact_bytes,
                res.total_duration.as_secs_f64()
            );
            println!("{}", install_apk(&res.artifact_path)?);
            if should_launch {
                println!("{}", launch_app(&tc.aapt2, &res.artifact_path, &pkg)?);
            }
            Ok(())
        }
        "test" => {
            let ws = load_workspace(&cli.project_dir)?;
            let (req_platform, req_bt) =
                resolve_project_sdk_requirements(&ws, cli.module.as_deref());
            let tc =
                discover_toolchain_for(&cli.overrides, req_platform.as_deref(), req_bt.as_deref())?;
            let cache_root = cli
                .cache_dir
                .clone()
                .unwrap_or_else(|| default_cache_dir(&cli.project_dir));
            let cas = build_cas_cache(cache_root, &cli);
            let reports = run_unit_tests(
                &ws,
                &cli.project_dir,
                cli.module.as_deref(),
                &tc,
                &cas,
                !cli.no_daemon,
                cli.offline,
            )?;
            let st = ui::Style::stdout();
            for r in reports {
                println!(
                    "{} {} ({} class{}) passed in {}",
                    st.ok("✓"),
                    st.bold(&format!(":{}", r.module)),
                    r.test_classes,
                    if r.test_classes == 1 { "" } else { "es" },
                    ui::fmt_duration(r.duration)
                );
                for line in r.output.lines() {
                    println!("  {}", st.dim(line));
                }
            }
            Ok(())
        }
        "init" => {
            let st = ui::Style::stdout();
            let report = init_project(&InitOptions {
                project_dir: cli.project_dir.clone(),
                name: cli.init_name.clone(),
                package: cli.init_package.clone(),
                phone: cli.init_phone,
                wear: cli.init_wear,
                compose: cli.init_compose,
                force: cli.force,
            })?;
            println!(
                "{} Initialized {} ({}, {} module{}, {} files) -> {}",
                st.ok("✓"),
                st.bold(&report.project_name),
                report.package,
                report.modules.len(),
                if report.modules.len() == 1 { "" } else { "s" },
                report.files_created,
                st.accent(&report.root.display().to_string())
            );
            println!("  {} {}", st.dim("modules:"), report.modules.join(", "));
            Ok(())
        }
        "import-gradle" => {
            let st = ui::Style::stdout();
            let report = import_gradle_project(&cli.project_dir, cli.force)?;
            println!(
                "{} Imported {} module(s), {} external dep(s) -> {}",
                st.ok("✓"),
                report.modules_imported,
                report.deps_imported,
                st.accent(&report.out_path.display().to_string())
            );
            let (apk_warnings, notes): (Vec<_>, Vec<_>) = report
                .warnings
                .into_iter()
                .partition(|w| import_warning_changes_apk(w));
            for w in apk_warnings {
                println!("  {} {w}", st.tag_warn("WARN"));
            }
            let verbose = env::var("RBUILD_VERBOSE")
                .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            if verbose {
                for w in notes {
                    println!("  {} {w}", st.tag_muted("INFO"));
                }
            } else if !notes.is_empty() {
                println!(
                    "  {} {} informational note(s) folded (RBUILD_VERBOSE=1 to show)",
                    st.tag_muted("INFO"),
                    notes.len()
                );
            }
            Ok(())
        }
        "deps" => {
            let st = ui::Style::stdout();
            let tc = discover_toolchain(&cli.overrides)?;
            let raw_ws = load_workspace(&cli.project_dir)?;
            let (ws, plugin_warnings) = plugins::expand_workspace_plugins_with_options(
                &raw_ws,
                &cli.project_dir,
                cli.allow_hooks,
            );
            for w in &plugin_warnings {
                eprintln!("  {} {w}", st.tag_warn("WARN"));
            }
            let cache_root = cli
                .cache_dir
                .unwrap_or_else(|| default_cache_dir(&cli.project_dir));
            let lockfile = cli.project_dir.join("rbuild.lock");
            let mut roots = Vec::new();
            let mut excludes = Vec::new();
            let mut repos = Vec::new();
            for m in &ws.modules {
                if let Some(ref only) = cli.module {
                    if &m.name != only {
                        continue;
                    }
                }
                for d in m
                    .external_deps
                    .iter()
                    .chain(&m.debug_external_deps)
                    .chain(&m.release_external_deps)
                {
                    if !roots.contains(d) {
                        roots.push(d.clone());
                    }
                }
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
            let resolved = resolve_dependencies_with_excludes_require(
                &roots,
                &excludes,
                &repos,
                &cache_root,
                &lockfile,
                &tc.kotlinc_fingerprint,
                cli.offline,
                VariantPlatform::Android,
                None,
                cli.require_checksums,
            )?;
            println!(
                "{} Resolved {} artifact(s) -> {}",
                st.ok("✓"),
                resolved.len(),
                st.accent(&lockfile.display().to_string())
            );
            for a in &resolved {
                let coord = format!("{}:{}:{}", a.group, a.artifact, a.version);
                println!(
                    "  {} {:<4} {} {}",
                    st.bold(&coord),
                    st.dim(&format!("[{}]", a.ext)),
                    st.dim(&a.sha256[..12]),
                    st.dim(&format!("[{}]", a.checksum_source))
                );
            }
            Ok(())
        }
        "clean" => {
            let st = ui::Style::stdout();
            let out_dir = cli.out_dir.unwrap_or_else(|| cli.project_dir.join("out"));
            if out_dir.exists() {
                fs::remove_dir_all(&out_dir)
                    .map_err(|e| format!("failed to remove {}: {e}", out_dir.display()))?;
                println!("{} removed {}", st.ok("✓"), out_dir.display());
            }
            if clean_cache {
                let cache = CasCache::new(
                    cli.cache_dir
                        .unwrap_or_else(|| default_cache_dir(&cli.project_dir)),
                    true,
                );
                cache.clear()?;
                println!("{} removed cache {}", st.ok("✓"), cache.root().display());
            }
            if cli.clean_shared_cache {
                let shared = cas::shared_cache_dir();
                if shared.exists() {
                    fs::remove_dir_all(&shared).map_err(|e| {
                        format!("failed to remove shared cache {}: {e}", shared.display())
                    })?;
                    println!(
                        "{} removed shared cache {}",
                        st.ok("✓"),
                        st.accent(&shared.display().to_string())
                    );
                } else {
                    println!(
                        "  {} shared cache already clean ({})",
                        st.dim("•"),
                        shared.display()
                    );
                }
            }
            Ok(())
        }
        "check" => {
            let st = ui::Style::stdout();
            let ws = load_workspace(&cli.project_dir)?;
            validate_workspace_policies(&ws)?;
            let targets: Vec<_> = match cli.module {
                Some(ref name) => vec![name.clone()],
                None => ws
                    .modules
                    .iter()
                    .filter(|m| m.kind == ModuleKind::App)
                    .map(|m| m.name.clone())
                    .collect(),
            };
            println!(
                "{}",
                st.banner(&format!("Workspace '{}'", ws.name), "validation OK")
            );
            println!("{}", st.rule());
            for t in &targets {
                let order = resolve_build_order(&ws, t)?;
                let m = ws.modules.iter().find(|m| &m.name == t).expect("found");
                let warnings = validate_manifest(&m.manifest, &m.package, m.target)?;
                println!(
                    "  {} {} {} {}",
                    st.tag_pass("ok"),
                    st.accent(&format!(":{t}")),
                    st.dim(&format!(
                        "({:?}, v{}, {} ext deps)",
                        m.target,
                        m.version_code,
                        m.external_deps.len()
                    )),
                    st.dim(&format!("order: {}", order.join(" -> ")))
                );
                for w in warnings {
                    println!("  {} {w}", st.tag_warn("WARN"));
                }
            }
            Ok(())
        }
        "graph" => {
            let st = ui::Style::stdout();
            let ws = load_workspace(&cli.project_dir)?;
            validate_workspace_policies(&ws)?;
            let roots: Vec<String> = match cli.module {
                Some(ref name) => vec![name.clone()],
                None => ws
                    .modules
                    .iter()
                    .filter(|m| m.kind == ModuleKind::App)
                    .map(|m| m.name.clone())
                    .collect(),
            };
            println!(
                "{}",
                st.banner(
                    &format!("Workspace '{}'", ws.name),
                    &format!(
                        "{} module{}",
                        ws.modules.len(),
                        if ws.modules.len() == 1 { "" } else { "s" }
                    )
                )
            );
            println!("{}", st.rule());
            if let Some(ref s) = ws.signing {
                println!(
                    "  {}  {} (alias '{}', env {}/{})",
                    st.dim("signing    "),
                    s.store_file.display(),
                    s.key_alias,
                    s.store_password_env,
                    s.key_password_env
                );
            } else {
                println!(
                    "  {}  {}",
                    st.dim("signing    "),
                    st.dim("debug keystore (configure [signing] for release)")
                );
            }
            if !ws.flavors.is_empty() {
                let names: Vec<_> = ws.flavors.iter().map(|f| f.name.as_str()).collect();
                println!("  {}  {}", st.dim("flavors    "), names.join(", "));
            }
            if !ws.build_types.is_empty() {
                let names: Vec<_> = ws.build_types.iter().map(|b| b.name.as_str()).collect();
                println!(
                    "  {}  debug, release, {}",
                    st.dim("build types"),
                    names.join(", ")
                );
            }
            for root in &roots {
                let order = resolve_build_order(&ws, root)?;
                println!(
                    "\n{}  {}",
                    st.section(&format!("Target :{root}")),
                    st.dim(&format!("(order: {})", order.join(" -> ")))
                );
                print_module_tree(&ws, root, "  ", true, true);
                let m = ws.modules.iter().find(|m| &m.name == root).expect("found");
                if m.kind == ModuleKind::App {
                    for w in validate_manifest(&m.manifest, &m.package, m.target)? {
                        println!("  {} {w}", st.tag_warn("WARN"));
                    }
                }
            }
            Ok(())
        }
        "watch" => {
            let st = ui::Style::stdout();
            let signing_override = build_signing_override(&cli)?;
            let mut ws = load_workspace(&cli.project_dir)?;
            let (req_platform, req_bt) =
                resolve_project_sdk_requirements(&ws, cli.module.as_deref());
            let tc =
                discover_toolchain_for(&cli.overrides, req_platform.as_deref(), req_bt.as_deref())?;
            let out_dir = cli
                .out_dir
                .clone()
                .unwrap_or_else(|| cli.project_dir.join("out"));
            let cache_root = cli
                .cache_dir
                .clone()
                .unwrap_or_else(|| default_cache_dir(&cli.project_dir));
            let cas = build_cas_cache(cache_root, &cli);
            let mut prev_fp = snapshot_workspace(&cli.project_dir, &ws);
            let mut cycle = 0usize;

            loop {
                cycle += 1;
                println!(
                    "\n{}",
                    st.banner(
                        &format!("watch cycle #{cycle}"),
                        &cli.project_dir.display().to_string()
                    )
                );
                let targets: Vec<String> = match cli.module {
                    Some(ref name) => vec![name.clone()],
                    None => ws
                        .modules
                        .iter()
                        .filter(|m| m.kind == ModuleKind::App)
                        .map(|m| m.name.clone())
                        .collect(),
                };
                if targets.is_empty() {
                    eprintln!("  [error] No app modules defined in rbuild.toml");
                } else {
                    for target_name in &targets {
                        match make_variant_opts(
                            &ws,
                            target_name,
                            &cli,
                            signing_override.as_ref(),
                            cli.bundle,
                        ) {
                            Ok((opts, vlabel)) => {
                                match build_workspace_target(
                                    &ws,
                                    &cli.project_dir,
                                    target_name,
                                    opts,
                                    &tc,
                                    &cas,
                                    &out_dir,
                                ) {
                                    Ok(res) => {
                                        print_build_summary(
                                            target_name,
                                            &vlabel,
                                            opts,
                                            &tc,
                                            &cas,
                                            &res,
                                            cli.profile,
                                        );
                                        if let Some(ref tp) = cli.timings_path {
                                            if let Err(e) = write_chrome_trace(
                                                tp,
                                                target_name,
                                                &vlabel,
                                                &res.stages,
                                            ) {
                                                eprintln!("  [timings error] {e}");
                                            }
                                        }
                                        if cli.do_install && !opts.bundle {
                                            match install_apk(&res.artifact_path) {
                                                Ok(msg) => println!("  install: {msg}"),
                                                Err(e) => eprintln!("  [install error] {e}"),
                                            }
                                        }
                                    }
                                    Err(e) => eprintln!("  [build error] {e}"),
                                }
                            }
                            Err(e) => eprintln!("  [variant error] {e}"),
                        }
                    }
                    if cli.run_tests {
                        match run_unit_tests(
                            &ws,
                            &cli.project_dir,
                            cli.module.as_deref(),
                            &tc,
                            &cas,
                            !cli.no_daemon,
                            cli.offline,
                        ) {
                            Ok(reports) => {
                                for r in reports {
                                    println!(
                                        "  [test ok] :{} ({} class{}) in {:.2} s",
                                        r.module,
                                        r.test_classes,
                                        if r.test_classes == 1 { "" } else { "es" },
                                        r.duration.as_secs_f64()
                                    );
                                }
                            }
                            Err(e) => eprintln!("  [test error] {e}"),
                        }
                    }
                }

                if let Some(limit) = cli.max_cycles {
                    if cycle >= limit {
                        println!("watch reached --max-cycles {limit}; exiting cleanly.");
                        return Ok(());
                    }
                }

                println!(
                    "Watching {} for changes (Ctrl+C to stop)...",
                    cli.project_dir.display()
                );
                loop {
                    thread::sleep(Duration::from_millis(500));
                    let next_ws = load_workspace(&cli.project_dir).unwrap_or_else(|_| ws.clone());
                    let next_fp = snapshot_workspace(&cli.project_dir, &next_ws);
                    if next_fp != prev_fp {
                        ws = next_ws;
                        prev_fp = next_fp;
                        break;
                    }
                }
            }
        }
        "build" => {
            let signing_override = build_signing_override(&cli)?;
            let ws = load_workspace(&cli.project_dir)?;
            let (req_platform, req_bt) =
                resolve_project_sdk_requirements(&ws, cli.module.as_deref());
            let tc =
                discover_toolchain_for(&cli.overrides, req_platform.as_deref(), req_bt.as_deref())?;
            let out_dir = cli
                .out_dir
                .clone()
                .unwrap_or_else(|| cli.project_dir.join("out"));
            let cache_root = cli
                .cache_dir
                .clone()
                .unwrap_or_else(|| default_cache_dir(&cli.project_dir));
            let cas = build_cas_cache(cache_root, &cli);

            let targets: Vec<String> = match cli.module {
                Some(ref name) => vec![name.clone()],
                None => ws
                    .modules
                    .iter()
                    .filter(|m| m.kind == ModuleKind::App)
                    .map(|m| m.name.clone())
                    .collect(),
            };
            if targets.is_empty() {
                return Err("No app modules defined in rbuild.toml".to_string());
            }

            for target_name in targets {
                let (opts, vlabel) = make_variant_opts(
                    &ws,
                    &target_name,
                    &cli,
                    signing_override.as_ref(),
                    cli.bundle,
                )?;
                let res = build_workspace_target(
                    &ws,
                    &cli.project_dir,
                    &target_name,
                    opts,
                    &tc,
                    &cas,
                    &out_dir,
                )?;
                print_build_summary(&target_name, &vlabel, opts, &tc, &cas, &res, cli.profile);
                if let Some(ref tp) = cli.timings_path {
                    write_chrome_trace(tp, &target_name, &vlabel, &res.stages)?;
                    println!("  timings: {}", tp.display());
                }
            }
            Ok(())
        }
        other => Err(format!("Unknown command '{other}'. Run 'rbuild --help'.")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            ui::print_error(&err);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_leading_help_flags_as_help_command() {
        for raw in [args(&["--help"]), args(&["-h"]), args(&["help"])] {
            let cli = parse_args(&raw).expect("help args should parse");
            assert_eq!(cli.cmd, "help");
        }
        // Extra trailing tokens after a leading --help must not turn into errors.
        let cli = parse_args(&args(&["--help", "--unknown"])).expect("leading --help wins");
        assert_eq!(cli.cmd, "help");
    }

    #[test]
    fn help_after_a_command_still_prints_help() {
        let cli = parse_args(&args(&["build", "demo", "--help"])).expect("subcommand help");
        assert_eq!(cli.cmd, "help");
    }

    #[test]
    fn parses_build_flags_and_unknown_flag_error() {
        let cli = parse_args(&args(&[
            "build",
            "demo",
            "--release",
            "--bundle",
            "--module",
            "app",
        ]))
        .expect("build args should parse");
        assert_eq!(cli.cmd, "build");
        assert_eq!(cli.project_dir, PathBuf::from("demo"));
        assert_eq!(cli.module.as_deref(), Some("app"));
        assert_eq!(cli.build_type, BuildType::Release);
        assert!(cli.bundle);

        let err = match parse_args(&args(&["build", "demo", "--nope"])) {
            Err(err) => err,
            Ok(_) => panic!("expected unknown flag to fail"),
        };
        assert!(err.contains("Unknown flag"), "unexpected error: {err}");

        // --allow-hooks is a recognized build flag (default false).
        let default_cli =
            parse_args(&args(&["build", "demo"])).expect("default build args should parse");
        assert!(!default_cli.allow_hooks);
        let hooks_cli = parse_args(&args(&["build", "demo", "--allow-hooks"]))
            .expect("--allow-hooks should parse");
        assert!(hooks_cli.allow_hooks);

        // --require-checksums is a recognized build flag (default false,
        // unless RBUILD_REQUIRE_CHECKSUMS=1 is set in the environment).
        if std::env::var("RBUILD_REQUIRE_CHECKSUMS").is_err() {
            assert!(!default_cli.require_checksums);
        }
        let strict_cli = parse_args(&args(&["build", "demo", "--require-checksums"]))
            .expect("--require-checksums should parse");
        assert!(strict_cli.require_checksums);
    }

    #[test]
    fn parses_shared_cache_flag_for_clean() {
        let cli = parse_args(&args(&["clean", "demo", "--shared-cache"]))
            .expect("clean args should parse");
        assert_eq!(cli.cmd, "clean");
        assert_eq!(cli.project_dir, PathBuf::from("demo"));
        assert!(cli.clean_shared_cache);
    }

    #[test]
    fn picks_slowest_build_stage_for_summary() {
        let stages = vec![
            pipeline::StageReport {
                label: "resolve (1 aar, 2 jar)".to_string(),
                duration: Duration::from_millis(450),
                cache_hit: false,
            },
            pipeline::StageReport {
                label: "kotlinc :app (daemon+ic, 2/5 files)".to_string(),
                duration: Duration::from_millis(2300),
                cache_hit: false,
            },
            pipeline::StageReport {
                label: "d8 libs (79 jars)".to_string(),
                duration: Duration::from_millis(1200),
                cache_hit: false,
            },
        ];
        let (label, duration) = slowest_stage(&stages).expect("slowest stage");
        assert_eq!(label, "kotlinc :app (daemon+ic, 2/5 files)");
        assert_eq!(duration, Duration::from_millis(2300));
        assert!(slowest_stage(&[]).is_none());
    }
}
