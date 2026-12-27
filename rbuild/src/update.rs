//! Opt-in toolchain and ecosystem-default updater (`rbuild update` / `rbuild update --check`).
//!
//! `--check` is read-only. Without it, missing SDK packages are installed via `sdkmanager`
//! and `versions.toml` is updated atomically. This never runs implicitly during a build.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::config::{find_in_path, pick_highest_dir};
use crate::resolver::{cmp_versions, fetch_url_text, ordered_repos_for};
use crate::ui::Style;
use crate::versions::{apply_env_overrides, user_config_dir, write_file_atomic, EcosystemVersions};

const SDK_REPO_URLS: &[&str] = &[
    "https://dl.google.com/android/repository/repository2-3.xml",
    "https://dl.google.com/android/repository/repository2-1.xml",
];
const KSP_GROUP: &str = "com.google.devtools.ksp";
const KSP_ARTIFACT: &str = "symbol-processing-aa-embeddable";
const COMPOSE_ARTIFACTS: &[(&str, &str)] = &[
    ("androidx.activity", "activity-compose"),
    ("androidx.compose.material3", "material3"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdkRepoPackage {
    pub path: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SdkRepoVersions {
    pub platform: Option<SdkRepoPackage>,
    pub build_tools: Option<SdkRepoPackage>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LatestVersions {
    pub sdk: SdkRepoVersions,
    pub ksp2: Option<String>,
    pub compose_deps: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VersionCheck {
    pub label: String,
    pub key: &'static str,
    pub current: String,
    pub latest: String,
    pub toml_value: String,
}

impl VersionCheck {
    pub fn has_update(&self) -> bool {
        self.current != self.latest
    }
}

#[derive(Debug, Clone)]
pub struct UpdatePlan {
    pub sdk_root: PathBuf,
    pub versions_file: PathBuf,
    pub current_platform: Option<String>,
    pub current_build_tools: Option<String>,
    pub latest: LatestVersions,
    pub missing_sdk_packages: Vec<String>,
    pub version_checks: Vec<VersionCheck>,
}

impl UpdatePlan {
    pub fn has_updates(&self) -> bool {
        !self.missing_sdk_packages.is_empty()
            || self.version_checks.iter().any(VersionCheck::has_update)
    }

    pub fn update_count(&self) -> usize {
        self.missing_sdk_packages.len()
            + self
                .version_checks
                .iter()
                .filter(|c| c.has_update())
                .count()
    }
}

fn extract_attr(tag: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}=\"");
    let start = tag.find(&needle)? + needle.len();
    let end = tag[start..].find('"')? + start;
    Some(tag[start..end].to_string())
}

fn extract_tag_text(block: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = block.find(&open)? + open.len();
    let end = block[start..].find(&close)? + start;
    Some(block[start..end].trim().to_string())
}

fn is_dotted_numeric(version: &str) -> bool {
    !version.is_empty()
        && version
            .split('.')
            .all(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit()))
}

fn parse_dotted_version(version: &str) -> Vec<u64> {
    version
        .split('.')
        .map(|s| s.parse::<u64>().unwrap_or(0))
        .collect()
}

/// Parses Google's `repository2-*.xml` and returns the newest stable platform and build-tools.
/// Preview packages (non-empty `<codename>`, `-beta`/`-rc`/`-ext` suffixes) and obsolete entries are skipped.
pub fn parse_sdk_repo(xml: &str) -> SdkRepoVersions {
    let mut best_platform: Option<(Vec<u64>, SdkRepoPackage)> = None;
    let mut best_bt: Option<(Vec<u64>, SdkRepoPackage)> = None;
    let mut pos = 0usize;
    while let Some(rel) = xml[pos..].find("<remotePackage") {
        let start = pos + rel;
        let Some(gt_rel) = xml[start..].find('>') else {
            break;
        };
        let gt = start + gt_rel;
        let open_tag = &xml[start..=gt];
        let Some(end_rel) = xml[gt + 1..].find("</remotePackage>") else {
            break;
        };
        let end = gt + 1 + end_rel;
        let block = &xml[gt + 1..end];
        pos = end + "</remotePackage>".len();
        if open_tag.contains("obsolete=\"true\"") {
            continue;
        }
        if block.contains("<channelRef") && !block.contains("<channelRef ref=\"channel-0\"") {
            continue;
        }
        let Some(path) = extract_attr(open_tag, "path") else {
            continue;
        };
        if let Some(tail) = path.strip_prefix("platforms;android-") {
            if !is_dotted_numeric(tail) {
                continue;
            }
            let codename = extract_tag_text(block, "codename").unwrap_or_default();
            if !codename.is_empty() {
                continue;
            }
            let key = parse_dotted_version(tail);
            let pkg = SdkRepoPackage {
                path: path.clone(),
                version: format!("android-{tail}"),
            };
            match &best_platform {
                Some((best_key, _)) if !(key > *best_key) => {}
                _ => best_platform = Some((key, pkg)),
            }
        } else if let Some(tail) = path.strip_prefix("build-tools;") {
            if !is_dotted_numeric(tail) {
                continue;
            }
            let key = parse_dotted_version(tail);
            let pkg = SdkRepoPackage {
                path: path.clone(),
                version: tail.to_string(),
            };
            match &best_bt {
                Some((best_key, _)) if !(key > *best_key) => {}
                _ => best_bt = Some((key, pkg)),
            }
        }
    }
    SdkRepoVersions {
        platform: best_platform.map(|(_, p)| p),
        build_tools: best_bt.map(|(_, p)| p),
    }
}

fn collect_version_tags(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = xml[pos..].find("<version>") {
        let start = pos + rel + "<version>".len();
        let Some(end_rel) = xml[start..].find("</version>") else {
            break;
        };
        let end = start + end_rel;
        let v = xml[start..end].trim();
        if !v.is_empty() {
            out.push(v.to_string());
        }
        pos = end + "</version>".len();
    }
    out
}

/// Parses Maven `maven-metadata.xml`. With `stable_only`, prerelease versions containing `-` are ignored.
pub fn parse_maven_version(xml: &str, stable_only: bool) -> Option<String> {
    if stable_only {
        let versions = collect_version_tags(xml);
        return versions
            .iter()
            .filter(|v| !v.contains('-'))
            .max_by(|a, b| cmp_versions(a, b))
            .cloned();
    }
    if let Some(rel) = extract_tag_text(xml, "release").filter(|v| !v.is_empty()) {
        return Some(rel);
    }
    if let Some(lat) = extract_tag_text(xml, "latest").filter(|v| !v.is_empty()) {
        return Some(lat);
    }
    collect_version_tags(xml)
        .into_iter()
        .max_by(|a, b| cmp_versions(a, b))
}

fn fetch_latest_maven_version(
    group: &str,
    artifact: &str,
    repos: &[String],
    stable_only: bool,
) -> Result<Option<String>, String> {
    let rel = format!(
        "{}/{}/maven-metadata.xml",
        group.replace('.', "/"),
        artifact
    );
    let mut last_err: Option<String> = None;
    for repo in ordered_repos_for(group, repos) {
        let url = format!("{}/{}", repo.trim_end_matches('/'), rel);
        match fetch_url_text(&url) {
            Ok(Some(xml)) => {
                if let Some(v) = parse_maven_version(&xml, stable_only) {
                    return Ok(Some(v));
                }
            }
            Ok(None) => {}
            Err(e) => last_err = Some(e),
        }
    }
    if let Some(e) = last_err {
        return Err(format!(
            "failed to fetch Maven metadata for {group}:{artifact}: {e}"
        ));
    }
    Ok(None)
}

fn fetch_sdk_repo_xml() -> Result<String, String> {
    let mut last_err: Option<String> = None;
    for url in SDK_REPO_URLS {
        match fetch_url_text(url) {
            Ok(Some(xml)) => return Ok(xml),
            Ok(None) => {}
            Err(e) => last_err = Some(e),
        }
    }
    Err(format!(
        "failed to fetch Android SDK repository metadata{}",
        last_err.map(|e| format!(": {e}")).unwrap_or_default()
    ))
}

/// Fetches the newest stable Android SDK packages plus KSP2 and default Compose versions.
pub fn fetch_latest_versions(current: &EcosystemVersions) -> Result<LatestVersions, String> {
    let xml = fetch_sdk_repo_xml()?;
    let sdk = parse_sdk_repo(&xml);
    if sdk.platform.is_none() && sdk.build_tools.is_none() {
        return Err(
            "could not find stable platform/build-tools packages in Android SDK repository metadata"
                .to_string(),
        );
    }
    let ksp2 = fetch_latest_maven_version(KSP_GROUP, KSP_ARTIFACT, &current.default_repos, false)?;
    let mut compose = Vec::new();
    for (group, artifact) in COMPOSE_ARTIFACTS {
        match fetch_latest_maven_version(group, artifact, &current.default_repos, true)? {
            Some(v) => compose.push(format!("{group}:{artifact}:{v}")),
            None => {
                compose.clear();
                break;
            }
        }
    }
    let compose_deps = if compose.len() == COMPOSE_ARTIFACTS.len() {
        Some(compose)
    } else {
        None
    };
    Ok(LatestVersions {
        sdk,
        ksp2,
        compose_deps,
    })
}

fn ksp_language_from_version(version: &str) -> Option<String> {
    if version.contains('-') {
        return None;
    }
    let parts: Vec<&str> = version.split('.').collect();
    if parts.len() < 2 || parts[0].is_empty() || parts[1].is_empty() {
        return None;
    }
    if parts[0].chars().all(|c| c.is_ascii_digit()) && parts[1].chars().all(|c| c.is_ascii_digit())
    {
        Some(format!("{}.{}", parts[0], parts[1]))
    } else {
        None
    }
}

fn toml_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

fn toml_array(items: &[String]) -> String {
    format!(
        "[{}]",
        items
            .iter()
            .map(|s| toml_quote(s))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

/// Builds an update plan comparing installed SDK dirs and the target `versions.toml` against latest versions.
pub fn build_plan(
    sdk_root: &Path,
    versions_file: &Path,
    latest: LatestVersions,
) -> Result<UpdatePlan, String> {
    let current_platform = pick_highest_dir(&sdk_root.join("platforms"), "android-")?;
    let current_build_tools = pick_highest_dir(&sdk_root.join("build-tools"), "")?;

    let mut cur = EcosystemVersions::from_file(versions_file);
    apply_env_overrides(&mut cur);

    let mut missing_sdk_packages = Vec::new();
    if let Some(ref p) = latest.sdk.platform {
        if !sdk_root.join("platforms").join(&p.version).is_dir() {
            missing_sdk_packages.push(p.path.clone());
        }
    }
    if let Some(ref b) = latest.sdk.build_tools {
        if !sdk_root.join("build-tools").join(&b.version).is_dir() {
            missing_sdk_packages.push(b.path.clone());
        }
    }

    let mut version_checks = Vec::new();
    if let Some(ref ksp) = latest.ksp2 {
        version_checks.push(VersionCheck {
            label: "ksp2".to_string(),
            key: "ksp2_version",
            current: cur.ksp2_version.clone(),
            latest: ksp.clone(),
            toml_value: toml_quote(ksp),
        });
        if let Some(lang) = ksp_language_from_version(ksp) {
            version_checks.push(VersionCheck {
                label: "ksp_language".to_string(),
                key: "ksp_language_version",
                current: cur.ksp_language_version.clone(),
                latest: lang.clone(),
                toml_value: toml_quote(&lang),
            });
            version_checks.push(VersionCheck {
                label: "ksp_api".to_string(),
                key: "ksp_api_version",
                current: cur.ksp_api_version.clone(),
                latest: lang.clone(),
                toml_value: toml_quote(&lang),
            });
        }
    }
    if let Some(ref compose) = latest.compose_deps {
        version_checks.push(VersionCheck {
            label: "compose_deps".to_string(),
            key: "compose_deps",
            current: cur.compose_deps.join(", "),
            latest: compose.join(", "),
            toml_value: toml_array(compose),
        });
    }
    if let Some(ref p) = latest.sdk.platform {
        if let Some(major) = p
            .version
            .strip_prefix("android-")
            .and_then(|v| v.split('.').next())
            .and_then(|v| v.parse::<u32>().ok())
        {
            if major > cur.default_target_sdk {
                version_checks.push(VersionCheck {
                    label: "target_sdk".to_string(),
                    key: "target_sdk",
                    current: cur.default_target_sdk.to_string(),
                    latest: major.to_string(),
                    toml_value: major.to_string(),
                });
            }
        }
    }

    Ok(UpdatePlan {
        sdk_root: sdk_root.to_path_buf(),
        versions_file: versions_file.to_path_buf(),
        current_platform,
        current_build_tools,
        latest,
        missing_sdk_packages,
        version_checks,
    })
}

/// Updates managed keys in existing content while preserving comments and unmanaged keys.
pub fn merge_versions_toml(existing: &str, updates: &[&VersionCheck]) -> String {
    let mut lines: Vec<String> = existing.lines().map(|s| s.to_string()).collect();
    let mut seen = vec![false; updates.len()];
    if lines.is_empty() {
        lines.push("# rbuild tool versions (updated by `rbuild update`)".to_string());
    }
    for line in &mut lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, _)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if let Some(idx) = updates.iter().position(|u| u.key == key) {
            *line = format!("{} = {}", updates[idx].key, updates[idx].toml_value);
            seen[idx] = true;
        }
    }
    for (idx, u) in updates.iter().enumerate() {
        if !seen[idx] {
            lines.push(format!("{} = {}", u.key, u.toml_value));
        }
    }
    let mut out = lines.join("\n");
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn resolve_sdk_root(override_path: Option<&Path>) -> Result<PathBuf, String> {
    let root = override_path
        .map(PathBuf::from)
        .or_else(|| env::var_os("ANDROID_SDK_ROOT").map(PathBuf::from))
        .or_else(|| env::var_os("ANDROID_HOME").map(PathBuf::from))
        .ok_or_else(|| {
            "Android SDK not found. Set ANDROID_SDK_ROOT (or ANDROID_HOME) or pass --sdk <path>."
                .to_string()
        })?;
    if !root.is_dir() {
        return Err(format!(
            "Android SDK directory does not exist: {}",
            root.display()
        ));
    }
    Ok(root)
}

fn resolve_versions_file(override_path: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = override_path {
        return Ok(p.to_path_buf());
    }
    if let Some(v) = env::var_os("RBUILD_VERSIONS_FILE") {
        if !v.is_empty() {
            return Ok(PathBuf::from(v));
        }
    }
    let dir = user_config_dir().ok_or_else(|| {
        "could not determine config directory; pass --versions-file <path>".to_string()
    })?;
    Ok(dir.join("versions.toml"))
}

pub fn find_sdkmanager(sdk_root: &Path) -> Option<PathBuf> {
    if let Some(p) = env::var_os("SDKMANAGER") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let candidates = [
        sdk_root
            .join("cmdline-tools")
            .join("latest")
            .join("bin")
            .join("sdkmanager"),
        sdk_root.join("tools").join("bin").join("sdkmanager"),
    ];
    for candidate in candidates {
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if let Ok(Some(v)) = pick_highest_dir(&sdk_root.join("cmdline-tools"), "") {
        let candidate = sdk_root
            .join("cmdline-tools")
            .join(v)
            .join("bin")
            .join("sdkmanager");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    find_in_path("sdkmanager")
}

pub fn install_sdk_packages(
    sdkmanager: &Path,
    sdk_root: &Path,
    packages: &[String],
) -> Result<(), String> {
    let status = Command::new(sdkmanager)
        .arg(format!("--sdk_root={}", sdk_root.display()))
        .arg("--channel=0")
        .arg("--install")
        .args(packages)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .map_err(|e| format!("failed to run sdkmanager {}: {e}", sdkmanager.display()))?;
    if !status.success() {
        return Err(format!("sdkmanager exited with {status}"));
    }
    Ok(())
}

pub fn print_plan(plan: &UpdatePlan, check_only: bool) {
    let st = Style::stdout();
    println!(
        "{}",
        st.banner(
            "rbuild update",
            if check_only {
                "--check (no changes)"
            } else {
                "apply updates"
            }
        )
    );
    println!("{}", st.rule());

    println!("\n{}", st.section("Android SDK"));
    println!("  {} {}", st.dim("root"), plan.sdk_root.display());
    println!(
        "  {} {}",
        st.dim("platform installed"),
        plan.current_platform.as_deref().unwrap_or("none")
    );
    println!(
        "  {} {}",
        st.dim("build-tools installed"),
        plan.current_build_tools.as_deref().unwrap_or("none")
    );
    match &plan.latest.sdk.platform {
        Some(p) => {
            let missing = plan.missing_sdk_packages.contains(&p.path);
            println!(
                "  {} {} {}",
                st.dim("latest platform"),
                p.version,
                if missing {
                    st.tag_warn("update")
                } else {
                    st.tag_pass("installed")
                }
            );
        }
        None => println!("  {} {}", st.dim("latest platform"), st.warn("unavailable")),
    }
    match &plan.latest.sdk.build_tools {
        Some(b) => {
            let missing = plan.missing_sdk_packages.contains(&b.path);
            println!(
                "  {} {} {}",
                st.dim("latest build-tools"),
                b.version,
                if missing {
                    st.tag_warn("update")
                } else {
                    st.tag_pass("installed")
                }
            );
        }
        None => println!(
            "  {} {}",
            st.dim("latest build-tools"),
            st.warn("unavailable")
        ),
    }

    println!("\n{}", st.section("Version defaults"));
    println!("  {} {}", st.dim("file"), plan.versions_file.display());
    if plan.version_checks.is_empty() {
        println!("  {}", st.dim("no Maven version defaults checked"));
    }
    for check in &plan.version_checks {
        if check.has_update() {
            println!(
                "  {} {:<16} {} -> {}  {}",
                st.warn("▲"),
                check.label,
                check.current,
                check.latest,
                st.tag_warn("update")
            );
        } else {
            println!(
                "  {} {:<16} {}  {}",
                st.ok("✓"),
                check.label,
                check.current,
                st.tag_pass("up to date")
            );
        }
    }
}

fn print_check_summary(plan: &UpdatePlan) {
    let st = Style::stdout();
    println!("{}", st.rule());
    if plan.has_updates() {
        let version_updates = plan
            .version_checks
            .iter()
            .filter(|c| c.has_update())
            .count();
        println!(
            "  {} {} update(s) available ({} SDK package(s), {} version default(s)). Run `rbuild update` to apply.",
            st.warn("▲"),
            plan.update_count(),
            plan.missing_sdk_packages.len(),
            version_updates
        );
    } else {
        println!("  {} Everything is up to date.", st.ok("✓"));
    }
}

pub fn apply_plan(plan: &UpdatePlan) -> Result<(), String> {
    let st = Style::stdout();
    if !plan.has_updates() {
        println!("\n{} Everything is up to date.", st.ok("✓"));
        return Ok(());
    }
    let sdkmanager = if plan.missing_sdk_packages.is_empty() {
        None
    } else {
        Some(find_sdkmanager(&plan.sdk_root).ok_or_else(|| {
            format!(
                "sdkmanager not found; install Android cmdline-tools or set SDKMANAGER to install: {}",
                plan.missing_sdk_packages.join(", ")
            )
        })?)
    };
    if let Some(sm) = sdkmanager {
        println!("\n{}", st.section("Install SDK packages"));
        let install_cmd = format!(
            "{} --sdk_root={} --channel=0 --install {}",
            sm.display(),
            plan.sdk_root.display(),
            plan.missing_sdk_packages.join(" ")
        );
        println!("  {} {}", st.dim("command"), install_cmd);
        install_sdk_packages(&sm, &plan.sdk_root, &plan.missing_sdk_packages)?;
        println!(
            "  {} installed {}",
            st.ok("✓"),
            plan.missing_sdk_packages.join(", ")
        );
    }
    let updates: Vec<&VersionCheck> = plan
        .version_checks
        .iter()
        .filter(|c| c.has_update())
        .collect();
    if !updates.is_empty() {
        let existing = if plan.versions_file.is_file() {
            fs::read_to_string(&plan.versions_file)
                .map_err(|e| format!("failed to read {}: {e}", plan.versions_file.display()))?
        } else {
            String::new()
        };
        let merged = merge_versions_toml(&existing, &updates);
        write_file_atomic(&plan.versions_file, merged.as_bytes())?;
        println!("\n{}", st.section("Write version defaults"));
        println!("  {} wrote {}", st.ok("✓"), plan.versions_file.display());
    }
    Ok(())
}

pub fn run_update(
    check_only: bool,
    sdk_override: Option<&Path>,
    versions_file_override: Option<&Path>,
    offline: bool,
) -> Result<(), String> {
    if offline {
        return Err(
            "rbuild update requires network access (unset --offline / RBUILD_OFFLINE)".to_string(),
        );
    }
    let sdk_root = resolve_sdk_root(sdk_override)?;
    let versions_file = resolve_versions_file(versions_file_override)?;
    let mut current = EcosystemVersions::from_file(&versions_file);
    apply_env_overrides(&mut current);
    let latest = fetch_latest_versions(&current)?;
    let plan = build_plan(&sdk_root, &versions_file, latest)?;
    print_plan(&plan, check_only);
    if check_only {
        print_check_summary(&plan);
        Ok(())
    } else {
        apply_plan(&plan)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::versions::apply_versions_toml;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "rbuild_update_test_{tag}_{}_{nanos}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    const SAMPLE_REPO_XML: &str = r#"
    <sdk:sdk-repository>
      <remotePackage obsolete="true" path="platforms;android-99.0">
        <type-details xsi:type="sdk:platformDetailsType"><codename></codename></type-details>
        <channelRef ref="channel-0"/>
      </remotePackage>
      <remotePackage path="platforms;android-38.0-beta2">
        <type-details xsi:type="sdk:platformDetailsType"><codename>DEV</codename></type-details>
        <channelRef ref="channel-0"/>
      </remotePackage>
      <remotePackage path="platforms;android-37.2-ext25">
        <type-details xsi:type="sdk:platformDetailsType"><codename></codename></type-details>
        <channelRef ref="channel-0"/>
      </remotePackage>
      <remotePackage path="platforms;android-37.2">
        <type-details xsi:type="sdk:platformDetailsType"><codename></codename></type-details>
        <channelRef ref="channel-0"/>
      </remotePackage>
      <remotePackage path="platforms;android-36.1">
        <type-details xsi:type="sdk:platformDetailsType"/>
        <channelRef ref="channel-0"/>
      </remotePackage>
      <remotePackage path="build-tools;37.0.0-rc2">
        <channelRef ref="channel-0"/>
      </remotePackage>
      <remotePackage path="build-tools;37.0.0">
        <channelRef ref="channel-0"/>
      </remotePackage>
      <remotePackage path="build-tools;36.0.0">
        <channelRef ref="channel-1"/>
      </remotePackage>
      <remotePackage obsolete="true" path="build-tools;99.0.0">
        <channelRef ref="channel-0"/>
      </remotePackage>
    </sdk:sdk-repository>
    "#;

    #[test]
    fn parses_latest_stable_platform_and_build_tools() {
        let sdk = parse_sdk_repo(SAMPLE_REPO_XML);
        let platform = sdk.platform.expect("platform");
        assert_eq!(platform.path, "platforms;android-37.2");
        assert_eq!(platform.version, "android-37.2");
        let bt = sdk.build_tools.expect("build-tools");
        assert_eq!(bt.path, "build-tools;37.0.0");
        assert_eq!(bt.version, "37.0.0");
    }

    #[test]
    fn parses_maven_release_and_stable_versions() {
        let compose = r#"<metadata><versioning>
            <latest>1.6.0-alpha03</latest>
            <release>1.6.0-alpha03</release>
            <versions>
              <version>1.4.0</version>
              <version>1.5.0</version>
              <version>1.6.0-alpha01</version>
              <version>1.6.0-alpha03</version>
            </versions>
        </versioning></metadata>"#;
        assert_eq!(parse_maven_version(compose, true).as_deref(), Some("1.5.0"));
        assert_eq!(
            parse_maven_version(compose, false).as_deref(),
            Some("1.6.0-alpha03")
        );

        let ksp = r#"<metadata><versioning>
            <latest>2.3.20</latest>
            <release>2.3.20</release>
            <versions><version>2.3.16</version><version>2.3.20</version></versions>
        </versioning></metadata>"#;
        assert_eq!(parse_maven_version(ksp, false).as_deref(), Some("2.3.20"));
    }

    #[test]
    fn builds_plan_for_missing_sdk_and_version_defaults() {
        let dir = temp_dir("plan");
        let sdk = dir.join("sdk");
        fs::create_dir_all(sdk.join("platforms/android-36.1")).unwrap();
        fs::create_dir_all(sdk.join("build-tools/36.0.0")).unwrap();
        let vfile = dir.join("versions.toml");
        fs::write(
            &vfile,
            "jvm_target = \"17\"\nksp2_version = \"2.3.16\"\ncompose_deps = [\"androidx.activity:activity-compose:1.13.1\", \"androidx.compose.material3:material3:1.5.0\"]\n",
        )
        .unwrap();
        let latest = LatestVersions {
            sdk: SdkRepoVersions {
                platform: Some(SdkRepoPackage {
                    path: "platforms;android-38.0".to_string(),
                    version: "android-38.0".to_string(),
                }),
                build_tools: Some(SdkRepoPackage {
                    path: "build-tools;38.0.0".to_string(),
                    version: "38.0.0".to_string(),
                }),
            },
            ksp2: Some("2.4.1".to_string()),
            compose_deps: Some(vec![
                "androidx.activity:activity-compose:1.14.0".to_string(),
                "androidx.compose.material3:material3:1.6.0".to_string(),
            ]),
        };
        let plan = build_plan(&sdk, &vfile, latest).expect("plan");
        assert_eq!(plan.current_platform.as_deref(), Some("android-36.1"));
        assert_eq!(plan.current_build_tools.as_deref(), Some("36.0.0"));
        assert_eq!(
            plan.missing_sdk_packages,
            vec![
                "platforms;android-38.0".to_string(),
                "build-tools;38.0.0".to_string()
            ]
        );
        assert!(plan.has_updates());
        assert_eq!(plan.update_count(), 7);
        let labels: Vec<&str> = plan
            .version_checks
            .iter()
            .map(|c| c.label.as_str())
            .collect();
        assert_eq!(
            labels,
            vec![
                "ksp2",
                "ksp_language",
                "ksp_api",
                "compose_deps",
                "target_sdk"
            ]
        );
        for check in &plan.version_checks {
            assert!(check.has_update(), "expected update for {}", check.label);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_preserves_comments_and_unmanaged_keys() {
        let existing = "# keep this\njvm_target = \"17\"\nksp2_version = \"2.3.16\"\nrepos = [\"https://repo.maven.apache.org/maven2\"]\n";
        let checks = [
            VersionCheck {
                label: "ksp2".to_string(),
                key: "ksp2_version",
                current: "2.3.16".to_string(),
                latest: "2.3.20".to_string(),
                toml_value: "\"2.3.20\"".to_string(),
            },
            VersionCheck {
                label: "target_sdk".to_string(),
                key: "target_sdk",
                current: "37".to_string(),
                latest: "38".to_string(),
                toml_value: "38".to_string(),
            },
            VersionCheck {
                label: "compose_deps".to_string(),
                key: "compose_deps",
                current: "old".to_string(),
                latest: "new".to_string(),
                toml_value: "[\"a:b:1\", \"c:d:2\"]".to_string(),
            },
        ];
        let refs: Vec<&VersionCheck> = checks.iter().collect();
        let merged = merge_versions_toml(existing, &refs);
        assert!(merged.contains("# keep this"));
        assert!(merged.contains("jvm_target = \"17\""));
        assert!(merged.contains("repos = [\"https://repo.maven.apache.org/maven2\"]"));
        assert!(merged.contains("ksp2_version = \"2.3.20\""));
        assert!(!merged.contains("ksp2_version = \"2.3.16\""));
        assert!(merged.contains("target_sdk = 38"));
        assert!(merged.contains("compose_deps = [\"a:b:1\", \"c:d:2\"]"));

        let mut cfg = EcosystemVersions::default();
        apply_versions_toml(&mut cfg, &merged);
        assert_eq!(cfg.ksp2_version, "2.3.20");
        assert_eq!(cfg.jvm_target, "17");
        assert_eq!(cfg.compose_deps.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn install_sdk_packages_invokes_sdkmanager_with_expected_args() {
        let dir = temp_dir("sdkmanager");
        let log = dir.join("args.log");
        let script = dir.join("sdkmanager");
        fs::write(
            &script,
            format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\n", log.display()),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        let sdk = dir.join("sdk");
        fs::create_dir_all(&sdk).unwrap();
        let packages = vec![
            "platforms;android-37.2".to_string(),
            "build-tools;37.0.0".to_string(),
        ];
        install_sdk_packages(&script, &sdk, &packages).expect("install");
        let args = fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = args.lines().collect();
        assert!(lines.contains(&format!("--sdk_root={}", sdk.display()).as_str()));
        assert!(lines.contains(&"--channel=0"));
        assert!(lines.contains(&"--install"));
        assert!(lines.contains(&"platforms;android-37.2"));
        assert!(lines.contains(&"build-tools;37.0.0"));
        let _ = fs::remove_dir_all(&dir);
    }
}
