use std::fs;
use std::path::Path;
use std::time::Duration;

use crate::pipeline::{BuildResult, StageReport};
use crate::ui::{fmt_duration, Style};
use crate::versions::{detect_available_ram_mb, detect_total_ram_mb};

pub const PROFILE_CATEGORIES: &[&str] = &[
    "dependency resolution",
    "AAR extraction",
    "Kotlin compilation",
    "D8/R8",
    "resource processing",
    "APK packaging",
    "other",
];

/// Maps a pipeline stage label to a stable profile category.
pub fn categorize_stage(label: &str) -> &'static str {
    let l = label.trim_start().to_ascii_lowercase();
    if l.starts_with("resolve") {
        "dependency resolution"
    } else if l.starts_with("unpack aars") {
        "AAR extraction"
    } else if l.starts_with("kotlinc") || l.starts_with("ksp") {
        "Kotlin compilation"
    } else if l.starts_with("r8 shrink") || l.starts_with("d8 ") {
        "D8/R8"
    } else if l.starts_with("aapt2")
        || l.starts_with("view-binding")
        || l.starts_with("google-services")
        || l.starts_with("manifest merge")
    {
        "resource processing"
    } else if l.starts_with("zip pack")
        || l.starts_with("dex pack")
        || l.starts_with("aab pack")
        || l.starts_with("zipalign")
        || l.starts_with("apksigner")
        || l.starts_with("jarsigner")
        || l.starts_with("16k elf check")
    {
        "APK packaging"
    } else {
        "other"
    }
}

/// Sums stage durations into profile categories, preserving category order.
pub fn category_durations(stages: &[StageReport]) -> Vec<(&'static str, Duration, usize)> {
    PROFILE_CATEGORIES
        .iter()
        .map(|cat| {
            let mut total = Duration::from_millis(0);
            let mut count = 0usize;
            for st in stages {
                if categorize_stage(&st.label) == *cat {
                    total += st.duration;
                    count += 1;
                }
            }
            (*cat, total, count)
        })
        .collect()
}

fn proc_status_kb(path: &Path, key: &str) -> Option<u64> {
    let raw = fs::read_to_string(path).ok()?;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix(key) {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

fn read_mem_kb(pid: &str) -> Option<(u64, u64)> {
    let path = format!("/proc/{pid}/status");
    let rss = proc_status_kb(Path::new(&path), "VmRSS:")?;
    let hwm = proc_status_kb(Path::new(&path), "VmHWM:").unwrap_or(rss);
    Some((rss, hwm))
}

fn fmt_kb_mib(kb: u64) -> String {
    format!("{:.1} MiB", kb as f64 / 1024.0)
}

fn read_daemon_pid(cas_root: &Path, state_name: &str) -> Option<u64> {
    let raw = fs::read_to_string(cas_root.join("worker").join(state_name)).ok()?;
    raw.lines().nth(1)?.trim().parse::<u64>().ok()
}

/// Builds the human-readable `--profile` report lines.
pub fn render_profile_lines(res: &BuildResult, cas_root: &Path) -> Vec<String> {
    let st = Style::stderr();
    let mut lines = Vec::new();
    let hits = res.stages.iter().filter(|s| s.cache_hit).count();
    let misses = res.stages.len().saturating_sub(hits);

    lines.push(st.rule());
    lines.push(format!("  {}", st.section("Build profile")));
    lines.push(format!(
        "    {:<22} {}",
        st.dim("total"),
        st.bold(&fmt_duration(res.total_duration))
    ));
    lines.push(format!(
        "    {:<22} {} ({} cache hit(s), {} miss(es))",
        st.dim("stages"),
        res.stages.len(),
        hits,
        misses
    ));
    let cache_summary = format!("{}/{} hit", hits, res.stages.len());
    lines.push(format!("    {:<22} {}", st.dim("cache"), cache_summary));

    lines.push(format!("    {}", st.dim("Categories")));
    for (cat, dur, count) in category_durations(&res.stages) {
        lines.push(format!(
            "      {:<22} {:>8}  {}",
            cat,
            fmt_duration(dur),
            st.dim(&format!("({count} stage(s))"))
        ));
    }

    lines.push(format!("    {}", st.dim("Stages")));
    for stage in &res.stages {
        let tag = if stage.cache_hit {
            st.tag_muted("cached")
        } else {
            st.tag_warn("built")
        };
        lines.push(format!(
            "      {:>8}  {:<56} {} {}",
            fmt_duration(stage.duration),
            stage.label,
            tag,
            st.dim(categorize_stage(&stage.label))
        ));
    }

    lines.push(format!("    {}", st.dim("Memory")));
    match read_mem_kb("self") {
        Some((rss, hwm)) => lines.push(format!(
            "      {:<22} {} resident, {} peak",
            "rbuild process",
            fmt_kb_mib(rss),
            fmt_kb_mib(hwm)
        )),
        None => lines.push(format!(
            "      {:<22} {}",
            "rbuild process",
            st.dim("unavailable")
        )),
    }
    match (detect_total_ram_mb(), detect_available_ram_mb()) {
        (Some(total), Some(avail)) => lines.push(format!(
            "      {:<22} {} MiB total, {} MiB available",
            "host memory", total, avail
        )),
        (Some(total), None) => {
            lines.push(format!("      {:<22} {} MiB total", "host memory", total))
        }
        _ => lines.push(format!(
            "      {:<22} {}",
            "host memory",
            st.dim("unavailable")
        )),
    }
    for (label, state_name) in [
        ("Kotlin daemon", "kt-daemon.state"),
        ("D8 daemon", "d8-daemon.state"),
        ("KSP daemon", "ksp-daemon.state"),
    ] {
        if let Some(pid) = read_daemon_pid(cas_root, state_name) {
            if let Some((rss, hwm)) = read_mem_kb(&pid.to_string()) {
                lines.push(format!(
                    "      {:<22} pid {}: {} resident, {} peak",
                    label,
                    pid,
                    fmt_kb_mib(rss),
                    fmt_kb_mib(hwm)
                ));
            }
        }
    }
    lines
}

/// Prints the `--profile` report to stderr (same stream as build progress/footer).
pub fn print_build_profile(res: &BuildResult, cas_root: &Path) {
    for line in render_profile_lines(res, cas_root) {
        eprintln!("{line}");
    }
}

/// Writes a Chrome Trace Event JSON file (`chrome://tracing` and Perfetto compatible)
/// containing each pipeline stage as a complete duration event (`ph: "X"`).
pub fn write_chrome_trace(
    path: &Path,
    target_name: &str,
    variant_label: &str,
    stages: &[StageReport],
) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
    }
    let mut json = String::from("{\"traceEvents\":[\n");
    let mut ts_us: u128 = 0;
    for (idx, st) in stages.iter().enumerate() {
        let dur_us = st.duration.as_micros();
        let cat = if st.cache_hit { "cache-hit" } else { "build" };
        let name = json_escape(&st.label);
        let target = json_escape(target_name);
        let variant = json_escape(variant_label);
        let comma = if idx + 1 == stages.len() { "" } else { "," };
        json.push_str(&format!(
            "  {{\"name\":\"{name}\",\"cat\":\"{cat}\",\"ph\":\"X\",\"ts\":{ts_us},\"dur\":{dur_us},\"pid\":1,\"tid\":1,\"args\":{{\"target\":\"{target}\",\"variant\":\"{variant}\",\"cache_hit\":{}}}}}{comma}\n",
            st.cache_hit
        ));
        ts_us += dur_us;
    }
    json.push_str("]}\n");
    fs::write(path, json).map_err(|e| format!("failed to write {}: {e}", path.display()))
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn writes_valid_chrome_trace_json() {
        let out = std::env::temp_dir().join("rbuild_test_trace.json");
        let stages = vec![
            StageReport {
                label: "kotlinc :app".to_string(),
                duration: Duration::from_millis(120),
                cache_hit: false,
            },
            StageReport {
                label: "aapt2 link".to_string(),
                duration: Duration::from_millis(5),
                cache_hit: true,
            },
        ];
        write_chrome_trace(&out, "app", "stagingDebug", &stages).expect("write trace");
        let raw = fs::read_to_string(&out).expect("read trace");
        let parsed = crate::json::parse_json(&raw).expect("valid json");
        let events = parsed
            .get("traceEvents")
            .and_then(|v| v.as_array())
            .expect("traceEvents array");
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[0].get("name").and_then(|v| v.as_str()),
            Some("kotlinc :app")
        );
        assert_eq!(events[0].get("ts").and_then(|v| v.as_str()), None);
        let _ = fs::remove_file(&out);
    }

    #[test]
    fn categorizes_stages_and_sums_durations() {
        let stages = vec![
            StageReport {
                label: "resolve (1 aar, 2 jar)".to_string(),
                duration: Duration::from_millis(100),
                cache_hit: false,
            },
            StageReport {
                label: "unpack AARs (2)".to_string(),
                duration: Duration::from_millis(50),
                cache_hit: false,
            },
            StageReport {
                label: "kotlinc :app (daemon+ic, 1/2: Main.kt)".to_string(),
                duration: Duration::from_millis(500),
                cache_hit: false,
            },
            StageReport {
                label: "d8 libs (10 jars)".to_string(),
                duration: Duration::from_millis(200),
                cache_hit: true,
            },
            StageReport {
                label: "r8 shrink (3 pro rules)".to_string(),
                duration: Duration::from_millis(300),
                cache_hit: false,
            },
            StageReport {
                label: "aapt2 link".to_string(),
                duration: Duration::from_millis(40),
                cache_hit: true,
            },
            StageReport {
                label: "zipalign (16k)".to_string(),
                duration: Duration::from_millis(10),
                cache_hit: false,
            },
            StageReport {
                label: "javac :app".to_string(),
                duration: Duration::from_millis(20),
                cache_hit: false,
            },
        ];
        assert_eq!(categorize_stage("resolve (1 aar)"), "dependency resolution");
        assert_eq!(categorize_stage("unpack AARs (3)"), "AAR extraction");
        assert_eq!(categorize_stage("kotlinc :app"), "Kotlin compilation");
        assert_eq!(
            categorize_stage("ksp :app (2 kt, 0 java)"),
            "Kotlin compilation"
        );
        assert_eq!(categorize_stage("d8 app (5 classes)"), "D8/R8");
        assert_eq!(categorize_stage("r8 shrink (1 pro rules)"), "D8/R8");
        assert_eq!(
            categorize_stage("aapt2 compile :app"),
            "resource processing"
        );
        assert_eq!(categorize_stage("zip pack (2 dex)"), "APK packaging");
        assert_eq!(categorize_stage("javac :app"), "other");

        let cats = category_durations(&stages);
        let get = |name: &str| {
            cats.iter()
                .find(|(c, _, _)| *c == name)
                .map(|(_, d, n)| (d.as_millis(), *n))
                .expect("category")
        };
        assert_eq!(get("dependency resolution"), (100, 1));
        assert_eq!(get("AAR extraction"), (50, 1));
        assert_eq!(get("Kotlin compilation"), (500, 1));
        assert_eq!(get("D8/R8"), (500, 2));
        assert_eq!(get("resource processing"), (40, 1));
        assert_eq!(get("APK packaging"), (10, 1));
        assert_eq!(get("other"), (20, 1));
    }

    #[test]
    fn renders_profile_lines_with_stages_cache_and_categories() {
        let res = BuildResult {
            artifact_path: PathBuf::from("/tmp/app-debug.apk"),
            artifact_bytes: 123,
            total_duration: Duration::from_millis(1200),
            stages: vec![
                StageReport {
                    label: "resolve (1 aar, 0 jar)".to_string(),
                    duration: Duration::from_millis(100),
                    cache_hit: true,
                },
                StageReport {
                    label: "kotlinc :app (daemon)".to_string(),
                    duration: Duration::from_millis(900),
                    cache_hit: false,
                },
                StageReport {
                    label: "zipalign (16k)".to_string(),
                    duration: Duration::from_millis(200),
                    cache_hit: false,
                },
            ],
            warnings: vec![],
            verify_output: String::new(),
            application_id: "com.example.app".to_string(),
        };
        let cas_root = std::env::temp_dir().join("rbuild_profile_test_no_daemon");
        let text = render_profile_lines(&res, &cas_root).join("\n");
        assert!(text.contains("Build profile"));
        assert!(text.contains("1.2s"));
        assert!(text.contains("3 (1 cache hit(s), 2 miss(es))"));
        assert!(text.contains("1/3 hit"));
        assert!(text.contains("dependency resolution"));
        assert!(text.contains("Kotlin compilation"));
        assert!(text.contains("APK packaging"));
        assert!(text.contains("resolve (1 aar, 0 jar)"));
        assert!(text.contains("kotlinc :app (daemon)"));
        assert!(text.contains("rbuild process"));
    }
}
