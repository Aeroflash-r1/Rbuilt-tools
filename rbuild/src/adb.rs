use std::path::Path;
use std::process::Command;

/// Validates an Android application ID / package name: two or more
/// dot-separated Java-style identifiers. This prevents shell metacharacters
/// or whitespace from ever reaching `adb shell`.
pub fn validate_package_name(package: &str) -> Result<(), String> {
    if package.is_empty() || package.len() > 255 {
        return Err(format!(
            "invalid package name '{package}': must be 1..=255 characters"
        ));
    }
    let segments: Vec<&str> = package.split('.').collect();
    if segments.len() < 2 {
        return Err(format!(
            "invalid package name '{package}': expected at least two dot-separated segments"
        ));
    }
    for seg in &segments {
        let mut chars = seg.chars();
        let Some(first) = chars.next() else {
            return Err(format!("invalid package name '{package}': empty segment"));
        };
        if !(first.is_ascii_alphabetic() || first == '_')
            || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(format!(
                "invalid package name '{package}': invalid segment '{seg}'"
            ));
        }
    }
    Ok(())
}

/// Validates an activity/component name as found in the manifest:
/// relative (`.MainActivity`), fully-qualified (`com.x.MainActivity`), or bare
/// (`MainActivity`), optionally with `$` inner classes. Only safe identifier
/// characters are allowed.
pub fn validate_activity_name(activity: &str) -> Result<(), String> {
    if activity.is_empty() || activity.len() > 255 {
        return Err(format!(
            "invalid activity name '{activity}': must be 1..=255 characters"
        ));
    }
    if !activity
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '$'))
    {
        return Err(format!(
            "invalid activity name '{activity}': contains unsafe characters"
        ));
    }
    let rest = activity.strip_prefix('.').unwrap_or(activity);
    if rest.is_empty() || rest.split('.').any(|seg| seg.is_empty()) {
        return Err(format!("invalid activity name '{activity}'"));
    }
    Ok(())
}

/// Detects device-side adb failures that still exit 0, e.g.
/// `Failure [INSTALL_FAILED_...]` or `Error: Activity class ... does not exist.`
pub fn adb_failure_line(combined: &str) -> Option<String> {
    for line in combined.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if t.contains("Failure [")
            || t.starts_with("Error:")
            || t.starts_with("Error type ")
            || t.starts_with("** Error:")
            || t.contains("No activities found")
            || t.contains("Monkey aborted")
        {
            return Some(t.to_string());
        }
    }
    None
}

fn find_adb() -> Result<String, String> {
    if let Ok(out) = Command::new("adb").arg("version").output() {
        if out.status.success() {
            return Ok("adb".to_string());
        }
    }
    if let Ok(sdk) = std::env::var("ANDROID_SDK_ROOT").or_else(|_| std::env::var("ANDROID_HOME")) {
        let candidate = Path::new(&sdk).join("platform-tools").join("adb");
        if candidate.is_file() {
            return Ok(candidate.display().to_string());
        }
    }
    Err("adb not found in PATH or $ANDROID_SDK_ROOT/platform-tools/adb".to_string())
}

fn ensure_device_connected(adb: &str) -> Result<String, String> {
    let out = Command::new(adb)
        .arg("devices")
        .output()
        .map_err(|e| format!("failed to run {adb} devices: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "adb devices failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut devices = Vec::new();
    for line in text.lines().skip(1) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 2 && parts[1] == "device" {
            devices.push(parts[0].to_string());
        }
    }
    devices.into_iter().next().ok_or_else(|| {
        "no authorized Android device or emulator connected (check `adb devices`)".to_string()
    })
}

pub fn install_apk(apk_path: &Path) -> Result<String, String> {
    let adb = find_adb()?;
    let serial = ensure_device_connected(&adb)?;
    let out = Command::new(&adb)
        .args(["-s", &serial, "install", "-r"])
        .arg(apk_path)
        .output()
        .map_err(|e| format!("failed to spawn adb install: {e}"))?;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if !out.status.success() {
        return Err(format!("adb install failed:\n{combined}"));
    }
    if let Some(line) = adb_failure_line(&combined) {
        return Err(format!("adb install failed ({line}):\n{combined}"));
    }
    Ok(format!("installed on {serial}: {}", combined.trim()))
}

pub fn launch_app(aapt2: &Path, apk_path: &Path, package: &str) -> Result<String, String> {
    validate_package_name(package)?;
    let adb = find_adb()?;
    let serial = ensure_device_connected(&adb)?;

    let activity = detect_launchable_activity(aapt2, apk_path);
    let out = if let Some(act) = activity {
        validate_activity_name(&act)?;
        let component = if act.starts_with('.') || act.contains('.') {
            format!("{package}/{act}")
        } else {
            format!("{package}/.{act}")
        };
        Command::new(&adb)
            .args(["-s", &serial, "shell", "am", "start", "-n", &component])
            .output()
            .map_err(|e| format!("failed to spawn adb shell am start: {e}"))?
    } else {
        Command::new(&adb)
            .args([
                "-s",
                &serial,
                "shell",
                "monkey",
                "-p",
                package,
                "-c",
                "android.intent.category.LAUNCHER",
                "1",
            ])
            .output()
            .map_err(|e| format!("failed to spawn adb shell monkey: {e}"))?
    };

    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if !out.status.success() {
        return Err(format!("failed to launch {package}:\n{combined}"));
    }
    if let Some(line) = adb_failure_line(&combined) {
        return Err(format!("failed to launch {package} ({line}):\n{combined}"));
    }
    Ok(format!("launched {package} on {serial}"))
}

fn detect_launchable_activity(aapt2: &Path, apk_path: &Path) -> Option<String> {
    let out = Command::new(aapt2)
        .args(["dump", "badging"])
        .arg(apk_path)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("launchable-activity:") {
            if let Some(idx) = rest.find("name='") {
                let val = &rest[idx + 6..];
                if let Some(end) = val.find('\'') {
                    return Some(val[..end].to_string());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_package_and_activity_identifiers() {
        for ok in ["com.example.app", "dev.rbuild.hello", "com.example.my_app2"] {
            assert!(validate_package_name(ok).is_ok(), "expected valid: {ok}");
        }
        for bad in [
            "",
            "app",
            "com..app",
            ".com.app",
            "com.app.",
            "com.example-app",
            "com.1app",
            "com.example.app;rm -rf /",
            "com.example.app\n",
            "com.example.app --x",
        ] {
            assert!(
                validate_package_name(bad).is_err(),
                "expected rejection: {bad:?}"
            );
        }
        for ok in [
            ".MainActivity",
            "com.example.MainActivity",
            "MainActivity",
            "MainActivity$Inner",
        ] {
            assert!(validate_activity_name(ok).is_ok(), "expected valid: {ok}");
        }
        for bad in [
            "",
            ".",
            "..Main",
            "Main Activity",
            "Main;rm -rf /",
            "Main\n",
            "a..b",
            "-Main",
            "com.example.MainActivity --es x y",
        ] {
            assert!(
                validate_activity_name(bad).is_err(),
                "expected rejection: {bad:?}"
            );
        }
    }

    #[test]
    fn detects_adb_failure_text_even_on_zero_exit() {
        assert!(adb_failure_line("Success\n").is_none());
        assert!(adb_failure_line("Starting: Intent { cmp=com.a/.Main }\n").is_none());
        assert!(adb_failure_line("Performing Streamed Install\nSuccess").is_none());
        assert!(adb_failure_line("Failure [INSTALL_FAILED_VERSION_DOWNGRADE]").is_some());
        assert!(adb_failure_line(
            "Error type 3\nError: Activity class {com.a/com.a.Main} does not exist."
        )
        .is_some());
        assert!(
            adb_failure_line("** Error: Activity not started, unable to resolve Intent").is_some()
        );
        assert!(adb_failure_line("** No activities found to run, monkey aborted.").is_some());
        assert!(adb_failure_line("Monkey aborted.").is_some());
    }
}
