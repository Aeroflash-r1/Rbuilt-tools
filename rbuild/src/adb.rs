use std::path::Path;
use std::process::Command;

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
    Ok(format!("installed on {serial}: {}", combined.trim()))
}

pub fn launch_app(aapt2: &Path, apk_path: &Path, package: &str) -> Result<String, String> {
    let adb = find_adb()?;
    let serial = ensure_device_connected(&adb)?;

    let activity = detect_launchable_activity(aapt2, apk_path);
    let out = if let Some(act) = activity {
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
