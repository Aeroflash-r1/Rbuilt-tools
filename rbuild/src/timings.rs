use std::fs;
use std::path::Path;

use crate::pipeline::StageReport;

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
    use std::time::Duration;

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
}
