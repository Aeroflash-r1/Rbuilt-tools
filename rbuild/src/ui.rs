//! Compact, zero-dependency terminal UI for live build progress, warnings, and readable errors.
//!
//! - Uses single-line in-place Braille spinner updates on interactive TTYs (honors `NO_COLOR` and `TERM=dumb`).
//! - Falls back to clean single-line status messages with no ANSI escapes when piped/non-TTY.
//! - Provides shared stdout/stderr styling helpers for cohesive CLI typography.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const MAX_ERROR_LINES: usize = 24;
const RULE_LINE: &str = "──────────────────────────────────────────────────────────────────";

fn env_allows_color() -> bool {
    if env::var_os("NO_COLOR").is_some() {
        return false;
    }
    env::var("TERM").map(|t| t != "dumb").unwrap_or(true)
}

pub fn colors_enabled() -> bool {
    io::stderr().is_terminal() && env_allows_color()
}

pub fn stdout_colors_enabled() -> bool {
    io::stdout().is_terminal() && env_allows_color()
}

fn paint(color: bool, code: &str, text: &str) -> String {
    if color {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

/// Zero-dependency semantic terminal styling helper.
#[derive(Clone, Copy)]
pub struct Style {
    pub color: bool,
}

impl Style {
    pub fn stdout() -> Self {
        Self {
            color: stdout_colors_enabled(),
        }
    }

    pub fn stderr() -> Self {
        Self {
            color: colors_enabled(),
        }
    }

    pub fn brand(self, s: &str) -> String {
        paint(self.color, "1;36", s)
    }

    pub fn accent(self, s: &str) -> String {
        paint(self.color, "36", s)
    }

    pub fn bold(self, s: &str) -> String {
        paint(self.color, "1", s)
    }

    pub fn dim(self, s: &str) -> String {
        paint(self.color, "2", s)
    }

    pub fn ok(self, s: &str) -> String {
        paint(self.color, "1;32", s)
    }

    pub fn green(self, s: &str) -> String {
        paint(self.color, "32", s)
    }

    pub fn warn(self, s: &str) -> String {
        paint(self.color, "33", s)
    }

    pub fn err(self, s: &str) -> String {
        paint(self.color, "1;31", s)
    }

    pub fn rule(self) -> String {
        self.dim(RULE_LINE)
    }

    pub fn section(self, title: &str) -> String {
        let marker = self.accent("▸");
        let heading = self.bold(title);
        format!("{marker} {heading}")
    }

    pub fn banner(self, title: &str, subtitle: &str) -> String {
        let mark = self.brand("◆");
        let t = self.bold(title);
        if subtitle.is_empty() {
            format!("{mark} {t}")
        } else {
            format!("{mark} {t}  {}", self.dim(subtitle))
        }
    }

    pub fn tag_pass(self, label: &str) -> String {
        format!("[{}]", self.ok(label))
    }

    pub fn tag_warn(self, label: &str) -> String {
        format!("[{}]", self.warn(label))
    }

    pub fn tag_fail(self, label: &str) -> String {
        format!("[{}]", self.err(label))
    }

    pub fn tag_muted(self, label: &str) -> String {
        format!("[{}]", self.dim(label))
    }
}

pub fn fmt_duration(d: Duration) -> String {
    let ms = d.as_secs_f64() * 1000.0;
    if ms < 1000.0 {
        format!("{ms:.0} ms")
    } else if ms < 60_000.0 {
        format!("{:.1}s", d.as_secs_f64())
    } else {
        let secs = d.as_secs();
        let mins = secs / 60;
        let rem = secs % 60;
        format!("{mins}m {rem:02}s")
    }
}

pub fn fmt_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes >= 1024 * 1024 {
        format!("{:.2} MB", bytes as f64 / MIB)
    } else if bytes >= 1024 {
        format!("{:.1} KB", bytes as f64 / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn truncate_display(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// Live single-line stage progress reporter.
pub struct LiveProgress {
    tty: bool,
    color: bool,
    stop: Option<Arc<AtomicBool>>,
    handle: Option<JoinHandle<()>>,
    active_label: Option<String>,
    detail: Arc<Mutex<String>>,
}

impl LiveProgress {
    pub fn new() -> Self {
        Self {
            tty: io::stderr().is_terminal(),
            color: colors_enabled(),
            stop: None,
            handle: None,
            active_label: None,
            detail: Arc::new(Mutex::new(String::new())),
        }
    }

    pub fn detail_sink(&self) -> Arc<Mutex<String>> {
        Arc::clone(&self.detail)
    }

    pub fn header(&self, line: &str) {
        let st = Style { color: self.color };
        let mark = st.brand("◆");
        let name = st.brand("rbuild");
        let body = if let Some((head, meta)) = line.split_once("  (") {
            let meta_clean = meta.strip_suffix(')').unwrap_or(meta);
            format!("{}  {}", st.bold(head), st.dim(&format!("({meta_clean})")))
        } else {
            st.bold(line)
        };
        eprintln!("{mark} {name}  {body}");
        eprintln!("  {}", st.dim(RULE_LINE));
    }

    pub fn start_stage(&mut self, label: &str) {
        self.cancel_spinner();
        if let Ok(mut d) = self.detail.lock() {
            d.clear();
        }
        self.active_label = Some(label.to_string());
        if !self.tty {
            return;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let detail_bg = Arc::clone(&self.detail);
        let label_owned = label.to_string();
        let color = self.color;
        let start = Instant::now();
        let handle = thread::spawn(move || {
            let mut frame = 0usize;
            while !stop_bg.load(Ordering::Relaxed) {
                let spin = paint(color, "1;36", SPINNER[frame % SPINNER.len()]);
                let elapsed = paint(color, "2", &fmt_duration(start.elapsed()));
                let detail_str = detail_bg.lock().map(|g| g.clone()).unwrap_or_default();
                let text = if detail_str.is_empty() {
                    format!("{label_owned:<44}")
                } else {
                    let combined = format!("{label_owned} ({detail_str})");
                    format!("{:<56}", truncate_display(&combined, 56))
                };
                let mut err = io::stderr().lock();
                let _ = write!(err, "\r\x1b[2K  {spin} {text} {elapsed:>8}");
                let _ = err.flush();
                frame += 1;
                thread::sleep(Duration::from_millis(100));
            }
        });
        self.stop = Some(stop);
        self.handle = Some(handle);
    }

    pub fn finish_stage(&mut self, label: &str, duration: Duration, cache_hit: bool) {
        self.cancel_spinner();
        self.active_label = None;
        let dur = fmt_duration(duration);
        let mut err = io::stderr().lock();
        if self.tty {
            let _ = write!(err, "\r\x1b[2K");
        }
        if cache_hit {
            let icon = paint(self.color, "36", "●");
            let tag = paint(self.color, "2;36", "cached");
            let d = paint(self.color, "2", &dur);
            let _ = writeln!(err, "  {icon} {label:<44} {d:>8}  {tag}");
        } else {
            let icon = paint(self.color, "1;32", "✓");
            let d = paint(self.color, "2", &dur);
            let _ = writeln!(err, "  {icon} {label:<44} {d:>8}");
        }
        let _ = err.flush();
    }

    pub fn fail_active(&mut self) {
        if let Some(label) = self.active_label.take() {
            self.cancel_spinner();
            let mut err = io::stderr().lock();
            if self.tty {
                let _ = write!(err, "\r\x1b[2K");
            }
            let icon = paint(self.color, "1;31", "✗");
            let lbl = paint(self.color, "1;31", &label);
            let _ = writeln!(err, "  {icon} {lbl}");
            let _ = err.flush();
        } else {
            self.cancel_spinner();
        }
    }

    fn cancel_spinner(&mut self) {
        if let Some(flag) = self.stop.take() {
            flag.store(true, Ordering::Relaxed);
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Standalone single-line progress reporter for work outside a `LiveProgress` stage
/// (for example dependency downloads in the `deps` command). On interactive terminals
/// it animates one updating line with elapsed time; when piped/non-TTY it stays silent
/// until `finish`, then emits one clean summary line.
pub struct StatusLine {
    tty: bool,
    color: bool,
    stop: Option<Arc<AtomicBool>>,
    handle: Option<JoinHandle<()>>,
    detail: Arc<Mutex<String>>,
    finished: bool,
}

impl StatusLine {
    pub fn start(initial_detail: impl Into<String>) -> Self {
        let tty = io::stderr().is_terminal();
        let color = colors_enabled();
        let detail = Arc::new(Mutex::new(initial_detail.into()));
        let mut line = Self {
            tty,
            color,
            stop: None,
            handle: None,
            detail,
            finished: false,
        };
        if !tty {
            return line;
        }
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let detail_bg = Arc::clone(&line.detail);
        let start = Instant::now();
        let handle = thread::spawn(move || {
            let mut frame = 0usize;
            while !stop_bg.load(Ordering::Relaxed) {
                let spin = paint(color, "1;36", SPINNER[frame % SPINNER.len()]);
                let detail_str = detail_bg.lock().map(|g| g.clone()).unwrap_or_default();
                let text = format!("{:<56}", truncate_display(&detail_str, 56));
                let elapsed = paint(color, "2", &fmt_duration(start.elapsed()));
                let mut err = io::stderr().lock();
                let _ = write!(err, "\r\x1b[2K  {spin} {text} {elapsed:>8}");
                let _ = err.flush();
                frame += 1;
                thread::sleep(Duration::from_millis(100));
            }
        });
        line.stop = Some(stop);
        line.handle = Some(handle);
        line
    }

    pub fn detail_sink(&self) -> Arc<Mutex<String>> {
        Arc::clone(&self.detail)
    }

    pub fn finish(mut self, ok: bool, summary: &str) {
        self.cancel();
        if self.tty {
            let mut err = io::stderr().lock();
            let _ = write!(err, "\r\x1b[2K");
            let _ = err.flush();
        }
        let st = Style { color: self.color };
        let icon = if ok { st.ok("✓") } else { st.err("✗") };
        eprintln!("  {icon} {summary}");
        self.finished = true;
    }

    fn cancel(&mut self) {
        if let Some(flag) = self.stop.take() {
            flag.store(true, Ordering::Relaxed);
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for StatusLine {
    fn drop(&mut self) {
        self.cancel();
        if self.tty && !self.finished {
            let mut err = io::stderr().lock();
            let _ = write!(err, "\r\x1b[2K");
            let _ = err.flush();
        }
    }
}

impl Default for LiveProgress {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for LiveProgress {
    fn drop(&mut self) {
        self.cancel_spinner();
    }
}

/// Prints a concise, colored warning list.
pub fn print_warnings(warnings: &[String]) {
    if warnings.is_empty() {
        return;
    }
    let st = Style::stderr();
    eprintln!("  {}", st.dim(RULE_LINE));
    let icon = st.warn("▲");
    for w in warnings {
        eprintln!("  {icon} {}", st.warn(w));
    }
}

/// Prints a crisp build completion summary.
#[allow(clippy::too_many_arguments)]
pub fn print_build_footer(
    artifact: &Path,
    bytes: u64,
    total: Duration,
    hits: usize,
    total_stages: usize,
    verify_line: &str,
    application_id: &str,
    slowest: Option<(&str, Duration)>,
) {
    let st = Style::stderr();
    let ok = st.ok("✓");
    let built = st.ok("Built");
    let path_str = st.bold(&artifact.display().to_string());
    let size = fmt_bytes(bytes);
    let dur = fmt_duration(total);
    let meta = st.dim(&format!("({hits}/{total_stages} cached)"));
    eprintln!("  {}", st.dim(RULE_LINE));
    eprintln!("  {ok} {built} {path_str}  ·  {size}  in {dur}  {meta}");
    if !verify_line.is_empty() {
        eprintln!("    {} {}", st.green("✓"), st.dim(verify_line));
    }
    let mut facts = Vec::new();
    if let Some((label, duration)) = slowest {
        facts.push(format!(
            "{} {} {}",
            st.dim("slowest"),
            st.bold(label),
            st.dim(&format!("({})", fmt_duration(duration)))
        ));
    }
    if !application_id.is_empty() {
        facts.push(format!("{} {}", st.dim("app id"), st.bold(application_id)));
    }
    if !facts.is_empty() {
        eprintln!("    {}", facts.join(&st.dim("  ·  ")));
    }
}

/// Saves full raw tool output to `out_dir/last-error.log` and formats a compact high-signal message.
pub fn format_command_failure(
    label: &str,
    status: &str,
    raw_output: &str,
    out_dir: Option<&Path>,
) -> String {
    let saved_path = out_dir.and_then(|dir| {
        if fs::create_dir_all(dir).is_err() {
            return None;
        }
        let log_path = dir.join("last-error.log");
        fs::write(
            &log_path,
            format!("=== {label} ({status}) ===\n{raw_output}"),
        )
        .ok()?;
        Some(log_path)
    });

    let highlights = extract_error_lines(raw_output);
    let mut msg = format!("{label} failed ({status})");
    if !highlights.is_empty() {
        msg.push('\n');
        for line in &highlights {
            msg.push_str("\n  ");
            msg.push_str(line);
        }
    }
    if let Some(p) = saved_path {
        msg.push_str(&format!("\n\n  Full log: {}", p.display()));
    }
    msg
}

/// Extracts high-signal compiler error lines (including caret context lines right below errors).
pub fn extract_error_lines(raw: &str) -> Vec<String> {
    let lines: Vec<&str> = raw.lines().collect();
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let mut keep_next_caret = false;
    let mut truncated = 0usize;

    let mut i = 0usize;
    while i < lines.len() {
        let trimmed = lines[i].trim_end();
        let l = trimmed.trim();
        if l.is_empty() {
            keep_next_caret = false;
            i += 1;
            continue;
        }
        let lower = l.to_ascii_lowercase();
        let is_caret = keep_next_caret
            && (l.contains('^') || l.starts_with("symbol:") || l.starts_with("location:"));
        let is_err = lower.contains(": error:")
            || lower.starts_with("error:")
            || lower.starts_with("error in ")
            || lower.starts_with("error ")
            || lower.starts_with("e: ")
            || lower.starts_with("aapt:")
            || lower.starts_with("exception ")
            || lower.starts_with("caused by:")
            || lower.contains("compilation failed")
            || lower.contains("unresolved reference")
            || lower.contains("missing class")
            || lower.contains("cannot find symbol")
            || lower.contains("duplicate class");
        if is_err || is_caret {
            let should_push = is_caret || seen.insert(l.to_string());
            if should_push {
                if out.len() < MAX_ERROR_LINES {
                    out.push(trimmed.trim_start().to_string());
                    // Include Kotlin/javac source line + caret marker right below an error line.
                    if is_err && i + 2 < lines.len() {
                        let next_src = lines[i + 1].trim_end();
                        let next_caret = lines[i + 2].trim();
                        if !next_src.trim().is_empty()
                            && !next_caret.is_empty()
                            && next_caret.chars().all(|c| c == '^' || c == '~' || c == ' ')
                            && next_caret.contains('^')
                            && out.len() + 2 <= MAX_ERROR_LINES
                        {
                            out.push(format!("  {}", next_src.trim()));
                            out.push(format!("  {next_caret}"));
                            keep_next_caret = false;
                            i += 3;
                            continue;
                        }
                    }
                } else {
                    truncated += 1;
                }
            }
            keep_next_caret = is_err;
        } else {
            keep_next_caret = false;
        }
        i += 1;
    }

    if out.is_empty() {
        // Fallback: tail the last 12 non-empty lines so unfamiliar tool errors are never hidden.
        let tail: Vec<String> = lines
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .rev()
            .take(12)
            .map(|s| s.to_string())
            .collect();
        return tail.into_iter().rev().collect();
    }

    if truncated > 0 {
        out.push(format!("... and {truncated} more error line(s)"));
    }
    out
}

/// Prints a formatted top-level error with highlighted `error:` markers.
pub fn print_error(err: &str) {
    let color = colors_enabled();
    let st = Style { color };
    let mut lines = err.lines();
    if let Some(first) = lines.next() {
        let icon = st.err("✗");
        let head = st.err(first);
        eprintln!("{icon} {head}");
    }
    let bar = paint(color, "31", "│");
    for line in lines {
        let trimmed = line.trim_start();
        if trimmed.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if trimmed.starts_with("Full log:") {
            eprintln!("  {}", st.dim(trimmed));
        } else if lower.contains("error:") || lower.contains("unresolved reference") {
            eprintln!("  {bar} {}", paint(color, "31", trimmed));
        } else if trimmed.starts_with('^') {
            eprintln!("  {bar}   {}", paint(color, "1;33", trimmed));
        } else {
            eprintln!("  {bar} {trimmed}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_durations_and_bytes_cleanly() {
        assert_eq!(fmt_duration(Duration::from_millis(42)), "42 ms");
        assert_eq!(fmt_duration(Duration::from_millis(3_450)), "3.5s");
        assert_eq!(fmt_duration(Duration::from_secs(125)), "2m 05s");
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(2048), "2.0 KB");
        assert_eq!(fmt_bytes(5 * 1024 * 1024), "5.00 MB");
    }

    #[test]
    fn extracts_kotlin_errors_with_caret_and_deduplicates() {
        let log = "\
            info: loading compiler plugins\n\
            app/src/Main.kt:12:5: error: unresolved reference 'foo'.\n\
                foo()\n\
                ^^^\n\
            app/src/Main.kt:12:5: error: unresolved reference 'foo'.\n\
            warning: unused variable x\n\
            app/src/Bar.kt:8:1: error: syntax error\n\
        ";
        let got = extract_error_lines(log);
        assert_eq!(
            got,
            vec![
                "app/src/Main.kt:12:5: error: unresolved reference 'foo'.",
                "  foo()",
                "  ^^^",
                "app/src/Bar.kt:8:1: error: syntax error",
            ]
        );
    }

    #[test]
    fn falls_back_to_tail_when_no_error_keyword_present() {
        let log = "\nline 1\nline 2\nfatal boom\n";
        assert_eq!(
            extract_error_lines(log),
            vec!["line 1", "line 2", "fatal boom"]
        );
    }
}
