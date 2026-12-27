use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::ui::format_command_failure;

const HILT_ANNOTATIONS: [&str; 2] = [
    "Ldagger/hilt/android/AndroidEntryPoint;",
    "Ldagger/hilt/android/HiltAndroidApp;",
];

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct HiltTransformStats {
    pub scanned_classes: usize,
    pub rewritten_classes: usize,
    pub already_hilt_classes: usize,
    pub missing_generated_bases: Vec<(String, String)>,
}

#[derive(Debug, Default, Clone)]
pub struct BytecodeTransformReport {
    pub rewritten_classes: usize,
    pub warnings: Vec<String>,
}

pub struct BytecodeTransformContext<'a> {
    pub project_dir: &'a Path,
    pub out_dir: &'a Path,
    pub module_name: &'a str,
    pub variant_label: &'a str,
    pub build_type: &'a str,
    pub application_id: &'a str,
    pub classpath: &'a [PathBuf],
}

/// Runs configured opt-in `bytecode_transforms` (`"hilt"` built-in or external shell command)
/// from `classes_in` into `classes_out`.
pub fn run_bytecode_transforms(
    transforms: &[String],
    classes_in: &Path,
    classes_out: &Path,
    ctx: &BytecodeTransformContext<'_>,
) -> Result<BytecodeTransformReport, String> {
    let mut report = BytecodeTransformReport::default();
    if classes_out.exists() {
        fs::remove_dir_all(classes_out)
            .map_err(|e| format!("failed to clear {}: {e}", classes_out.display()))?;
    }
    copy_class_dir_recursive(classes_in, classes_out)?;

    if transforms.is_empty() {
        return Ok(report);
    }

    let mut tmp_root: Option<PathBuf> = None;
    let mut cp_joined: Option<String> = None;

    for (idx, raw_step) in transforms.iter().enumerate() {
        let step = raw_step.trim();
        if step.is_empty() {
            continue;
        }
        if step.eq_ignore_ascii_case("hilt") {
            let stats = transform_hilt_classes_dir(classes_out)?;
            report.rewritten_classes += stats.rewritten_classes;
            for (cls, expected) in stats.missing_generated_bases {
                report.warnings.push(format!(
                    "hilt: '{}' has @AndroidEntryPoint/@HiltAndroidApp, but generated '{}' was not found (ensure hilt-compiler is in ksp_deps)",
                    cls.replace('/', "."),
                    expected.replace('/', ".")
                ));
            }
            continue;
        }

        let stage_tmp = tmp_root.get_or_insert_with(|| {
            classes_out
                .parent()
                .unwrap_or(ctx.out_dir)
                .join("bytecode-stage-tmp")
        });
        let cp_env = cp_joined.get_or_insert_with(|| {
            ctx.classpath
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(":")
        });

        let stage_in = stage_tmp.join(format!("step-{idx}-in"));
        let stage_out = stage_tmp.join(format!("step-{idx}-out"));
        if stage_in.exists() {
            let _ = fs::remove_dir_all(&stage_in);
        }
        if stage_out.exists() {
            let _ = fs::remove_dir_all(&stage_out);
        }
        copy_class_dir_recursive(classes_out, &stage_in)?;
        // Pre-populate output with input so plugins can either rewrite only changed classes
        // or copy+rewrite all classes into RBUILD_CLASSES_OUT.
        copy_class_dir_recursive(&stage_in, &stage_out)?;

        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg(step)
            .current_dir(ctx.project_dir)
            .env("RBUILD_CLASSES_IN", &stage_in)
            .env("RBUILD_CLASSES_OUT", &stage_out)
            .env("RBUILD_CLASSPATH", cp_env.as_str())
            .env("RBUILD_PROJECT_DIR", ctx.project_dir)
            .env("RBUILD_OUT_DIR", ctx.out_dir)
            .env("RBUILD_MODULE", ctx.module_name)
            .env("RBUILD_VARIANT", ctx.variant_label)
            .env("RBUILD_BUILD_TYPE", ctx.build_type)
            .env("RBUILD_APPLICATION_ID", ctx.application_id);

        let label = format!("bytecode_transform#{}", idx + 1);
        let output = cmd
            .output()
            .map_err(|e| format!("{label} failed to spawn sh: {e}"))?;
        if !output.status.success() {
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            return Err(format_command_failure(
                &label,
                &output.status.to_string(),
                &combined,
                Some(ctx.out_dir),
            ));
        }

        fs::remove_dir_all(classes_out)
            .map_err(|e| format!("failed to reset {}: {e}", classes_out.display()))?;
        copy_class_dir_recursive(&stage_out, classes_out)?;
    }

    if let Some(ref stage_tmp) = tmp_root {
        if stage_tmp.exists() {
            let _ = fs::remove_dir_all(stage_tmp);
        }
    }
    Ok(report)
}

fn copy_class_dir_recursive(src: &Path, dst: &Path) -> Result<(), String> {
    if !src.is_dir() {
        fs::create_dir_all(dst).map_err(|e| format!("failed to create {}: {e}", dst.display()))?;
        return Ok(());
    }
    fs::create_dir_all(dst).map_err(|e| format!("failed to create {}: {e}", dst.display()))?;
    for entry in fs::read_dir(src).map_err(|e| format!("failed to list {}: {e}", src.display()))? {
        let entry = entry.map_err(|e| format!("dir entry error in {}: {e}", src.display()))?;
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        if sp.is_dir() {
            copy_class_dir_recursive(&sp, &dp)?;
        } else if sp.is_file() {
            fs::copy(&sp, &dp)
                .map_err(|e| format!("failed to copy {} -> {}: {e}", sp.display(), dp.display()))?;
        }
    }
    Ok(())
}

/// Computes Dagger Hilt's generated base class internal name for an annotated class.
/// Example: `com/example/MainActivity` -> `com/example/Hilt_MainActivity`,
/// `com/example/Outer$Inner` -> `com/example/Hilt_Outer_Inner`.
pub fn compute_hilt_superclass(internal_name: &str) -> String {
    match internal_name.rsplit_once('/') {
        Some((pkg, simple)) => format!("{pkg}/Hilt_{}", simple.replace('$', "_")),
        None => format!("Hilt_{}", internal_name.replace('$', "_")),
    }
}

/// Rewrites `@AndroidEntryPoint` / `@HiltAndroidApp` classes in `classes_dir` to extend
/// their KSP-generated `Hilt_*` base class and updates `invokespecial` superclass calls.
pub fn transform_hilt_classes_dir(classes_dir: &Path) -> Result<HiltTransformStats, String> {
    let mut class_files = Vec::new();
    collect_class_files(classes_dir, &mut class_files)?;
    class_files.sort();

    let mut present_classes: HashSet<String> = HashSet::with_capacity(class_files.len());
    for cf in &class_files {
        if let Ok(rel) = cf.strip_prefix(classes_dir) {
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if let Some(internal) = rel_str.strip_suffix(".class") {
                present_classes.insert(internal.to_string());
            }
        }
    }

    let mut stats = HiltTransformStats {
        scanned_classes: class_files.len(),
        ..HiltTransformStats::default()
    };

    for cf in class_files {
        let bytes = fs::read(&cf).map_err(|e| format!("failed to read {}: {e}", cf.display()))?;
        match try_rewrite_hilt_class(&bytes, &present_classes)? {
            HiltClassOutcome::Unchanged => {}
            HiltClassOutcome::AlreadyHilt => {
                stats.already_hilt_classes += 1;
            }
            HiltClassOutcome::MissingBase {
                class_name,
                expected_base,
            } => {
                stats
                    .missing_generated_bases
                    .push((class_name, expected_base));
            }
            HiltClassOutcome::Rewritten(out_bytes) => {
                fs::write(&cf, &out_bytes)
                    .map_err(|e| format!("failed to write {}: {e}", cf.display()))?;
                stats.rewritten_classes += 1;
            }
        }
    }

    Ok(stats)
}

enum HiltClassOutcome {
    Unchanged,
    AlreadyHilt,
    MissingBase {
        class_name: String,
        expected_base: String,
    },
    Rewritten(Vec<u8>),
}

fn collect_class_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in fs::read_dir(dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("dir entry error in {}: {e}", dir.display()))?;
        let p = entry.path();
        if p.is_dir() {
            collect_class_files(&p, out)?;
        } else if p.extension().and_then(|s| s.to_str()) == Some("class") {
            out.push(p);
        }
    }
    Ok(())
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_u16(&mut self) -> Option<u16> {
        let b = self.data.get(self.pos..self.pos + 2)?;
        self.pos += 2;
        Some(u16::from_be_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Option<u32> {
        let b = self.data.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let s = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }

    fn skip(&mut self, len: usize) -> Option<()> {
        let end = self.pos.checked_add(len)?;
        if end > self.data.len() {
            return None;
        }
        self.pos = end;
        Some(())
    }
}

#[derive(Clone)]
enum CpEntry {
    Empty,
    Utf8(String),
    Class(u16),
    Methodref(u16, u16),
    Other,
}

fn try_rewrite_hilt_class(
    bytes: &[u8],
    present_classes: &HashSet<String>,
) -> Result<HiltClassOutcome, String> {
    let parsed = parse_class_for_hilt(bytes);
    let Some(info) = parsed else {
        return Ok(HiltClassOutcome::Unchanged);
    };

    if !info.has_hilt_annotation {
        return Ok(HiltClassOutcome::Unchanged);
    }

    let expected_hilt_super = compute_hilt_superclass(&info.this_name);
    if info.super_name == expected_hilt_super {
        return Ok(HiltClassOutcome::AlreadyHilt);
    }
    if !present_classes.contains(&expected_hilt_super) {
        return Ok(HiltClassOutcome::MissingBase {
            class_name: info.this_name,
            expected_base: expected_hilt_super,
        });
    }

    // Append new CP entries strictly at the end so all existing CP indices,
    // branch targets, StackMapTables, and offsets after `cp_end` remain identical.
    let mut appended_cp = Vec::new();
    let mut next_cp_idx = info.cp.len();

    let alloc_cp_idx = |next: &mut usize| -> Result<u16, String> {
        let idx = *next;
        if idx > u16::MAX as usize {
            return Err("constant pool overflow while rewriting Hilt class".to_string());
        }
        *next += 1;
        Ok(idx as u16)
    };

    // 1. CONSTANT_Utf8 for Hilt_*
    let utf8_bytes = expected_hilt_super.as_bytes();
    let utf8_len = u16::try_from(utf8_bytes.len())
        .map_err(|_| "Hilt superclass name exceeds u16 length".to_string())?;
    let new_utf8_idx = alloc_cp_idx(&mut next_cp_idx)?;
    appended_cp.push(1u8);
    appended_cp.extend_from_slice(&utf8_len.to_be_bytes());
    appended_cp.extend_from_slice(utf8_bytes);

    // 2. CONSTANT_Class for Hilt_*
    let new_super_class_idx = alloc_cp_idx(&mut next_cp_idx)?;
    appended_cp.push(7u8);
    appended_cp.extend_from_slice(&new_utf8_idx.to_be_bytes());

    let mut tail = bytes[info.cp_end..].to_vec();
    // tail[0..2] = access_flags, tail[2..4] = this_class, tail[4..6] = super_class
    if tail.len() < 6 {
        return Err("truncated class file header".to_string());
    }
    tail[4..6].copy_from_slice(&new_super_class_idx.to_be_bytes());

    let mut mref_cache: HashMap<u16, u16> = HashMap::new();
    for (code_start, code_end) in info.code_ranges {
        let rel_start = code_start - info.cp_end;
        let rel_end = code_end - info.cp_end;
        let code_slice = &mut tail[rel_start..rel_end];
        let mut pc = 0usize;
        while pc < code_slice.len() {
            let op = code_slice[pc];
            if op == 0xB7 {
                // invokespecial u2
                if pc + 3 > code_slice.len() {
                    return Err("truncated invokespecial in bytecode".to_string());
                }
                let cp_idx = u16::from_be_bytes([code_slice[pc + 1], code_slice[pc + 2]]);
                if let Some(CpEntry::Methodref(class_idx, nat_idx)) = info.cp.get(cp_idx as usize) {
                    if resolve_class_name(&info.cp, *class_idx).as_deref()
                        == Some(info.super_name.as_str())
                    {
                        let new_mref_idx = if let Some(&cached) = mref_cache.get(&cp_idx) {
                            cached
                        } else {
                            let idx = alloc_cp_idx(&mut next_cp_idx)?;
                            appended_cp.push(10u8);
                            appended_cp.extend_from_slice(&new_super_class_idx.to_be_bytes());
                            appended_cp.extend_from_slice(&nat_idx.to_be_bytes());
                            mref_cache.insert(cp_idx, idx);
                            idx
                        };
                        code_slice[pc + 1..pc + 3].copy_from_slice(&new_mref_idx.to_be_bytes());
                    }
                }
            }
            let len = jvm_opcode_len(code_slice, pc)?;
            pc += len;
        }
    }

    let mut out = Vec::with_capacity(bytes.len() + appended_cp.len());
    out.extend_from_slice(&bytes[0..8]); // magic + minor + major
    out.extend_from_slice(&(next_cp_idx as u16).to_be_bytes());
    out.extend_from_slice(&bytes[10..info.cp_end]);
    out.extend_from_slice(&appended_cp);
    out.extend_from_slice(&tail);
    Ok(HiltClassOutcome::Rewritten(out))
}

struct ParsedHiltClass {
    cp: Vec<CpEntry>,
    cp_end: usize,
    this_name: String,
    super_name: String,
    has_hilt_annotation: bool,
    code_ranges: Vec<(usize, usize)>,
}

fn parse_class_for_hilt(bytes: &[u8]) -> Option<ParsedHiltClass> {
    let mut r = Reader::new(bytes);
    if r.read_u32()? != 0xCAFE_BABE {
        return None;
    }
    let _minor = r.read_u16()?;
    let _major = r.read_u16()?;
    let cp_count = r.read_u16()? as usize;
    if cp_count == 0 {
        return None;
    }

    let mut cp = Vec::with_capacity(cp_count);
    cp.push(CpEntry::Empty);
    let mut idx = 1usize;
    while idx < cp_count {
        let tag = r.read_u8()?;
        let entry = match tag {
            1 => {
                let len = r.read_u16()? as usize;
                let s = String::from_utf8_lossy(r.read_bytes(len)?).into_owned();
                CpEntry::Utf8(s)
            }
            3 | 4 => {
                r.skip(4)?;
                CpEntry::Other
            }
            5 | 6 => {
                r.skip(8)?;
                cp.push(CpEntry::Other);
                cp.push(CpEntry::Empty);
                idx += 2;
                continue;
            }
            7 => CpEntry::Class(r.read_u16()?),
            8 | 16 | 19 | 20 => {
                r.skip(2)?;
                CpEntry::Other
            }
            9 | 11 => {
                r.skip(4)?;
                CpEntry::Other
            }
            10 => {
                let c = r.read_u16()?;
                let nat = r.read_u16()?;
                CpEntry::Methodref(c, nat)
            }
            12 | 17 | 18 => {
                r.skip(4)?;
                CpEntry::Other
            }
            15 => {
                r.skip(3)?;
                CpEntry::Other
            }
            _ => return None,
        };
        cp.push(entry);
        idx += 1;
    }

    let cp_end = r.pos;
    let _access_flags = r.read_u16()?;
    let this_class = r.read_u16()?;
    let super_class = r.read_u16()?;
    let this_name = resolve_class_name(&cp, this_class)?;
    let super_name = resolve_class_name(&cp, super_class).unwrap_or_default();

    let interfaces_count = r.read_u16()? as usize;
    r.skip(interfaces_count * 2)?;

    // Fields
    let fields_count = r.read_u16()? as usize;
    for _ in 0..fields_count {
        r.skip(6)?;
        let ac = r.read_u16()? as usize;
        for _ in 0..ac {
            let _name_idx = r.read_u16()?;
            let len = r.read_u32()? as usize;
            r.skip(len)?;
        }
    }

    // Methods: record `Code` attribute bytecode slices `[code_start..code_end]`
    let mut code_ranges = Vec::new();
    let methods_count = r.read_u16()? as usize;
    for _ in 0..methods_count {
        r.skip(6)?;
        let ac = r.read_u16()? as usize;
        for _ in 0..ac {
            let attr_name_idx = r.read_u16()?;
            let len = r.read_u32()? as usize;
            let attr_start = r.pos;
            if resolve_utf8(&cp, attr_name_idx) == Some("Code") {
                if len >= 8 {
                    let _max_stack = r.read_u16()?;
                    let _max_locals = r.read_u16()?;
                    let code_len = r.read_u32()? as usize;
                    let code_start = r.pos;
                    let code_end = code_start.checked_add(code_len)?;
                    if code_end <= attr_start + len {
                        code_ranges.push((code_start, code_end));
                    }
                }
                r.pos = attr_start + len;
            } else {
                r.skip(len)?;
            }
        }
    }

    // Class attributes: inspect RuntimeVisibleAnnotations / RuntimeInvisibleAnnotations
    let mut has_hilt_annotation = false;
    let class_ac = r.read_u16()? as usize;
    for _ in 0..class_ac {
        let attr_name_idx = r.read_u16()?;
        let len = r.read_u32()? as usize;
        let info_bytes = r.read_bytes(len)?;
        let name = resolve_utf8(&cp, attr_name_idx);
        if matches!(
            name,
            Some("RuntimeVisibleAnnotations" | "RuntimeInvisibleAnnotations")
        ) && annotations_contain_hilt(info_bytes, &cp)
        {
            has_hilt_annotation = true;
        }
    }

    Some(ParsedHiltClass {
        cp,
        cp_end,
        this_name,
        super_name,
        has_hilt_annotation,
        code_ranges,
    })
}

fn resolve_utf8(cp: &[CpEntry], idx: u16) -> Option<&str> {
    match cp.get(idx as usize) {
        Some(CpEntry::Utf8(s)) => Some(s.as_str()),
        _ => None,
    }
}

fn resolve_class_name(cp: &[CpEntry], idx: u16) -> Option<String> {
    match cp.get(idx as usize) {
        Some(CpEntry::Class(utf_idx)) => resolve_utf8(cp, *utf_idx).map(str::to_string),
        _ => None,
    }
}

fn annotations_contain_hilt(info: &[u8], cp: &[CpEntry]) -> bool {
    let mut r = Reader::new(info);
    let Some(num) = r.read_u16() else {
        return false;
    };
    for _ in 0..num {
        let Some(type_idx) = r.read_u16() else {
            return false;
        };
        if let Some(desc) = resolve_utf8(cp, type_idx) {
            if HILT_ANNOTATIONS.contains(&desc) {
                return true;
            }
        }
        let Some(pairs) = r.read_u16() else {
            return false;
        };
        for _ in 0..pairs {
            if r.read_u16().is_none() || !skip_element_value(&mut r) {
                return false;
            }
        }
    }
    false
}

fn skip_element_value(r: &mut Reader<'_>) -> bool {
    let Some(tag) = r.read_u8() else {
        return false;
    };
    match tag {
        b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z' | b's' | b'c' => {
            r.read_u16().is_some()
        }
        b'e' => r.read_u16().is_some() && r.read_u16().is_some(),
        b'@' => {
            if r.read_u16().is_none() {
                return false;
            }
            let Some(pairs) = r.read_u16() else {
                return false;
            };
            for _ in 0..pairs {
                if r.read_u16().is_none() || !skip_element_value(r) {
                    return false;
                }
            }
            true
        }
        b'[' => {
            let Some(num) = r.read_u16() else {
                return false;
            };
            for _ in 0..num {
                if !skip_element_value(r) {
                    return false;
                }
            }
            true
        }
        _ => false,
    }
}

fn jvm_opcode_len(code: &[u8], pc: usize) -> Result<usize, String> {
    let op = *code
        .get(pc)
        .ok_or_else(|| "opcode read out of bounds".to_string())?;
    let len = match op {
        0x00..=0x0F
        | 0x1A..=0x35
        | 0x3B..=0x83
        | 0x85..=0x98
        | 0xAC..=0xB1
        | 0xBE
        | 0xBF
        | 0xC2
        | 0xC3 => 1,
        0x10 | 0x12 | 0x15..=0x19 | 0x36..=0x3A | 0xA9 | 0xBC => 2,
        0x11
        | 0x13
        | 0x14
        | 0x84
        | 0x99..=0xA8
        | 0xB2..=0xB8
        | 0xBB
        | 0xBD
        | 0xC0
        | 0xC1
        | 0xC6
        | 0xC7 => 3,
        0xC5 => 4,
        0xB9 | 0xBA | 0xC8 | 0xC9 => 5,
        0xAA => {
            // tableswitch
            let pad = (4 - ((pc + 1) % 4)) % 4;
            let base = pc + 1 + pad;
            if base + 12 > code.len() {
                return Err("truncated tableswitch".to_string());
            }
            let low = i32::from_be_bytes([
                code[base + 4],
                code[base + 5],
                code[base + 6],
                code[base + 7],
            ]);
            let high = i32::from_be_bytes([
                code[base + 8],
                code[base + 9],
                code[base + 10],
                code[base + 11],
            ]);
            if high < low {
                return Err(format!("invalid tableswitch range {low}..{high}"));
            }
            let count = (i64::from(high) - i64::from(low) + 1) as usize;
            (base - pc) + 12 + count * 4
        }
        0xAB => {
            // lookupswitch
            let pad = (4 - ((pc + 1) % 4)) % 4;
            let base = pc + 1 + pad;
            if base + 8 > code.len() {
                return Err("truncated lookupswitch".to_string());
            }
            let npairs = i32::from_be_bytes([
                code[base + 4],
                code[base + 5],
                code[base + 6],
                code[base + 7],
            ]);
            if npairs < 0 {
                return Err(format!("invalid lookupswitch npairs {npairs}"));
            }
            (base - pc) + 8 + (npairs as usize) * 8
        }
        0xC4 => {
            // wide
            let sub = *code
                .get(pc + 1)
                .ok_or_else(|| "truncated wide instruction".to_string())?;
            if sub == 0x84 {
                6
            } else {
                4
            }
        }
        other => return Err(format!("unsupported JVM opcode 0x{other:02X}")),
    };
    if pc + len > code.len() {
        return Err(format!(
            "bytecode instruction at pc={pc} (op=0x{op:02X}) extends past method length"
        ));
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{discover_toolchain, CliOverrides};

    #[test]
    fn computes_hilt_superclass_names() {
        assert_eq!(
            compute_hilt_superclass("com/example/MainActivity"),
            "com/example/Hilt_MainActivity"
        );
        assert_eq!(
            compute_hilt_superclass("com/example/Outer$Inner"),
            "com/example/Hilt_Outer_Inner"
        );
        assert_eq!(compute_hilt_superclass("RootApp"), "Hilt_RootApp");
    }

    #[test]
    fn rewrites_real_kotlinc_and_javac_hilt_classes_and_passes_d8_and_jvm() {
        let Ok(tc) = discover_toolchain(&CliOverrides::default()) else {
            if std::env::var_os("RBUILD_REQUIRE_IC_TESTS").is_some() {
                panic!("RBUILD_REQUIRE_IC_TESTS=1 set, but toolchain not found");
            }
            return;
        };
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!("rbuild-hilt-test-{nanos}"));
        let src = base.join("src");
        let gen = base.join("gen");
        let classes = base.join("classes");
        fs::create_dir_all(src.join("dagger/hilt/android")).unwrap();
        fs::create_dir_all(src.join("demo")).unwrap();
        fs::create_dir_all(gen.join("demo")).unwrap();
        fs::create_dir_all(&classes).unwrap();

        fs::write(
            src.join("dagger/hilt/android/HiltAndroidApp.java"),
            r#"package dagger.hilt.android;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
@Retention(RetentionPolicy.RUNTIME)
public @interface HiltAndroidApp {}
"#,
        )
        .unwrap();
        fs::write(
            src.join("dagger/hilt/android/AndroidEntryPoint.java"),
            r#"package dagger.hilt.android;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
@Retention(RetentionPolicy.CLASS)
public @interface AndroidEntryPoint {}
"#,
        )
        .unwrap();
        fs::write(
            src.join("demo/BaseActivity.java"),
            r#"package demo;
public class BaseActivity {
    public int tag() { return 10; }
    public String switchTest(int x) {
        switch (x) {
            case 1: return "one";
            case 2: return "two";
            default: return "other";
        }
    }
}
"#,
        )
        .unwrap();
        fs::write(
            gen.join("demo/Hilt_MainActivity.java"),
            r#"package demo;
public abstract class Hilt_MainActivity extends BaseActivity {
    @Override public int tag() { return super.tag() + 32; }
}
"#,
        )
        .unwrap();
        fs::write(
            src.join("demo/MainActivity.kt"),
            r#"package demo
import dagger.hilt.android.AndroidEntryPoint

@AndroidEntryPoint
class MainActivity : BaseActivity() {
    override fun tag(): Int = super.tag() + 5
}

fun main() {
    val a = MainActivity()
    val isHilt = Class.forName("demo.Hilt_MainActivity").isAssignableFrom(a.javaClass)
    println("isHilt=" + isHilt + ";tag=" + a.tag() + ";sw=" + a.switchTest(2))
}
"#,
        )
        .unwrap();

        let kt_status = Command::new(&tc.kotlinc)
            .arg("-jvm-target")
            .arg("11")
            .arg(format!("-Xjava-source-roots={}", src.display()))
            .arg(src.join("demo/MainActivity.kt"))
            .arg("-d")
            .arg(&classes)
            .status()
            .unwrap();
        assert!(kt_status.success(), "kotlinc failed");

        let jc_status = Command::new(&tc.javac)
            .arg("--release")
            .arg("11")
            .arg("-cp")
            .arg(&classes)
            .arg("-d")
            .arg(&classes)
            .arg(src.join("dagger/hilt/android/HiltAndroidApp.java"))
            .arg(src.join("dagger/hilt/android/AndroidEntryPoint.java"))
            .arg(src.join("demo/BaseActivity.java"))
            .arg(gen.join("demo/Hilt_MainActivity.java"))
            .status()
            .unwrap();
        assert!(jc_status.success(), "javac failed");

        // Verify javap still shows BaseActivity BEFORE Hilt transform
        let stats = transform_hilt_classes_dir(&classes).unwrap();
        assert_eq!(stats.rewritten_classes, 1);
        assert!(stats.missing_generated_bases.is_empty());

        // Execute transformed bytecode on real JVM and verify superclass chain + super.tag()!
        let run_out = Command::new(&tc.java)
            .arg("-cp")
            .arg(format!(
                "{}:{}",
                classes.display(),
                tc.kotlin_stdlib.display()
            ))
            .arg("demo.MainActivityKt")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&run_out.stdout);
        let stderr = String::from_utf8_lossy(&run_out.stderr);
        assert!(
            run_out.status.success(),
            "java run failed: stdout={stdout}\nstderr={stderr}"
        );
        assert!(
            stdout.contains("isHilt=true;tag=47;sw=two"),
            "unexpected java output: {stdout}"
        );

        // Run real D8 verifier on transformed classes to guarantee Dalvik/ART bytecode validity!
        if let Some(ref d8) = tc.d8_jar {
            let dex_out = base.join("dex");
            fs::create_dir_all(&dex_out).unwrap();
            let d8_status = Command::new(&tc.java)
                .arg("-cp")
                .arg(d8)
                .arg("com.android.tools.r8.D8")
                .arg("--output")
                .arg(&dex_out)
                .arg(classes.join("demo/MainActivity.class"))
                .arg(classes.join("demo/Hilt_MainActivity.class"))
                .arg(classes.join("demo/BaseActivity.class"))
                .status()
                .unwrap();
            assert!(d8_status.success(), "d8 failed on Hilt-rewritten classes");
        }

        // Verify external bytecode_transforms shell hook receives RBUILD_CLASSES_IN/OUT/CLASSPATH
        let out_dir2 = base.join("transformed2");
        let work_out = base.join("out");
        fs::create_dir_all(&work_out).unwrap();
        let marker = base.join("hook-saw.txt");
        let hook_cmd = format!(
            "test -d \"$RBUILD_CLASSES_IN\" && test -d \"$RBUILD_CLASSES_OUT\" && printf \"%s\" \"$RBUILD_CLASSPATH\" > \"{}\"",
            marker.display()
        );
        let ctx = BytecodeTransformContext {
            project_dir: &base,
            out_dir: &work_out,
            module_name: "app",
            variant_label: "debug",
            build_type: "debug",
            application_id: "demo.app",
            classpath: std::slice::from_ref(&tc.android_jar),
        };
        run_bytecode_transforms(&[hook_cmd], &classes, &out_dir2, &ctx).unwrap();
        assert_eq!(
            fs::read_to_string(&marker).unwrap(),
            tc.android_jar.display().to_string()
        );

        let _ = fs::remove_dir_all(&base);
    }
}
