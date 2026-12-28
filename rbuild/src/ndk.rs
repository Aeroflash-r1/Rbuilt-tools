use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::cas::{hash_file_into, CasCache, Sha256};
use crate::config::{
    is_elf_compatible_with_host, is_elf_machine_compatible, BuildType, CppStl, ModuleConfig,
    Toolchain,
};

pub const ELF_PAGE_SIZE_16K: u64 = 16_384;

/// Inspects an ELF shared library buffer and returns the minimum `p_align`
/// across all `PT_LOAD` (`p_type == 1`) program headers.
/// Android 15+ requires `p_align >= 16384` (16 KB) on 64-bit ABIs.
/// Converts a 64-bit ELF offset to `usize` without truncation on 32-bit hosts.
fn usize_from_u64(v: u64) -> Result<usize, String> {
    usize::try_from(v).map_err(|_| "ELF offset does not fit in target pointer size".to_string())
}

pub fn check_elf_16k_alignment(bytes: &[u8]) -> Result<u64, String> {
    if bytes.len() < 52 || &bytes[0..4] != b"\x7fELF" {
        return Err("not a valid ELF binary".to_string());
    }
    let ei_class = bytes[4];
    let ei_data = bytes[5];
    let le = match ei_data {
        1 => true,
        2 => false,
        other => return Err(format!("unknown ELF endianness EI_DATA={other}")),
    };

    let mut min_align: Option<u64> = None;
    match ei_class {
        2 => {
            // ELF64
            if bytes.len() < 64 {
                return Err("truncated ELF64 header".to_string());
            }
            let phoff = usize_from_u64(read_u64(bytes, 32, le)?)?;
            let phentsize = read_u16(bytes, 54, le)? as usize;
            let phnum = read_u16(bytes, 56, le)? as usize;
            if phentsize < 56 {
                return Err(format!("invalid ELF64 phentsize {phentsize}"));
            }
            for i in 0..phnum {
                let rel = i
                    .checked_mul(phentsize)
                    .ok_or_else(|| "ELF64 phdr offset overflow".to_string())?;
                let off = phoff
                    .checked_add(rel)
                    .ok_or_else(|| "ELF64 phdr offset overflow".to_string())?;
                let entry_end = off
                    .checked_add(56)
                    .ok_or_else(|| "ELF64 phdr offset overflow".to_string())?;
                if entry_end > bytes.len() {
                    return Err("truncated ELF64 program header table".to_string());
                }
                let p_type = read_u32(bytes, off, le)?;
                if p_type == 1 {
                    let p_align = read_u64(bytes, off + 48, le)?;
                    min_align = Some(min_align.map_or(p_align, |m| m.min(p_align)));
                }
            }
        }
        1 => {
            // ELF32
            let phoff = read_u32(bytes, 28, le)? as usize;
            let phentsize = read_u16(bytes, 42, le)? as usize;
            let phnum = read_u16(bytes, 44, le)? as usize;
            if phentsize < 32 {
                return Err(format!("invalid ELF32 phentsize {phentsize}"));
            }
            for i in 0..phnum {
                let rel = i
                    .checked_mul(phentsize)
                    .ok_or_else(|| "ELF32 phdr offset overflow".to_string())?;
                let off = phoff
                    .checked_add(rel)
                    .ok_or_else(|| "ELF32 phdr offset overflow".to_string())?;
                let entry_end = off
                    .checked_add(32)
                    .ok_or_else(|| "ELF32 phdr offset overflow".to_string())?;
                if entry_end > bytes.len() {
                    return Err("truncated ELF32 program header table".to_string());
                }
                let p_type = read_u32(bytes, off, le)?;
                if p_type == 1 {
                    let p_align = u64::from(read_u32(bytes, off + 28, le)?);
                    min_align = Some(min_align.map_or(p_align, |m| m.min(p_align)));
                }
            }
        }
        other => return Err(format!("unknown ELF class EI_CLASS={other}")),
    }

    min_align.ok_or_else(|| "ELF contains no PT_LOAD segments".to_string())
}

fn read_u16(b: &[u8], off: usize, le: bool) -> Result<u16, String> {
    let s: [u8; 2] = b
        .get(off..off + 2)
        .ok_or_else(|| "ELF read_u16 out of bounds".to_string())?
        .try_into()
        .map_err(|_| "slice mismatch".to_string())?;
    Ok(if le {
        u16::from_le_bytes(s)
    } else {
        u16::from_be_bytes(s)
    })
}

fn read_u32(b: &[u8], off: usize, le: bool) -> Result<u32, String> {
    let s: [u8; 4] = b
        .get(off..off + 4)
        .ok_or_else(|| "ELF read_u32 out of bounds".to_string())?
        .try_into()
        .map_err(|_| "slice mismatch".to_string())?;
    Ok(if le {
        u32::from_le_bytes(s)
    } else {
        u32::from_be_bytes(s)
    })
}

fn read_u64(b: &[u8], off: usize, le: bool) -> Result<u64, String> {
    let s: [u8; 8] = b
        .get(off..off + 8)
        .ok_or_else(|| "ELF read_u64 out of bounds".to_string())?
        .try_into()
        .map_err(|_| "slice mismatch".to_string())?;
    Ok(if le {
        u64::from_le_bytes(s)
    } else {
        u64::from_be_bytes(s)
    })
}

struct AbiMapping {
    clang_triple: &'static str,
    sysroot_lib_triple: &'static str,
    rust_target: &'static str,
    cargo_env_key: &'static str,
}

fn map_abi(abi: &str) -> Result<AbiMapping, String> {
    match abi {
        "arm64-v8a" => Ok(AbiMapping {
            clang_triple: "aarch64-linux-android",
            sysroot_lib_triple: "aarch64-linux-android",
            rust_target: "aarch64-linux-android",
            cargo_env_key: "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER",
        }),
        "armeabi-v7a" => Ok(AbiMapping {
            clang_triple: "armv7a-linux-androideabi",
            sysroot_lib_triple: "arm-linux-androideabi",
            rust_target: "armv7-linux-androideabi",
            cargo_env_key: "CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER",
        }),
        "x86_64" => Ok(AbiMapping {
            clang_triple: "x86_64-linux-android",
            sysroot_lib_triple: "x86_64-linux-android",
            rust_target: "x86_64-linux-android",
            cargo_env_key: "CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER",
        }),
        "x86" => Ok(AbiMapping {
            clang_triple: "i686-linux-android",
            sysroot_lib_triple: "i686-linux-android",
            rust_target: "i686-linux-android",
            cargo_env_key: "CARGO_TARGET_I686_LINUX_ANDROID_LINKER",
        }),
        other => Err(format!(
            "unsupported Android ABI '{other}' (expected arm64-v8a, armeabi-v7a, x86_64, or x86)"
        )),
    }
}

fn collect_exts(dir: &Path, exts: &[&str], out: &mut Vec<PathBuf>) -> Result<(), String> {
    if !dir.is_dir() {
        return Ok(());
    }
    let mut entries: Vec<_> = fs::read_dir(dir)
        .map_err(|e| format!("failed to list {}: {e}", dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to read dir entry in {}: {e}", dir.display()))?;
    entries.sort_by_key(|e| e.path());
    for entry in entries {
        let p = entry.path();
        if p.file_name().and_then(|s| s.to_str()) == Some("target") {
            continue;
        }
        if p.is_dir() {
            collect_exts(&p, exts, out)?;
        } else if let Some(ext) = p.extension().and_then(|s| s.to_str()) {
            if exts.contains(&ext) {
                out.push(p);
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NdkHostCompat {
    Compatible,
    TermuxGlibcBinary {
        interp: String,
    },
    ArchMismatch {
        host_arch: String,
        binary_machine: u16,
    },
    MissingPrebuilt,
}

#[derive(Debug, Clone)]
pub struct NdkProbe {
    pub revision: Option<String>,
    pub prebuilt_tags: Vec<String>,
    pub selected_tag: Option<String>,
    pub clang_interp: Option<String>,
    pub host_compat: NdkHostCompat,
}

fn prebuilt_bin_has_compatible_tool(bin_dir: &Path) -> bool {
    for name in ["clang", "clang++", "llvm-ar", "ld.lld"] {
        let cand = bin_dir.join(name);
        if cand.is_file() {
            return is_elf_compatible_with_host(&cand);
        }
    }
    if let Ok(entries) = fs::read_dir(bin_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_file() {
                if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                    if name.ends_with("-clang") || name.ends_with("-clang++") {
                        return is_elf_compatible_with_host(&p);
                    }
                }
            }
        }
    }
    true
}

fn find_ndk_llvm_bin_with_tag(ndk_dir: &Path) -> Result<(String, PathBuf), String> {
    let prebuilt = ndk_dir.join("toolchains").join("llvm").join("prebuilt");
    if !prebuilt.is_dir() {
        return Err(format!(
            "invalid NDK directory {} (missing toolchains/llvm/prebuilt)",
            ndk_dir.display()
        ));
    }
    let preferred = match env::consts::ARCH {
        "aarch64" => ["linux-aarch64", "linux-arm64", "linux-x86_64"],
        _ => ["linux-x86_64", "linux-aarch64", "linux-arm64"],
    };
    let mut ordered: Vec<(String, PathBuf)> = Vec::new();
    for tag in preferred {
        let cand = prebuilt.join(tag).join("bin");
        if cand.is_dir() {
            ordered.push((tag.to_string(), cand));
        }
    }
    if let Ok(entries) = fs::read_dir(&prebuilt) {
        let mut extra: Vec<(String, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let tag = e.file_name().to_string_lossy().into_owned();
                let cand = e.path().join("bin");
                if cand.is_dir() && !ordered.iter().any(|(t, _)| t == &tag) {
                    Some((tag, cand))
                } else {
                    None
                }
            })
            .collect();
        extra.sort_by(|a, b| a.0.cmp(&b.0));
        ordered.extend(extra);
    }

    if let Some(compat) = ordered
        .iter()
        .find(|(_, bin)| prebuilt_bin_has_compatible_tool(bin))
    {
        return Ok(compat.clone());
    }
    if let Some(first) = ordered.into_iter().next() {
        return Ok(first);
    }
    Err(format!(
        "no LLVM prebuilt bin directory found under {}",
        prebuilt.display()
    ))
}

fn find_ndk_llvm_bin(ndk_dir: &Path) -> Result<PathBuf, String> {
    find_ndk_llvm_bin_with_tag(ndk_dir).map(|(_, bin)| bin)
}

pub fn read_elf_machine_and_interp(bytes: &[u8]) -> Result<(u16, Option<String>), String> {
    if bytes.len() < 52 || &bytes[0..4] != b"\x7fELF" {
        return Err("not an ELF binary".to_string());
    }
    let ei_class = bytes[4];
    let le = match bytes[5] {
        1 => true,
        2 => false,
        other => return Err(format!("unknown ELF endianness EI_DATA={other}")),
    };
    let e_machine = read_u16(bytes, 18, le)?;
    let mut interp = None;

    match ei_class {
        2 => {
            if bytes.len() < 64 {
                return Err("truncated ELF64 header".to_string());
            }
            let Ok(phoff) = usize_from_u64(read_u64(bytes, 32, le)?) else {
                return Ok((e_machine, None));
            };
            let phentsize = read_u16(bytes, 54, le)? as usize;
            let phnum = read_u16(bytes, 56, le)? as usize;
            if phentsize >= 56 {
                for i in 0..phnum {
                    let Some(rel) = i.checked_mul(phentsize) else {
                        break;
                    };
                    let Some(off) = phoff.checked_add(rel) else {
                        break;
                    };
                    if off.checked_add(56).is_none_or(|end| end > bytes.len()) {
                        break;
                    }
                    let p_type = read_u32(bytes, off, le)?;
                    if p_type == 3 {
                        let (Ok(p_offset), Ok(p_filesz)) = (
                            usize_from_u64(read_u64(bytes, off + 8, le)?),
                            usize_from_u64(read_u64(bytes, off + 32, le)?),
                        ) else {
                            continue;
                        };
                        if let Some(end) = p_offset.checked_add(p_filesz) {
                            if end <= bytes.len() {
                                let raw = &bytes[p_offset..end];
                                let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                                interp = Some(String::from_utf8_lossy(&raw[..nul]).into_owned());
                                break;
                            }
                        }
                    }
                }
            }
        }
        1 => {
            let phoff = read_u32(bytes, 28, le)? as usize;
            let phentsize = read_u16(bytes, 42, le)? as usize;
            let phnum = read_u16(bytes, 44, le)? as usize;
            if phentsize >= 32 {
                for i in 0..phnum {
                    let Some(rel) = i.checked_mul(phentsize) else {
                        break;
                    };
                    let Some(off) = phoff.checked_add(rel) else {
                        break;
                    };
                    if off.checked_add(32).is_none_or(|end| end > bytes.len()) {
                        break;
                    }
                    let p_type = read_u32(bytes, off, le)?;
                    if p_type == 3 {
                        let p_offset = read_u32(bytes, off + 4, le)? as usize;
                        let p_filesz = read_u32(bytes, off + 16, le)? as usize;
                        if let Some(end) = p_offset.checked_add(p_filesz) {
                            if end <= bytes.len() {
                                let raw = &bytes[p_offset..end];
                                let nul = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                                interp = Some(String::from_utf8_lossy(&raw[..nul]).into_owned());
                                break;
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }

    Ok((e_machine, interp))
}

fn detect_is_termux() -> bool {
    env::var_os("TERMUX_VERSION").is_some()
        || env::var_os("PREFIX")
            .and_then(|v| v.to_str().map(|s| s.contains("com.termux")))
            .unwrap_or(false)
        || (Path::new("/system/bin/linker64").exists()
            && !Path::new("/lib/ld-linux-aarch64.so.1").exists())
}

pub fn probe_ndk(ndk_dir: &Path) -> NdkProbe {
    probe_ndk_with_env(ndk_dir, detect_is_termux())
}

pub fn probe_ndk_with_env(ndk_dir: &Path, is_termux: bool) -> NdkProbe {
    let revision = fs::read_to_string(ndk_dir.join("source.properties"))
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                let (k, v) = line.split_once('=')?;
                if k.trim() == "Pkg.Revision" {
                    let rev = v.trim();
                    if !rev.is_empty() {
                        return Some(rev.to_string());
                    }
                }
                None
            })
        });

    let prebuilt_root = ndk_dir.join("toolchains").join("llvm").join("prebuilt");
    let mut prebuilt_tags = Vec::new();
    if let Ok(entries) = fs::read_dir(&prebuilt_root) {
        for e in entries.flatten() {
            if e.path().join("bin").is_dir() {
                prebuilt_tags.push(e.file_name().to_string_lossy().into_owned());
            }
        }
    }
    prebuilt_tags.sort();

    let (selected_tag, llvm_bin) = match find_ndk_llvm_bin_with_tag(ndk_dir) {
        Ok((t, b)) => (Some(t), Some(b)),
        Err(_) => (None, None),
    };

    let mut clang_interp = None;
    let host_compat = if let Some(ref bin_dir) = llvm_bin {
        let mut probe_file = ["clang", "clang++", "llvm-ar", "ld.lld"]
            .iter()
            .map(|n| bin_dir.join(n))
            .find(|p| p.is_file());
        if probe_file.is_none() {
            if let Ok(entries) = fs::read_dir(bin_dir) {
                probe_file = entries.flatten().map(|e| e.path()).find(|p| {
                    p.is_file()
                        && p.file_name()
                            .and_then(|s| s.to_str())
                            .map(|n| n.ends_with("-clang") || n.ends_with("-clang++"))
                            .unwrap_or(false)
                });
            }
        }
        if let Some(pf) = probe_file {
            if let Ok(bytes) = fs::read(&pf) {
                if let Ok((e_machine, interp)) = read_elf_machine_and_interp(&bytes) {
                    clang_interp = interp.clone();
                    if !is_elf_machine_compatible(e_machine) {
                        NdkHostCompat::ArchMismatch {
                            host_arch: env::consts::ARCH.to_string(),
                            binary_machine: e_machine,
                        }
                    } else if is_termux
                        && env::consts::ARCH == "aarch64"
                        && interp
                            .as_deref()
                            .map(|i| i.contains("ld-linux-aarch64"))
                            .unwrap_or(false)
                    {
                        NdkHostCompat::TermuxGlibcBinary {
                            interp: interp.unwrap_or_default(),
                        }
                    } else {
                        NdkHostCompat::Compatible
                    }
                } else {
                    NdkHostCompat::Compatible
                }
            } else {
                NdkHostCompat::Compatible
            }
        } else {
            NdkHostCompat::Compatible
        }
    } else {
        NdkHostCompat::MissingPrebuilt
    };

    NdkProbe {
        revision,
        prebuilt_tags,
        selected_tag,
        clang_interp,
        host_compat,
    }
}

fn find_ndk_clang(
    bin_dir: &Path,
    triple: &str,
    min_sdk: u32,
    cpp: bool,
) -> Result<PathBuf, String> {
    let suffix = if cpp { "-clang++" } else { "-clang" };
    let target_api = min_sdk.max(21);
    let mut found: Vec<(u32, PathBuf)> = Vec::new();
    let entries =
        fs::read_dir(bin_dir).map_err(|e| format!("failed to list {}: {e}", bin_dir.display()))?;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(rest) = name.strip_prefix(triple) else {
            continue;
        };
        let Some(api_str) = rest.strip_suffix(suffix) else {
            continue;
        };
        if api_str.is_empty() || !api_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if let Ok(api) = api_str.parse::<u32>() {
            if api >= 1 {
                found.push((api, path));
            }
        }
    }

    if let Some((_, p)) = found
        .iter()
        .filter(|(api, _)| *api >= target_api)
        .min_by_key(|(api, _)| *api)
    {
        return Ok(p.clone());
    }
    if let Some((_, p)) = found
        .iter()
        .filter(|(api, _)| *api < target_api)
        .max_by_key(|(api, _)| *api)
    {
        return Ok(p.clone());
    }

    Err(format!(
        "NDK compiler '{triple}<api>{suffix}' not found in {}",
        bin_dir.display()
    ))
}

fn find_ndk_shared_stl(llvm_bin: &Path, sysroot_lib_triple: &str) -> Result<PathBuf, String> {
    let llvm_root = llvm_bin
        .parent()
        .ok_or_else(|| format!("invalid NDK llvm bin path: {}", llvm_bin.display()))?;
    let lib_dir = llvm_root
        .join("sysroot")
        .join("usr")
        .join("lib")
        .join(sysroot_lib_triple);
    let direct = lib_dir.join("libc++_shared.so");
    if direct.is_file() {
        return Ok(direct);
    }
    Err(format!(
        "c_stl = \"c++_shared\" requested, but {} was not found",
        direct.display()
    ))
}

fn build_cpp_clang_args(
    module: &ModuleConfig,
    build_type: BuildType,
    has_cpp: bool,
    out_so: &Path,
    c_files: &[PathBuf],
) -> Vec<String> {
    let mut args = vec![
        "-shared".to_string(),
        "-fPIC".to_string(),
        if build_type == BuildType::Release {
            "-O2"
        } else {
            "-O0"
        }
        .to_string(),
    ];
    if build_type == BuildType::Debug {
        args.push("-g".to_string());
    }
    if module.page_align_16k {
        args.push("-Wl,-z,max-page-size=16384".to_string());
    }
    args.push("-Wl,--build-id=sha1".to_string());
    args.push("-I".to_string());
    args.push(module.c_dir.to_string_lossy().into_owned());
    args.push("-o".to_string());
    args.push(out_so.to_string_lossy().into_owned());
    for src in c_files {
        args.push(src.to_string_lossy().into_owned());
    }
    if has_cpp && module.c_stl == CppStl::Static {
        args.push("-static-libstdc++".to_string());
    }
    args.push("-llog".to_string());
    args.push("-landroid".to_string());
    args
}

/// Validates the configured native library base name and returns the output
/// file name (`lib<name>.so`). Names containing path separators, traversal,
/// or control characters are rejected so the file always lands in the ABI dir.
fn validate_native_lib_name(name: &str) -> Result<String, String> {
    let safe = !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains("..")
        && !name.starts_with('.')
        && !name.ends_with('.')
        && !name.contains(['/', '\\'])
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    if !safe {
        return Err(format!(
            "invalid native_lib name '{name}' (expected a plain library base name without path separators)"
        ));
    }
    Ok(format!("lib{name}.so"))
}

/// Runs `llvm-strip --strip-unneeded` and surfaces spawn/non-zero failures.
fn run_llvm_strip(llvm_strip: &Path, target: &Path) -> Result<(), String> {
    let out = Command::new(llvm_strip)
        .arg("--strip-unneeded")
        .arg(target)
        .output()
        .map_err(|e| format!("failed to spawn {}: {e}", llvm_strip.display()))?;
    if !out.status.success() {
        return Err(format!(
            "llvm-strip failed for {} with {}\nstdout:\n{}\nstderr:\n{}",
            target.display(),
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

/// Verifies a freshly compiled `.so` really is 16 KB page aligned.
fn verify_compiled_16k_alignment(path: &Path, abi: &str, module_name: &str) -> Result<(), String> {
    let bytes =
        fs::read(path).map_err(|e| format!("failed to read compiled {}: {e}", path.display()))?;
    let align = check_elf_16k_alignment(&bytes).map_err(|e| {
        format!(
            "[ndk {abi} :{module_name}] cannot verify {}: {e}",
            path.display()
        )
    })?;
    if align < ELF_PAGE_SIZE_16K {
        return Err(format!(
            "[ndk {abi} :{module_name}] compiled {} has PT_LOAD p_align={align} < 16384 (not 16 KB aligned despite max-page-size; check linker/NDK version)",
            path.display()
        ));
    }
    Ok(())
}

/// Extracts string literals from `rustflags = [ ... ]` assignments that apply
/// to this build (`[build]` or `[target.<rust_target>]`) in a cargo config
/// file body. Multi-line arrays are supported.
fn extract_rustflags_from_cargo_config(text: &str, rust_target: &str) -> Vec<String> {
    let target_section = format!("target.{rust_target}");
    let target_section_quoted = format!("target.\"{rust_target}\"");
    let applies = |section: &str| {
        section == "build" || section == target_section || section == target_section_quoted
    };

    let mut flags = Vec::new();
    let mut section = String::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let trimmed = line.trim();
        if let Some(hdr) = trimmed.strip_prefix('[') {
            if let Some(end) = hdr.find(']') {
                section = hdr[..end]
                    .trim()
                    .trim_matches('\'')
                    .trim_matches('"')
                    .to_string();
                // Re-check quoted triple form: target."aarch64-..." keeps quotes
                // around the triple in the raw header text.
                let raw_section = hdr[..end].trim();
                if applies(raw_section) {
                    section = raw_section.to_string();
                }
                continue;
            }
        }
        if !applies(&section) {
            continue;
        }
        let Some(eq) = trimmed.find('=') else {
            continue;
        };
        if trimmed[..eq].trim() != "rustflags" {
            continue;
        }
        // Collect the array body (may span lines), then take quoted strings.
        let mut body = trimmed[eq + 1..].to_string();
        while !body.contains(']') {
            match lines.next() {
                Some(next) => {
                    body.push('\n');
                    body.push_str(next);
                }
                None => break,
            }
        }
        let mut chars = body.chars().peekable();
        while let Some(c) = chars.next() {
            if c != '"' && c != '\'' {
                continue;
            }
            let quote = c;
            let mut lit = String::new();
            let mut escaped = false;
            for ch in chars.by_ref() {
                if escaped {
                    lit.push(ch);
                    escaped = false;
                } else if ch == '\\' && quote == '"' {
                    escaped = true;
                } else if ch == quote {
                    break;
                } else {
                    lit.push(ch);
                }
            }
            if !lit.is_empty() {
                flags.push(lit);
            }
        }
    }
    flags
}

/// Combines Cargo rustflags from all sources instead of clobbering config
/// file flags: flags in `.cargo/config[.toml]` files under `rust_dir` (and
/// its ancestors) are preserved, existing environment flags are kept, and
/// rbuild's own link-arg flags are appended. The result is encoded for
/// `CARGO_ENCODED_RUSTFLAGS` (unit-separator joined).
fn effective_cargo_rustflags(
    rust_dir: &Path,
    rust_target: &str,
    our_flags: &[String],
    env_encoded: Option<&str>,
    env_plain: Option<&str>,
) -> String {
    let mut flags: Vec<String> = Vec::new();
    // Config files, furthest ancestor first (cargo config discovery order).
    let mut ancestors: Vec<&Path> = rust_dir.ancestors().collect();
    ancestors.reverse();
    for dir in ancestors {
        for name in ["config.toml", "config"] {
            let cfg = dir.join(".cargo").join(name);
            if let Ok(text) = fs::read_to_string(&cfg) {
                flags.extend(extract_rustflags_from_cargo_config(&text, rust_target));
            }
        }
    }
    if let Some(enc) = env_encoded {
        flags.extend(
            enc.split('\u{1f}')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string()),
        );
    }
    if let Some(plain) = env_plain {
        flags.extend(plain.split_whitespace().map(|s| s.to_string()));
    }
    flags.extend(our_flags.iter().cloned());
    flags.join("\u{1f}")
}

/// Compiles optional NDK C/C++ (`c_dir`) and Rust (`rust_dir/Cargo.toml`) native libraries
/// for all configured ABIs with 16 KB ELF page alignment, cached in CAS.
/// Returns `Ok(Some((lib_root_dir, so_count, cache_hit)))` when native code exists.
pub fn build_module_native(
    module: &ModuleConfig,
    build_type: BuildType,
    toolchain: &Toolchain,
    cas: &CasCache,
    work_dir: &Path,
    offline: bool,
) -> Result<Option<(PathBuf, usize, bool)>, String> {
    // The library base name becomes a file name under each ABI directory;
    // reject anything that could traverse out of it (checked even on cache hits).
    let native_lib_file = validate_native_lib_name(&module.native_lib)?;
    let mut c_files = Vec::new();
    collect_exts(
        &module.c_dir,
        &["c", "cpp", "cc", "cxx", "s", "S"],
        &mut c_files,
    )?;
    c_files.sort();
    let mut c_headers = Vec::new();
    collect_exts(&module.c_dir, &["h", "hpp", "inl", "tcc"], &mut c_headers)?;
    c_headers.sort();

    let rust_manifest = module.rust_dir.join("Cargo.toml");
    let has_rust = rust_manifest.is_file();
    if c_files.is_empty() && !has_rust {
        return Ok(None);
    }

    let ndk_dir = toolchain.ndk_dir.as_ref().ok_or_else(|| {
        format!(
            "module '{}' contains native C/Rust code, but Android NDK was not found (pass --ndk or install NDK under SDK)",
            module.name
        )
    })?;
    let llvm_bin = find_ndk_llvm_bin(ndk_dir)?;

    let mut rust_inputs = Vec::new();
    if has_rust {
        rust_inputs.push(rust_manifest.clone());
        let lock = module.rust_dir.join("Cargo.lock");
        if lock.is_file() {
            rust_inputs.push(lock);
        }
        collect_exts(&module.rust_dir, &["rs", "toml"], &mut rust_inputs)?;
        rust_inputs.sort();
        rust_inputs.dedup();
    }

    let mut h = Sha256::new();
    h.update(b"stage=native-v3\0");
    // Delimit every field so field boundaries can never be shifted to craft
    // a colliding key, and include the effective Rust compiler flags.
    h.update(ndk_dir.to_string_lossy().as_bytes());
    h.update(b"\0");
    h.update(build_type.as_str().as_bytes());
    h.update(b"\0");
    h.update(&module.min_sdk.to_le_bytes());
    h.update(b"\0");
    h.update(module.native_lib.as_bytes());
    h.update(b"\0");
    h.update(module.c_stl.as_str().as_bytes());
    h.update(b"\0");
    h.update(if module.page_align_16k {
        b"16k=1"
    } else {
        b"16k=0"
    });
    h.update(b"\0");
    h.update(env::var("RUSTFLAGS").unwrap_or_default().as_bytes());
    h.update(b"\0");
    h.update(
        env::var("CARGO_ENCODED_RUSTFLAGS")
            .unwrap_or_default()
            .as_bytes(),
    );
    h.update(b"\0");
    for abi in &module.abis {
        h.update(abi.as_bytes());
        h.update(b"\0");
    }
    for f in c_files.iter().chain(c_headers.iter()) {
        let rel = f.strip_prefix(&module.c_dir).unwrap_or(f);
        hash_file_into(&mut h, &format!("c/{}", rel.to_string_lossy()), f)?;
    }
    for f in &rust_inputs {
        let rel = f.strip_prefix(&module.rust_dir).unwrap_or(f);
        hash_file_into(&mut h, &format!("rust/{}", rel.to_string_lossy()), f)?;
    }
    let key = h.finish_hex();

    let out_lib_dir = work_dir.join("native-lib");
    let hit = cas.restore_dir(&key, &out_lib_dir)?;
    if hit {
        let mut sos = Vec::new();
        collect_exts(&out_lib_dir, &["so"], &mut sos)?;
        return Ok(Some((out_lib_dir, sos.len(), true)));
    }

    fs::create_dir_all(&out_lib_dir)
        .map_err(|e| format!("failed to create {}: {e}", out_lib_dir.display()))?;

    let mut so_count = 0usize;
    let llvm_strip = llvm_bin.join("llvm-strip");

    for abi in &module.abis {
        let mapping = map_abi(abi)?;
        let abi_out = out_lib_dir.join(abi);
        fs::create_dir_all(&abi_out)
            .map_err(|e| format!("failed to create {}: {e}", abi_out.display()))?;

        let mut stl_copied = false;
        // 1. Compile C/C++ files via NDK clang/clang++.
        if !c_files.is_empty() {
            let has_cpp = c_files.iter().any(|p| {
                matches!(
                    p.extension().and_then(|s| s.to_str()),
                    Some("cpp" | "cc" | "cxx")
                )
            });
            let cc = find_ndk_clang(&llvm_bin, mapping.clang_triple, module.min_sdk, has_cpp)?;
            let out_so = abi_out.join(&native_lib_file);
            let args = build_cpp_clang_args(module, build_type, has_cpp, &out_so, &c_files);
            let out = Command::new(&cc)
                .args(&args)
                .output()
                .map_err(|e| format!("failed to spawn {}: {e}", cc.display()))?;
            if !out.status.success() {
                return Err(format!(
                    "[ndk {} :{}] exited with {}\nstdout:\n{}\nstderr:\n{}",
                    abi,
                    module.name,
                    out.status,
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            if build_type == BuildType::Release && llvm_strip.is_file() {
                run_llvm_strip(&llvm_strip, &out_so)?;
            }
            if module.page_align_16k {
                verify_compiled_16k_alignment(&out_so, abi, &module.name)?;
            }
            so_count += 1;

            if has_cpp && module.c_stl == CppStl::Shared {
                let stl_src = find_ndk_shared_stl(&llvm_bin, mapping.sysroot_lib_triple)?;
                let stl_dst = abi_out.join("libc++_shared.so");
                fs::copy(&stl_src, &stl_dst)
                    .map_err(|e| format!("failed to copy {}: {e}", stl_dst.display()))?;
                stl_copied = true;
                so_count += 1;
            }
        }

        // 2. Compile Rust cdylib crate via cargo with NDK linker + 16 KB page alignment.
        if has_rust {
            let linker = find_ndk_clang(&llvm_bin, mapping.clang_triple, module.min_sdk, false)?;
            let rust_target_dir = work_dir.join("rust-target");
            let mut rustflags: Vec<String> =
                vec!["-C".to_string(), "link-arg=-Wl,--build-id=sha1".to_string()];
            if module.page_align_16k {
                rustflags.extend([
                    "-C".to_string(),
                    "link-arg=-Wl,-z,max-page-size=16384".to_string(),
                ]);
            }
            // Merge (never clobber) flags from .cargo/config + environment.
            let encoded_flags = effective_cargo_rustflags(
                &module.rust_dir,
                mapping.rust_target,
                &rustflags,
                env::var("CARGO_ENCODED_RUSTFLAGS").ok().as_deref(),
                env::var("RUSTFLAGS").ok().as_deref(),
            );

            let mut cmd = Command::new("cargo");
            cmd.arg("build")
                .arg("--manifest-path")
                .arg(&rust_manifest)
                .arg("--target")
                .arg(mapping.rust_target)
                .arg("--target-dir")
                .arg(&rust_target_dir);
            if build_type == BuildType::Release {
                cmd.arg("--release");
            }
            if offline {
                cmd.arg("--offline");
            }
            cmd.env(mapping.cargo_env_key, &linker)
                .env_remove("RUSTFLAGS")
                .env("CARGO_ENCODED_RUSTFLAGS", encoded_flags);

            let out = cmd.output().map_err(|e| {
                format!(
                    "failed to spawn cargo for rust_dir {}: {e}",
                    module.rust_dir.display()
                )
            })?;
            if !out.status.success() {
                return Err(format!(
                    "[cargo-ndk {} :{}] exited with {}\nstdout:\n{}\nstderr:\n{}",
                    abi,
                    module.name,
                    out.status,
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            let profile_dir = rust_target_dir.join(mapping.rust_target).join(
                if build_type == BuildType::Release {
                    "release"
                } else {
                    "debug"
                },
            );
            let mut built_sos = Vec::new();
            if profile_dir.is_dir() {
                for entry in fs::read_dir(&profile_dir)
                    .map_err(|e| format!("failed to read {}: {e}", profile_dir.display()))?
                    .flatten()
                {
                    let p = entry.path();
                    if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("so") {
                        built_sos.push(p);
                    }
                }
            }
            built_sos.sort();
            if built_sos.is_empty() {
                return Err(format!(
                    "Rust crate {} built for {abi} produced no .so library (add crate-type = [\"cdylib\"] under [lib] in Cargo.toml)",
                    module.rust_dir.display()
                ));
            }
            for src_so in built_sos {
                let name = src_so
                    .file_name()
                    .ok_or_else(|| "invalid .so file name".to_string())?;
                let dst_so = abi_out.join(name);
                fs::copy(&src_so, &dst_so)
                    .map_err(|e| format!("failed to copy {}: {e}", dst_so.display()))?;
                if build_type == BuildType::Release && llvm_strip.is_file() {
                    run_llvm_strip(&llvm_strip, &dst_so)?;
                }
                if module.page_align_16k {
                    verify_compiled_16k_alignment(&dst_so, abi, &module.name)?;
                }
                so_count += 1;
            }
            // C++ may be linked only from a Rust build.rs (no C/C++ sources):
            // still stage the shared STL the build asked for, once per ABI.
            if module.c_stl == CppStl::Shared && !stl_copied {
                let stl_src = find_ndk_shared_stl(&llvm_bin, mapping.sysroot_lib_triple)?;
                let stl_dst = abi_out.join("libc++_shared.so");
                fs::copy(&stl_src, &stl_dst)
                    .map_err(|e| format!("failed to copy {}: {e}", stl_dst.display()))?;
                so_count += 1;
            }
        }
    }

    cas.store_dir(&key, &out_lib_dir)?;
    Ok(Some((out_lib_dir, so_count, false)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_elf64(p_align: u64) -> Vec<u8> {
        let mut buf = vec![0u8; 64 + 56];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // ELF64
        buf[5] = 1; // little-endian
        buf[6] = 1; // EV_CURRENT
        buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        buf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        let ph = 64;
        buf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        buf[ph + 48..ph + 56].copy_from_slice(&p_align.to_le_bytes());
        buf
    }

    #[test]
    fn verifies_elf64_pt_load_alignment() {
        assert_eq!(check_elf_16k_alignment(&fake_elf64(16384)).unwrap(), 16384);
        assert_eq!(check_elf_16k_alignment(&fake_elf64(4096)).unwrap(), 4096);
        assert!(check_elf_16k_alignment(b"not-elf").is_err());
    }

    #[test]
    fn dynamic_ndk_clang_scan_handles_api_38_plus_and_fallback() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let bin = env::temp_dir().join(format!("rbuild-ndk-scan-{nanos}"));
        fs::create_dir_all(&bin).unwrap();
        for f in [
            "aarch64-linux-android24-clang++",
            "aarch64-linux-android35-clang++",
            "aarch64-linux-android39-clang++",
            "aarch64-linux-android-clang++", // unversioned should be ignored
        ] {
            fs::write(bin.join(f), b"").unwrap();
        }
        // min_sdk=38 should pick 39 automatically without hardcoded ceiling
        let p38 = find_ndk_clang(&bin, "aarch64-linux-android", 38, true).unwrap();
        assert!(p38.ends_with("aarch64-linux-android39-clang++"));
        // min_sdk=26 picks smallest >= 26 -> 35
        let p26 = find_ndk_clang(&bin, "aarch64-linux-android", 26, true).unwrap();
        assert!(p26.ends_with("aarch64-linux-android35-clang++"));
        // min_sdk=42 falls back to highest available -> 39
        let p42 = find_ndk_clang(&bin, "aarch64-linux-android", 42, true).unwrap();
        assert!(p42.ends_with("aarch64-linux-android39-clang++"));
        let _ = fs::remove_dir_all(&bin);
    }

    #[test]
    fn cpp_stl_args_and_shared_stl_sysroot_staging() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = env::temp_dir().join(format!("rbuild-ndk-stl-{nanos}"));
        let llvm_bin = base.join("toolchains/llvm/prebuilt/linux-x86_64/bin");
        let sysroot_arm = base
            .join("toolchains/llvm/prebuilt/linux-x86_64/sysroot/usr/lib/arm-linux-androideabi");
        fs::create_dir_all(&llvm_bin).unwrap();
        fs::create_dir_all(&sysroot_arm).unwrap();
        fs::write(sysroot_arm.join("libc++_shared.so"), b"fake-libcxx").unwrap();

        let mapping = map_abi("armeabi-v7a").unwrap();
        let found = find_ndk_shared_stl(&llvm_bin, mapping.sysroot_lib_triple).unwrap();
        assert_eq!(found, sysroot_arm.join("libc++_shared.so"));

        let mk_mod = |c_stl: CppStl| ModuleConfig {
            name: "app".to_string(),
            kind: crate::config::ModuleKind::App,
            target: crate::config::AppTarget::Phone,
            package: "com.example.ndk".to_string(),
            namespace: "com.example.ndk".to_string(),
            min_sdk: 24,
            target_sdk: 36,
            compile_sdk: None,
            build_tools: None,
            jvm_target: None,
            version_code: 1,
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
            deps: vec![],
            external_deps: vec![],
            debug_external_deps: vec![],
            release_external_deps: vec![],
            exclude: vec![],
            proguard_files: vec![],
            packaging_excludes: vec![],
            ksp_deps: vec![],
            ksp_args: vec![],
            repos: vec![],
            manifest: base.join("AndroidManifest.xml"),
            res_dir: base.join("res"),
            kotlin_dir: base.join("kotlin"),
            java_dir: base.join("java"),
            assets_dir: base.join("assets"),
            jni_libs_dir: base.join("jniLibs"),
            c_dir: base.join("cpp"),
            rust_dir: base.join("rust"),
            native_lib: "native-lib".to_string(),
            abis: vec!["arm64-v8a".to_string()],
            page_align_16k: true,
            c_stl,
        };
        let srcs = vec![base.join("cpp/native-lib.cpp")];
        let static_args = build_cpp_clang_args(
            &mk_mod(CppStl::Static),
            BuildType::Debug,
            true,
            &base.join("out/libnative-lib.so"),
            &srcs,
        );
        assert!(static_args.contains(&"-static-libstdc++".to_string()));
        let shared_args = build_cpp_clang_args(
            &mk_mod(CppStl::Shared),
            BuildType::Release,
            true,
            &base.join("out/libnative-lib.so"),
            &srcs,
        );
        assert!(!shared_args.contains(&"-static-libstdc++".to_string()));
        let _ = fs::remove_dir_all(&base);
    }

    fn fake_elf64_with_machine_and_interp(machine: u16, interp: Option<&str>) -> Vec<u8> {
        let mut buf = vec![0u8; 64 + 56];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2;
        buf[5] = 1;
        buf[6] = 1;
        buf[18..20].copy_from_slice(&machine.to_le_bytes());
        buf[32..40].copy_from_slice(&64u64.to_le_bytes());
        buf[54..56].copy_from_slice(&56u16.to_le_bytes());
        if let Some(ip) = interp {
            buf[56..58].copy_from_slice(&1u16.to_le_bytes());
            let ph = 64;
            let data_off = buf.len();
            let mut ip_bytes = ip.as_bytes().to_vec();
            ip_bytes.push(0);
            buf[ph..ph + 4].copy_from_slice(&3u32.to_le_bytes()); // PT_INTERP
            buf[ph + 8..ph + 16].copy_from_slice(&(data_off as u64).to_le_bytes());
            buf[ph + 32..ph + 40].copy_from_slice(&(ip_bytes.len() as u64).to_le_bytes());
            buf.extend_from_slice(&ip_bytes);
        }
        buf
    }

    #[test]
    fn probes_ndk_revision_prebuilt_tags_and_elf_interp() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let ndk = env::temp_dir().join(format!("rbuild-ndk-probe-{nanos}"));
        let host_tag = if env::consts::ARCH == "aarch64" {
            "linux-aarch64"
        } else {
            "linux-x86_64"
        };
        let host_machine = if env::consts::ARCH == "aarch64" {
            0xB7
        } else {
            0x3E
        };
        let bin = ndk.join(format!("toolchains/llvm/prebuilt/{host_tag}/bin"));
        fs::create_dir_all(&bin).unwrap();
        fs::write(
            ndk.join("source.properties"),
            "Pkg.Desc = Android NDK\nPkg.Revision = 31.0.13000000\n",
        )
        .unwrap();
        let fake_clang =
            fake_elf64_with_machine_and_interp(host_machine, Some("/lib/ld-linux-aarch64.so.1"));
        fs::write(bin.join("clang"), &fake_clang).unwrap();

        let p = probe_ndk_with_env(&ndk, false);
        assert_eq!(p.revision.as_deref(), Some("31.0.13000000"));
        assert_eq!(p.selected_tag.as_deref(), Some(host_tag));
        assert_eq!(p.prebuilt_tags, vec![host_tag.to_string()]);
        assert_eq!(
            p.clang_interp.as_deref(),
            Some("/lib/ld-linux-aarch64.so.1")
        );
        assert_eq!(p.host_compat, NdkHostCompat::Compatible);

        // Also test ELF mismatch detection with wrong e_machine
        let wrong_machine = if host_machine == 0x3E { 0xB7 } else { 0x3E };
        fs::write(
            bin.join("clang"),
            fake_elf64_with_machine_and_interp(wrong_machine, None),
        )
        .unwrap();
        let p_bad = probe_ndk_with_env(&ndk, false);
        assert!(matches!(
            p_bad.host_compat,
            NdkHostCompat::ArchMismatch { .. }
        ));
        let _ = fs::remove_dir_all(&ndk);
    }

    #[test]
    fn native_lib_names_reject_traversal() {
        assert_eq!(
            validate_native_lib_name("native-lib").unwrap(),
            "libnative-lib.so"
        );
        assert_eq!(
            validate_native_lib_name("my_lib2").unwrap(),
            "libmy_lib2.so"
        );
        for bad in [
            "",
            ".",
            "..",
            "../evil",
            "../../evil",
            "/abs",
            "a/b",
            "a\\b",
            ".hidden",
            "a..b",
            "sp ace",
        ] {
            assert!(
                validate_native_lib_name(bad).is_err(),
                "expected rejection of {bad:?}"
            );
        }
    }

    #[test]
    fn cargo_config_rustflags_are_extracted_per_target() {
        let text = r#"
[build]
rustflags = ["-C", "opt-level=3"]
[target.aarch64-linux-android]
rustflags = [
    "-C",
    "link-arg=-lm",
]
[target.x86_64-linux-android]
rustflags = ["-C", "opt-level=0"]
"#;
        let flags = extract_rustflags_from_cargo_config(text, "aarch64-linux-android");
        assert_eq!(flags, vec!["-C", "opt-level=3", "-C", "link-arg=-lm"]);
        // Environment flags are merged, not clobbered.
        let dir = env::temp_dir().join("rbuild-ndk-rustflags-none");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let encoded = effective_cargo_rustflags(
            &dir,
            "aarch64-linux-android",
            &["-C".to_string(), "ours".to_string()],
            Some("-C\u{1f}enc"),
            Some("-C plain"),
        );
        assert_eq!(encoded, "-C\u{1f}enc\u{1f}-C\u{1f}plain\u{1f}-C\u{1f}ours");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn llvm_strip_failures_and_huge_elf_offsets_are_errors_not_panics() {
        assert!(run_llvm_strip(Path::new("/nonexistent/llvm-strip"), Path::new("x.so")).is_err());
        // ELF64 with an overflowing program-header offset: clean error.
        let mut buf = fake_elf64(16384);
        buf[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(check_elf_16k_alignment(&buf).is_err());
        // Compiled-output 16K verification: pass at 16K, fail at 4K.
        let dir = env::temp_dir().join(format!("rbuild-ndk-16k-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let good = dir.join("good.so");
        fs::write(&good, fake_elf64(16384)).unwrap();
        assert!(verify_compiled_16k_alignment(&good, "arm64-v8a", "app").is_ok());
        let bad = dir.join("bad.so");
        fs::write(&bad, fake_elf64(4096)).unwrap();
        assert!(verify_compiled_16k_alignment(&bad, "arm64-v8a", "app").is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
