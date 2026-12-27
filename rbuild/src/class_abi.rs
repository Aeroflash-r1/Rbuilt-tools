use std::fs;
use std::path::{Path, PathBuf};

use crate::cas::Sha256;

const ACC_PRIVATE: u16 = 0x0002;
const ACC_STATIC: u16 = 0x0008;
const ACC_FINAL: u16 = 0x0010;
const ACC_SYNTHETIC: u16 = 0x1000;

// Kotlin metadata protobuf field numbers verified against kotlinc-jvm 2.5.0.
const CLASS_FUNCTION_FIELD: u64 = 9;
const CLASS_PROPERTY_FIELD: u64 = 10;
const PACKAGE_FUNCTION_FIELD: u64 = 3;
const PACKAGE_PROPERTY_FIELD: u64 = 4;
const FUNC_OLD_FLAGS_FIELD: u64 = 1;
const FUNC_FLAGS_FIELD: u64 = 9;
const PROP_OLD_FLAGS_FIELD: u64 = 1;
const PROP_FLAGS_FIELD: u64 = 11;
const FLAG_IS_INLINE_MASK: u64 = 1 << 10;
const FLAG_IS_INLINE_ACCESSOR_MASK: u64 = 1 << 8;

/// Computes a deterministic SHA-256 ABI hash across all `.class` files under `dir`.
///
/// Private method bodies and non-ABI debug attributes (e.g. `LineNumberTable`,
/// `LocalVariableTable`) are excluded so private implementation edits in a library
/// module do not invalidate downstream Kotlin compilation.
///
/// Conservatively hashes the full raw `.class` bytes whenever:
/// - a class fails to parse cleanly,
/// - its internal name contains `$inlined$`, or
/// - `kotlin.Metadata` `d1` is present and fails protobuf decoding.
pub fn hash_classes_dir_abi(dir: &Path) -> Result<String, String> {
    let mut files = Vec::new();
    collect_class_files(dir, &mut files)?;
    files.sort();
    let mut h = Sha256::new();
    h.update(b"class-abi-v1\0");
    for path in files {
        let rel = path
            .strip_prefix(dir)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let bytes =
            fs::read(&path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        let digest = hash_class_bytes_abi(&bytes);
        h.update(rel.as_bytes());
        h.update(b"\0");
        h.update(digest.as_bytes());
        h.update(b"\0");
    }
    Ok(h.finish_hex())
}

/// Computes the hex SHA-256 ABI digest for a single JVM `.class` file buffer.
pub fn hash_class_bytes_abi(bytes: &[u8]) -> String {
    match try_hash_class_abi(bytes) {
        Some(hex) => hex,
        None => hash_raw_fallback(bytes),
    }
}

fn hash_raw_fallback(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"raw-v1\0");
    h.update(bytes);
    h.finish_hex()
}

fn collect_class_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if !dir.is_dir() {
        return Ok(());
    }
    let entries =
        fs::read_dir(dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("dir entry error in {}: {e}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            collect_class_files(&path, out)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("class") {
            out.push(path);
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
}

#[derive(Clone)]
enum CpEntry<'a> {
    Empty,
    Utf8(&'a [u8]),
    Integer([u8; 4]),
    Float([u8; 4]),
    Long([u8; 8]),
    Double([u8; 8]),
    Class(u16),
    String(u16),
    Other(u8, u16, u16),
}

struct Attr<'a> {
    name: &'a [u8],
    info: &'a [u8],
}

struct Member<'a> {
    access_flags: u16,
    name_idx: u16,
    desc_idx: u16,
    attrs: Vec<Attr<'a>>,
}

struct KotlinMetadata<'a> {
    kind: Option<i32>,
    d1: Vec<&'a [u8]>,
}

fn try_hash_class_abi(bytes: &[u8]) -> Option<String> {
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
    let mut cp_has_inline_marker = false;
    let mut cp_has_published_api = false;

    let mut idx = 1usize;
    while idx < cp_count {
        let tag = r.read_u8()?;
        let entry = match tag {
            1 => {
                let len = r.read_u16()? as usize;
                let s = r.read_bytes(len)?;
                if s == b"kotlin/jvm/internal/InlineMarker" {
                    cp_has_inline_marker = true;
                } else if s == b"Lkotlin/PublishedApi;" {
                    cp_has_published_api = true;
                }
                CpEntry::Utf8(s)
            }
            3 => {
                let b = r.read_bytes(4)?;
                CpEntry::Integer([b[0], b[1], b[2], b[3]])
            }
            4 => {
                let b = r.read_bytes(4)?;
                CpEntry::Float([b[0], b[1], b[2], b[3]])
            }
            5 => {
                let b = r.read_bytes(8)?;
                cp.push(CpEntry::Long([
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                ]));
                cp.push(CpEntry::Empty);
                idx += 2;
                continue;
            }
            6 => {
                let b = r.read_bytes(8)?;
                cp.push(CpEntry::Double([
                    b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                ]));
                cp.push(CpEntry::Empty);
                idx += 2;
                continue;
            }
            7 => CpEntry::Class(r.read_u16()?),
            8 => CpEntry::String(r.read_u16()?),
            9 | 10 | 11 | 12 | 17 | 18 => CpEntry::Other(tag, r.read_u16()?, r.read_u16()?),
            15 => {
                let kind = r.read_u8()? as u16;
                let reference = r.read_u16()?;
                CpEntry::Other(tag, kind, reference)
            }
            16 | 19 | 20 => CpEntry::Other(tag, r.read_u16()?, 0),
            _ => return None,
        };
        cp.push(entry);
        idx += 1;
    }

    let access_flags = r.read_u16()?;
    let this_class = r.read_u16()?;
    let super_class = r.read_u16()?;
    let if_count = r.read_u16()? as usize;
    let mut interfaces = Vec::with_capacity(if_count);
    for _ in 0..if_count {
        interfaces.push(r.read_u16()?);
    }

    let this_name = cp_class_name(&cp, this_class)?;
    if bytes_contains(this_name, b"$inlined$") {
        return None;
    }

    let fields = read_members(&mut r, &cp)?;
    let methods = read_members(&mut r, &cp)?;
    let class_attrs = read_attrs(&mut r, &cp)?;
    if r.pos != bytes.len() {
        return None;
    }

    let kt_meta = extract_kotlin_metadata(&class_attrs, &cp)?;
    let metadata_has_inline = match kt_meta {
        Some(ref meta) if !meta.d1.is_empty() => {
            // If kotlin.Metadata d1 cannot be decoded, fall back conservatively to full bytes.
            match meta.kind {
                Some(1) => metadata_has_inline_member(&meta.d1, true)?,
                Some(2) | Some(5) => metadata_has_inline_member(&meta.d1, false)?,
                Some(3) | Some(4) => false,
                _ => return None,
            }
        }
        _ => false,
    };

    let hash_method_code = cp_has_inline_marker || cp_has_published_api || metadata_has_inline;

    let mut h = Sha256::new();
    h.update(b"abi-v1\0");
    h.update(&access_flags.to_be_bytes());
    hash_cp_class(&mut h, &cp, this_class)?;
    if super_class != 0 {
        hash_cp_class(&mut h, &cp, super_class)?;
    } else {
        h.update(b"<none>\0");
    }
    let mut if_names: Vec<&[u8]> = Vec::with_capacity(interfaces.len());
    for iface in interfaces {
        if_names.push(cp_class_name(&cp, iface)?);
    }
    if_names.sort();
    h.update(&(if_names.len() as u32).to_be_bytes());
    for name in if_names {
        h.update(name);
        h.update(b"\0");
    }

    // Class-level ABI attributes (includes full kotlin.Metadata annotation payload).
    hash_abi_attrs(&mut h, &class_attrs, &cp, true, hash_method_code)?;

    // Fields: include all non-private fields, plus all static final / ConstantValue fields.
    let mut kept_fields: Vec<(&[u8], &[u8], &Member<'_>)> = Vec::new();
    for f in &fields {
        let is_private = (f.access_flags & ACC_PRIVATE) != 0;
        let is_static_final =
            (f.access_flags & (ACC_STATIC | ACC_FINAL)) == (ACC_STATIC | ACC_FINAL);
        let has_const = f.attrs.iter().any(|a| a.name == b"ConstantValue");
        if !is_private || is_static_final || has_const {
            kept_fields.push((cp_utf8(&cp, f.name_idx)?, cp_utf8(&cp, f.desc_idx)?, f));
        }
    }
    kept_fields.sort_by_key(|(n, d, _)| (*n, *d));
    h.update(&(kept_fields.len() as u32).to_be_bytes());
    for (name, desc, f) in kept_fields {
        h.update(b"F\0");
        h.update(&f.access_flags.to_be_bytes());
        h.update(name);
        h.update(b"\0");
        h.update(desc);
        h.update(b"\0");
        hash_abi_attrs(&mut h, &f.attrs, &cp, false, false)?;
    }

    // Methods: include all non-private methods.
    let mut kept_methods: Vec<(&[u8], &[u8], &Member<'_>)> = Vec::new();
    for m in &methods {
        if (m.access_flags & ACC_PRIVATE) == 0 {
            kept_methods.push((cp_utf8(&cp, m.name_idx)?, cp_utf8(&cp, m.desc_idx)?, m));
        }
    }
    kept_methods.sort_by_key(|(n, d, _)| (*n, *d));
    h.update(&(kept_methods.len() as u32).to_be_bytes());
    for (name, desc, m) in kept_methods {
        h.update(b"M\0");
        h.update(&m.access_flags.to_be_bytes());
        h.update(name);
        h.update(b"\0");
        h.update(desc);
        h.update(b"\0");
        hash_abi_attrs(&mut h, &m.attrs, &cp, false, false)?;

        let is_default_bridge =
            (m.access_flags & ACC_SYNTHETIC) != 0 && name.ends_with(b"$default");
        if hash_method_code || is_default_bridge {
            for a in &m.attrs {
                if a.name == b"Code" {
                    hash_code_attr_resolved(&mut h, a.info, &cp)?;
                }
            }
        }
    }

    Some(h.finish_hex())
}

fn read_members<'a>(r: &mut Reader<'a>, cp: &[CpEntry<'a>]) -> Option<Vec<Member<'a>>> {
    let count = r.read_u16()? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let access_flags = r.read_u16()?;
        let name_idx = r.read_u16()?;
        let desc_idx = r.read_u16()?;
        let attrs = read_attrs(r, cp)?;
        out.push(Member {
            access_flags,
            name_idx,
            desc_idx,
            attrs,
        });
    }
    Some(out)
}

fn read_attrs<'a>(r: &mut Reader<'a>, cp: &[CpEntry<'a>]) -> Option<Vec<Attr<'a>>> {
    let count = r.read_u16()? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let name_idx = r.read_u16()?;
        let len = r.read_u32()? as usize;
        let info = r.read_bytes(len)?;
        let name = cp_utf8(cp, name_idx)?;
        out.push(Attr { name, info });
    }
    Some(out)
}

fn cp_utf8<'a>(cp: &[CpEntry<'a>], idx: u16) -> Option<&'a [u8]> {
    match cp.get(idx as usize)? {
        CpEntry::Utf8(s) => Some(s),
        _ => None,
    }
}

fn cp_class_name<'a>(cp: &[CpEntry<'a>], idx: u16) -> Option<&'a [u8]> {
    match cp.get(idx as usize)? {
        CpEntry::Class(name_idx) => cp_utf8(cp, *name_idx),
        _ => None,
    }
}

fn hash_cp_class(h: &mut Sha256, cp: &[CpEntry<'_>], idx: u16) -> Option<()> {
    h.update(cp_class_name(cp, idx)?);
    h.update(b"\0");
    Some(())
}

fn hash_cp_value(h: &mut Sha256, cp: &[CpEntry<'_>], idx: u16) -> Option<()> {
    match cp.get(idx as usize)? {
        CpEntry::Empty => return None,
        CpEntry::Utf8(s) => {
            h.update(b"U");
            h.update(&(s.len() as u32).to_be_bytes());
            h.update(s);
        }
        CpEntry::Integer(b) => {
            h.update(b"I");
            h.update(b);
        }
        CpEntry::Float(b) => {
            h.update(b"F");
            h.update(b);
        }
        CpEntry::Long(b) => {
            h.update(b"J");
            h.update(b);
        }
        CpEntry::Double(b) => {
            h.update(b"D");
            h.update(b);
        }
        CpEntry::Class(ni) => {
            h.update(b"C");
            h.update(cp_utf8(cp, *ni)?);
            h.update(b"\0");
        }
        CpEntry::String(si) => {
            let s = cp_utf8(cp, *si)?;
            h.update(b"S");
            h.update(&(s.len() as u32).to_be_bytes());
            h.update(s);
        }
        CpEntry::Other(tag, a, b) => {
            h.update(b"O");
            h.update(&[*tag]);
            if *a != 0 {
                hash_cp_value(h, cp, *a)?;
            }
            if *b != 0 && *tag != 15 {
                hash_cp_value(h, cp, *b)?;
            } else if *tag == 15 {
                h.update(&a.to_be_bytes());
                hash_cp_value(h, cp, *b)?;
            }
        }
    }
    Some(())
}

fn hash_abi_attrs(
    h: &mut Sha256,
    attrs: &[Attr<'_>],
    cp: &[CpEntry<'_>],
    is_class: bool,
    hash_bootstrap: bool,
) -> Option<()> {
    for a in attrs {
        match a.name {
            b"ConstantValue" => {
                let mut r = Reader::new(a.info);
                let idx = r.read_u16()?;
                h.update(b"CV\0");
                hash_cp_value(h, cp, idx)?;
            }
            b"Signature" => {
                let mut r = Reader::new(a.info);
                let idx = r.read_u16()?;
                h.update(b"SIG\0");
                h.update(cp_utf8(cp, idx)?);
                h.update(b"\0");
            }
            b"Deprecated" => {
                h.update(b"DEP\0");
            }
            b"Exceptions" => {
                let mut r = Reader::new(a.info);
                let count = r.read_u16()? as usize;
                let mut exc = Vec::with_capacity(count);
                for _ in 0..count {
                    exc.push(cp_class_name(cp, r.read_u16()?)?);
                }
                exc.sort();
                h.update(b"EXC\0");
                for e in exc {
                    h.update(e);
                    h.update(b"\0");
                }
            }
            b"RuntimeVisibleAnnotations" | b"RuntimeInvisibleAnnotations" => {
                h.update(a.name);
                h.update(b"\0");
                let mut r = Reader::new(a.info);
                let count = r.read_u16()? as usize;
                h.update(&(count as u32).to_be_bytes());
                for _ in 0..count {
                    hash_annotation(h, &mut r, cp)?;
                }
            }
            b"RuntimeVisibleParameterAnnotations" | b"RuntimeInvisibleParameterAnnotations" => {
                h.update(a.name);
                h.update(b"\0");
                let mut r = Reader::new(a.info);
                let num_params = r.read_u8()? as usize;
                h.update(&(num_params as u32).to_be_bytes());
                for _ in 0..num_params {
                    let count = r.read_u16()? as usize;
                    h.update(&(count as u32).to_be_bytes());
                    for _ in 0..count {
                        hash_annotation(h, &mut r, cp)?;
                    }
                }
            }
            b"RuntimeVisibleTypeAnnotations" | b"RuntimeInvisibleTypeAnnotations" => {
                h.update(a.name);
                h.update(b"\0");
                let mut r = Reader::new(a.info);
                let count = r.read_u16()? as usize;
                h.update(&(count as u32).to_be_bytes());
                for _ in 0..count {
                    hash_type_annotation(h, &mut r, cp)?;
                }
            }
            b"AnnotationDefault" => {
                h.update(b"AD\0");
                let mut r = Reader::new(a.info);
                hash_element_value(h, &mut r, cp)?;
            }
            b"MethodParameters" => {
                let mut r = Reader::new(a.info);
                let count = r.read_u8()? as usize;
                h.update(b"MP\0");
                h.update(&(count as u32).to_be_bytes());
                for _ in 0..count {
                    let ni = r.read_u16()?;
                    let af = r.read_u16()?;
                    if ni != 0 {
                        h.update(cp_utf8(cp, ni)?);
                    }
                    h.update(b"\0");
                    h.update(&af.to_be_bytes());
                }
            }
            b"InnerClasses" if is_class => {
                let mut r = Reader::new(a.info);
                let count = r.read_u16()? as usize;
                let mut items = Vec::with_capacity(count);
                for _ in 0..count {
                    let inner = r.read_u16()?;
                    let outer = r.read_u16()?;
                    let name = r.read_u16()?;
                    let af = r.read_u16()?;
                    let inner_s = if inner != 0 {
                        cp_class_name(cp, inner)?
                    } else {
                        b""
                    };
                    let outer_s = if outer != 0 {
                        cp_class_name(cp, outer)?
                    } else {
                        b""
                    };
                    let name_s = if name != 0 { cp_utf8(cp, name)? } else { b"" };
                    items.push((inner_s, outer_s, name_s, af));
                }
                items.sort();
                h.update(b"IC\0");
                for (i, o, n, af) in items {
                    h.update(i);
                    h.update(b"\0");
                    h.update(o);
                    h.update(b"\0");
                    h.update(n);
                    h.update(b"\0");
                    h.update(&af.to_be_bytes());
                }
            }
            b"EnclosingMethod" if is_class => {
                let mut r = Reader::new(a.info);
                let cls = r.read_u16()?;
                let nat = r.read_u16()?;
                h.update(b"EM\0");
                hash_cp_class(h, cp, cls)?;
                if nat != 0 {
                    hash_cp_value(h, cp, nat)?;
                }
            }
            b"NestHost" if is_class => {
                let mut r = Reader::new(a.info);
                h.update(b"NH\0");
                hash_cp_class(h, cp, r.read_u16()?)?;
            }
            b"NestMembers" | b"PermittedSubclasses" if is_class => {
                let mut r = Reader::new(a.info);
                let count = r.read_u16()? as usize;
                let mut members = Vec::with_capacity(count);
                for _ in 0..count {
                    members.push(cp_class_name(cp, r.read_u16()?)?);
                }
                members.sort();
                h.update(a.name);
                h.update(b"\0");
                for m in members {
                    h.update(m);
                    h.update(b"\0");
                }
            }
            b"Record" if is_class => {
                h.update(b"REC\0");
                h.update(a.info);
            }
            b"BootstrapMethods" if is_class && hash_bootstrap => {
                let mut r = Reader::new(a.info);
                let count = r.read_u16()? as usize;
                h.update(b"BSM\0");
                h.update(&(count as u16).to_be_bytes());
                for _ in 0..count {
                    let method_ref = r.read_u16()?;
                    hash_cp_value(h, cp, method_ref)?;
                    let num_args = r.read_u16()? as usize;
                    h.update(&(num_args as u16).to_be_bytes());
                    for _ in 0..num_args {
                        let arg_idx = r.read_u16()?;
                        hash_cp_value(h, cp, arg_idx)?;
                    }
                }
            }
            _ => {}
        }
    }
    Some(())
}

fn hash_annotation(h: &mut Sha256, r: &mut Reader<'_>, cp: &[CpEntry<'_>]) -> Option<()> {
    let type_idx = r.read_u16()?;
    h.update(cp_utf8(cp, type_idx)?);
    h.update(b"\0");
    let num_pairs = r.read_u16()? as usize;
    h.update(&(num_pairs as u32).to_be_bytes());
    for _ in 0..num_pairs {
        let name_idx = r.read_u16()?;
        h.update(cp_utf8(cp, name_idx)?);
        h.update(b"\0");
        hash_element_value(h, r, cp)?;
    }
    Some(())
}

fn hash_type_annotation(h: &mut Sha256, r: &mut Reader<'_>, cp: &[CpEntry<'_>]) -> Option<()> {
    let target_type = r.read_u8()?;
    h.update(&[target_type]);
    match target_type {
        0x00 | 0x01 => {
            h.update(&[r.read_u8()?]);
        }
        0x10 => {
            h.update(&r.read_u16()?.to_be_bytes());
        }
        0x11 | 0x12 => {
            h.update(&[r.read_u8()?, r.read_u8()?]);
        }
        0x13..=0x15 => {}
        0x16 => {
            h.update(&[r.read_u8()?]);
        }
        0x17 => {
            h.update(&r.read_u16()?.to_be_bytes());
        }
        0x40 | 0x41 => {
            let len = r.read_u16()? as usize;
            h.update(r.read_bytes(len * 6)?);
        }
        0x42 => {
            h.update(&r.read_u16()?.to_be_bytes());
        }
        0x43..=0x46 => {
            h.update(&r.read_u16()?.to_be_bytes());
        }
        0x47..=0x4B => {
            h.update(r.read_bytes(3)?);
        }
        _ => return None,
    }
    let path_len = r.read_u8()? as usize;
    h.update(r.read_bytes(path_len * 2)?);
    hash_annotation(h, r, cp)
}

fn hash_element_value(h: &mut Sha256, r: &mut Reader<'_>, cp: &[CpEntry<'_>]) -> Option<()> {
    let tag = r.read_u8()?;
    h.update(&[tag]);
    match tag {
        b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z' | b's' | b'c' => {
            hash_cp_value(h, cp, r.read_u16()?)?;
        }
        b'e' => {
            h.update(cp_utf8(cp, r.read_u16()?)?);
            h.update(b"\0");
            h.update(cp_utf8(cp, r.read_u16()?)?);
            h.update(b"\0");
        }
        b'@' => hash_annotation(h, r, cp)?,
        b'[' => {
            let count = r.read_u16()? as usize;
            h.update(&(count as u32).to_be_bytes());
            for _ in 0..count {
                hash_element_value(h, r, cp)?;
            }
        }
        _ => return None,
    }
    Some(())
}

/// Hashes a method's `Code` attribute bytecode and exception table while skipping
/// debug-only attributes (`LineNumberTable`, `LocalVariableTable`, `StackMapTable`).
/// Constant-pool references embedded inside instructions are also resolved indirectly
/// by hashing the raw bytecode bytes alongside the resolved referenced constant entries.
fn hash_code_attr_resolved(h: &mut Sha256, info: &[u8], cp: &[CpEntry<'_>]) -> Option<()> {
    let mut r = Reader::new(info);
    let max_stack = r.read_u16()?;
    let max_locals = r.read_u16()?;
    let code_len = r.read_u32()? as usize;
    let code = r.read_bytes(code_len)?;
    h.update(b"CODE\0");
    h.update(&max_stack.to_be_bytes());
    h.update(&max_locals.to_be_bytes());
    h.update(&(code_len as u32).to_be_bytes());
    h.update(code);
    // Also hash referenced constant pool entries so edits to string/int/field/method
    // constants used by an inline function alter the ABI hash even if CP indices move.
    let mut i = 0usize;
    while i < code.len() {
        let op = code[i];
        let step = match op {
            0x12 => {
                if let Some(&idx) = code.get(i + 1) {
                    let _ = hash_cp_value(h, cp, idx as u16);
                }
                2
            }
            0x13 | 0x14 | 0xB2..=0xB8 | 0xBB | 0xBD | 0xC0 | 0xC1 => {
                if let Some(b) = code.get(i + 1..i + 3) {
                    let idx = u16::from_be_bytes([b[0], b[1]]);
                    let _ = hash_cp_value(h, cp, idx);
                }
                3
            }
            0xB9 | 0xBA => {
                if let Some(b) = code.get(i + 1..i + 3) {
                    let idx = u16::from_be_bytes([b[0], b[1]]);
                    let _ = hash_cp_value(h, cp, idx);
                }
                5
            }
            0xC5 => {
                if let Some(b) = code.get(i + 1..i + 3) {
                    let idx = u16::from_be_bytes([b[0], b[1]]);
                    let _ = hash_cp_value(h, cp, idx);
                }
                4
            }
            0x10 | 0x15..=0x19 | 0x36..=0x3A | 0xA9 | 0xBC => 2,
            0x11 | 0x84 | 0x99..=0xA8 | 0xC6 | 0xC7 => 3,
            0xC8 | 0xC9 => 5,
            0xAA => {
                let pad = (4 - ((i + 1) % 4)) % 4;
                let base = i + 1 + pad;
                if let (Some(lb), Some(hb)) =
                    (code.get(base + 4..base + 8), code.get(base + 8..base + 12))
                {
                    let low = i32::from_be_bytes([lb[0], lb[1], lb[2], lb[3]]);
                    let high = i32::from_be_bytes([hb[0], hb[1], hb[2], hb[3]]);
                    let count = (high.wrapping_sub(low).wrapping_add(1)).max(0) as usize;
                    1 + pad + 12 + count * 4
                } else {
                    break;
                }
            }
            0xAB => {
                let pad = (4 - ((i + 1) % 4)) % 4;
                let base = i + 1 + pad;
                if let Some(nb) = code.get(base + 4..base + 8) {
                    let npairs = i32::from_be_bytes([nb[0], nb[1], nb[2], nb[3]]).max(0) as usize;
                    1 + pad + 8 + npairs * 8
                } else {
                    break;
                }
            }
            0xC4 => match code.get(i + 1) {
                Some(0x84) => 6,
                Some(_) => 4,
                None => break,
            },
            _ => 1,
        };
        i = i.saturating_add(step);
    }
    let exc_len = r.read_u16()? as usize;
    h.update(&(exc_len as u16).to_be_bytes());
    for _ in 0..exc_len {
        let start = r.read_u16()?;
        let end = r.read_u16()?;
        let handler = r.read_u16()?;
        let catch_type = r.read_u16()?;
        h.update(&start.to_be_bytes());
        h.update(&end.to_be_bytes());
        h.update(&handler.to_be_bytes());
        if catch_type != 0 {
            hash_cp_class(h, cp, catch_type)?;
        }
    }
    Some(())
}

fn extract_kotlin_metadata<'a>(
    attrs: &[Attr<'a>],
    cp: &[CpEntry<'a>],
) -> Option<Option<KotlinMetadata<'a>>> {
    for a in attrs {
        if a.name != b"RuntimeVisibleAnnotations" && a.name != b"RuntimeInvisibleAnnotations" {
            continue;
        }
        let mut r = Reader::new(a.info);
        let count = r.read_u16()? as usize;
        for _ in 0..count {
            let type_name = cp_utf8(cp, r.read_u16()?)?;
            let num_pairs = r.read_u16()? as usize;
            if type_name == b"Lkotlin/Metadata;" {
                let mut kind = None;
                let mut d1 = Vec::new();
                for _ in 0..num_pairs {
                    let key = cp_utf8(cp, r.read_u16()?)?;
                    match key {
                        b"k" => {
                            let tag = r.read_u8()?;
                            if tag != b'I' {
                                return None;
                            }
                            if let CpEntry::Integer(b) = cp.get(r.read_u16()? as usize)? {
                                kind = Some(i32::from_be_bytes(*b));
                            }
                        }
                        b"d1" => {
                            let tag = r.read_u8()?;
                            if tag != b'[' {
                                return None;
                            }
                            let n = r.read_u16()? as usize;
                            for _ in 0..n {
                                let etag = r.read_u8()?;
                                if etag != b's' {
                                    return None;
                                }
                                d1.push(cp_utf8(cp, r.read_u16()?)?);
                            }
                        }
                        _ => skip_element_value(&mut r)?,
                    }
                }
                return Some(Some(KotlinMetadata { kind, d1 }));
            } else {
                for _ in 0..num_pairs {
                    let _ = r.read_u16()?;
                    skip_element_value(&mut r)?;
                }
            }
        }
    }
    Some(None)
}

fn skip_element_value(r: &mut Reader<'_>) -> Option<()> {
    let tag = r.read_u8()?;
    match tag {
        b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z' | b's' | b'c' => {
            let _ = r.read_u16()?;
        }
        b'e' => {
            let _ = r.read_u16()?;
            let _ = r.read_u16()?;
        }
        b'@' => {
            let _ = r.read_u16()?;
            let n = r.read_u16()? as usize;
            for _ in 0..n {
                let _ = r.read_u16()?;
                skip_element_value(r)?;
            }
        }
        b'[' => {
            let n = r.read_u16()? as usize;
            for _ in 0..n {
                skip_element_value(r)?;
            }
        }
        _ => return None,
    }
    Some(())
}

fn decode_mutf8_to_u16(bytes: &[u8]) -> Option<Vec<u16>> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b0 = bytes[i];
        if b0 & 0x80 == 0 {
            out.push(b0 as u16);
            i += 1;
        } else if b0 & 0xE0 == 0xC0 {
            let b1 = *bytes.get(i + 1)?;
            if b1 & 0xC0 != 0x80 {
                return None;
            }
            out.push((((b0 & 0x1F) as u16) << 6) | ((b1 & 0x3F) as u16));
            i += 2;
        } else if b0 & 0xF0 == 0xE0 {
            let b1 = *bytes.get(i + 1)?;
            let b2 = *bytes.get(i + 2)?;
            if (b1 & 0xC0 != 0x80) || (b2 & 0xC0 != 0x80) {
                return None;
            }
            out.push(
                (((b0 & 0x0F) as u16) << 12) | (((b1 & 0x3F) as u16) << 6) | ((b2 & 0x3F) as u16),
            );
            i += 3;
        } else {
            return None;
        }
    }
    Some(out)
}

fn decode_kotlin_d1(d1: &[&[u8]]) -> Option<Vec<u8>> {
    if d1.is_empty() {
        return None;
    }
    let mut strings: Vec<Vec<u16>> = Vec::with_capacity(d1.len());
    for s in d1 {
        strings.push(decode_mutf8_to_u16(s)?);
    }
    let first_char = strings[0].first().copied();
    if first_char == Some(0x0000) {
        // Raw 1-byte-per-char encoding (drop leading \u0000 marker).
        let mut out = Vec::new();
        for (i, s) in strings.iter().enumerate() {
            let slice = if i == 0 { &s[1..] } else { &s[..] };
            for &ch in slice {
                out.push((ch & 0xFF) as u8);
            }
        }
        return Some(out);
    }
    if first_char == Some(0xFFFF) {
        strings[0].remove(0);
    }
    let mut packed = Vec::new();
    for s in &strings {
        for &ch in s {
            packed.push((ch & 0xFF) as u8);
        }
    }
    for b in &mut packed {
        *b = b.wrapping_add(127);
    }
    if packed.is_empty() {
        return Some(Vec::new());
    }
    let out_len = (7 * packed.len()) / 8;
    let mut out = vec![0u8; out_len];
    let mut byte_idx = 0usize;
    let mut bit = 0u32;
    for slot in &mut out {
        let first = (*packed.get(byte_idx)?) >> bit;
        byte_idx += 1;
        let second = (*packed.get(byte_idx)?) << (7 - bit);
        *slot = first.wrapping_add(second);
        if bit == 6 {
            byte_idx += 1;
            bit = 0;
        } else {
            bit += 1;
        }
    }
    Some(out)
}

fn read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *data.get(*pos)?;
        *pos += 1;
        result |= ((b & 0x7F) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

fn skip_pb_field(data: &[u8], pos: &mut usize, wire_type: u64) -> Option<()> {
    match wire_type {
        0 => {
            let _ = read_varint(data, pos)?;
        }
        1 => {
            *pos = pos.checked_add(8)?;
            if *pos > data.len() {
                return None;
            }
        }
        2 => {
            let len = read_varint(data, pos)? as usize;
            *pos = pos.checked_add(len)?;
            if *pos > data.len() {
                return None;
            }
        }
        5 => {
            *pos = pos.checked_add(4)?;
            if *pos > data.len() {
                return None;
            }
        }
        _ => return None,
    }
    Some(())
}

fn member_msg_has_inline(msg: &[u8], is_function: bool) -> Option<bool> {
    let mut pos = 0usize;
    let (flags_field, old_flags_field, mask) = if is_function {
        (FUNC_FLAGS_FIELD, FUNC_OLD_FLAGS_FIELD, FLAG_IS_INLINE_MASK)
    } else {
        (
            PROP_FLAGS_FIELD,
            PROP_OLD_FLAGS_FIELD,
            FLAG_IS_INLINE_ACCESSOR_MASK,
        )
    };
    while pos < msg.len() {
        let tag = read_varint(msg, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if (field_num == flags_field || field_num == old_flags_field) && wire_type == 0 {
            let flags = read_varint(msg, &mut pos)?;
            if (flags & mask) != 0 {
                return Some(true);
            }
        } else {
            skip_pb_field(msg, &mut pos, wire_type)?;
        }
    }
    Some(false)
}

fn metadata_has_inline_member(d1: &[&[u8]], is_class: bool) -> Option<bool> {
    let decoded = decode_kotlin_d1(d1)?;
    let mut pos = 0usize;
    // Skip length-delimited JvmProtoBuf$StringTableTypes message.
    let st_len = read_varint(&decoded, &mut pos)? as usize;
    pos = pos.checked_add(st_len)?;
    if pos > decoded.len() {
        return None;
    }
    let body = &decoded[pos..];
    let (fn_field, prop_field) = if is_class {
        (CLASS_FUNCTION_FIELD, CLASS_PROPERTY_FIELD)
    } else {
        (PACKAGE_FUNCTION_FIELD, PACKAGE_PROPERTY_FIELD)
    };
    let mut bpos = 0usize;
    while bpos < body.len() {
        let tag = read_varint(body, &mut bpos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if wire_type == 2 && (field_num == fn_field || field_num == prop_field) {
            let len = read_varint(body, &mut bpos)? as usize;
            let end = bpos.checked_add(len)?;
            let sub = body.get(bpos..end)?;
            bpos = end;
            if member_msg_has_inline(sub, field_num == fn_field)? {
                return Some(true);
            }
        } else {
            skip_pb_field(body, &mut bpos, wire_type)?;
        }
    }
    Some(false)
}

fn bytes_contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_tmp(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rbuild-abi-{label}-{nanos}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn find_kotlinc() -> Option<PathBuf> {
        if let Ok(path) = std::env::var("KOTLINC") {
            let p = PathBuf::from(path);
            if p.is_file() {
                return Some(p);
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            let p = PathBuf::from(home).join(".local/kotlinc/bin/kotlinc");
            if p.is_file() {
                return Some(p);
            }
        }
        let status = Command::new("kotlinc").arg("-version").output().ok()?;
        if status.status.success() {
            return Some(PathBuf::from("kotlinc"));
        }
        None
    }

    #[test]
    fn corrupt_class_falls_back_to_raw_bytes_hash() {
        let a = b"not a valid class file A";
        let b = b"not a valid class file B";
        assert_eq!(hash_class_bytes_abi(a), hash_raw_fallback(a));
        assert_ne!(hash_class_bytes_abi(a), hash_class_bytes_abi(b));
    }

    #[test]
    fn kotlin_class_abi_distinguishes_private_const_inline_and_signature() {
        let Some(kotlinc) = find_kotlinc() else {
            if std::env::var("RBUILD_REQUIRE_IC_TESTS").ok().as_deref() == Some("1") {
                panic!("RBUILD_REQUIRE_IC_TESTS=1 but kotlinc was not found");
            }
            eprintln!("skipping kotlinc ABI test: kotlinc not found");
            return;
        };

        let compile = |name: &str, src: &str| -> String {
            let dir = unique_tmp(name);
            let src_file = dir.join("Sample.kt");
            let out_dir = dir.join("classes");
            fs::create_dir_all(&out_dir).unwrap();
            fs::write(&src_file, src).unwrap();
            let out = Command::new(&kotlinc)
                .arg(&src_file)
                .arg("-d")
                .arg(&out_dir)
                .output()
                .expect("run kotlinc");
            assert!(
                out.status.success(),
                "kotlinc failed for {name}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let digest = hash_classes_dir_abi(&out_dir).unwrap();
            let _ = fs::remove_dir_all(&dir);
            digest
        };

        let base = r#"
            package demo
            const val VERSION: Int = 1
            class Greeter {
                fun greet(name: String): String = helper(name)
                private fun helper(name: String): String = "hi " + name
            }
        "#;
        let private_edit = r#"
            package demo
            const val VERSION: Int = 1
            class Greeter {
                fun greet(name: String): String = helper(name)
                private fun helper(name: String): String = "hello there, " + name + "!"
            }
        "#;
        let const_edit = r#"
            package demo
            const val VERSION: Int = 2
            class Greeter {
                fun greet(name: String): String = helper(name)
                private fun helper(name: String): String = "hi " + name
            }
        "#;
        let sig_edit = r#"
            package demo
            const val VERSION: Int = 1
            class Greeter {
                fun greet(name: String, loud: Boolean = false): String = helper(name)
                private fun helper(name: String): String = "hi " + name
            }
        "#;
        let inline_a = r#"
            package demo
            inline fun doubleIt(x: Int): Int = x * 2
        "#;
        let inline_b = r#"
            package demo
            inline fun doubleIt(x: Int): Int = x + x + 1
        "#;

        let h_base = compile("base", base);
        let h_priv = compile("priv", private_edit);
        let h_const = compile("const", const_edit);
        let h_sig = compile("sig", sig_edit);
        let h_inl_a = compile("inl-a", inline_a);
        let h_inl_b = compile("inl-b", inline_b);

        assert_eq!(
            h_base, h_priv,
            "private body edit must keep ABI hash unchanged"
        );
        assert_ne!(h_base, h_const, "const val edit must change ABI hash");
        assert_ne!(h_base, h_sig, "public signature edit must change ABI hash");
        assert_ne!(
            h_inl_a, h_inl_b,
            "inline fun body edit must change ABI hash"
        );

        // Verify top-level file facade with const val + inline fun + class.
        let facade_v1 = r#"
            package com.example.core
            const val MAGIC_CONST: String = "CONST_V2"
            inline fun inlineTag(x: String): String = "INL_V1:" + x
            class Greeter {
                fun greet(): String = secret()
                private fun secret(): String = "PRIV_V2"
            }
        "#;
        let facade_v2 = r#"
            package com.example.core
            const val MAGIC_CONST: String = "CONST_V2"
            inline fun inlineTag(x: String): String = "INL_V2:" + x
            class Greeter {
                fun greet(): String = secret()
                private fun secret(): String = "PRIV_V2"
            }
        "#;
        assert_ne!(
            compile("fac1", facade_v1),
            compile("fac2", facade_v2),
            "inline fun string body edit in package facade must change ABI hash"
        );

        // Verify -jvm-target 17 invokedynamic string concat inside inline fun (BootstrapMethods).
        let compile_jvm17 = |name: &str, src: &str| -> String {
            let dir = unique_tmp(name);
            let src_file = dir.join("Sample.kt");
            let out_dir = dir.join("classes");
            fs::create_dir_all(&out_dir).unwrap();
            fs::write(&src_file, src).unwrap();
            let out = Command::new(&kotlinc)
                .arg("-jvm-target")
                .arg("17")
                .arg(&src_file)
                .arg("-d")
                .arg(&out_dir)
                .output()
                .expect("run kotlinc -jvm-target 17");
            assert!(
                out.status.success(),
                "kotlinc -jvm-target 17 failed for {name}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let digest = hash_classes_dir_abi(&out_dir).unwrap();
            let _ = fs::remove_dir_all(&dir);
            digest
        };
        assert_ne!(
            compile_jvm17("fac17-1", facade_v1),
            compile_jvm17("fac17-2", facade_v2),
            "inline fun invokedynamic string concat edit on -jvm-target 17 must change ABI hash"
        );
    }
}
