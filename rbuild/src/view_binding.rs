use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ViewBindingReport {
    pub layouts_scanned: usize,
    pub classes_generated: usize,
    pub ignored_layouts: usize,
    pub generated_files: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
struct XmlAttr {
    name: String,
    value: String,
}

impl XmlAttr {
    fn local_name(&self) -> &str {
        self.name
            .rsplit_once(':')
            .map(|(_, l)| l)
            .unwrap_or(&self.name)
    }
}

#[derive(Debug, Clone)]
struct ParsedIdRef {
    field_name: String,
    r_id_expr: String,
    raw_type: RawFieldType,
    is_root_element: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RawFieldType {
    View(String),
    IncludeLayout(String),
}

#[derive(Debug, Clone)]
struct ParsedLayoutVariant {
    ignored: bool,
    is_merge: bool,
    root_type: String,
    views: Vec<ParsedIdRef>,
}

#[derive(Debug, Clone)]
struct MergedField {
    field_name: String,
    r_id_expr: String,
    java_type: String,
    include_binding_fqcn: Option<String>,
    required: bool,
    is_root: bool,
}

#[derive(Debug, Clone)]
struct MergedLayout {
    layout_name: String,
    class_name: String,
    is_merge: bool,
    root_type: String,
    fields: Vec<MergedField>,
}

/// Scans `.jar` ZIP central directories (no external tools / zero decompression) to check
/// whether `androidx.viewbinding.ViewBinding` is on the compile classpath.
pub fn classpath_has_androidx_viewbinding(jars: &[PathBuf]) -> bool {
    const TARGET: &str = "androidx/viewbinding/ViewBinding.class";
    for jar in jars {
        if jar.is_dir() && jar.join(TARGET).is_file() {
            return true;
        }
        if jar.is_file() && jar_contains_entry(jar, TARGET) {
            return true;
        }
    }
    false
}

fn jar_contains_entry(jar_path: &Path, entry_name: &str) -> bool {
    let Ok(mut f) = fs::File::open(jar_path) else {
        return false;
    };
    let Ok(len) = f.metadata().map(|m| m.len()) else {
        return false;
    };
    if len < 22 {
        return false;
    }
    let tail_len = len.min(65_557) as usize;
    if f.seek(SeekFrom::Start(len - tail_len as u64)).is_err() {
        return false;
    }
    let mut tail = vec![0u8; tail_len];
    if f.read_exact(&mut tail).is_err() {
        return false;
    }
    let Some(eocd_rel) = (0..=tail.len().saturating_sub(22))
        .rev()
        .find(|&i| tail[i..i + 4] == [0x50, 0x4b, 0x05, 0x06])
    else {
        return false;
    };
    let eocd = &tail[eocd_rel..];
    let cd_size = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]) as usize;
    let cd_offset = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]) as u64;
    if cd_offset + cd_size as u64 > len || cd_size > 64 * 1024 * 1024 {
        return false;
    }
    if f.seek(SeekFrom::Start(cd_offset)).is_err() {
        return false;
    }
    let mut cd = vec![0u8; cd_size];
    if f.read_exact(&mut cd).is_err() {
        return false;
    }
    let mut pos = 0usize;
    while pos + 46 <= cd.len() {
        if cd[pos..pos + 4] != [0x50, 0x4b, 0x01, 0x02] {
            break;
        }
        let name_len = u16::from_le_bytes([cd[pos + 28], cd[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd[pos + 30], cd[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd[pos + 32], cd[pos + 33]]) as usize;
        let name_start = pos + 46;
        let name_end = name_start + name_len;
        if name_end > cd.len() {
            break;
        }
        if let Ok(name) = std::str::from_utf8(&cd[name_start..name_end]) {
            if name == entry_name {
                return true;
            }
        }
        pos = name_end + extra_len + comment_len;
    }
    false
}

/// Returns layout XML files in `res_dir/layout*` whose root element is `<layout>` (Data Binding).
pub fn detect_data_binding_layouts(res_dir: &Path) -> Vec<PathBuf> {
    let Ok(files) = collect_layout_xml_files(res_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for (_stem, paths) in files {
        for p in paths {
            if let Ok(raw) = fs::read_to_string(&p) {
                if first_root_tag(&raw).as_deref() == Some("layout") {
                    out.push(p);
                }
            }
        }
    }
    out
}

/// Generates View Binding `*Binding.java` files under `out_java_dir/<namespace_path>/databinding/`
/// from all `res_dir/layout*/**/*.xml` layouts.
pub fn generate_view_bindings(
    res_dir: &Path,
    namespace: &str,
    out_java_dir: &Path,
    implement_androidx_viewbinding: bool,
) -> Result<ViewBindingReport, String> {
    let mut report = ViewBindingReport::default();
    if out_java_dir.exists() {
        fs::remove_dir_all(out_java_dir)
            .map_err(|e| format!("failed to clear {}: {e}", out_java_dir.display()))?;
    }
    fs::create_dir_all(out_java_dir)
        .map_err(|e| format!("failed to create {}: {e}", out_java_dir.display()))?;

    if !res_dir.is_dir() {
        return Ok(report);
    }

    let grouped = collect_layout_xml_files(res_dir)?;
    if grouped.is_empty() {
        return Ok(report);
    }

    let mut parsed_groups: BTreeMap<String, Vec<ParsedLayoutVariant>> = BTreeMap::new();
    for (stem, paths) in grouped {
        let mut variants = Vec::new();
        for p in paths {
            report.layouts_scanned += 1;
            let raw = fs::read_to_string(&p)
                .map_err(|e| format!("failed to read layout {}: {e}", p.display()))?;
            let parsed = parse_layout_xml(&p, &raw, namespace)?;
            if parsed.ignored {
                report.ignored_layouts += 1;
            }
            variants.push(parsed);
        }
        parsed_groups.insert(stem, variants);
    }

    // Pass 1: determine non-ignored layouts and their generated class names / root metadata.
    let mut class_info: BTreeMap<String, (String, bool)> = BTreeMap::new();
    for (stem, variants) in &parsed_groups {
        let active: Vec<&ParsedLayoutVariant> = variants.iter().filter(|v| !v.ignored).collect();
        if active.is_empty() {
            continue;
        }
        let class_name = format!("{}Binding", to_pascal_case(stem));
        let is_merge = active.iter().any(|v| v.is_merge);
        let fqcn = format!("{namespace}.databinding.{class_name}");
        class_info.insert(stem.clone(), (fqcn, is_merge));
    }

    // Pass 2: merge fields and resolve <include layout="@layout/..."> types.
    let mut merged_layouts = Vec::new();
    for (stem, variants) in &parsed_groups {
        let active: Vec<&ParsedLayoutVariant> = variants.iter().filter(|v| !v.ignored).collect();
        if active.is_empty() {
            continue;
        }
        let class_name = format!("{}Binding", to_pascal_case(stem));
        let is_merge = active.iter().any(|v| v.is_merge);
        let root_type = if is_merge {
            "android.view.View".to_string()
        } else {
            let first_root = active[0].root_type.as_str();
            if active.iter().all(|v| v.root_type == first_root) {
                first_root.to_string()
            } else {
                "android.view.View".to_string()
            }
        };

        let active_count = active.len();
        struct AccumField {
            r_id_expr: String,
            types: Vec<RawFieldType>,
            seen_variants: usize,
            all_root: bool,
        }
        let mut by_field: BTreeMap<String, AccumField> = BTreeMap::new();
        for variant in &active {
            let mut seen_in_variant = BTreeSet::new();
            for v in &variant.views {
                if !seen_in_variant.insert(v.field_name.clone()) {
                    continue;
                }
                let entry = by_field
                    .entry(v.field_name.clone())
                    .or_insert_with(|| AccumField {
                        r_id_expr: v.r_id_expr.clone(),
                        types: Vec::new(),
                        seen_variants: 0,
                        all_root: v.is_root_element && !is_merge,
                    });
                entry.types.push(v.raw_type.clone());
                entry.seen_variants += 1;
                if !v.is_root_element || is_merge {
                    entry.all_root = false;
                }
            }
        }

        let mut fields = Vec::with_capacity(by_field.len());
        for (field_name, acc) in by_field {
            let required = acc.seen_variants == active_count;
            let resolved_types: Vec<(String, Option<String>)> = acc
                .types
                .iter()
                .map(|rt| resolve_field_type(rt, &class_info))
                .collect();
            let first = &resolved_types[0];
            let (java_type, include_binding_fqcn) = if resolved_types.iter().all(|t| t == first) {
                first.clone()
            } else {
                ("android.view.View".to_string(), None)
            };
            fields.push(MergedField {
                field_name,
                r_id_expr: acc.r_id_expr,
                java_type,
                include_binding_fqcn,
                required,
                is_root: acc.all_root && required,
            });
        }

        merged_layouts.push(MergedLayout {
            layout_name: stem.clone(),
            class_name,
            is_merge,
            root_type,
            fields,
        });
    }

    // Pass 3: emit Java source files under `<namespace>/databinding/`.
    let mut pkg_dir = out_java_dir.to_path_buf();
    for seg in namespace.split('.') {
        pkg_dir.push(seg);
    }
    pkg_dir.push("databinding");
    fs::create_dir_all(&pkg_dir)
        .map_err(|e| format!("failed to create {}: {e}", pkg_dir.display()))?;

    for layout in merged_layouts {
        let src = render_binding_java(namespace, &layout, implement_androidx_viewbinding);
        let file_path = pkg_dir.join(format!("{}.java", layout.class_name));
        fs::write(&file_path, src)
            .map_err(|e| format!("failed to write {}: {e}", file_path.display()))?;
        report.generated_files.push(file_path);
        report.classes_generated += 1;
    }

    Ok(report)
}

fn resolve_field_type(
    raw: &RawFieldType,
    class_info: &BTreeMap<String, (String, bool)>,
) -> (String, Option<String>) {
    match raw {
        RawFieldType::View(fqcn) => (fqcn.clone(), None),
        RawFieldType::IncludeLayout(layout_stem) => {
            if let Some((fqcn, is_merge)) = class_info.get(layout_stem) {
                if !*is_merge {
                    return (fqcn.clone(), Some(fqcn.clone()));
                }
            }
            ("android.view.View".to_string(), None)
        }
    }
}

fn collect_layout_xml_files(res_dir: &Path) -> Result<BTreeMap<String, Vec<PathBuf>>, String> {
    let mut layout_dirs = Vec::new();
    let entries = fs::read_dir(res_dir)
        .map_err(|e| format!("failed to read res_dir {}: {e}", res_dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir error: {e}"))?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == "layout" || name_str.starts_with("layout-") {
            layout_dirs.push(path);
        }
    }
    layout_dirs.sort();

    let mut grouped: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for dir in layout_dirs {
        let files =
            fs::read_dir(&dir).map_err(|e| format!("failed to read {}: {e}", dir.display()))?;
        let mut xmls = Vec::new();
        for f in files {
            let f = f.map_err(|e| format!("read_dir error: {e}"))?;
            let p = f.path();
            if p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("xml"))
            {
                xmls.push(p);
            }
        }
        xmls.sort();
        for p in xmls {
            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                grouped.entry(stem.to_string()).or_default().push(p);
            }
        }
    }
    Ok(grouped)
}

fn parse_layout_xml(
    path: &Path,
    xml: &str,
    namespace: &str,
) -> Result<ParsedLayoutVariant, String> {
    let src = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut root_seen = false;
    let mut ignored = false;
    let mut is_merge = false;
    let mut root_type = "android.view.View".to_string();
    let mut views = Vec::new();

    while i < bytes.len() {
        let Some(rel_lt) = src[i..].find('<') else {
            break;
        };
        i += rel_lt;

        if src[i..].starts_with("<!--") {
            let Some(end_rel) = src[i + 4..].find("-->") else {
                return Err(format!("unclosed XML comment in {}", path.display()));
            };
            i = i + 4 + end_rel + 3;
            continue;
        }
        if src[i..].starts_with("<?") {
            let Some(end_rel) = src[i + 2..].find("?>") else {
                return Err(format!(
                    "unclosed processing instruction in {}",
                    path.display()
                ));
            };
            i = i + 2 + end_rel + 2;
            continue;
        }
        if src[i..].starts_with("<![CDATA[") {
            let Some(end_rel) = src[i + 9..].find("]]>") else {
                return Err(format!("unclosed CDATA in {}", path.display()));
            };
            i = i + 9 + end_rel + 3;
            continue;
        }
        if src[i..].starts_with("<!") {
            let Some(end_rel) = src[i + 2..].find('>') else {
                return Err(format!("unclosed declaration in {}", path.display()));
            };
            i = i + 2 + end_rel + 1;
            continue;
        }
        if src[i..].starts_with("</") {
            let Some(end_rel) = src[i + 2..].find('>') else {
                return Err(format!("unclosed closing tag in {}", path.display()));
            };
            depth = depth.saturating_sub(1);
            i = i + 2 + end_rel + 1;
            continue;
        }

        // Start tag: `<tag attr="val" ...>` or `<tag .../>`
        let (tag_name, attrs, self_closing, next_idx) = parse_start_tag(src, i, path)?;
        i = next_idx;

        if !root_seen {
            root_seen = true;
            if tag_name == "layout" {
                return Err(format!(
                    "Data Binding (<layout> root tag in {}) is not supported by rbuild; convert to View Binding or Jetpack Compose",
                    path.display()
                ));
            }
            if attrs.iter().any(|a| {
                a.local_name().eq_ignore_ascii_case("viewBindingIgnore")
                    && a.value.trim().eq_ignore_ascii_case("true")
            }) {
                ignored = true;
                break;
            }
            if tag_name == "merge" {
                is_merge = true;
                root_type = "android.view.View".to_string();
            } else {
                root_type = resolve_view_class(&tag_name, &attrs);
            }
        }

        let is_root_elem = depth == 0;
        if !is_non_view_tag(&tag_name) && !(is_root_elem && is_merge) {
            if let Some((r_id_expr, raw_id)) = extract_android_id(&attrs, namespace) {
                let field_name = to_camel_case(&raw_id);
                let raw_type = if tag_name == "include" {
                    if let Some(layout_stem) = extract_include_layout(&attrs) {
                        RawFieldType::IncludeLayout(layout_stem)
                    } else {
                        RawFieldType::View("android.view.View".to_string())
                    }
                } else {
                    RawFieldType::View(resolve_view_class(&tag_name, &attrs))
                };
                views.push(ParsedIdRef {
                    field_name,
                    r_id_expr,
                    raw_type,
                    is_root_element: is_root_elem,
                });
            }
        }

        if !self_closing {
            depth += 1;
        }
    }

    if !root_seen {
        return Err(format!("empty layout XML {}", path.display()));
    }

    Ok(ParsedLayoutVariant {
        ignored,
        is_merge,
        root_type,
        views,
    })
}

fn parse_start_tag(
    src: &str,
    lt_idx: usize,
    path: &Path,
) -> Result<(String, Vec<XmlAttr>, bool, usize), String> {
    let bytes = src.as_bytes();
    let mut i = lt_idx + 1;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let name_start = i;
    while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' && bytes[i] != b'/'
    {
        i += 1;
    }
    if i == name_start {
        return Err(format!("malformed XML start tag in {}", path.display()));
    }
    let tag_name = src[name_start..i].to_string();
    let mut attrs = Vec::new();
    let mut self_closing = false;

    loop {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return Err(format!(
                "unterminated start tag '<{tag_name}>' in {}",
                path.display()
            ));
        }
        if bytes[i] == b'/' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i >= bytes.len() || bytes[i] != b'>' {
                return Err(format!(
                    "expected '>' after '/' in '<{tag_name}>' in {}",
                    path.display()
                ));
            }
            self_closing = true;
            i += 1;
            break;
        }
        if bytes[i] == b'>' {
            i += 1;
            break;
        }

        let attr_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && bytes[i] != b'='
            && bytes[i] != b'>'
            && bytes[i] != b'/'
        {
            i += 1;
        }
        let attr_name = src[attr_start..i].to_string();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                let quote = bytes[i];
                i += 1;
                let val_start = i;
                while i < bytes.len() && bytes[i] != quote {
                    i += 1;
                }
                if i >= bytes.len() {
                    return Err(format!(
                        "unclosed attribute value in '<{tag_name}>' in {}",
                        path.display()
                    ));
                }
                let raw_val = &src[val_start..i];
                i += 1;
                attrs.push(XmlAttr {
                    name: attr_name,
                    value: decode_xml_entities(raw_val),
                });
            }
        }
    }

    Ok((tag_name, attrs, self_closing, i))
}

fn first_root_tag(xml: &str) -> Option<String> {
    let src = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    let bytes = src.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let rel = src[i..].find('<')?;
        i += rel;
        if src[i..].starts_with("<!--") {
            let end = src[i + 4..].find("-->")?;
            i = i + 4 + end + 3;
        } else if src[i..].starts_with("<?") {
            let end = src[i + 2..].find("?>")?;
            i = i + 2 + end + 2;
        } else if src[i..].starts_with("<!") || src[i..].starts_with("</") {
            let end = src[i + 2..].find('>')?;
            i = i + 2 + end + 1;
        } else {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let s = j;
            while j < bytes.len()
                && !bytes[j].is_ascii_whitespace()
                && bytes[j] != b'>'
                && bytes[j] != b'/'
            {
                j += 1;
            }
            return (j > s).then(|| src[s..j].to_string());
        }
    }
    None
}

fn decode_xml_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn is_non_view_tag(tag: &str) -> bool {
    matches!(tag, "requestFocus" | "tag" | "merge")
}

fn extract_android_id(attrs: &[XmlAttr], namespace: &str) -> Option<(String, String)> {
    let raw = attrs
        .iter()
        .find(|a| a.name == "android:id")
        .map(|a| a.value.trim())?;
    if let Some(id_name) = raw
        .strip_prefix("@+android:id/")
        .or_else(|| raw.strip_prefix("@android:id/"))
    {
        let clean = id_name.trim();
        if !clean.is_empty() {
            return Some((format!("android.R.id.{clean}"), clean.to_string()));
        }
    } else if let Some(id_name) = raw
        .strip_prefix("@+id/")
        .or_else(|| raw.strip_prefix("@id/"))
    {
        let clean = id_name.trim();
        if !clean.is_empty() {
            return Some((format!("{namespace}.R.id.{clean}"), clean.to_string()));
        }
    }
    None
}

fn extract_include_layout(attrs: &[XmlAttr]) -> Option<String> {
    let raw = attrs
        .iter()
        .find(|a| a.name == "layout")
        .map(|a| a.value.trim())?;
    raw.strip_prefix("@layout/")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn resolve_view_class(tag_name: &str, attrs: &[XmlAttr]) -> String {
    if tag_name == "view" {
        if let Some(cls) = attrs
            .iter()
            .find(|a| a.name == "class" || a.name == "android:name")
            .map(|a| a.value.trim())
            .filter(|v| !v.is_empty())
        {
            return cls.replace('$', ".");
        }
        return "android.view.View".to_string();
    }
    if tag_name == "fragment" {
        return "android.view.View".to_string();
    }
    if tag_name.contains('.') {
        return tag_name.replace('$', ".");
    }
    match tag_name {
        "View" => "android.view.View".to_string(),
        "ViewStub" => "android.view.ViewStub".to_string(),
        "SurfaceView" => "android.view.SurfaceView".to_string(),
        "TextureView" => "android.view.TextureView".to_string(),
        "WebView" => "android.webkit.WebView".to_string(),
        other => format!("android.widget.{other}"),
    }
}

pub fn to_pascal_case(input: &str) -> String {
    let mut out = String::new();
    for seg in input.split(|c: char| !c.is_ascii_alphanumeric()) {
        if seg.is_empty() {
            continue;
        }
        let mut chars = seg.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.extend(chars);
        }
    }
    if out.is_empty() {
        "Layout".to_string()
    } else {
        out
    }
}

pub fn to_camel_case(input: &str) -> String {
    let mut out = String::new();
    let mut first_seg = true;
    for seg in input.split(|c: char| !c.is_ascii_alphanumeric()) {
        if seg.is_empty() {
            continue;
        }
        let mut chars = seg.chars();
        if let Some(first) = chars.next() {
            if first_seg {
                out.push(first.to_ascii_lowercase());
                out.extend(chars);
                first_seg = false;
            } else {
                out.push(first.to_ascii_uppercase());
                out.extend(chars);
            }
        }
    }
    if out.is_empty() {
        "view".to_string()
    } else if out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("view_{out}")
    } else {
        out
    }
}

fn render_binding_java(
    namespace: &str,
    layout: &MergedLayout,
    implement_androidx_viewbinding: bool,
) -> String {
    let mut out = String::new();
    out.push_str("// Generated by rbuild View Binding. Do not edit.\n");
    out.push_str(&format!("package {namespace}.databinding;\n\n"));
    out.push_str("import android.content.res.Resources;\n");
    out.push_str("import android.view.LayoutInflater;\n");
    out.push_str("import android.view.View;\n");
    out.push_str("import android.view.ViewGroup;\n");
    if implement_androidx_viewbinding {
        out.push_str("import androidx.viewbinding.ViewBinding;\n");
    }
    out.push('\n');

    let impl_clause = if implement_androidx_viewbinding {
        " implements ViewBinding"
    } else {
        ""
    };
    out.push_str(&format!(
        "public final class {}{impl_clause} {{\n",
        layout.class_name
    ));
    out.push_str(&format!(
        "    private final {} rootView;\n\n",
        layout.root_type
    ));
    for f in &layout.fields {
        let null_comment = if f.required { "" } else { " /* @Nullable */" };
        out.push_str(&format!(
            "    public final {} {};{}\n",
            f.java_type, f.field_name, null_comment
        ));
    }
    if !layout.fields.is_empty() {
        out.push('\n');
    }

    // Constructor
    out.push_str(&format!(
        "    private {}({} rootView",
        layout.class_name, layout.root_type
    ));
    for f in &layout.fields {
        out.push_str(&format!(", {} {}", f.java_type, f.field_name));
    }
    out.push_str(") {\n");
    out.push_str("        this.rootView = rootView;\n");
    for f in &layout.fields {
        out.push_str(&format!(
            "        this.{} = {};\n",
            f.field_name, f.field_name
        ));
    }
    out.push_str("    }\n\n");

    // getRoot()
    if implement_androidx_viewbinding {
        out.push_str("    @Override\n");
    }
    out.push_str(&format!(
        "    public {} getRoot() {{\n        return rootView;\n    }}\n\n",
        layout.root_type
    ));

    // inflate(...)
    if layout.is_merge {
        out.push_str(&format!(
            "    public static {} inflate(LayoutInflater inflater, ViewGroup parent) {{\n\
             \x20       if (parent == null) {{\n\
             \x20           throw new NullPointerException(\"parent\");\n\
             \x20       }}\n\
             \x20       inflater.inflate({namespace}.R.layout.{}, parent);\n\
             \x20       return bind(parent);\n\
             \x20   }}\n\n",
            layout.class_name, layout.layout_name
        ));
    } else {
        out.push_str(&format!(
            "    public static {} inflate(LayoutInflater inflater) {{\n\
             \x20       return inflate(inflater, null, false);\n\
             \x20   }}\n\n\
             \x20   public static {} inflate(LayoutInflater inflater, ViewGroup parent, boolean attachToParent) {{\n\
             \x20       View root = inflater.inflate({namespace}.R.layout.{}, parent, false);\n\
             \x20       if (attachToParent && parent != null) {{\n\
             \x20           parent.addView(root);\n\
             \x20       }}\n\
             \x20       return bind(root);\n\
             \x20   }}\n\n",
            layout.class_name, layout.class_name, layout.layout_name
        ));
    }

    // bind(View rootView)
    out.push_str(&format!(
        "    public static {} bind(View rootView) {{\n",
        layout.class_name
    ));
    let needs_missing_id = layout.fields.iter().any(|f| !f.is_root && f.required);
    if needs_missing_id {
        out.push_str("        int id;\n        missingId: {\n");
    }
    for (idx, f) in layout.fields.iter().enumerate() {
        let indent = if needs_missing_id {
            "            "
        } else {
            "        "
        };
        if f.is_root {
            out.push_str(&format!(
                "{indent}{} {} = ({}) rootView;\n",
                f.java_type, f.field_name, f.java_type
            ));
            continue;
        }
        let raw_var = format!("rawView{idx}");
        if f.required {
            out.push_str(&format!("{indent}id = {};\n", f.r_id_expr));
            if let Some(ref inc_fqcn) = f.include_binding_fqcn {
                out.push_str(&format!(
                    "{indent}View {raw_var} = rootView.findViewById(id);\n\
                     {indent}if ({raw_var} == null) {{\n\
                     {indent}    break missingId;\n\
                     {indent}}}\n\
                     {indent}{inc_fqcn} {} = {inc_fqcn}.bind({raw_var});\n",
                    f.field_name
                ));
            } else {
                out.push_str(&format!(
                    "{indent}{} {} = rootView.findViewById(id);\n\
                     {indent}if ({} == null) {{\n\
                     {indent}    break missingId;\n\
                     {indent}}}\n",
                    f.java_type, f.field_name, f.field_name
                ));
            }
        } else if let Some(ref inc_fqcn) = f.include_binding_fqcn {
            out.push_str(&format!(
                "{indent}View {raw_var} = rootView.findViewById({});\n\
                 {indent}{inc_fqcn} {} = {raw_var} != null ? {inc_fqcn}.bind({raw_var}) : null;\n",
                f.r_id_expr, f.field_name
            ));
        } else {
            out.push_str(&format!(
                "{indent}{} {} = rootView.findViewById({});\n",
                f.java_type, f.field_name, f.r_id_expr
            ));
        }
    }

    let ctor_indent = if needs_missing_id {
        "            "
    } else {
        "        "
    };
    let root_cast = if layout.root_type == "android.view.View" {
        "rootView".to_string()
    } else {
        format!("({}) rootView", layout.root_type)
    };
    out.push_str(&format!(
        "{ctor_indent}return new {}({root_cast}",
        layout.class_name
    ));
    for f in &layout.fields {
        out.push_str(&format!(", {}", f.field_name));
    }
    out.push_str(");\n");
    if needs_missing_id {
        out.push_str(
            "        }\n\
             \x20       Resources res = rootView.getResources();\n\
             \x20       String missingId;\n\
             \x20       try {\n\
             \x20           missingId = res.getResourceName(id);\n\
             \x20       } catch (Resources.NotFoundException e) {\n\
             \x20           missingId = Integer.toHexString(id);\n\
             \x20       }\n\
             \x20       throw new NullPointerException(\"Missing required view with ID: \".concat(missingId));\n",
        );
    }
    out.push_str("    }\n}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{discover_toolchain, CliOverrides};
    use std::process::Command;

    #[test]
    fn converts_layout_and_id_names_accurately() {
        assert_eq!(to_pascal_case("activity_main"), "ActivityMain");
        assert_eq!(to_pascal_case("item_user-row"), "ItemUserRow");
        assert_eq!(to_camel_case("title_text_view"), "titleTextView");
        assert_eq!(to_camel_case("btnOk"), "btnOk");
        assert_eq!(to_camel_case("1st_item"), "view_1stItem");
    }

    #[test]
    fn generates_bindings_for_variants_includes_merge_and_ignore() {
        let base = std::env::temp_dir().join("rbuild_test_view_binding");
        let _ = fs::remove_dir_all(&base);
        let res = base.join("res");
        let out = base.join("gen");
        fs::create_dir_all(res.join("layout")).unwrap();
        fs::create_dir_all(res.join("layout-land")).unwrap();

        fs::write(
            res.join("layout/part_header.xml"),
            r#"<?xml version="1.0" encoding="utf-8"?>
<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android"
    android:layout_width="match_parent"
    android:layout_height="wrap_content">
    <TextView android:id="@+id/header_title" />
</LinearLayout>"#,
        )
        .unwrap();

        fs::write(
            res.join("layout/activity_main.xml"),
            r#"<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android"
    android:id="@+id/root_box">
    <include layout="@layout/part_header" android:id="@+id/header_inc" />
    <TextView android:id="@+id/greeting_text" />
    <Button android:id="@+id/submit_btn" />
</LinearLayout>"#,
        )
        .unwrap();

        fs::write(
            res.join("layout-land/activity_main.xml"),
            r#"<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android"
    android:id="@+id/root_box">
    <include layout="@layout/part_header" android:id="@+id/header_inc" />
    <TextView android:id="@+id/greeting_text" />
    <androidx.recyclerview.widget.RecyclerView android:id="@+id/land_list" />
</LinearLayout>"#,
        )
        .unwrap();

        fs::write(
            res.join("layout/part_merge.xml"),
            r#"<merge xmlns:android="http://schemas.android.com/apk/res/android">
    <ImageView android:id="@+id/merge_icon" />
</merge>"#,
        )
        .unwrap();

        fs::write(
            res.join("layout/ignored_screen.xml"),
            r#"<FrameLayout xmlns:android="http://schemas.android.com/apk/res/android"
    xmlns:tools="http://schemas.android.com/tools"
    tools:viewBindingIgnore="true">
    <TextView android:id="@+id/unused" />
</FrameLayout>"#,
        )
        .unwrap();

        let rep = generate_view_bindings(&res, "com.example.vb", &out, true).unwrap();
        assert_eq!(rep.layouts_scanned, 5);
        assert_eq!(rep.ignored_layouts, 1);
        assert_eq!(rep.classes_generated, 3);

        let pkg_out = out.join("com/example/vb/databinding");
        assert!(!pkg_out.join("IgnoredScreenBinding.java").exists());

        let main_java = fs::read_to_string(pkg_out.join("ActivityMainBinding.java")).unwrap();
        assert!(main_java.contains("implements ViewBinding"));
        assert!(main_java.contains("public final android.widget.LinearLayout rootBox;"));
        assert!(main_java
            .contains("public final com.example.vb.databinding.PartHeaderBinding headerInc;"));
        assert!(main_java.contains("public final android.widget.TextView greetingText;"));
        assert!(main_java.contains("public final android.widget.Button submitBtn; /* @Nullable */"));
        assert!(main_java.contains(
            "public final androidx.recyclerview.widget.RecyclerView landList; /* @Nullable */"
        ));
        assert!(main_java.contains("com.example.vb.databinding.PartHeaderBinding.bind("));

        let merge_java = fs::read_to_string(pkg_out.join("PartMergeBinding.java")).unwrap();
        assert!(merge_java.contains("inflate(LayoutInflater inflater, ViewGroup parent)"));
        assert!(!merge_java.contains("inflate(LayoutInflater inflater)"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_data_binding_layout_root_cleanly() {
        let base = std::env::temp_dir().join("rbuild_test_db_reject");
        let _ = fs::remove_dir_all(&base);
        let res = base.join("res");
        fs::create_dir_all(res.join("layout")).unwrap();
        fs::write(
            res.join("layout/db_screen.xml"),
            r#"<layout><LinearLayout /></layout>"#,
        )
        .unwrap();

        let detected = detect_data_binding_layouts(&res);
        assert_eq!(detected.len(), 1);
        let err =
            generate_view_bindings(&res, "com.example.db", &base.join("out"), false).unwrap_err();
        assert!(err.contains("Data Binding"));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn generated_bindings_compile_with_real_kotlinc_and_javac() {
        let tc = match discover_toolchain(&CliOverrides::default()) {
            Ok(tc) => tc,
            Err(e) => {
                if std::env::var_os("RBUILD_REQUIRE_IC_TESTS").is_some() {
                    panic!("RBUILD_REQUIRE_IC_TESTS set but toolchain missing: {e}");
                }
                return;
            }
        };

        let base = std::env::temp_dir().join("rbuild_test_vb_compile");
        let _ = fs::remove_dir_all(&base);
        let res = base.join("res");
        let vb_gen = base.join("vb-gen");
        let r_gen = base.join("r-gen/com/example/vb");
        let kt_src = base.join("kt/com/example/vb");
        let classes = base.join("classes");
        fs::create_dir_all(res.join("layout")).unwrap();
        fs::create_dir_all(&r_gen).unwrap();
        fs::create_dir_all(&kt_src).unwrap();
        fs::create_dir_all(&classes).unwrap();

        fs::write(
            res.join("layout/activity_main.xml"),
            r#"<?xml version="1.0" encoding="utf-8"?>
<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android">
    <TextView android:id="@+id/title_label" />
    <Button android:id="@+id/action_btn" />
</LinearLayout>"#,
        )
        .unwrap();

        fs::write(
            r_gen.join("R.java"),
            r#"package com.example.vb;
public final class R {
    public static final class layout { public static final int activity_main = 0x7f010001; }
    public static final class id {
        public static final int title_label = 0x7f020001;
        public static final int action_btn = 0x7f020002;
    }
}
"#,
        )
        .unwrap();

        generate_view_bindings(&res, "com.example.vb", &vb_gen, false).unwrap();

        let jc_r = Command::new(&tc.javac)
            .arg("-cp")
            .arg(&tc.android_jar)
            .arg("-d")
            .arg(&classes)
            .arg(r_gen.join("R.java"))
            .status()
            .unwrap();
        assert!(jc_r.success(), "javac R.java failed");

        fs::write(
            kt_src.join("MainActivity.kt"),
            r#"package com.example.vb
import android.app.Activity
import android.os.Bundle
import com.example.vb.databinding.ActivityMainBinding

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val b = ActivityMainBinding.inflate(layoutInflater)
        b.titleLabel.text = "Hello ViewBinding"
        b.actionBtn.isEnabled = true
        setContentView(b.getRoot())
    }
}
"#,
        )
        .unwrap();

        let kt_status = Command::new(&tc.kotlinc)
            .arg("-jvm-target")
            .arg("11")
            .arg("-classpath")
            .arg(format!(
                "{}:{}",
                tc.android_jar.display(),
                classes.display()
            ))
            .arg(format!("-Xjava-source-roots={}", vb_gen.display()))
            .arg(kt_src.join("MainActivity.kt"))
            .arg("-d")
            .arg(&classes)
            .status()
            .unwrap();
        assert!(
            kt_status.success(),
            "kotlinc failed against generated ViewBinding"
        );

        let binding_java = vb_gen.join("com/example/vb/databinding/ActivityMainBinding.java");
        let jc_vb = Command::new(&tc.javac)
            .arg("-cp")
            .arg(format!(
                "{}:{}",
                tc.android_jar.display(),
                classes.display()
            ))
            .arg("-d")
            .arg(&classes)
            .arg(&binding_java)
            .status()
            .unwrap();
        assert!(jc_vb.success(), "javac ActivityMainBinding.java failed");

        let _ = fs::remove_dir_all(&base);
    }
}
