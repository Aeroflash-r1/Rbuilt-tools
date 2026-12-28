use std::collections::HashSet;
use std::fs;
use std::path::Path;

/// Merges AAR library `AndroidManifest.xml` files into the app manifest:
/// - Substitutes `${applicationId}` with the app package name
/// - Deduplicates `<uses-permission>`, `<uses-feature>`, `<queries>` at `<manifest>` level
/// - Deduplicates `<activity>`, `<service>`, `<receiver>`, `<provider>`, `<meta-data>`, `<property>`
///   inside `<application>`, expanding leading-dot relative names using the AAR package
#[allow(dead_code)]
pub fn merge_manifests(
    app_manifest_path: &Path,
    app_package: &str,
    aar_manifests: &[(String, &Path)],
    out_path: &Path,
) -> Result<(), String> {
    merge_manifests_with_variant(
        app_manifest_path,
        app_package,
        app_package,
        &[],
        aar_manifests,
        out_path,
    )
}

/// Variant-aware manifest merger supporting `application_id` suffixes and custom `${key}` placeholders.
pub fn merge_manifests_with_variant(
    app_manifest_path: &Path,
    app_package: &str,
    application_id: &str,
    placeholders: &[(String, String)],
    aar_manifests: &[(String, &Path)],
    out_path: &Path,
) -> Result<(), String> {
    let app_xml = fs::read_to_string(app_manifest_path)
        .map_err(|e| format!("failed to read {}: {e}", app_manifest_path.display()))?;

    let mut manifest_extras: Vec<String> = Vec::new();
    let mut app_extras: Vec<String> = Vec::new();
    let mut provider_idx_by_name: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let mut seen_manifest: HashSet<(String, String)> = HashSet::new();
    let mut seen_app: HashSet<(String, String)> = HashSet::new();
    let mut seen_queries: HashSet<String> = HashSet::new();

    record_existing_keys(&app_xml, &mut seen_manifest, &mut seen_app);
    for elem in extract_top_level_elements(&app_xml, "manifest") {
        if elem.tag == "queries" {
            seen_queries.insert(normalize_xml_ws(&elem.raw));
        }
    }

    // Providers already declared in the app manifest: their <meta-data>
    // children from AARs must merge into them (exact-name dedup), not be
    // dropped just because the provider is not (yet) in app_extras.
    struct AppProviderInfo {
        resolved_name: String,
        child_names: HashSet<String>,
        span_start: usize,
        span_end: usize,
    }
    let app_pkg = extract_package_attr(&app_xml).unwrap_or_else(|| app_package.to_string());
    let mut app_providers: Vec<AppProviderInfo> = Vec::new();
    let mut app_provider_by_name: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    if let Some(app_inner) = extract_inner_xml(&app_xml, "application") {
        let inner_offset = app_inner.as_ptr() as usize - app_xml.as_ptr() as usize;
        for elem in extract_direct_elements(app_inner) {
            if elem.tag != "provider" {
                continue;
            }
            let raw_name = extract_attr(&elem.raw, "android:name").unwrap_or_default();
            let resolved_name = resolve_class_name(&app_pkg, &raw_name);
            if resolved_name.is_empty() {
                continue;
            }
            app_provider_by_name.insert(resolved_name.clone(), app_providers.len());
            app_providers.push(AppProviderInfo {
                resolved_name,
                child_names: provider_child_names(&elem.raw),
                span_start: inner_offset + elem.start,
                span_end: inner_offset + elem.end,
            });
        }
    }
    let mut pending_app_provider_children: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();

    for (aar_pkg, path) in aar_manifests {
        if !path.is_file() {
            continue;
        }
        let xml = fs::read_to_string(path)
            .map_err(|e| format!("failed to read AAR manifest {}: {e}", path.display()))?;
        let pkg = extract_package_attr(&xml).unwrap_or_else(|| aar_pkg.clone());

        for elem in extract_top_level_elements(&xml, "manifest") {
            let tag = &elem.tag;
            let applied = apply_placeholders(&elem.raw, application_id, placeholders);
            if element_is_tools_remove(&applied) {
                continue;
            }
            let cleaned = strip_tools_attrs(&remove_tools_remove_elements(&applied));
            if matches!(
                tag.as_str(),
                "uses-permission" | "uses-permission-sdk-23" | "uses-feature" | "permission"
            ) {
                let name = extract_attr(&cleaned, "android:name").unwrap_or_default();
                let key = (tag.clone(), name);
                if seen_manifest.insert(key) {
                    manifest_extras.push(cleaned);
                }
            } else if tag == "queries" && seen_queries.insert(normalize_xml_ws(&cleaned)) {
                manifest_extras.push(cleaned);
            }
        }

        if let Some(app_inner) = extract_inner_xml(&xml, "application") {
            for elem in extract_direct_elements(app_inner) {
                if !matches!(
                    elem.tag.as_str(),
                    "activity"
                        | "activity-alias"
                        | "service"
                        | "receiver"
                        | "provider"
                        | "meta-data"
                        | "property"
                ) {
                    continue;
                }
                let raw_name = extract_attr(&elem.raw, "android:name").unwrap_or_default();
                let resolved_name = resolve_class_name(&pkg, &raw_name);
                let mut fixed = if raw_name != resolved_name && !raw_name.is_empty() {
                    elem.raw
                        .replace(
                            &format!("android:name=\"{raw_name}\""),
                            &format!("android:name=\"{resolved_name}\""),
                        )
                        .replace(
                            &format!("android:name='{raw_name}'"),
                            &format!("android:name='{resolved_name}'"),
                        )
                } else {
                    elem.raw
                };
                let applied = apply_placeholders(&fixed, application_id, placeholders);
                if element_is_tools_remove(&applied) {
                    continue;
                }
                fixed = strip_tools_attrs(&remove_tools_remove_elements(&applied));

                // Merge nested <meta-data> inside shared <provider> (e.g. androidx.startup.InitializationProvider),
                // whether the first declaration came from another AAR or from the app manifest itself.
                if elem.tag == "provider" && !resolved_name.is_empty() {
                    let mut new_children: Vec<String> = Vec::new();
                    if let Some(inner) = extract_inner_xml(&fixed, "provider") {
                        for child in extract_direct_elements(inner) {
                            if child.tag != "meta-data" || element_is_tools_remove(&child.raw) {
                                continue;
                            }
                            let child_name =
                                extract_attr(&child.raw, "android:name").unwrap_or_default();
                            if child_name.is_empty() {
                                continue;
                            }
                            let already = match provider_idx_by_name.get(&resolved_name) {
                                Some(&existing_i) => provider_child_names(&app_extras[existing_i])
                                    .contains(&child_name),
                                None => match app_provider_by_name.get(&resolved_name) {
                                    Some(&info_i) => {
                                        app_providers[info_i].child_names.contains(&child_name)
                                    }
                                    None => false,
                                },
                            };
                            let dup_pending = new_children.iter().any(|raw| {
                                extract_attr(raw, "android:name").as_deref()
                                    == Some(child_name.as_str())
                            });
                            if !already && !dup_pending {
                                new_children.push(child.raw.trim().to_string());
                            }
                        }
                    }
                    if let Some(&existing_i) = provider_idx_by_name.get(&resolved_name) {
                        if !new_children.is_empty() {
                            append_children_to_provider(&mut app_extras[existing_i], &new_children);
                        }
                        continue;
                    }
                    if let Some(&info_i) = app_provider_by_name.get(&resolved_name) {
                        for child_raw in &new_children {
                            if let Some(n) = extract_attr(child_raw, "android:name") {
                                app_providers[info_i].child_names.insert(n);
                            }
                        }
                        if !new_children.is_empty() {
                            pending_app_provider_children
                                .entry(resolved_name.clone())
                                .or_default()
                                .extend(new_children);
                        }
                        continue;
                    }
                }

                let key = (elem.tag.clone(), resolved_name.clone());
                if key.1.is_empty() || seen_app.insert(key) {
                    if elem.tag == "provider" && !resolved_name.is_empty() {
                        provider_idx_by_name.insert(resolved_name, app_extras.len());
                    }
                    app_extras.push(fixed);
                }
            }
        }
    }

    // Splice collected <meta-data> children into providers declared in the
    // app manifest itself (spans are into the original app_xml, so apply
    // replacements from the end of the document backwards).
    let mut app_xml_owned = app_xml.clone();
    if !pending_app_provider_children.is_empty() {
        let mut replacements: Vec<(usize, usize, String)> = Vec::new();
        for info in &app_providers {
            if let Some(children) = pending_app_provider_children.get(&info.resolved_name) {
                if children.is_empty() {
                    continue;
                }
                let mut new_raw = app_xml[info.span_start..info.span_end].to_string();
                append_children_to_provider(&mut new_raw, children);
                replacements.push((info.span_start, info.span_end, new_raw));
            }
        }
        replacements.sort_by_key(|r| std::cmp::Reverse(r.0));
        for (start, end, new_raw) in replacements {
            app_xml_owned.replace_range(start..end, &new_raw);
        }
    }

    let mut merged = apply_placeholders(&app_xml_owned, application_id, placeholders);
    // AGP 8+/9+ apps declare `namespace` in Gradle and omit `package` on <manifest>;
    // aapt2 link requires `package="..."` on the merged manifest.
    if extract_package_attr(&merged).is_none() && !app_package.is_empty() {
        if let Some(pos) = find_open_tag_outside_comments(&merged, "<manifest") {
            let insert_at = pos + "<manifest".len();
            merged.insert_str(
                insert_at,
                &format!(" package=\"{}\"", xml_escape(app_package)),
            );
        }
    }
    // When --rename-manifest-package will change `package`, expand leading-dot component names first.
    if application_id != app_package && !app_package.is_empty() {
        merged = expand_relative_android_names(&merged, app_package);
    }

    if !manifest_extras.is_empty() {
        let block = format!(
            "\n    <!-- Merged from AAR dependencies -->\n{}\n",
            indent_block(&manifest_extras, "    ")
        );
        if let Some(pos) = find_open_tag_outside_comments(&merged, "<application") {
            merged.insert_str(pos, &block);
        } else if let Some(pos) = rfind_close_tag_outside_comments(&merged, "manifest") {
            merged.insert_str(pos, &block);
        }
    }

    if !app_extras.is_empty() {
        let block = format!(
            "\n        <!-- Merged from AAR dependencies -->\n{}\n    ",
            indent_block(&app_extras, "        ")
        );
        if let Some(pos) = rfind_close_tag_outside_comments(&merged, "application") {
            merged.insert_str(pos, &block);
        } else if let Some(pos) = find_open_tag_outside_comments(&merged, "<application") {
            // Self-closing <application ... />: convert to open/close so the
            // merged components are not silently dropped.
            if let Some(tag_end) = tag_end_at(&merged, pos) {
                let open = &merged[pos..tag_end];
                if open.trim_end().ends_with("/>") {
                    let slash_pos = pos + open.trim_end().len() - 2;
                    let mut rebuilt = String::with_capacity(merged.len() + block.len() + 16);
                    rebuilt.push_str(&merged[..slash_pos]);
                    rebuilt.push('>');
                    rebuilt.push_str(&block);
                    rebuilt.push_str("</application>");
                    rebuilt.push_str(&merged[tag_end..]);
                    merged = rebuilt;
                }
            }
        }
    }

    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }
    fs::write(out_path, merged).map_err(|e| {
        format!(
            "failed to write merged manifest {}: {e}",
            out_path.display()
        )
    })?;
    Ok(())
}

/// Escapes a value substituted into XML markup (attribute or text content)
/// so placeholder values cannot inject elements or break out of attributes.
fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

fn normalize_xml_ws(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn apply_placeholders(
    xml: &str,
    application_id: &str,
    placeholders: &[(String, String)],
) -> String {
    let mut out = xml.replace("${applicationId}", &xml_escape(application_id));
    for (k, v) in placeholders {
        let token = format!("${{{k}}}");
        out = out.replace(&token, &xml_escape(v));
    }
    out
}

/// Returns the byte index of the `>` ending the tag that starts at `start`
/// (which must point at `<`), honoring quoted attribute values.
fn tag_end_at(xml: &str, start: usize) -> Option<usize> {
    let rel = find_tag_close(&xml[start + 1..])?;
    Some(start + 1 + rel + 1)
}

/// Opening-tag slice of a raw element (`<name ...>` or `<name ... />`).
fn opening_tag_slice(raw: &str) -> &str {
    match tag_end_at(raw, 0) {
        Some(end) => &raw[..end],
        None => raw,
    }
}

/// True when the element's opening tag carries `tools:node="remove"`.
fn element_is_tools_remove(raw: &str) -> bool {
    extract_attr(opening_tag_slice(raw), "tools:node").as_deref() == Some("remove")
}

/// Removes nested child elements marked `tools:node="remove"` from an
/// element's raw XML. The root element itself is handled by callers via
/// `element_is_tools_remove` (they skip it entirely). Returns the input
/// unchanged when nothing is removed.
fn remove_tools_remove_elements(raw: &str) -> String {
    let Some(tag_name) = raw
        .strip_prefix('<')
        .and_then(|s| {
            s.split(|c: char| c.is_whitespace() || c == '>' || c == '/')
                .next()
        })
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
    else {
        return raw.to_string();
    };
    let Some(inner) = extract_inner_xml(raw, &tag_name) else {
        return raw.to_string();
    };
    let children = extract_direct_elements(inner);
    let mut kept: Vec<String> = Vec::with_capacity(children.len());
    let mut changed = false;
    for child in &children {
        if element_is_tools_remove(&child.raw) {
            changed = true;
            continue;
        }
        let processed = remove_tools_remove_elements(&child.raw);
        if processed != child.raw {
            changed = true;
        }
        kept.push(processed);
    }
    if !changed {
        return raw.to_string();
    }
    let open_end = tag_end_at(raw, 0).unwrap_or(raw.len());
    let close_pat = format!("</{tag_name}>");
    let close_start = raw.rfind(&close_pat).unwrap_or(raw.len());
    let mut out = String::with_capacity(raw.len());
    out.push_str(&raw[..open_end]);
    for child in &kept {
        out.push_str(child);
    }
    out.push_str(&raw[close_start.min(raw.len())..]);
    out
}

/// Exact `android:name` values of the direct children of a `<provider>`
/// element (used for duplicate-safe meta-data merging, unlike substring
/// `contains` checks which false-positive on prefixes).
fn provider_child_names(provider_raw: &str) -> HashSet<String> {
    let mut names = HashSet::new();
    if let Some(inner) = extract_inner_xml(provider_raw, "provider") {
        for child in extract_direct_elements(inner) {
            if let Some(name) = extract_attr(&child.raw, "android:name") {
                names.insert(name);
            }
        }
    }
    names
}

/// Appends child elements to a `<provider>` raw string, converting a
/// self-closing `<provider ... />` into an open/close pair when needed.
fn append_children_to_provider(provider_raw: &mut String, children: &[String]) {
    if children.is_empty() {
        return;
    }
    let trimmed_end = provider_raw.trim_end().len();
    if provider_raw[..trimmed_end].ends_with("/>") {
        provider_raw.truncate(trimmed_end - 2);
        provider_raw.push_str(">\n");
        for child in children {
            provider_raw.push_str(&format!("        {}\n", child.trim()));
        }
        provider_raw.push_str("    </provider>");
        return;
    }
    if let Some(close_pos) = rfind_close_tag_outside_comments(provider_raw, "provider") {
        let insertion: String = children
            .iter()
            .map(|c| format!("        {}\n", c.trim()))
            .collect();
        provider_raw.insert_str(close_pos, &insertion);
    }
}

/// Expands leading-dot `android:name` values only on component tags
/// (activity/activity-alias/service/receiver/provider), whose names are
/// class names relative to the package. Other tags' `android:name` values
/// (e.g. `<action>`, `<meta-data>` keys) are not class names and stay put.
fn expand_relative_android_names(xml: &str, pkg: &str) -> String {
    const COMPONENT_TAGS: &[&str] = &[
        "activity",
        "activity-alias",
        "service",
        "receiver",
        "provider",
    ];
    let escaped_pkg = xml_escape(pkg);
    let mut out = String::with_capacity(xml.len() + 64);
    let mut i = 0usize;
    while i < xml.len() {
        let Some(rel) = xml[i..].find('<') else {
            out.push_str(&xml[i..]);
            break;
        };
        let lt = i + rel;
        out.push_str(&xml[i..lt]);
        if xml[lt..].starts_with("<!--") {
            match xml[lt + 4..].find("-->") {
                Some(end) => {
                    let stop = lt + 4 + end + 3;
                    out.push_str(&xml[lt..stop]);
                    i = stop;
                }
                None => {
                    out.push_str(&xml[lt..]);
                    break;
                }
            }
            continue;
        }
        let Some(tag_end) = tag_end_at(xml, lt) else {
            out.push_str(&xml[lt..]);
            break;
        };
        let tag_slice = &xml[lt..tag_end];
        let tag_name = tag_slice[1..]
            .split(|c: char| c.is_whitespace() || c == '>' || c == '/')
            .next()
            .unwrap_or("");
        if COMPONENT_TAGS.contains(&tag_name) {
            // Insert the package right after the opening quote of a
            // leading-dot android:name value within this opening tag.
            let mut rewritten: Option<String> = None;
            for quote in ['"', '\''] {
                let pat = format!("android:name={quote}.");
                if let Some(pos) = tag_slice.find(&pat) {
                    let value_start = pos + pat.len() - 1; // index of '.'
                    let mut s = String::with_capacity(tag_slice.len() + escaped_pkg.len());
                    s.push_str(&tag_slice[..value_start]);
                    s.push_str(&escaped_pkg);
                    s.push_str(&tag_slice[value_start..]);
                    rewritten = Some(s);
                    break;
                }
            }
            out.push_str(rewritten.as_deref().unwrap_or(tag_slice));
        } else {
            out.push_str(tag_slice);
        }
        i = tag_end;
    }
    out
}

/// Removes `tools:*="..."` merge directives so `aapt2 link` does not fail on unbound `tools:` prefixes.
fn strip_tools_attrs(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut i = 0;
    let bytes = xml.as_bytes();
    while i < bytes.len() {
        if xml[i..].starts_with("tools:") {
            let prev_ws = i == 0 || bytes[i - 1].is_ascii_whitespace();
            if prev_ws {
                if let Some(eq_rel) = xml[i..].find('=') {
                    let after_eq = i + eq_rel + 1;
                    let mut q_pos = after_eq;
                    while q_pos < bytes.len() && bytes[q_pos].is_ascii_whitespace() {
                        q_pos += 1;
                    }
                    if let Some(&q) = bytes.get(q_pos) {
                        if q == b'"' || q == b'\'' {
                            if let Some(end_rel) = xml[q_pos + 1..].find(q as char) {
                                i = q_pos + 1 + end_rel + 1;
                                continue;
                            }
                        }
                    }
                }
            }
        }
        let ch = xml[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Finds `<tag` (followed by whitespace, `>`, or `/`) outside of XML
/// comments and returns its byte index.
fn find_open_tag_outside_comments(xml: &str, needle: &str) -> Option<usize> {
    let mut i = 0usize;
    while i < xml.len() {
        let rel = xml[i..].find('<')?;
        let lt = i + rel;
        if xml[lt..].starts_with("<!--") {
            let end = xml[lt + 4..].find("-->")?;
            i = lt + 4 + end + 3;
            continue;
        }
        if xml[lt..].starts_with(needle) {
            let after = xml.as_bytes().get(lt + needle.len()).copied();
            if matches!(after, Some(b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/')) {
                return Some(lt);
            }
        }
        i = lt + 1;
    }
    None
}

/// Finds the last `</tag>` outside of XML comments and returns its start.
fn rfind_close_tag_outside_comments(xml: &str, tag: &str) -> Option<usize> {
    let close_pat = format!("</{tag}>");
    let mut found = None;
    let mut i = 0usize;
    while i < xml.len() {
        let Some(rel) = xml[i..].find('<') else {
            break;
        };
        let lt = i + rel;
        if xml[lt..].starts_with("<!--") {
            match xml[lt + 4..].find("-->") {
                Some(end) => {
                    i = lt + 4 + end + 3;
                    continue;
                }
                None => break,
            }
        }
        if xml[lt..].starts_with(&close_pat) {
            found = Some(lt);
            i = lt + close_pat.len();
            continue;
        }
        i = lt + 1;
    }
    found
}

pub fn extract_package_attr(xml: &str) -> Option<String> {
    let start = find_open_tag_outside_comments(xml, "<manifest")?;
    let end = tag_end_at(xml, start)?;
    extract_attr(&xml[start..end], "package")
}

fn resolve_class_name(pkg: &str, name: &str) -> String {
    if name.starts_with('.') && !pkg.is_empty() {
        format!("{pkg}{name}")
    } else {
        name.to_string()
    }
}

fn indent_block(items: &[String], indent: &str) -> String {
    items
        .iter()
        .map(|s| {
            s.lines()
                .map(|l| format!("{indent}{}", l.trim_end()))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn record_existing_keys(
    xml: &str,
    seen_manifest: &mut HashSet<(String, String)>,
    seen_app: &mut HashSet<(String, String)>,
) {
    for elem in extract_top_level_elements(xml, "manifest") {
        if let Some(name) = extract_attr(&elem.raw, "android:name") {
            seen_manifest.insert((elem.tag, name));
        }
    }
    if let Some(app_inner) = extract_inner_xml(xml, "application") {
        for elem in extract_direct_elements(app_inner) {
            if let Some(name) = extract_attr(&elem.raw, "android:name") {
                seen_app.insert((elem.tag, name));
            }
        }
    }
}

struct XmlElement {
    tag: String,
    raw: String,
    /// Byte span of `raw` within the string passed to `extract_direct_elements`.
    start: usize,
    end: usize,
}

fn extract_top_level_elements(xml: &str, parent_tag: &str) -> Vec<XmlElement> {
    extract_inner_xml(xml, parent_tag)
        .map(extract_direct_elements)
        .unwrap_or_default()
}

fn extract_inner_xml<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open_pat = format!("<{tag}");
    let start = find_open_tag_outside_comments(xml, &open_pat)?;
    // Quote-aware tag end: a `>` inside an attribute value must not
    // terminate the opening tag early.
    let open_end = tag_end_at(xml, start)?;
    let open_tag = &xml[start..open_end];
    if open_tag.trim_end().ends_with("/>") {
        return None;
    }
    let content_start = open_end;
    let close_start = rfind_close_tag_outside_comments(&xml[content_start..], tag)
        .map(|rel| content_start + rel)?;
    Some(&xml[content_start..close_start])
}

fn extract_direct_elements(xml: &str) -> Vec<XmlElement> {
    let mut out = Vec::new();
    let bytes = xml.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let Some(rel) = xml[i..].find('<') else {
            break;
        };
        let start = i + rel;
        if xml[start..].starts_with("<!--") {
            if let Some(end) = xml[start + 4..].find("-->") {
                i = start + 4 + end + 3;
                continue;
            }
            break;
        }
        if xml[start..].starts_with("<?") || xml[start..].starts_with("</") {
            if let Some(end) = xml[start..].find('>') {
                i = start + end + 1;
                continue;
            }
            break;
        }
        let Some(end_rel) = find_tag_close(&xml[start + 1..]) else {
            break;
        };
        let tag_end = start + 1 + end_rel + 1;
        let open_slice = &xml[start..tag_end];
        let name = open_slice[1..]
            .split(|c: char| c.is_whitespace() || c == '>' || c == '/')
            .next()
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            i = tag_end;
            continue;
        }
        if open_slice.trim_end().ends_with("/>") {
            out.push(XmlElement {
                tag: name,
                raw: open_slice.to_string(),
                start,
                end: tag_end,
            });
            i = tag_end;
            continue;
        }
        // Find matching closing tag honoring nesting.
        let mut depth = 1usize;
        let mut cur = tag_end;
        let open_prefix = format!("<{name}");
        let close_tag = format!("</{name}>");
        let mut elem_end = tag_end;
        while cur < bytes.len() && depth > 0 {
            let next_lt = match xml[cur..].find('<') {
                Some(r) => cur + r,
                None => break,
            };
            if xml[next_lt..].starts_with("<!--") {
                if let Some(e) = xml[next_lt + 4..].find("-->") {
                    cur = next_lt + 4 + e + 3;
                    continue;
                }
                break;
            }
            if xml[next_lt..].starts_with(&close_tag) {
                depth -= 1;
                cur = next_lt + close_tag.len();
                if depth == 0 {
                    elem_end = cur;
                }
                continue;
            }
            if xml[next_lt..].starts_with(&open_prefix) {
                let next_ch = xml.as_bytes().get(next_lt + open_prefix.len()).copied();
                if matches!(next_ch, Some(b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/')) {
                    if let Some(er) = find_tag_close(&xml[next_lt + 1..]) {
                        let te = next_lt + 1 + er + 1;
                        if !xml[next_lt..te].trim_end().ends_with("/>") {
                            depth += 1;
                        }
                        cur = te;
                        continue;
                    }
                }
            }
            cur = next_lt + 1;
        }
        out.push(XmlElement {
            tag: name,
            raw: xml[start..elem_end].to_string(),
            start,
            end: elem_end,
        });
        i = elem_end;
    }
    out
}

fn find_tag_close(s: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    for (idx, ch) in s.char_indices() {
        match quote {
            Some(q) if ch == q => quote = None,
            Some(_) => {}
            None if ch == '"' || ch == '\'' => quote = Some(ch),
            None if ch == '>' => return Some(idx),
            _ => {}
        }
    }
    None
}

/// Extracts an attribute value, requiring a whitespace delimiter before the
/// name (so `my_android:name=` never matches `android:name`), optional
/// spacing around `=`, and single or double quotes.
fn extract_attr(tag: &str, attr: &str) -> Option<String> {
    let bytes = tag.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel) = tag[search_from..].find(attr) {
        let idx = search_from + rel;
        search_from = idx + attr.len();
        if idx == 0 || !bytes[idx - 1].is_ascii_whitespace() {
            continue;
        }
        let rest = tag[idx + attr.len()..].trim_start();
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start();
        let mut chars = rest.chars();
        let Some(quote) = chars.next().filter(|c| *c == '"' || *c == '\'') else {
            continue;
        };
        let skipped = tag[idx + attr.len()..].len() - rest.len();
        let value_start = idx + attr.len() + skipped + 1;
        let end_rel = tag[value_start..].find(quote)?;
        return Some(tag[value_start..value_start + end_rel].to_string());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merges_aar_provider_and_replaces_application_id() {
        let dir = std::env::temp_dir().join("rbuild_test_merge");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let app_mf = dir.join("app.xml");
        let aar_mf = dir.join("aar.xml");
        let out_mf = dir.join("merged.xml");
        fs::write(
            &app_mf,
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.test.app">
    <application android:label="App">
        <activity android:name=".MainActivity" android:exported="true" />
    </application>
</manifest>"#,
        )
        .unwrap();
        fs::write(
            &aar_mf,
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="androidx.startup">
    <uses-permission android:name="android.permission.INTERNET" />
    <application>
        <provider
            android:name=".InitializationProvider"
            android:authorities="${applicationId}.androidx-startup"
            android:exported="false" />
    </application>
</manifest>"#,
        )
        .unwrap();

        merge_manifests(
            &app_mf,
            "dev.test.app",
            &[("androidx.startup".to_string(), aar_mf.as_path())],
            &out_mf,
        )
        .expect("merge");
        let merged = fs::read_to_string(&out_mf).unwrap();
        assert!(merged.contains("android.permission.INTERNET"));
        assert!(merged.contains("androidx.startup.InitializationProvider"));
        assert!(merged.contains("dev.test.app.androidx-startup"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn applies_placeholders_and_expands_relative_names_for_suffix() {
        let dir = std::env::temp_dir().join("rbuild_test_merge_var");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let app_mf = dir.join("app.xml");
        let out_mf = dir.join("merged.xml");
        fs::write(
            &app_mf,
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.test.app">
    <application android:label="${appLabel}">
        <activity android:name=".MainActivity" android:exported="true" />
        <provider android:name=".P" android:authorities="${applicationId}.prov" />
    </application>
</manifest>"#,
        )
        .unwrap();

        merge_manifests_with_variant(
            &app_mf,
            "dev.test.app",
            "dev.test.app.pro",
            &[("appLabel".to_string(), "App Pro".to_string())],
            &[],
            &out_mf,
        )
        .expect("merge");
        let merged = fs::read_to_string(&out_mf).unwrap();
        assert!(merged.contains("android:label=\"App Pro\""));
        assert!(merged.contains("android:name=\"dev.test.app.MainActivity\""));
        assert!(merged.contains("dev.test.app.pro.prov"));
        let _ = fs::remove_dir_all(&dir);
    }

    fn write_manifest_case(tag: &str, app: &str, aars: &[(&str, &str)]) -> String {
        let dir = std::env::temp_dir().join(format!("rbuild_test_merge_{tag}"));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let app_mf = dir.join("app.xml");
        fs::write(&app_mf, app).unwrap();
        let mut paths: Vec<(String, std::path::PathBuf)> = Vec::new();
        for (idx, (pkg, xml)) in aars.iter().enumerate() {
            let p = dir.join(format!("aar{idx}.xml"));
            fs::write(&p, xml).unwrap();
            paths.push((pkg.to_string(), p));
        }
        let refs: Vec<(String, &Path)> = paths
            .iter()
            .map(|(p, path)| (p.clone(), path.as_path()))
            .collect();
        let out_mf = dir.join("merged.xml");
        merge_manifests(&app_mf, "dev.test.app", &refs, &out_mf).expect("merge");
        let merged = fs::read_to_string(&out_mf).unwrap();
        let _ = fs::remove_dir_all(&dir);
        merged
    }

    #[test]
    fn placeholder_values_are_xml_escaped() {
        let out = apply_placeholders(
            r#"<x android:label="${appLabel}"/>"#,
            "id&<>\"'",
            &[("appLabel".to_string(), "A&B <C> \"D\" 'E'".to_string())],
        );
        assert_eq!(
            out,
            r#"<x android:label="A&amp;B &lt;C&gt; &quot;D&quot; &apos;E&apos;"/>"#
        );
        let _ = xml_escape("a&b");
    }

    #[test]
    fn provider_meta_data_merge_is_exact_and_handles_self_closing() {
        let app = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.test.app">
    <application android:label="App" />
</manifest>"#;
        let aar1 = r#"<manifest package="androidx.startup"><application>
        <provider android:name="androidx.startup.InitializationProvider" android:authorities="x" />
    </application></manifest>"#;
        let aar2 = r#"<manifest package="androidx.startup"><application>
        <provider android:name="androidx.startup.InitializationProvider" android:authorities="x">
            <meta-data android:name="com.foo.Init" android:value="1" />
            <meta-data android:name="com.foo.InitHelper" android:value="2" />
        </provider>
    </application></manifest>"#;
        let aar3 = r#"<manifest package="androidx.startup"><application>
        <provider android:name="androidx.startup.InitializationProvider" android:authorities="x">
            <meta-data android:name="com.foo.Init" android:value="dup" />
        </provider>
    </application></manifest>"#;
        let merged = write_manifest_case(
            "provmerge",
            app,
            &[
                ("androidx.startup", aar1),
                ("androidx.startup", aar2),
                ("androidx.startup", aar3),
            ],
        );
        // Exactly one provider element, no longer self-closing, with both
        // distinct children and without the duplicate.
        assert_eq!(
            merged.matches("InitializationProvider").count(),
            1,
            "{merged}"
        );
        assert!(merged.contains("com.foo.Init\""), "{merged}");
        assert!(merged.contains("com.foo.InitHelper"), "{merged}");
        assert_eq!(merged.matches("com.foo.Init\"").count(), 1, "{merged}");
        assert!(!merged.contains("<provider\n            android:name=\"androidx.startup.InitializationProvider\" android:authorities=\"x\" />"), "{merged}");
    }

    #[test]
    fn provider_children_merge_into_app_manifest_provider() {
        let app = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.test.app">
    <application android:label="App">
        <provider android:name="androidx.startup.InitializationProvider" android:authorities="${applicationId}.init" />
    </application>
</manifest>"#;
        let aar = r#"<manifest package="androidx.startup"><application>
        <provider android:name="androidx.startup.InitializationProvider" android:authorities="x">
            <meta-data android:name="com.foo.Init" android:value="1" />
        </provider>
    </application></manifest>"#;
        let merged = write_manifest_case("provapp", app, &[("androidx.startup", aar)]);
        assert_eq!(
            merged.matches("InitializationProvider").count(),
            1,
            "{merged}"
        );
        assert!(merged.contains("com.foo.Init"), "{merged}");
        assert!(merged.contains("dev.test.app.init"), "{merged}");
    }

    #[test]
    fn tools_node_remove_drops_elements_and_queries_dedup() {
        let app = r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.test.app">
    <application android:label="App" />
</manifest>"#;
        let aar1 = r#"<manifest package="com.aar"><queries><package android:name="com.target" /></queries><application>
        <activity android:name="com.aar.KeepActivity" xmlns:tools="http://schemas.android.com/tools">
            <meta-data android:name="keep.me" android:value="1" />
            <meta-data android:name="drop.me" android:value="2" tools:node="remove" />
        </activity>
        <activity android:name="com.aar.DropActivity" xmlns:tools="http://schemas.android.com/tools" tools:node="remove" />
    </application></manifest>"#;
        let aar2 = r#"<manifest package="com.aar"><queries><package android:name="com.target" /></queries><application>
    </application></manifest>"#;
        let merged =
            write_manifest_case("toolsremove", app, &[("com.aar", aar1), ("com.aar", aar2)]);
        assert!(merged.contains("KeepActivity"), "{merged}");
        assert!(merged.contains("keep.me"), "{merged}");
        assert!(!merged.contains("DropActivity"), "{merged}");
        assert!(!merged.contains("drop.me"), "{merged}");
        assert_eq!(merged.matches("<queries>").count(), 1, "{merged}");
    }

    #[test]
    fn comment_blind_matching_and_relative_expansion_scope() {
        // extract_attr must not match the `android:name` suffix of
        // `my_android:name`, and package extraction must skip `>` inside
        // quoted attribute values.
        assert_eq!(
            extract_attr(
                r#"<x my_android:name="bad" android:name="good"/>"#,
                "android:name"
            )
            .as_deref(),
            Some("good")
        );
        assert_eq!(
            extract_package_attr(r#"<manifest android:label="a>b" package="dev.x"/>"#).as_deref(),
            Some("dev.x")
        );
        // A commented-out <application> must not be chosen as the insert point.
        let merged = write_manifest_case(
            "commentapp",
            r#"<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.test.app">
    <!-- <application android:label="fake"> -->
    <application android:label="App" />
</manifest>"#,
            &[(
                "com.aar",
                r#"<manifest package="com.aar"><uses-permission android:name="android.permission.INTERNET"/></manifest>"#,
            )],
        );
        assert!(merged.contains("android.permission.INTERNET"), "{merged}");
        let fake_pos = merged.find("<!-- <application").unwrap();
        let perm_pos = merged.find("android.permission.INTERNET").unwrap();
        assert!(perm_pos > fake_pos, "{merged}");
        // Relative expansion applies only to component tags.
        let expanded = expand_relative_android_names(
            r#"<manifest><application><activity android:name=".Main"><intent-filter><action android:name=".Act"/></intent-filter><meta-data android:name=".key"/></activity><provider android:name=".P"/></application></manifest>"#,
            "dev.test.app",
        );
        assert!(
            expanded.contains("android:name=\"dev.test.app.Main\""),
            "{expanded}"
        );
        assert!(expanded.contains("android:name=\".Act\""), "{expanded}");
        assert!(expanded.contains("android:name=\".key\""), "{expanded}");
        assert!(
            expanded.contains("android:name=\"dev.test.app.P\""),
            "{expanded}"
        );
    }
}
