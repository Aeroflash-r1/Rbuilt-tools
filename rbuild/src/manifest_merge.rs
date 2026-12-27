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

    record_existing_keys(&app_xml, &mut seen_manifest, &mut seen_app);

    for (aar_pkg, path) in aar_manifests {
        if !path.is_file() {
            continue;
        }
        let xml = fs::read_to_string(path)
            .map_err(|e| format!("failed to read AAR manifest {}: {e}", path.display()))?;
        let pkg = extract_package_attr(&xml).unwrap_or_else(|| aar_pkg.clone());

        for elem in extract_top_level_elements(&xml, "manifest") {
            let tag = &elem.tag;
            let cleaned =
                strip_tools_attrs(&apply_placeholders(&elem.raw, application_id, placeholders));
            if matches!(
                tag.as_str(),
                "uses-permission" | "uses-permission-sdk-23" | "uses-feature" | "permission"
            ) {
                let name = extract_attr(&cleaned, "android:name").unwrap_or_default();
                let key = (tag.clone(), name);
                if seen_manifest.insert(key) {
                    manifest_extras.push(cleaned);
                }
            } else if tag == "queries" {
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
                    elem.raw.replace(
                        &format!("android:name=\"{raw_name}\""),
                        &format!("android:name=\"{resolved_name}\""),
                    )
                } else {
                    elem.raw
                };
                fixed =
                    strip_tools_attrs(&apply_placeholders(&fixed, application_id, placeholders));

                // Merge nested <meta-data> inside shared <provider> (e.g. androidx.startup.InitializationProvider).
                if elem.tag == "provider" && !resolved_name.is_empty() {
                    if let Some(&existing_i) = provider_idx_by_name.get(&resolved_name) {
                        if let Some(inner) = extract_inner_xml(&fixed, "provider") {
                            for child in extract_direct_elements(inner) {
                                if child.tag == "meta-data" {
                                    let child_name = extract_attr(&child.raw, "android:name")
                                        .unwrap_or_default();
                                    let existing_provider = &mut app_extras[existing_i];
                                    if !child_name.is_empty()
                                        && !existing_provider.contains(&child_name)
                                    {
                                        if let Some(close_pos) =
                                            existing_provider.rfind("</provider>")
                                        {
                                            existing_provider.insert_str(
                                                close_pos,
                                                &format!("    {}\n        ", child.raw.trim()),
                                            );
                                        }
                                    }
                                }
                            }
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

    let mut merged = apply_placeholders(&app_xml, application_id, placeholders);
    // AGP 8+/9+ apps declare `namespace` in Gradle and omit `package` on <manifest>;
    // aapt2 link requires `package="..."` on the merged manifest.
    if extract_package_attr(&merged).is_none() && !app_package.is_empty() {
        if let Some(pos) = merged.find("<manifest") {
            let insert_at = pos + "<manifest".len();
            merged.insert_str(insert_at, &format!(" package=\"{app_package}\""));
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
        if let Some(pos) = merged.find("<application") {
            merged.insert_str(pos, &block);
        } else if let Some(pos) = merged.rfind("</manifest>") {
            merged.insert_str(pos, &block);
        }
    }

    if !app_extras.is_empty() {
        let block = format!(
            "\n        <!-- Merged from AAR dependencies -->\n{}\n    ",
            indent_block(&app_extras, "        ")
        );
        if let Some(pos) = merged.rfind("</application>") {
            merged.insert_str(pos, &block);
        }
    }

    if let Some(parent) = out_path.parent() {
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

fn apply_placeholders(
    xml: &str,
    application_id: &str,
    placeholders: &[(String, String)],
) -> String {
    let mut out = xml.replace("${applicationId}", application_id);
    for (k, v) in placeholders {
        let token = format!("${{{k}}}");
        out = out.replace(&token, v);
    }
    out
}

fn expand_relative_android_names(xml: &str, pkg: &str) -> String {
    let mut out = String::with_capacity(xml.len() + 64);
    let mut rest = xml;
    while let Some(pos) = rest.find("android:name=\"") {
        out.push_str(&rest[..pos + "android:name=\"".len()]);
        rest = &rest[pos + "android:name=\"".len()..];
        if rest.starts_with('.') {
            out.push_str(pkg);
        }
    }
    out.push_str(rest);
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

pub fn extract_package_attr(xml: &str) -> Option<String> {
    let start = xml.find("<manifest")?;
    let end = xml[start..].find('>')?;
    extract_attr(&xml[start..start + end + 1], "package")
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
}

fn extract_top_level_elements(xml: &str, parent_tag: &str) -> Vec<XmlElement> {
    extract_inner_xml(xml, parent_tag)
        .map(extract_direct_elements)
        .unwrap_or_default()
}

fn extract_inner_xml<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open_pat = format!("<{tag}");
    let mut search = 0;
    while let Some(rel) = xml[search..].find(&open_pat) {
        let start = search + rel;
        let after = xml.as_bytes().get(start + open_pat.len()).copied();
        if !matches!(after, Some(b' ' | b'\t' | b'\r' | b'\n' | b'>' | b'/')) {
            search = start + open_pat.len();
            continue;
        }
        let open_end_rel = xml[start..].find('>')?;
        let open_tag = &xml[start..start + open_end_rel + 1];
        if open_tag.ends_with("/>") {
            return None;
        }
        let content_start = start + open_end_rel + 1;
        let close_pat = format!("</{tag}>");
        let close_rel = xml[content_start..].rfind(&close_pat)?;
        return Some(&xml[content_start..content_start + close_rel]);
    }
    None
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

fn extract_attr(tag: &str, attr: &str) -> Option<String> {
    let pat = format!("{attr}=");
    let pos = tag.find(&pat)?;
    let after = &tag[pos + pat.len()..];
    let q = after.as_bytes().first().copied()?;
    if q != b'"' && q != b'\'' {
        return None;
    }
    let rest = &after[1..];
    let end = rest.find(q as char)?;
    Some(rest[..end].to_string())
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
}
