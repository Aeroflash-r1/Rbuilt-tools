use std::fs;
use std::path::Path;

use crate::config::AppTarget;

/// Validates an AndroidManifest.xml against target-specific Google Play rules
/// before running slower compiler stages (kotlinc / d8).
pub fn validate_manifest(
    manifest_path: &Path,
    expected_package: &str,
    target: AppTarget,
) -> Result<Vec<String>, String> {
    let xml = fs::read_to_string(manifest_path)
        .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
    validate_manifest_xml(&xml, manifest_path, expected_package, target)
}

pub fn validate_manifest_xml(
    xml: &str,
    label: &Path,
    expected_package: &str,
    target: AppTarget,
) -> Result<Vec<String>, String> {
    let mut warnings = Vec::new();
    let tags = extract_tags(xml);

    let has_manifest_tag = tags.iter().any(|t| t.name == "manifest");
    if !has_manifest_tag {
        return Err(format!(
            "{}: missing <manifest> root element",
            label.display()
        ));
    }

    if let Some(pkg) = tags
        .iter()
        .find(|t| t.name == "manifest")
        .and_then(|t| t.attr("package"))
    {
        if pkg != expected_package {
            warnings.push(format!(
                "manifest package '{pkg}' differs from rbuild.toml package '{expected_package}'"
            ));
        }
    }

    match target {
        AppTarget::Phone => {
            if let Some(watch_feat) = tags.iter().find(|t| {
                t.name == "uses-feature"
                    && t.attr("android:name") == Some("android.hardware.type.watch")
            }) {
                let req = watch_feat.attr("android:required").unwrap_or("true");
                if req == "true" {
                    return Err(format!(
                        "{}: phone target must not require android.hardware.type.watch",
                        label.display()
                    ));
                }
            }
        }
        AppTarget::Wear => {
            // Rule 1: Mandatory watch hardware feature, must NOT be required="false".
            let watch_feat = tags.iter().find(|t| {
                t.name == "uses-feature"
                    && t.attr("android:name") == Some("android.hardware.type.watch")
            });
            match watch_feat {
                None => {
                    return Err(format!(
                        "{}: Wear OS target requires <uses-feature android:name=\"android.hardware.type.watch\" />",
                        label.display()
                    ));
                }
                Some(tag) => {
                    if tag.attr("android:required") == Some("false") {
                        return Err(format!(
                            "{}: Wear OS <uses-feature android:name=\"android.hardware.type.watch\"> must NOT set android:required=\"false\"",
                            label.display()
                        ));
                    }
                }
            }

            // Rule 2: Mandatory standalone metadata declaration.
            let standalone = tags.iter().find(|t| {
                t.name == "meta-data"
                    && t.attr("android:name") == Some("com.google.android.wearable.standalone")
            });
            match standalone {
                None => {
                    return Err(format!(
                        "{}: Wear OS target requires <meta-data android:name=\"com.google.android.wearable.standalone\" android:value=\"true|false\" />",
                        label.display()
                    ));
                }
                Some(tag) => match tag.attr("android:value") {
                    Some("true") | Some("false") => {}
                    other => {
                        return Err(format!(
                            "{}: com.google.android.wearable.standalone android:value must be \"true\" or \"false\", got {:?}",
                            label.display(),
                            other
                        ));
                    }
                },
            }
        }
    }

    Ok(warnings)
}

#[derive(Debug)]
struct XmlTag {
    name: String,
    attrs: Vec<(String, String)>,
}

impl XmlTag {
    fn attr(&self, key: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }
}

fn extract_tags(xml: &str) -> Vec<XmlTag> {
    let mut tags = Vec::new();
    let bytes = xml.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }
        // Skip comments
        if xml[i..].starts_with("<!--") {
            if let Some(end) = xml[i + 4..].find("-->") {
                i += 4 + end + 3;
                continue;
            }
            break;
        }
        // Skip XML declaration and closing tags
        if xml[i..].starts_with("<?") || xml[i..].starts_with("</") {
            if let Some(end) = xml[i..].find('>') {
                i += end + 1;
                continue;
            }
            break;
        }
        let Some(end_rel) = find_tag_end(&xml[i + 1..]) else {
            break;
        };
        let inside = xml[i + 1..i + 1 + end_rel]
            .trim()
            .trim_end_matches('/')
            .trim();
        i += 1 + end_rel + 1;
        if let Some(tag) = parse_tag(inside) {
            tags.push(tag);
        }
    }
    tags
}

fn find_tag_end(s: &str) -> Option<usize> {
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

fn parse_tag(inside: &str) -> Option<XmlTag> {
    let mut chars = inside.char_indices().peekable();
    let mut name_end = inside.len();
    while let Some((idx, ch)) = chars.peek().copied() {
        if ch.is_whitespace() {
            name_end = idx;
            break;
        }
        chars.next();
    }
    let name = inside[..name_end].to_string();
    if name.is_empty() {
        return None;
    }

    let mut attrs = Vec::new();
    let rest = &inside[name_end..];
    let mut pos = 0;
    while pos < rest.len() {
        while pos < rest.len() && rest.as_bytes()[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let key_start = pos;
        while pos < rest.len()
            && rest.as_bytes()[pos] != b'='
            && !rest.as_bytes()[pos].is_ascii_whitespace()
        {
            pos += 1;
        }
        if key_start == pos {
            break;
        }
        let key = rest[key_start..pos].to_string();
        while pos < rest.len() && rest.as_bytes()[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= rest.len() || rest.as_bytes()[pos] != b'=' {
            continue;
        }
        pos += 1;
        while pos < rest.len() && rest.as_bytes()[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= rest.len() {
            break;
        }
        let q = rest.as_bytes()[pos];
        if q != b'"' && q != b'\'' {
            continue;
        }
        pos += 1;
        let val_start = pos;
        while pos < rest.len() && rest.as_bytes()[pos] != q {
            pos += 1;
        }
        let val = rest[val_start..pos].to_string();
        if pos < rest.len() {
            pos += 1;
        }
        attrs.push((key, val));
    }

    Some(XmlTag { name, attrs })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wear_manifest_valid() {
        let xml = r#"
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.rbuild.wear">
            <uses-feature android:name="android.hardware.type.watch" />
            <application>
                <meta-data android:name="com.google.android.wearable.standalone" android:value="true" />
            </application>
        </manifest>"#;
        let warnings = validate_manifest_xml(
            xml,
            Path::new("AndroidManifest.xml"),
            "dev.rbuild.wear",
            AppTarget::Wear,
        )
        .expect("valid wear manifest");
        assert!(warnings.is_empty());
    }

    #[test]
    fn wear_manifest_rejects_required_false() {
        let xml = r#"
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.rbuild.wear">
            <uses-feature android:name="android.hardware.type.watch" android:required="false" />
            <application>
                <meta-data android:name="com.google.android.wearable.standalone" android:value="true" />
            </application>
        </manifest>"#;
        let err = validate_manifest_xml(
            xml,
            Path::new("AndroidManifest.xml"),
            "dev.rbuild.wear",
            AppTarget::Wear,
        )
        .unwrap_err();
        assert!(err.contains("required=\"false\""));
    }

    #[test]
    fn wear_manifest_rejects_missing_standalone() {
        let xml = r#"
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="dev.rbuild.wear">
            <uses-feature android:name="android.hardware.type.watch" />
            <application />
        </manifest>"#;
        let err = validate_manifest_xml(
            xml,
            Path::new("AndroidManifest.xml"),
            "dev.rbuild.wear",
            AppTarget::Wear,
        )
        .unwrap_err();
        assert!(err.contains("standalone"));
    }
}
