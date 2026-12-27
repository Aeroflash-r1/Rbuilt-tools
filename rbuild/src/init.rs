use std::fs;
use std::path::{Path, PathBuf};

fn render_compose_toml_block(compose: bool, compose_deps: &[String]) -> String {
    if !compose {
        return String::new();
    }
    let deps = compose_deps
        .iter()
        .map(|d| format!("\"{}\"", d.replace('\\', "\\\\").replace('"', "\\\"")))
        .collect::<Vec<_>>()
        .join(", ");
    format!("compose = true\nexternal_deps = [{deps}]\n")
}

#[derive(Debug, Clone)]
pub struct InitOptions {
    pub project_dir: PathBuf,
    pub name: Option<String>,
    pub package: Option<String>,
    pub phone: bool,
    pub wear: bool,
    pub compose: bool,
    pub force: bool,
}

#[derive(Debug)]
pub struct InitReport {
    pub root: PathBuf,
    pub project_name: String,
    pub package: String,
    pub modules: Vec<String>,
    pub files_created: usize,
}

pub fn init_project(opts: &InitOptions) -> Result<InitReport, String> {
    let root = &opts.project_dir;
    let toml_path = root.join("rbuild.toml");
    if toml_path.exists() && !opts.force {
        return Err(format!(
            "{} already exists (pass --force to overwrite)",
            toml_path.display()
        ));
    }

    let raw_dir_name = root
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        .map(|s| s.to_string())
        .unwrap_or_else(|| "rbuild-app".to_string());

    let project_name = opts
        .name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| sanitize_kebab(&raw_dir_name));

    let pkg_slug = sanitize_pkg_segment(&project_name);
    let base_package = opts
        .package
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("dev.rbuild.{pkg_slug}"));
    validate_package(&base_package)?;

    let (want_phone, want_wear) = match (opts.phone, opts.wear) {
        (false, false) => (true, false),
        pair => pair,
    };

    let mut files: Vec<(PathBuf, String)> = Vec::new();
    let mut modules = Vec::new();

    let eco = crate::versions::ecosystem_versions();
    let def_min_sdk = eco.default_min_sdk;
    let def_target_sdk = eco.default_target_sdk;
    let wear_min_sdk = def_min_sdk.max(30);

    if want_phone && want_wear {
        let core_pkg = format!("{base_package}.core");
        let phone_pkg = format!("{base_package}.phone");
        let wear_pkg = format!("{base_package}.wear");

        modules.push("core".to_string());
        modules.push("phone".to_string());
        modules.push("wear".to_string());

        let compose_line = render_compose_toml_block(opts.compose, &eco.compose_deps);

        let rbuild_toml = format!(
            "[workspace]\nname = \"{project_name}\"\n\n\
            [modules.core]\n\
            type = \"library\"\n\
            package = \"{core_pkg}\"\n\
            min_sdk = {def_min_sdk}\n\
            target_sdk = {def_target_sdk}\n\n\
            [modules.phone]\n\
            type = \"app\"\n\
            target = \"phone\"\n\
            package = \"{phone_pkg}\"\n\
            min_sdk = {def_min_sdk}\n\
            target_sdk = {def_target_sdk}\n\
            version_code = 100\n\
            version_name = \"1.0.0\"\n\
            {compose_line}deps = [\"core\"]\n\n\
            [modules.wear]\n\
            type = \"app\"\n\
            target = \"wear\"\n\
            package = \"{wear_pkg}\"\n\
            min_sdk = {wear_min_sdk}\n\
            target_sdk = {def_target_sdk}\n\
            version_code = 200\n\
            version_name = \"1.0.0\"\n\
            {compose_line}deps = [\"core\"]\n"
        );
        files.push((root.join("rbuild.toml"), rbuild_toml));

        // :core library + JUnit 4 unit test
        let core_dir = root.join("core");
        files.push((
            core_dir.join("src/main/AndroidManifest.xml"),
            format!("<manifest package=\"{core_pkg}\" />\n"),
        ));
        files.push((
            core_dir
                .join("src/main/kotlin")
                .join(pkg_path(&core_pkg))
                .join("SharedGreeting.kt"),
            format!(
                "package {core_pkg}\n\n\
                object SharedGreeting {{\n\
                    fun message(device: String): String = \"Hello $device from rbuild!\"\n\
                }}\n"
            ),
        ));
        files.push((
            core_dir
                .join("src/test/kotlin")
                .join(pkg_path(&core_pkg))
                .join("SharedGreetingTest.kt"),
            format!(
                "package {core_pkg}\n\n\
                import org.junit.Assert.assertEquals\n\
                import org.junit.Test\n\n\
                class SharedGreetingTest {{\n\
                    @Test\n\
                    fun formatsDeviceGreeting() {{\n\
                        assertEquals(\"Hello Phone from rbuild!\", SharedGreeting.message(\"Phone\"))\n\
                        assertEquals(\"Hello Wear from rbuild!\", SharedGreeting.message(\"Wear\"))\n\
                    }}\n\
                }}\n"
            ),
        ));

        // :phone app
        push_app_files(
            &mut files,
            &root.join("phone"),
            &phone_pkg,
            &format!("{project_name} Phone"),
            "Phone",
            false,
            opts.compose,
            Some(&core_pkg),
        );

        // :wear app
        push_app_files(
            &mut files,
            &root.join("wear"),
            &wear_pkg,
            &format!("{project_name} Wear"),
            "Wear",
            true,
            opts.compose,
            Some(&core_pkg),
        );
    } else if want_wear {
        modules.push(project_name.clone());
        let compose_line = render_compose_toml_block(opts.compose, &eco.compose_deps);
        let rbuild_toml = format!(
            "name = \"{project_name}\"\n\
            type = \"app\"\n\
            target = \"wear\"\n\
            package = \"{base_package}\"\n\
            min_sdk = {wear_min_sdk}\n\
            target_sdk = {def_target_sdk}\n\
            version_code = 1\n\
            version_name = \"1.0.0\"\n\
            {compose_line}"
        );
        files.push((root.join("rbuild.toml"), rbuild_toml));
        push_app_files(
            &mut files,
            root,
            &base_package,
            &project_name,
            "Wear",
            true,
            opts.compose,
            None,
        );
        push_single_unit_test(&mut files, root, &base_package);
    } else {
        modules.push(project_name.clone());
        let compose_line = render_compose_toml_block(opts.compose, &eco.compose_deps);
        let rbuild_toml = format!(
            "name = \"{project_name}\"\n\
            type = \"app\"\n\
            target = \"phone\"\n\
            package = \"{base_package}\"\n\
            min_sdk = {def_min_sdk}\n\
            target_sdk = {def_target_sdk}\n\
            version_code = 1\n\
            version_name = \"1.0.0\"\n\
            {compose_line}"
        );
        files.push((root.join("rbuild.toml"), rbuild_toml));
        push_app_files(
            &mut files,
            root,
            &base_package,
            &project_name,
            "Phone",
            false,
            opts.compose,
            None,
        );
        push_single_unit_test(&mut files, root, &base_package);
    }

    fs::create_dir_all(root).map_err(|e| format!("failed to create {}: {e}", root.display()))?;
    for (path, content) in &files {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
        fs::write(path, content).map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    }

    Ok(InitReport {
        root: root.clone(),
        project_name,
        package: base_package,
        modules,
        files_created: files.len(),
    })
}

fn push_single_unit_test(files: &mut Vec<(PathBuf, String)>, root: &Path, pkg: &str) {
    files.push((
        root.join("src/test/kotlin")
            .join(pkg_path(pkg))
            .join("GreetingTest.kt"),
        format!(
            "package {pkg}\n\n\
            import org.junit.Assert.assertTrue\n\
            import org.junit.Test\n\n\
            class GreetingTest {{\n\
                @Test\n\
                fun versionIsPresent() {{\n\
                    assertTrue(BuildConfig.APPLICATION_ID.isNotEmpty())\n\
                }}\n\
            }}\n"
        ),
    ));
}

#[allow(clippy::too_many_arguments)]
fn push_app_files(
    files: &mut Vec<(PathBuf, String)>,
    mod_root: &Path,
    pkg: &str,
    app_label: &str,
    device_label: &str,
    is_wear: bool,
    compose: bool,
    core_pkg: Option<&str>,
) {
    let theme = if is_wear {
        "@android:style/Theme.DeviceDefault"
    } else if compose {
        "@android:style/Theme.Material.NoActionBar"
    } else {
        "@android:style/Theme.Material.Light.NoActionBar"
    };
    let watch_feature = if is_wear {
        "    <uses-feature android:name=\"android.hardware.type.watch\" />\n\n"
    } else {
        ""
    };
    let wear_meta = if is_wear {
        "        <meta-data\n            android:name=\"com.google.android.wearable.standalone\"\n            android:value=\"true\" />\n"
    } else {
        ""
    };
    let manifest = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
        <manifest xmlns:android=\"http://schemas.android.com/apk/res/android\"\n    \
            package=\"{pkg}\">\n\n\
        {watch_feature}    <application\n        \
                android:allowBackup=\"true\"\n        \
                android:label=\"@string/app_name\"\n        \
                android:theme=\"{theme}\">\n\
        {wear_meta}        <activity\n            \
                    android:name=\".MainActivity\"\n            \
                    android:exported=\"true\">\n            \
                    <intent-filter>\n                \
                        <action android:name=\"android.intent.action.MAIN\" />\n                \
                        <category android:name=\"android.intent.category.LAUNCHER\" />\n            \
                    </intent-filter>\n        \
                </activity>\n    \
            </application>\n\
        </manifest>\n"
    );
    files.push((mod_root.join("src/main/AndroidManifest.xml"), manifest));
    files.push((
        mod_root.join("src/main/res/values/strings.xml"),
        format!("<resources>\n    <string name=\"app_name\">{app_label}</string>\n</resources>\n"),
    ));

    let greeting_expr = match core_pkg {
        Some(_) => format!("SharedGreeting.message(\"{device_label}\")"),
        None => format!("\"Hello {device_label} from rbuild!\""),
    };
    let core_import = match core_pkg {
        Some(cp) => format!("import {cp}.SharedGreeting\n"),
        None => String::new(),
    };

    let activity_kt = if compose {
        format!(
            "package {pkg}\n\n\
            import android.os.Bundle\n\
            import androidx.activity.ComponentActivity\n\
            import androidx.activity.compose.setContent\n\
            import androidx.compose.foundation.layout.Arrangement\n\
            import androidx.compose.foundation.layout.Column\n\
            import androidx.compose.foundation.layout.Spacer\n\
            import androidx.compose.foundation.layout.fillMaxSize\n\
            import androidx.compose.foundation.layout.height\n\
            import androidx.compose.foundation.layout.padding\n\
            import androidx.compose.material3.Button\n\
            import androidx.compose.material3.MaterialTheme\n\
            import androidx.compose.material3.Surface\n\
            import androidx.compose.material3.Text\n\
            import androidx.compose.material3.darkColorScheme\n\
            import androidx.compose.runtime.getValue\n\
            import androidx.compose.runtime.mutableIntStateOf\n\
            import androidx.compose.runtime.remember\n\
            import androidx.compose.runtime.setValue\n\
            import androidx.compose.ui.Alignment\n\
            import androidx.compose.ui.Modifier\n\
            import androidx.compose.ui.unit.dp\n\
            {core_import}\n\
            class MainActivity : ComponentActivity() {{\n\
                override fun onCreate(savedInstanceState: Bundle?) {{\n\
                    super.onCreate(savedInstanceState)\n\
                    setContent {{\n\
                        MaterialTheme(colorScheme = darkColorScheme()) {{\n\
                            var taps by remember {{ mutableIntStateOf(0) }}\n\
                            Surface(modifier = Modifier.fillMaxSize()) {{\n\
                                Column(\n\
                                    modifier = Modifier.fillMaxSize().padding(16.dp),\n\
                                    verticalArrangement = Arrangement.Center,\n\
                                    horizontalAlignment = Alignment.CenterHorizontally\n\
                                ) {{\n\
                                    Text(\n\
                                        text = {greeting_expr},\n\
                                        style = MaterialTheme.typography.titleMedium\n\
                                    )\n\
                                    Spacer(modifier = Modifier.height(8.dp))\n\
                                    Text(\n\
                                        text = \"v${{BuildConfig.VERSION_NAME}}\",\n\
                                        style = MaterialTheme.typography.bodySmall\n\
                                    )\n\
                                    Spacer(modifier = Modifier.height(12.dp))\n\
                                    Button(onClick = {{ taps += 1 }}) {{\n\
                                        Text(text = \"Taps: $taps\")\n\
                                    }}\n\
                                }}\n\
                            }}\n\
                        }}\n\
                    }}\n\
                }}\n\
            }}\n"
        )
    } else {
        format!(
            "package {pkg}\n\n\
            import android.app.Activity\n\
            import android.os.Bundle\n\
            import android.view.Gravity\n\
            import android.widget.TextView\n\
            {core_import}\n\
            class MainActivity : Activity() {{\n\
                override fun onCreate(savedInstanceState: Bundle?) {{\n\
                    super.onCreate(savedInstanceState)\n\
                    val tv = TextView(this).apply {{\n\
                        text = \"${{{greeting_expr}}}\\nv${{BuildConfig.VERSION_NAME}}\"\n\
                        gravity = Gravity.CENTER\n\
                        textSize = 18f\n\
                    }}\n\
                    setContentView(tv)\n\
                }}\n\
            }}\n"
        )
    };

    files.push((
        mod_root
            .join("src/main/kotlin")
            .join(pkg_path(pkg))
            .join("MainActivity.kt"),
        activity_kt,
    ));
}

fn pkg_path(pkg: &str) -> PathBuf {
    let mut pb = PathBuf::new();
    for seg in pkg.split('.') {
        pb.push(seg);
    }
    pb
}

fn sanitize_kebab(input: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "rbuild-app".to_string()
    } else {
        trimmed
    }
}

fn sanitize_pkg_segment(input: &str) -> String {
    let mut out = String::new();
    for ch in input.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        }
    }
    if out.is_empty() || out.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        format!("app{out}")
    } else {
        out
    }
}

fn validate_package(pkg: &str) -> Result<(), String> {
    let segments: Vec<_> = pkg.split('.').collect();
    if segments.len() < 2 {
        return Err(format!(
            "invalid package '{pkg}': must contain at least two dot-separated segments (e.g. dev.rbuild.app)"
        ));
    }
    for seg in segments {
        if seg.is_empty()
            || !seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            || seg.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            return Err(format!("invalid package segment '{seg}' in '{pkg}'"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{load_workspace, AppTarget, ModuleKind};
    use crate::workspace::{resolve_build_order, validate_workspace_policies};

    #[test]
    fn init_single_phone_creates_valid_workspace() {
        let dir = std::env::temp_dir().join(format!("rbuild-init-phone-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let rep = init_project(&InitOptions {
            project_dir: dir.clone(),
            name: Some("hello-phone".to_string()),
            package: Some("com.example.hello".to_string()),
            phone: true,
            wear: false,
            compose: false,
            force: false,
        })
        .expect("init");
        assert_eq!(rep.modules, vec!["hello-phone"]);
        let ws = load_workspace(&dir).expect("load");
        assert_eq!(ws.modules.len(), 1);
        assert_eq!(ws.modules[0].target, AppTarget::Phone);
        assert_eq!(ws.modules[0].package, "com.example.hello");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn init_multi_phone_wear_compose_parses_and_validates() {
        let dir = std::env::temp_dir().join(format!("rbuild-init-pw-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let rep = init_project(&InitOptions {
            project_dir: dir.clone(),
            name: Some("companion".to_string()),
            package: Some("dev.rbuild.companion".to_string()),
            phone: true,
            wear: true,
            compose: true,
            force: false,
        })
        .expect("init");
        assert_eq!(rep.modules, vec!["core", "phone", "wear"]);
        let ws = load_workspace(&dir).expect("load");
        validate_workspace_policies(&ws).expect("policies");
        assert_eq!(
            resolve_build_order(&ws, "phone").unwrap(),
            vec!["core", "phone"]
        );
        assert_eq!(
            resolve_build_order(&ws, "wear").unwrap(),
            vec!["core", "wear"]
        );
        assert!(
            ws.modules
                .iter()
                .find(|m| m.name == "phone")
                .unwrap()
                .compose
        );
        assert_eq!(
            ws.modules.iter().find(|m| m.name == "core").unwrap().kind,
            ModuleKind::Library
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn init_refuses_overwrite_without_force() {
        let dir = std::env::temp_dir().join(format!("rbuild-init-force-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let opts = InitOptions {
            project_dir: dir.clone(),
            name: None,
            package: None,
            phone: true,
            wear: false,
            compose: false,
            force: false,
        };
        init_project(&opts).expect("first init");
        let err = init_project(&opts).unwrap_err();
        assert!(err.contains("already exists"));
        init_project(&InitOptions {
            force: true,
            ..opts
        })
        .expect("overwrite with --force");
        let _ = fs::remove_dir_all(&dir);
    }
}
