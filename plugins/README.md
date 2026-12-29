# rbuild plugins

Drop-in declarative plugin packs for rbuild. Each pack is a folder with an `rbuild-plugin.toml` manifest and optional `scripts/` or `lib/` files.

## Packs in this folder

- **`build-info`** — pre/post build hooks that print the module, variant, application ID, and artifact path.
- **`compose-m3`** — adds Jetpack Compose Material 3 dependencies (`activity-compose` + `material3`). Pair it with `compose = true` in `rbuild.toml`.
- **`hilt`** — Dagger Hilt without Gradle/AGP: adds `hilt-android` + KSP `hilt-compiler`, enables the Hilt superclass bytecode transform, and auto-passes the Hilt KSP superclass-validation option. Works for single-module and multi-module Hilt projects (cross-module `@Module` / `@EntryPoint` aggregation is handled by KSP2).

## Enable a pack

Project-local:

```bash
cp -R plugins/build-info my-app/plugins/
```

Or share the repository catalog across projects:

```bash
export RBUILD_PLUGINS_DIR=/path/to/Rbuilt-tools/plugins
```

Then enable it in `rbuild.toml`:

```toml
compiler_plugins = ["build-info"]
```

Discovery order is `~/.config/rbuild/plugins` → `$RBUILD_PLUGINS_DIR` → `<project>/plugins` (later sources override earlier ones with the same ID). Run `rbuild plugins my-app` to see discovered packs.

Project-local packs (found under `<project>/plugins/`) are treated as untrusted by default: their shell `pre_build` / `post_build` hooks and custom `bytecode_transforms` shell commands are skipped unless you opt in with `--allow-hooks` (or `RBUILD_ALLOW_HOOKS=1`). Their dependencies, compiler plugins, `plugin_args`, and the built-in `hilt` transform still apply. When a project-local pack shadows a plugin ID from user config or `$RBUILD_PLUGINS_DIR`, rbuild prints a warning.

## Create a new pack

```bash
rbuild plugin-new my-plugin my-app
```

Manifest sections supported by rbuild:

```toml
[plugin]
id = "my-plugin"
version = "0.1.0"
description = "What this pack does"
min_rbuild_version = "1.0.0"

[compiler]
compiler_plugins = []   # built-in name, JAR path, or Maven coordinate
plugin_args = []        # e.g. "plugin:org.jetbrains.kotlin.allopen:annotation=com.example.Open"

[dependencies]
external_deps = []
ksp_deps = []

[hooks]
pre_build = ["sh ${PLUGIN_DIR}/scripts/hook.sh pre"]
post_build = []

[bytecode]
bytecode_transforms = []  # e.g. ["hilt"] or a shell command
```

`${PLUGIN_DIR}` expands to the pack's absolute directory.

## Built into rbuild already

Bundled Kotlin compiler plugins: `compose` (use `compose = true`), `serialization`, `parcelize`, `allopen`, `noarg`, `sam-with-receiver`, `atomicfu`, `lombok`, `assignment`, and `power-assert`.

Built-in pipeline extensions: KSP2 (`ksp_deps` / `ksp_args`), `google_services = true`, build hooks, View Binding (`view_binding = true`), bytecode transforms (`bytecode_transforms = ["hilt"]` or external class hooks), and native NDK C/C++ or Cargo Rust builds.

Run `rbuild plugins <project>` for the live plugin list and compatibility checks.
