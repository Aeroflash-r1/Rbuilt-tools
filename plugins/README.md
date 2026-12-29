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

## Trust boundary (read this before enabling hooks)

rbuild draws a hard line between *declarative* configuration (dependency coordinates, compiler-plugin names/JARs, `plugin_args`, KSP deps — always applied) and *code execution* (shell hooks and custom bytecode transforms):

| Source | Shell hooks / custom transforms | Gate |
|---|---|---|
| `rbuild.toml` workspace `[hooks]`, module `pre_build`/`post_build`, shell `bytecode_transforms` | Project-defined exec | Skipped with a warning unless `--allow-hooks` / `RBUILD_ALLOW_HOOKS=1` |
| Project-local packs (`<project>/plugins/`) | Pack-defined exec | Same `--allow-hooks` gate |
| Packs in `~/.config/rbuild/plugins` or `$RBUILD_PLUGINS_DIR` | Trusted by the user who installed them | Run without the flag — only put packs there from sources you trust |
| Built-in `hilt` transform | Pure-Rust class-file rewrite, no shell | Always allowed |

When a project-local pack shadows a plugin ID from user config or `$RBUILD_PLUGINS_DIR`, rbuild prints a warning. In short: merely *opening/building* an untrusted project must not execute its shell commands; pass `--allow-hooks` only for projects you trust like you would trust a `Makefile`.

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
