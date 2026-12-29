# rbuild

Pure-Rust, zero-dependency Android & Wear OS build tool (replaces Gradle/AGP on Linux & Termux ARM64).

## Termux Setup (One-Liner)

```bash
pkg install -y git
git clone https://github.com/Aeroflash-r1/Rbuilt-tools.git && cd Rbuilt-tools/rbuild && ./scripts/install-termux.sh
```

Or use a prebuilt binary from [Releases](https://github.com/Aeroflash-r1/Rbuilt-tools/releases) (no Rust needed):

```bash
pkg install -y curl
curl -fsSLO https://github.com/Aeroflash-r1/Rbuilt-tools/releases/latest/download/rbuild-aarch64-musl
install -m 755 rbuild-aarch64-musl "$PREFIX/bin/rbuild"
```

Point `ANDROID_SDK_ROOT` to your Android SDK (`platforms/android-*` + `build-tools/*` containing `d8.jar` & `apksigner.jar`):

```bash
echo 'export ANDROID_SDK_ROOT=$HOME/android-sdk' >> ~/.bashrc
source ~/.bashrc
rbuild doctor
```

<details>
<summary>Manual Termux / Linux build commands</summary>

```bash
# Termux manual install
pkg install -y rust openjdk-21 aapt2 android-tools kotlin unzip curl
cargo build --release
cp target/release/rbuild "$PREFIX/bin/rbuild"

# Linux x86_64 musl static binary
cargo build --release --target x86_64-unknown-linux-musl
```

</details>

## Commands

```bash
rbuild init my-app --phone --compose   # scaffold project
rbuild import-gradle my-gradle-app     # convert Gradle project -> rbuild.toml
rbuild plugins my-app                  # list plugins & run compatibility checks
rbuild build my-app                    # debug APK (incremental D8 + warm daemons)
rbuild build my-app --release          # release APK (R8 code + resource shrinking)
rbuild build my-app --release --bundle # release App Bundle (.aab)
rbuild build my-app --profile          # print per-stage/category timings, cache hits, and memory
rbuild test my-app                     # run JUnit unit tests
rbuild doctor                          # inspect SDK, JDK, kotlinc, R8, and plugins
```

## Plugins & Extensions (`rbuild.toml`)

A catalog of ready-to-use declarative plugin packs lives in [`../plugins/`](../plugins/README.md). Copy a pack into `<project>/plugins/` or set `RBUILD_PLUGINS_DIR=/path/to/Rbuilt-tools/plugins`.

- **Built-in flags**: `compose = true`, `serialization = true`, `parcelize = true`, `google_services = true` (reads `google-services.json` -> `values/google_services.xml`).
- **Bundled Kotlin compiler plugins (`kotlinc/lib`)**: `compose`, `serialization`, `parcelize`, `allopen`, `noarg`, `sam-with-receiver`, `atomicfu`, `lombok`, `assignment`, `power-assert`.
- **Generic `-Xplugin=` plugins & args**:
  ```toml
  compiler_plugins = ["allopen", "libs/custom-plugin.jar", "group:artifact:version"]
  plugin_args = ["plugin:org.jetbrains.kotlin.allopen:annotation=com.example.Open"]
  ```
- **KSP2 processors**: `ksp_deps = [...]` and `ksp_args = [...]` (works for Room, Dagger, Moshi, etc.).
- **Build hooks**:
  ```toml
  [hooks]
  pre_build  = ["echo Building $RBUILD_VARIANT ($RBUILD_APPLICATION_ID)"]
  post_build = ["ls -lh \"$RBUILD_ARTIFACT\""]
  ```
  Hook env vars: `RBUILD_PROJECT_DIR`, `RBUILD_OUT_DIR`, `RBUILD_MODULE`, `RBUILD_VARIANT`, `RBUILD_BUILD_TYPE`, `RBUILD_APPLICATION_ID`, `RBUILD_ARTIFACT`.
  Project-local plugin packs (`<project>/plugins/`) only run their shell hooks and custom bytecode transforms when the build is invoked with `--allow-hooks` (or `RBUILD_ALLOW_HOOKS=1`); otherwise those entries are skipped with a warning.
- **Compatibility note**: `rbuild` runs Kotlin compiler plugins, KSP2, `google-services.json`, and shell `[hooks]` natively. Dagger Hilt is supported without Gradle/AGP via the `plugins/hilt` pack (or `bytecode_transforms = ["hilt"]` + KSP `hilt-compiler`): rbuild injects Hilt's superclass-validation bypass KSP option, rewrites `@AndroidEntryPoint` / `@HiltAndroidApp` superclasses in a CAS-cached post-compile bytecode stage, and resolves KSP/compiler-plugin classpaths against standard-JVM variants. Arbitrary Gradle-only AGP transform plugins (e.g. Firebase Performance) are not run. Release ProGuard mappings are saved at `out/<module>-<variant>-mapping.txt`.

## Updating Android / Kotlin tools

Check for newer stable tools and optionally apply them:

```bash
rbuild update --check   # read-only: latest stable platform/build-tools + KSP2/Compose defaults
rbuild update            # install missing SDK packages via sdkmanager and write versions.toml
```

`rbuild update` is opt-in: normal builds never silently upgrade tools. It preserves comments and unmanaged keys in `versions.toml`; use `--sdk <path>` to choose an SDK and `--versions-file <path>` to choose the config file.

SDK `build-tools` and `platforms` are auto-detected from the highest installed versions (override per project with `compile_sdk` / `build_tools`, or with `--platform` / `--build-tools` / `RBUILD_PLATFORM` / `RBUILD_BUILD_TOOLS`). Kotlin comes from `kotlinc` on `PATH` or `KOTLINC`.

For ecosystem defaults, no rebuild is needed: create `~/.config/rbuild/versions.toml` (or set `RBUILD_VERSIONS_FILE=/path/to/versions.toml`):

```toml
ksp2_version = "2.3.20"
ksp_language_version = "2.3"
ksp_api_version = "2.3"
jvm_target = "11"
min_sdk = 24
target_sdk = 37
min_r8_for_kotlin_2_2 = 9
min_build_tools_16k = 35
bundletool_version = "1.18.3"
repos = ["https://dl.google.com/dl/android/maven2", "https://repo.maven.apache.org/maven2"]
compose_deps = ["androidx.activity:activity-compose:1.13.1", "androidx.compose.material3:material3:1.5.0"]
```

Environment overrides: `RBUILD_KSP2_VERSION`, `RBUILD_JVM_TARGET`, `RBUILD_REPOS`.

## Caching and concurrency

- **Shared cache**: Maven artifacts (`~/.cache/rbuild/m2`) and shared pre-dexed actions (`~/.cache/rbuild/actions`) are reused across projects. `rbuild clean --shared-cache` removes the whole shared cache. Automatic action-cache pruning keeps it under 2 GiB by default — tune with `RBUILD_SHARED_CACHE_MAX_MB` (`0` disables pruning).
- **Runtime tuning**: `RBUILD_JVM_HEAP` (for example `1536m`), `RBUILD_MAX_WORKERS`, and `RBUILD_DAEMON_IDLE_SECS` (default `600`).
- **Safe concurrency**: builds of the same output/variant, cache entry reads/writes, and daemon startup are serialized with OS-level advisory locks; daemon state files are written atomically with owner-only permissions.
- **Remote CAS**: `--remote-cache <url>` / `RBUILD_REMOTE_CACHE` supports `RBUILD_REMOTE_CACHE_TOKEN` (sent as `Authorization: Bearer …`). Pulled entries are validated against a per-file SHA-256 manifest before being committed locally.
- **Requires Rust 1.89+** to build (uses the standard library file-locking API).
