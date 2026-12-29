# rbuild

Pure-Rust, zero-dependency Android & Wear OS build tool (replaces Gradle/AGP on Linux & Termux ARM64).

## Termux Setup (One-Liner)

```bash
pkg install -y git
git clone https://github.com/Aeroflash-r1/Rbuilt-tools.git && cd Rbuilt-tools/rbuild && ./scripts/install-termux.sh
```

Or use a prebuilt binary from [Releases](https://github.com/Aeroflash-r1/Rbuilt-tools/releases) (no Rust needed). Downloads are pinned to a version and verified against the published `SHA256SUMS` before installing (use `x86_64-linux-musl` instead of `aarch64-linux-musl` on x86_64 Linux):

```bash
pkg install -y curl
VER=1.2.1
curl -fsSLO https://github.com/Aeroflash-r1/Rbuilt-tools/releases/download/v$VER/rbuild-$VER-aarch64-linux-musl.tar.gz
curl -fsSLO https://github.com/Aeroflash-r1/Rbuilt-tools/releases/download/v$VER/SHA256SUMS
grep "rbuild-$VER-aarch64-linux-musl.tar.gz" SHA256SUMS | sha256sum -c -
tar xzf rbuild-$VER-aarch64-linux-musl.tar.gz
install -m 755 rbuild-$VER-aarch64-linux-musl/rbuild "$PREFIX/bin/rbuild"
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
  **Trust gate:** all project-defined shell execution — workspace/module `[hooks]`, module shell `bytecode_transforms`, and project-local plugin-pack hooks/transforms — is skipped with a warning unless the build is invoked with `--allow-hooks` (or `RBUILD_ALLOW_HOOKS=1`). The built-in `hilt` bytecode transform is pure Rust and always allowed. Only build projects (and packs under `~/.config/rbuild/plugins` / `$RBUILD_PLUGINS_DIR`, which are trusted) whose hooks you intend to run.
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
- **Runtime tuning**: `RBUILD_JVM_HEAP` (for example `1536m`, overrides all JVM heap caps), `RBUILD_MAX_WORKERS`, and `RBUILD_DAEMON_IDLE_SECS` (default `600`, automatically shortened under memory pressure).
- **Memory budget**: rbuild snapshots `/proc/meminfo` once per build (`MemTotal`/`MemAvailable`) and picks one mode: **normal** (≥ 2048 MiB available and ≥ 4 GB total), **constrained** (1200–2048 MiB available), or **critical** (< 1200 MiB available). JVM heap caps taper with a dynamic floor when available RAM is tight (Kotlin/R8/KSP/D8 profiles). Force a mode with `RBUILD_MEMORY_MODE=normal|constrained|critical`; `rbuild doctor` prints the active budget and heaps.
- **Parallel stages**: for non-shrink builds, library DEXing (`d8 libs`) starts as soon as dependencies are resolved and runs concurrently with manifest/aapt2/javac/Kotlin compilation. Enabled in normal mode (or with `RBUILD_PARALLEL_STAGES=1`); disable with `RBUILD_PARALLEL_STAGES=0`. `--profile` reports KSP (`ksp :<module>`) separately from `kotlinc :<module>`.
- **Warm daemons**: Kotlin, D8, and KSP JVMs stay resident between builds (idle timeout 600s in normal mode, 180s constrained, 60s critical; manage with `rbuild daemon status|stop`; bypass all with `--no-daemon`). The KSP daemon keeps the KSP2 Analysis API runtime loaded across modules and builds, avoiding per-invocation JVM/classloading/JIT warmup. In constrained/critical modes the KSP daemon is disabled (one-shot CLI) and the D8 pool shrinks; in critical mode idle daemons are stopped after the build if RAM stays low.
- **Safe concurrency**: builds of the same output/variant, cache entry reads/writes, and daemon startup are serialized with OS-level advisory locks; daemon state files are written atomically with owner-only permissions.
- **Remote CAS (trusted builder)**: `--remote-cache <url>` / `RBUILD_REMOTE_CACHE` supports `RBUILD_REMOTE_CACHE_TOKEN` (sent as `Authorization: Bearer …`). URLs must use HTTPS; plain HTTP is accepted only for loopback hosts (`localhost`, `127.0.0.0/8`, `::1`). Pulled entries are validated against a per-file SHA-256 manifest before being committed locally — but the manifest itself comes from the same remote, so a compromised/malicious cache can serve a self-consistent malicious entry. Treat any remote cache as a trusted builder you would trust to compile your code.
- **Requires Rust 1.89+** to build (uses the standard library file-locking API).

## Dependency checksums & lockfile provenance

Every downloaded artifact is verified when a checksum is available: Gradle Module Metadata (`module-sha256`/`module-sha1`), repository `.sha256`/`.sha1` sidecars (`sidecar-sha256`/`sidecar-sha1`), or the SHA-256 recorded in `rbuild.lock` (`lockfile`). Artifacts with no verifiable checksum are reported loudly (per-artifact lines plus a summary count, and a build warning) with provenance `unverified`; `rbuild.lock` (format v2) records the provenance of every row (`group:artifact=version|url|sha256|ext|provenance`) — older v1 locks still load and are treated as `legacy-lockfile`.

For strict, reproducible builds, pass `--require-checksums` (or set `RBUILD_REQUIRE_CHECKSUMS=1`): the resolution fails if any artifact is `unverified` or `legacy-lockfile`. Cached artifacts without a `.module` checksum are verified against repository sidecars in this mode; if an old lockfile blocks you, delete `rbuild.lock` and re-resolve. `rbuild deps <project> [--require-checksums]` prints each artifact's provenance.

## `rbuild.toml` format (strict subset)

`rbuild.toml` uses a strict, line-based TOML subset — not full TOML:

- One `key = value` per line; `#` comments (outside strings) are allowed.
- Sections: `[workspace]`, `[signing]`, `[hooks]`, `[modules.<name>]`, `[flavors.<name>]`, `[build_types.<name>]` (top-level keys before any section belong to the single implicit module).
- Values: double-quoted strings (with `\"`, `\\`, `\n`, `\t` escapes), integers, booleans, and single-line arrays of double-quoted strings.
- Unknown sections/keys, multiline strings/arrays, inline tables, and dotted keys are rejected with a `file:line` error.

Note on SDK versions: `target_sdk` is manifest metadata (`uses-sdk`). Compilation uses `compile_sdk` when set, otherwise the highest installed platform — so samples may declare `target_sdk = 37` while building locally/CI against platform 36.
