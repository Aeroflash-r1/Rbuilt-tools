# rbuild

Pure-Rust Android & Wear OS build system for Linux and Termux ARM64 — build APKs and App Bundles without Gradle or AGP.

## Highlights

- Builds APKs and `.aab` bundles with Kotlin, Java, Jetpack Compose, KSP2, R8/resource shrinking, NDK, View Binding, and 16 KB page alignment.
- Fast dependency resolution with Maven metadata, shared caches, warm Kotlin/D8 daemons, incremental Kotlin compilation, and content-addressed build caching.
- Zero external Rust crates and a small (~1.9 MB) release binary.
- Deterministic APK/ZIP output, parseable build summaries, prioritized warnings, and clear offline/remote cache support.

## Install (Termux)

```bash
pkg install -y git
git clone https://github.com/Aeroflash-r1/Rbuilt-tools.git
cd Rbuilt-tools/rbuild
./scripts/install-termux.sh
```

Or install a prebuilt binary from the [Releases](https://github.com/Aeroflash-r1/Rbuilt-tools/releases) page (no Rust toolchain needed):

```bash
pkg install -y curl
curl -fsSLO https://github.com/Aeroflash-r1/Rbuilt-tools/releases/latest/download/rbuild-aarch64-musl
install -m 755 rbuild-aarch64-musl "$PREFIX/bin/rbuild"
```

Point rbuild at your Android SDK, then check the toolchain:

```bash
export ANDROID_SDK_ROOT="$HOME/android-sdk"
rbuild doctor
```

## Quick start

```bash
rbuild init my-app --phone --compose   # scaffold a project
rbuild build my-app                    # debug APK
rbuild build my-app --release          # release APK (R8)
rbuild build my-app --release --bundle # release App Bundle (.aab)
rbuild build my-app --profile          # per-stage/category timings and memory profile
rbuild test my-app                     # JVM unit tests
rbuild update --check                  # check newer Android SDK / KSP / Compose defaults
rbuild update                          # install missing SDK tools and update versions.toml
```

## Samples

- `rbuild/sample-app` — minimal Kotlin app.
- `rbuild/samples/compose-m3-app` — Compose Material 3 app with external dependencies.
- `rbuild/samples/hilt-app` — multi-module Dagger Hilt app (no Gradle/AGP).
- `rbuild/samples/phone-wear-workspace` — multi-module phone + Wear OS workspace.

## Documentation

Full command reference, `rbuild.toml` options, plugins/KSP, tool-version overrides, caching, and remote cache setup: [`rbuild/README.md`](rbuild/README.md).

Plugin packs and the built-in plugin catalog: [`plugins/README.md`](plugins/README.md).

## Requirements

Linux or Termux (aarch64), JDK 17+, `kotlinc`, Android SDK platform/build-tools, `curl`, and Rust 1.89+ to build from source.

## License

MIT © Aeroflash-r1. See [`LICENSE`](LICENSE).
