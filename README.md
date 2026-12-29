# rbuild

Pure-Rust Android & Wear OS build system for Linux and Termux ARM64 — build APKs and App Bundles without Gradle or AGP.

## Highlights

- Builds APKs and `.aab` bundles with Kotlin, Java, Jetpack Compose, KSP2, R8/resource shrinking, NDK, View Binding, and 16 KB page alignment.
- Fast dependency resolution with Maven metadata, shared caches, warm Kotlin/D8/KSP daemons, incremental Kotlin compilation, and content-addressed build caching.
- Zero external Rust crates and a small (~2.1 MB) release binary.
- Memory-aware scheduling: heap caps, worker counts, parallel stages, daemon lifetime, and the KSP daemon adapt to available RAM; low-memory hosts fall back to sequential stages and one-shot KSP automatically.
- Deterministic APK/ZIP output, parseable build summaries, prioritized warnings, and clear offline/remote cache support.
- Checksum-verified dependency resolution: lockfiles record verification provenance, unverified artifacts are called out loudly, and `--require-checksums` makes them a hard error. Project shell hooks/transforms only run with `--allow-hooks`.

## Install (Termux)

```bash
pkg install -y git
git clone https://github.com/Aeroflash-r1/Rbuilt-tools.git
cd Rbuilt-tools/rbuild
./scripts/install-termux.sh
```

Or install a prebuilt binary from the [Releases](https://github.com/Aeroflash-r1/Rbuilt-tools/releases) page (no Rust toolchain needed). Downloads are pinned to a version and verified against the published `SHA256SUMS` before installing (use `x86_64-linux-musl` instead of `aarch64-linux-musl` on x86_64 Linux):

```bash
pkg install -y curl
VER=1.2.1
curl -fsSLO https://github.com/Aeroflash-r1/Rbuilt-tools/releases/download/v$VER/rbuild-$VER-aarch64-linux-musl.tar.gz
curl -fsSLO https://github.com/Aeroflash-r1/Rbuilt-tools/releases/download/v$VER/SHA256SUMS
grep "rbuild-$VER-aarch64-linux-musl.tar.gz" SHA256SUMS | sha256sum -c -
tar xzf rbuild-$VER-aarch64-linux-musl.tar.gz
install -m 755 rbuild-$VER-aarch64-linux-musl/rbuild "$PREFIX/bin/rbuild"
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

> Note: samples declare `target_sdk = 37` (manifest `uses-sdk` metadata). Builds compile against the highest installed SDK platform unless `compile_sdk` is set explicitly — CI installs `android-36`, so samples build with platform 36 and targetSdk 37 metadata. `target_sdk` does not require that exact platform to be installed.

## Samples

- `rbuild/sample-app` — minimal Kotlin app.
- `rbuild/samples/compose-m3-app` — Compose Material 3 app with external dependencies.
- `rbuild/samples/hilt-app` — multi-module Dagger Hilt app (no Gradle/AGP).
- `rbuild/samples/phone-wear-workspace` — multi-module phone + Wear OS workspace.

## Documentation

Full command reference, `rbuild.toml` options, plugins/KSP, tool-version overrides, caching, and remote cache setup: [`rbuild/README.md`](rbuild/README.md).

Plugin packs and the built-in plugin catalog: [`plugins/README.md`](plugins/README.md).

Security model, trust boundaries, and vulnerability reporting: [`SECURITY.md`](SECURITY.md). Hacking on rbuild: [`CONTRIBUTING.md`](CONTRIBUTING.md).

## Requirements

Linux or Termux (aarch64), JDK 17+, `kotlinc`, Android SDK platform/build-tools, `curl`, and Rust 1.89+ to build from source.

## License

MIT © Aeroflash-r1. See [`LICENSE`](LICENSE).
