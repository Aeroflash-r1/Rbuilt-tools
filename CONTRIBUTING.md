# Contributing to rbuild

Thanks for your interest! rbuild is a pure-Rust, **zero-external-crate**
Android/Wear build tool. Contributions that keep the binary small, the
build deterministic, and the trust model intact are very welcome.

## Dev setup

You need: Rust **1.89+** (MSRV, enforced by CI), JDK 17+,
`kotlinc` on `PATH`, and an Android SDK (`platforms/android-*` +
`build-tools/*` with `d8.jar` & `apksigner.jar`), e.g. via
`install-termux.sh` on Termux.

```bash
cargo build --release --manifest-path rbuild/Cargo.toml
export ANDROID_SDK_ROOT=$HOME/android-sdk
rbuild doctor
```

## Build, test, verify

Before opening a PR, run:

```bash
cargo fmt --manifest-path rbuild/Cargo.toml -- --check
cargo clippy --manifest-path rbuild/Cargo.toml --all-targets -- -D warnings
RBUILD_REQUIRE_IC_TESTS=1 cargo test --manifest-path rbuild/Cargo.toml
rbuild build rbuild/sample-app
rbuild build rbuild/samples/hilt-app --module app
```

The full test suite (including Kotlin incremental-compilation
correctness, font/R8 regression, and daemon tests) takes a few minutes
and requires the SDK + `kotlinc`. CI runs all of this plus the sample
builds and an MSRV 1.89 compile check.

## Ground rules

- **Zero external Rust crates.** `rbuild/Cargo.toml` must stay
  dependency-free; implementing or vendoring small pure-Rust helpers
  inside the existing modules is the established pattern.
- **Preserve the trust gates.** Project-defined shell hooks/transforms
  stay behind `--allow-hooks`; never weaken checksum verification, ZIP
  path validation, or daemon-token handling without a security test.
- **No silent behaviour changes** to outputs: APK/AAB contents, R8
  configuration semantics, and lockfile format are compatibility surface.
  Lockfile format changes must keep loading previous versions.
- Keep changes focused, follow surrounding style (`cargo fmt` is
  enforced), and add tests for new behaviour — especially regressions.
- Update docs (`README.md`, `rbuild/README.md`, `plugins/README.md`) when
  user-visible behaviour changes.

## PR checklist

- [ ] `cargo fmt --check` and `cargo clippy -- -D warnings` clean
- [ ] Full test suite passes (`RBUILD_REQUIRE_IC_TESTS=1`)
- [ ] Relevant sample builds verified (`sample-app`, `hilt-app`, …)
- [ ] Docs updated if behaviour/flags changed

For security issues, please follow [`SECURITY.md`](SECURITY.md) instead
of opening a public PR/issue.
