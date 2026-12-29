# Security Policy

## Supported versions

Only the latest release series receives security fixes.

| Version | Supported |
|---|---|
| 1.2.x (latest) | ✅ |
| < 1.2 | ❌ |

## Reporting a vulnerability

Please report vulnerabilities privately via GitHub's vulnerability reporting:
<https://github.com/Aeroflash-r1/Rbuilt-tools/security/advisories/new>
(or the **Security → Report a vulnerability** tab on the repository).

Please include: affected version/commit, platform, a minimal reproduction
(input project/toml, exact command line), and the impact you observed.
Best-effort response targets: acknowledgement within 7 days, triage and a
fix or mitigation plan as soon as practical. Please do not open a public
issue for security problems, and do not attach private keystores/passwords
to reports.

## Trust model (what rbuild does and does not assume)

rbuild's security posture, in brief:

- **Project files are untrusted until you opt in.** Building an untrusted
  project must not execute its shell commands. All project-defined exec
  surfaces — workspace/module `[hooks]` in `rbuild.toml`, shell
  `bytecode_transforms`, and project-local plugin packs
  (`<project>/plugins/`) — are skipped unless you pass `--allow-hooks`
  (or `RBUILD_ALLOW_HOOKS=1`). The built-in `hilt` transform is pure Rust
  and always allowed. Packs installed under `~/.config/rbuild/plugins` or
  `$RBUILD_PLUGINS_DIR` are trusted by definition: only install packs from
  sources you trust there.
- **Dependencies are checksum-verified when possible.** Downloads are
  checked against Gradle `.module` metadata checksums or repository
  `.sha256`/`.sha1` sidecars; `rbuild.lock` records provenance per
  artifact. Artifacts with no verifiable checksum are warned about loudly
  and can be rejected outright with `--require-checksums`
  (`RBUILD_REQUIRE_CHECKSUMS=1`). Note a checksum proves an artifact matches
  what the repository published — repository operators are still trusted
  for the artifacts they publish.
- **AAR/ZIP extraction is in-process and allowlisted** (own ZIP reader +
  pure-Rust DEFLATE): only `classes.jar`, `libs/*.jar`, `res/`, `R.txt`,
  `proguard.txt`, `assets/`, `jni/`, and `AndroidManifest.xml` are
  extracted, entry names are validated against traversal, and CRC-32 is
  verified. rbuild does not shell out to `unzip`/`jar xf` for archives.
- **Remote CAS = trusted builder.** `--remote-cache` requires HTTPS
  (plain HTTP only for loopback). Pulled entries are verified against a
  SHA-256 manifest, but the manifest comes from the same remote, so a
  compromised cache can serve self-consistent malicious entries. Only use
  remote caches you trust to build your code.
- **Local daemons** (Kotlin/D8/KSP) listen on loopback only; their auth token
  is passed over stdin (never argv/`/proc/<pid>/cmdline`) and stored in an
  owner-only (`0600`) state file.
- **Releases** are built by GitHub Actions, carry `SHA256SUMS`, and have
  build-provenance attestations. Verify downloads against `SHA256SUMS`
  before installing, and prefer the pinned-version install commands in the
  README over floating `latest` URLs.

Out of scope: malicious compiler plugins/KSP processors/dependencies you
explicitly configure (they are code execution by design), a compromised
Android SDK/JDK/kotlinc on your machine, and malicious input projects when
you pass `--allow-hooks`.
