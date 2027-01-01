# librouting Release Plan - 1.0 and beyond

This document is the canonical reference for the librouting versioning policy,
the API-freeze criteria that governed the move from 0.x to 1.0, the release
flow itself, and the post-1.0 governance rules. It is the source of truth that
the `.github/workflows/release.yml` workflow and the `STATUS.md` roadmap summary
both defer to.

The section 2 freeze criteria are preserved as historical reference, and section
4 carries the live post-1.0 rules.

The current state of the project against these criteria is captured in
[`STATUS.md`](STATUS.md); this document defines the criteria themselves.

---

## 1. Semver policy

librouting follows
[Cargo's semver interpretation](https://doc.rust-lang.org/cargo/reference/semver.html)
in the strict form the Rust ecosystem expects of a library:

| Change                                                                            | Bump                                                        |
| --------------------------------------------------------------------------------- | ----------------------------------------------------------- |
| Breaking change to a public Rust API (signature, type, trait, behaviour contract) | **major**                                                   |
| New public API (function, type, trait)                                            | **minor**                                                   |
| New feature flag, new protocol crate, new daemon flag                             | **minor**                                                   |
| Bug fix that does not change a documented public contract                         | **patch**                                                   |
| Wire-format / RFC-correctness fix that changes which messages are accepted        | **minor**                                                   |
| MSRV bump (minimum supported Rust version)                                        | **minor**, documented in the release notes                  |

The workspace `version` lives under `[workspace.package]` in `Cargo.toml`. A
bump is one PR - every crate shares the version number, every `lr-X = { path =
..., version = "<version>" }` line in `[workspace.dependencies]` shares the
bump.

### What is "public API" in librouting

The librouting public API has **three tiers**, each with a different stability
contract:

| Tier                                 | Surface                                                                                                                                                                                                            | Stability contract                                                                                                                                                                                                                                            |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **1 - Rust library API**             | `lr-core`, `lr-bgp`, `lr-ospf`, `lr-babel`, `lr-ldp`, `lr-bfd`, `lr-rib`, `lr-policy`, `lr-router`, `lr-damping`, `lr-mpls`, `lr-mrt`, `lr-bmp`, `lr-srv6`, `lr-osroute` - `pub` items reached from the crate root | Semver-tracked. Breaking changes are gated by a **major** bump and a release-notes entry.                                                                                                      |
| **2 - C ABI** (`lr-ffi`)             | `include/lr_ffi.h`, `include/librouting.hpp` - the `lr_*` symbols exported from `lr-ffi` and the `lr_router_t` / `lr_bytes_t` types                                                                                | **ABI-stable.** A breaking ABI change is a major version bump, because embedders (Go / Python / C / C++) compile against the published header. The `lr_abi_version()` accessor is bumped in lockstep.                                                          |
| **3 - Daemon flag + config surface** | `lr-daemon` CLI flags, the config schema (native `.lr` DSL in `templates/daemon.lr`; the TOML subset no longer loads - it survives only as the `config to-dsl` migration converter's input), the `lr:` extension directives, the `--api-socket` line protocol                                      | **Documented stability.** A flag can be renamed only across a minor bump and must be supported as a deprecated alias for at least one minor cycle. The `--api-socket` line protocol's existing commands are stable; new commands are additive. |

### What is **not** public API

- Internal modules reached only via `pub(crate)` or `pub(in ...)` are not part
  of the public API; they may change freely.
- `tests/`, `templates/`, `docs/`, `yang/` are not part of the public API - they
  are reference material that ships alongside the library.
- The exchange-plane surface (`--features exchange-plane`) is explicitly
  experimental; its wire format rides IANA experimental code points pending an
  RFC 7120 early allocation. Even after the 1.0 cut, the exchange-plane surface
  is **not** frozen - the feature flag exists for embedders that opt in.

---

## 2. Pre-1.0 freeze criteria - when can we cut 1.0.0?

A `1.0.0` tag is appropriate once **all** of the following are true. Each
criterion names the workflow that checks it, so a reviewer can verify it
directly.

### 2.1. RFC coverage at feature parity with the reference implementations

The capability tables in [`STATUS.md`](STATUS.md) must show `yes` for every RFC
the project considers in-scope at parity with BIRD 2.17.x and FRR 10.x. The
deliberately-out-of-scope items (BGPsec alone) must be enumerated as `no` with
rationale - no silent gaps. (`STATUS.md` uses `yes` / `partial` / `no` instead
of the check-mark / warning / cross glyphs so the table renders identically in
plain-text terminals and on GitHub.)

### 2.2. Cross-vendor interop verified in CI

Every protocol crate that ships a peer FSM must have at least one
`tests/interop/*.sh` lab that exchanges real traffic with a reference
implementation (BIRD / FRR / a real OSPFv3 daemon) in both directions. The
interop matrix in [`INTEROP.md`](INTEROP.md) must be the live `tests/interop/`
directory listing, not a curated subset.

### 2.3. Wire-level parity harness green

`lr parity-replay` must reproduce, byte-for-byte on the Loc-RIB, the output of
the reference implementation given the same captured wire stream - for at least
one capture per protocol family (BGP, OSPFv2, OSPFv3, Babel, LDP). The
documented normalizations in [`PARITY.md`](PARITY.md) are allowed; anything else
is a defect.

### 2.4. Cross-platform CI green

The CI matrix in `.github/workflows/ci.yml` must cover:

- **Linux** (x86_64, `ubuntu-latest`) - the full interop suite +
  kernel-gated tests.
- **Linux** (ARM64, aarch64) - covered two ways: the `cross` matrix
  job cross-builds `aarch64-unknown-linux-gnu` on every push, and the
  `arm-native` job runs `cargo nextest`, doctests and per-arch clippy
  natively on GitHub's first-party `ubuntu-24.04-arm` runner. Both are
  release-blocking; the runner label needs no third-party App, so it
  is always available.
- **macOS** (Apple Silicon, `macos-latest`) - `cargo build --workspace`,
  `cargo test --workspace`, `cargo clippy -D warnings`, moved to the
  nightly workflow (`macos-native`, `macos-interop`, `cross-macos-intel`)
  -- one daily pass covering the day's commits instead of a leg on
  every push. The native job is Apple Silicon only. Intel macOS is
  covered by the `cross-macos-intel` job, which cross-compiles
  `x86_64-apple-darwin` from the Apple Silicon runner (GitHub
  Actions retired the Intel `macos-13` runner pool, and the `lr-osroute` BSD
  backend is shared between Intel and Apple Silicon macOS, so a cross-build
  covers the Intel path). A macOS break therefore surfaces within a
  day instead of on the push that caused it; the release workflow
  still builds both macOS architectures on every tag.
- **Windows** (x86_64 MSVC and ARM64 MSVC) - `cargo build --workspace`,
  `cargo test --workspace`, `cargo clippy -D warnings`: the
  `cross-platform` matrix entry on `windows-latest` covers x86_64, and
  the `windows-arm-native` job covers the `windows-11-arm` runner
  (plus the two lr-vs-lr loopback labs).
- **RISC-V** (`riscv64gc`, Linux) - covered two ways: the `cross` matrix
  job cross-builds `riscv64gc-unknown-linux-gnu` on every push (always
  available, no third-party runner required), and the `riscv-native`
  job runs `cargo nextest`, doctests and per-arch clippy on real
  RISC-V hardware via the RISE Project's `ubuntu-24.04-riscv` runner.
  The cross-build is release-blocking; the native job is
  release-blocking only when the RISE GitHub App is installed on the
  repository - otherwise GitHub marks it "no runner found" and the
  cut proceeds.
- **IBM Power (ppc64le)** and **IBM Z (s390x)** (Linux) - covered two
  ways: the `cross` matrix job cross-builds
  `powerpc64le-unknown-linux-gnu` and `s390x-unknown-linux-gnu` on
  every push (always available, no third-party runner required), and
  the nightly `ibm-pz-native` job runs `cargo nextest`, doctests and
  per-arch clippy on the IBM Power-Z App runners
  (`ubuntu-26.04-s390x`, `ubuntu-26.04-ppc64le-p10` - the images the
  Power-Z service approved for this repository) - one daily pass
  covering the day's
  commits, per the Power-Z service's capacity arrangement. The
  cross-build is release-blocking; the nightly native
  job is checked at the cut but is exempt when no runner with the
  label is available - GitHub marks the matrix entry "no runner found"
  and the cut proceeds. s390x is the only big-endian target in the
  matrix; the wire-codec byte-order discipline is mechanically
  verified on real hardware every night.

Every entry above must be green on `main` at the cut commit (the
RISC-V native job is exempt when the RISE App is not installed; the
nightly `ibm-pz-native` matrix entries are exempt when no Power-Z
runner is enabled on the repository).

### 2.5. ABI version pinned

`lr_core::ABI_VERSION` and the C ABI accessor `lr_abi_version()` must be bumped
to a documented value, and the `lr-ffi` C header (`include/lr_ffi.h`) and C++
wrapper (`include/librouting.hpp`) must be regenerated from the same
`cargo build -p lr-ffi` run as the published binaries.

### 2.6. Documentation set complete

The following must all exist, be reviewed, and reference live code (not
aspirational features):

- `README.md` - project overview + quick-start
- `docs/README.md` - document index
- `docs/tutorial.md` - book-style tutorial (3 chapters, every snippet pinned by
  `crates/lr-tests/tests/tutorial_snippets.rs`)
- `docs/ARCHITECTURE.md` - layering + RIB pipeline + testing layout
- `docs/api/` - public Rust API tour, layer by layer (one file per
  crate; see [`docs/api/README.md`](api/README.md) for the index)
- `docs/lr-cli.md` - CLI user guide
- `docs/lr-cli-internals.md` - CLI internals / extension patterns
- `docs/RUNBOOK.md` - daemon lifecycle + runtime API + troubleshooting
- `docs/COMPAT.md` - BIRD / FRR compat layer
- `docs/PARITY.md` - behaviour knobs side-by-side
- `docs/INTEROP.md` - interop matrix + local reproduction
- `docs/RFC_MAP.md` - RFC-by-RFC coverage table
- `docs/STATUS.md` - implemented-vs-missing gap analysis
- `docs/ROADMAP.md` - the open-work list
- `docs/RELEASE-PLAN.md` - this document
- `docs/OS-INTEGRATION.md` - kernel backends per OS
- `docs/bindings/{c,cpp,go,python}.md` - per-language embedding guides
- `docs/examples/*.md` - per-scenario walkthroughs
- `docs/research/*.md` - research notes (BGP defects, exchange plane)
- `templates/daemon.lr` - commented reference configuration (native DSL;
  `daemon.toml` is the compat twin)
- `templates/README.md` - scaffolding templates
- `yang/*.yang` - standards-track YANG models

### 2.7. The 1.0 cut PR

One PR performs the cut:

- Update `Cargo.toml` to `version = "1.0.0"` (workspace).
- Bump `lr_core::ABI_VERSION` in `crates/lr-core/src/lib.rs` if the C ABI
  changed since the baseline tag; otherwise leave it.
- Regenerate `include/lr_ffi.h` and `include/librouting.hpp`.
- Run `cargo fmt`, `cargo clippy` and `cargo test` against the cut commit on
  Linux, macOS and Windows.
- Write the 1.0 release notes: the protocol coverage surface, the interop
  verification, and the out-of-scope items.

### 2.8. How each criterion is verified

| Criterion | Checked by |
| --- | --- |
| 2.1 RFC coverage | The capability tables in [`STATUS.md`](STATUS.md) |
| 2.2 Cross-vendor interop | The `interop` and `interop-auth` jobs in `.github/workflows/ci.yml`; `tests/lint_ci_wiring.sh` keeps every documented lab wired into a runner |
| 2.3 Wire-level parity | `tests/interop/parity.sh`, run by the `interop` job |
| 2.4 Cross-platform build and test | The `lint`, `unit-tests`, `cross`, `cross-platform`, `riscv-native`, `arm-native`, `windows-arm-native`, `msrv` and `coverage` jobs in ci.yml, plus the nightly `ibm-pz-native`, `macos-native`, `macos-interop` and `cross-macos-intel` jobs |
| 2.5 ABI version pinned | The `abi-freeze` job |
| 2.6 Documentation set | `tests/lint_docs.sh` and `tests/lint_interop_doc.sh`, run by the `lint` job |
| 2.7 The cut PR | The `publish-release` job in `.github/workflows/release.yml` |

The state of the project against these criteria is in [`STATUS.md`](STATUS.md).
Release history is in [`../CHANGELOG.md`](../CHANGELOG.md): commit hashes, dates
and per-release audit entries belong there, not here.

---

## 3. Release flow

### 3.1. Pre-release checks

Before tagging, on a clean checkout of `main`:

```sh
# Format + lint (every platform).
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings

# Full workspace test (Linux).
cargo test --workspace --all-features

# Build the release artifacts (mirrors the CI workflow).
cargo build --workspace --release --all-features
cargo build --release -p lr-ffi
```

The maintainer then runs the same shape on macOS and Windows. The CI matrix
already does this on push; the pre-release check guards against a runner-cache
hit.

### 3.2. Tagging

```sh
# Bump Cargo.toml's workspace version (one PR per release).
#   0.1.0 -> 0.2.0 (minor)
#   0.2.0 -> 0.2.1 (patch)
#   1.0.0 -> 1.0.1 (patch)
#   1.0.1 -> 1.1.0 (minor)
#   ...
git commit -m "release: vX.Y.Z"
git tag -a vX.Y.Z -m "librouting vX.Y.Z"
git push origin main
git push origin vX.Y.Z
```

The tag push triggers `.github/workflows/release.yml`:

1. **Build matrix** - Linux x86_64, Linux ARM64 (aarch64, native
   build on GitHub's `ubuntu-24.04-arm` runner), Linux RISC-V
   (`riscv64gc`, native build on the RISE Project's
   `ubuntu-24.04-riscv` runner), macOS Intel, macOS Apple Silicon,
   Windows x86_64, Windows ARM64 (native build on GitHub's
   `windows-11-arm` runner). Each entry builds the workspace in
   release mode and stages the platform's shared library, the static
   archive, the C and C++ headers, and the `lr`, `lr-daemon` and
   `lrctl` binaries into a tarball (or `.zip` on Windows). The RISC-V
   entry requires the RISE
   RISC-V Runners GitHub App to be installed on the repository; without
   it, the entry fails with "no runner found" and the cut proceeds only
   after the App is installed or the entry is removed. The ARM64
   entries need no App - GitHub hosts the runners for public
   repositories.
2. **SBOM generation** - runs `cargo cyclonedx --describe binaries
   --all-features --spec-version 1.5` and emits one CycloneDX 1.5
   JSON SBOM per shipped binary target (`lr`, `lr-daemon`, `lrctl`,
   `lr-ffi`). The job stages the SBOMs into
   `librouting-<binary>-<tag>.cdx.json` filenames, runs an inline
   JSON validation pass (`bomFormat`, `serialNumber`,
   `metadata.component` must all be present), and also bundles every
   per-binary SBOM into `librouting-sbom-<tag>.tar.gz`. The SBOM is
   the "what was in this release" record the supply-chain follow-ups
   ROADMAP entry names.
3. **Cosign keyless signing** - signs every release artifact (platform archives,
   SBOMs, standalone headers) with cosign keyless signing via GitHub Actions
   OIDC. The signing identity is the workflow's own OIDC token, anchored at the
   Sigstore Fulcio certificate authority and recorded in the Rekor transparency
   log. Each artifact gets a single DSSE `.bundle` file (cosign 2.x's
   recommended shape: signature + Fulcio certificate + Rekor entry in one file).
   The job runs an inline `cosign verify-blob` pass against the workflow's own
   OIDC identity before upload, so a broken bundle never reaches the GitHub
   Release. A consumer verifies with `cosign verify-blob --bundle <file>.bundle
   --certificate-identity-regexp
   'https://github.com/TES286-org/librouting/.github/workflows/release.yml@refs/tags/.*'
   --certificate-oidc-issuer https://token.actions.githubusercontent.com
   <file>`; no project-held key is needed.
4. **Publish job** - downloads every build artifact, the SBOM
   bundle, and the signature bundles, flattens them with the
   standalone headers, and creates a **draft** GitHub Release with
   auto-generated release notes and a body linking back to this
   document.

The release stays **draft** until the maintainer reviews the notes, fills in the
**Breaking changes** / **New features** / **Fixes** sections from the commit
log, and publishes.

### 3.3. After publish

- Record the release in [`../CHANGELOG.md`](../CHANGELOG.md), which is the
  release history. No other document carries a release entry.
- Open issues for any follow-up TODOs the release uncovered.
- If the release is a major bump (1.0.0, 2.0.0, ...), announce it and update the
  README compatibility matrix.

### 3.4. Hotfix flow

A patch release off a backport branch:

```sh
git checkout -b release/vX.Y.x vX.Y.Z
# cherry-pick the fix(es)
git cherry-pick <fix-commit>
# bump Cargo.toml to vX.Y.(Z+1)
git commit -am "release: vX.Y.(Z+1)"
git tag -a vX.Y.(Z+1) -m "librouting vX.Y.(Z+1)"
git push origin release/vX.Y.x
git push origin vX.Y.(Z+1)
```

The same `release.yml` runs on the tag push; the draft release is the same
shape.

---

## 4. Post-1.0 governance

### 4.1. Stability window

Once `1.0.0` is tagged, the **public Rust API** and the **C ABI** enter their
stability window. The rules in section 1 apply in their strict form: a breaking
change to either is a major-version bump.

**The 2.0 corrective window.** While the workspace stays on the 1.x
line and accumulates the corrective 2.0 changes, two CI gates run with
`continue-on-error: true` instead of blocking a merge: `cargo
semver-checks` for the `api-surface` job on push and nightly, and
`abi-freeze` for the additive-only comparison against the baseline tag.
The debt is recorded as the CHANGELOG's `BREAKING (2.0-window debt)`
entries: signature corrections on entry points whose shipped prototypes
were unusable or could not express the rule the entry point implements,
and removal of public items that never worked. Both gates return to
blocking at the `2.0.0` cut, the new tag becomes the `abi-freeze`
baseline, and the `release-cut` branch already skips them.

### 4.2. Deprecation policy

A public API that is being replaced may be marked `#[deprecated]` with a note
pointing at the replacement. A deprecated API stays for at least **one minor
cycle** (deprecated in 1.1, removed in 1.2 or later). A daemon flag renamed
under the same policy gets a deprecated alias that warns on startup.

### 4.3. New protocol crates

A new protocol crate (e.g. a future `lr-isis`) lands as a new minor version
(1.x.0). It must come with:

- A `STATUS.md` capability table for the new crate.
- An `RFC_MAP.md` entry per RFC implemented.
- At least one `tests/interop/*.sh` lab against a reference implementation.
- A `docs/bindings/`-style embedding guide if the crate adds a public API beyond
  what the existing crates cover.

### 4.4. Out-of-scope items

Items documented out of scope (BGPsec, NBMA and point-to-multipoint OSPF
interface types, OSPFv3 virtual links) stay out of scope unless a contributor
opens an issue with a concrete deployment scenario. Reopening one is a minor
version bump and a `STATUS.md` capability-table entry; the freeze covers the
existing surface.

---

## 5. Compatibility matrix

The reference implementations librouting is verified against:

| Reference | Version                                | Where (CI)                                                               |
| --------- | -------------------------------------- | ------------------------------------------------------------------------ |
| BIRD      | 2.x (Ubuntu LTS package + 2.17.x)      | `tests/interop/bird*.sh`, `compat_bird.sh`                               |
| FRR       | 10.x (and 8.1 on Ubuntu 22.04 runners) | `tests/interop/frr*.sh`, `compat_frr.sh`, `ldp_frr*.sh`, `ospf*_frr*.sh` |
| libyang   | (interop lab)                          | `tests/interop/yang.sh`                                                  |
| Linux     | 5.10+ (Ubuntu LTS), 6.8 (ubuntu-24.04) | kernel-gated tests, `tests/vm/run_vm.sh`                                 |

A BIRD or FRR major version bump that introduces a behaviour change is a
`PARITY.md` update + (if the change is observable on the wire) an interop lab
refresh. The version range is documented in [`PARITY.md`](PARITY.md); this
document only commits to "CI runs against the latest Ubuntu LTS package + a
maintained recent release."
