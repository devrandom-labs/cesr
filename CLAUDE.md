# CLAUDE.md

This file provides guidance to Claude Code when working with code in this repository.

## Project Overview

The repository is a Cargo workspace of five published crates providing CESR (Composable Event Streaming Representation) and KERI (Key Event Receipt Infrastructure) primitives. Every crate is no_std/WASM-capable: each compiles for `wasm32-unknown-unknown` and for no_std targets when the right features are selected.

The lineage: what began as six separate crates was consolidated into one feature-gated crate, then (the #192 split, **complete** as of 2026-07-17) re-carved into per-responsibility crates along the CESR/KERI layer boundary. `cesr` is the CESR substrate; the KERI vocabulary, codec, and stream framing are their own crates.

## Crates

| Crate         | Package        | Import as     | Contents                                            | Depends on                        |
|---------------|----------------|---------------|-----------------------------------------------------|-----------------------------------|
| `cesr`        | `cesr-rs`      | `cesr`        | `b64` + `core` + `crypto` — the CESR primitive substrate (alphabet, code tables, version grammar, key math) | —              |
| `cesr-stream` | `cesr-stream`  | `cesr_stream` | stream framing: counters, groups, cold-start, `TextStream`, `MessageFramer`; typed binary messages open | `cesr`          |
| `keri-events` | `keri-events`  | `keri_events` | KERI vocabulary: events, seals, thresholds, `Identifier`, `Toad` (pure data, no serialization) | `cesr` |
| `keri-codec`  | `keri-codec`   | `keri_codec`  | events ↔ canonical JSON, SAID, `EventMessage::parse` / `frame_v1` | `cesr`, `cesr-stream`, `keri-events` |
| `keri-rs`     | `keri-rs`      | `keri`        | sans-io KERI core (fold, key-state)                 | `cesr`, `keri-events`; `keri-codec` behind `wire` |

Within `cesr`, `b64`/`core`/`crypto` remain feature-gated (`b64` pulls `alloc`; `core` pulls `b64`; `crypto` pulls `core`). The `keri-codec` → `cesr-stream` + `keri-events` dependency is load-bearing since spine phase 2: `keri_codec::EventMessage::parse` is the end-to-end read entry point (wire bytes → `cesr_stream` framing → `keri_codec` body codec → typed event + attached signatures + remainder). `keri-rs` consumes `keri-codec` behind its opt-in `wire` feature.

Per-crate API redesign (the poor module APIs the split exposed) is #193 — this split was mechanical, changing paths only.

Environment features:

- `std` (default) — enables the standard library and threads/OS-RNG across all dependencies.
- `alloc` — enables heap allocation without `std`; required by the useful `cesr-rs` modules and by `cesr-stream`, `keri-events`, and `keri-codec`. `keri-rs` enables allocation in its core dependencies even without an explicit feature.

Extra capability features:

- `keri-events` constituent-field constructors (`new_unchecked`) exist only under `cfg(test)` or the `test-utils` feature; production code uses the checked constructors, and `compile_fail` doctests prove the unchecked ones are absent without `test-utils`. Checked wire construction belongs to `keri-codec`.
- `test-utils` — test-only escape hatches (`new_unchecked`, etc.) for tests that forge law-violating events; never enable it in a production dependency.

`cesr-rs` defaults to `["std", "core", "b64"]`; the other four crates default to
`["std"]`. `keri-rs` defaults to a sans-I/O core without the `wire` dependency.
The supported standalone host/WASM profiles are compiled in isolated consumer
manifests by `scripts/check_feature_matrix.py`; see the
[matrix evidence](docs/audits/2026-09-30-a17-matrix.md).

## ACTIVE DEVELOPMENT — API MAY CHANGE (pre-1.0)

**The API freeze is lifted.** cesr is in active development toward parity with the
current `keripy` reference implementation, with zero-copy and performance as
first-class goals. The public surface is **not** frozen: signatures, types,
trait shapes, and internal representations may be redesigned where it improves
correctness, ergonomics, or performance.

You may:
- **Change** signatures, rename types, restructure modules, alter error variants.
- **Add** new code tables, types, functions, trait impls, modules, examples.
- **Refactor** internals for zero-copy / performance, including breaking changes.

Discipline that still holds (these are quality rules, not a freeze):
- **Breaking changes are allowed but never accidental.** A breaking change must be
  intentional and called out in the PR description and `CHANGELOG`.
- While `0.x`, a breaking change is a **MINOR** bump (SemVer 0.x convention); see
  [Versioning](#versioning). Don't break the API as a side effect of an unrelated
  change — scope it.
- Every change still passes the full gate (`nix flake check`) and the
  [Mandatory Rules](#mandatory-rules) below: no panics on untrusted input, no
  `unwrap`/`expect` in production, no_std/WASM stays green, tests cover new behavior.
- Prefer additive evolution where it costs nothing; reach for a breaking change
  when it genuinely buys correctness, DevX, or performance.

When a change is large or reshapes a public contract, note it in the PR so reviewers
(and downstream consumers pinning a tag) see it coming.

## Build & Verification

**Prerequisites:** Nix with flakes enabled. Enter the dev shell once with `nix develop` (or `direnv allow`); all tools (`cargo`, `cargo-nextest`, `taplo`, `cargo-deny`, `cargo-audit`, `actionlint`) are provided by the flake.

**The single gate:**

```bash
nix flake check
```

This runs, in order:

- `clippy` (god-level — see [Clippy policy](#clippy-policy))
- `rustfmt` check
- `taplo` TOML format check
- `cargo audit`
- `cargo deny`
- `cargo nextest` on the all-features workspace profile; isolated consumer
  checks cover the declared standalone feature profiles
- `cargo test --doc` (doctest examples)
- `cesr-wasm` — compiles the five crates and independent feature consumers for
  `wasm32-unknown-unknown`, plus the direct-mode wire example (compile-only)
- `cesr-nostd` — compiles no_std + alloc profiles and independent host feature
  consumers (compile-only)
- `cesr-version-owner` — spine tripwire: version-string wire grammar exists only in `crates/cesr/src/core/version.rs`; fails on grammar tokens (`KERI10`, `b"JSON"`, …) in any other production source
- `cesr-fn-ratchet` — spine tripwire: per-module free `pub fn` counts may only go down; budgets and the counting rule live in `free-fn-budget.toml` (lower a budget when a count drops, never raise one)

`nix flake check` is the ONLY command to run before committing or pushing. Do not short-circuit with raw `cargo` commands — those miss the TOML, audit, deny, wasm, and no_std checks.

**Useful shortcuts:**

```bash
# Run a specific named check
nix build '.#checks.aarch64-darwin.<check-name>'

# Run any tool inside the nix shell without entering it
nix develop --command bash -c "<command>"

# Build (fast sanity check, not the gate)
nix develop --command cargo build

# Run tests directly (nextest only, no other checks)
nix develop --command cargo nextest run

# Format Rust code
nix develop --command cargo fmt

# Format TOML files
nix develop --command taplo fmt
```

**Toolchain:** pinned stable `1.95.0` in `rust-toolchain.toml`. No nightly features. The crate carries no `#![feature(...)]` gates. Bump `channel` and `rust-version` in `Cargo.toml` in lockstep.

## Import Style — MANDATORY

These rules apply to all production code (`src/` directories). Test modules (`#[cfg(test)]`) are exempt.

1. **NO inline `use` inside functions, methods, or impl blocks.** All imports go at the top of the file. If names collide, use `as` aliases:

   ```rust
   // GOOD — top of file with aliases
   use ed25519_dalek::Signature as Ed25519Sig;
   use k256::ecdsa::Signature as K256Sig;

   // BAD — inline use inside function body
   fn verify_ed25519() {
       use ed25519_dalek::Signature; // NEVER DO THIS
   }
   ```

2. **NO fully-qualified paths to construct types.** Import the type at the top of the file, then use its short name:

   ```rust
   // GOOD
   use crate::error::SignatureError;
   fn foo() -> SignatureError { SignatureError::SomeVariant }

   // BAD — fully-qualified inline
   fn foo() -> crate::error::SignatureError { crate::error::SignatureError::SomeVariant }
   ```

3. `super::` in submodules and `Self::` in impl blocks are fine.

Hooks in `.githooks/` enforce these rules at commit time.

## Naming Conventions

- Functions are `verb_noun`; the owning module is the domain qualifier — no
  redundant `b64_`/`_b64` affixes inside `b64`. Codec pairs are
  `encode_<x>` / `decode_<x>` (e.g. `b64::encode_int` / `b64::decode_int`).
- One error enum per module domain. When two modules would otherwise share an
  error name, prefix with the domain (e.g. `IndexerParseError`).

## Clippy Policy

Shared rule (see the global CLAUDE.md): the `[lints.clippy]` table in `Cargo.toml` is the law — `all` + `pedantic` + `nursery` at `deny` plus the restriction suite. Never relax lint levels or change `clippy.toml`/`[lints]` without explicit user approval; every `#[allow]` carries a `reason`, on specific items only. The same goes for the comments policy: self-documenting code, comments only for the why.

## Error Handling

- `thiserror` for error enums, **including error unions**. When an operation can fail
  in two or more distinct domains, model the union as a dedicated `thiserror` enum with
  one `#[from]` variant per source error (e.g.
  `MatterBuildError { Parsing(#[from] ParsingError), Validation(#[from] ValidationError) }`).
  `#[from]` keeps `?` propagation ergonomic and preserves the source chain; prefer
  `#[error(transparent)]` on a variant that simply forwards to its source's `Display`.
- A single-domain fallible operation returns its **bare** error type — never wrap a lone
  error in a union type.
- In tests, match the error enum directly (`matches!(e, MatterBuildError::Parsing(_))` or a
  `let ... else` bind) and assert the specific variant — do not stringify.
- Name a union enum after its operation/domain, following the one-error-enum-per-module
  convention (`MatterBuildError`, `VerificationError`).

> Historical note: the crate previously used `terrors::OneOf<(E1, E2, ...)>` for error
> unions. It was removed in #33 (error-ergonomics pass) in favour of the `thiserror`-enum
> convention above, which is matchable without a runtime downcast and drops a dependency.
> Do **not** reintroduce `terrors`.

## Mandatory Rules

### Shared devrandom rules (EXTREMELY IMPORTANT)

The shared devrandom engineering rules — **Facts Only, Arithmetic Safety, Error Handling, API Design, Functional-First/Allocate-Last style, Test Quality, Clippy policy, shared conventions** — apply here in full; canonical text lives in the user-global `~/.claude/CLAUDE.md` ("Engineering rules — EXTREMELY IMPORTANT"). They were originally ported from nexus, where each earned its place by catching a real bug. Storage-adapter rules (database atomicity, adapter concurrency) do not apply — cesr is a pure primitives crate.

cesr-specific addenda:

- **Facts:** the CESR/KERI wire formats are specified — when in doubt, read the spec or the `keripy` reference implementation, don't invent.
- **Errors:** adding or changing an error variant on a public enum is a breaking change — allowed during active development, but call it out in the PR and the `CHANGELOG` (see [Active Development](#active-development--api-may-change-pre-10)).
- **Style:** borrow-before-own matters doubly in no_std/`alloc` contexts where every allocation is a feature-gated cost. Import placement is additionally enforced by the commit hooks — see [Import Style](#import-style--mandatory).

### 6. Testing — Categories First

Every new feature MUST include tests in these cross-cutting categories before reaching for narrower per-function tests:

1. **Round-trip / sequence tests** — encode → decode → re-encode stability, and multi-step interactions on the same value, not just operations in isolation. For codecs this is the single highest-value category: `decode(encode(x)) == x` and `encode(decode(bytes)) == bytes`.
2. **Defensive boundary tests** — feed each module inputs that violate its upstream module's guarantees: truncated frames, oversize lengths, invalid code points, non-UTF-8 where text is expected. A parser must reject these as typed errors, never panic.
3. **Cross-feature-combination tests** — test behavior in the profiles that expose it. The main Nextest run uses all features; `cesr-nostd` and `cesr-wasm` independently compile the declared standalone profiles. They do not prove every possible feature combination or execute WASM code.
4. **Property-based tests** (`proptest`) — with ranges that include boundaries: `0`, `1`, `MAX-1`, `MAX`, and for byte strings empty / max-length / max-length+1.

### 7. Test Quality

Shared rule — every test must satisfy all of the test-quality requirements in the global CLAUDE.md (calls the actual SUT, can actually fail, asserts the specific value, bug-probes fail while the bug exists, one canonical location per invariant).

## Key Conventions

- **Edition & toolchain**: Rust edition 2024; pinned **stable** `1.95.0` in `rust-toolchain.toml` — the single source of truth for both rustup users and the Nix flake (consumed via fenix `fromToolchainFile`). **No nightly**; the crate carries no `#![feature(...)]` gates. When bumping Rust, bump `channel` in `rust-toolchain.toml` and `rust-version` in `Cargo.toml` together.
- **Five-crate workspace under `crates/`.** The repo is a Cargo workspace whose published
  members all live in `crates/`: `crates/cesr` (`cesr-rs`), `crates/cesr-stream`,
  `crates/keri-events`, `crates/keri-codec`, and `crates/keri` (`keri-rs`, the sans-io
  KERI core). See the [Crates](#crates) table for the layer split. Unlike nexus, there is
  **no** `cargo-hakari` workspace-hack yet. Members version independently (cesr-rs can sit
  frozen while others churn). Shared config — `[workspace.package]`,
  `[workspace.dependencies]`, `[workspace.lints]` — lives in the root virtual manifest; the
  fuzz crates (`fuzz/`, `fuzz-common/`, `fuzz-afl/`) stay at the repo root as isolated
  (non-member) workspaces, depending on the crates via `path = "../crates/<name>"`.
- **Strict clippy**: see the [Clippy Policy](#clippy-policy) section — `all` + `pedantic` + `nursery` denied, plus the restriction suite. The `[lints]` table is the law; never relax it without approval.
- **Commit style**: conventional commits (`feat:`, `fix:`, `docs:`, `refactor:`, `chore:`, `ci:`) — release-plz derives version bumps from them, so a `feat:`/`fix:` on `src/**` cuts a release while `docs:`/`chore:` do not.
- **Dual license**: MIT OR Apache-2.0.
- **CI is the Nix flake** — `nix flake check` is the only gate (clippy, fmt, taplo, audit, deny, nextest, doctest, wasm build, no_std build). See [Build & Verification](#build--verification).

## Versioning

Consumers select a published crate and its current features, pinning the
version they have validated:

```toml
cesr = { package = "cesr-rs", version = "0.12", features = ["crypto"] }
keri-codec = { version = "0.10" }
```

The crates are `0.x` and under [active development](#active-development--api-may-change-pre-10). Following the SemVer `0.x` convention, a **breaking** change bumps the **MINOR** version (`0.11 → 0.12`) and a backward-compatible change bumps **PATCH** (`0.11.1 → 0.11.2`). Breaking changes are documented in each crate's `CHANGELOG`. The `1.0.0` line will be the first API-stability commitment.
