# Contributing to O3K Rust

O3K Rust is issue-driven and specification-first. Human contributors and LLM agents follow the same acceptance rules.

## Before starting

1. Choose or create one GitHub issue.
2. Read `AGENTS.md` and the linked ADR/spec documents.
3. Confirm the issue has explicit acceptance criteria, tests, non-goals, and provenance restrictions.
4. Discuss public contract or architecture changes before implementation.

## Toolchain

O3K pins Rust `1.97.1` in `rust-toolchain.toml`, matching
`rust-version = "1.97.1"` in `Cargo.toml`. Use [rustup](https://rustup.rs/) so
running Cargo in the repository selects the pinned toolchain and installs the
required `clippy`, `rustfmt`, and `llvm-tools-preview` components automatically.
Non-rustup package-manager toolchains ignore `rust-toolchain.toml` and can
silently use a different compiler. Verify before contributing:

```bash
rustup show
rustc --version  # must start with "rustc 1.97.1 "
```

## Platforms and development expectations

- Linux is required for production/runtime operation, privileged host
  integration, and real-host tests, including libvirt/KVM, LVM/iSCSI/tgt, and
  TestLab/edge qualification providers.
- Linux-only production security and storage boundaries fail closed on other
  Unix targets instead of silently bypassing checks:
  `o3k_store::StoreAccessLock` acquisition (including read-only and owner-bound
  acquisition) returns `io::ErrorKind::Unsupported` without creating lock or
  directory state; `SCM_RIGHTS` descriptor handoff and receive-handoff return
  `Unsupported`; `o3kd` startup authority/recovery preflights and the
  `o3k` doctor/upgrade/rollback and `enrollment-credential` operator paths
  refuse non-Linux execution; `o3k-enrollment-issuer` CA/enrollment operations
  refuse non-Linux before CA creation or export; and the `o3k` backup/restore
  CLI commands and backup control channel are compiled only on Linux.
  The compute runtime's process-ownership, liveness, and signaling helpers also
  fail closed without Linux `/proc`/pidfd support.
- Non-Linux Unix workstations such as macOS are supported for workspace
  compilation and targeted portable/refusal unit tests only, not as a
  production runtime or real-host profile. CI on `macos-latest` runs
  `cargo check --workspace --all-targets --locked`,
  `cargo test -p o3k-store --lib access_lock --locked`, and targeted
  non-Linux fail-closed tests for the daemon, operator, enrollment-issuer,
  compute-process, and enrollment boundaries. Before running locally, install
  the native prerequisites with
  `brew install cmake protobuf pkg-config openssl@3` and add
  `$(brew --prefix openssl@3)/lib/pkgconfig` to `PKG_CONFIG_PATH`.

## Pull requests

- Keep one logical issue per PR.
- Add tests before or with implementation.
- Update contracts, specs, and compatibility evidence when behavior changes.
- Record AI tools and material task instructions in the PR template.
- Link public compatibility sources.
- Do not include non-public code, internal documents, credentials, production data, or generated files without committed source contracts.

## Required checks

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
```

## Commit and review expectations

Commits should be small, descriptive, and reviewable. Architecture, security, licensing, cryptography, authentication, authorization, provider-destructive operations, protobuf breaking changes, and `unsafe` code require explicit human maintainer review.

## Licensing

Unless explicitly marked otherwise, contributions intentionally submitted for inclusion are accepted under Apache-2.0 as described by section 5 of the license. Contributors must have the right to submit their work.
