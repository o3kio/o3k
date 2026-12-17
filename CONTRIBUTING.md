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

- Linux is required for privileged host integration and real-host tests,
  including libvirt/KVM, LVM/iSCSI/tgt, and TestLab/edge qualification
  providers.
- The workspace must type-check on non-Linux Unix workstations such as macOS so
  the portable SQLite/simulated profile remains usable for development. CI
  runs `cargo check --workspace --all-targets --locked` on `macos-latest`.
  Before running the check locally, install its native prerequisites with
  `brew install cmake protobuf pkg-config openssl@3` and add `$(brew --prefix
  openssl@3)/lib/pkgconfig` to `PKG_CONFIG_PATH`. Contributors on macOS can run
  that check plus portable unit tests that do not require Linux-only or
  privileged host facilities.
- Local store-lock acquisition (`o3k_store::StoreAccessLock`) uses portable
  POSIX `openat`, `fstat`, `statat`, and `flock`. Linux-only capabilities remain
  Linux-only and fail closed on other Unix targets: `SCM_RIGHTS` descriptor
  handoff returns `io::ErrorKind::Unsupported`, and the backup control channel
  and backup/restore/recovery operator paths that depend on it are compiled
  only on Linux.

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
