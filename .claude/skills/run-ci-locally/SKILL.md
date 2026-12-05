---
name: run-ci-locally
description: Run the checks CI runs for Al-Khandaq (fmt, build, test, clippy, UI tests, helper-script tests) on your own machine before opening a PR. Use before committing or when CI fails.
---

# Run CI locally

Source of truth: `.github/workflows/ci.yml`. Run from the repo root. On Windows
use `python` where CI says `python3`; use Git Bash or PowerShell.

1. Optional, keeps `target/` small like CI: set `CARGO_PROFILE_DEV_DEBUG=line-tables-only`.
2. Format (fast, fix with `cargo fmt --all`):
   `cargo fmt --all --check` and `cd fuzz && cargo fmt --all --check`.
3. Narrow first: `cargo test -p <crate> --locked` for the crate you changed.
4. Full gate (slow; run in the background, read only the failures):
   - `cargo build --workspace --all-targets --locked`
   - `cargo test --workspace --locked --no-fail-fast`
   - `cargo test --release --locked -p khandaq-licence --test release_trust`
   - `cargo clippy --workspace --all-targets --locked -- -D warnings`
5. Scripts and UI:
   - `node --test crates/khandaq-app/tests-js/*.test.mjs`
   - `python3 -m unittest discover -s tools -p 'test_*.py' -v`
   - if you touched `packaging/` or `crates/khandaq-publish/scripts`: the `unittest discover` lines in the `publish-scripts` job.
6. Only when relevant: detection eval (`cargo test --release --locked -p khandaq-av --test detect_eval`),
   notices (`python3 -I crates/khandaq-app/licenses/gen_licenses.py` after `Cargo.lock` changes, then commit the output),
   `cargo deny check`, `cargo audit`.
7. Never run `#[ignore]` tests, installer scripts or service install on your own machine; they need a disposable VM and run in CI.

Report which commands passed in the PR description. A failing `fmt`, clippy
warning, or missing translation is yours to fix, not to silence.
