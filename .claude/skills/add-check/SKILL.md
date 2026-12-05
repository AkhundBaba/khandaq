---
name: add-check
description: Add a new read-only security posture check to Al-Khandaq end to end - CheckMeta, probe, pure classification logic, registration, framework mapping, remedy, strings in English, Dari and Pashto, and tests.
---

# Add a posture check

Worked example to copy: `crates/khandaq-network/src/hosts.rs` (`net.hosts.redirects`)
and its registration in `crates/khandaq-network/src/lib.rs`. Read both first.

1. **Decide the id and crate.** Dotted, lowercase, stable forever: `<domain>.<topic>.<what>`
   (`net.hosts.redirects`). Domain crates: `khandaq-os` (`os.`), `-network` (`net.`),
   `-software` (`sw.`), `-hardware`/`-devices` (`hw.`), `-remote`, `-av` (`av.`). A check is
   read-only; if it must change something, that is an `Action`, a separate task.
2. **Write the check** in a new module of that crate. Build a `khandaq_core::CheckMeta`
   (`id`, `title`, `domain`, `targets`, `severity`, `description`, `requires_admin`,
   `interval`). `targets` picks platforms (`Targets::WINDOWS`, `LINUX`, `MACOS`, `ALL`, ...);
   the runner skips the rest. If the crate has a helper such as `NetCheck` use it, else
   implement `khandaq_core::Check` (`meta()` and `run(&CheckContext) -> Result<Vec<Finding>, CheckError>`).
3. **Split logic from probing.** A plain function takes parsed input and returns findings
   (`meta.pass/warn/fail/not_applicable/error(text)`); a thin `#[cfg(windows)]`/linux/macos probe
   only gathers raw state. Other platforms return `not_applicable` or are excluded by `targets`.
4. **Register** it in the crate's `checks()`. For a brand-new crate, add `checks.extend(...)` in
   `crates/khandaq-agent/src/registry.rs` and the dependency in the agent's `Cargo.toml`.
5. **Give every finding a translatable key**: chain `.key("sum.<id>.<case>", &[("name", value)])`
   on each finding. The English text is fallback only.
6. **Map it** in `crates/khandaq-core/src/frameworks.rs` (`m("<id>", NO_E8, NONE, &["T1xxx"])`,
   ATT&CK ids; baselines must start with a known source such as `CIS ` or `Microsoft `) and make sure a
   `controls.rs` prefix rule covers the id's prefix. If a person can act on a failure, add its
   remedy in `crates/khandaq-core/src/remedies.rs` (Linux advice-only checks go in `LINUX_ADVICE`).
7. **Strings in all three languages**, in `crates/khandaq-app/ui/i18n/{en,fa-AF,ps}.json`:
   `check.<id>` (title), every `sum.<id>.*` key (plural `_one` forms when a `{n}` is shown),
   `rem.<id>[.<variant>]` if you added a remedy. Same keys, same placeholders, same order.
   Follow the `add-translation` skill.
8. **Unit-test the pure logic** with fixed inputs in the module's `#[cfg(test)]` block (see the tests
   at the bottom of `hosts.rs`). Neutral names and paths only.
9. **Run**:
   - `cargo test -p <crate> --locked`
   - `cargo test -p khandaq-core --locked` (framework mapping and `tests/i18n_coverage.rs`: missing key, wrong placeholder or untranslated text fails here)
   - `cargo test -p khandaq-agent --locked` (the registry knows every check title)
   - `cargo test -p khandaq-app --locked`
   - `cargo fmt --all --check` and `cargo clippy --workspace --all-targets --locked -- -D warnings`
10. **Docs**: mention the check in `docs/features.md` / `CHANGELOG.md` if user-visible. Any new network
    access needs the connection registry update described in `AGENTS.md`.
