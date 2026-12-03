# Contributing to Al-Khandaq

Report reproducible bugs, improve documentation and translations, add focused
tests, or propose code and detection rules. Discuss substantial features before
implementation so maintainers can assess fit. Read [GOVERNANCE.md](GOVERNANCE.md)
for project roles and decisions.

## Security and privacy

Report vulnerabilities privately through [SECURITY.md](SECURITY.md). Do not place
credentials, customer data, real diagnostic bundles or malware samples in public
issues or pull requests. Use synthetic examples and authorised test systems.

## Contribution rights and sign-off

The contribution process uses the Developer Certificate of Origin 1.1
in [DCO](DCO). Read it before certifying a contribution. You retain your copyright
and submit work under the license applicable to its files. The DCO does not transfer
copyright or give the company separate proprietary relicensing rights.

Confirm that you, and your employer where relevant, have the right to submit the
material. Identify external code, rules, datasets, fonts and other assets with
their source, version and license; preserve required notices. Coding-assistant
output still needs human review for correctness, provenance and licensing.

For new non-merge commits, add a sign-off using your Git author identity:

```sh
git commit -s
```

This adds a trailer such as:

```text
Signed-off-by: Your Name <you@example.com>
```

Every named co-author must also provide their own sign-off. Never certify on
someone else's behalf. Names and email addresses in commits and sign-offs become
part of the public record; choose your Git identity accordingly. A sign-off is a
certification, not a cryptographic signature.

For your latest unshared commit, a missing sign-off can be added with
`git commit --amend --signoff`. Coordinate history changes on shared branches.
Historical baseline commits are not retrospectively certified by this policy;
maintainers review any imported history and its provenance separately.

## Build and verification

Follow the platform prerequisites in [README.md](README.md) and the pinned Rust
toolchain in rust-toolchain.toml. Start with checks relevant to the change; CI also
expects:

```sh
cargo fmt --all --check
cargo build --workspace --all-targets --locked
cargo test --workspace --locked --no-fail-fast
cargo test --release --locked -p khandaq-licence --test release_trust
cargo clippy --workspace --all-targets --locked -- -D warnings
```

UI, packaging and fuzz checks live in .github/workflows/ci.yml and their respective
directories. Production signing keys, organisation keys and licensed fonts are
not needed for ordinary builds or tests. Licence tests generate their own keys.

Test privileged fixes and platform integration on disposable VMs or dedicated test
machines. Keep parser/decision tests deterministic and isolate live system calls.
Use neutral host names, accounts and fixture paths.

## CI for documentation changes

Changes limited to the named root documents (README, CONTRIBUTING, GOVERNANCE,
SECURITY, CODE_OF_CONDUCT, CHANGELOG, CONTRIBUTORS, AUTHORS and SUPPORT, all with
`.md` extensions) and ordinary `.md` files under `docs/` use a lightweight CI path.
CI checks document whitespace and UTF-8 text, tests its change classifier, and
still requires the DCO sign-off. Build, detection, service and installer steps are
skipped; matrix jobs use lightweight Ubuntu runners to preserve each required
per-platform check name. Required checks remain configured.

Any other path, mixed code/documentation changes, symlinks, executable documents,
or an empty diff runs the full suite. In particular, packaging documents, licence
files, dependency files, scripts and workflows are not on the documentation
allowlist. Pull requests are classified using the policy from the base branch;
a PR changing that policy cannot grant itself a skip. Classification failures
block the required `fmt` check. Manual CI runs always run the full suite.

## Pull requests

1. Work on a branch in your fork and keep the change focused.
2. Describe the problem, resulting behaviour and platforms affected.
3. Add meaningful regression coverage where appropriate and report checks run.
4. Explain new privileges, connections, dependencies or privacy changes.
5. Provide sign-offs and wait for independent maintainer review.

Stable check identifiers and supported interfaces need compatibility review.
Security checks remain read-only; state changes use the documented approval, audit
and rollback mechanisms. Keep relevant documentation and notices in step.
