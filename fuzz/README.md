# Fuzz targets

`cargo-fuzz` (libFuzzer) targets for every parser that reads bytes an
attacker can shape: files on disk, other users' registry values, feeds,
the IPC socket/pipe and the scan worker protocol. This crate is its own
workspace (`exclude = ["fuzz"]` at the root), so normal builds never touch it.

| Target | Parser |
|---|---|
| `sshd_config` | `sshd_config` with `Include`, `sshd -T` |
| `sudoers` | sudoers, passwd, group, PAM, authorized_keys, login.defs, faillock |
| `registry_values` | REG_MULTI_SZ lists, InstallDate, consent-store keys, Zone.Identifier |
| `osv_json` | OSV advisories, dpkg status |
| `kev_json` | CISA KEV catalog |
| `rule_bundle_zip` | YARA Forge pack zip, release JSON |
| `quarantine_sidecar` | quarantine item JSON |
| `winget_table` | winget console tables |
| `ipc_request` | IPC request lines (`khandaq_core::ipc::Request`) |
| `archive_unpack` | zip/OOXML/7z/CAB/ISO/OLE/OneNote unpacker, with its limits asserted |
| `worker_frames` | scan worker frames and results |

Seeds are in `corpus/<target>/`. Run (Linux, nightly):

```sh
cargo install cargo-fuzz --locked
cd fuzz
CARGO_TARGET_DIR=/tmp/kq-fuzz cargo +nightly fuzz run --target x86_64-unknown-linux-gnu --sanitizer none archive_unpack corpus/archive_unpack -- -max_total_time=60
```

CI runs every target for a short time (`.github/workflows/ci.yml`, job `fuzz`).
Crashes land in `fuzz/artifacts/<target>/`; add the input to the corpus
once fixed.
