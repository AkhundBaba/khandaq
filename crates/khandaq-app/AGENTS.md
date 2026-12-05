# khandaq-app (desktop app) rules

Applies on top of the root `AGENTS.md`. Tauri 2 shell in `src/`, UI in `ui/`
(plain JavaScript modules, no bundler, no npm packages).

- The app never changes the machine itself; it talks to the local agent. Keep
  it that way. `khandaq-app --demo` serves `fixtures/status.json` for UI work
  without an agent: `cargo run -p khandaq-app -- --demo`.
- Build DOM with `h()` from `ui/js/dom.js`. Text goes in as text nodes; never
  use `innerHTML`. The CSP in `tauri.conf.json` is deliberate; do not loosen it
  and do not load remote scripts, fonts or images.
- Every string comes from `t("key")` and exists in `ui/i18n/{en,fa-AF,ps}.json`
  together (same keys, same `{placeholders}`). Pashto and Dari are right-to-left:
  use logical CSS properties (`margin-inline-start`, not `margin-left`).
  See `ui/i18n/REVIEW.md`.
- UI tests: `node --test crates/khandaq-app/tests-js/*.test.mjs` (Node 20+, a
  small DOM shim in `tests-js/dom-shim.mjs`). Redraws must keep focus and typed
  input. Contrast, accessibility and overflow checks live in the same folder
  and in `tools/`. Keep keyboard and screen-reader behaviour working
  (`docs/accessibility.md`).
- A new network call from the app needs a connection-registry entry; see the
  root file.
