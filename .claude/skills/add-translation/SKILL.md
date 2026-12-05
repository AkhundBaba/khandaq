---
name: add-translation
description: Add or change a user-visible string in Al-Khandaq in English, Dari (fa-AF) and Pashto (ps) together, in the right file, with the placeholders and tests intact.
---

# Add a translation

Every user-visible string ships in all three languages in one change.

1. Pick the surface and its files:
   - Desktop app, findings, remedies, app tray menu: `crates/khandaq-app/ui/i18n/{en,fa-AF,ps}.json` (flat key/value maps, ~3,400 keys each).
   - Standalone tray: `crates/khandaq-tray/src/i18n.rs` (Rust tables).
   - Fleet console: `crates/khandaq-fleet/assets/i18n/{en,fa-AF,ps}.json`.
2. Choose the key. Reuse the existing prefix pattern: `check.<check id>`, `sum.<check id>.<case>`, `rem.<check id>[.<variant>]`, `privacy.conn.<id>.*`, screen strings by screen name. Look at neighbouring keys first.
3. Add the same key to all three files in the same position (the files are kept in the same order). Keep every `{placeholder}` and `` `code` `` span exactly as in English. Plurals: `key` plus `key_one` (and other forms where the language needs them), as `ui/js/i18n.js` explains.
4. Translate to Afghan Dari and Pashto, not Iranian Persian. Read `crates/khandaq-app/ui/i18n/REVIEW.md` first: preferred words, forbidden letters (no Arabic kaf ك or yeh ي in either file; no گ in Pashto), brand strings copied verbatim, product name `الخندق`. If you are not confident, still add your best translation and say in the PR that it is machine-made and needs native review. Never leave English text in `fa-AF.json` or `ps.json` (the i18n tests detect untranslated text).
5. Test:
   - `cargo test -p khandaq-core --test i18n_coverage --locked` (check titles, summaries, remedies in every language)
   - `cargo test -p khandaq-app --locked` (same keys and placeholders in all three, character rules)
   - `cargo test -p khandaq-tray --locked` if you touched the tray
   - `node --test crates/khandaq-app/tests-js/*.test.mjs`
6. Do not edit `docs/` review spreadsheets by hand; reviewers regenerate them with `node crates/khandaq-app/tools/translation-review.mjs`.
