# Screenshots

The desktop app with the built-in demo data (keyless, "free for personal use" state), taken on
2026-11-19 from the final 1.0 UI (after the launch polish round). Every screen comes in three languages and two themes, at
1280 x 768 inside the same window frame on a 1360 x 880 canvas:

| File name | Language | Theme |
|---|---|---|
| `<screen>.png` | English | dark |
| `<screen>-light.png` | English | light |
| `<screen>-ps.png`, `<screen>-ps-light.png` | Pashto (right to left) | dark, light |
| `<screen>-fa-AF.png`, `<screen>-fa-AF-light.png` | Dari (right to left) | dark, light |

Screens: `overview`, `findings`, `protection`, `updates`, `settings`, `firstrun`, `privacy` and
`about` in simple mode (what a new install shows); `expert-overview`, `expert-fix-first`,
`expert-essential-eight`, `expert-frameworks`, `expert-hardening`, `expert-triage`, `devices`,
`remote` and `history` in expert mode.

How they were made: `node tools/screenshots.mjs` (Node 22+, Edge or Chrome; `--only`, `--langs`,
`--themes` take a subset). It serves `crates/khandaq-app` statically on a local port, opens a small
wrapper page that sets `kq.prefs` (language, theme, mode, reduced motion) on a fresh storage, opens
the app at `#<section>/<lang>?free` in a 1280 x 768 frame, clicks the Expert tab if needed and
draws the window frame (the real frame exists only in the Tauri app), then captures with headless
Chrome at device scale 1. It reports anything cut off in the top bar. Pashto and Dari use the
licensed Bahij font, served from `ui/fonts/licensed/` or `KHANDAQ_LICENSED_FONTS_DIR` and never
committed; without it the tool refuses to take them.

The machine name shows as `[MACHINE-NAME]` and the data is the demo fixture
(`crates/khandaq-app/fixtures/`), so dates such as "last report 13 days ago" come from the fixture.
