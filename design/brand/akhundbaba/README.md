# Akhund Baba endorsement assets

Al-Khandaq is a product of **Akhund Baba** (آخند بابا), Kabul — https://akhundbaba.af.
The relationship is an **endorsed brand**: Al-Khandaq leads; Akhund Baba appears
only as a small one-ink credit in the placements listed below.

## Source

Copied unmodified on 2026-10-31 from Akhund Baba's private brand repository,
`docs/brand/logo/` (identical to `website/public/brand/logo/`). The canonical
rules are that repository's `docs/brand/BRAND_ARCHITECTURE.md` (§3–§5) and
`docs/brand/lockup/lockup.css`. If anything here disagrees with them, they win.
No fonts were copied: Akhund Baba's typeface (Bahij TheSansArabic) is licensed
to them and must not be shipped with Al-Khandaq.

| File | Use in Al-Khandaq |
|---|---|
| `akhundbaba-logo-mono.svg` | **Default.** `fill="currentColor"`; inline it (not `<img>`) and set `color` to the surface's muted text colour. App About screen, first-run footer, fleet console footer and login page. |
| `akhundbaba-logo-knockout.svg` | Solid white. Only where CSS `color` cannot reach and the ground is dark (installer banner on a dark ground, PDFs). |
| `akhundbaba-logo.svg` | Full-colour master. Only on light grounds where `color` cannot reach (installer dialogs, `.msi`/`.deb` metadata images), and Akhund Baba's own pages. |

## Rules (summary)

- **Placements (software):** About screen; first-run footer; installer and legal
  text (licence, privacy, publisher); fleet console footer and login page.
  Nowhere else: not the top bar, the rail, the tray, notifications, the app
  icon, or any working screen.
- **Strings — copy, never re-translate:**

  | | English | Dari (`fa-AF`) | Pashto (`ps`) |
  |---|---|---|---|
  | Company | Akhund Baba | آخند بابا | آخند بابا |
  | Endorsement | A product of Akhund Baba | محصولی از آخند بابا | د آخند بابا محصول |
  | Copyright | © 2026 Akhund Baba | © ۲۰۲۶ آخند بابا | © ۲۰۲۶ آخند بابا |

  No "Ltd", "LLC" or "Co." — the company is a sole proprietorship (تشبث انفرادی).
  Never a combined name ("Akhund Baba Al-Khandaq") or a merged lockup.
- **One ink.** On an Al-Khandaq surface the AB mark is the surface's muted text
  colour — never Akhund Baba teal or saffron, never Al-Khandaq's accent.
  Neither palette is re-tinted to match the other.
- **Minimum size.** 90 px wide on screen (measured floor 81 px; `lockup.css`
  uses 90 px), 18 mm in print. In **device** pixels: below it, drop the mark and
  keep the words (`.ab-endorse--words-only`).
- **Clear space** between the Al-Khandaq mark and the AB mark: at least the
  AB mark's letterform height (mark width ÷ 2.156). Divider is a hairline or a
  middot in the muted colour — never a slash or a plus. The marks never share a
  baseline.
- **Splash / first run:** the AB mark at most 40 % of the product mark's width.
- **RTL:** nothing flips. A logo is not a glyph; never mirror either mark.
- **Accessibility:** inlined beside the words, the mark is decoration — drop
  its `role`/`<title>` and add `aria-hidden="true" focusable="false"`.
