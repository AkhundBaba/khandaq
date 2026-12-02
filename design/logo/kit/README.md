# Al-Khandaq logo kit

**Al-Khandaq** (الخندق, "the trench"). The mark, **Strata**, shows four layers (hardware, OS, software, network) cut through by a trench that narrows as it goes down. The bottom layer is never cut, because the floor holds. Al-Khandaq sits on the Al-Rasid Design System v3: its colours, type and status glyphs all come from that system.

## Files

| File | Use |
|---|---|
| `al-khandaq-symbol.svg` | Master symbol, 256 grid. Black, recolour with tokens |
| `al-khandaq-symbol-16.svg` | Pixel-snapped cut for 16–24 px. Always use this below 32 px |
| `al-khandaq-horizontal.svg` | Symbol + Latin wordmark. Default lockup |
| `al-khandaq-horizontal-ar.svg` | Arabic lockup, right-to-left: symbol at the start (right) |
| `al-khandaq-stacked-bilingual.svg` | Symbol over Latin over Arabic. About screens, splash, print |
| `al-khandaq-wordmark.svg`, `-ar.svg` | Wordmarks alone |
| `al-khandaq-app-icon.svg`, `al-khandaq-app.ico` | App / taskbar / Start icon: `ink` mark on a `bg` tile. The ico holds 16–256 px |
| `tray/tray-<state>-<dark/light>.svg` and `tray/ico/*.ico` | Tray icons for the safe, at-risk, critical and offline states, one per taskbar theme |
| `favicon.*`, `icon-*.png`, `site.webmanifest`, `head-snippet.html` | Fleet console web icons |
| `png/` | PNG renders at fixed sizes |
| `*-black`, `*-white`, `*-mono-*` | One-colour versions |

## Construction

- **Symbol:** 256 grid, four 40 px layers with 12 px gaps, outer edges 28–228.
- **Trench:** 64, 44 and 24 px wide, centred. The floor layer is solid. Outer corners use an 8 px radius; trench walls are square.
- **16 px cut:** 3 px layers with 1 px gaps. The trench is 4, 2 and 2 px wide.
- **Latin wordmark:** Inter SemiBold, tracking −20/1000, with `cv05` (tailed l) so that "Al" never reads as "AI". All letters are outlined, so there is no live text.
- **Arabic wordmark:** Noto Naskh Arabic Bold, shaped with HarfBuzz and outlined. Never tracked, slanted or condensed (Al-Rasid's Arabic rules).
- **Lockup:** a 48 px gap between symbol and wordmark (about one layer plus a gap). The cap height is about 120 on the 256 symbol.

## Colour

The mark is always a single neutral colour. Saturated colour appears only as a status badge, following Al-Rasid's rule that saturation is rationed.

| Use | Dark (Abyss) | Light (Pearl) |
|---|---|---|
| Mark | `ink` #e8edf2 | `ink` #2b2a25 |
| Tile / background | `bg` #101418 | `pearl-bg` #f4f1ea |
| Offline / unknown | `ink-3` #5c6b7a + ○ | `ink-3` #8a8579 + ○ |
| At risk badge | `warn` #d9a442 ▲ | `warn` #875a00 ▲ |
| Critical badge | `critical` #e5484d ● | `critical` #bf2930 ● |

The tray shows state through a badge shape (▲, ●, ○), never through colour alone. A safe machine has no badge, so the calm state is also the quietest one.

Never use `accent` (lavender) on the mark. In Al-Rasid, accent means "you are here / you chose this", not "brand". Never use ◆ near the mark: Al-Rasid reserves it for a person's judgement.

## Clear space and minimum size

- **Clear space:** one layer height plus one gap (52 units on the 256 grid) on every side.
- **Minimum size:** the symbol at 16 px uses the 16 px cut. The horizontal lockup is 96 px wide minimum, and the stacked lockup 120 px.

## Don'ts

- Don't add more layers or remove the floor.
- Don't round the trench walls.
- Don't use gradients, shadows or glass on the mark.
- Don't recolour individual layers, except the product UI's per-domain highlight described in the UI spec.
- Don't set the wordmark in live text or another face.
- Don't mirror the symbol in right-to-left layouts; only the lockup order flips.

## Not yet done

- **Trademark clearance:** run a professional search for "Al-Khandaq" / "الخندق" and the mark before public launch.
- **Font licences:** Inter and Noto Naskh Arabic are both SIL Open Font License, so the outlines are fine for a logo.
