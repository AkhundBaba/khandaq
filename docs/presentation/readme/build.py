"""Builds the README's images in this folder from the app's demo screenshots.

    cd crates/khandaq-app
    node tools/screenshots.mjs --out <shots> --langs en
    node tools/screenshots.mjs --out <shots> --langs en --themes dark --only devices,remote
    python ../../docs/presentation/readme/build.py <shots>

Needs Python 3 with Pillow (WebP support). Writes:
  hero-{dark,light}.svg        the logo lockup, layers rising in once (CSS, off for reduced motion)
  tour-{dark,light}.webp       an animated tour of the main screens (opt-in, in a <details>)
  overview-{dark,light}.webp   the hero screenshot
  <screen>-{dark,light}.webp   smaller stills for the feature grid
and refreshes the dark PNGs in ../shots/ that the presentation uses.
"""
import re
import sys
from pathlib import Path

from PIL import Image

HERE = Path(__file__).resolve().parent
LOGO = HERE.parents[2] / "design" / "logo" / "kit" / "al-khandaq-horizontal-white.svg"
INK = {"dark": "#e8edf2", "light": "#2b2a25"}  # logo kit: ink on Abyss / Pearl
TOUR = ["overview", "findings", "protection", "expert-fix-first", "expert-triage", "history", "updates"]
GRID = ["findings", "protection", "expert-fix-first", "history"]
PRESENTATION = ["overview", "findings", "protection", "updates", "firstrun", "history", "devices", "remote"]


def hero(theme: str) -> str:
    symbol, word = re.findall(r'<path[^>]*d="([^"]*)"', LOGO.read_text(encoding="utf-8"))
    pieces = [p + "Z" for p in symbol.split("Z") if p]
    assert len(pieces) == 7, "the Strata mark has three cut layers of two pieces and a solid floor"
    rows = [pieces[0:2], pieces[2:4], pieces[4:6], pieces[6:7]]
    layers = "".join(f'<path class="l l{i}" d="{"".join(r)}"/>' for i, r in enumerate(rows))
    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1248 256" width="1248" height="256" role="img" aria-labelledby="t">
<title id="t">Al-Khandaq</title>
<style>
.l, .w {{ animation: rise .7s cubic-bezier(.2,.7,.2,1) both; }}
.l1 {{ animation-delay: .12s; }} .l2 {{ animation-delay: .24s; }} .l3 {{ animation-delay: .36s; }}
.w {{ animation-name: slide; animation-duration: .9s; animation-delay: .5s; }}
@keyframes rise {{ from {{ opacity: 0; transform: translateY(-18px); }} }}
@keyframes slide {{ from {{ opacity: 0; transform: translateX(-24px); }} }}
@media (prefers-reduced-motion: reduce) {{ .l, .w {{ animation: none; }} }}
</style>
<g fill="{INK[theme]}">{layers}<path class="w" d="{word}"/></g>
</svg>
"""


def webp(img: Image.Image, out: Path, width: int | None = None, **kw) -> None:
    if width:
        img = img.resize((width, round(img.height * width / img.width)), Image.LANCZOS)
    img.save(out, "WEBP", quality=82, method=6, **kw)


def main(shots: Path) -> None:
    for theme in INK:
        (HERE / f"hero-{theme}.svg").write_text(hero(theme), encoding="utf-8")
        suffix = "-light" if theme == "light" else ""
        frames = [Image.open(shots / f"{s}{suffix}.png").convert("RGB") for s in TOUR]
        webp(frames[0], HERE / f"overview-{theme}.webp")
        for s in GRID:
            webp(Image.open(shots / f"{s}{suffix}.png").convert("RGB"), HERE / f"{s}-{theme}.webp", width=680)
        # Each screen holds, then a short cross-fade into the next.
        seq, durations = [], []
        for i, f in enumerate(frames):
            nxt = frames[(i + 1) % len(frames)]
            seq.append(f)
            durations.append(2600)
            for k in (1, 2, 3):
                seq.append(Image.blend(f, nxt, k / 4))
                durations.append(70)
        seq[0].save(HERE / f"tour-{theme}.webp", "WEBP", save_all=True, append_images=seq[1:],
                    duration=durations, loop=0, quality=80, method=6)
    for s in PRESENTATION:
        Image.open(shots / f"{s}.png").convert("RGB").save(HERE.parent / "shots" / f"{s}.png", optimize=True)
    for f in sorted(HERE.glob("*.*")):
        if f.suffix != ".py":
            print(f"{f.name:32} {f.stat().st_size / 1024:8.1f} KiB")


if __name__ == "__main__":
    main(Path(sys.argv[1]))
