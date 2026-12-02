// WCAG contrast of the Al-Rasid tokens, read straight from the stylesheets.
//
//   node crates/khandaq-app/tools/contrast-check.mjs
//
// Checks, in the dark (`:root, .abyss`) and light (`.pearl`) themes of the
// app's kq.css and the fleet console's copy:
//   --line  >= 3:1   against every surface (WCAG 1.4.11, component boundaries)
//   --ink-3 >= 4.5:1 against every surface (WCAG 1.4.3, body text)
//   --ink-2 >= 4.5:1, --ink >= 7:1 (kept honest while we are here)
// Surfaces: --bg-void, --bg, --panel-2, --panel. Exits 1 on a failure.
// tests-js/contrast.test.mjs runs the same check under `node --test`.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
export const SHEETS = [
  join(here, "..", "ui", "kq.css"),
  join(here, "..", "..", "khandaq-fleet", "assets", "kq.css"),
];

export const SURFACES = ["--bg-void", "--bg", "--panel-2", "--panel"];
export const RULES = [
  ["--line", 3],
  ["--ink-3", 4.5],
  ["--ink-2", 4.5],
  ["--ink", 7],
];

const hex = (h) => {
  const m = /^#([0-9a-f]{6})$/i.exec(h.trim());
  if (!m) throw new Error(`not a #rrggbb colour: ${h}`);
  return [0, 2, 4].map((i) => parseInt(m[1].slice(i, i + 2), 16));
};
const channel = (c) => {
  const s = c / 255;
  return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
};
export const luminance = (h) => {
  const [r, g, b] = hex(h).map(channel);
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
export const ratio = (a, b) => {
  const [x, y] = [luminance(a), luminance(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
};

/** The custom properties declared in the first rule whose selector is exactly `selector`. */
export function tokens(css, selector) {
  const plain = css.replace(/\/\*[\s\S]*?\*\//g, "");
  const re = /([^{}]+)\{([^{}]*)\}/g;
  for (let m; (m = re.exec(plain)); ) {
    if (m[1].trim() !== selector) continue;
    const out = {};
    for (const [, name, value] of m[2].matchAll(/(--[\w-]+)\s*:\s*([^;]+);?/g)) out[name] = value.trim();
    return out;
  }
  throw new Error(`no rule for ${selector}`);
}

/** Every (sheet, theme, token, surface) pair with its ratio and whether it passes. */
export function check(sheets = SHEETS) {
  const rows = [];
  for (const file of sheets) {
    const css = readFileSync(file, "utf8");
    const dark = tokens(css, ":root, .abyss");
    // The light theme overrides the dark one; anything it leaves alone is inherited.
    const themes = { dark, light: { ...dark, ...tokens(css, ".pearl") } };
    for (const [theme, t] of Object.entries(themes)) {
      for (const [token, min] of RULES) {
        for (const surface of SURFACES) {
          const r = ratio(t[token], t[surface]);
          rows.push({ file, theme, token, surface, min, ratio: r, ok: r >= min });
        }
      }
    }
  }
  return rows;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const rows = check();
  for (const r of rows) {
    const name = r.file.includes("khandaq-fleet") ? "fleet" : "app";
    console.log(`${r.ok ? "ok  " : "FAIL"} ${name.padEnd(5)} ${r.theme.padEnd(5)} ${r.token.padEnd(7)} on ${r.surface.padEnd(9)} ${r.ratio.toFixed(2)}:1 (needs ${r.min}:1)`);
  }
  const bad = rows.filter((r) => !r.ok).length;
  console.log(bad ? `${bad} pair(s) below the minimum` : "all pairs pass");
  process.exit(bad ? 1 : 0);
}
