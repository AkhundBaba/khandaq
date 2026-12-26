// WCAG contrast of the colour tokens, read straight from the stylesheets.
//
//   node crates/khandaq-app/tools/contrast-check.mjs
//
// The app (ui/css/tokens.css): dark and light theme, each under all five
// verdict lights and the neutral ground. Text and lines may stand anywhere on
// a page, so every colour is checked where the light is strongest (sky), at
// the gradient's middle stop, on the ground and on the panels.
// The fleet console (its own kq.css, its own look): its two themes.
//
// Text needs 4.5:1 (WCAG 1.4.3), controls and meaningful lines 3:1 (1.4.11).
// Exits 1 on a failure. tests-js/contrast.test.mjs runs the same check.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));
export const APP = join(here, "..", "ui", "css", "tokens.css");
export const FLEET = join(here, "..", "..", "khandaq-fleet", "assets", "kq.css");

export const TONES = ["neutral", "scan", "safe", "incomplete", "at_risk", "critical"];
/** How much of the light is left at the gradient's middle stop (`.app` in css/shell.css). */
export const MIDDLE = 0.45;

const PANELS = ["--bg-void", "--bg", "--panel-2", "--panel"];
const APP_RULES = [["--ink", 4.5], ["--soft", 4.5], ["--ink-2", 4.5], ["--ink-3", 4.5], ["--hot-ink", 4.5], ["--warn", 4.5], ["--hot", 3], ["--line", 3]];
const FLEET_RULES = [["--line", 3], ["--ink-3", 4.5], ["--ink-2", 4.5], ["--ink", 7]];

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

/** `color-mix(in oklab, a k, b)`, as the stylesheet mixes the light into the ground. */
export function mix(a, b, k) {
  const times = (m, v) => m.map((row) => row.reduce((sum, x, i) => sum + x * v[i], 0));
  const lab = (h) => times([[0.2104542553, 0.793617785, -0.0040720468], [1.9779984951, -2.428592205, 0.4505937099], [0.0259040371, 0.7827717662, -0.808675766]],
    times([[0.4122214708, 0.5363325363, 0.0514459929], [0.2119034982, 0.6806995451, 0.1073969566], [0.0883024619, 0.2817188376, 0.6299787005]], hex(h).map(channel)).map(Math.cbrt));
  const [p, q] = [lab(a), lab(b)];
  const lms = times([[1, 0.3963377774, 0.2158037573], [1, -0.1055613458, -0.0638541728], [1, -0.0894841775, -1.291485548]], p.map((v, i) => v * k + q[i] * (1 - k))).map((v) => v ** 3);
  const rgb = times([[4.0767416621, -3.3077115913, 0.2309699292], [-1.2684380046, 2.6097574011, -0.3413193965], [-0.0041960863, -0.7034186147, 1.707614701]], lms);
  return `#${rgb.map((c) => {
    const s = c <= 0.0031308 ? c * 12.92 : 1.055 * c ** (1 / 2.4) - 0.055;
    return Math.round(255 * Math.min(1, Math.max(0, s))).toString(16).padStart(2, "0");
  }).join("")}`;
}

/** The custom properties of every rule whose selector is exactly `selector`, later rules winning. */
export function tokens(css, selector) {
  const plain = css.replace(/\/\*[\s\S]*?\*\//g, "").replace(/@media[^{]*\{(?:[^{}]*\{[^{}]*\})*[^{}]*\}/g, "");
  const out = {};
  for (const m of plain.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    if (m[1].trim() !== selector) continue;
    for (const [, name, value] of m[2].matchAll(/(--[\w-]+)\s*:\s*([^;]+);?/g)) out[name] = value.trim();
  }
  if (!Object.keys(out).length) throw new Error(`no rule for ${selector}`);
  return out;
}

/** A token's colour, through var() to the hex behind it. */
const colour = (set, name) => {
  const m = /^var\((--[\w-]+)\)$/.exec(set[name] ?? "");
  return m ? colour(set, m[1]) : set[name];
};

function appRows() {
  const css = readFileSync(APP, "utf8");
  const root = tokens(css, ":root");
  const rows = [];
  for (const theme of ["dark", "light"]) {
    for (const tone of TONES) {
      // The cascade: the light theme over the dark one, then the tone's own rules.
      const set = { ...root, ...(theme === "light" ? tokens(css, ".pearl") : {}),
        ...(tone === "neutral" ? {} : tokens(css, `:root[data-tone="${tone}"]`)),
        ...(tone !== "neutral" && theme === "light" ? tokens(css, `.pearl[data-tone="${tone}"]`) : {}) };
      const at = (n) => colour(set, n);
      const grounds = [["sky", at("--sky-now")], ["middle", mix(at("--sky-now"), at("--bg"), MIDDLE)], ...PANELS.map((p) => [p, at(p)])];
      const add = (token, surface, min, r) => rows.push({ sheet: "app", theme, tone, token, surface, min, ratio: r, ok: r >= min });
      for (const [token, min] of APP_RULES) for (const [surface, c] of grounds) add(token, surface, min, ratio(at(token), c));
      // Words on the main button, at rest and under the pointer.
      for (const fill of ["--ink", "--hot"]) add("--inv", fill, 4.5, ratio(at("--inv"), at(fill)));
    }
  }
  return rows;
}

function fleetRows() {
  const css = readFileSync(FLEET, "utf8");
  const dark = tokens(css, ":root, .abyss");
  const rows = [];
  for (const [theme, set] of Object.entries({ dark, light: { ...dark, ...tokens(css, ".pearl") } })) {
    for (const [token, min] of FLEET_RULES) {
      for (const surface of PANELS) {
        const r = ratio(set[token], set[surface]);
        rows.push({ sheet: "fleet", theme, tone: "-", token, surface, min, ratio: r, ok: r >= min });
      }
    }
  }
  return rows;
}

/** Every pair with its ratio and whether it passes. */
export const check = () => [...appRows(), ...fleetRows()];

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const rows = check();
  const bad = rows.filter((r) => !r.ok);
  for (const r of process.argv.includes("--all") ? rows : bad) {
    console.log(`${r.ok ? "ok  " : "FAIL"} ${r.sheet.padEnd(5)} ${r.theme.padEnd(5)} ${r.tone.padEnd(10)} ${r.token.padEnd(9)} on ${r.surface.padEnd(9)} ${r.ratio.toFixed(2)}:1 (needs ${r.min}:1)`);
  }
  console.log(bad.length ? `${bad.length} of ${rows.length} pairs below the minimum` : `all ${rows.length} pairs pass`);
  process.exit(bad.length ? 1 : 0);
}
