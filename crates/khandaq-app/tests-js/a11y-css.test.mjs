// Session 5C: rules the stylesheets must keep, in the app and the fleet console.
//   - no text below 12 px;
//   - every animation and transition takes its time from the --dur-* tokens,
//     so both reduced-motion paths (the no-motion class and the system query) stop it;
//   - no physical transform origins (they would not mirror in Pashto and Dari);
//   - a skip link style exists, and index.html/tray.html load the sheets that carry it.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const read = (rel) => readFileSync(new URL(rel, import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
const APP = ["../ui/css/tokens.css", "../ui/css/parts.css", "../ui/css/shell.css", "../ui/css/home.css", "../ui/css/problems.css", "../ui/css/history.css", "../ui/css/pages.css", "../ui/css/protection.css", "../ui/css/settings.css", "../ui/css/firstrun.css", "../ui/kq.css", "../ui/app.css", "../ui/settings.css"];
const FLEET = ["../../khandaq-fleet/assets/kq.css", "../../khandaq-fleet/assets/bundle.css", "../../khandaq-fleet/assets/fleet.css"];
const ALL = [...APP, ...FLEET];

test("no text below 12 px", () => {
  const bad = [];
  for (const f of ALL) {
    for (const m of read(f).matchAll(/font(?:-size)?\s*:[^;}]*?(\d+(?:\.\d+)?)px/g)) {
      if (Number(m[1]) < 12) bad.push(`${f}: ${m[0]}`);
    }
  }
  assert.deepEqual(bad, []);
});

test("every animation and transition uses the motion tokens", () => {
  const bad = [];
  for (const f of ALL) {
    for (const m of read(f).matchAll(/(?:^|[;{\s])(animation|transition)\s*:\s*([^;}]+)/g)) {
      const value = m[2].trim();
      if (value === "none") continue;
      // A literal time (90ms, 0.3s) that is not inside a var()/calc() on a token.
      const literal = value.replace(/calc\([^)]*var\(--dur-\d\)[^)]*\)/g, "").replace(/var\(--[\w-]+\)/g, "").match(/\b\d*\.?\d+m?s\b/);
      if (literal) bad.push(`${f}: ${m[1]}: ${value}`);
      if (!/var\(--dur-\d\)/.test(value)) bad.push(`${f}: ${m[1]} without a --dur token: ${value}`);
    }
  }
  assert.deepEqual(bad, []);
});

test("both reduced-motion paths zero the durations", () => {
  const kq = read("../ui/kq.css");
  assert.match(kq, /\.no-motion\s*\{[^}]*--dur-1:\s*0ms[^}]*--dur-4:\s*0ms/);
  assert.match(kq, /@media \(prefers-reduced-motion: reduce\)\s*\{\s*:root\s*\{[^}]*--dur-1:\s*0ms/);
  assert.match(kq, /\.no-motion \*[^{]*\{[^}]*animation-duration:\s*0s !important/);
  const fleet = read("../../khandaq-fleet/assets/kq.css");
  assert.match(fleet, /@media \(prefers-reduced-motion: reduce\)\s*\{\s*:root\s*\{[^}]*--dur-1:\s*0ms/);
});

test("transform origins mirror in RTL", () => {
  const bad = [];
  for (const f of ALL) {
    for (const m of read(f).matchAll(/transform-origin\s*:\s*([^;}]+)/g)) {
      if (/\b(left|right)\b/.test(m[1])) bad.push(`${f}: ${m[0]}`);
    }
  }
  assert.deepEqual(bad, []);
  assert.match(read("../ui/kq.css"), /\[dir="rtl"\]\s*\{[^}]*--origin-end:\s*left/);
});

test("the skip link is hidden until focused, in the app and the console", () => {
  for (const f of ["../ui/app.css", "../../khandaq-fleet/assets/fleet.css"]) {
    const css = read(f);
    assert.match(css, /\.skip-link\s*\{[^}]*transform:\s*translateY\(/, f);
    assert.match(css, /\.skip-link:focus[^{]*\{[^}]*transform:\s*none/, f);
  }
});

test("the app's targets are at least 24 px", () => {
  const bad = [];
  for (const f of APP) {
    for (const m of read(f).matchAll(/([^{}]+)\{([^}]*)\}/g)) {
      for (const h of m[2].matchAll(/min-height\s*:\s*(\d+)px/g)) {
        if (Number(h[1]) < 24) bad.push(`${f}: ${m[1].trim()} min-height ${h[1]}px`);
      }
    }
  }
  assert.deepEqual(bad, []);
  assert.match(read("../ui/app.css"), /\.rs-seg button[^{]*\{[^}]*min-height:\s*24px/);
});
