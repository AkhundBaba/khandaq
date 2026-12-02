// Latin digits only in the app's translations, like the tray and fleet tables.
// The Digits setting turns 0–9 into ۰–۹ at display time (ui/js/i18n.js), so a
// string that already holds ۱ or ٢ mixes the two systems when Latin is picked.
// Counts belong in {n}, not in the text: the Dari "one" plural form also covers 0.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const table = (code) => JSON.parse(readFileSync(new URL(`../ui/i18n/${code}.json`, import.meta.url), "utf8"));

// Keys that show Eastern digits on purpose: the setting's own sample, and the
// brand's fixed © line (ui/i18n/REVIEW.md, "Do not re-translate").
const ALLOWED = new Set(["settings.digits_eastern", "about.copyright"]);
const EASTERN = /[٠-٩۰-۹]/;

for (const code of ["en", "ps", "fa-AF"]) {
  test(`${code}: no Eastern Arabic digits outside the allowed keys`, () => {
    const bad = Object.entries(table(code))
      .filter(([k, v]) => !ALLOWED.has(k) && EASTERN.test(v))
      .map(([k, v]) => `${k}: ${v}`);
    assert.deepEqual(bad, []);
  });
}

test("plural _one forms in ps and fa-AF take the count from {n} when English shows a number", () => {
  const en = table("en");
  const bad = [];
  for (const code of ["ps", "fa-AF"]) {
    for (const [k, v] of Object.entries(table(code))) {
      if (!k.endsWith("_one") || !/\d/.test(en[k] ?? "")) continue;
      // A literal 1 would stay Latin with Eastern digits on, and be wrong for 0 in Dari.
      if (/(^|[^\d{])1([^\d]|$)/.test(v) && !v.includes("{n}")) bad.push(`${code} ${k}: ${v}`);
    }
  }
  assert.deepEqual(bad, []);
});
