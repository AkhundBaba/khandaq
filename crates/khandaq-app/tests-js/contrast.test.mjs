// Token contrast (tools/contrast-check.mjs): text 4.5:1, controls and lines 3:1,
// on every surface, in both themes, under each of the verdict's lights; and the
// fleet console, which keeps its own colours, in its two themes.
import { test } from "node:test";
import assert from "node:assert/strict";
import { TONES, check, ratio } from "../tools/contrast-check.mjs";

test("the WCAG ratio matches known values", () => {
  assert.equal(ratio("#000000", "#ffffff").toFixed(2), "21.00");
  assert.equal(ratio("#777777", "#ffffff").toFixed(2), "4.48");
  assert.equal(ratio("#ffffff", "#ffffff"), 1);
});

test("every token meets its minimum on every surface, theme and light", () => {
  const rows = check();
  const bad = rows.filter((r) => !r.ok).map((r) => `${r.sheet} ${r.theme} ${r.tone} ${r.token} on ${r.surface}: ${r.ratio.toFixed(2)} < ${r.min}`);
  assert.deepEqual(bad, []);
});

test("all five lights, the neutral ground and the fleet console are checked in both themes", () => {
  const rows = check();
  for (const tone of ["scan", "safe", "incomplete", "at_risk", "critical"]) assert.ok(TONES.includes(tone), tone);
  for (const theme of ["dark", "light"]) {
    for (const tone of TONES) assert.ok(rows.some((r) => r.theme === theme && r.tone === tone), `${theme} ${tone}`);
  }
  assert.ok(new Set(rows.map((r) => r.sheet)).size === 2, "app and fleet");
});
