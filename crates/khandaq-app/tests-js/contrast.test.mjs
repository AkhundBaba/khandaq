// Token contrast (tools/contrast-check.mjs): --line >= 3:1 and --ink-3 >= 4.5:1
// against every surface, in both themes, in the app and the fleet console.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { SHEETS, check, ratio, tokens } from "../tools/contrast-check.mjs";

test("the WCAG ratio matches known values", () => {
  assert.equal(ratio("#000000", "#ffffff").toFixed(2), "21.00");
  assert.equal(ratio("#777777", "#ffffff").toFixed(2), "4.48");
  assert.equal(ratio("#ffffff", "#ffffff"), 1);
});

test("every token meets its minimum on every surface, in both themes", () => {
  const rows = check();
  assert.ok(rows.length >= 2 * 2 * 4 * 4, "app and fleet, two themes, four tokens, four surfaces");
  const bad = rows.filter((r) => !r.ok).map((r) => `${r.file} ${r.theme} ${r.token} on ${r.surface}: ${r.ratio.toFixed(2)} < ${r.min}`);
  assert.deepEqual(bad, []);
});

test("the fleet console uses the app's colour tokens", () => {
  const [app, fleet] = SHEETS.map((f) => readFileSync(f, "utf8"));
  for (const sel of [":root, .abyss", ".pearl"]) {
    const a = tokens(app, sel);
    const b = tokens(fleet, sel);
    for (const name of ["--line", "--line-soft", "--ink", "--ink-2", "--ink-3", "--panel", "--panel-2", "--bg", "--bg-void", "--accent"]) {
      assert.equal(b[name], a[name], `${sel} ${name}`);
    }
  }
});
