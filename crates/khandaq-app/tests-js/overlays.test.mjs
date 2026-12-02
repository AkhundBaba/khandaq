// Toasts and notice banners float over the window: they never take a row of the
// layout or push the page down, never catch clicks outside their own boxes, and
// sit in the reading direction's end corner (logical insets, so Pashto and Dari
// mirror). The banners used to be in the flow above the page and moved it by a
// row each time one appeared.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const css = readFileSync(new URL("../ui/app.css", import.meta.url), "utf8").replace(/\/\*[\s\S]*?\*\//g, "");

/** The declarations of the top-level rule whose selector is exactly `sel` (outside @media). */
function rule(sel) {
  const top = css.replace(/@media[^{]*\{(?:[^{}]*\{[^{}]*\})*[^{}]*\}/g, "");
  const m = [...top.matchAll(/([^{}]+)\{([^{}]*)\}/g)].find((x) => x[1].trim() === sel);
  assert.ok(m, `no rule for ${sel}`);
  return Object.fromEntries(m[2].split(";").map((d) => d.split(":")).filter((d) => d.length > 1).map(([k, ...v]) => [k.trim(), v.join(":").trim()]));
}

for (const [sel, position] of [[".toasts", "fixed"], [".banners", "absolute"]]) {
  test(`${sel} is an overlay, not a row`, () => {
    const r = rule(sel);
    assert.equal(r.position, position);
    assert.equal(r["pointer-events"], "none", "the empty part of the stack lets clicks through");
    assert.ok(r["inset-inline-end"] != null, "anchored to the end corner, which mirrors in RTL");
    for (const physical of ["left", "right"]) assert.equal(r[physical], undefined, `${sel} uses ${physical}, which does not mirror`);
    assert.ok(Number(r["z-index"]) > 0);
  });
}

test("the banners sit inside the view, under the top bar and below the plan panel", () => {
  assert.equal(rule(".view").position, "relative", "the banners' containing block is the page area");
  assert.equal(rule(".banners")["inset-block-start"], "0");
  assert.ok(Number(rule(".banners")["z-index"]) < Number(rule(".plan")["z-index"]));
  assert.ok(Number(rule(".banners")["z-index"]) < Number(rule(".notices")["z-index"]));
});

test("banners and toasts take clicks on their own boxes", () => {
  assert.equal(rule(".toast")["pointer-events"], "auto");
  assert.equal(rule(".banners .banner")["pointer-events"], "auto");
});
