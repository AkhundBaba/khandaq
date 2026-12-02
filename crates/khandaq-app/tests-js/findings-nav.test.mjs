// Overview's layer rows open Findings for that layer: the whole list of that
// layer from the top, never the filter or finding the page was last left on.
// A finding asked for by key opens in the list it is in.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom } from "./dom-shim.mjs";

installDom();
const { build } = await import("../ui/js/model.js");
const { findings } = await import("../ui/js/screens/findings.js");

const status = JSON.parse(readFileSync(new URL("../fixtures/status.json", import.meta.url), "utf8"));
const snapshot = { demo: true, online: true, error: null, status, acceptances: [], received_at: new Date().toISOString(), polled_at: new Date().toISOString() };

function ctxFor(mode) {
  return {
    info: { demo: true, os: "windows" }, m: build(snapshot), prefs: { lang: "en", mode }, ui: {},
    actions: new Map(), audit: [], route: { section: "findings" }, insights: null, rerender: () => {}, nav: () => {},
  };
}

/** Draws Findings as app.js does after ctx.nav(section, key, domain). */
function open(ctx, key = null, domain) {
  ctx.route = { section: "findings", key, ...(domain !== undefined ? { domain } : {}) };
  const el = findings(ctx);
  ctx.route = { section: "findings" };
  return el;
}

const picked = (el) => el.querySelector('.rs-seg [aria-checked="true"]').dataset.key;
const selectedKey = (el) => el.querySelector('.f-row[aria-current="true"]')?.dataset.key;

for (const mode of ["simple", "expert"]) {
  test(`a layer row opens that layer's list, whatever Findings was left on (${mode})`, () => {
    const ctx = ctxFor(mode);
    const m = ctx.m;
    // Leave Findings on the "couldn't check" filter with a hardware check open.
    const hw = m.findings.find((f) => f.level === "unknown");
    assert.ok(hw, "the fixture has a check that couldn't run");
    ctx.ui.findings = { filter: "unknown", domain: null, key: hw.key };
    open(ctx);

    for (const domain of ["network", "software", "os"]) {
      const el = open(ctx, null, domain);
      assert.equal(picked(el), "seg:findings:all", `${domain}: the Problems filter, not the one left on`);
      const sel = m.byKey(selectedKey(el));
      assert.equal(sel?.domain, domain, `${domain}: the open finding is in that layer`);
      const rows = [...el.querySelectorAll(".f-row")].map((r) => m.byKey(r.dataset.key));
      assert.ok(rows.length && rows.every((f) => f.domain === domain), `${domain}: only that layer's rows`);
    }
  });

  test(`a layer with no problems opens on what it has, and All problems clears the layer (${mode})`, () => {
    const ctx = ctxFor(mode);
    const m = ctx.m;
    const quiet = m.domains.find((d) => !d.problems.length && d.unknown.length);
    if (quiet) {
      const el = open(ctx, null, quiet.domain);
      assert.equal(picked(el), "seg:findings:unknown");
      assert.equal(m.byKey(selectedKey(el))?.domain, quiet.domain);
    }
    const all = open(ctx, null, null);
    assert.equal(picked(all), "seg:findings:all");
    assert.equal(ctx.ui.findings.domain, null);
    assert.equal(all.querySelector(".dock .filters .rs-chip"), null, "no layer chip");
  });

  test(`a finding asked for by key opens even when another layer is filtered (${mode})`, () => {
    const ctx = ctxFor(mode);
    const m = ctx.m;
    open(ctx, null, "network");
    const sw = m.problems.find((f) => f.domain === "software");
    const el = open(ctx, sw.key);
    assert.equal(selectedKey(el), sw.key);
    assert.equal(ctx.ui.findings.domain, null, "the layer filter gives way to the finding");
  });
}
