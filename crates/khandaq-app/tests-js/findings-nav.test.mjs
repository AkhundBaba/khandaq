// Overview's layer rows open Findings for that layer: the whole list of that
// layer from the top, never the filter or finding the page was last left on.
// A finding asked for by key opens in the list it is in.
// The climb to Safe follows the rules of khandaq-core/src/score.rs.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom } from "./dom-shim.mjs";

installDom();
const { build } = await import("../ui/js/model.js");
const { findings } = await import("../ui/js/screens/findings.js");
const { climb } = await import("../ui/js/climb.js");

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

const picked = (el) => el.querySelector('.prob-filters [aria-checked="true"]')?.dataset.key;
const view = (el) => el.querySelector('.hd .rs-seg [aria-checked="true"]').dataset.key;
const rowsOf = (el) => [...el.querySelectorAll(".f-row")];
const openKey = (el) => el.querySelector('.f-row[aria-expanded="true"]')?.dataset.key;

for (const mode of ["simple", "expert"]) {
  test(`a layer row opens that layer's causes, whatever Problems was left on (${mode})`, () => {
    const ctx = ctxFor(mode);
    const m = ctx.m;
    // Leave the page on the "couldn't check" filter with a hardware check open.
    const hw = m.findings.find((f) => f.level === "unknown");
    assert.ok(hw, "the fixture has a check that couldn't run");
    ctx.ui.findings = { view: "all", filter: "unknown", domain: null, key: hw.key };
    assert.equal(openKey(open(ctx)), hw.key);

    for (const domain of ["network", "software", "os"]) {
      const el = open(ctx, null, domain);
      assert.equal(view(el), "seg:prob-h:causes", domain);
      assert.equal(m.byKey(openKey(el))?.domain ?? domain, domain, `${domain}: what is open is in that layer`);
      const rows = rowsOf(el).filter((r) => r.dataset.key !== "unknown").map((r) => m.byKey(r.dataset.key));
      assert.ok(rows.length && rows.every((f) => f.domain === domain), `${domain}: only that layer's rows`);
      assert.equal(el.querySelector(".climb"), null, "the climb is the whole computer's");
    }
  });

  test(`a layer with no problems opens on what it has, and all layers clears it (${mode})`, () => {
    const ctx = ctxFor(mode);
    const m = ctx.m;
    const quiet = m.domains.find((d) => !d.problems.length && d.unknown.length);
    assert.ok(quiet, "the fixture has such a layer");
    const el = open(ctx, null, quiet.domain);
    assert.equal(picked(el), "seg:findings:unknown");
    assert.equal(m.byKey(openKey(el))?.domain, quiet.domain);
    const all = open(ctx, null, null);
    assert.equal(view(all), "seg:prob-h:causes");
    assert.equal(ctx.ui.findings.domain, null);
    assert.equal(all.querySelector(".prob-layer"), null, "no layer line");
    assert.ok(all.querySelector(".climb"));
  });

  test(`a finding asked for by key opens even when another layer is filtered (${mode})`, () => {
    const ctx = ctxFor(mode);
    const m = ctx.m;
    open(ctx, null, "network");
    // The second problem of a check: its cause opens, on that problem.
    const many = m.problems.find((f) => f.domain === "software" && m.problems.find((x) => x.check_id === f.check_id) !== f);
    const el = open(ctx, many.key);
    assert.equal(m.byKey(openKey(el)).check_id, many.check_id);
    assert.equal(el.querySelector('.prob-behind [aria-pressed="true"]').textContent, many.summary);
    assert.equal(ctx.ui.findings.domain, null, "the layer filter gives way to the finding");
    // One that passed has no cause: it opens among all results.
    const fine = m.findings.find((f) => f.level === "ok");
    const passed = open(ctx, fine.key);
    assert.equal(picked(passed), "seg:findings:every");
    assert.equal(openKey(passed), fine.key);
  });
}

test("a link that sets only a filter opens that list", () => {
  const ctx = ctxFor("simple");
  ctx.ui.findings = { filter: "unknown" }; // app.js: the top strip and the tray
  const el = open(ctx);
  assert.equal(picked(el), "seg:findings:unknown");
  assert.equal(rowsOf(el).length, ctx.m.unknown.length);
});

test("rows close and stay closed, and every problem is behind exactly one of them", () => {
  const ctx = ctxFor("simple");
  const el = open(ctx);
  rowsOf(el).find((r) => r.getAttribute("aria-expanded") === "true").click();
  assert.equal(openKey(open(ctx)), undefined);
  for (const b of open(ctx).querySelectorAll(".prob-all")) b.click();
  const closed = open(ctx);
  const behind = [];
  for (const row of rowsOf(closed)) {
    if (row.dataset.key === "unknown") continue;
    row.click();
    const now = open(ctx);
    const items = [...now.querySelectorAll(".prob-behind button")].map((b) => b.dataset.key.slice(7));
    behind.push(...(items.length ? items : [row.dataset.key]));
    ctx.ui.findings.key = null;
  }
  assert.deepEqual(behind.sort(), ctx.m.problems.map((f) => f.key).sort());
});

test("45 problems: five rows a group, the rest behind one button, and one asked for by key is always drawn", () => {
  const crowded = JSON.parse(readFileSync(new URL("../fixtures/status_crowded.json", import.meta.url), "utf8"));
  const ctx = { ...ctxFor("simple"), m: build({ ...snapshot, status: crowded }) };
  const el = open(ctx);
  const [short, buttons] = [rowsOf(el).length, el.querySelectorAll(".prob-all")];
  assert.ok(short <= 16, `${short} rows`);
  assert.ok(buttons.length);
  buttons[0].click();
  assert.ok(rowsOf(open(ctx)).length > short);
  for (const f of ctx.m.problems) {
    const fresh = { ...ctx, ui: {} };
    assert.ok(openKey(open(fresh, f.key)), `${f.key} opens its row`);
  }
});

test("a fixed problem stays open and says it passed", () => {
  const ctx = ctxFor("simple");
  const f = ctx.m.problems[0];
  open(ctx, f.key);
  Object.assign(f, { status: "pass", level: "ok", counted: false });
  ctx.m.problems = ctx.m.problems.filter((x) => x !== f);
  for (const d of ctx.m.domains) d.problems = d.problems.filter((x) => x !== f);
  const el = open(ctx);
  assert.equal(openKey(el), f.key);
  assert.match(el.querySelector(".prob-body").textContent, /detail\.passing/);
});

// ------------------------------------------------------------------ the climb

const finding = (check, severity, over = {}) => ({ check_id: check, status: "fail", severity, summary: check, evidence: {}, ...over });

/** A model with one finding per check, scored as score.rs does. */
function model(list, score, acceptances = []) {
  const report = { started_at: "2026-12-24T00:00:00Z", runs: list.map((f) => ({ check_id: f.check_id, title: f.check_id, findings: [f] })), score };
  return build({ online: true, status: { report }, acceptances });
}

test("the climb starts at today's score and takes what Safe needs first", () => {
  const m = model([finding("os.a", "low"), finding("os.b", "high"), finding("net.c", "medium"), finding("hw.d", "high", { status: "error" })],
    { value: 77, verdict: "at_risk", lost: 23, drivers: [] });
  const way = climb(m, null, new Map());
  assert.deepEqual(way.needed.map((x) => x.id), ["os.b"]);
  assert.deepEqual(way.unknown.map((f) => f.check_id), ["hw.d"]);
  assert.equal(way.then, 92);
  assert.deepEqual(way.steps, [{ id: "os.b", from: 77, to: 92 }, { id: "net.c", from: 92, to: 98 }, { id: "os.a", from: 98, to: 100 }]);
});

test("with nothing serious left, Safe needs the fewest others that reach 80", () => {
  const checks = ["a", "b", "c", "d", "e"].map((c) => finding(`os.${c}`, "medium"));
  const way = climb(model(checks, { value: 70, verdict: "at_risk", lost: 30, drivers: [] }), null, new Map());
  assert.equal(way.needed.length, 2);
  assert.equal(way.then, 82);
});

test("no step is drawn, and no score promised, where the cost is not certain", () => {
  const list = [finding("os.a", "high"), finding("os.b", "medium")];
  const some = climb(model(list, { value: 90, verdict: "at_risk", lost: 10, drivers: [{ check_id: "os.b", cost: 6 }] }), null, new Map());
  assert.deepEqual(some.steps, [{ id: "os.b", from: 90, to: 96 }]);
  assert.equal(some.then, null);
  assert.deepEqual(climb(model(list, { value: 79, verdict: "at_risk" }), null, new Map()).steps, []);
});

test("an accepted high risk still stands between the computer and Safe", () => {
  const m = model([finding("os.a", "high")], { value: 100, verdict: "at_risk", lost: 0, drivers: [] }, [{ check_id: "os.a", by: "A", at: "2026-12-01", review_on: null }]);
  const way = climb(m, null, new Map());
  assert.deepEqual(way.needed.map((x) => x.id), ["accepted:os.a"]);
  assert.deepEqual(way.steps, []);
});

test("one approval each only where the agent hosts the fix", () => {
  const f = finding("os.a", "low", { remedy: { tier: "auto", steps: [{ kind: "fix", action_id: "fix.setting", args: {} }] } });
  const m = model([f], { value: 98, verdict: "safe", lost: 2, drivers: [] });
  assert.equal(climb(m, null, new Map([["fix.setting", {}]])).one.length, 1);
  assert.equal(climb(m, null, new Map()).hand.length, 1);
});
