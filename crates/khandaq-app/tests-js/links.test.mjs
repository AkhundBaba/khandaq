// A notice, a toast or a list that names problems opens exactly those: one
// opened, several listed, and what is gone since says so.
//
//   node --test crates/khandaq-app/tests-js/
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { installDom } from "./dom-shim.mjs";

installDom();
const ui = new URL("../ui/", import.meta.url);
globalThis.fetch = async (url) => ({ ok: true, json: async () => JSON.parse(fs.readFileSync(fileURLToPath(new URL(String(url), ui)), "utf8")) });
globalThis.location = { search: "", hash: "" };
const { said, build, markOf, refOf, resolve } = await import("../ui/js/model.js");
const { findings } = await import("../ui/js/screens/findings.js");
const { bannerStack, noticeBell, observe } = await import("../ui/js/notices.js");
const { setLang } = await import("../ui/js/i18n.js");
await setLang("en");

const status = () => JSON.parse(fs.readFileSync(new URL("../fixtures/status_crowded.json", import.meta.url), "utf8"));
const model = (s = status(), online = true) => build({ demo: true, online, error: online ? null : { code: "offline", message: "" }, status: s, acceptances: [] });

/** A page context whose nav draws nothing but remembers, as app.js sets `only`. */
function ctxFor(m, mode = "simple") {
  const ctx = {
    info: { demo: true, os: "windows" }, m, prefs: { lang: "en", mode }, ui: { findings: {} }, actions: new Map(), audit: [], events: [], insights: null,
    route: { section: "findings" }, target: { key: null, reached: false }, went: [], rerender() {},
    nav: (section, key = null, domain, only = null) => { ctx.went.push({ section, key, only }); ctx.ui.findings.only = only && { refs: only, reached: false }; },
    openProblems: (refs) => ctx.nav("findings", null, undefined, refs),
  };
  return ctx;
}
const draw = (ctx, refs) => { ctx.openProblems(refs); return findings(ctx); };
const rows = (el) => [...el.querySelectorAll(".f-row")].map((r) => r.dataset.key);
const opened = (el) => [...el.querySelectorAll('.f-row[aria-expanded="true"]')].map((r) => r.dataset.key);
/** The report without one check's results that match. */
function without(check, test = () => true, instead = []) {
  const s = status();
  const run = s.report.runs.find((r) => r.check_id === check);
  run.findings = [...run.findings.filter((f) => !test(f)), ...instead];
  delete s.report.score.counted;
  return model(s);
}

test("marks are the ones khandaq-tray writes (notify.rs has the same values)", () => {
  const f = (summary, evidence) => ({ check_id: "sw.eol", summary, evidence });
  assert.equal(markOf(f("Office is out of support")), "47e6d395");
  assert.equal(markOf(f("Visio is out of support")), "acdd7689");
  assert.equal(markOf(f("any words", { subject: "پښتو" })), "ec4fae27");
  assert.equal(markOf({ ...f("in Dari"), english: "Office is out of support" }), "47e6d395", "whatever the app's language");
});

test("every problem of a crowded PC opens itself and nothing else, in both modes", () => {
  const m = model();
  for (const mode of ["simple", "expert"]) {
    for (const f of m.problems) {
      const el = draw(ctxFor(m, mode), [refOf(f)]);
      assert.deepEqual([rows(el), opened(el)], [[f.key], [f.key]], f.summary);
    }
  }
});

test("several open as a list of exactly those, and each opens in place", () => {
  const m = model();
  const four = m.problems.filter((f) => f.check_id === "sw.eol");
  assert.equal(four.length, 4);
  const ctx = ctxFor(m);
  const el = draw(ctx, four.map(refOf));
  assert.deepEqual(rows(el).sort(), four.map((f) => f.key).sort());
  assert.deepEqual(opened(el), []);
  assert.match(el.querySelector("h1").textContent, /4 problems/);
  assert.match(el.textContent, /All 45 problems/, "and the way to the rest");
  el.querySelectorAll(".f-row")[2].click();
  assert.deepEqual(opened(findings(ctx)), [rows(el)[2]]);
});

test("one fixed since: a check with one result shows that it passed", () => {
  const old = model().problems.find((f) => model().findings.filter((x) => x.check_id === f.check_id).length === 1);
  const pass = { ...old, status: "pass", severity: "info", summary: "Fine now", summary_key: null, evidence: {} };
  const el = draw(ctxFor(without(old.check_id, undefined, [pass])), [refOf(old)]);
  assert.match(el.querySelector("h1").textContent, /Nothing left to do/);
  assert.match(el.textContent, /Fine now/);
  assert.match(el.textContent, /This check passed/);
});

test("one of several gone: it is named, the others stay, and the check's rest is one press away", () => {
  const four = model().problems.filter((f) => f.check_id === "sw.eol");
  const ctx = ctxFor(without("sw.eol", (f) => f.summary === four[0].english));
  const el = draw(ctx, four.map(refOf));
  assert.equal(rows(el).length, 3);
  assert.match(el.querySelector("h1").textContent, /3 problems/);
  assert.match(el.querySelector(".prob-gone").textContent, /no longer found/);
  el.querySelector(".prob-gone button").click();
  assert.equal(ctx.m.byKey(ctx.went.at(-1).key).check_id, "sw.eol");
});

test("a check this computer does not have: never an empty page, and the link's text is not shown", () => {
  const el = draw(ctxFor(model()), [{ check_id: "call-555-0100.example", mark: "00000000" }]);
  assert.match(el.textContent, /No longer found on this computer/);
  assert.doesNotMatch(el.textContent, /example/);
});

test("a link from an older toast has a subject or only the check", () => {
  const m = model();
  assert.equal(resolve(m, [], [{ check_id: "sw.eol", mark: null, subject: null }]).found.length, 4, "all of them: it cannot say which");
  const f = m.problems.find((x) => x.evidence?.subject);
  assert.deepEqual(resolve(m, [], [{ check_id: f.check_id, mark: null, subject: f.evidence.subject }]).found, [f]);
});

test("what a monitor saw is not in the report: it is found among the events", () => {
  const m = model();
  const event = { check_id: "av.behaviour", domain: "software", severity: "high", status: "fail", summary: "x.exe did y", evidence: { detection_id: "d7" }, observed_at: new Date().toISOString() };
  const ctx = ctxFor(m);
  ctx.events = [event];
  const el = draw(ctx, [refOf(event)]);
  assert.match(el.querySelector(".f-row").textContent, /x\.exe did y/);
  assert.doesNotMatch(el.textContent, /Check again|Accept this risk/, "nothing to run again or accept");
  [...el.querySelectorAll("button")].find((b) => /Open Protection/.test(b.textContent)).click();
  assert.deepEqual([ctx.went.at(-1).section, ctx.went.at(-1).key], ["protection", "d7"]);
});

test("the service is down when an old notification is clicked: the way to start it, then the problem", () => {
  const f = model().problems[0];
  const ctx = ctxFor(build({ online: false, error: { code: "offline", message: "" } }));
  assert.match(draw(ctx, [refOf(f)]).textContent, /not running/);
  ctx.m = model();
  assert.deepEqual(opened(findings(ctx)), [f.key], "still asked for once the report is here");
});

test("the banner and the bell open the new problems they count, also after a second burst", () => {
  const all = model().problems;
  const step = (n) => { const s = status(); s.new_problems = all.slice(0, n).map((f) => ({ ...f, summary: f.english, evidence: f.evidence })); return model(s); };
  const ctx = ctxFor(step(0));
  observe(ctx, null, ctx.m);
  const names = (n) => all.slice(0, n).map(markOf).sort();
  for (const n of [1, 4, 6]) {
    observe(ctx, ctx.m, step(n));
    const banner = bannerStack(ctx);
    if (n > 1) assert.match(banner.textContent, new RegExp(`${n} new problems`));
    const kept = ctx.ui.banners;
    [...banner.querySelectorAll("button")].find((b) => /Details/.test(b.textContent)).click();
    assert.deepEqual(ctx.went.at(-1).only.map((r) => r.mark).sort(), names(n), `${n} from the banner`);
    ctx.ui.banners = kept;
  }
  document.body.append(...[noticeBell(ctx)].flat());
  document.getElementById("bell").click();
  document.querySelector(".nrow").click();
  assert.deepEqual(ctx.went.at(-1).only.map((r) => r.mark).sort(), names(6), "from the bell");
});

test("a problem whose numbers moved is told once, and the number told is the number opened", () => {
  const row = (subject, summary) => ({ check_id: "sw.updates.winget", domain: "software", severity: "high", status: "fail", summary, evidence: { subject } });
  const step = (rows) => { const s = status(); s.new_problems = rows; return model(s); };
  const ctx = ctxFor(step([]));
  observe(ctx, null, ctx.m);
  observe(ctx, ctx.m, step([row("App", "72 flaws"), row("Other", "3 flaws")]));
  observe(ctx, ctx.m, step([row("App", "73 flaws"), row("Other", "3 flaws"), row("Third", "1 flaw")]));
  const banner = bannerStack(ctx);
  assert.match(banner.textContent, /3 new problems/);
  [...banner.querySelectorAll("button")].find((b) => /Details/.test(b.textContent)).click();
  assert.equal(ctx.went.at(-1).only.length, 3);
});

test("a change names its check in the reader's language, and its items", () => {
  const e = { check_id: "agent.drift", summary: "x", evidence: { check: "net.dns.servers" }, summary_key: { key: "sum.drift.added", args: { title: "agent's own title", items: "'a'" } } };
  assert.match(said(e), /'a'/);
  assert.doesNotMatch(said(e), /agent's own title/);
});
