// Home's four lines: the geometry (lines.js), findings to trenches
// (trenches.js), and the states the screen draws (screens/overview.js).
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
const { Lines, dip, spread, trenchSize } = await import("../ui/js/lines.js");
const { labelWidths, shortName, trenches } = await import("../ui/js/trenches.js");
const api = await import("../ui/js/api.js");
const { build, fullScan, toneOf } = await import("../ui/js/model.js");
const { match, overview } = await import("../ui/js/screens/overview.js");
const { setLang } = await import("../ui/js/i18n.js");
await setLang("en");

const read = (name) => JSON.parse(fs.readFileSync(new URL(`../fixtures/${name}.json`, import.meta.url), "utf8"));
const insights = read("insights");
const snapshot = (change = () => {}, online = true) => {
  const status = read("status");
  change(status);
  return { online, error: online ? null : { code: "offline", message: "" }, status, acceptances: [] };
};
const model = (change, online) => build(snapshot(change, online));
const items = (layers) => layers.flatMap((l) => l.items);

// ------------------------------------------------------------- geometry

test("a trench is flat at its floor, zero at its rims, and even on both sides", () => {
  const cut = { cx: 100, w: 40, wall: 20 };
  assert.equal(dip(cut, 100), 1);
  assert.equal(dip(cut, 60), 0);
  assert.equal(dip(cut, 200), 0);
  assert.equal(dip(cut, 70), dip(cut, 130));
  assert.ok(dip(cut, 65) < dip(cut, 75));
});

test("a costlier problem digs wider and deeper, and always leaves room for its words", () => {
  const space = { W: 1200, gap: 110, slot: 200 };
  const sizes = [1, 3, 7.5, 15, 30].map((c) => trenchSize(c, space));
  for (let i = 1; i < sizes.length; i++) assert.ok(sizes[i].w >= sizes[i - 1].w && sizes[i].D >= sizes[i - 1].D);
  assert.ok(sizes[3].D > sizes[0].D * 1.5);
  for (const gap of [62, 80, 140]) assert.ok(trenchSize(30, { ...space, gap }).D <= gap - 38);
  assert.ok(sizes.at(-1).w * 2 < space.slot);
});

test("trenches keep their order and distance inside the line", () => {
  assert.deepEqual(spread([300, 310, 900], 150, 250, 950), [300, 450, 900]);
  assert.deepEqual(spread([800, 890, 900], 150, 250, 950), [650, 800, 950]);
  assert.deepEqual(spread([], 150, 0, 100), []);
});

test("the engine keeps a cut across redraws, closes a fixed one, and comes to rest", () => {
  const create = document.createElement.bind(document);
  document.createElement = (tag) => Object.assign(create(tag), tag === "canvas" ? { getContext: () => ({}) } : {});
  const lines = new Lines(() => {});
  document.createElement = create;
  lines.W = 1000;
  const cut = { id: "a", x: 500, w: 40, D: 30 };
  const rest = () => { let n = 0; while (lines.step(0.016, true)) if (++n > 2000) throw new Error("never comes to rest"); return n; };
  lines.set(0, 100, [cut]);
  rest();
  assert.equal(lines.cut("a").h, 1);
  lines.set(0, 120, [{ ...cut, x: 520 }]);
  assert.equal(lines.cut("a").h, 1, "moved, not reopened");
  assert.equal(rest(), 0, "nothing moves, nothing runs");

  // A scan closes the cuts; its front stands where the agent says, and they open when it ends.
  lines.scan(0.5);
  rest();
  assert.equal(lines.cut("a").h, 0);
  assert.equal(lines.front, 0.5);
  lines.scan(null);
  rest();
  assert.equal(lines.front, null);
  assert.equal(lines.cut("a").h, 1);

  lines.set(0, 120, []);
  assert.equal(lines.cut("a").to, 0);
  rest();
  assert.equal(lines.cut("a"), undefined);

  // Motion off: one step, the end state.
  lines.set(0, 120, [cut]);
  lines.step(0, false);
  assert.equal(lines.cut("a").h, 1);
});

// ----------------------------------------------------- findings to trenches

test("every problem is in exactly one trench of its own layer, and costs add up to the score's loss", () => {
  const m = model();
  const layers = trenches(m, insights);
  assert.deepEqual(layers.map((l) => l.domain), ["network", "software", "os", "hardware"]);
  for (const { d, items: list } of layers) {
    const inside = list.filter((x) => !x.unknown).flatMap((x) => x.findings.map((f) => f.key));
    assert.deepEqual([...inside].sort(), d.problems.map((f) => f.key).sort());
    assert.ok(list.length <= 4);
    assert.ok(list.every((x) => x.at > 0 && x.at < 1));
    assert.equal(list.some((x) => x.unknown), d.unknown.length > 0);
  }
  assert.equal(items(layers).reduce((n, x) => n + x.cost, 0), m.score.lost);
  // 15 points back for Office: score.rs, not a guess.
  assert.equal(items(layers).find((x) => x.id === "sw.eol").gain, 15);
});

test("when a layer has more than fits, the largest stay and one trench holds the rest", () => {
  const m = model();
  const software = trenches(m, insights, 2).find((l) => l.domain === "software").items;
  assert.equal(software.length, 2);
  assert.ok(software.some((x) => x.id === "sw.eol"));
  const more = software.find((x) => x.more);
  assert.equal(more.more, 4, "problems, not checks");
  assert.equal(more.gain, null);
});

test("a gain shows only where the score is sure of it", () => {
  // The agent counted something this file does not know about.
  const m = model((s) => { s.report.score.lost += 1; });
  const list = items(trenches(m, insights)).filter((x) => !x.unknown && !x.more);
  const named = new Set(m.score.drivers.map((d) => d.check_id));
  for (const x of list) assert.equal(x.gain !== null, named.has(x.id), x.id);
});

test("a trench's short name is real, and never says the opposite of the problem", () => {
  const m = model();
  const name = (id, change = {}) => shortName({ ...m.problems.find((f) => f.check_id === id), ...change }, m.runs.find((r) => r.check_id === id).title);
  assert.equal(name("sw.eol"), "Microsoft Office 2021");
  assert.equal(name("net.firewall.remote_rules"), "File and Printer Sharing");
  assert.equal(name("os.hardening.llmnr"), "LLMNR is enabled", "a short sentence stays");
  assert.equal(name("sw.browser.extensions"), "Browser extensions", "else the check's title");

  const long = "Something long is wrong here and it needs a whole sentence";
  assert.equal(name("os.hardening.llmnr", { summary: long }), long, 'not "LLMNR disabled"');
  assert.equal(name("sw.browser.extensions", { summary: long, evidence: { subject: "S-1-5-21-7" } }), "Browser extensions", "an id is no name");
  assert.equal(name("sw.browser.extensions", { summary: `${long}: AnyDesk`, evidence: { subject: "AnyDesk" } }), "AnyDesk");
});

test("labels take the free width up to their neighbours and never overlap", () => {
  assert.deepEqual(labelWidths([500], [180], 300, 1000), [180]);
  const xs = [400, 560, 900];
  const got = labelWidths(xs, [300, 60, 300], 260, 1000);
  assert.equal(got[1], 60);
  assert.ok(got[0] > 160, "a short neighbour leaves its room");
  for (let i = 1; i < xs.length; i++) assert.ok(xs[i - 1] + got[i - 1] / 2 <= xs[i] - got[i] / 2);
  assert.ok(xs[0] - got[0] / 2 >= 260 && xs[2] + got[2] / 2 <= 1000);
});

test("the browser preview is one backend, however its first calls fall", async () => {
  const seen = [];
  const first = [api.getState(), api.call({ cmd: "status" })];
  api.onState((s) => seen.push(s));
  await Promise.all(first);
  await api.call({ cmd: "accept", check_id: "sw.eol" });
  assert.equal(seen.length, 1);
  assert.equal((await api.getState()).acceptances.length, 1);
});

// --------------------------------------------------------------- the screen

function home(m, extra = {}) {
  const ctx = { m, insights, info: { demo: true, os: "windows", host: "PC-1" }, prefs: { mode: "simple" }, ui: {}, actions: new Map(), nav() {}, rerender() {}, scanNow() {}, ...extra };
  const el = overview(ctx);
  document.body.replaceChildren(el);
  return { ctx, el, text: el.textContent };
}

const scanning = (done, total) => (s) => { s.scanning = true; s.scan_progress = { done, total, current_check: "net.wifi.open_profiles", current_title: "x" }; };

test("Home says the verdict, the score and every trench in words", () => {
  const m = model();
  const { el, text } = home(m);
  assert.equal(el.querySelectorAll("h1").length, 1);
  assert.match(text, /3 serious problems need you/);
  assert.match(text, /13 smaller/, "the smaller ones are counted, not hidden");
  assert.match(text, /71/);
  assert.match(text, /At risk/);
  const tags = el.querySelectorAll(".tag");
  assert.equal(tags.length, items(trenches(m, insights)).length);
  for (const b of tags) assert.ok(b.getAttribute("aria-label").includes(b.children[0].textContent), "the words on screen are in its name");
  assert.match(tags.find((b) => b.dataset.cut === "net.firewall.remote_rules").getAttribute("aria-label"), /10 inbound/, "the whole sentence too");
  assert.equal(el.querySelectorAll(".stage .rs-btn-primary").length, 1);
});

test("a full scan shows only its real progress: no score, no problems", () => {
  const m = model((s) => scanning(12, s.report.runs.length)(s));
  assert.ok(fullScan(m));
  assert.equal(toneOf(m), "scan");
  const { el, text } = home(m);
  assert.match(text, /12 of 64/);
  assert.equal(el.querySelector(".kq-score"), null);
  assert.equal(el.querySelectorAll(".tag").length, 0);
});

test("a background pass of a few checks leaves Home as it is", () => {
  const m = model(scanning(1, 5));
  assert.ok(!fullScan(m));
  assert.equal(toneOf(m), "at_risk");
  assert.ok(home(m).el.querySelector(".kq-score"));
});

test("never scanned: the neutral ground and a way to start; offline: the way back", () => {
  const never = model((s) => { s.report = null; });
  assert.equal(toneOf(never), "");
  const { el, text } = home(never);
  assert.match(text, /No result yet/);
  assert.equal(el.querySelectorAll(".rs-btn-primary").length, 1);
  assert.equal(el.querySelector(".kq-score"), null);

  assert.equal(toneOf(model(undefined, false)), "");
  const off = home(model(undefined, false)).text;
  assert.match(off, /not running/);
  assert.match(off, /See the last results/);
  assert.doesNotMatch(off, /nothing to show/);
  assert.match(home(build({ online: false, error: { code: "offline", message: "" } })).text, /Protection/);
});

test("the light follows the agent's verdict, not the number", () => {
  assert.equal(toneOf(model((s) => { s.report.score.value = 95; s.report.score.verdict = "critical"; })), "critical");
});

test("an opened trench shows each problem behind it and one main button; a fixed one closes", () => {
  const { el, ctx } = home(model(), { ui: { home: { open: "sw.eol" } } });
  assert.equal(el.querySelectorAll(".strands li").length, 4);
  assert.match(el.querySelector("h1").textContent, /Office 2021/);
  assert.ok(el.querySelectorAll(".rs-btn-primary").length <= 1);
  assert.equal(ctx.ui.home.open, "sw.eol");
  assert.equal(home(model(), { ui: { home: { open: "sw.gone" } } }).ctx.ui.home.open, null);
});

test("the find box matches every word, anywhere in a row", () => {
  const list = [{ text: "LLMNR is enabled", also: "os.hardening.llmnr Operating system" }, { text: "Scan now" }];
  assert.deepEqual(match(list, "llmnr system").map((r) => r.text), ["LLMNR is enabled"]);
  assert.deepEqual(match(list, "  "), []);
  assert.equal(match(list, "zzz").length, 0);
});
