// Protection's list of events: only what the agent reports, newest first, and
// whatever waits for a person stays open.
//
//   node --test crates/khandaq-app/tests-js/
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { installDom } from "./dom-shim.mjs";

installDom();
const { protection, timeline } = await import("../ui/js/screens/protection.js");
const { build, questionOf, refOf } = await import("../ui/js/model.js");
const { setLang } = await import("../ui/js/i18n.js");
const en = JSON.parse(fs.readFileSync(new URL("../ui/i18n/en.json", import.meta.url), "utf8"));
globalThis.fetch = async () => ({ ok: true, json: async () => en });
await setLang("en");
const fixture = (name) => JSON.parse(fs.readFileSync(new URL(`../fixtures/${name}`, import.meta.url), "utf8"));

const state = () => fixture("av_state.json");
const ctxFor = (s) => ({
  m: build({ online: true, error: null, status: fixture("status.json"), acceptances: [], received_at: "2026-11-18T10:00:00Z" }),
  info: { os: "windows" }, prefs: { lang: "en" }, ui: { av: { for: "2026-11-18T10:00:00Z", state: s } },
  actions: new Map(["av.scan.quick", "av.scan.full", "av.settings.set"].map((id) => [id, { title: id }])), events: [], audit: [], rerender() {}, nav() {},
});

test("every event is one the agent reported, newest first", () => {
  const s = state();
  const all = timeline(ctxFor(s), s, []);
  const reported = new Set([...s.detections.map((d) => d.found_at), ...(s.behaviour?.detections || []).map((d) => d.at), ...s.history.map((x) => x.started_at), s.selftest?.at]);
  assert.ok(all.length > 0);
  for (const e of all) assert.ok(reported.has(e.at), e.at);
  assert.deepEqual(all.map((e) => +new Date(e.at)), all.map((e) => +new Date(e.at)).sort((a, b) => b - a));
});

test("an empty agent gives an empty day", () => {
  const s = { ...state(), detections: [], behaviour: null, history: [], selftest: null };
  assert.deepEqual(timeline(ctxFor(s), s, []), []);
});

test("a detection waits only while its finding is open and nothing has dealt with it", () => {
  const s = state();
  const d = { ...s.detections[0], sha256: "f00d", handled_by: null };
  const one = { ...s, detections: [d], behaviour: null, history: [], selftest: null, quarantine: [] };
  const finding = { check_id: "av.scan.detections", status: "fail", evidence: { sha256: "f00d" } };
  const at = (st, findings) => timeline(ctxFor(st), st, findings)[0];
  assert.equal(at(one, [finding]).open, true);
  assert.equal(at(one, [finding]).acts.length, 2, "quarantine or exclude");
  assert.equal(at(one, []).open, false, "the file is gone");
  assert.equal(at({ ...one, quarantine: [{ sha256: "f00d" }] }, [finding]).open, false, "in quarantine");
});

test("a program frozen on weak evidence is one question with two answers, and says how it ended", () => {
  const s = state();
  const base = s.behaviour.detections[0];
  const event = (more, evidence = {}) => {
    const d = { ...base, quarantined: undefined, ...more, evidence: { signed_by: "Example Browser Inc", ...evidence } };
    const st = { ...s, detections: [], history: [], selftest: null, behaviour: { ...s.behaviour, detections: [d] } };
    return timeline(ctxFor(st), st, [])[0];
  };
  const held = event({ state: "held" });
  assert.equal(held.open, true, "never folded away");
  assert.deepEqual(held.acts.map((b) => b.textContent), ["bh.continue", "bh.stop"].map((k) => en[k]));
  assert.match(held.more[0].textContent, /Example Browser Inc/);
  const ended = (more, evidence) => { const e = event(more, evidence); return [e.out, e.open, e.acts.filter(Boolean).some((b) => /False alarm/.test(b.textContent))]; };
  assert.deepEqual(ended({ state: "released" }), [en["bh.state.continued"], false, false]);
  assert.deepEqual(ended({ state: "contained" }), [en["bh.state.stopped"], false, false]);
  assert.deepEqual(ended({ state: "contained" }, { contained_by: "agent:stopping" }), [en["bh.state.stopped_closing"], false, false]);
  assert.deepEqual(ended({ state: "ended" }), [en["bh.state.ended"], false, false]);
});

test("a notice about a frozen program opens that question", () => {
  const f = { check_id: "av.behaviour", summary: "browser.exe is frozen", status: "fail", severity: "critical", evidence: { response: "held", detection_id: "17-7" } };
  const m = { ...ctxFor(state()).m, newProblems: [f] };
  assert.equal(questionOf(m, [], [refOf(f)]), "17-7");
  const done = { ...f, evidence: { ...f.evidence, response: "suspended" } };
  assert.equal(questionOf({ ...m, newProblems: [done] }, [], [refOf(done)]), null, "nothing to decide");
});

test("the page draws, with one main button", () => {
  const el = protection(ctxFor(state()));
  assert.equal(el.querySelectorAll(".rs-btn-primary").length, 1);
  assert.equal(el.querySelectorAll("h1").length, 1);
});
