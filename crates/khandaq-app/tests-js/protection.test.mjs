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
const { build } = await import("../ui/js/model.js");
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

test("the page draws, with one main button", () => {
  const el = protection(ctxFor(state()));
  assert.equal(el.querySelectorAll(".rs-btn-primary").length, 1);
  assert.equal(el.querySelectorAll("h1").length, 1);
});
