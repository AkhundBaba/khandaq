// History names who approved a change; runs a user's own session reported
// are shown as reports, never as approvals.
//
//   node --test crates/khandaq-app/tests-js/
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { installDom } from "./dom-shim.mjs";

installDom();
const ui = new URL("../ui/", import.meta.url);
globalThis.fetch = async (url) => {
  const body = fs.readFileSync(fileURLToPath(new URL(String(url), ui)), "utf8");
  return { ok: true, json: async () => JSON.parse(body), text: async () => body };
};
globalThis.location = { search: "", hash: "" };
const { setLang } = await import("../ui/js/i18n.js");
const { approver } = await import("../ui/js/screens/sections.js");
const { runOf, touched } = await import("../ui/js/screens/history.js");
const { linePath, plot } = await import("../ui/js/screens/trend.js");
await setLang("en");

test("a change names what it touched, once each with a count", () => {
  const said = (names) => [touched({ items: names.map((name) => ({ name })) })].flat(9).map((x) => x?.textContent ?? x ?? "").join("");
  assert.equal(said(["chrome.exe (process 12)", "chrome.exe (process 40)", "C:\\Temp\\a.bin"]), "chrome.exe × 2, a.bin");
  assert.match(said(["a", "b", "c", "d", "e"]), /^a, b, c \+?2/);
});

test("a self-reported run is not shown as approved", () => {
  assert.equal(approver({ approved_by: "PC\\amr (self-reported)" }).textContent, "Reported by PC\\amr (not seen by the service)");
  assert.ok(approver({ approved_by: "PC\\amr" }).textContent.includes("Approved by PC\\amr"));
  assert.ok(approver({ approved_by: "policy:av-schedule" }).textContent.includes("Automatic"));
});

test("a change offers its undo only when exactly one kept run belongs to it", () => {
  const o = { action_id: "fix.setting", started_at: "2026-12-24T10:00:00Z", finished_at: "2026-12-24T10:00:05Z" };
  const run = (id, at) => ({ id, applied_at: at, priors: [{}] });
  const mine = run("r1", "2026-12-24T10:00:03Z");
  assert.equal(runOf(o, [mine, run("r2", "2026-12-24T11:00:00Z")]), mine);
  assert.equal(runOf(o, [mine, run("r2", "2026-12-24T10:00:04Z")]), null, "two in the same window: not certain");
  assert.equal(runOf({ ...o, action_id: "sw.package.upgrade" }, [mine]), null);
});

test("the line runs from the first scan to the last and breaks where a value is missing", () => {
  const at = (h) => new Date(Date.UTC(2026, 11, 1, h)).toISOString();
  const pts = [[0, 60], [1, null], [3, 70], [4, 100]].map(([h, v]) => ({ at: at(h), v }));
  const { lo, dots } = plot(pts, (p) => p.v, 240, 80);
  assert.equal(lo, 50);
  assert.deepEqual(dots.map((d) => d.x), [0, 250, 750, 1000]);
  assert.equal(dots[3].y, 8);
  assert.equal(linePath(dots), `M0 ${dots[0].y}M750 ${dots[2].y}L1000 8`);
  assert.equal(plot([pts[0]], (p) => p.v, 240).dots[0].x, 1000, "one scan is today's");
});
