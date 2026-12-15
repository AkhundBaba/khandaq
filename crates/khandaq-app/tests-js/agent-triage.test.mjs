// "My AI agent did something": the triage page's agent view draws the
// agent timeline (events and changed files by name and time), a fix button
// for an event that has one, and the empty state when nothing points at an agent.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { installDom } from "./dom-shim.mjs";

installDom();
const { build } = await import("../ui/js/model.js");
const { triage } = await import("../ui/js/screens/triage.js");

const status = JSON.parse(readFileSync(new URL("../fixtures/status.json", import.meta.url), "utf8"));
const snapshot = { demo: true, online: true, error: null, status, acceptances: [], received_at: new Date().toISOString(), polled_at: new Date().toISOString() };

function ctxFor(agent) {
  return {
    info: { demo: true, os: "windows" }, m: build(snapshot), prefs: { lang: "en", mode: "simple" }, ui: {},
    actions: new Map(), audit: [], route: { section: "triage", key: "agent" },
    insights: { triage: { sections: [], events: [], ...(agent ? { agent } : {}) } }, rerender: () => {}, nav: () => {},
  };
}

test("the agent view lists events and changed files, with the event's fix", () => {
  const agent = {
    agents: ["Claude Code"],
    timeline: [
      { at: "2026-12-15T10:00:00Z", kind: "credentials", file: { kind: "credentials", user: "alex", path: "/home/alex/.aws/credentials", first: "2026-12-15T10:00:00Z", last: "2026-12-15T10:00:00Z", files: 1 } },
      { at: "2026-12-15T09:00:00Z", kind: "behaviour", agent: "Claude Code",
        event: { check_id: "av.behaviour", status: "fail", severity: "high", summary: "bash ran a downloaded script", evidence: {}, fix: { action_id: "av.behaviour.contain", args: { id: "d1" } } } },
    ],
  };
  const el = triage(ctxFor(agent));
  const text = el.textContent;
  // The string tables are not loaded here: keys stand for the text.
  assert.match(text, /ir\.agent\.agents/);
  assert.match(text, /ir\.agent\.file\.credentials/);
  assert.match(text, /bash ran a downloaded script/);
  assert.ok([...el.querySelectorAll("button")].some((b) => b.textContent === "action.fix"), "the contain fix is offered");
  assert.equal(el.querySelector("ol.hist").querySelectorAll("li").length, 2);
});

test("nothing pointing at an agent says so", () => {
  const el = triage(ctxFor(null));
  assert.match(el.textContent, /ir\.agent\.none/);
});
