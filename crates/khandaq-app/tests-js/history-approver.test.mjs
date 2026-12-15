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
await setLang("en");

test("a self-reported run is not shown as approved", () => {
  assert.equal(approver({ approved_by: "PC\\amr (self-reported)" }).textContent, "Reported by PC\\amr (not seen by the service)");
  assert.ok(approver({ approved_by: "PC\\amr" }).textContent.includes("Approved by PC\\amr"));
  assert.ok(approver({ approved_by: "policy:av-schedule" }).textContent.includes("Automatic"));
});
