// "Check again" always ends in an answer: fixed, still there, or could not be read.
//
//   node --test crates/khandaq-app/tests-js/
import { test } from "node:test";
import assert from "node:assert/strict";
import { installDom } from "./dom-shim.mjs";

installDom();
const { sayAgain } = await import("../ui/js/screens/common.js");

const was = { check_id: "a.b", title: "Backup", counted: true, observed_at: "2026-12-01T10:00:00Z", level: "warn", summary: "old" };
const said = (now) => {
  document.querySelectorAll(".rs-toast").forEach((x) => x.remove());
  const ctx = { again: new Map([["a.b", was]]), m: { findings: [{ ...was, ...now }] } };
  sayAgain(ctx);
  return { text: document.querySelectorAll(".rs-toast").map((x) => x.textContent).join(""), waiting: ctx.again.size };
};
const later = "2026-12-01T10:01:00Z";

test("the answer waits for a newer result", () => assert.deepEqual(said({}), { text: "", waiting: 1 }));
test("each outcome is said once, in its own words", () => {
  for (const [now, key] of [[{ counted: true }, "again_same"], [{ counted: false, level: "unknown" }, "again_unknown"], [{ counted: false, level: "ok" }, "again_fixed"]]) {
    const { text, waiting } = said({ ...now, observed_at: later });
    assert.match(text, new RegExp(key));
    assert.equal(waiting, 0);
  }
});
