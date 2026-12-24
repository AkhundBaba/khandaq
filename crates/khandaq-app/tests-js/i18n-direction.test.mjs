// A Pashto or Dari sentence that starts with a Latin name still runs right to left.
import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { installDom } from "./dom-shim.mjs";

installDom();
globalThis.fetch = async (url) => ({ json: async () => (url.includes("en.json") ? { a: "LLMNR is on", b: "{n} left" } : { a: "LLMNR فعال دی", b: "پاتې {n}" }) });
const { setLang, t, withoutIsolates } = await import("../ui/js/i18n.js");

test("right-to-left mark before a Latin first word, only where it is needed", async () => {
  await setLang("ps");
  assert.equal(t("a"), "\u200fLLMNR فعال دی");
  assert.equal(withoutIsolates(t("a")), "LLMNR فعال دی");
  assert.equal(t("b", { n: 3 }), "پاتې 3");
  assert.equal(t("Missing.key"), "Missing.key");
  await setLang("en");
  assert.equal(t("a"), "LLMNR is on");
});
