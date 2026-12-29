// Platform support (session 6B): the by-hand commands a failed update plan
// leaves the person with name both snap and Flatpak.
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
  const file = fileURLToPath(new URL(String(url), ui));
  try {
    const body = fs.readFileSync(file, "utf8");
    return { ok: true, json: async () => JSON.parse(body), text: async () => body };
  } catch {
    return { ok: false, json: async () => ({}), text: async () => "" };
  }
};
globalThis.location = { search: "", hash: "" };
const { byHand } = await import("../ui/js/flows.js");
const { setLang } = await import("../ui/js/i18n.js");
const { about } = await import("../ui/js/screens/about.js");
const { remedyParts } = await import("../ui/js/remedy.js");
await setLang("en");

function aboutText(os) {
  const ctx = { info: { os, version: "1.0.0", git_hash: "abc", build_date: "2026-11-13" }, m: { online: false, status: null }, ui: {}, prefs: {}, rerender() {}, nav() {} };
  const root = document.createElement("div");
  const out = about(ctx);
  for (const n of [out].flat()) if (n) root.appendChild(n);
  return root.textContent;
}

test("About identifies the running build on every platform", () => {
  for (const os of ["macos", "windows", "linux"]) {
    const text = aboutText(os);
    assert.ok(text.includes("1.0.0") && text.includes("abc") && text.includes("2026-11-13"));
  }
});

test("app updates by hand: snaps and Flatpak refs go to their own tool", () => {
  assert.equal(byHand("linux", "sw.package.upgrade").text, "sudo snap refresh; sudo flatpak update --system");
  assert.equal(
    byHand("linux", "sw.package.upgrade", { package: "firefox,app/org.gimp.GIMP/x86_64/stable" }).text,
    "sudo snap refresh firefox && sudo flatpak update --system app/org.gimp.GIMP/x86_64/stable",
  );
  assert.equal(byHand("linux", "sw.package.upgrade", { only: "runtime/org.gnome.Platform/x86_64/46" }).text, "sudo flatpak update --system runtime/org.gnome.Platform/x86_64/46");
  // Anything that is not a plain ref never reaches the command line.
  assert.equal(byHand("linux", "sw.package.upgrade", { only: "app/x;rm -rf ~/y,a b" }), null);
});

test("a fix step promises undo only for an action that has one", () => {
  const actions = new Map([["os.update.install", { title: "Install system updates", reversible: false }], ["fix.setting", { title: "Fix", reversible: true }]]);
  const step = (action_id) => {
    const f = { key: "k", remedy: { tier: "auto", steps: [{ kind: "fix", action_id, args: {} }] } };
    return remedyParts({ actions, info: { os: "linux", open_targets: [] } }, f).items[0].textContent;
  };
  assert.match(step("os.update.install"), /cannot be undone/);
  assert.match(step("fix.setting"), /you can undo it/);
});
