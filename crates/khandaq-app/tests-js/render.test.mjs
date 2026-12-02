// Redraws keep the person's place: focus, caret, typed text, open sections,
// segmented controls, and the notification panel's focus cycle.
//
//   node --test crates/khandaq-app/tests-js/
//
// Runs on Node 20+ with the small DOM in dom-shim.mjs; no packages, no browser.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { installDom, pointerDown, press, type } from "./dom-shim.mjs";

installDom();
const { h, redraw, rovingRadio } = await import("../ui/js/dom.js");
const notices = await import("../ui/js/notices.js");

let root;
let shell;

// One document for the whole file (notices.js listens on it once); each test
// starts from an empty body.
beforeEach(() => {
  for (const n of [...document.body.childNodes]) n.remove();
  document.activeElement.blur();
  root = h("div", { id: "app" });
  document.body.append(root);
  shell = null;
});

/** A screen as app.js draws one: regions built from state, redrawn in place. */
function draw(build, opts = {}) {
  ({ shell } = redraw(root, shell, {
    mode: "main", fresh: build(), frame: (f) => h("div", { class: "app" }, ...Object.values(f)), ...opts,
  }));
  return shell;
}

test("focus stays on the same control when its region is redrawn", () => {
  let n = 1;
  const build = () => ({
    view: h("main", {},
      h("p", {}, `Checked ${n} times`),
      h("button", { type: "button", id: "scan" }, "Scan"),
      h("button", { type: "button" }, "Export"),
      h("a", { href: "#x", dataset: { key: "row-7" } }, "Row 7")),
  });
  draw(build);
  // By text: the second, unkeyed button.
  root.querySelectorAll("button")[1].focus();
  n = 2;
  draw(build);
  assert.equal(document.activeElement.textContent, "Export");
  assert.ok(document.activeElement.isConnected, "focus is on the new node, not a detached one");

  root.querySelector("[data-key='row-7']").focus();
  n = 3;
  draw(build);
  assert.equal(document.activeElement.getAttribute("data-key"), "row-7");
  assert.ok(root.querySelector("p").textContent.includes("3"));
});

test("a region whose render did not change keeps its nodes", () => {
  let progress = 10;
  const build = () => ({
    top: h("header", {}, h("span", {}, `${progress}%`)),
    view: h("main", {}, h("input", { type: "text", id: "q" })),
  });
  draw(build);
  const input = root.querySelector("#q");
  progress = 20;
  const { replaced } = redraw(root, shell, { mode: "main", fresh: build(), frame: () => null });
  assert.deepEqual(replaced, ["top"]);
  assert.equal(root.querySelector("#q"), input, "the page was left alone");
});

test("typed text, caret, ticks and open sections survive a redraw", () => {
  let tick = 0;
  const build = () => ({
    view: h("main", {},
      h("p", {}, `tick ${tick}`),
      h("input", { type: "password", id: "breach-pw" }),
      h("input", { type: "email", id: "breach-email" }),
      h("input", { type: "checkbox", id: "c1" }),
      h("textarea", { id: "note" }),
      h("select", { id: "fmt", value: "csv" }, h("option", { value: "json" }, "JSON"), h("option", { value: "csv" }, "CSV")),
      h("details", {}, h("summary", {}, "Technical details"), h("p", {}, "...")),
      h("p", { role: "status", "aria-live": "polite", class: "status" })),
  });
  draw(build);
  type(root.querySelector("#breach-email"), "me@example.org");
  type(root.querySelector("#note"), "some note");
  root.querySelector("#c1").checked = true;
  root.querySelector("#fmt").value = "json";
  root.querySelector("details").open = true;
  root.querySelector(".status").textContent = "Checking…";
  const pw = root.querySelector("#breach-pw");
  type(pw, "hunter22");
  pw.setSelectionRange(2, 5);

  tick = 1;
  draw(build);
  const pw2 = root.querySelector("#breach-pw");
  assert.notEqual(pw2, pw, "the region was redrawn");
  assert.equal(pw2.value, "hunter22");
  assert.equal(document.activeElement, pw2);
  assert.deepEqual([pw2.selectionStart, pw2.selectionEnd], [2, 5]);
  assert.equal(root.querySelector("#breach-email").value, "me@example.org");
  assert.equal(root.querySelector("#note").value, "some note");
  assert.equal(root.querySelector("#c1").checked, true);
  assert.equal(root.querySelector("#fmt").value, "json");
  assert.equal(root.querySelector("details").open, true);
  assert.equal(root.querySelector(".status").textContent, "Checking…");
});

test("a value the screen itself changed wins over the old one", () => {
  let saved = "";
  const build = () => ({ view: h("main", {}, h("p", {}, saved), h("input", { type: "text", id: "path", value: saved })) });
  draw(build);
  type(root.querySelector("#path"), "C:\\Users");
  saved = "D:\\"; // the program now draws a different value
  draw(build);
  assert.equal(root.querySelector("#path").value, "D:\\");
});

test("a new screen carries focus only, not values", () => {
  let screen = "a";
  const build = () => ({ view: h("main", {}, h("h1", { tabindex: "-1" }, screen), h("input", { type: "text", id: "f" })) });
  draw(build);
  type(root.querySelector("#f"), "typed");
  screen = "b";
  draw(build, { carry: false, force: ["view"], focus: () => root.querySelector("h1") });
  assert.equal(root.querySelector("#f").value, "");
  assert.equal(document.activeElement.tagName, "H1");
});

test("a button whose label changes keeps focus by position", () => {
  let all = false;
  const build = () => ({ view: h("main", {}, h("p", {}, String(all)), h("button", { type: "button" }, all ? "Show fewer" : "Show all")) });
  draw(build);
  root.querySelector("button").focus();
  all = true;
  draw(build);
  assert.equal(document.activeElement.textContent, "Show fewer");
});

test("a segmented control keeps focus on the picked segment", () => {
  let value = "all";
  const counts = { all: 4, crit: 1, warn: 3 };
  // Built as the screens build theirs (findings.js, settings.js seg()).
  const build = () => {
    const seg = h("div", { class: "rs-seg", role: "radiogroup", "aria-label": "Show" },
      Object.keys(counts).map((id) => h("button", {
        type: "button", role: "radio", "aria-checked": String(id === value), tabindex: id === value ? "0" : "-1",
        dataset: { key: `seg:findings:${id}` },
        onclick: () => { value = id; counts.all += 0; draw(build); },
      }, id, " ", String(counts[id]))));
    rovingRadio(seg);
    return { view: h("main", {}, seg, h("p", {}, `showing ${value}`)) };
  };
  draw(build);
  root.querySelector("[data-key='seg:findings:all']").focus();

  press("ArrowRight");
  assert.equal(value, "crit");
  assert.equal(document.activeElement.getAttribute("data-key"), "seg:findings:crit");
  assert.equal(document.activeElement.getAttribute("aria-checked"), "true");
  assert.ok(document.activeElement.isConnected);

  press("ArrowRight");
  press("ArrowLeft");
  assert.equal(value, "crit");
  assert.equal(document.activeElement.getAttribute("data-key"), "seg:findings:crit");

  // A label that changes (the count after a scan) does not lose it either.
  counts.crit = 2;
  draw(build);
  assert.equal(document.activeElement.getAttribute("data-key"), "seg:findings:crit");
});

// ------------------------------------------------------------ notifications

function bellScreen() {
  let redraws = 0;
  const ctx = { m: { findings: [] }, ui: {}, nav() {}, rerender: () => { redraws++; } };
  const top = h("header", {}, notices.noticeBell(ctx), h("button", { type: "button", id: "scan" }, "Scan"));
  const page = h("main", {}, h("p", {}, "page text"));
  root.append(top, page);
  return { ctx, page, redraws: () => redraws };
}

test("the notification panel: focus moves in, Esc closes and returns it to the bell", () => {
  const { redraws } = bellScreen();
  const bell = document.getElementById("bell");
  bell.focus();
  bell.click();
  const panel = document.getElementById("notices");
  assert.ok(panel, "panel open");
  assert.equal(bell.getAttribute("aria-expanded"), "true");
  assert.equal(document.activeElement, panel, "focus moved into the panel");
  assert.equal(redraws(), 0, "opened without a redraw");

  press("Escape");
  assert.equal(document.getElementById("notices"), null, "closed");
  assert.equal(bell.getAttribute("aria-expanded"), "false");
  assert.equal(document.activeElement, bell, "focus back on the bell");
  assert.equal(redraws(), 0);
});

test("the notification panel closes on a click outside it", async () => {
  bellScreen();
  const bell = document.getElementById("bell");
  bell.click();
  assert.ok(document.getElementById("notices"));
  // Clicking inside keeps it open.
  pointerDown(document.getElementById("notices-h"));
  assert.ok(document.getElementById("notices"));
  document.getElementById("notices").focus();

  // Plain page text: nothing takes focus, so it goes back to the bell.
  pointerDown(root.querySelector("main p"));
  assert.equal(document.getElementById("notices"), null);
  await new Promise((r) => setTimeout(r, 5));
  assert.equal(document.activeElement, bell);

  // A focusable control outside: it closes and focus stays where the person clicked.
  bell.click();
  const scan = document.getElementById("scan");
  pointerDown(scan);
  assert.equal(document.getElementById("notices"), null);
  await new Promise((r) => setTimeout(r, 5));
  assert.equal(document.activeElement, scan);
});

test("the bell toggles the panel and Tab out of it closes it", () => {
  bellScreen();
  const bell = document.getElementById("bell");
  bell.click();
  bell.click();
  assert.equal(document.getElementById("notices"), null);
  assert.equal(document.activeElement, bell);

  bell.click();
  document.getElementById("scan").focus(); // focus left the panel
  assert.equal(document.getElementById("notices"), null);
  assert.equal(document.activeElement, document.getElementById("scan"));
});

test("an open panel stays open, with focus inside, across a top-bar redraw", () => {
  const ctx = { m: { findings: [] }, ui: {}, nav() {}, rerender() {} };
  let n = 0;
  const build = () => ({ top: h("header", {}, h("span", {}, String(n)), notices.noticeBell(ctx)) });
  draw(build);
  document.getElementById("bell").click();
  assert.equal(document.activeElement.id, "notices");
  n = 1;
  draw(build);
  assert.ok(document.getElementById("notices").isConnected);
  assert.equal(document.activeElement, document.getElementById("notices"));
  press("Escape");
  assert.equal(document.activeElement, document.getElementById("bell"));
});
