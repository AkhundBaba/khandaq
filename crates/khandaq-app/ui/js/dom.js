// Tiny DOM builder. Text always goes in as text nodes (never innerHTML), so
// finding summaries and evidence from the agent cannot inject markup.

export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
    else if (k === "dataset") Object.assign(el.dataset, v);
    else if (k === "value") setValue(el, v);
    else if (k === "checked") el.checked = el.defaultChecked = !!v;
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  append(el, children);
  // A <select> takes its value once its options are in.
  if (tag === "select" && attrs?.value != null) el.value = attrs.value;
  const init = initOf(el);
  if (init) el.__kqInit = init;
  return el;
}

// Inputs and textareas also get the value as their default, so it is part of
// the markup and a redraw can tell a new value from the program apart from
// one the person typed.
function setValue(el, v) {
  if (el.tagName === "INPUT" || el.tagName === "TEXTAREA") el.defaultValue = String(v);
  el.value = v;
}

export function append(el, children) {
  for (const c of children.flat(Infinity)) {
    if (c === undefined || c === null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

export function clear(el) {
  while (el.firstChild) el.firstChild.remove();
  return el;
}

// ------------------------------------------------- redraw without losing place
//
// Screens are built afresh from the model with h(); handlers close over the
// nodes they were built with. A redraw therefore puts new nodes in, but only
// where something changed (patchRegions), and carries the person's state over
// to the new nodes by key (saveState / restoreState): focus, caret and
// selection, typed values, ticked boxes, chosen options, open <details>,
// what a status line last said, and scroll positions.

// What a redraw has to carry over: everything that can hold focus or state.
const STATEFUL = "input, textarea, select, button, a, summary, details, [tabindex], [contenteditable], [aria-live], [role='status']";

/** The state h() built an element with; a redraw compares against it. */
function initOf(el) {
  const tag = el.tagName;
  if (tag === "INPUT") return { value: el.value, checked: el.checked };
  if (tag === "TEXTAREA" || tag === "SELECT") return { value: el.value };
  if (tag === "DETAILS") return { open: el.open };
  if (el.hasAttribute?.("aria-live") || el.getAttribute?.("role") === "status") return { text: el.textContent };
  return null;
}

/** The same properties as they are now. */
function nowOf(el, init) {
  const now = {};
  for (const k of Object.keys(init)) now[k] = k === "text" ? el.textContent : el[k];
  return now;
}

function changedFrom(init, now) {
  const out = {};
  let any = false;
  for (const k of Object.keys(init)) {
    if (init[k] !== now[k]) { out[k] = now[k]; any = true; }
  }
  return any ? out : null;
}

const sameInit = (a, b) => !!a && !!b && Object.keys(a).every((k) => a[k] === b[k]);

function ownKey(el) {
  const k = el.getAttribute("data-key");
  if (k) return `k:${k}`;
  if (el.id) return `#${el.id}`;
  const s = el.getAttribute("data-section");
  return s ? `s:${s}` : null;
}

const words = (s) => String(s || "").trim().replace(/\s+/g, " ").slice(0, 60);

/** What an element is and says, for a key when it has no data-key or id of its own. */
function nameOf(el) {
  const tag = el.tagName.toLowerCase();
  const attr = (n) => el.getAttribute(n) || "";
  if (tag === "input" || tag === "textarea" || tag === "select") return `${tag}:${attr("type")}:${attr("name") || attr("aria-label") || attr("placeholder")}`;
  if (tag === "details") return `details:${words(el.querySelector("summary")?.textContent)}`;
  if (tag === "button" || tag === "a" || tag === "summary") return `${tag}:${attr("aria-label") || words(el.textContent)}`;
  return `${tag}.${attr("class")}`;
}

/**
 * Every element under `root` that matches `sel`, under a key that names the
 * same element in the next redraw: its own data-key, id or data-section, or
 * else its nearest keyed ancestor plus what it is and says (numbered when that
 * repeats). `slot` is a second key, by position (the nth of its tag under the
 * same ancestor); focus falls back to it when a button's label just changed
 * ("Show all" becomes "Show fewer").
 */
export function keyed(root, sel = STATEFUL) {
  const byName = new Map();
  const bySlot = new Map();
  const keysOf = new Map();
  const counts = new Map();
  const unique = (base) => {
    const n = counts.get(base) || 0;
    counts.set(base, n + 1);
    return n ? `${base}~${n}` : base;
  };
  const walk = (parent, anchor) => {
    for (const el of parent.children) {
      const own = ownKey(el);
      const match = el.matches(sel);
      const name = own || match ? unique(own || `${anchor}>${nameOf(el)}`) : null;
      if (match) {
        const slot = unique(`${anchor}>@${el.tagName}`);
        byName.set(name, el);
        bySlot.set(slot, el);
        keysOf.set(el, { name, slot });
      }
      walk(el, own ? name : anchor);
    }
  };
  walk(root, "");
  return { byName, bySlot, keysOf };
}

function selectionOf(el) {
  try {
    if (typeof el.selectionStart !== "number") return null;
    return { start: el.selectionStart, end: el.selectionEnd, dir: el.selectionDirection, value: el.value };
  } catch {
    return null; // email, number: no selection API
  }
}

/**
 * Notes, before a redraw, everything under `root` that the person changed:
 * focus (and the caret in a text field), values that differ from what was
 * drawn, and scroll positions. `scrollers` names extra elements whose scroll
 * should survive (lists and panes); they are keyed like the rest.
 */
export function saveState(root, scrollers = "") {
  const sel = scrollers ? `${STATEFUL}, ${scrollers}` : STATEFUL;
  const map = keyed(root, sel);
  const items = [];
  for (const [el, k] of map.keysOf) {
    const init = el.__kqInit;
    const changed = init ? changedFrom(init, nowOf(el, init)) : null;
    const scroll = el.scrollTop || el.scrollLeft ? [el.scrollTop, el.scrollLeft] : null;
    if (changed || scroll) items.push({ el, key: k.name, init, changed, scroll });
  }
  const active = document.activeElement;
  let focus = null;
  if (active && active !== document.body && root.contains(active)) {
    const k = map.keysOf.get(active);
    focus = { el: active, name: k?.name, slot: k?.slot, sel: selectionOf(active) };
  }
  return { sel, items, focus };
}

/**
 * After a redraw: gives the new elements what the person had in the old ones.
 * A value is carried over only when the program drew the same thing both
 * times; when the screen itself changed the value (a field emptied after
 * sending), the new value stands. Focus goes to `opts.target` when given,
 * else to the new element with the old one's key. Returns the focused element.
 */
export function restoreState(root, saved, opts = {}) {
  const map = keyed(root, saved.sel);
  if (opts.values !== false) {
    for (const it of saved.items) {
      const el = map.byName.get(it.key);
      if (!el || el === it.el) continue;
      if (it.changed && sameInit(el.__kqInit, it.init)) {
        for (const [k, v] of Object.entries(it.changed)) {
          try {
            if (k === "text") el.textContent = v;
            else el[k] = v;
          } catch { /* a file input's value cannot be set */ }
        }
      }
      if (it.scroll) {
        el.scrollTop = it.scroll[0];
        el.scrollLeft = it.scroll[1];
      }
    }
  }
  const f = saved.focus;
  let target = opts.target || null;
  if (!target && f && !f.el.isConnected) target = (f.name && map.byName.get(f.name)) || (f.slot && map.bySlot.get(f.slot)) || null;
  if (target && target !== document.activeElement) {
    target.focus({ preventScroll: !opts.scrollIntoView });
    const s = f?.sel;
    if (s && target !== f.el && target.value === s.value) {
      try { target.setSelectionRange(s.start, s.end, s.dir || "none"); } catch { /* no selection API */ }
    }
  }
  return target;
}

/**
 * A screen in named regions (top bar, rail, page...). `newShell` records the
 * first draw; `patchRegions` then swaps in only the regions whose fresh
 * render differs from the previous fresh render, so a region nothing changed
 * in keeps its nodes and everything the person did there. `force` lists
 * regions to replace regardless. Returns the names of the regions replaced.
 */
export function newShell(mode, frame, fresh) {
  const pristine = {};
  for (const [name, el] of Object.entries(fresh)) pristine[name] = el.cloneNode(true);
  return { mode, frame, live: { ...fresh }, pristine };
}

export function patchRegions(shell, fresh, force = []) {
  const replaced = [];
  for (const [name, el] of Object.entries(fresh)) {
    const old = shell.live[name];
    const copy = el.cloneNode(true);
    if (!force.includes(name) && old?.isConnected && shell.pristine[name]?.isEqualNode(copy)) continue;
    old.replaceWith(el);
    shell.live[name] = el;
    shell.pristine[name] = copy;
    replaced.push(name);
  }
  return replaced;
}

/**
 * One redraw of `root`: notes the person's state, puts in the fresh regions
 * (all of them, in `frame(fresh)`, when there is no shell of this `mode` on
 * screen yet; else only those that changed, plus `force`), then carries the
 * state over. `carry: false` moves nothing but focus (a new screen). `focus`
 * is an element, or a function called once the new nodes are in, that wins
 * over where focus was. Returns the shell to pass next time and the names of
 * the regions replaced.
 */
export function redraw(root, shell, { mode, fresh, frame, force = [], scrollers = "", carry = true, focus = null, scrollIntoView = false }) {
  const saved = saveState(root, scrollers);
  let replaced;
  if (shell?.mode === mode && shell.frame.isConnected) {
    replaced = patchRegions(shell, fresh, force);
  } else {
    const el = frame(fresh);
    clear(root);
    root.append(el);
    shell = newShell(mode, el, fresh);
    replaced = Object.keys(fresh);
  }
  const target = typeof focus === "function" ? focus() : focus;
  restoreState(root, saved, { target, values: carry, scrollIntoView });
  return { shell, replaced };
}

/**
 * Arrow keys move between the radios of a segmented control (role=radiogroup
 * holding role=radio buttons); moving also picks, as radios do.
 */
export function rovingRadio(group) {
  group.addEventListener("keydown", (e) => {
    const keys = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 };
    if (!(e.key in keys)) return;
    const rtl = document.documentElement.dir === "rtl" && (e.key === "ArrowLeft" || e.key === "ArrowRight");
    const step = keys[e.key] * (rtl ? -1 : 1);
    const radios = [...group.querySelectorAll('[role="radio"]')];
    const i = radios.indexOf(document.activeElement);
    const next = radios[(i + step + radios.length) % radios.length];
    e.preventDefault();
    next.focus();
    next.click();
  });
}

/** Status glyph. kind: ok | info | warn | bad | crit | unknown. */
export const glyph = (kind, label) =>
  h("span", { class: `kq-g ${kind}`, "aria-hidden": label ? null : "true", role: label ? "img" : null, "aria-label": label });

/** Glyph + word, the only way a status appears. The word stays in --ink. */
export const sev = (kind, word) => h("span", { class: "kq-sev" }, glyph(kind), word);

/**
 * A value from the agent. Long ones (paths, command lines) wrap anywhere and get a
 * Copy button; the full text is always the tooltip. `copyLabel` is the button's name.
 */
export function longValue(v, copyLabel) {
  const text = typeof v === "string" ? v : JSON.stringify(v);
  if (text == null || text.length < 60) return text;
  const btn = h("button", { class: "rs-btn rs-btn-ghost tiny copy-mini", type: "button", "aria-label": copyLabel, title: copyLabel },
    icon("copy"));
  btn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text);
      btn.dispatchEvent(new Event("kq-copied", { bubbles: true })); // "Copied", then back (motion.js)
    } catch { /* clipboard blocked: the text is selectable */ }
  });
  return h("span", { class: "long-value", title: text }, h("span", { class: "lv-text" }, text), btn);
}

export const mono = (text, cls = "") => h("span", { class: `rs-mono ${cls}`.trim() }, text);

/**
 * A list with no name reads as an unnamed "List" to a screen reader: each takes
 * the name of the section or card it sits in. Call after a redraw.
 */
export function nameLists(root) {
  for (const list of root.querySelectorAll("ul, ol, dl, [role='list']")) {
    if (list.hasAttribute("aria-label") || list.hasAttribute("aria-labelledby")) continue;
    const owner = list.closest("[aria-labelledby], [aria-label]");
    if (!owner) continue;
    const by = owner.getAttribute("aria-labelledby");
    if (by) list.setAttribute("aria-labelledby", by);
    else list.setAttribute("aria-label", owner.getAttribute("aria-label"));
  }
}

/** A pause between run-together parts of a row, for screen readers only. */
export const srGap = () => h("span", { class: "sr-only" }, ", ");

/** ◆: a person decided. Used only for acceptances and approvals. */
export const diamond = () => h("span", { class: "gold", "aria-hidden": "true" }, "◆");

const SVG_NS = "http://www.w3.org/2000/svg";
const parser = new DOMParser();

// One set on a 20 px grid, drawn like the four lines: 1.5 px, round ends. An
// icon stands beside its word (or, in the narrow rail, carries it as its name).
const EYE = "M1.5 10C4 6.2 7 4.5 10 4.5S16 6.2 18.5 10C16 13.8 13 15.5 10 15.5S4 13.8 1.5 10Z";
const LOCK = "M4.5 9H15.5V17H4.5ZM6.8 9V6.2A3.2 3.2 0 0 1 13.2 6.2V9";
const RING = "M17 10A7 7 0 1 1 3 10 7 7 0 0 1 17 10Z";
const ICONS = {
  // the sections
  overview: "M3 9.2 10 3.5 17 9.2V16.5H12V11.5H8V16.5H3Z",
  findings: "M1.5 6H5.5C8 6 7 14 9.2 14H10.8C13 14 12 6 14.5 6H18.5",
  expert: "M3.6 15A7.8 7.8 0 1 1 16.4 15M10 11.5 13.4 7",
  protection: `${EYE}M12.4 10A2.4 2.4 0 1 1 7.6 10 2.4 2.4 0 0 1 12.4 10Z`,
  updates: "M10 13.5V3.5M5.8 7.7 10 3.5 14.2 7.7M3 16.8H17",
  devices: "M2.5 6H6L7.5 3.8H12.5L14 6H17.5V15.8H2.5ZM12.8 10.6A2.8 2.8 0 1 1 7.2 10.6 2.8 2.8 0 0 1 12.8 10.6Z",
  remote: "M8 14.5H2.5V4H17.5V8.5M5.5 17.5H8M17.5 17.5 11.5 11.5M11.5 15.8V11.5H15.8",
  history: `${RING}M10 6V10.3L13 12`,
  settings: "M2 6H10.5M15 6H18M2 14H5M9.5 14H18M15 6A2.2 2.2 0 1 1 10.6 6 2.2 2.2 0 0 1 15 6ZM9.4 14A2.2 2.2 0 1 1 5 14 2.2 2.2 0 0 1 9.4 14Z",
  info: `${RING}M10 9V14M10 6.3V6.4`,
  privacy: `${EYE}M4.2 16.5 15.8 3.5`,
  // the layers
  network: "M2.5 8.3C7 4.3 13 4.3 17.5 8.3M5.4 11.6C8.2 9.2 11.8 9.2 14.6 11.6M10 15.2V15.3",
  software: "M2.5 4H17.5V16H2.5ZM2.5 7.5H17.5M5 5.8H5.1M7 5.8H7.1",
  os: "M2.5 3.5H17.5V13H2.5ZM10 13V16.5M6.5 16.5H13.5",
  hardware: "M5.5 5.5H14.5V14.5H5.5ZM8 2.5V5.5M12 2.5V5.5M8 14.5V17.5M12 14.5V17.5M2.5 8H5.5M2.5 12H5.5M14.5 8H17.5M14.5 12H17.5",
  // things to do, and things
  scan: "M3 6.5V3H6.5M13.5 3H17V6.5M17 13.5V17H13.5M6.5 17H3V13.5M1.5 10H18.5",
  sun: "M13.2 10A3.2 3.2 0 1 1 6.8 10 3.2 3.2 0 0 1 13.2 10ZM10 2V3.8M10 16.2V18M2 10H3.8M16.2 10H18M4.4 4.4 5.6 5.6M14.4 14.4 15.6 15.6M4.4 15.6 5.6 14.4M14.4 5.6 15.6 4.4",
  moon: "M16.8 11.8A7 7 0 1 1 8.2 3.2 5.6 5.6 0 0 0 16.8 11.8Z",
  check: "M4 10.5 8.2 14.7 16 6",
  undo: "M4 7.5H12A4.2 4.2 0 0 1 12 16H7.5M7.3 4.2 4 7.5 7.3 10.8",
  arrow: "M3.5 10H16.5M11.5 5 16.5 10 11.5 15",
  back: "M16.5 10H3.5M8.5 5 3.5 10 8.5 15",
  search: "M14 8.8A5.2 5.2 0 1 1 3.6 8.8 5.2 5.2 0 0 1 14 8.8ZM12.6 12.6 17 17",
  close: "M5 5 15 15M15 5 5 15",
  download: "M10 3.5V13.5M5.8 9.3 10 13.5 14.2 9.3M3 16.8H17",
  copy: "M7 7H17V17H7ZM13 7V3H3V13H7",
  external: "M11.5 3.5H16.5V8.5M16.5 3.5 9 11M14 11.5V16.5H3.5V6H8.5",
  trash: "M3.5 5.5H16.5M7.5 5.5V3.2H12.5V5.5M5 5.5 5.8 17H14.2L15 5.5M8.5 8.5V14M11.5 8.5V14",
  pin: "M7 3H13L12.3 8.5 15 11.5H5L7.7 8.5ZM10 11.5V17.5",
  skip: "M4 5 10 10 4 15ZM11 5 17 10 11 15Z",
  power: "M10 2.5V10M14.6 5.4A6.6 6.6 0 1 1 5.4 5.4",
  usb: "M7 2.5H13V8H7ZM5.5 8H14.5V14.5L12.5 17.5H7.5L5.5 14.5ZM9 5V5.1M11 5V5.1",
  file: "M5 2.5H11.5L15.5 6.5V17.5H5ZM11.5 2.5V6.5H15.5",
  stop: "M7 2.5H13L17.5 7V13L13 17.5H7L2.5 13V7ZM7 7 13 13M13 7 7 13",
  tick: `${RING}M6.8 10.3 9 12.5 13.3 7.8`,
  bell: "M4.5 14C5.8 12.5 5.8 11 5.8 8.5A4.2 4.2 0 0 1 14.2 8.5C14.2 11 14.2 12.5 15.5 14ZM8.3 16.5H11.7",
  globe: `${RING}M3 10H17M10 3C6.5 6.5 6.5 13.5 10 17M10 3C13.5 6.5 13.5 13.5 10 17`,
  alert: "M10 3.2 18 16.5H2ZM10 8.2V12M10 14.2V14.3",
  eye: `${EYE}M12.4 10A2.4 2.4 0 1 1 7.6 10 2.4 2.4 0 0 1 12.4 10Z`,
  lock: LOCK,
  // Administrator rights. The name is older than the drawing: no shields.
  shield: LOCK,
};

const MARK =
  "M36 30H96V70H36A8 8 0 0 1 28 62V38A8 8 0 0 1 36 30ZM160 30H220A8 8 0 0 1 228 38V62A8 8 0 0 1 220 70H160V30ZM36 82H106V122H36A8 8 0 0 1 28 114V90A8 8 0 0 1 36 82ZM150 82H220A8 8 0 0 1 228 90V114A8 8 0 0 1 220 122H150V82ZM36 134H116V174H36A8 8 0 0 1 28 166V142A8 8 0 0 1 36 134ZM140 134H220A8 8 0 0 1 228 142V166A8 8 0 0 1 220 174H140V134ZM36 186H220A8 8 0 0 1 228 194V218A8 8 0 0 1 220 226H36A8 8 0 0 1 28 218V194A8 8 0 0 1 36 186Z";

function svg(markup) {
  const doc = parser.parseFromString(markup, "image/svg+xml");
  return document.importNode(doc.documentElement, true);
}

/** A decorative line drawing from constant markup; meaning goes in the words beside it. */
export function drawing(viewBox, cls, body) {
  const el = svg(`<svg xmlns="${SVG_NS}" viewBox="${viewBox}">${body}</svg>`);
  el.setAttribute("class", cls);
  el.setAttribute("aria-hidden", "true");
  return el;
}

/** `flip`: an arrow that points the reading way. */
export const icon = (name, flip = false) => drawing("0 0 20 20", `rs-ico${flip ? " flip" : ""}`, `<path d="${ICONS[name] || ICONS.info}"/>`);

/** The Strata mark. Never recoloured, never mirrored in RTL. */
export function brandMark(size = 22) {
  const el = svg(`<svg xmlns="${SVG_NS}" viewBox="0 0 256 256"><path fill="currentColor" d="${MARK}"/></svg>`);
  el.setAttribute("class", "kq-mark");
  el.setAttribute("width", size);
  el.setAttribute("height", size);
  el.setAttribute("aria-hidden", "true");
  return el;
}

// Akhund Baba's mark, one-ink cut (fill="currentColor"). Loaded once at boot
// by loadEndorsement(); see design/brand/akhundbaba/README.md for the rules.
let abMarkup = null;

export async function loadEndorsement() {
  try {
    abMarkup = await fetch("brand/akhundbaba-logo-mono.svg").then((r) => r.text());
  } catch {
    abMarkup = null; // words only; the credit still reads
  }
}

/**
 * The endorsement credit: [AB mark] "A product of Akhund Baba", in the
 * surface's muted ink. Beside the words the mark is decoration (no title, no
 * role). Width never below the 90 px floor (0: words only, for places where
 * the mark cannot clear it); nothing here mirrors in RTL.
 * `t` is passed in so this module stays free of i18n.
 */
export function endorsement(t, onOpen, markWidth = 96) {
  let mark = null;
  if (abMarkup && markWidth > 0) {
    mark = svg(abMarkup);
    mark.querySelector("title")?.remove();
    mark.removeAttribute("role");
    mark.removeAttribute("aria-labelledby");
    mark.setAttribute("aria-hidden", "true");
    mark.setAttribute("focusable", "false");
    mark.setAttribute("class", "ab-endorse__mark");
    mark.setAttribute("width", String(Math.max(90, markWidth)));
  }
  return h("p", { class: "ab-endorse" },
    h("span", { class: "ab-endorse__pre" }, t("about.endorse_pre")),
    h("a", { class: "ab-endorse__brand", href: "https://akhundbaba.af",
      onclick: (e) => { e.preventDefault(); onOpen("website"); } },
      mark, h("span", { class: "ab-endorse__name" }, t("about.company"))),
    h("span", { class: "ab-endorse__post" }, t("about.endorse_post")));
}
