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

// Lucide-style 24px stroke icons, the same paths the boards use.
const ICONS = {
  overview: '<path d="M12 2 2 7l10 5 10-5-10-5Z"/><path d="m2 17 10 5 10-5"/><path d="m2 12 10 5 10-5"/>',
  findings: '<path d="M22 12h-6l-2 3h-4l-2-3H2"/><path d="M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11Z"/>',
  protection: '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
  updates: '<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>',
  devices: '<circle cx="12" cy="10" r="8"/><circle cx="12" cy="10" r="3"/><path d="M7 22h10"/><path d="M12 22v-4"/>',
  remote: '<path d="M18 8V6a2 2 0 0 0-2-2H4a2 2 0 0 0-2 2v7a2 2 0 0 0 2 2h8"/><path d="M10 19v-3.96 3.15"/><path d="M7 19h5"/><rect width="6" height="10" x="16" y="12" rx="2"/>',
  history: '<circle cx="12" cy="12" r="10"/><path d="M12 6v6l4 2"/>',
  settings: '<path d="M12.22 2h-.44a2 2 0 0 0-2 2v.18a2 2 0 0 1-1 1.73l-.43.25a2 2 0 0 1-2 0l-.15-.08a2 2 0 0 0-2.73.73l-.22.38a2 2 0 0 0 .73 2.73l.15.1a2 2 0 0 1 1 1.72v.51a2 2 0 0 1-1 1.74l-.15.09a2 2 0 0 0-.73 2.73l.22.38a2 2 0 0 0 2.73.73l.15-.08a2 2 0 0 1 2 0l.43.25a2 2 0 0 1 1 1.73V20a2 2 0 0 0 2 2h.44a2 2 0 0 0 2-2v-.18a2 2 0 0 1 1-1.73l.43-.25a2 2 0 0 1 2 0l.15.08a2 2 0 0 0 2.73-.73l.22-.39a2 2 0 0 0-.73-2.73l-.15-.08a2 2 0 0 1-1-1.74v-.5a2 2 0 0 1 1-1.74l.15-.09a2 2 0 0 0 .73-2.73l-.22-.38a2 2 0 0 0-2.73-.73l-.15.08a2 2 0 0 1-2 0l-.43-.25a2 2 0 0 1-1-1.73V4a2 2 0 0 0-2-2z"/><circle cx="12" cy="12" r="3"/>',
  scan: '<path d="M21 12a9 9 0 1 1-3-6.7L21 8"/><path d="M21 3v5h-5"/>',
  download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><path d="m7 10 5 5 5-5"/><path d="M12 15V3"/>',
  close: '<path d="M18 6 6 18"/><path d="m6 6 12 12"/>',
  info: '<circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/>',
  shield: '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>',
  eye: '<path d="M2.062 12.348a1 1 0 0 1 0-.696 10.75 10.75 0 0 1 19.876 0 1 1 0 0 1 0 .696 10.75 10.75 0 0 1-19.876 0"/><circle cx="12" cy="12" r="3"/>',
  check: '<path d="M20 6 9 17l-5-5"/>',
  expert: '<path d="m12 14 4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/>',
  lock: '<rect width="18" height="11" x="3" y="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
  bell: '<path d="M10.268 21a2 2 0 0 0 3.464 0"/><path d="M3.262 15.326A1 1 0 0 0 4 17h16a1 1 0 0 0 .74-1.673C19.41 13.956 18 12.499 18 8A6 6 0 0 0 6 8c0 4.499-1.411 5.956-2.738 7.326"/>',
  alert: '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
  external: '<path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>',
  copy: '<rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>',
  power: '<path d="M12 2v10"/><path d="M18.4 6.6a9 9 0 1 1-12.77.04"/>',
};

const MARK =
  "M36 30H96V70H36A8 8 0 0 1 28 62V38A8 8 0 0 1 36 30ZM160 30H220A8 8 0 0 1 228 38V62A8 8 0 0 1 220 70H160V30ZM36 82H106V122H36A8 8 0 0 1 28 114V90A8 8 0 0 1 36 82ZM150 82H220A8 8 0 0 1 228 90V114A8 8 0 0 1 220 122H150V82ZM36 134H116V174H36A8 8 0 0 1 28 166V142A8 8 0 0 1 36 134ZM140 134H220A8 8 0 0 1 228 142V166A8 8 0 0 1 220 174H140V134ZM36 186H220A8 8 0 0 1 228 194V218A8 8 0 0 1 220 226H36A8 8 0 0 1 28 218V194A8 8 0 0 1 36 186Z";

function svg(markup) {
  const doc = parser.parseFromString(markup, "image/svg+xml");
  return document.importNode(doc.documentElement, true);
}

export function icon(name, large = false) {
  const el = svg(`<svg xmlns="${SVG_NS}" viewBox="0 0 24 24">${ICONS[name] || ICONS.info}</svg>`);
  el.setAttribute("class", large ? "rs-ico rs-ico-lg" : "rs-ico");
  el.setAttribute("aria-hidden", "true");
  return el;
}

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
