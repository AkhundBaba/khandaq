// Motion: on only when the system allows it and the person hasn't turned it
// down in Settings. The CSS (kq.css, "Motion") reads the same switch from the
// `no-motion` class and the prefers-reduced-motion query, so every duration
// drops to 0 together, and every helper here acts at once instead of waiting.
//
// Rule from the brief: motion shows something real changing. Nothing here
// animates to suggest activity that isn't happening; the indeterminate bar is
// shown only while the agent is really planning or scanning.
//
// Helpers for the screens (one line at the call site each):
//   exit(el, {into})       an element leaves: fades out, then is removed
//   closeDialog(d)         a <dialog> leaves the same way; wireDialog(d) does it for Esc too
//   copied(btn)            "Copied" on a copy button, then back
//   indeterminate(label)   a progress bar for work with no known length
//   captureLeaving / playLeaving   a fixed finding's row folds away
//   safeMoment()           a calm moment when the verdict turns safe
import { h, icon } from "./dom.js";
import { t } from "./i18n.js";

const reduced = window.matchMedia?.("(prefers-reduced-motion: reduce)") ?? { matches: false, addEventListener() {} };
let pref = "system";

export function setMotionPref(value) {
  pref = value === "reduce" ? "reduce" : "system";
  apply();
}

function apply() {
  document.documentElement.classList.toggle("no-motion", !motionOn());
}

reduced.addEventListener("change", apply);

export const motionOn = () => pref !== "reduce" && !reduced.matches;

/** A motion token (`--dur-2`) in ms, as the stylesheet sets it now; 0 when motion is off. */
export function duration(name = "--dur-2") {
  if (!motionOn()) return 0;
  const fallback = { "--dur-1": 90, "--dur-2": 160, "--dur-3": 240, "--dur-4": 420 }[name] ?? 160;
  try {
    const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    const ms = v.endsWith("ms") ? parseFloat(v) : v.endsWith("s") ? parseFloat(v) * 1000 : NaN;
    return Number.isFinite(ms) ? ms : fallback;
  } catch {
    return fallback;
  }
}

/**
 * Calls `done` once `el`'s animation ends, or after `ms` (+ a margin) if no
 * animationend comes (hidden window, an engine without the event). At once
 * when motion is off.
 */
export function afterAnimation(el, ms, done) {
  if (!ms) {
    done();
    return;
  }
  let called = false;
  const finish = () => {
    if (called) return;
    called = true;
    el.removeEventListener("animationend", onEnd);
    done();
  };
  const onEnd = (e) => { if (e.target === el) finish(); };
  el.addEventListener("animationend", onEnd);
  setTimeout(finish, ms + 80);
}

/** Takes an element out of the page's reach (ids, focus, the accessibility tree) while it fades. */
function ghost(el) {
  el.removeAttribute("id");
  for (const n of el.querySelectorAll("[id]")) n.removeAttribute("id");
  el.setAttribute("aria-hidden", "true");
  el.inert = true;
  el.classList.add("leaving");
}

/**
 * Removes `el` with its exit animation (`.leaving` in kq.css). It loses its id
 * and focus at once, so code that looks it up sees it gone. `into`: move it
 * there first (the plan panel leaves its layer, which hides at once).
 */
export function exit(el, { into = null } = {}) {
  if (!el?.isConnected) return;
  const ms = duration("--dur-2");
  if (!ms) {
    el.remove();
    return;
  }
  ghost(el);
  if (into) into.append(el);
  afterAnimation(el, ms, () => el.remove());
}

/** Closes a <dialog> after its exit animation. */
export function closeDialog(dialog, value) {
  if (!dialog.open || dialog.classList.contains("closing")) return;
  const ms = duration("--dur-2");
  if (!ms) {
    dialog.close(value);
    return;
  }
  dialog.classList.add("closing");
  afterAnimation(dialog, ms, () => {
    dialog.classList.remove("closing");
    if (dialog.open) dialog.close(value);
  });
}

/** Esc on `dialog` leaves through closeDialog too. Returns the dialog. */
export function wireDialog(dialog) {
  dialog.addEventListener("cancel", (e) => {
    if (!motionOn()) return;
    e.preventDefault();
    closeDialog(dialog);
  });
  return dialog;
}

/** Tells screen readers, from the page's one announcement region (flows.js announce shares it). */
function say(text) {
  let live = document.getElementById("sr-announce");
  if (!live) {
    live = h("div", { id: "sr-announce", class: "sr-only", role: "status", "aria-live": "polite" });
    document.body.append(live);
  }
  live.textContent = text;
}

const COPIED_MS = 1600;

// Copy buttons anywhere (dom.js longValue, remedy.js commandBlock) say they
// copied with a bubbling `kq-copied` event; the confirmation is drawn here.
document.addEventListener("kq-copied", (e) => copied(e.target.closest?.("button") || e.target));

/**
 * The "Copied" confirmation on a copy button: a tick and the word (or, on an
 * icon-only button, a tick and the word as its name), then back. Said to
 * screen readers too. Calling it again restarts the wait.
 */
export function copied(btn, text = t("remedy.copied")) {
  if (!btn) return;
  if (!btn._kqCopied) {
    btn._kqCopied = {
      children: [...btn.childNodes],
      label: btn.getAttribute("aria-label"),
      title: btn.getAttribute("title"),
      iconOnly: !btn.textContent.trim(),
    };
  }
  const was = btn._kqCopied;
  clearTimeout(was.timer);
  btn.replaceChildren(icon("check"), ...(was.iconOnly ? [] : [text]));
  if (was.iconOnly) {
    btn.setAttribute("aria-label", text);
    btn.setAttribute("title", text);
  }
  btn.classList.add("is-copied");
  say(text);
  was.timer = setTimeout(() => {
    btn.replaceChildren(...was.children);
    for (const [attr, v] of [["aria-label", was.label], ["title", was.title]]) {
      if (v == null) btn.removeAttribute(attr);
      else btn.setAttribute(attr, v);
    }
    btn.classList.remove("is-copied");
    delete btn._kqCopied;
  }, COPIED_MS);
}

/**
 * A progress bar for work whose length nobody knows yet (planning, a scan
 * before the agent reports its count). No aria-valuenow: assistive tech says
 * "busy". With motion off it is a still, half-tone bar.
 */
export function indeterminate(label, cls = "") {
  return h("span", { class: `progress indeterminate ${cls}`.trim(), role: "progressbar", "aria-label": label, "aria-busy": "true" },
    h("span"));
}

/**
 * Before a redraw: the rows (`selector`, keyed by `data-key`) that `leaving`
 * says are going, with a copy of each and its neighbours' identities, so
 * playLeaving can put the copy back where it was and fold it away.
 * `id(el)`: a row's identity that survives the redraw (keys may be positions).
 */
export function captureLeaving(root, { selector, leaving, id }) {
  if (!motionOn()) return [];
  const out = [];
  const rows = [...root.querySelectorAll(selector)];
  for (const el of rows) {
    if (!leaving(el)) continue;
    const box = rowBox(el);
    const near = (dir) => {
      for (let s = box[dir]; s; s = s[dir]) {
        const r = s.matches?.(selector) ? s : s.querySelector?.(selector);
        if (r && !leaving(r)) return id(r);
      }
      return null;
    };
    const height = box.getBoundingClientRect?.().height || 0;
    out.push({ id: id(el), copy: box.cloneNode(true), height, prev: near("previousElementSibling"), next: near("nextElementSibling") });
  }
  return out;
}

const rowBox = (el) => el.closest("[role='listitem'], li") || el;

/**
 * After the redraw: each captured row that really left (no row with its
 * identity is on screen now) goes back between its old neighbours and
 * folds away. A row whose neighbours are both gone just stays gone.
 */
export function playLeaving(root, captured, { selector, id }) {
  if (!captured.length || !motionOn()) return;
  const now = new Map([...root.querySelectorAll(selector)].map((el) => [id(el), el]));
  const ms = duration("--dur-3");
  for (const c of captured) {
    if (now.has(c.id)) continue;
    const before = c.prev && now.get(c.prev);
    const after = c.next && now.get(c.next);
    const copy = c.copy;
    ghost(copy);
    copy.classList.add("row-leaving");
    if (before) rowBox(before).after(copy);
    else if (after) rowBox(after).before(copy);
    else continue;
    if (c.height) copy.style.setProperty("--row-h0", `${Math.round(c.height)}px`);
    afterAnimation(copy, ms, () => copy.remove());
  }
}

/**
 * The verdict just turned safe: the score and the verdict glyph take one slow,
 * soft breath of the safe colour, and screen readers hear it. Nothing else
 * moves; with motion off only the announcement remains.
 */
export function safeMoment(root = document.body) {
  say(t("motion.safe_now"));
  if (!motionOn()) return;
  const html = document.documentElement;
  html.classList.remove("safe-moment");
  void html.offsetWidth;
  html.classList.add("safe-moment");
  const ms = duration("--dur-4") * 4;
  setTimeout(() => html.classList.remove("safe-moment"), ms + 80);
  return root;
}

/**
 * Runs `update` (a synchronous redraw) as a page transition when the browser
 * has View Transitions and motion is on; otherwise just runs it.
 */
export function transition(update) {
  if (!motionOn() || typeof document.startViewTransition !== "function") {
    update();
    return;
  }
  document.startViewTransition(update);
}

const easeOut = (x) => 1 - (1 - x) ** 3;

/**
 * Counts the number in `el` from `from` to `to` (both integers), over --dur-4.
 * Only the first text node changes, so children like "/ 100" stay put.
 */
export function countUp(el, from, to) {
  const node = [...el.childNodes].find((n) => n.nodeType === Node.TEXT_NODE);
  if (!node || from === to || from == null || !motionOn()) return;
  const length = duration("--dur-4") || 420;
  const start = performance.now();
  const step = (now) => {
    if (!node.isConnected) return;
    const k = Math.min(1, (now - start) / length);
    node.data = String(Math.round(from + (to - from) * easeOut(k)));
    if (k < 1) requestAnimationFrame(step);
  };
  node.data = String(from);
  requestAnimationFrame(step);
}
