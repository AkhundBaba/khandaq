// In-app notifications: what changed while the app was open, told once.
//
// - Banners at the top of the page: a scan the person started has finished,
//   a new problem appeared. Dismissable; a new problem's stays until then.
// - The notification centre (bell in the top bar): the same events and fix
//   outcomes, newest first, kept for this viewer (last 50).
// - A cue (sound.js) and, while the window is not in front, a taskbar flash.
//
// Everything here comes from comparing one agent snapshot with the one
// before, so nothing fires on boot or on a redraw.
import { attention } from "./frame.js";
import { h, icon } from "./dom.js";
import { line } from "./parts.js";
import { markOf, refOf, said } from "./model.js";
import { clock } from "./format.js";
import { lang, t } from "./i18n.js";
import { play } from "./sound.js";
import { exit } from "./motion.js";
import { toast } from "./flows.js";
import { openSettings } from "./screens/settings.js";

const KEY = "kq.notices";
const MAX = 50;

let entries = load();
let seenProblems = null; // fingerprints of new_problems already told; null until the first snapshot
let lastReport = null;
let open = false;

function load() {
  try { return JSON.parse(localStorage.getItem(KEY) || "[]").slice(0, MAX); } catch { return []; }
}

function save() {
  try { localStorage.setItem(KEY, JSON.stringify(entries)); } catch { /* private mode: keep in memory */ }
}

// A warning that became a failure is told again.
const fingerprint = (f) => `${markOf(f)}|${f.status}`;

// The agent's own update news ("Al-Khandaq 1.1.0 is available", a failed
// upgrade) arrives in new_problems as `agent.update`. It is told once per
// message, across restarts of the app, as a toast and a notice, not as a problem.
const TOLD_KEY = "kq.update_told";
const isUpdateNews = (f) => f.check_id === "agent.update";

function loadTold() {
  try { return new Set(JSON.parse(localStorage.getItem(TOLD_KEY) || "[]")); } catch { return new Set(); }
}

function tellUpdates(ctx, news) {
  const told = loadTold();
  let any = false;
  for (const f of news.filter(isUpdateNews)) {
    const key = fingerprint(f);
    if (told.has(key)) continue;
    told.add(key);
    any = true;
    const version = (String(f.summary).match(/\d+\.\d+\.\d+[\w.+-]*/) || [])[0];
    const offered = f.status === "warn" && version && /available/i.test(f.summary);
    const text = offered ? t("su.toast_available", { version }) : said(f);
    const level = f.status === "fail" ? "bad" : "info";
    toast(text, level);
    add(ctx, offered ? { kind: "update", level, key: "su.toast_available", args: { version }, detail: "" } : { kind: "update", level, text, detail: f.remediation || "" }, false);
  }
  if (any) {
    try { localStorage.setItem(TOLD_KEY, JSON.stringify([...told].slice(-50))); } catch { /* private mode */ }
  }
}

// New problems that arrive within this time join the unread entry already told.
const BURST_MS = 10 * 60000;

const PREFIX_DOMAIN = { hw: "hardware", os: "os", sw: "software", net: "network" };

/** The agent's English summary without rule credits ("Rule by A, B ..."): never shown in a notification. */
const plain = (summary) => String(summary || "").replace(/\s*(?:[-–—·|(\[]\s*)?\bRules? by\b.*$/is, "").trim();

/**
 * What an entry says, in the language the app has now: entries keep their string
 * key and values, not the sentence, so a language change or a restart does not
 * leave English behind. A problem names itself only when its summary can be
 * translated (or the app is in English); otherwise it names the area.
 */
export function textOf(e) {
  if (e.sum) {
    const m = e.sum.key ? t(e.sum.key, e.sum.args || {}) : null;
    const known = m && m !== e.sum.key;
    if (known) return t("notices.new_problem", { summary: m });
    if (lang() === "en") return t("notices.new_problem", { summary: plain(e.sum.english) });
    return t("notices.new_problem_area", { area: t(`domain.${e.sum.domain || "os"}`) });
  }
  return e.key ? t(e.key, e.args || {}) : e.text || "";
}

const sameMessage = (a, b) => a.kind === b.kind && (a.key || a.text) === (b.key || b.text)
  && JSON.stringify(a.args || null) === JSON.stringify(b.args || null) && (a.check_id || null) === (b.check_id || null)
  && JSON.stringify(a.sum || null) === JSON.stringify(b.sum || null);

function add(ctx, entry, banner) {
  const e = { id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`, at: new Date().toISOString(), read: false, ...entry };
  // The same message is kept once: it moves to the top with the new time and
  // keeps its read state, so the bell does not climb for something already told.
  const old = entries.find((x) => sameMessage(x, e));
  if (old) {
    e.read = old.read;
    entries = entries.filter((x) => x !== old);
  }
  entries.unshift(e);
  entries = entries.slice(0, MAX);
  save();
  const repeat = !!old && (e.kind === "problem" || e.kind === "licence");
  const list = (ctx.ui.banners ||= []);
  if (banner && !repeat && !list.some((x) => sameMessage(x, e))) list.unshift({ ...e, fresh: !entry.quiet });
}

/**
 * Compares the new model with the previous one; call on every snapshot.
 * Returns true when something worth a redraw (a banner) appeared.
 */
export function observe(ctx, prev, m) {
  const reminded = licenceReminder(ctx, m);
  if (!m.report) return reminded;
  const all = (m.newProblems || []).filter((f) => f.status === "fail" || f.status === "warn");
  tellUpdates(ctx, all);
  const news = all.filter((f) => !isUpdateNews(f));
  if (seenProblems === null) {
    // First snapshot: what is already there was there before the app opened.
    seenProblems = new Set(news.map(fingerprint));
    lastReport = m.report.started_at;
    return false;
  }
  let changed = false;

  const fresh = news.filter((f) => !seenProblems.has(fingerprint(f)) && f.severity !== "info");
  fresh.forEach((f) => seenProblems.add(fingerprint(f)));
  if (fresh.length) {
    const lead = [...fresh].sort((a, b) => SEV[b.severity] - SEV[a.severity])[0];
    const crit = lead.severity === "critical";
    const domain = lead.domain || PREFIX_DOMAIN[String(lead.check_id).split(".")[0]] || "os";
    // A burst stays one row: a later scan's problems join the unread entry, whose
    // banner updates in place. Only a critical problem cues and alerts again.
    const burst = entries.find((e) => e.kind === "problem" && !e.read && Date.now() - new Date(e.at).getTime() < BURST_MS);
    const refs = once([...(burst ? refsOf(burst) : []), ...fresh.map(refOf)]);
    const n = refs.length;
    const critical = fresh.filter((f) => f.severity === "critical").length + (burst?.args?.crit || (burst?.level === "crit" ? 1 : 0));
    if (burst) {
      entries = entries.filter((e) => e !== burst);
      ctx.ui.banners = (ctx.ui.banners || []).filter((b) => b.kind !== "problem");
    }
    const levels = ["warn", "bad", "crit"];
    const level = crit ? "crit" : lead.severity === "high" ? "bad" : "warn";
    add(ctx, {
      kind: "problem",
      level: levels[Math.max(levels.indexOf(level), levels.indexOf(burst?.level))],
      ...(n > 1
        ? { key: critical ? "notices.new_problems_crit" : "notices.new_problems", args: { n, crit: critical } }
        : { sum: { key: lead.summary_key?.key || null, args: lead.summary_key?.args || {}, english: lead.summary, domain } }),
      detail: "",
      refs,
      quiet: !!burst && !crit,
    }, true);
    if (crit || !burst) {
      play(crit ? "critical" : "threat");
      attention(crit);
    }
    changed = true;
  }

  if (m.report.started_at !== lastReport && !m.scanning) {
    const before = prev?.score?.value;
    const score = m.score.value;
    const requested = !!ctx.scanRequested;
    ctx.scanRequested = false;
    const key = before == null || before === score ? "notices.scan_done" : score > before ? "notices.scan_done_up" : "notices.scan_done_down";
    add(ctx, {
      kind: "scan",
      level: { safe: "ok", at_risk: "warn", critical: "crit" }[m.score.verdict] || "unknown",
      key, args: { score, n: Math.abs(score - (before ?? score)) },
      detail: "", detailKey: "notices.scan_detail", detailArgs: { problems: m.problems.length, passed: m.score.passed },
    }, requested);
    // A scan the person started gets its cue; scheduled ones only the entry.
    if (requested) play("scan");
    lastReport = m.report.started_at;
    changed ||= requested;
  }
  return changed;
}

const SEV = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

/** Days before expiry at which the licence reminder is told, once each. */
const LICENCE_STEPS = [30, 7, 1];
const LICENCE_KEY = "kq.licence_reminded";

/**
 * 30, 7 and 1 days before an organisation key ends: one entry (and a
 * banner) per step and key, remembered across restarts of the app. Never
 * without a key (free personal use has no end date) and never for a key
 * without one. Returns true when a banner was added.
 */
export function licenceReminder(ctx, m) {
  const lic = m.status?.licence;
  if (!lic?.expires || lic.state !== "valid") return false;
  const days = Math.ceil((new Date(lic.expires).getTime() - Date.now()) / 86400000);
  const step = [...LICENCE_STEPS].reverse().find((d) => days <= d);
  if (step == null || days < 0) return false;
  let done = {};
  try { done = JSON.parse(localStorage.getItem(LICENCE_KEY) || "{}"); } catch { /* keep {} */ }
  const id = `${lic.licence_id || "licence"}:${String(lic.expires).slice(0, 10)}`;
  if ((done[id] ?? Infinity) <= step) return false;
  done = { [id]: step };
  try { localStorage.setItem(LICENCE_KEY, JSON.stringify(done)); } catch { /* private mode */ }
  add(ctx, {
    kind: "licence",
    level: step === 1 ? "bad" : "warn",
    ...(days <= 1 ? { key: "notices.licence_tomorrow" } : { key: "notices.licence_days", args: { n: days } }),
    detail: "", detailKey: "notices.org_key_detail",
  }, true);
  return true;
}

/** A finished fix, from flows.js. */
export function fixOutcome(ctx, summary, status, at) {
  const ok = status === "succeeded";
  add(ctx, {
    kind: "fix",
    level: ok ? "ok" : status === "partial" ? "warn" : status === "cancelled" ? "info" : "bad",
    key: ok ? "notices.fix_done" : "notices.fix_failed", args: { summary },
    detail: "", run: at,
  }, false);
  if (ok) play("fix");
}

const detailOf = (e) => (e.detailKey ? t(e.detailKey, e.detailArgs || {}) : e.detail || "");

const unread = () => entries.filter((e) => !e.read).length;

/** The problems an entry is about; one kept from an older version named its check only. */
/** Each problem once, so the number told is the number the list opens. */
const once = (refs) => [...new Map(refs.map((r) => [`${r.check_id}|${r.mark ?? r.subject}`, r])).values()];

const refsOf = (e) => e.refs || (e.check_id ? [{ check_id: e.check_id, subject: e.subject }] : []);

function openTarget(ctx, e) {
  if (e.kind === "problem") return refsOf(e).length ? ctx.openProblems(refsOf(e)) : ctx.nav("findings");
  if (e.kind === "update") return openSettings(ctx, "updates");
  if (e.kind === "licence") return openSettings(ctx, "licence");
  return e.kind === "fix" ? ctx.nav("history", e.run) : ctx.nav("overview");
}

/**
 * The bell in the top bar and, when open, its panel. Opening and closing work
 * on the page as it is, without a redraw: focus moves into the panel when it
 * opens and back to the bell when it closes. Esc, a click outside it, or
 * moving focus out of it closes it.
 */
export function noticeBell(ctx) {
  watch();
  const btn = h("button", {
    type: "button", class: "rs-btn rs-btn-ghost bell", id: "bell", "aria-controls": "notices",
    title: t("notices.title"),
    onclick: () => (open ? closeNotices("bell") : openNotices(ctx)),
  }, icon("bell"));
  syncBell(btn);
  return open ? [btn, noticePanel(ctx)] : btn;
}

/** The bell's expanded state, name and unread count, as they are now. */
function syncBell(btn) {
  const n = unread();
  btn.setAttribute("aria-expanded", String(open));
  btn.setAttribute("aria-label", n ? t("notices.open_n", { n }) : t("notices.title"));
  btn.querySelector(".rs-count")?.remove();
  if (n) btn.append(h("span", { class: "rs-count", "aria-hidden": "true" }, String(n)));
}

function noticePanel(ctx) {
  const clearAll = () => {
    entries = [];
    save();
    const fresh = noticePanel(ctx);
    document.getElementById("notices")?.replaceWith(fresh);
    fresh.focus();
  };
  return h("section", { class: "notices", id: "notices", role: "region", "aria-labelledby": "notices-h", tabindex: "-1" },
    h("div", { class: "nh" },
      h("h2", { id: "notices-h" }, t("notices.title")),
      h("span", { class: "rs-spacer" }),
      entries.length ? h("button", { class: "link", type: "button", onclick: clearAll }, t("notices.clear")) : null),
    entries.length
      ? h("ul", { class: "plain nlist" }, entries.map((e) => h("li", { class: e.read ? null : "unread" },
          h("button", { type: "button", class: "nrow", dataset: { key: `notice:${e.id}` }, onclick: () => { closeNotices("none"); openTarget(ctx, e); } },
            line(e.level),
            h("span", {}, h("span", { class: "t" }, textOf(e)), detailOf(e) ? h("span", { class: "s" }, detailOf(e)) : null),
            h("time", {}, clock(e.at))))))
      : h("p", { class: "rs-muted" }, t("notices.empty")));
}

/** Opens the panel under the bell and moves focus into it. */
export function openNotices(ctx) {
  const bell = document.getElementById("bell");
  if (open || !bell) return;
  open = true;
  const panel = noticePanel(ctx);
  bell.after(panel);
  syncBell(bell);
  panel.focus();
}

/**
 * Closes the panel and marks everything read. `focus`: "bell" returns focus
 * to the bell; "auto" (a click outside) does so only if the click left focus
 * nowhere, which the browser settles after the pointer event; "none" leaves
 * it where it went.
 */
export function closeNotices(focus = "bell") {
  if (!open) return;
  open = false;
  markRead();
  const panel = document.getElementById("notices");
  const bell = document.getElementById("bell");
  if (panel) exit(panel);
  if (!bell) return;
  syncBell(bell);
  if (focus === "bell") bell.focus();
  else if (focus === "auto") setTimeout(() => { if (!document.activeElement || document.activeElement === document.body) bell.focus(); });
}

// Page-wide listeners, added once: they act only while the panel is open.
let watching = false;
function watch() {
  if (watching) return;
  watching = true;
  const inside = (node) => !!node && (document.getElementById("notices")?.contains(node) || document.getElementById("bell")?.contains(node));
  document.addEventListener("pointerdown", (e) => {
    if (open && !inside(e.target)) closeNotices("auto");
  }, true);
  document.addEventListener("keydown", (e) => {
    if (open && e.key === "Escape" && inside(document.activeElement)) {
      e.preventDefault();
      closeNotices("bell");
    }
  });
  // Tab past the panel's end (or Shift+Tab out of it) closes it.
  document.addEventListener("focusin", (e) => {
    if (open && !inside(e.target) && document.getElementById("notices")) closeNotices("none");
  });
}

function markRead() {
  entries.forEach((e) => { e.read = true; });
  save();
}

/** News (a finished scan, an update) dismisses itself; problems and licence warnings stay until dismissed. */
const NEWS_MS = 6000;
const MAX_BANNERS = 3;

/**
 * Banners over the top corner of the page (an overlay: they never move the
 * page). New problems of one scan arrive as one "N new problems" banner with
 * a Details button.
 */
export function bannerStack(ctx) {
  const all = ctx.ui.banners || [];
  if (!all.length) return null;
  const probs = all.filter((b) => b.kind === "problem");
  let list = all.filter((b) => b.kind !== "problem");
  if (probs.length) {
    const refs = once(probs.flatMap(refsOf));
    const n = refs.length;
    list.unshift(n > 1
      ? { ...probs[0], id: "problems", key: "notices.new_problems", args: { n }, sum: null, refs, group: probs }
      : { ...probs[0], group: probs });
  }
  list = list.slice(0, MAX_BANNERS);
  return h("div", { class: "banners", role: "region", "aria-label": t("notices.title") },
    list.map((b) => {
      const members = b.group || [b];
      const gone = () => {
        const ids = members.map((x) => x.id);
        ctx.ui.banners = (ctx.ui.banners || []).filter((x) => !ids.includes(x.id));
        ctx.rerender();
      };
      const el = h("div", { class: `rs-banner rs-solid banner${b.level === "crit" ? " crit" : ""}${b.fresh ? " enter" : ""}`, role: b.kind === "problem" && b.fresh ? "alert" : "status", dataset: { key: `banner:${b.id}` } },
        line(b.level),
        h("span", { class: "stack" }, h("b", { title: textOf(b) }, textOf(b)), detailOf(b) && b.kind !== "licence" ? h("small", {}, detailOf(b)) : null),
        h("span", { class: "acts" },
          b.kind === "problem" ? h("button", { class: "link", type: "button", onclick: () => { gone(); openTarget(ctx, b); } }, t("notices.details")) : null,
          h("button", { class: "rs-btn rs-btn-ghost", type: "button", "aria-label": t("notices.dismiss"), title: t("notices.dismiss"), onclick: gone }, icon("close"))));
      for (const x of members) {
        x.fresh = false;
        if (b.kind !== "problem" && b.kind !== "licence" && !x.timer) {
          x.timer = setTimeout(function expire() {
            if (!(ctx.ui.banners || []).some((y) => y.id === x.id)) return;
            // Not while someone is reading or using it: look again shortly.
            const shown = document.querySelector(`.banner[data-key="banner:${CSS.escape(x.id)}"]`);
            if (shown?.matches(":hover, :focus-within")) { x.timer = setTimeout(expire, 2000); return; }
            ctx.ui.banners = ctx.ui.banners.filter((y) => y.id !== x.id);
            ctx.rerender();
          }, NEWS_MS);
        }
      }
      return el;
    }));
}
