// Pieces several screens share.
import { glyph, h, icon, mono } from "../dom.js";
import { call, errorOf, openUrl, service } from "../api.js";
import { errorText, runFix, toast } from "../flows.js";
import { when } from "../format.js";
import { t } from "../i18n.js";
import { headline, whyKey } from "../model.js";
import { fixLabel, fixOf } from "../remedy.js";
import { line } from "../parts.js";

export const levelWord = (lvl) => t(`level.${lvl}`);

/** Whether organisation policy manages this setting (`updates.security`, ...). */
export const isManaged = (ctx, key) => !!ctx.m.status?.managed?.locked?.includes(key);

/**
 * Locks `el` (an input, select or button) when `key` is managed: disabled,
 * with the reason as its description and tooltip. Returns `el`.
 */
export function lockIfManaged(ctx, el, key) {
  if (isManaged(ctx, key)) {
    el.disabled = true;
    el.title = t("managed.locked");
    el.setAttribute("aria-describedby", "managed-note");
    el.classList.add("is-managed");
  }
  return el;
}

/** "Managed by your organisation" line, once per form that has locked fields. */
export function managedNote(ctx, keys) {
  if (!keys.some((k) => isManaged(ctx, k))) return null;
  return h("p", { class: "managed-note small", id: "managed-note" }, icon("lock"), h("span", {}, t("managed.note")));
}

/** Runs one check again. What came of it is said when its new result arrives (app.js). */
export async function checkAgain(ctx, f, btn) {
  btn.disabled = true;
  try {
    await call({ cmd: "scan_now", only: f.check_id });
    (ctx.again ||= new Map()).set(f.check_id, f);
    toast(t("detail.queued", { check: f.title }), "info");
  } catch (e) {
    toast(errorText(e), "bad");
  }
  btn.disabled = false;
}

/** The answer to a "Check again", once the check has a newer result than the one it was pressed on. */
export function sayAgain(ctx) {
  for (const [id, was] of ctx.again || []) {
    const now = ctx.m.findings.filter((f) => f.check_id === id);
    if (!now.some((f) => f.observed_at > was.observed_at)) continue;
    ctx.again.delete(id);
    const open = now.find((f) => f.counted);
    const unread = now.find((f) => f.level === "unknown");
    if (open) toast(was.counted ? t("detail.again_same", { check: was.title }) : `${levelWord(open.level)}: ${headline(open)}`, "warn");
    else if (unread) toast(t("detail.again_unknown", { check: was.title }), "warn");
    else toast(was.counted ? t("detail.again_fixed", { check: was.title }) : `${levelWord("ok")}: ${was.title}`, "ok");
  }
}

/** Goes to the one thing `ctx.nav` was asked for, once: the page may need the agent's answer before it can draw it. */
export function reach(ctx, el) {
  if (!ctx.target.reached) queueMicrotask(() => { el.scrollIntoView?.({ block: "center" }); el.focus(); });
  ctx.target.reached = true;
  return el;
}

/**
 * The button for a finding: its fix action when the agent offers one (verb +
 * object from ListActions), otherwise a link to the finding's detail.
 */
export function fixButton(ctx, f, primary = false) {
  const fix = fixOf(f);
  if (fix && (f.fix || ctx.actions.has(fix.action_id))) {
    return h("button", { class: `rs-btn${primary && f.level === "crit" ? " rs-btn-primary" : ""}`, type: "button", onclick: () => runFix(ctx, fix.action_id, fix.args || {}) }, fixLabel(ctx, fix));
  }
  return h("button", { class: "rs-btn", type: "button", onclick: () => ctx.nav("findings", f.key) }, t("action.see_details"));
}

// "Start protection" (src/service.rs). One state for the overview card, the
// top bar button and redraws in between: the flow outlives any one render.
const svc = { kind: null, checkedAt: 0, busy: false, error: null, reinstallStarted: false, detailsOpen: false };
const RECHECK_MS = 15000;

/** Whether the service-down state offers "Start protection" (not for an agent that is only too old). */
export const canStartService = (ctx) => !ctx.m.online && !!ctx.m.error && ctx.m.error.code !== "old_agent";

/** Asks the app what starting would take (no rights needed); redraws when the answer changes. */
function recheck(ctx) {
  if (svc.busy || Date.now() - svc.checkedAt < RECHECK_MS) return;
  svc.checkedAt = Date.now();
  service.check().then((c) => {
    if (c.kind !== svc.kind) {
      svc.kind = c.kind;
      ctx.rerender?.();
    }
  }).catch(() => {});
}

/** Runs the elevated start / repair and says how it went, in plain words. */
export async function startProtection(ctx) {
  if (svc.busy) return;
  svc.busy = true;
  svc.error = null;
  ctx.rerender?.();
  try {
    await service.start();
    svc.kind = null;
    toast(t("offline.started"), "ok");
  } catch (e) {
    const err = errorOf(e);
    if (err.code === "reinstall") svc.kind = "reinstall";
    else if (err.code === "declined") toast(t("offline.declined"), "info");
    else svc.error = err.code === "not_started" ? { text: t("offline.not_started") } : { text: t("offline.failed", { message: err.message }), detail: err.message };
    // Started from the top bar over an old report: no card on screen to say it.
    if (svc.error && !document.getElementById("start-h")) toast(svc.error.text, "bad");
  }
  svc.busy = false;
  svc.checkedAt = 0;
  await ctx.refresh?.();
}

async function repairInstall(ctx) {
  svc.busy = true;
  ctx.rerender?.();
  try {
    await service.repair();
    svc.reinstallStarted = true;
  } catch (e) {
    svc.error = { text: null, detail: errorOf(e).message };
  }
  svc.busy = false;
  ctx.rerender?.();
}

const startLabel = () => (svc.busy ? t("offline.starting") : t(`offline.${["restart", "repair"].includes(svc.kind) ? svc.kind : "start"}`));

/** The top bar's "Start protection" next to the red strip; null when a button can't help. */
export function startButton(ctx) {
  if (!canStartService(ctx) || ["reinstall", "manual"].includes(svc.kind)) return null;
  recheck(ctx);
  return h("button", { class: "rs-btn rs-btn-primary small", type: "button", disabled: svc.busy, "aria-busy": svc.busy ? "true" : null,
    onclick: () => startProtection(ctx) }, icon("shield"), startLabel());
}

/** The commands an expert would type, folded away; plus the last technical error. */
function expertDetails(ctx, os) {
  const d = h("details", { class: "fold", open: svc.detailsOpen, ontoggle: (e) => { svc.detailsOpen = e.currentTarget.open; } },
    h("summary", {}, t("offline.details")),
    h("div", { class: "stack gap-2" },
      svc.error?.detail ? h("p", { class: "rs-muted rs-mono" }, t("offline.details_error", { message: svc.error.detail })) : null,
      h("p", { class: "rs-muted" }, t(`offline.${os}.start`)),
      h("code", { class: "cmd" }, t(`offline.${os}.start_cmd`)),
      h("p", { class: "rs-muted" }, t(`offline.${os}.install`)),
      h("code", { class: "cmd" }, t(`offline.${os}.install_cmd`)),
      h("p", { class: "rs-muted" }, t("offline.retry", { endpoint: ctx.info.endpoint }))));
  return d;
}

function startCard(ctx, os) {
  recheck(ctx);
  if (svc.kind === "manual") {
    // No service manager the app can drive (macOS, no systemd): the commands are the way.
    return h("section", { class: "group", "aria-labelledby": "start-h" },
      h("h2", { id: "start-h" }, t("offline.how")),
      h("p", { class: "rs-muted" }, t(`offline.${os}.start`)),
      h("code", { class: "cmd" }, t(`offline.${os}.start_cmd`)),
      h("p", { class: "rs-muted" }, t(`offline.${os}.install`)),
      h("code", { class: "cmd" }, t(`offline.${os}.install_cmd`)),
      h("p", { class: "rs-muted" }, t("offline.retry", { endpoint: ctx.info.endpoint })));
  }
  if (svc.kind === "reinstall") {
    const windows = os === "windows";
    const fallback = !windows || (svc.error && !svc.reinstallStarted);
    return h("section", { class: "group", "aria-labelledby": "start-h" },
      h("h2", { id: "start-h" }, t("offline.reinstall_title")),
      h("p", {}, t("offline.reinstall_body")),
      svc.reinstallStarted ? h("p", { role: "status" }, t("offline.reinstall_started")) : null,
      windows && !fallback ? h("div", { class: "line" },
        h("button", { class: "rs-btn rs-btn-primary", type: "button", disabled: svc.busy, onclick: () => repairInstall(ctx) }, t("offline.reinstall_button"))) : null,
      fallback && windows ? [h("p", { class: "rs-muted" }, t("offline.reinstall_download")),
        h("div", { class: "line" }, h("button", { class: "rs-btn", type: "button", onclick: () => openUrl("website") }, t("offline.website")))] : null,
      !windows ? [h("p", { class: "rs-muted" }, t("offline.reinstall_linux")), h("code", { class: "cmd" }, t("offline.reinstall_linux_cmd"))] : null,
      expertDetails(ctx, os));
  }
  return h("section", { class: "group", "aria-labelledby": "start-h" },
    h("h2", { id: "start-h" }, t("offline.how")),
    h("p", { class: "rs-muted" }, t(`offline.start_hint.${os}`)),
    svc.error?.text ? h("div", { class: "rs-banner rs-solid", role: "alert" }, glyph("bad"), h("span", {}, svc.error.text)) : null,
    h("div", { class: "line" },
      h("button", { class: "rs-btn rs-btn-primary", type: "button", disabled: svc.busy, "aria-busy": svc.busy ? "true" : null,
        onclick: () => startProtection(ctx) }, icon("shield"), startLabel())),
    expertDetails(ctx, os));
}

/** Offline: say so plainly and offer to start it. Last data, if any, stays visible elsewhere. */
export function offlineState(ctx) {
  const m = ctx.m;
  const err = m.error;
  const os = ctx.info.os === "linux" ? "linux" : "windows";
  return h("div", { class: "page flat" },
    h("section", { class: "offline", "aria-labelledby": "off-h" },
      h("header", { class: "hd" }, h("div", {},
        h("h1", { class: "display", id: "off-h" },
          err?.code === "old_agent" ? t("offline.old_title") : err?.code === "unverified" ? t("offline.unverified_title") : err ? t("offline.title") : t("offline.connecting")),
        // "Nothing to show yet" is only true before the first scan.
        err?.code === "offline" && m.report ? null
          : h("p", {}, err ? t(`error.${err.code}`, { message: err.message }) : t("offline.connecting_detail")))),
      // Still connecting: the shape of what is coming, not a fake result.
      err ? null : h("div", { class: "skeleton stack gap-3", "aria-hidden": "true" },
        h("div", { class: "rs-skel w55" }), h("div", { class: "boot-card" }), h("div", { class: "boot-card" })),
      canStartService(ctx) ? startCard(ctx, os) : null,
      m.report ? h("button", { class: "link", type: "button", onclick: () => ctx.nav("findings") }, t("home.last_results"), icon("arrow", true)) : null));
}

/**
 * "What we couldn't check": a clear list, each check with the true reason and
 * its own "Check again"; shown whenever anything did not run.
 */
export function unknownCard(ctx, list, hint) {
  if (!list.length) return null;
  const all = h("button", { class: "rs-btn", type: "button", disabled: !ctx.m.online || ctx.m.scanning, onclick: (e) => ctx.scanNow(e.currentTarget) }, icon("scan"), t("cant.retry_all"));
  return h("section", { class: "cant", "aria-labelledby": "cant" },
    h("h2", { id: "cant" }, t("cant.title")),
    h("p", { class: "rs-muted" }, hint || t("cant.lede")),
    h("ul", { class: "rows" }, list.map((f) => h("li", { class: "row" },
      line("unknown"),
      h("span", { class: "grow" }, h("b", {}, f.title), h("small", {}, t(whyKey(f)))),
      h("button", { class: "link", type: "button", disabled: !ctx.m.online || ctx.m.scanning, onclick: (e) => checkAgain(ctx, f, e.currentTarget) }, t("action.check_again"))))),
    all);
}

/** An honest empty state ("No device events yet"): no fake rows. */
export function notAvailable(area, extra) {
  return h("div", { class: "rs-state", role: "note" },
    h("span", { class: "line gap-3" }, line("unknown"), h("b", {}, t(`na.${area}.title`))),
    h("span", { class: "rs-muted" }, t(`na.${area}.body`)),
    extra || null);
}

export function sectionHero(id, sevNode, title, lede) {
  return h("section", { class: "stack gap-2", "aria-labelledby": id },
    sevNode,
    h("h1", { class: "display", id }, title),
    lede ? h("p", { class: "rs-muted" }, lede) : null);
}

/** A finding as a row: its line, title, summary, and buttons. */
export function findingRow(ctx, f, ...actions) {
  return h("div", { class: "row" }, line(f.level), h("span", { class: "sr-only" }, `${levelWord(f.level)}: `),
    h("div", { class: "grow" }, h("b", {}, f.title), f.accepted ? [" ", h("span", { role: "img", "aria-label": t("decide.marked") }, "◆")] : null,
      h("small", {}, f.summary)),
    h("div", { class: "line wrap" }, actions.length ? actions : f.level === "ok" && f.fix?.action_id !== "os.persistence.disable" ? null : fixButton(ctx, f)));
}

/** One dated line of a log: when, its state (glyph and word), what happened, and what can be done about it. */
export const logRow = (time, state, what, action = null) => h("li", { class: "row log-row" }, mono(when(time), "rs-muted"), state, h("div", { class: "grow" }, what), action);

