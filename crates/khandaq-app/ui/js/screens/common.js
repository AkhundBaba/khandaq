// Pieces several screens share.
import { glyph, h, icon } from "../dom.js";
import { call, errorOf, openUrl, service } from "../api.js";
import { errorText, runFix, toast } from "../flows.js";
import { t } from "../i18n.js";
import { whyKey } from "../model.js";
import { fixLabel, fixOf } from "../remedy.js";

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
  const d = h("details", { class: "small", open: svc.detailsOpen, ontoggle: (e) => { svc.detailsOpen = e.currentTarget.open; } },
    h("summary", {}, t("offline.details")),
    h("div", { class: "stack gap-2" },
      svc.error?.detail ? h("p", { class: "tiny muted rs-mono" }, t("offline.details_error", { message: svc.error.detail })) : null,
      h("p", { class: "small muted" }, t(`offline.${os}.start`)),
      h("code", { class: "cmd" }, t(`offline.${os}.start_cmd`)),
      h("p", { class: "small muted" }, t(`offline.${os}.install`)),
      h("code", { class: "cmd" }, t(`offline.${os}.install_cmd`)),
      h("p", { class: "tiny muted" }, t("offline.retry", { endpoint: ctx.info.endpoint }))));
  return d;
}

function startCard(ctx, os) {
  recheck(ctx);
  if (svc.kind === "manual") {
    // No service manager the app can drive (macOS, no systemd): the commands are the way.
    return h("section", { class: "kq-card card-pad stack gap-2", "aria-labelledby": "start-h" },
      h("h2", { class: "title", id: "start-h" }, t("offline.how")),
      h("p", { class: "small muted" }, t(`offline.${os}.start`)),
      h("code", { class: "cmd" }, t(`offline.${os}.start_cmd`)),
      h("p", { class: "small muted" }, t(`offline.${os}.install`)),
      h("code", { class: "cmd" }, t(`offline.${os}.install_cmd`)),
      h("p", { class: "tiny muted" }, t("offline.retry", { endpoint: ctx.info.endpoint })));
  }
  if (svc.kind === "reinstall") {
    const windows = os === "windows";
    const fallback = !windows || (svc.error && !svc.reinstallStarted);
    return h("section", { class: "kq-card card-pad stack gap-2", "aria-labelledby": "start-h" },
      h("h2", { class: "title", id: "start-h" }, t("offline.reinstall_title")),
      h("p", { class: "small" }, t("offline.reinstall_body")),
      svc.reinstallStarted ? h("p", { class: "small", role: "status" }, t("offline.reinstall_started")) : null,
      windows && !fallback ? h("div", { class: "line" },
        h("button", { class: "rs-btn rs-btn-primary", type: "button", disabled: svc.busy, onclick: () => repairInstall(ctx) }, t("offline.reinstall_button"))) : null,
      fallback && windows ? [h("p", { class: "small muted" }, t("offline.reinstall_download")),
        h("div", { class: "line" }, h("button", { class: "rs-btn", type: "button", onclick: () => openUrl("website") }, t("offline.website")))] : null,
      !windows ? [h("p", { class: "small muted" }, t("offline.reinstall_linux")), h("code", { class: "cmd" }, t("offline.reinstall_linux_cmd"))] : null,
      expertDetails(ctx, os));
  }
  return h("section", { class: "kq-card card-pad stack gap-3", "aria-labelledby": "start-h" },
    h("h2", { class: "title", id: "start-h" }, t("offline.how")),
    h("p", { class: "small muted" }, t(`offline.start_hint.${os}`)),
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
  return h("div", { class: "page one" },
    h("section", { class: "col", "aria-labelledby": "off-h" },
      h("div", { class: "stack gap-2" },
        h("span", { class: "kq-sev" }, glyph("info"), t("state.offline")),
        h("h1", { class: "display", id: "off-h" },
          err?.code === "old_agent" ? t("offline.old_title") : err?.code === "unverified" ? t("offline.unverified_title") : err ? t("offline.title") : t("offline.connecting")),
        h("p", { class: "lede" }, err ? t(`error.${err.code}`, { message: err.message }) : t("offline.connecting_detail"))),
      // Still connecting: the shape of what is coming, not a fake result.
      err ? null : h("div", { class: "skeleton stack gap-3", "aria-hidden": "true" },
        h("div", { class: "rs-skel w55" }), h("div", { class: "boot-card" }), h("div", { class: "boot-card" })),
      canStartService(ctx) ? startCard(ctx, os) : null));
}

/**
 * "What we couldn't check": a clear list, each check with the true reason and
 * its own "Check again"; shown whenever anything did not run.
 */
export function unknownCard(ctx, list, hint) {
  if (!list.length) return null;
  const again = async (btn, f) => {
    btn.disabled = true;
    try {
      await call({ cmd: "scan_now", only: f ? f.check_id : undefined });
      toast(t(f ? "detail.queued" : "scan.queued", { check: f?.title }), "info");
    } catch (e) {
      toast(errorText(e), "bad");
    }
    btn.disabled = false;
  };
  const all = h("button", { class: "rs-btn small", type: "button", disabled: !ctx.m.online || ctx.m.scanning, onclick: (e) => again(e.currentTarget, null) }, icon("scan"), t("cant.retry_all"));
  return h("section", { class: "kq-card card-pad", "aria-labelledby": "cant" },
    h("h2", { class: "title", id: "cant" }, t("cant.title")),
    h("p", { class: "small muted" }, hint || t("cant.lede")),
    h("ul", { class: "plain cant-list" }, list.map((f) => h("li", {},
      glyph("unknown"),
      h("span", { class: "stack gap-1" }, h("span", { class: "t" }, f.title), h("span", { class: "tiny muted" }, t(whyKey(f)))),
      h("button", { class: "rs-btn rs-btn-ghost small", type: "button", disabled: !ctx.m.online || ctx.m.scanning, onclick: (e) => again(e.currentTarget, f) }, t("action.check_again"))))),
    h("div", { class: "line" }, all));
}

/** An honest empty state ("No device events yet"): no fake rows. */
export function notAvailable(area, extra) {
  return h("div", { class: "rs-state", role: "note" },
    h("span", { class: "line" }, glyph("unknown"), h("b", {}, t(`na.${area}.title`))),
    h("span", { class: "muted" }, t(`na.${area}.body`)),
    extra || null);
}

export function sectionHero(id, sevNode, title, lede) {
  return h("section", { class: "stack gap-2", "aria-labelledby": id },
    sevNode,
    h("h1", { class: "display", id }, title),
    lede ? h("p", { class: "lede" }, lede) : null);
}

/** A finding row inside a card: glyph, title, summary, optional buttons. */
export function findingRow(ctx, f, ...actions) {
  return h("div", { class: "upd-row" },
    h("div", { class: "stack gap-1" },
      h("span", { class: "line" }, glyph(f.level === "na" ? "info" : f.level), h("span", {}, f.title), f.accepted ? h("span", { class: "gold", "aria-label": t("decide.marked") }, "◆") : null),
      h("span", { class: "small muted" }, f.summary)),
    h("div", { class: "line" }, actions.length ? actions : f.level === "ok" && f.fix?.action_id !== "os.persistence.disable" ? null : fixButton(ctx, f)));
}

export const scanIcon = () => icon("scan");
