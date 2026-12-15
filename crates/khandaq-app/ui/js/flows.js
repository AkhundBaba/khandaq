// The two ways a person changes anything: approving an action plan
// (plan_action -> review -> apply_action -> action_status) and recording a
// decision about a finding (accept / unaccept, shown with ◆).
//
// The agent takes those changes only from an administrator. The app runs as
// the signed-in user, so when the agent answers `needs_admin` the change is
// handed to an elevated copy of the app (`--approve <plan id>`, `--accept
// <json>`; UAC on Windows, polkit on Linux), which shows what it approves,
// sends it and exits. This page then follows the run as usual.
import { call, elevate, errorOf, userUpdates } from "./api.js";
import { append, clear, diamond, glyph, h, icon, mono, sev } from "./dom.js";
import { clock, date, isoDay, when } from "./format.js";
import { lang, t } from "./i18n.js";
import { commandBlock, restartChoices } from "./remedy.js";
import { fixOutcome } from "./notices.js";
import { afterAnimation, closeDialog, duration, exit, indeterminate, wireDialog } from "./motion.js";

let layer = null;
let lastFocus = null;

export function mountLayer(el) {
  layer = el;
}

// One live region for every toast, made once and kept: screen readers hear
// each toast as it is added. Toasts stack; errors (kind "bad") are alerts and
// stay until dismissed, the rest leave after 6 s unless hovered or focused.
let stack = null;

function toastStack() {
  if (!stack?.isConnected) {
    stack = h("div", { class: "toasts", role: "status", "aria-live": "polite", "aria-relevant": "additions" });
    document.body.append(stack);
  }
  return stack;
}

const MAX_TOASTS = 3;

/** Says `text` to screen readers only, from a region that outlives redraws. */
export function announce(text) {
  let live = document.getElementById("sr-announce");
  if (!live) {
    live = h("div", { id: "sr-announce", class: "sr-only", role: "status", "aria-live": "polite" });
    document.body.append(live);
  }
  live.textContent = text;
}

/** A plan's heading: the agent writes `summary` in English, so other languages use the action's own title. */
const planTitle = (ctx, plan) => (lang() === "en" ? plan.summary : ctx.actions.get(plan.action_id)?.title || plan.summary);

/**
 * A message over the window's end corner; never a row of the page. `action`
 * ({ label, run }) adds one button, which also closes the toast.
 */
export function toast(text, kind = "ok", action = null) {
  const error = kind === "bad" || kind === "crit";
  const box = toastStack();
  // The same message is shown once: a repeat renews the one on screen.
  const same = [...box.children].find((c) => c.dataset.text === text && c.dataset.kind === kind && !c.classList.contains("leaving"));
  if (same) {
    same.dispatchEvent(new Event("kq-renew"));
    return;
  }
  // At most three at a time: the oldest makes room.
  const live = [...box.children].filter((c) => !c.classList.contains("leaving"));
  live.slice(0, Math.max(0, live.length - MAX_TOASTS + 1)).forEach((c) => c.dispatchEvent(new Event("kq-leave")));
  const leave = () => {
    if (el.classList.contains("leaving")) return;
    el.classList.add("leaving");
    afterAnimation(el, duration("--dur-2"), () => el.remove());
  };
  const close = h("button", { class: "rs-btn rs-btn-ghost", type: "button", "aria-label": t("toast.dismiss"), title: t("toast.dismiss"), onclick: leave }, icon("close"));
  const act = action ? h("button", { class: "rs-btn small", type: "button", onclick: () => { leave(); action.run(); } }, action.label) : null;
  const el = h("div", { class: `rs-toast rs-solid toast ${kind}`, role: error ? "alert" : null }, glyph(kind), h("span", { title: text }, text), act, close);
  el.dataset.text = text;
  el.dataset.kind = kind;
  el.addEventListener("kq-leave", leave);
  box.append(el);
  if (error) return;
  let timer = setTimeout(leave, 6000);
  el.addEventListener("kq-renew", () => { clearTimeout(timer); timer = setTimeout(leave, 6000); });
  const hold = () => clearTimeout(timer);
  const resume = () => { clearTimeout(timer); timer = setTimeout(leave, 3000); };
  el.addEventListener("pointerenter", hold);
  el.addEventListener("focusin", hold);
  el.addEventListener("pointerleave", resume);
  el.addEventListener("focusout", resume);
}

export function errorText(e) {
  const err = errorOf(e);
  return t(`error.${err.code}`, { message: err.message });
}

function closePanel() {
  // The sheet slides out from beside the layer, which hides at once.
  const sheet = layer.querySelector(".plan");
  if (sheet) exit(sheet, { into: layer.parentElement });
  clear(layer);
  layer.hidden = true;
  if (lastFocus?.isConnected) lastFocus.focus();
}

function panel(eyebrow, title, body, footer) {
  // Slides in when it opens; a new step inside an open panel just replaces it.
  const opening = layer.hidden;
  clear(layer);
  layer.hidden = false;
  const closeBtn = h("button", { class: "rs-btn rs-btn-ghost", type: "button", "aria-label": t("plan.close"), onclick: closePanel }, icon("close"));
  const heading = h("h2", { class: "title", id: "plan-h", tabindex: "-1" }, title);
  const aside = h("aside", { class: `plan rs-solid${opening ? " enter" : ""}`, role: "dialog", "aria-modal": "false", "aria-labelledby": "plan-h" },
    h("div", { class: "ph" },
      h("div", { class: "line" }, h("span", { class: "rs-micro" }, eyebrow), h("span", { class: "rs-spacer" }), closeBtn),
      heading),
    h("div", { class: "pb" }, body),
    footer ? h("div", { class: "pf" }, footer) : null);
  aside.addEventListener("keydown", (e) => { if (e.key === "Escape") closePanel(); });
  layer.append(aside);
  heading.focus();
  return aside;
}

/**
 * Plans an action and shows the plan; nothing changes until the person
 * presses Approve. `ctx.user` is recorded as the approver. Planning runs in
 * the background in the agent (`start_plan`, then `plan_status`), so a slow
 * plan (Windows Update, winget) never meets the call timeout.
 */
export async function runFix(ctx, actionId, args = {}) {
  lastFocus = document.activeElement;
  const line = h("p", { class: "lede small" }, t("plan.asking_detail"));
  panel(t("plan.eyebrow"), t("plan.asking"), [line, indeterminate(t("plan.asking"))]);
  let planned;
  try {
    planned = await planInBackground(actionId, args, (secs) => { line.textContent = t("plan.asking_slow", { n: secs }); });
  } catch (e) {
    const by = byHand(ctx.info.os, actionId, args);
    panel(t("plan.eyebrow"), t("plan.failed"),
      [h("div", { class: "rs-state" }, h("span", {}, errorText(e))),
       by ? h("div", { class: "stack gap-2" }, h("span", { class: "small muted" }, t("remedy.or_command")), commandBlock(by)) : null],
      [h("button", { class: "rs-btn rs-btn-primary kq-btn-lg", type: "button", onclick: () => runFix(ctx, actionId, args) }, t("plan.retry")),
       h("button", { class: "rs-btn kq-btn-lg", type: "button", onclick: closePanel }, t("action.close"))]);
    return;
  }
  showPlan(ctx, planned, args);
}

/** The package manager's own command for an update action, when a failed plan leaves the person to do it by hand. */
export function byHand(os, actionId, args = {}) {
  const only = (args.package || args.only || "").split(",").filter(Boolean);
  if (os === "linux") {
    if (actionId === "os.update.install") return { shell: "sh", text: "sudo apt update && sudo apt upgrade", needs_admin: true };
    if (actionId === "sw.package.upgrade") {
      // Flatpak refs are kind/id/arch/branch; snap names have no slash.
      const refs = only.filter((id) => id.includes("/") && /^[\w./-]+$/.test(id));
      const snaps = only.filter((id) => /^[a-z0-9-]+$/.test(id));
      if (!only.length) return { shell: "sh", text: "sudo snap refresh; sudo flatpak update --system", needs_admin: true };
      const parts = [snaps.length ? `sudo snap refresh ${snaps.join(" ")}` : null, refs.length ? `sudo flatpak update --system ${refs.join(" ")}` : null];
      return parts.some(Boolean) ? { shell: "sh", text: parts.filter(Boolean).join(" && "), needs_admin: true } : null;
    }
  } else if (os === "macos") {
    if (actionId === "os.update.install") return { shell: "sh", text: "softwareupdate --list", needs_admin: false };
    if (actionId === "sw.package.upgrade") return { shell: "sh", text: only.length ? `brew upgrade ${only.join(" ")}` : "brew upgrade", needs_admin: false };
  } else if (actionId === "sw.package.upgrade") {
    const ids = only.filter((id) => /^[\w.+-]+$/.test(id));
    return { shell: "powershell", text: ids.length ? ids.map((id) => `winget upgrade --id ${id} --exact`).join("; ") : "winget upgrade --all", needs_admin: true };
  }
  return null;
}

/** start_plan + plan_status; an agent without them gets plan_action. */
async function planInBackground(actionId, args, onWait) {
  let job;
  try {
    job = await call({ cmd: "start_plan", action_id: actionId, args });
  } catch (e) {
    if (/unknown variant|start_plan/.test(errorOf(e).message || "")) return call({ cmd: "plan_action", action_id: actionId, args });
    throw e;
  }
  const since = Date.now();
  while (job.state === "planning") {
    await sleep(700);
    if (layer.hidden) throw { code: "internal", message: t("plan.closed") };
    job = await call({ cmd: "plan_status", job_id: job.job_id });
    const secs = Math.round((Date.now() - since) / 1000);
    if (secs >= 5) onWait(secs);
  }
  if (job.state === "failed") throw { code: "agent", message: job.error };
  return job.planned;
}

const UPDATE_ACTIONS = ["os.update.install", "sw.package.upgrade"];
/** The argument that names the updates to install, per update action. */
const PICK_ARG = { "os.update.install": "only", "sw.package.upgrade": "package" };

/** "2.47.1 → 2.56.0"; an update whose installed version nobody knows says so. */
function change(actionId, i) {
  if (!i.from && !i.to) return null;
  if (actionId === "os.update.install" && !i.from && /^KB\d+$/.test(i.to || "")) return mono(i.to, "mono-ltr");
  const from = i.from || (UPDATE_ACTIONS.includes(actionId) ? t("plan.version_unknown") : t("plan.not_installed"));
  return mono(`${from} → ${i.to || t("plan.removed")}`, "mono-ltr");
}

/** The agent's per-item preview (fix actions): exact change and restart flag. */
function previewOf(plan) {
  try {
    const p = JSON.parse(plan.args?.preview || "[]");
    return Array.isArray(p) ? p : [];
  } catch {
    return [];
  }
}

/** The first number of a version: 3.12.1 → 3. Null when it has none. */
const majorOf = (v) => {
  const m = /\d+/.exec(v || "");
  return m ? Number(m[0]) : null;
};

/** Whether going from `from` to `to` is a new major version (CMake 3 → 4). */
export function isMajorJump(from, to) {
  const a = majorOf(from);
  const b = majorOf(to);
  return a !== null && b !== null && b > a;
}

/**
 * The updates of an update plan with what the person needs to choose by:
 * the package key the agent installs by, security fixes and major jumps.
 * Items are matched by name and target version, as the agent does.
 */
function updateChoices(plan) {
  let all = [];
  try {
    all = JSON.parse(plan.args?.items || "[]");
  } catch { /* an old agent without the list: no choices */ }
  return (plan.items || []).map((i) => {
    const u = all.find((x) => x.name === i.name && (x.to ?? null) === (i.to ?? null));
    return { item: i, key: u?.key || null, security: !!u?.security, major: isMajorJump(i.from, i.to) };
  });
}

/**
 * Updates the person asked for by name (a finding about one app) are all
 * ticked. A general plan ticks security and patch updates and leaves new major
 * versions for the person to choose.
 */
function startsTicked(choice, asked) {
  return asked || choice.security || !choice.major;
}

function showPlan(ctx, planned, args = {}) {
  const plan = planned.plan;
  const items = plan.items || [];
  const preview = previewOf(plan);
  const isUpdate = UPDATE_ACTIONS.includes(plan.action_id);
  const choices = isUpdate ? updateChoices(plan) : [];
  const pickable = isUpdate && choices.length > 1 && choices.every((c) => c.key);
  const asked = !!(args.package || args.only);
  const boxes = [];
  const count = h("span", { class: "small muted", "aria-live": "polite" });
  const empty = items.length === 0;
  const approve = h("button", { class: "rs-btn rs-btn-primary kq-btn-lg", type: "button", disabled: empty }, t("plan.approve"));
  const cancel = h("button", { class: "rs-btn kq-btn-lg", type: "button", onclick: closePanel }, empty ? t("action.close") : t("action.cancel"));
  const chosen = () => choices.filter((_, n) => boxes[n]?.checked);
  const refresh = () => {
    if (!pickable) return;
    const n = chosen().length;
    count.textContent = t("plan.apps_count", { n, total: choices.length });
    approve.disabled = n === 0;
    approve.textContent = n === choices.length ? t("plan.approve") : t("plan.approve_n", { n });
  };
  const row = (i, n) => {
    const c = choices[n];
    const box = pickable
      ? h("input", { type: "checkbox", id: `pick-${n}`, checked: startsTicked(c, asked), onchange: refresh })
      : null;
    if (box) boxes[n] = box;
    const tags = [
      c?.security ? h("span", { class: "rs-chip" }, t("plan.tag_security")) : null,
      c?.major ? h("span", { class: "rs-chip" }, t("plan.tag_major")) : null,
    ];
    const head = h(pickable ? "label" : "span", { class: pickable ? "line" : null, for: pickable ? `pick-${n}` : null }, box, h("span", {}, i.name), tags);
    return h("li", {},
      head,
      change(plan.action_id, i),
      preview[n]?.change ? h("code", { class: "cmd tiny", dir: "ltr" }, preview[n].change) : null,
      preview[n]?.reboot ? h("span", { class: "tiny muted" }, t("plan.item_reboot")) : null);
  };
  const meta = ctx.actions.get(plan.action_id);
  // Why there is nothing to approve, in the plan's own words where it has them.
  const nothing = plan.action_id === "fix.batch" ? t("plan.nothing_batch") : t("plan.nothing_done");
  const body = [
    empty ? null : h("p", { class: "lede small" }, items.length === 1 && meta?.description && !plan.action_id.startsWith("fix.") ? meta.description : t("plan.order")),
    pickable ? h("div", { class: "line wrap gap-2" },
      h("b", { class: "small" }, t("plan.apps_pick")), count, h("span", { class: "rs-spacer" }),
      h("button", { class: "rs-btn rs-btn-ghost small", type: "button", onclick: () => { boxes.forEach((b) => { b.checked = true; }); refresh(); } }, t("plan.select_all")),
      h("button", { class: "rs-btn rs-btn-ghost small", type: "button", onclick: () => { boxes.forEach((b) => { b.checked = false; }); refresh(); } }, t("plan.select_none"))) : null,
    pickable && choices.some((c) => c.major) ? h("p", { class: "tiny muted" }, t("plan.major_hint")) : null,
    items.length
      ? h("ul", { class: "plain plan-items" }, items.map(row))
      : h("div", { class: "rs-state" }, h("span", {}, t("plan.nothing")), h("span", { class: "small muted" }, nothing)),
    plan.reboot_may_be_required ? h("div", { class: "warn-line" }, glyph("warn"), h("span", {}, h("b", {}, t("plan.reboot")), " ", t("plan.reboot_detail"))) : null,
    (plan.warnings || []).map((w) => h("div", { class: "warn-line" }, glyph("warn"), h("span", {}, w))),
    empty ? null : (plan.args?.run ? h("p", { class: "tiny muted" }, t("plan.undo_note")) : null),
    planned.planned_by ? h("p", { class: "tiny muted" }, t("plan.planned_by", { who: planned.planned_by.account })) : null,
    empty ? null : h("p", { class: "tiny muted" }, t("plan.expires", { time: clock(planned.expires_at) })),
    empty ? null : h("p", { class: "tiny muted line admin-note" }, icon("shield"), h("span", {}, t(ctx.info.os === "linux" ? "plan.needs_admin_linux" : "plan.needs_admin"))),
  ];
  const aside = panel(t("plan.eyebrow"), planTitle(ctx, plan), body, [empty ? null : approve, cancel]);
  refresh();
  approve.addEventListener("click", async () => {
    approve.disabled = true;
    const banner = (text) => {
      aside.querySelectorAll(".pb > .rs-banner").forEach((b) => b.remove());
      aside.querySelector(".pb").prepend(h("div", { class: "rs-banner rs-solid", role: "alert" }, glyph("bad"), h("span", {}, text)));
    };
    let target = planned;
    // A smaller selection is its own plan, so the agent, the administrator
    // prompt and the History row all describe exactly what was ticked.
    if (pickable && chosen().length < choices.length) {
      try {
        target = await replan(plan.action_id, args, chosen().map((c) => c.key));
      } catch (e) {
        approve.disabled = false;
        return banner(t("plan.pick_replan_failed", { message: errorText(e) }));
      }
    }
    try {
      const run = await call({ cmd: "apply_action", plan_id: target.plan_id, approved_by: ctx.user });
      follow(ctx, target.plan, run);
    } catch (e) {
      if (errorOf(e).code === "needs_admin") return approveAsAdmin(ctx, target, aside, approve);
      approve.disabled = false;
      banner(errorText(e));
    }
  });
}

/** The same action planned again for just these packages. */
async function replan(actionId, args, keys) {
  const wait = layer.querySelector(".pb");
  wait?.prepend(h("div", { class: "rs-state", role: "status" }, h("span", {}, t("plan.replanning"))));
  const next = { ...args, [PICK_ARG[actionId]]: keys.join(",") };
  delete next[actionId === "os.update.install" ? "package" : "only"];
  return planInBackground(actionId, next, () => {}).then((p) => {
    wait?.querySelectorAll(".rs-state[role=status]").forEach((n) => n.remove());
    return p;
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Text for a failed elevation: the person said no, or something broke. */
function elevationText(e) {
  const err = errorOf(e);
  if (err.code === "declined") return t("plan.admin_declined");
  if (["expired", "unreachable", "refused"].includes(err.code)) return t(`plan.admin_${err.code}`);
  return t("plan.admin_failed", { message: err.message });
}

/** The approval as administrator: an elevated helper applies the plan, then this page follows the run. */
async function approveAsAdmin(ctx, planned, aside, approve) {
  const body = aside.querySelector(".pb");
  body.querySelectorAll(".rs-banner").forEach((b) => b.remove());
  const detail = ctx.info.os === "linux" ? "plan.waiting_admin_detail_linux" : ctx.info.os === "macos" ? "plan.waiting_admin_detail_macos" : "plan.waiting_admin_detail";
  const waiting = h("div", { class: "rs-state", role: "status" }, h("b", { class: "small" }, t("plan.waiting_admin")), h("span", { class: "small muted" }, t(detail)));
  body.prepend(waiting);
  waiting.scrollIntoView?.({ block: "nearest" });
  const since = Date.now();
  try {
    await elevate("approve", planned.plan_id);
  } catch (e) {
    waiting.remove();
    // An expired plan cannot be approved again; the others can.
    const stale = errorOf(e).code === "expired";
    approve.disabled = stale;
    body.prepend(h("div", { class: "rs-banner rs-solid", role: "alert" }, glyph(errorOf(e).code === "declined" ? "info" : "bad"), h("span", {}, elevationText(e))));
    return;
  }
  const run = await findRun(planned.plan.action_id, since);
  if (run) return follow(ctx, planned.plan, run);
  // The helper said done, yet the service has no run: say so, never close silently.
  showNoRun(ctx, planTitle(ctx, planned.plan));
}

/** The helper finished but the agent shows no run for it. */
function showNoRun(ctx, title) {
  panel(t("plan.done_eyebrow"), title,
    h("div", { class: "rs-banner rs-solid", role: "alert" }, glyph("warn"), h("span", {}, t("plan.no_run"))),
    [h("button", { class: "rs-btn rs-btn-primary kq-btn-lg", type: "button", onclick: () => { closePanel(); ctx.nav("history"); } }, t("plan.open_history")),
     h("button", { class: "rs-btn kq-btn-lg", type: "button", onclick: closePanel }, t("action.close"))]);
  ctx.refresh();
}

/**
 * The run the helper started: running or queued now (status), or already
 * finished (audit log). Only one run per action can be in flight, so the
 * action id identifies it.
 */
async function findRun(actionId, since) {
  for (let i = 0; i < 20; i++) {
    try {
      const status = await call({ cmd: "status" });
      const running = (status.running_actions || []).find((r) => r.action_id === actionId);
      if (running) return running;
      const log = await call({ cmd: "audit_log", limit: 10 });
      const done = log.find((o) => o.action_id === actionId && new Date(o.started_at).getTime() >= since - 5000);
      if (done) return { run_id: null, action_id: actionId, state: "finished", outcome: done };
    } catch { /* agent busy; try again */ }
    await sleep(500);
  }
  return null;
}

/** Opens the progress of a run that is already going (from `status.running_actions`). */
export function reattach(ctx, run) {
  lastFocus = document.activeElement;
  const title = ctx.actions.get(run.action_id)?.title || run.action_id;
  follow(ctx, { summary: title, action_id: run.action_id, items: [] }, run);
}

const ITEM_GLYPH = { pending: "unknown", downloading: "info", installing: "info", succeeded: "ok", failed: "bad", skipped: "warn" };

/** One item of a running job: its state, percent and detail. */
function itemLine(i) {
  const pct = i.percent != null && (i.state === "downloading" || i.state === "installing") ? ` · ${i.percent}%` : "";
  return h("li", { class: `run-item is-${i.state}` },
    h("span", { class: "line" }, glyph(ITEM_GLYPH[i.state] || "unknown"), i.name),
    h("span", { class: "tiny muted" }, t(`run.item.${i.state}`) + pct, i.detail && i.state !== "pending" ? ` · ${i.detail}` : ""));
}

/**
 * A progress panel fed by `poll()` (a RunStatus-shaped answer). Shows each
 * item, the queued and "stopping after the current item" states, and the
 * outcome. A run the agent no longer knows (finished long ago, or lost in
 * a restart) is shown as finished, pointing at History.
 */
function progressPanel(ctx, title, poll, stopRun, onDone) {
  const bar = h("span");
  const line = h("div", { class: "rs-mono small", "aria-live": "polite" });
  const list = h("ul", { class: "plain plan-items run-items" });
  const stop = h("button", { class: "rs-btn", type: "button" }, t("plan.stop"));
  panel(t("plan.running_eyebrow"), title,
    [h("div", { class: "stack gap-2" }, line, h("span", { class: "progress", role: "progressbar", "aria-label": title }, bar)), list,
     h("p", { class: "tiny muted" }, t("plan.keeps_running"))],
    [stop]);
  let current = null;
  const draw = () => {
    const p = current?.progress;
    const items = current?.items || [];
    if (current?.state === "queued") line.textContent = t("plan.queued");
    else if (current?.stopping) line.textContent = t("plan.stopping");
    else if (p) line.textContent = t("plan.progress", { item: p.current || "…", done: p.done, total: p.total });
    else line.textContent = t("plan.started");
    const done = p ? p.done : items.filter((i) => ["succeeded", "failed", "skipped"].includes(i.state)).length;
    const total = p ? p.total : items.length;
    // Within the running item, its own percentage moves the bar too.
    const running = items.find((i) => i.state === "downloading" || i.state === "installing");
    const frac = total ? (done + (running?.percent ?? 0) / 100) / total : 0;
    bar.parentElement.setAttribute("aria-valuemin", "0");
    bar.parentElement.setAttribute("aria-valuemax", "100");
    bar.parentElement.setAttribute("aria-valuenow", String(Math.round(frac * 100)));
    bar.style.width = `${Math.round(frac * 100)}%`;
    clear(list);
    append(list, items.map(itemLine));
    stop.disabled = !!current?.stopping;
    stop.textContent = current?.stopping ? t("plan.stopping_short") : t("plan.stop");
  };
  stop.addEventListener("click", async () => {
    stop.disabled = true;
    try { current = (await stopRun()) || current; draw(); } catch (e) { toast(errorText(e), "bad"); stop.disabled = false; }
  });
  draw();
  let failures = 0;
  const tick = async () => {
    if (layer.hidden) return; // panel closed: the run continues in the agent; History shows the result
    try {
      current = await poll();
      failures = 0;
    } catch (e) {
      if (/unknown run_id/.test(errorOf(e).message || "")) return showGone(ctx, title);
      failures++;
      line.textContent = errorText(e);
      setTimeout(tick, Math.min(10000, 2000 * failures));
      return;
    }
    if (current && current.state === "finished" && current.outcome) return onDone(current.outcome);
    if (current === null) return showGone(ctx, title);
    draw();
    setTimeout(tick, 1000);
  };
  setTimeout(tick, 500);
}

/** Shows real progress from action_status until the run finishes. */
function follow(ctx, plan, run) {
  if (run.state === "finished" && run.outcome) return showOutcome(ctx, plan, run.outcome);
  if (!run.run_id) return showGone(ctx, planTitle(ctx, plan));
  progressPanel(ctx, planTitle(ctx, plan),
    () => call({ cmd: "action_status", run_id: run.run_id }),
    () => call({ cmd: "cancel_action", run_id: run.run_id }),
    (outcome) => showOutcome(ctx, plan, outcome));
}

/** Per-user updates, run by the helper in this session (no elevation). */
export function followUserRun(ctx, title) {
  lastFocus = document.activeElement;
  const shape = (s) => (s ? { state: s.running ? "running" : "finished", stopping: s.stopping, items: s.items, outcome: s.outcome } : null);
  progressPanel(ctx, title,
    async () => shape(await userUpdates.status()),
    async () => shape(await userUpdates.stop()),
    (outcome) => showOutcome(ctx, { summary: title }, outcome));
}

/** The agent no longer knows this run: it finished, and History has it. */
function showGone(ctx, title) {
  panel(t("plan.done_eyebrow"), title,
    h("div", { class: "rs-state" }, h("span", {}, t("plan.gone"))),
    [h("button", { class: "rs-btn rs-btn-primary kq-btn-lg", type: "button", onclick: () => { closePanel(); ctx.nav("history"); } }, t("plan.open_history")),
     h("button", { class: "rs-btn kq-btn-lg", type: "button", onclick: closePanel }, t("action.close"))]);
  ctx.refresh();
}

const OUTCOME_GLYPH = { succeeded: "ok", partial: "warn", failed: "bad", cancelled: "info" };

function showOutcome(ctx, plan, outcome) {
  const done = sev(OUTCOME_GLYPH[outcome.status] || "info", t(`outcome.${outcome.status}`));
  if (outcome.status === "succeeded") done.classList.add("success");
  fixOutcome(ctx, planTitle(ctx, plan), outcome.status);
  const body = [
    h("div", { class: "line" }, done,
      mono(`${clock(outcome.started_at)}–${clock(outcome.finished_at)}`, "muted tiny")),
    h("ul", { class: "plain plan-items" }, outcome.items.map((i) => h("li", {},
      h("span", { class: "line" }, glyph(i.succeeded ? "ok" : "bad"), i.name),
      i.detail ? h("span", { class: "tiny muted" }, i.detail) : null))),
    outcome.reboot_required ? h("div", { class: "warn-line" }, glyph("warn"), h("span", {}, t("plan.reboot_now"))) : null,
    outcome.reboot_required ? restartChoices(ctx, closePanel) : null,
    h("p", { class: "tiny muted" }, diamond(), " ", t("plan.approved_by", { name: outcome.approved_by, time: clock(outcome.finished_at) }), " · ", t("plan.in_history")),
  ];
  // Fixes are journalled like profile runs, AI fixes keep the old file: offer their Undo right here.
  const undoId = plan.action_id === "sw.ai.fix" ? "sw.ai.fix.undo"
    : (plan.action_id === "fix.setting" || plan.action_id === "fix.batch") ? "expert.profile.rollback" : null;
  const undoable = undoId && plan.args?.run && outcome.items.some((i) => i.succeeded) && ctx.actions.has(undoId);
  panel(t("plan.done_eyebrow"), planTitle(ctx, plan), body,
    [h("button", { class: "rs-btn rs-btn-primary kq-btn-lg", type: "button", onclick: closePanel }, t("action.close")),
     undoable ? h("button", { class: "rs-btn kq-btn-lg", type: "button", onclick: () => runFix(ctx, undoId, { run: plan.args.run }) }, t("plan.undo")) : null]);
  ctx.refresh();
}

/**
 * Records a person's decision. kind: "risk" (Accept this risk…) or
 * "expected" (This is expected ◆). The finding stays listed, marked ◆.
 */
export function decide(ctx, finding, kind = "risk") {
  const subject = (finding.evidence || {}).subject ?? null;
  const name = h("input", { type: "text", id: "dec-by", required: true, value: ctx.user, autocomplete: "off" });
  const note = h("textarea", { id: "dec-note" });
  const review = h("input", { type: "date", id: "dec-review", value: isoDay(kind === "risk" ? 30 : 180), min: isoDay(1) });
  const err = h("p", { class: "small", role: "alert", hidden: true });
  // Without a subject an acceptance covers every finding of the check; say so.
  const siblings = subject ? 0 : ctx.m.findings.filter((x) => x.check_id === finding.check_id && x.key !== finding.key && (x.status === "fail" || x.status === "warn")).length;
  const submit = h("button", { class: "rs-btn rs-btn-primary kq-btn-lg", type: "submit" }, t(`decide.${kind}.confirm`), " ", diamond());
  const dialog = h("dialog", { class: "sheet", "aria-labelledby": "dec-h" },
    h("form", { method: "dialog" },
      h("h2", { class: "title", id: "dec-h" }, t(`decide.${kind}.title`)),
      h("p", { class: "lede small" }, t(`decide.${kind}.body`)),
      h("div", { class: "rs-state" }, h("span", { class: "line" }, glyph(finding.level), finding.summary), h("span", { class: "rs-mono tiny muted" }, finding.check_id, subject ? ` · ${subject}` : "")),
      siblings ? h("div", { class: "warn-line" }, glyph("warn"), h("span", {}, t("decide.covers_all", { n: siblings }))) : null,
      h("label", { class: "field", for: "dec-by" }, h("span", {}, t("decide.by")), name),
      h("label", { class: "field", for: "dec-note" }, h("span", {}, t("decide.note")), note),
      h("label", { class: "field", for: "dec-review" }, h("span", {}, t("decide.review")), review),
      err,
      h("div", { class: "line" }, submit,
        h("button", { class: "rs-btn kq-btn-lg", type: "button", onclick: () => closeDialog(dialog) }, t("action.cancel")))));
  wireDialog(dialog);
  dialog.addEventListener("close", () => dialog.remove());
  dialog.querySelector("form").addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!name.value.trim()) return name.focus();
    submit.disabled = true;
    const decision = { check_id: finding.check_id, subject, note: oneLine(note.value) || null, review_on: review.value || null };
    try {
      await asAdminIfNeeded({ cmd: "accept", ...decision, by: name.value.trim(), at: new Date().toISOString() }, "accept", decision);
      closeDialog(dialog);
      toast(t(`decide.${kind}.done`), "ok");
      ctx.refresh();
    } catch (ex) {
      submit.disabled = false;
      err.hidden = false;
      err.textContent = errorText(ex);
    }
  });
  document.body.append(dialog);
  dialog.showModal();
}

/** Notes travel on the elevated helper's command line: one line, no control characters, bounded. */
const oneLine = (s) => s.replace(/[\u0000-\u001f\u007f]+/g, " ").trim().slice(0, 500);

/**
 * Sends `request`; if the agent wants an administrator, runs the same change
 * through the elevated helper with `decision` (only the fields it accepts).
 */
export async function asAdminIfNeeded(request, kind, decision) {
  try {
    return await call(request);
  } catch (e) {
    if (errorOf(e).code !== "needs_admin") throw e;
    toast(t("plan.waiting_admin"), "info");
    try {
      return await elevate(kind, JSON.stringify(decision));
    } catch (ex) {
      throw { code: "elevation", message: elevationText(ex) };
    }
  }
}

export async function undoDecision(ctx, acceptance) {
  try {
    const decision = { check_id: acceptance.check_id, subject: acceptance.subject ?? null };
    await asAdminIfNeeded({ cmd: "unaccept", ...decision }, "unaccept", decision);
    toast(t("decide.undone"), "info");
    ctx.refresh();
  } catch (e) {
    toast(errorText(e), "bad");
  }
}

/** "◆ Accepted by Amr · 31 Oct 2026 · review again 30 Nov" */
export function decisionLine(a, kind = "risk") {
  return h("span", {}, diamond(), " ",
    t(`decide.${kind}.line`, { name: a.by }), " · ", mono(date(a.at)),
    a.review_on ? [" · ", t("decide.review_again"), " ", mono(date(a.review_on, false))] : null,
    a.note ? [" · ", h("span", { class: "muted" }, a.note)] : null);
}

export { when };
