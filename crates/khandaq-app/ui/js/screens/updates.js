// Updates: what is waiting, per source, from the agent's structured
// `pending_updates` list (never from finding evidence). Each item can be
// selected or skipped, an update version ignored, or an app pinned. Runs
// that are going show their progress; per-user apps go through the helper in
// this session. The "When updates install" card edits the update settings.
import { call, userUpdates } from "../api.js";
import { diamond, glyph, h, icon, mono } from "../dom.js";
import { asAdminIfNeeded, errorText, followUserRun, reattach, runFix, toast } from "../flows.js";
import { ago, clock, date } from "../format.js";
import { t } from "../i18n.js";
import { findingRow, lockIfManaged, managedNote, offlineState } from "./common.js";
import { approver } from "./sections.js";

const UPDATE_ACTIONS = ["os.update.install", "sw.package.upgrade"];
const SYSTEM = ["wua", "apt", "softwareupdate"];
const APPS = ["winget", "snap", "flatpak", "brew", "mas"];
const keyOf = (i) => `${i.source}:${i.id}`;
const held = (i) => i.ignored || i.pinned;

/** Loads the list and settings once per snapshot; redraws when they arrive. */
function ensureLoaded(ctx) {
  const u = (ctx.ui.upd ||= { sel: {}, for: null });
  const stamp = ctx.m.receivedAt || "none";
  if (u.for === stamp || u.loading) return u;
  u.loading = true;
  Promise.allSettled([call({ cmd: "pending_updates" }), call({ cmd: "update_settings" })]).then(([list, settings]) => {
    u.loading = false;
    u.for = stamp;
    u.list = list.status === "fulfilled" ? list.value : null;
    u.error = list.status === "rejected" ? errorText(list.reason) : null;
    u.settings = settings.status === "fulfilled" ? settings.value : u.settings || null;
    if (!document.querySelector("dialog[open]") && document.getElementById("layer")?.hidden !== false) ctx.rerender();
  });
  return u;
}

// Ticked unless the person unticked it; a new major version (CMake 3 → 4) starts unticked.
const selected = (u, i) => !held(i) && (u.sel[keyOf(i)] ?? !i.major);

export function updates(ctx) {
  const m = ctx.m;
  if (!m.online && !m.report) return offlineState(ctx);
  const u = ensureLoaded(ctx);
  const list = u.list;
  const items = list?.items || [];
  const waiting = items.filter((i) => !held(i));
  const running = (m.running || []).filter((r) => UPDATE_ACTIONS.includes(r.action_id));
  const os = ctx.info.os === "linux" ? "linux" : ctx.info.os === "macos" ? "macos" : "windows";
  const system = items.filter((i) => SYSTEM.includes(i.source));
  const apps = items.filter((i) => APPS.includes(i.source) && i.scope !== "user");
  const mine = items.filter((i) => i.scope === "user");
  const osFindings = m.section("updates").filter((f) => !f.check_id.startsWith("os.update.pending") && f.check_id !== "sw.winget.upgrades");
  const pastRuns = ctx.audit.filter((o) => /update|upgrade/.test(o.action_id));

  const title = !list ? t("updates.loading") : waiting.length ? t("updates.title", { n: waiting.length }) : t("updates.title_none");
  return h("div", { class: "page" },
    h("div", { class: "col" },
      h("section", { class: "hero", "aria-labelledby": "u-title" },
        h("div", { class: "text" },
          h("h1", { class: "display", id: "u-title" }, title),
          h("p", { class: "lede" }, listedLine(list)))),
      u.error ? h("div", { class: "rs-banner rs-solid", role: "alert" }, glyph("bad"), h("span", {}, u.error)) : null,
      running.map((r) => runningBanner(ctx, r)),
      restartBanner(ctx, list),
      sourceCard(ctx, u, "sys", t(`updates.system_${os}`), system, sourcesOf(list, SYSTEM, "machine"), "os.update.install", "only"),
      sourceCard(ctx, u, "apps", t("updates.apps"), apps, sourcesOf(list, APPS, "machine"), "sw.package.upgrade", "package"),
      os === "windows" ? mineCard(ctx, u, mine, sourcesOf(list, ["winget"], "user")) : null,
      heldCard(ctx, u, items.filter(held)),
      osFindings.length ? h("section", { class: "kq-card", "aria-labelledby": "os-h" },
        h("div", { class: "card-head" }, h("h2", { class: "title", id: "os-h" }, t("updates.support"))),
        osFindings.map((f) => findingRow(ctx, f))) : null),
    h("aside", { class: "col" },
      policyCard(ctx, u),
      h("section", { class: "kq-card card-pad", "aria-labelledby": "hist-h" },
        h("div", { class: "line" }, h("h2", { class: "title", id: "hist-h" }, t("updates.past")), h("span", { class: "rs-spacer" }),
          h("button", { class: "rs-btn rs-btn-ghost kq-link small", type: "button", onclick: () => ctx.nav("history") }, t("nav.history"))),
        pastRuns.length ? pastRuns.slice(0, 4).map((o) => h("div", { class: "stack gap-1 small" },
          h("div", {}, approver(o), " · ", mono(date(o.finished_at, false))),
          h("div", { class: "muted" }, t("updates.past_line", { n: o.items.length, status: t(`outcome.${o.status}`) }))))
          : h("p", { class: "small muted" }, t("updates.past_none")))));
}

function sourcesOf(list, sources, scope) {
  return (list?.sources || []).filter((s) => sources.includes(s.source) && (s.scope || "machine") === scope);
}

/** "Lists read 12 min ago." */
function listedLine(list) {
  const times = (list?.sources || []).map((s) => s.listed_at).filter(Boolean).sort();
  return times.length ? t("updates.lede_listed", { ago: ago(times[0]) }) : t("updates.lede_waiting");
}

function runningBanner(ctx, r) {
  const title = ctx.actions.get(r.action_id)?.title || r.action_id;
  const what = r.state === "queued" ? t("updates.run_queued", { what: title }) : r.stopping ? t("updates.run_stopping", { what: title }) : t("updates.run_running", { what: title });
  return h("div", { class: "rs-banner rs-solid", role: "status" }, glyph("info"), h("span", {}, what), h("span", { class: "rs-spacer" }),
    h("button", { class: "rs-btn", type: "button", onclick: () => reattach(ctx, r) }, t("updates.show_progress")));
}

function restartBanner(ctx, list) {
  if (!list?.reboot_pending && !list?.restart_at) return null;
  const restart = (minutes) => asAdminIfNeeded(minutes ? { cmd: "schedule_restart", in_minutes: minutes } : { cmd: "cancel_restart" }, "restart", minutes)
    .then(() => { toast(minutes ? t("updates.restart_set", { n: minutes }) : t("updates.restart_cancelled"), "info"); ctx.ui.upd.for = null; ctx.rerender(); })
    .catch((e) => toast(errorText(e), "bad"));
  return h("div", { class: "rs-banner rs-solid", role: "status" }, glyph("warn"),
    h("span", {}, list.restart_at ? t("updates.restart_at", { time: clock(list.restart_at) }) : t("updates.restart_needed")),
    h("span", { class: "rs-spacer" }),
    list.restart_at
      ? h("button", { class: "rs-btn", type: "button", onclick: () => restart(0) }, t("updates.restart_cancel"))
      : [h("button", { class: "rs-btn", type: "button", onclick: () => restart(10) }, t("updates.restart_in", { n: 10 })),
         h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => restart(120) }, t("updates.restart_in", { n: 120 }))]);
}

/** How a source's list was read: when, how fresh, and anything wrong. */
function sourceNotes(states) {
  return states.map((s) => h("div", { class: "card-foot stack gap-1 small" },
    h("span", { class: "muted" }, t(`updates.src.${s.source}`), " · ", s.listed_at ? t("updates.listed_ago", { ago: ago(s.listed_at) }) : t("updates.not_listed"),
      s.refreshed_at ? [" · ", t("updates.refreshed_ago", { ago: ago(s.refreshed_at) })] : null),
    s.managed_by ? h("span", { class: "line" }, glyph("info"), h("span", {}, t("updates.managed", { by: s.managed_by }))) : null,
    s.stale ? h("span", { class: "line" }, glyph("warn"), h("span", {}, t("updates.stale"))) : null,
    s.error ? h("span", { class: "line" }, glyph("bad"), h("span", {}, t("updates.list_error", { message: s.error }))) : null,
    (s.unreadable || []).length ? h("span", { class: "line" }, glyph("warn"), h("span", {}, t("updates.unreadable", { names: s.unreadable.join(", ") }))) : null));
}

function version(i) {
  // A Windows update has no installed version, only its KB.
  if (i.source === "wua") return mono(i.to || "", "mono-ltr");
  return mono(`${i.from || t("plan.version_unknown")} → ${i.to || "?"}`, "mono-ltr");
}

function tags(i) {
  return [
    i.security ? h("span", { class: "rs-mark" }, t("updates.tag_security")) : null,
    i.reboot ? h("span", { class: "rs-mark" }, t("updates.tag_restart")) : null,
    i.major ? h("span", { class: "rs-mark" }, t("updates.major")) : null,
  ].filter(Boolean).flatMap((x) => [" ", x]);
}

/** One pending item: select/skip, name, versions, and ignore/pin. */
function itemRow(ctx, u, i, disabled) {
  const box = h("input", { type: "checkbox", checked: selected(u, i), disabled, "aria-label": t("updates.select", { name: i.name }),
    onchange: (e) => { u.sel[keyOf(i)] = e.target.checked; ctx.rerender(); } });
  return h("li", { class: "upd-row upd-item" },
    h("label", { class: "line" }, box, h("span", {}, i.name, tags(i))),
    h("span", { class: "line" }, version(i),
      i.source === "wua" ? null : h("button", { class: "rs-btn rs-btn-ghost small", type: "button", title: t("updates.ignore_hint"), onclick: () => hold(ctx, u, i, "ignore") }, t("updates.ignore")),
      h("button", { class: "rs-btn rs-btn-ghost small", type: "button", title: t("updates.pin_hint"), onclick: () => hold(ctx, u, i, "pin") }, t("updates.pin"))));
}

function sourceCard(ctx, u, id, title, all, states, actionId, arg) {
  if (!all.length && !states.length) return null;
  const items = all.filter((i) => !held(i));
  const managed = states.some((s) => s.managed_by);
  const chosen = items.filter((i) => selected(u, i));
  const showAll = u[`all_${id}`];
  const action = ctx.actions.has(actionId);
  const install = h("button", { class: "rs-btn rs-btn-primary", type: "button", disabled: !action || managed || !chosen.length,
    // Always the named updates, never "everything": what is ticked here is what gets planned.
    onclick: () => runFix(ctx, actionId, { [arg]: chosen.map((i) => i.id).join(",") }) },
    icon("download"), t("updates.install_selected", { n: chosen.length }));
  return h("section", { class: "kq-card", "aria-labelledby": `${id}-h` },
    h("div", { class: "card-head" }, icon("updates"), h("h2", { class: "title", id: `${id}-h` }, title), mono(`· ${items.length}`, "rs-muted"),
      h("span", { class: "rs-spacer" }), items.length ? install : null),
    items.length ? h("ul", { class: "plain" }, (showAll ? items : items.slice(0, 12)).map((i) => itemRow(ctx, u, i, managed))) : h("p", { class: "card-foot" }, t("updates.none_here")),
    items.length > 12 ? h("div", { class: "upd-row" }, h("button", { class: "rs-btn rs-btn-ghost self-start", type: "button", "aria-expanded": String(!!showAll),
      onclick: () => { u[`all_${id}`] = !showAll; ctx.rerender(); } }, showAll ? t("updates.fewer") : t("updates.more", { n: items.length - 12 }))) : null,
    action ? null : h("p", { class: "card-foot" }, t("updates.no_action")),
    sourceNotes(states));
}

/** Apps in this person's own profile: updated by the helper in this session. */
function mineCard(ctx, u, all, states) {
  const items = all.filter((i) => !held(i));
  const chosen = items.filter((i) => selected(u, i));
  const check = h("button", { class: "rs-btn rs-btn-ghost", type: "button" }, t("updates.mine_check"));
  check.addEventListener("click", async () => {
    check.disabled = true;
    try { await userUpdates.refresh(); u.for = null; ctx.rerender(); } catch (e) { toast(errorText(e), "bad"); check.disabled = false; }
  });
  const install = h("button", { class: "rs-btn rs-btn-primary", type: "button", disabled: !chosen.length }, icon("download"), t("updates.install_selected", { n: chosen.length }));
  install.addEventListener("click", async () => {
    install.disabled = true;
    try {
      // The helper installs exactly what it listed itself.
      await userUpdates.refresh();
      await userUpdates.apply(chosen.map((i) => i.id));
      followUserRun(ctx, t("updates.mine_run", { n: chosen.length }));
    } catch (e) {
      toast(errorText(e), "bad");
      install.disabled = false;
    }
  });
  return h("section", { class: "kq-card", "aria-labelledby": "mine-h" },
    h("div", { class: "card-head" }, icon("updates"), h("h2", { class: "title", id: "mine-h" }, t("updates.mine")), mono(`· ${items.length}`, "rs-muted"),
      h("span", { class: "rs-spacer" }), check, items.length ? install : null),
    h("p", { class: "card-foot small muted" }, t("updates.mine_lede")),
    items.length ? h("ul", { class: "plain" }, items.map((i) => itemRow(ctx, u, i, false))) : null,
    sourceNotes(states));
}

function heldCard(ctx, u, items) {
  if (!items.length) return null;
  return h("details", { class: "kq-card" },
    h("summary", { class: "card-head" }, h("h2", { class: "title" }, t("updates.held", { n: items.length }))),
    h("ul", { class: "plain" }, items.map((i) => h("li", { class: "upd-row" },
      h("span", {}, i.name, " ", h("span", { class: "rs-mark" }, i.pinned ? t("updates.pinned") : t("updates.ignored"))),
      h("span", { class: "line" }, version(i),
        h("button", { class: "rs-btn rs-btn-ghost small", type: "button", onclick: () => hold(ctx, u, i, "release") }, t("updates.unhold")))))));
}

/** Saves settings; the agent wants an administrator for that. */
async function saveSettings(ctx, u, settings, done) {
  try {
    const saved = await asAdminIfNeeded({ cmd: "set_update_settings", settings }, "update-settings", settings);
    u.settings = saved && typeof saved === "object" ? saved : settings;
    u.for = null;
    toast(done, "ok");
    ctx.rerender();
  } catch (e) {
    toast(errorText(e), "bad");
  }
}

/** Ignore this version, pin the app, or take either back. */
function hold(ctx, u, i, what) {
  const s = structuredClone(u.settings || {});
  s.ignored ||= {};
  s.pinned = new Set(s.pinned || []);
  const key = keyOf(i);
  if (what === "ignore") s.ignored[key] = i.to || "*";
  if (what === "pin") s.pinned.add(key);
  if (what === "release") { delete s.ignored[key]; s.pinned.delete(key); }
  s.pinned = [...s.pinned];
  saveSettings(ctx, u, s, t(`updates.held_${what}`, { name: i.name }));
}

/** "When updates install": the update settings as a form. */
function policyCard(ctx, u) {
  const s = u.settings;
  if (!s) return h("section", { class: "kq-card card-pad", "aria-labelledby": "pol-h" },
    h("h2", { class: "title", id: "pol-h" }, t("updates.when")), h("p", { class: "small muted" }, t("updates.loading")));
  const mode = (id, value) => h("select", { id }, ["ask", "automatic"].map((v) => h("option", { value: v, selected: value === v }, t(`updates.mode_${v}`))));
  const time = (id, value) => h("input", { type: "time", id, value: value || "" });
  const num = (id, value, max) => h("input", { type: "number", id, min: "0", max: String(max), value: value ?? "" });
  const check = (id, value) => h("input", { type: "checkbox", id, checked: !!value });
  const f = {
    security: mode("pol-sec", s.security), other: mode("pol-other", s.other),
    winOn: check("pol-win-on", !!s.window), winStart: time("pol-win-start", s.window?.start || "02:00"), winEnd: time("pol-win-end", s.window?.end || "05:00"),
    defer: num("pol-defer", s.defer_days || 0, 60), metered: check("pol-metered", s.on_metered), battery: check("pol-battery", s.on_battery),
    restart: mode("pol-restart", s.restart?.mode), quietOn: check("pol-quiet-on", !!s.restart?.never_between),
    quietStart: time("pol-quiet-start", s.restart?.never_between?.start || "08:00"), quietEnd: time("pol-quiet-end", s.restart?.never_between?.end || "18:00"),
    deadline: num("pol-deadline", s.restart?.deadline_days ?? "", 30),
  };
  const field = (label, input) => h("label", { class: "field" }, h("span", {}, label), input);
  const inline = (box, label) => h("label", { class: "line small" }, box, h("span", {}, label));
  // Organisation policy (docs/policy.md): those fields show the managed value, locked.
  const MANAGED = { security: "updates.security", other: "updates.other", winOn: "updates.window", winStart: "updates.window", winEnd: "updates.window",
    defer: "updates.defer_days", restart: "updates.restart_mode", quietOn: "updates.restart_never_between", quietStart: "updates.restart_never_between",
    quietEnd: "updates.restart_never_between", deadline: "updates.restart_deadline_days" };
  for (const [k, key] of Object.entries(MANAGED)) lockIfManaged(ctx, f[k], key);
  const save = h("button", { class: "rs-btn rs-btn-primary self-start", type: "submit" }, t("updates.policy_save"), " ", diamond());
  const form = h("form", { class: "stack gap-2" },
    managedNote(ctx, Object.values(MANAGED)),
    field(t("updates.policy_security"), f.security),
    field(t("updates.policy_other"), f.other),
    inline(f.winOn, t("updates.policy_window")), h("div", { class: "line" }, f.winStart, "–", f.winEnd),
    field(t("updates.policy_defer"), f.defer),
    inline(f.metered, t("updates.policy_metered")),
    inline(f.battery, t("updates.policy_battery")),
    field(t("updates.policy_restart"), f.restart),
    inline(f.quietOn, t("updates.policy_quiet")), h("div", { class: "line" }, f.quietStart, "–", f.quietEnd),
    field(t("updates.policy_deadline"), f.deadline),
    h("p", { class: "tiny muted" }, t("updates.policy_note")),
    save);
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const days = (el) => (el.value === "" ? null : Math.max(0, Math.round(Number(el.value))));
    const next = {
      ...s,
      security: f.security.value, other: f.other.value,
      window: f.winOn.checked ? { start: f.winStart.value, end: f.winEnd.value } : null,
      defer_days: days(f.defer) || 0, on_metered: f.metered.checked, on_battery: f.battery.checked,
      restart: { mode: f.restart.value, never_between: f.quietOn.checked ? { start: f.quietStart.value, end: f.quietEnd.value } : null, deadline_days: days(f.deadline) || null },
    };
    saveSettings(ctx, u, next, t("updates.policy_saved"));
  });
  return h("section", { class: "kq-card card-pad", "aria-labelledby": "pol-h" },
    h("h2", { class: "title", id: "pol-h" }, t("updates.when")),
    h("p", { class: "small muted" }, s.security === "automatic" || s.other === "automatic" ? t("updates.policy_on") : t("updates.policy_off")),
    form);
}
