// Protection: what happened since midnight on one line, scans with their real
// progress, what is switched on, quarantine, and the ways into this computer.
//
// Findings come from the snapshot like every screen; the rest comes from the
// agent's read-only `av_state` (settings, scan history, quarantine, recent
// detections, the last self-test), loaded once per snapshot. Every change
// goes through an action plan the person approves: scans, quarantine,
// restore and delete, the self-test, and `av.settings.set` for the schedule,
// the automatic response and exclusions (audited by the agent).
// Styles: ui/css/protection.css.
import { call, pickPath } from "../api.js";
import { diamond, h, icon, mono } from "../dom.js";
import { errorText, reattach, runFix, toast } from "../flows.js";
import { ago, clock, date, when } from "../format.js";
import { t, withoutIsolates } from "../i18n.js";
import { groupDetections } from "../noise.js";
import { licenceName, localText } from "../model.js";
import { choice, line, toggle } from "../parts.js";
import { isManaged, managedNote, offlineState, reach, unknownCard } from "./common.js";
import { isExpert } from "../mode.js";
import { checkRow, checkRows, group, heading, note, track } from "./sections.js";
import { contentCard } from "./selfupdate.js";
import { draft, saveButton, setRow } from "./settings.js";

/** Behaviour detection states a person can still act on, as `bh.state.*` keys. */
const BH_ACTIVE = new Set(["alerted", "learning", "failed", "held"]);
const BH_RANSOM = new Set(["ransomware", "canary", "recovery"]);
/** Settings the organisation can lock: path in the settings, policy key. */
const MANAGED = {
  "behaviour.enabled": "av.behaviour_enabled", "behaviour.learning_days": "av.behaviour_learning_days", "behaviour.canaries": "av.behaviour_canaries",
  "behaviour.stop_ransomware": "av.behaviour_stop_ransomware", "behaviour.stop_on_rules": "av.behaviour_stop_on_rules",
  "behaviour.memory_scan": "av.behaviour_memory_scan", "behaviour.network_iocs": "av.behaviour_network_iocs", "behaviour.block_c2": "av.behaviour_block_c2",
  "auto_response.quarantine_malicious": "av.quarantine_malicious", "auto_response.quarantine_suspicious": "av.quarantine_suspicious",
  "auto_response.kill_processes": "av.kill_processes", "schedule.enabled": "av.schedule_enabled", "schedule.every_days": "av.schedule_every_days",
  "schedule.weekday": "av.schedule_weekday", "schedule.hour": "av.schedule_hour",
};

/** Actions whose runs show as live progress here. */
const AV_RUNS = /^(av\.scan\.|av\.defender\.scan|av\.selftest|av\.rules\.update|av\.iocs\.update|av\.persistence)/;
/** Al-Khandaq's own scans, then Defender's, then upkeep, in order, when the agent has them. */
const SCANS = ["av.scan.quick", "av.scan.full"];
const DEFENDER = ["av.defender.scan", "av.defender.scan.full", "av.defender.scan.offline"];
const UPKEEP = ["os.defender.update_signatures", "av.rules.update", "av.iocs.update"];

function ensureLoaded(ctx) {
  const a = (ctx.ui.av ||= { for: null });
  const stamp = ctx.m.receivedAt || "none";
  if (a.for === stamp || a.loading || !ctx.m.online) return a;
  a.loading = true;
  call({ cmd: "av_state" }).then(
    (s) => { a.state = s; a.error = null; },
    (e) => { a.error = errorText(e); },
  ).finally(() => {
    a.loading = false;
    a.for = stamp;
    if (!document.querySelector("dialog[open]") && document.getElementById("layer")?.hidden !== false) ctx.rerender();
  });
  return a;
}

/** Saves the whole settings object through the audited action. */
const saveSettings = (ctx, settings) => runFix(ctx, "av.settings.set", { settings: JSON.stringify(settings) });

const fileName = (p) => String(p || "").split(/[\\/]/).pop();

export function protection(ctx) {
  const m = ctx.m;
  if (!m.report) return offlineState(ctx);
  const a = ensureLoaded(ctx);
  const s = a.state;
  const all = m.section("protection");
  const defender = all.filter((f) => f.check_id.startsWith("os.defender."));
  const realtime = defender.find((f) => f.check_id === "os.defender.realtime");
  const other = all.filter((f) => f.check_id.startsWith("av.") && f.check_id !== "av.scan.detections" && f.check_id !== "av.quarantine.items");
  const problems = all.filter((f) => f.counted);
  const title = !all.length ? t("protection.title_none")
    : problems.length ? t("protection.title_problems", { n: problems.length })
      : ctx.info.os === "linux" ? t("protection.title_ok_linux") : realtime?.level === "ok" ? t("protection.title_ok") : t("protection.title_partial");
  const running = (m.running || []).filter((r) => AV_RUNS.test(r.action_id));

  return h("div", { class: "page flat pg" },
    heading(title, t("protection.lede", { time: clock(m.report.started_at) })),
    a.error && !s ? h("div", { role: "alert" }, note("bad", t("av.state_error", { message: a.error }))) : null,
    problems.length ? group("pr-fix", t("protection.fix"), "findings", h("ul", { class: "rows" }, problems.map((f) => checkRow(ctx, f)))) : null,
    today(ctx, s, all),
    scans(ctx, running),
    h("div", { class: "two" },
      switches(ctx, s),
      h("div", {}, quarantine(ctx, s), ways(ctx))),
    more(ctx, h("div", { class: "two" },
      h("div", {},
        group("rt-h", t("protection.realtime"), "protection",
          defender.length ? checkRows(ctx, defender.filter((f) => !f.counted), "defender") : h("p", { class: "rs-muted" }, t("protection.no_defender")),
          h("p", { class: "rs-muted" }, t(ctx.info.os === "linux" ? "protection.note_linux" : "protection.note_windows"))),
        other.length ? group("av-o-h", t("av.checks"), "scan", checkRows(ctx, other.filter((f) => !f.counted), "av")) : null),
      h("div", {}, selfTest(ctx, s), s ? exclusions(ctx, s) : null, contentCard(ctx), s ? engine(s) : null))),
    unknownCard(ctx, all.filter((f) => f.level === "unknown"), t(ctx.info.os === "windows" ? "protection.cant" : "protection.cant_other")));
}

/** What few people need every day: folded in simple mode, open on the page for experts. */
const more = (ctx, body, key = "protection.more") => (isExpert(ctx) ? body : h("details", { class: "fold pr-more", dataset: { key } }, h("summary", {}, t(key)), body));

// ------------------------------------------------------------- since midnight

/**
 * Everything the agent reports with a time, newest first: files found,
 * suspicious behaviour, scans and the self-test. `hot`: something was found or
 * stopped. `open`: it waits for a person, so it is never folded away.
 */
export function timeline(ctx, s, findings) {
  const waiting = new Set(findings.filter((f) => f.check_id === "av.scan.detections" && f.status !== "pass").map((f) => f.evidence?.sha256));
  const kept = new Set((s.quarantine || []).map((q) => q.sha256));
  const out = [
    ...groupDetections(s.detections || []).map((d) => fileEvent(ctx, s, d, kept, waiting)),
    ...(s.behaviour?.detections || []).map((d) => behaviourEvent(ctx, d)),
    ...(s.history || []).map(scanEvent),
  ];
  const r = s.selftest;
  if (r) out.push({ at: r.at, icon: "tick", hot: r.khandaq === "missed", title: t("av.selftest"), text: `${t("av.st.khandaq")}: ${t(`av.st.${r.khandaq}`)}`, out: "", more: [] });
  return out.sort((x, y) => new Date(y.at) - new Date(x.at));
}

function fileEvent(ctx, s, d, kept, waiting) {
  const inBox = kept.has(d.sha256);
  const open = !d.handled_by && !inBox && waiting.has(d.sha256);
  const said = opinions(d);
  return {
    id: d.sha256, at: d.found_at, icon: "file", hot: true, open, title: fileName(d.path),
    text: `${t(`av.tier.${d.detection.confidence || "malicious"}`)} · ${d.detection.description || d.detection.rule}`,
    out: d.handled_by ? t(d.handled_by.startsWith("policy:") ? "av.det.auto" : "av.det.handled", { by: d.handled_by })
      : t(inBox ? "av.det.quarantined" : open ? "av.det.waiting" : "av.det.gone"),
    more: [
      h("p", { class: "pg-path", dir: "ltr" }, d.path, d.detection.member ? ` → ${d.detection.member}` : ""),
      h("p", {}, t(`av.found_by.${d.found_by}`)),
      d.rules.map((r) => h("p", {}, t("av.det.rule", { rule: r.rule, author: r.author, license: licenceName(r.license) }))),
      said.length ? h("p", {}, said.join(" · ")) : null,
    ],
    acts: open ? [
      h("button", { class: "rs-btn small", type: "button", onclick: () => runFix(ctx, "av.quarantine", { path: d.path, sha256: d.sha256, rule: d.detection.rule, detected_by: d.found_by, kill: "1" }) }, t("av.quarantine")),
      h("button", { class: "link", type: "button", onclick: () => addExclusion(ctx, s, { kind: "hash", value: d.sha256, reason: withoutIsolates(t("av.exclude_reason_default", { rule: d.detection.rule })), reason_key: { key: "av.exclude_reason_default", args: { rule: d.detection.rule } } }) }, t("av.exclude")),
    ] : null,
  };
}

/** What the second opinions said, in the reader's language when the agent sent keys. */
const opinions = (d) => (d.second_opinion_keys?.length ? d.second_opinion_keys.map((m, i) => localText(m, d.second_opinion?.[i] ?? m.key)) : d.second_opinion || []);

/** How a question about a frozen program stands, as a `bh.state.*` key. */
function askState(d) {
  if (d.state === "released") return "continued";
  if (d.state === "contained") return d.evidence.contained_by === "agent:stopping" ? "stopped_closing" : "stopped";
  return d.state;
}

function behaviourEvent(ctx, d) {
  const act = (cls, label, id, args) => h("button", { class: cls, type: "button", onclick: () => runFix(ctx, id, args) }, label);
  // Weak evidence against a signed program: a person decides.
  const signer = d.evidence?.signed_by;
  const held = d.state === "held";
  return {
    id: d.id, at: d.at, icon: "stop", hot: d.state !== "released" && d.state !== "allowed", open: BH_ACTIVE.has(d.state), title: signer ? t("bh.ask_title") : d.title,
    text: [d.simulated ? `${t("bh.simulated")} · ` : "", t("bh.summary", { process: fileName(d.image) || t("bh.unknown_process"), pid: d.pid, summary: localText(d.summary_key, d.summary) })],
    out: t(`bh.state.${signer ? askState(d) : d.state}`),
    more: [
      signer ? h("p", {}, t("bh.ask_what", { process: fileName(d.image), signer })) : null,
      held ? h("p", {}, t("bh.ask_answers")) : null,
      d.tree?.length ? h("p", {}, t("bh.tree"), " ", h("span", { class: "pg-path", dir: "ltr" }, d.tree.map((n) => `${fileName(n.image) || "?"} (${n.pid})`).join(" › "))) : null,
      h("p", {}, t(`bh.kind.${d.kind}`), " · ", t("bh.rule_by", { author: d.rule_author || "?", license: d.rule_license ? licenceName(d.rule_license) : "?" }),
        d.attack?.length ? ` · ATT&CK ${d.attack.join(", ")}` : ""),
    ],
    acts: held ? [
      act("rs-btn small", t("bh.continue"), "av.behaviour.release", { id: d.id }),
      act("rs-btn small", t("bh.stop"), "av.behaviour.contain", { id: d.id }),
    ] : [
      BH_ACTIVE.has(d.state) && d.kind !== "network" ? act("rs-btn small", t("bh.contain"), "av.behaviour.contain", { id: d.id }) : null,
      d.kind === "network" && d.evidence?.ip ? act("rs-btn small", t("bh.block_ip", { ip: d.evidence.ip }), "av.net.block", { ip: d.evidence.ip, id: d.id }) : null,
      ["suspended", "contained", "learning"].includes(d.state) && !signer ? act("link", t("bh.release"), "av.behaviour.release", { id: d.id, allow: "1" }) : null,
      BH_RANSOM.has(d.kind) && ctx.info.os === "windows" ? act("link", t("bh.cfa"), "fix.setting", { setting: "win.defender_cfa" }) : null,
    ],
  };
}

const scanEvent = (e) => ({
  at: e.started_at, icon: e.trigger === "usb" ? "usb" : "scan", hot: !!e.infected, title: t(`av.kind.${e.kind}`),
  text: `${t("av.q_count", { n: e.scanned })} · ${t(`av.trigger.${e.trigger}`)}`,
  out: e.infected ? t("protection.scan_found", { n: e.infected }) : t(e.cancelled ? "av.history_stopped" : "protection.scan_clean"),
  more: [h("p", {}, t("av.history_line", { when: `${date(e.started_at)} ${clock(e.started_at)}`, scanned: e.scanned, cached: e.cached, trusted: e.trusted, infected: e.infected }))],
});

/** The day as one line, its events below, and older ones folded under them. */
function today(ctx, s, findings) {
  if (!s) return group("day-h", t("protection.today"), "history", h("p", { class: "rs-muted" }, t("updates.loading")));
  const midnight = new Date().setHours(0, 0, 0, 0);
  const all = timeline(ctx, s, findings);
  const isNew = (e) => new Date(e.at) >= midnight;
  // The event a notice or a problem led here for is open and in view, however old.
  const asked = ctx.target?.key && all.find((e) => e.id === ctx.target.key);
  if (asked) asked.open = true;
  const shown = all.filter((e) => isNew(e) || e.open);
  const older = all.filter((e) => !shown.includes(e));
  const since = shown.filter(isNew);
  return group("day-h", t("protection.today"), "history",
    since.length ? day(since, midnight) : null,
    since.length ? null : h("p", {}, t("protection.today_none")),
    shown.length ? h("div", { class: "pr-events" }, shown.map((e) => {
      const el = event(e, since.indexOf(e));
      if (e === asked) reach(ctx, el.querySelector("summary"));
      return el;
    })) : null,
    older.length ? h("details", { class: "fold", dataset: { key: "pr-older" } }, h("summary", {}, t("protection.earlier", { n: older.length })),
      h("div", { class: "pr-events" }, older.map((e) => event(e, -1)))) : null,
    h("details", { class: "fold", dataset: { key: "pr-rules" } }, h("summary", {}, t("protection.rules")), h("p", { class: "rs-muted" }, t("av.tiers_note"), " ", t(ctx.info.os === "windows" ? "bh.note" : "bh.note_other"))));
}

/** Midnight to now. A bead for each event; what was found or stopped stands above the line. */
function day(events, midnight) {
  const span = Math.max(60000, Date.now() - midnight);
  const put = (el, at) => { el.style.setProperty("--at", `${((100 * (at - midnight)) / span).toFixed(1)}%`); return el; };
  const hours = span / 3600000;
  const step = hours <= 4 ? 1 : hours <= 12 ? 3 : 6;
  const ticks = [];
  for (let i = 0; i < hours * 0.93; i += step) ticks.push(put(h("span", { class: "tick" }, clock(midnight + i * 3600000)), midnight + i * 3600000));
  return h("figure", { class: "pr-day", role: "img", "aria-label": events.length ? t("protection.today_n", { n: events.length }) : t("protection.today_none") },
    ticks, h("span", { class: "tick now" }, clock(new Date())),
    events.map((e, i) => put(h("i", { class: `ev${e.hot ? " hot" : ""}`, dataset: { ev: String(i) } }), new Date(e.at).getTime())));
}

/** One event: when, what, about what, how it ended; the rest opens. */
function event(e, bead) {
  const mark = (on) => (ev) => { if (bead >= 0) ev.currentTarget.closest(".group").querySelector(`[data-ev="${bead}"]`)?.classList.toggle("on", on); };
  const acts = (e.acts || []).filter(Boolean);
  const summary = [h("time", { datetime: e.at }, when(e.at)), h("b", { class: e.hot ? "hot" : null }, icon(e.icon), h("span", {}, e.title)), h("span", { class: "what" }, e.text), h("span", { class: "out" }, e.out)];
  const watch = { onpointerenter: mark(true), onpointerleave: mark(false) };
  if (!e.more.length) return h("div", { class: "fold pr-ev", ...watch }, h("div", { class: "sum" }, summary));
  return h("details", { class: "fold pr-ev", open: e.open, dataset: { key: `ev:${e.at}:${e.title}` }, ...watch },
    h("summary", { class: "sum" }, summary),
    h("div", { class: "more" }, e.more, acts.length ? h("div", { class: "line wrap gap-3" }, acts) : null));
}

// ---------------------------------------------------------------------- scans

/** A scan or test that is running: what, how far (only what the agent reports), and the run's panel. */
function progress(ctx, r) {
  const title = ctx.actions.get(r.action_id)?.title || r.action_id;
  const p = r.progress;
  return h("div", { class: "row pr-run", role: "status", dataset: { key: `run:${r.run_id}` } },
    h("span", { class: "grow" }, h("b", {}, t(r.state === "queued" ? "av.run_queued" : "av.run_running", { what: title })),
      p?.current ? h("small", { class: "pg-path", dir: "ltr" }, p.current) : null),
    p?.total ? [track(p.done, p.total, title), h("span", { class: "rs-mono" }, t("av.run_count", { done: p.done, total: p.total }))] : null,
    h("button", { class: "link", type: "button", onclick: () => reattach(ctx, r) }, t("updates.show_progress")));
}

/** Quick and full scans, a chosen folder or file, Defender's scans, and keeping the lists current. */
function scans(ctx, running) {
  const button = (id, cls, ico) => {
    const a = ctx.actions.get(id);
    return a ? h("button", { class: cls, type: "button", dataset: { key: `scan:${id}` }, disabled: running.some((r) => r.action_id === id), onclick: () => runFix(ctx, id, {}) }, ico ? icon(ico) : null, a.title) : null;
  };
  const own = SCANS.map((id, i) => button(id, `rs-btn${i ? "" : " rs-btn-primary"}`, "scan")).filter(Boolean);
  const defender = DEFENDER.map((id) => button(id, "link")).filter(Boolean);
  const upkeep = UPKEEP.map((id) => button(id, "link")).filter(Boolean);
  const path = ctx.actions.has("av.scan.path") ? pathScan(ctx) : null;
  // An agent without the scanner offers none of these: no section, rather than an empty one.
  if (!own.length && !defender.length && !upkeep.length && !path && !running.length) return null;
  return group("scan-h", t("protection.on_demand"), "scan",
    running.map((r) => progress(ctx, r)),
    own.length ? h("div", { class: "line wrap gap-3 pr-scans" }, own) : null,
    path,
    defender.length || upkeep.length ? more(ctx, h("div", {},
      defender.length ? h("div", { class: "row pr-links" }, h("b", {}, "Microsoft Defender"), defender) : null,
      upkeep.length ? h("div", { class: "row pr-links" }, h("b", {}, t("av.upkeep")), upkeep) : null), "protection.more_scans") : null);
}

function pathScan(ctx) {
  const ui = (ctx.ui.avPath ||= { value: "" });
  const input = h("input", { type: "text", id: "av-path", dir: "ltr", value: ui.value, placeholder: ctx.info.os === "linux" ? "/home/…" : "C:\\Users\\…", oninput: (e) => { ui.value = e.target.value; } });
  const browse = (folder) => pickPath(folder).then((p) => { if (p) { ui.value = p; input.value = p; } }).catch((e) => toast(errorText(e), "bad"));
  const scan = (id) => {
    const p = input.value.trim();
    if (!p) return toast(t("av.path_needed"), "info");
    runFix(ctx, id, { path: p });
  };
  return h("div", { class: "row pr-path" },
    h("label", { for: "av-path" }, h("b", {}, t("av.path_label"))), input,
    h("button", { class: "link", type: "button", onclick: () => browse(true) }, t("av.pick_folder")),
    h("button", { class: "link", type: "button", onclick: () => browse(false) }, t("av.pick_file")),
    h("button", { class: "rs-btn", type: "button", onclick: () => scan("av.scan.path") }, t("av.scan_path")),
    ctx.actions.has("av.defender.scan.path") ? h("button", { class: "rs-btn", type: "button", onclick: () => scan("av.defender.scan.path") }, t("av.scan_path_defender")) : null);
}

function selfTest(ctx, s) {
  const r = s?.selftest;
  const result = (who, v, how) => h("li", { class: "row" }, line(v === "detected" ? "ok" : v === "missed" ? "bad" : "unknown"),
    h("span", { class: "grow" }, t(`av.st.${who}`), h("small", {}, t(`av.st.${v}`), how ? ` (${how})` : "")));
  return group("st-h", t("av.selftest"), "tick",
    h("p", { class: "rs-muted" }, t("av.selftest_lede")),
    r ? h("ul", { class: "rows" },
      result("khandaq", r.khandaq),
      s.defender || r.defender !== "not_available" ? result("defender", r.defender, localText(r.defender_how_key, r.defender_how)) : null) : null,
    r ? h("p", { class: "rs-muted" }, r.caught_by && r.caught_by !== "nobody" ? `${t("av.st.caught_by")}: ${t(`av.st.caught.${r.caught_by}`)} · ` : "", t("av.selftest_when", { when: ago(r.at) })) : null,
    ctx.actions.has("av.selftest") ? h("button", { class: "rs-btn", type: "button", onclick: () => runFix(ctx, "av.selftest", {}) }, t("av.selftest_run")) : null);
}

// ------------------------------------------------------------ what is switched on

/**
 * The antivirus and behaviour settings as switches: the six that matter most,
 * the rest folded by subject. Changes wait in a draft and are saved together,
 * as one `av.settings.set` plan.
 */
function switches(ctx, s) {
  if (!s) return group("sw-h", t("protection.switches"), "power", h("p", { class: "rs-muted" }, t("updates.loading")));
  const d = draft((ctx.ui.avDraft ||= {}), s.settings);
  const locked = (path) => !!MANAGED[path] && isManaged(ctx, MANAGED[path]);
  const put = (path, value) => { d.set(path, value); ctx.rerender(); };
  const sw = (path, label, desc) => setRow({ id: `av-${path.replace(".", "-")}`, label, desc, locked: locked(path),
    control: toggle(`av-${path.replace(".", "-")}`, !!d.get(path), (on) => put(path, on), locked(path)) });
  const fold = (key, title, ...rows) => h("details", { class: "fold", dataset: { key: `sw:${key}` } }, h("summary", {}, title), h("div", {}, rows));

  const st = s.behaviour?.status || {};
  const saved = s.settings.behaviour || {};
  // Learning ends by itself: a period that is over reads as off, and switching it on starts a new one.
  const active = !!st.learning_until && (saved.learning_days || 0) > 0;
  const days = Math.max(saved.learning_days || 0, 3);
  const learn = d.has("behaviour.learning_started") || (active && d.get("behaviour.learning_days") > 0);
  const setLearn = (on) => {
    d.set("behaviour.learning_started", on && !active ? new Date().toISOString() : undefined);
    d.set("behaviour.learning_days", on ? (active ? undefined : days) : active ? 0 : undefined);
    ctx.rerender();
  };
  const every = h("select", { id: "av-every", disabled: locked("schedule.every_days"), onchange: (e) => put("schedule.every_days", Number(e.target.value)) },
    [1, 3, 7, 14, 30].map((n) => h("option", { value: String(n), selected: d.get("schedule.every_days") === n }, t("av.every_days", { n }))));
  const weekday = d.get("schedule.weekday");
  const dayOf = h("select", { id: "av-day", disabled: locked("schedule.weekday"), onchange: (e) => put("schedule.weekday", e.target.value === "" ? null : Number(e.target.value)) },
    h("option", { value: "", selected: weekday == null }, t("av.any_day")),
    [0, 1, 2, 3, 4, 5, 6].map((n) => h("option", { value: String(n), selected: weekday === n }, t(`av.day.${n}`))));
  const hour = h("input", { type: "number", id: "av-hour", min: "0", max: "23", value: String(d.get("schedule.hour")), disabled: locked("schedule.hour"),
    onchange: (e) => put("schedule.hour", Math.max(0, Math.min(23, Math.round(Number(e.target.value) || 0)))) });
  const field = (id, path, label, control) => setRow({ id: `${id}-l`, label, labelFor: id, control, locked: locked(path) });

  return group("sw-h", t("protection.switches"), "power",
    managedNote(ctx, Object.values(MANAGED)),
    behaviourLine(ctx, s, active),
    sw("behaviour.enabled", t("bh.enabled")),
    sw("behaviour.stop_ransomware", t("bh.stop_ransomware")),
    sw("auto_response.quarantine_malicious", t("av.auto_malicious")),
    sw("scan_removable", t("av.scan_usb")),
    sw("schedule.enabled", t("av.schedule_on"), [scheduleLine(s.schedule, s.settings.schedule), s.schedule.last_finished ? ` · ${t("av.schedule_last", { when: ago(s.schedule.last_finished) })}` : ""]),
    sw("defender_second_opinion", t("av.second_opinion")),
    fold("bh", t("bh.settings"),
      setRow({ id: "av-learn", label: t("bh.learning", { days }), locked: locked("behaviour.learning_days"), control: toggle("av-learn", learn, setLearn, locked("behaviour.learning_days")) }),
      sw("behaviour.canaries", t("bh.canaries_on")), sw("behaviour.decoys", t("bh.decoys_on"), t("bh.decoys_note")), sw("behaviour.stop_on_rules", t("bh.stop_rules")),
      sw("behaviour.memory_scan", t("bh.memory")), sw("behaviour.network_iocs", t("bh.network")), sw("behaviour.block_c2", t("bh.block_c2"))),
    fold("response", t("av.response"), sw("auto_response.quarantine_suspicious", t("av.auto_suspicious")), sw("auto_response.kill_processes", t("av.auto_kill"))),
    fold("schedule", t("av.schedule"),
      field("av-every", "schedule.every_days", t("av.schedule_every"), every), field("av-day", "schedule.weekday", t("av.schedule_day"), dayOf), field("av-hour", "schedule.hour", t("av.schedule_hour"), hour),
      sw("schedule.only_when_idle", t("av.schedule_idle")), sw("schedule.skip_on_battery", t("av.schedule_battery"))),
    fold("scanning", t("av.scanning"), sw("watch_wide", t("av.watch_wide")), sw("scan_archives", t("av.scan_archives")), sw("skip_trusted_signed", t("av.skip_trusted")), sw("known_good_online", t("av.known_good_online"))),
    saveButton(d, "av-save", t("av.settings_save"), () => saveSettings(ctx, d.merged())));
}

/** How behaviour protection does: off, not running, or what it watches with. */
function behaviourLine(ctx, s, learning) {
  const st = s.behaviour?.status || {};
  if (!s.settings.behaviour?.enabled) return note("unknown", t("bh.off"));
  if (st.running && !learning && !isExpert(ctx)) return note("ok", t("bh.running_simple"));
  const canaries = st.canaries || [];
  const facts = [
    t("bh.canaries", { ok: canaries.filter((x) => x.state === "ok").length, total: canaries.length }),
    learning ? t("bh.learning_until", { when: date(st.learning_until) }) : null,
    st.cpu_percent != null && st.running ? t("bh.cpu", { pct: Number(st.cpu_percent).toFixed(2) }) : null,
  ].filter(Boolean).join(" · ");
  return [
    note(st.running ? "ok" : "warn", st.running ? t("bh.running", { sources: (st.sources || []).filter((x) => !x.startsWith("dropped")).join(", "), rules: st.rules || 0 }) : t("bh.not_running"), h("small", {}, facts)),
    st.sysmon === "not_installed" && ctx.info.os === "windows" ? h("div", { class: "row" }, icon("info"), h("small", { class: "grow" }, t("bh.sysmon_tip")),
      ctx.actions.has("av.sysmon.enable") ? h("button", { class: "link", type: "button", onclick: () => runFix(ctx, "av.sysmon.enable", {}) }, t("bh.sysmon_enable")) : null) : null,
  ];
}

/**
 * When the scheduled scan runs next. A time already past is not shown as if it
 * were coming: the scan is overdue and the agent runs it at its next chance.
 */
function scheduleLine(state, config) {
  if (!state.next) return t("av.schedule_off");
  if (new Date(state.next).getTime() < Date.now()) return t(config?.only_when_idle ? "av.schedule_overdue_idle" : "av.schedule_overdue");
  return t("av.schedule_next", { when: `${date(state.next)} ${clock(state.next)}` });
}

// ------------------------------------------------------- quarantine, ways in, lists

/** Files put away: restore or delete each one. */
function quarantine(ctx, s) {
  const items = s?.quarantine || [];
  return group("q-h", t("av.quarantine"), "lock",
    s?.quarantine_error ? note("bad", t("av.q_error")) : null,
    items.length ? h("ul", { class: "rows" }, items.map((q) => h("li", { class: "row", dataset: { key: `q:${q.id}` } },
      h("span", { class: "grow" }, h("b", {}, fileName(q.original_path)),
        h("small", { class: "pg-path", dir: "ltr" }, q.original_path),
        h("small", {}, t("av.q_when", { date: date(q.quarantined_at), by: q.detected_by || "—" }), q.rule ? [" · ", mono(q.rule, "mono-ltr")] : null)),
      h("button", { class: "link", type: "button", onclick: () => runFix(ctx, "av.restore", { id: q.id }) }, icon("undo"), t("av.restore")),
      h("button", { class: "link", type: "button", onclick: () => runFix(ctx, "av.delete", { id: q.id }) }, icon("trash"), t("av.delete")))))
      : s?.quarantine_error ? null : h("p", { class: "rs-muted" }, s ? t("av.q_empty") : t("updates.loading")));
}

/** Remote access in short: what is open or could not be checked; the page has the rest. */
function ways(ctx) {
  const all = ctx.m.section("remote");
  const shown = all.filter((f) => f.counted || f.level === "unknown");
  const passed = all.filter((f) => f.level === "ok").length;
  return group("ways-h", t("protection.ways"), "remote",
    h("p", { class: "rs-muted" }, t("protection.ways_note")),
    h("ul", { class: "rows" }, shown.map((f) => checkRow(ctx, f, h("button", { class: "link", type: "button", onclick: () => ctx.nav("findings", f.key) }, t("action.see_details")))),
      passed ? h("li", { class: "row" }, line("ok"), h("span", { class: "grow" }, t("remote.lede_none", { n: passed }))) : null),
    h("button", { class: "link", type: "button", onclick: () => ctx.nav("remote") }, t("nav.remote"), icon("arrow", true)));
}

function addExclusion(ctx, s, ex) {
  const c = s.settings;
  saveSettings(ctx, { ...c, exclusions: [...c.exclusions, { kind: ex.kind, value: ex.value, reason: ex.reason || "", ...(ex.reason_key ? { reason_key: ex.reason_key } : {}) }] });
}

/** Path, hash and rule exclusions: who added each, when, why; add and remove. */
function exclusions(ctx, s) {
  const c = s.settings;
  const ui = (ctx.ui.avExclude ||= { kind: "path" });
  const value = h("input", { type: "text", id: "av-ex-value", dir: "ltr", required: true });
  const reason = h("input", { type: "text", id: "av-ex-reason" });
  const form = h("form", {},
    setRow({ id: "av-ex-kind", label: t("av.ex.kind"), control: choice("av-ex-kind", ["path", "hash", "rule"].map((k) => [k, t(`av.ex.${k}`)]), ui.kind, (k) => { ui.kind = k; ctx.rerender(); }) }),
    setRow({ id: "av-ex-value-l", label: t("av.ex.value"), labelFor: "av-ex-value", control: value }),
    setRow({ id: "av-ex-reason-l", label: t("av.ex.reason"), labelFor: "av-ex-reason", control: reason }),
    h("div", { class: "set-save" }, h("button", { class: "rs-btn", type: "submit" }, t("av.ex.add"), " ", diamond())));
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    if (value.value.trim()) addExclusion(ctx, s, { kind: ui.kind, value: value.value.trim(), reason: reason.value.trim() });
  });
  const remove = (x) => saveSettings(ctx, { ...c, exclusions: c.exclusions.filter((e) => !(e.kind === x.kind && e.value === x.value)) });
  return group("ex-h", t("av.exclusions"), "skip",
    h("p", { class: "rs-muted" }, t("av.exclusions_lede")),
    c.exclusions.length ? h("ul", { class: "rows" }, c.exclusions.map((x) => h("li", { class: "row" },
      h("span", { class: "grow" }, h("span", { class: "pg-path", dir: "ltr" }, x.value),
        h("small", {}, t(`av.ex.${x.kind}`), " · ", x.reason ? [localText(x.reason_key, x.reason), " · "] : null, t("av.ex.added", { by: x.added_by || "—", when: x.added_at ? date(x.added_at) : "—" }))),
      h("button", { class: "link", type: "button", onclick: () => remove(x) }, t("av.ex.remove")))))
      : h("p", {}, t("av.exclusions_none")),
    h("details", { class: "fold", dataset: { key: "av-ex-new" } }, h("summary", {}, t("av.ex.add")), form));
}

function engine(s) {
  const e = s.engine;
  return group("eng-h", t("av.engine"), "settings",
    e ? h("ul", { class: "rows" },
      h("li", { class: "row" }, t("av.engine_rules", { n: e.rules }), " · ", e.pack ? t("av.engine_pack", { tag: e.pack }) : t("av.engine_own_only")),
      h("li", { class: "row" }, h("span", { class: "grow" }, t("av.engine_iocs", { certs: e.iocs.cert_sha1, ips: e.iocs.c2_ips, hashes: e.iocs.file_sha256 }), h("small", {}, (e.iocs.sources || []).join(" · ")))),
      e.clamd ? h("li", { class: "row" }, t("av.engine_clamd")) : null,
      h("li", { class: "row" }, t("av.engine_cache", { n: s.cache.entries })))
      : note("bad", t("av.engine_error")));
}
