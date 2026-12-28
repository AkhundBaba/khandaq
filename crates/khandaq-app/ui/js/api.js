// Bridge to the Rust side. Inside Tauri every call goes through the `agent`
// command, which only accepts khandaq_core::ipc::Request values.
//
// Outside Tauri (opening ui/ in a plain browser for design review) a small
// preview backend reads ../fixtures/status.json. It is clearly marked as demo
// data and is never used by the app itself.

const tauri = window.__TAURI__;
export const inTauri = !!tauri;

let preview = null;

export async function call(request) {
  if (inTauri) return tauri.core.invoke("agent", { request });
  return (await previewBackend()).call(request);
}

export async function getState() {
  if (inTauri) return tauri.core.invoke("get_state");
  return (await previewBackend()).state();
}

/**
 * The poller's first push can fire before a page subscribes. If the page's
 * first state has no answer yet, ask again until the agent has answered (or
 * failed), then hand that state to `fn`.
 */
export async function whenFirstState(initial, fn) {
  let s = initial;
  for (let i = 0; i < 100 && !s.received_at && !s.error; i++) {
    await new Promise((r) => setTimeout(r, 300));
    s = await getState();
  }
  if (s !== initial) fn(s);
}

export async function appInfo() {
  if (inTauri) return tauri.core.invoke("app_info");
  // Preview: the licensed fonts count as built in when the folder has them.
  const licensed_fonts = await fetch("fonts/licensed/BahijTheSansArabic-Plain.woff2", { method: "HEAD" }).then((r) => r.ok).catch(() => false);
  return { demo: true, version: "1.0.0", git_hash: "preview", build_date: "", os: "windows", user: "Amr", host: "[MACHINE-NAME]",
    endpoint: "fixtures/status.json", lang: navigator.language || "en", links: {}, licensed_fonts };
}

/** Opens one of the app's fixed links (website, docs, privacy) in the default browser. */
export function openUrl(target) {
  if (inTauri) return tauri.core.invoke("open_url", { target }).catch(() => {});
}

/**
 * Opens a settings page, console or restart by its id in the app's fixed
 * table (src/opener.rs). Restarts need `confirmed` after the person said yes.
 */
export function openTarget(id, confirmed = false) {
  if (!inTauri) return Promise.reject({ code: "agent", message: "Not available in the browser preview." });
  return tauri.core.invoke("open_target", { id, confirmed });
}

/**
 * Runs one change as administrator: `kind` is "approve" (value: plan id),
 * "accept" or "unaccept" (value: the acceptance as JSON). Windows shows UAC,
 * Linux polkit. Resolves "done", rejects with {code: "declined" | ...}.
 */
export async function elevate(kind, value) {
  if (!inTauri) throw { code: "agent", message: "Not available in the browser preview." };
  return tauri.core.invoke("elevate", { kind, value });
}

/**
 * "Start protection" when the service is down (src/service.rs): `check`
 * resolves {kind: start | restart | repair | reinstall | manual, state};
 * `start` asks for administrator approval and starts or repairs the service
 * (rejects with {code: declined | reinstall | not_started | agent}); `repair`
 * opens the installer's repair when the agent program itself is gone.
 */
export const service = {
  check: () => (inTauri ? tauri.core.invoke("service_check") : Promise.resolve({ kind: "start", state: "stopped" })),
  start: () => (inTauri ? tauri.core.invoke("start_service") : Promise.reject({ code: "agent", message: "Not available in the browser preview." })),
  repair: () => (inTauri ? tauri.core.invoke("repair_install") : Promise.reject({ code: "agent", message: "Not available in the browser preview." })),
};

/**
 * The per-user update helper in this app (no elevation): lists the signed-in
 * person's own app updates and installs them as that person.
 */
export const userUpdates = {
  refresh: () => (inTauri ? tauri.core.invoke("user_updates_refresh") : Promise.resolve([])),
  apply: (ids) => (inTauri ? tauri.core.invoke("user_updates_apply", { ids }) : Promise.reject({ code: "agent", message: "Not available in the browser preview." })),
  status: () => (inTauri ? tauri.core.invoke("user_updates_status") : Promise.resolve(null)),
  stop: () => (inTauri ? tauri.core.invoke("user_updates_stop") : Promise.resolve(null)),
};

/**
 * Asks the agent for the compliance evidence report (`format`: pdf, html or
 * csv; `sign`: also its .sig.json) and saves it in `folder`; resolves the
 * saved file's path.
 */
export function exportReport(format, sign, folder) {
  if (!inTauri) return Promise.reject({ code: "agent", message: "Not available in the browser preview." });
  return tauri.core.invoke("export_report", { format, sign, folder });
}

/** The native file or folder dialog; resolves the chosen path or null. */
export function pickPath(folder = true) {
  if (!inTauri) return Promise.reject({ code: "agent", message: "Not available in the browser preview." });
  return tauri.core.invoke("pick_path", { folder });
}

/** Notification settings, shared with the tray (khandaq_core::notify_prefs). */
/** Saves the agent's diagnostics zip in Downloads (elevating if needed); resolves to its path. */
export async function collectDiagnostics() {
  if (inTauri) return tauri.core.invoke("collect_diagnostics");
  return Promise.reject({ code: "agent", message: "Not available in the browser preview." });
}

/** Opt-in breach check; the password is hashed in the app process, only a 5-character prefix is sent. */
export function breachPassword(password) {
  if (inTauri) return tauri.core.invoke("breach_password", { password });
  return Promise.reject({ code: "agent", message: "Not available in the browser preview." });
}

/** HIBP address lookup with the person's own API key; nothing is saved. */
export function breachAccount(email, apiKey) {
  if (inTauri) return tauri.core.invoke("breach_account", { email, apiKey });
  return Promise.reject({ code: "agent", message: "Not available in the browser preview." });
}

export async function getNotifyPrefs() {
  if (inTauri) return tauri.core.invoke("get_notify_prefs");
  return previewPrefs;
}

export async function setNotifyPrefs(prefs) {
  if (inTauri) return tauri.core.invoke("set_notify_prefs", { prefs });
  previewPrefs = prefs;
}

let previewPrefs = { level: "important", quiet: null, snooze_until: null };

export function setLanguage(lang) {
  if (inTauri) tauri.core.invoke("set_language", { lang }).catch(() => {});
}

export function showMain(section) {
  if (inTauri) return tauri.core.invoke("show_main", { section });
}

export function hideFlyout() {
  if (inTauri) return tauri.core.invoke("hide_flyout");
}

/**
 * Every place Al-Khandaq connects to (src/connections.rs): {live, connections}.
 * `live` is false when the agent could not answer and the states are the
 * defaults built into the app. The browser preview reads the fixture.
 */
export async function privacyConnections() {
  if (inTauri) return tauri.core.invoke("privacy_connections");
  const connections = await fetch("../fixtures/connections.json").then((r) => r.json());
  return { live: !new URLSearchParams(location.search).has("offline"), connections };
}

/** Subscribes to snapshot pushes; returns nothing (lives as long as the page). */
export function onState(fn) {
  if (inTauri) tauri.event.listen("kq:state", (e) => fn(e.payload));
  else previewBackend().then((p) => p.subscribe(fn));
}

export function onNavigate(fn) {
  if (inTauri) tauri.event.listen("kq:navigate", (e) => fn(e.payload));
}

export function onLanguage(fn) {
  if (inTauri) tauri.event.listen("kq:language", (e) => fn(e.payload));
}

/** Error from a call, as {code, message}. */
export const errorOf = (e) => (e && typeof e === "object" && "code" in e ? e : { code: "internal", message: String(e) });

// As src/demo.rs: a made-up but plausible 90 days (two scans a day), ending
// at the fixture's real score. Seeded, so every preview draws the same chart.
function demoHistory(status, days) {
  const report = status.report;
  const end = report.score;
  const now = new Date(report.started_at).getTime();
  const domains = {};
  for (const f of report.runs.flatMap((r) => r.findings)) (domains[f.domain] ||= []).push(f);
  const domainNow = {};
  for (const [d, fs] of Object.entries(domains)) {
    const worst = new Map();
    const cost = { info: 0, low: 2, medium: 6, high: 15, critical: 30 };
    for (const f of fs) {
      const c = f.status === "fail" ? cost[f.severity] : f.status === "warn" ? Math.floor(cost[f.severity] / 2) : 0;
      worst.set(f.check_id, Math.max(worst.get(f.check_id) || 0, c));
    }
    domainNow[d] = Math.max(0, 100 - [...worst.values()].reduce((a, b) => a + b, 0));
  }
  let seed = 7;
  const rnd = () => { seed = (seed * 16807) % 2147483647; return seed / 2147483647; };
  const n = days * 2;
  const points = [];
  for (let i = 0; i < n; i++) {
    const k = i / (n - 1);
    const at = new Date(now - (n - 1 - i) * 12 * 3600000);
    // Starts lower, a dip around day 55 (a new problem), recovers to now.
    const dip = Math.exp(-(((k - 0.62) / 0.05) ** 2)) * 18;
    const wobble = Math.round((rnd() - 0.5) * 4);
    const score = Math.max(0, Math.min(100, Math.round(end.value - (1 - k) * 22 - dip + wobble)));
    const doms = {};
    for (const [d, v] of Object.entries(domainNow)) doms[d] = Math.max(0, Math.min(100, Math.round(v - (1 - k) * (d === "software" ? 30 : 12) - (d === "network" ? dip * 1.6 : 0) + (rnd() - 0.5) * 3)));
    const verdict = i === n - 1 ? end.verdict : score >= 80 ? "safe" : dip > 8 && score < 50 ? "critical" : "at_risk";
    points.push({ run_id: 1000 + i, at: at.toISOString(), kind: i % 2 ? "scheduled" : "startup", score: i === n - 1 ? end.value : score, verdict,
      failed: Math.max(0, Math.round((100 - score) / 12)), warnings: Math.round((100 - score) / 6), passed: 150, unknown: 2, domains: doms });
  }
  return { days, points };
}

function demoDiff(status, history, from, to) {
  const pt = (id) => history.points.find((p) => p.run_id === id) || history.points[history.points.length - 1];
  const problems = status.report.runs.flatMap((r) => r.findings).filter((f) => f.status === "fail" || f.status === "warn");
  const item = (f, before, after) => ({ check_id: f.check_id, domain: f.domain, severity: f.severity, before, after, summary: f.summary });
  return {
    from: pt(from), to: pt(to),
    appeared: problems.slice(0, 2).map((f) => item(f, null, f.status)),
    resolved: problems.slice(2, 4).map((f) => item({ ...f, summary: `${f.summary} (earlier)` }, f.status, "pass")),
    changed: problems.slice(4, 5).map((f) => item(f, "warn", "fail")),
  };
}

/** One backend for the page: the first calls come together, so they share the promise. */
const previewBackend = () => (preview ||= makePreview());

async function makePreview() {
  // `?fixture=long` or `?fixture=crowded`: another status; its `preview` answers other requests in place of the demo's.
  const fixture = new URLSearchParams(location.search).get("fixture");
  const { preview: answers = {}, ...status } = await fetch(`../fixtures/status${fixture ? `_${fixture}` : ""}.json`).then((r) => r.json());
  // As the --demo backend reports it (src/demo.rs).
  const expires = new Date(Date.now() + 23 * 86400000);
  const org = ["org.fleet", "org.reports", "org.policy", "org.mirror"];
  status.licence = { state: "valid", fixes_allowed: true, org_features: org, licensee: "Demo organisation", licence_id: "demo",
    issued: new Date(expires - 30 * 86400000).toISOString(), expires: expires.toISOString(),
    grace_until: new Date(expires.getTime() + 7 * 86400000).toISOString(), features: org, machine_bound: false,
    machine_code: "1A2B3-C4D5E-6F708-192A3", development_key: false, source: "installed", problem: null };
  // `?free` in the address: no organisation key, as on a home computer.
  if (new URLSearchParams(location.search).has("free")) {
    status.licence = { state: "missing", fixes_allowed: true, org_features: [], features: [], machine_bound: false,
      machine_code: "1A2B3-C4D5E-6F708-192A3", development_key: false, source: null, problem: null };
  }
  // `?managed` in the address: as if Group Policy managed a few settings (src/demo.rs: KHANDAQ_DEMO_MANAGED=1).
  if (new URLSearchParams(location.search).has("managed")) {
    status.managed = { sources: ["HKLM\\SOFTWARE\\Policies\\Akhund Baba\\Al-Khandaq"],
      locked: ["av.quarantine_suspicious", "notifications.level", "updates.restart_deadline_days", "updates.security"] };
  }
  const acceptances = [];
  const audit = [];
  const subs = [];
  const snapshot = () => ({
    // `?offline` shows what the app looks like when the agent is silent.
    demo: true, online: !new URLSearchParams(location.search).has("offline"),
    error: new URLSearchParams(location.search).has("offline") ? { code: "offline", message: "" } : null, status, acceptances: [...acceptances],
    received_at: new Date().toISOString(), polled_at: new Date().toISOString(),
  });
  const push = () => subs.forEach((fn) => fn(snapshot()));
  let plan = null;
  let updateSettings = { security: "ask", other: "ask", defer_days: 0, on_metered: false, on_battery: false, restart: { mode: "ask" } };
  const ago = (min) => new Date(Date.now() - min * 60000).toISOString();
  const pending = {
    items: [
      { source: "wua", id: "a1b2c3d4-0000-4000-8000-000000000001", name: "2026-10 Cumulative Update for Windows 11 (KB5066835)", to: "KB5066835", scope: "machine", security: true, reboot: true },
      { source: "winget", id: "Git.Git", name: "Git", from: "2.47.1", to: "2.56.0.4", scope: "machine" },
      { source: "winget", id: "Kitware.CMake", name: "CMake", from: "3.31.1", to: "4.4.4", scope: "machine", major: true },
      { source: "winget", id: "EPSON.EpsonScan2", name: "Epson Scan 2", to: "6.7.81.0", scope: "machine" },
      { source: "winget", id: "Discord.Discord", name: "Discord", from: "1.0.9201", to: "1.0.9215", scope: "user", user: "Amr" },
    ],
    sources: [
      { source: "wua", scope: "machine", listed_at: ago(12), refreshed_at: ago(300) },
      { source: "winget", scope: "machine", listed_at: ago(12) },
      { source: "winget", scope: "user", listed_at: ago(40), user: "Amr" },
    ],
    reboot_pending: false,
  };
  return {
    state: async () => snapshot(),
    subscribe: (fn) => subs.push(fn),
    async call(req) {
      if (answers[req.cmd]) return answers[req.cmd];
      switch (req.cmd) {
        case "status": return status;
        case "list_acceptances": return [...acceptances];
        case "audit_log": return [...audit];
        case "recent_events": return [];
        case "list_actions": return [
          { id: "expert.profile.apply", title: "Apply a hardening profile", domain: "os", description: "", requires_admin: true, reversible: true },
          { id: "expert.profile.rollback", title: "Undo a hardening profile", domain: "os", description: "", requires_admin: true, reversible: false },
          { id: "fix.setting", title: "Fix this setting", domain: "os", description: "", requires_admin: true, reversible: true },
          { id: "fix.batch", title: "Fix all safe problems", domain: "os", description: "", requires_admin: true, reversible: true },
          { id: "os.update.install", title: "Install system updates", domain: "os", description: "", requires_admin: true, reversible: false },
          { id: "sw.package.upgrade", title: "Update apps", domain: "software", description: "", requires_admin: false, reversible: false },
          ...[["av.scan.quick", "Run a quick scan"], ["av.scan.full", "Run a full scan"], ["av.scan.path", "Scan a folder or file"],
            ["av.defender.scan", "Run a Microsoft Defender quick scan"], ["av.defender.scan.full", "Run a Microsoft Defender full scan"],
            ["av.defender.scan.path", "Scan a folder or file with Microsoft Defender"], ["av.defender.scan.offline", "Run a Microsoft Defender Offline scan"],
            ["os.defender.update_signatures", "Update Microsoft Defender signatures"], ["av.rules.update", "Update malware scanning rules"],
            ["av.iocs.update", "Update known-bad lists"], ["av.quarantine", "Quarantine file"], ["av.restore", "Restore quarantined file"],
            ["av.delete", "Delete quarantined file permanently"], ["av.selftest", "Test malware scanning"], ["av.settings.set", "Change malware scanning settings"]]
            .map(([id, title]) => ({ id, title, domain: "software", description: "", requires_admin: true, reversible: true })),
        ];
        case "av_state": return fetch("../fixtures/av_state.json").then((r) => r.json());
        case "score_history": return demoHistory(status, req.days || 90);
        case "scan_diff": return demoDiff(status, demoHistory(status, 90), req.from, req.to);
        case "insights": return fetch("../fixtures/insights.json").then((r) => r.json());
        case "scan_now": {
          // As the --demo backend does: step through the fixture's checks.
          const runs = status.report.runs;
          let done = 0;
          status.scanning = true;
          const step = () => {
            if (done >= runs.length) {
              status.scanning = false;
              delete status.scan_progress;
              status.report.started_at = new Date().toISOString();
            } else {
              status.scan_progress = { done, total: runs.length, current_check: runs[done].check_id, current_title: runs[done].title };
              done += Math.ceil(runs.length / 10);
              setTimeout(step, 600);
            }
            push();
          };
          step();
          return { queued: true };
        }
        case "accept": acceptances.push({ ...req }); delete acceptances.at(-1).cmd; push(); return req;
        case "unaccept": {
          const i = acceptances.findIndex((a) => a.check_id === req.check_id && (a.subject ?? null) === (req.subject ?? null));
          if (i >= 0) acceptances.splice(i, 1);
          push();
          return { removed: i >= 0 };
        }
        case "self_update_status": {
          // As the --demo backend reports it (src/demo.rs, demo_self_update).
          const day = (n) => new Date(Date.now() - n * 86400000);
          const v = (d) => `${d.getFullYear()}.${String(d.getMonth() + 1).padStart(2, "0")}.${String(d.getDate()).padStart(2, "0")}.1`;
          const file = (path, role, license) => ({ path, role, license, source: null });
          return { running_version: "1.0.0", channel: "stable", mode: "notify", disabled: null, phase: "available",
            available: { version: "1.1.0", notes: "Faster scans, Windows 11 25H2 checks, and fixes.", notes_url: null, size_bytes: 19400000,
              published_at: day(1).toISOString(), rollback_available: true },
            hold: null, scheduled_for: null, last_check: ago(20), last_error: null, last_result: null,
            content: { enabled: true, version: v(day(0)), sequence: 412, issued_at: ago(540), applied_at: ago(480), age_days: 0,
              origin: "online https://downloads.al-khandaq.com/al-khandaq/content/stable", rules: 3512,
              files: [file("rules/forge.yar", "rules", "per rule"), file("iocs/sslbl.csv", "ioc", "CC0-1.0"), file("iocs/feodo.csv", "ioc", "CC0-1.0"),
                file("feeds/cisa_kev.json", "kev", "CC0-1.0"), file("feeds/epss.csv", "epss", "FIRST EPSS terms")],
              previous: v(day(1)), last_check: ago(20), last_error: null, hold: null } };
        }
        case "check_for_updates": return { queued: true };
        case "pending_updates": return pending;
        case "privacy": return { nvd_lookups: null, redact_identifiers: false, nvd_managed: false, redact_managed: false };
        case "set_privacy": return req.settings;
        case "update_settings": return updateSettings;
        case "set_update_settings": updateSettings = req.settings; return updateSettings;
        case "start_plan": {
          const planned = await (await preview).call({ ...req, cmd: "plan_action" });
          return { job_id: "preview", action_id: req.action_id, state: "ready", planned };
        }
        case "plan_action": {
          // Updates plan from the pending list, as the agent does (items carry the install keys).
          const wanted = (req.args?.package || req.args?.only || "").split(",").filter(Boolean);
          if (req.action_id === "sw.package.upgrade" || req.action_id === "os.update.install") {
            const wua = req.action_id === "os.update.install";
            const ups = pending.items.filter((u) => u.scope === "machine" && (u.source === "wua") === wua && (!wanted.length || wanted.includes(u.id)))
              .map((u) => ({ source: u.source, name: u.name, key: u.id, from: u.from, to: u.to, security: !!u.security, reboot: !!u.reboot }));
            return { plan_id: "preview", expires_at: new Date(Date.now() + 600000).toISOString(), planned_by: { account: "DEMO\Amr", admin: true },
              plan: { action_id: req.action_id, args: { ...(req.args || {}), items: JSON.stringify(ups) }, summary: `Update ${ups.length} app${ups.length === 1 ? "" : "s"}`,
                items: ups.map((u) => ({ name: u.name, from: u.from, to: u.to })), reboot_may_be_required: ups.some((u) => u.reboot),
                warnings: ups.filter((u) => u.key === "Kitware.CMake").map(() => "CMake: new major version 3.31.1 → 4.4.4"), planned_at: new Date().toISOString() } };
          }
        }
        // falls through
        case "plan_action_empty":
          plan = { plan_id: "preview", expires_at: new Date(Date.now() + 600000).toISOString(), planned_by: { account: "DEMO\\Amr", admin: true },
            plan: { action_id: req.action_id, args: req.args || {}, summary: "Preview: plans come from the agent.", items: [], reboot_may_be_required: false, warnings: [], planned_at: new Date().toISOString() } };
          return plan;
        default:
          throw { code: "agent", message: "Not available in the browser preview." };
      }
    },
  };
}
