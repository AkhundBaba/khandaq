// Devices & privacy and Remote access, and the few pieces the converted pages
// share (a finding as a row, a note, a progress track). Each screen draws the
// findings and actions the agent already has for its area and says plainly
// what is not available in this build of the agent yet.
import { diamond, glyph, h, icon } from "../dom.js";
import { decide, decisionLine, undoDecision } from "../flows.js";
import { when } from "../format.js";
import { t } from "../i18n.js";
import { said } from "../model.js";
import { collapseUsb } from "../noise.js";
import { line } from "../parts.js";
import { fixButton, levelWord, offlineState, unknownCard } from "./common.js";

/* ---------- shared pieces ---------- */

/** A page's heading: title, one or two sentences, and its main button. */
export const heading = (title, text, action = null) => h("header", { class: "hd" },
  h("div", {}, h("h1", { class: "display" }, title), text ? h("p", {}, text) : null), action);

/** A titled part of a page. */
export const group = (id, title, ico, ...children) => h("section", { class: "group", "aria-labelledby": id },
  h("h2", { id }, ico ? icon(ico) : null, title), ...children);

/** One sentence with the state it is about: straight, a trench or dots. */
export const note = (level, ...text) => h("p", { class: "pg-note" }, line(level), h("span", {}, ...text));

/** A finding as a row: its line, title, level and summary, and what can be done. */
export function checkRow(ctx, f, ...actions) {
  const quiet = f.level === "na" || f.level === "ok" && f.fix?.action_id !== "os.persistence.disable";
  return h("li", { class: "row" }, line(f.level),
    h("span", { class: "grow" },
      h("b", {}, f.title, f.accepted ? [" ", h("span", { class: "gold", role: "img", "aria-label": t("decide.marked") }, "◆")] : null),
      h("small", {}, levelWord(f.level), " · ", f.summary)),
    actions.length ? actions : quiet ? null : fixButton(ctx, f));
}

/** Findings as rows: the ones to look at, then the passing ones folded under their number. */
export function checkRows(ctx, list, key) {
  const done = list.filter((f) => f.level === "ok" || f.level === "na");
  const open = list.filter((f) => !done.includes(f));
  return [
    open.length ? h("ul", { class: "rows" }, open.map((f) => checkRow(ctx, f))) : null,
    done.length ? h("details", { class: "fold", dataset: { key: `quiet:${key}` } }, h("summary", {}, t("detail.quiet", { n: done.length })), h("ul", { class: "rows" }, done.map((f) => checkRow(ctx, f)))) : null];
}

/** Real progress as a line that turns from dots to solid. `label` null: the words beside it say it. */
export function track(done, total, label = null) {
  const pct = Math.min(100, Math.round((100 * done) / total));
  const el = h("div", { class: "track", ...(label ? { role: "progressbar", "aria-label": label, "aria-valuemin": "0", "aria-valuemax": String(total), "aria-valuenow": String(done) } : { "aria-hidden": "true" }) }, h("i"));
  // Through the CSSOM: the page's CSP allows no inline style attributes.
  el.style.setProperty("--p", `${pct}%`);
  return el;
}

// The agent marks runs a user's own session reported (`updates::SELF_REPORTED`).
const SELF_REPORTED = " (self-reported)";

export function approver(outcome) {
  const by = outcome.approved_by;
  // The agent's own steps (content updates, upgrade results) ran by themselves.
  if (by.startsWith("policy:") || by === "agent") return h("span", {}, glyph("ok"), " ", t("history.automatic"));
  // Told to the agent by a program in that person's session: shown as a report, never as an approval.
  if (by.endsWith(SELF_REPORTED)) return h("span", {}, t("history.self_reported", { name: by.slice(0, -SELF_REPORTED.length) }));
  return h("span", {}, diamond(), " ", t("history.approved_by", { name: by }));
}

/* ---------- Devices & privacy ---------- */

export function devices(ctx) {
  const m = ctx.m;
  if (!m.report) return offlineState(ctx);
  const all = m.section("devices");
  const first = all.find((f) => (f.status === "fail" || f.status === "warn") && !f.accepted);
  const events = ctx.events.filter((e) => /^(dev\.|privacy\.|hw\.usb|hw\.bluetooth)/.test(e.check_id));
  return h("div", { class: "page flat pg" },
    heading(all.length ? first?.summary || t("devices.title_ok") : t("devices.title_none"), all.length ? null : t("devices.lede_none")),
    h("div", { class: "two" },
      group("acc-h", t("devices.access"), "devices",
        all.length ? checkRows(ctx, all, "devices") : note("unknown", t("na.privacy.body"))),
      group("usb-h", t("devices.usb_bt"), "usb",
        events.length ? h("ul", { class: "rows" }, collapseUsb(events).slice(0, 8).map((r) => h("li", { class: "row" },
          line(r.event.status === "pass" ? "ok" : "warn"),
          h("span", { class: "grow" }, r.count > 1 ? t("devices.usb_churn", { name: r.device, n: r.count }) : said(r.event)),
          h("small", {}, when(r.last)))))
          : note("unknown", t("na.devices.body")))));
}

/* ---------- Remote access ---------- */

export function remote(ctx) {
  const m = ctx.m;
  if (!m.report) return offlineState(ctx);
  const all = m.section("remote");
  const found = all.filter((f) => f.status === "fail" || f.status === "warn");
  const open = found.filter((f) => !f.accepted);
  const expected = found.filter((f) => f.accepted);
  const isApp = (f) => /^(sw\.remote|ra\.)/.test(f.check_id);

  return h("div", { class: "page flat pg" },
    heading(open.length ? t("remote.title", { n: open.length }) : t("remote.title_none"),
      open.length ? t("remote.lede") : t("remote.lede_none", { n: all.filter((f) => f.level === "ok").length })),
    open.length ? group("ra-found", t("remote.found"), "remote",
      h("ul", { class: "rows" }, open.map((f) => h("li", { class: "row", dataset: { key: `ra:${f.check_id}:${f.key}` } }, line(f.level),
        h("span", { class: "grow" }, h("b", {}, f.summary), h("small", {}, levelWord(f.level), " · ", f.remediation || f.title)),
        fixButton(ctx, f),
        h("button", { class: "link", type: "button", onclick: () => decide(ctx, f, "expected") }, t("decide.expected.button"), " ", diamond()))))) : null,
    h("div", { class: "two" },
      group("ra-checks", t("remote.windows_tools"), "os",
        checkRows(ctx, all.filter((f) => !isApp(f) && !open.includes(f)), "remote"),
        all.some(isApp) ? null : note("ok", t("na.rmm.body"))),
      h("div", {},
        group("exp-h", t("remote.expected"), "tick",
          expected.length ? h("ul", { class: "rows" }, expected.map((f) => h("li", { class: "row" },
            h("span", { class: "grow" }, h("b", {}, f.summary), h("small", {}, decisionLine(f.accepted, "expected"))),
            h("button", { class: "link", type: "button", onclick: () => undoDecision(ctx, f.accepted) }, icon("undo"), t("decide.undo")))))
            : h("p", { class: "rs-muted" }, t("remote.expected_none"))),
        group("look-h", t("remote.look"), "search",
          h("ul", { class: "rows" }, [1, 2, 3].map((n) => h("li", { class: "row" }, t(`remote.look_${n}`)))),
          h("p", { class: "rs-muted" }, t("remote.look_note"))))),
    unknownCard(ctx, all.filter((f) => f.level === "unknown")));
}
