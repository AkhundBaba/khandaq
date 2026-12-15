// Devices & privacy, Remote access (Updates and Protection have their own files). Each draws the
// findings and actions the agent already has for its area and says plainly
// what is not available in this build of the agent yet.
import { diamond, glyph, h, icon, mono, sev } from "../dom.js";
import { decide, decisionLine, runFix, undoDecision } from "../flows.js";
import { clock, date, when } from "../format.js";
import { t } from "../i18n.js";
import { said, worst } from "../model.js";
import { collapseUsb } from "../noise.js";
import { findingRow, fixButton, levelWord, notAvailable, offlineState, sectionHero, unknownCard } from "./common.js";

const problemsOf = (list) => list.filter((f) => (f.status === "fail" || f.status === "warn") && !f.accepted);
const heroLevel = (list) => {
  const p = problemsOf(list);
  // Skipped checks show in "What we couldn't check"; they don't decide the headline.
  return p.length ? worst(p.map((f) => f.level)) : list.some((f) => f.level === "ok") ? "ok" : "unknown";
};

/* ---------- Protection: screens/protection.js ---------- */

/* ---------- Updates: screens/updates.js ---------- */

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
  const events = ctx.events.filter((e) => /^(dev\.|privacy\.|hw\.usb|hw\.bluetooth)/.test(e.check_id));
  const lvl = heroLevel(all);
  return h("div", { class: "page" },
    h("div", { class: "col" },
      sectionHero("d-title", all.length ? sev(lvl, levelWord(lvl)) : sev("unknown", t("na.privacy.title")),
        all.length ? (problemsOf(all)[0]?.summary || t("devices.title_ok")) : t("devices.title_none"),
        all.length ? null : t("devices.lede_none")),
      h("section", { class: "kq-card", "aria-labelledby": "acc-h" },
        h("div", { class: "card-head" }, h("h2", { class: "title", id: "acc-h" }, t("devices.access"))),
        all.length ? all.map((f) => findingRow(ctx, f)) : h("div", { class: "card-pad" }, notAvailable("privacy")))),
    h("aside", { class: "col" },
      h("section", { class: "kq-card card-pad", "aria-labelledby": "usb-h" },
        h("div", { class: "line" }, icon("devices"), h("h2", { class: "title", id: "usb-h" }, t("devices.usb_bt"))),
        events.length ? h("ul", { class: "plain glyph-list" }, collapseUsb(events).slice(0, 8).map((r) => h("li", {},
          glyph(r.event.status === "pass" ? "ok" : "warn"),
          h("span", { class: "stack" },
            h("span", {}, r.count > 1 ? t("devices.usb_churn", { name: r.device, n: r.count }) : said(r.event)),
            h("span", { class: "tiny muted" }, when(r.last))))))
          : notAvailable("devices"))));
}

/* ---------- Remote access ---------- */

export function remote(ctx) {
  const m = ctx.m;
  if (!m.report) return offlineState(ctx);
  const all = m.section("remote");
  const apps = all.filter((f) => f.status === "fail" || f.status === "warn");
  const open = apps.filter((f) => !f.accepted);
  const expected = apps.filter((f) => f.accepted);
  const lvl = heroLevel(all);
  const rmmFindings = all.filter((f) => /^(sw\.remote|ra\.)/.test(f.check_id));

  return h("div", { class: "page" },
    h("div", { class: "col" },
      sectionHero("ra-title", sev(lvl, lvl === "ok" ? t("level.ok") : levelWord(lvl)),
        open.length ? t("remote.title", { n: open.length }) : t("remote.title_none"),
        open.length ? t("remote.lede") : t("remote.lede_none", { n: all.filter((f) => f.level === "ok").length })),
      open.length ? h("section", { class: "kq-card", "aria-label": t("remote.found") },
        open.map((f) => h("article", { class: "app-card", "aria-labelledby": `app-${f.key}` },
          sev(f.level, levelWord(f.level)),
          h("div", { class: "stack gap-1" },
            h("h2", { id: `app-${f.key}` }, f.summary),
            h("p", {}, f.remediation || f.title)),
          h("div", { class: "actions" },
            f.fix ? fixButton(ctx, f) : h("button", { class: "rs-btn", type: "button", onclick: () => ctx.nav("findings", f.key) }, icon("eye"), t("action.see_details")),
            h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => decide(ctx, f, "expected") }, t("decide.expected.button"), " ", diamond())))))
        : null,
      h("section", { class: "kq-card", "aria-labelledby": "ra-checks" },
        h("div", { class: "card-head" }, h("h2", { class: "title", id: "ra-checks" }, t("remote.windows_tools"))),
        all.filter((f) => !/^(sw\.remote|ra\.)/.test(f.check_id) && !open.includes(f)).map((f) => findingRow(ctx, f))),
      rmmFindings.length ? null : notAvailable("rmm")),
    h("aside", { class: "col" },
      h("section", { class: "kq-card card-pad", "aria-labelledby": "exp-h" },
        h("h2", { class: "title", id: "exp-h" }, t("remote.expected")),
        expected.length ? expected.map((f) => h("div", { class: "stack gap-2 small" },
          h("span", {}, f.summary), decisionLine(f.accepted, "expected"),
          h("button", { class: "rs-btn rs-btn-ghost self-start", type: "button", onclick: () => undoDecision(ctx, f.accepted) }, t("decide.undo"))))
          : h("p", { class: "small muted" }, t("remote.expected_none"))),
      h("section", { class: "kq-card card-pad", "aria-labelledby": "look-h" },
        h("h2", { class: "title", id: "look-h" }, t("remote.look")),
        h("ul", { class: "stack gap-1 small" }, h("li", {}, t("remote.look_1")), h("li", {}, t("remote.look_2")), h("li", {}, t("remote.look_3"))),
        h("p", { class: "small muted" }, t("remote.look_note"))),
      unknownCard(ctx, all.filter((f) => f.level === "unknown"))));
}
