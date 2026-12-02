// "I think I've been hacked": calm first steps, then what the checks and
// monitors already saw, grouped the way a responder walks through it. Read-only
// apart from "Scan everything now".
import { call } from "../api.js";
import { glyph, h, icon, mono, sev } from "../dom.js";
import { errorText, toast } from "../flows.js";
import { when } from "../format.js";
import { t } from "../i18n.js";
import { level, said } from "../model.js";
import { levelWord } from "./common.js";

const STEPS = ["disconnect", "keep", "note", "passwords", "help", "dont"];

export function triage(ctx) {
  const tri = ctx.insights?.triage;
  const scan = h("button", { class: "rs-btn rs-btn-primary kq-btn-lg", type: "button", disabled: !ctx.m.online, title: ctx.m.online ? null : t("scan.disabled_offline") }, icon("scan"), t("ir.scan"));
  scan.addEventListener("click", async () => {
    scan.disabled = true;
    try {
      await call({ cmd: "scan_now" });
      toast(t("scan.queued"), "info");
    } catch (e) {
      toast(errorText(e), "bad");
    }
    scan.disabled = false;
  });

  const head = h("section", { class: "stack gap-2", "aria-labelledby": "ir-title" },
    h("span", { class: "kq-sev" }, glyph("warn"), t("ir.eyebrow")),
    h("h1", { class: "display", id: "ir-title", tabindex: "-1" }, t("ir.title")),
    h("p", { class: "lede" }, t("ir.lede")));

  const steps = h("section", { class: "kq-card card-pad stack gap-3", "aria-labelledby": "ir-steps" },
    h("h2", { class: "title", id: "ir-steps" }, t("ir.steps")),
    h("ol", { class: "plain stack gap-3 steps" }, STEPS.map((id, i) => h("li", {},
      h("span", { class: "rs-mono n", "aria-hidden": "true" }, String(i + 1)),
      h("span", { class: "stack gap-1" }, h("b", {}, t(`ir.step.${id}`)), h("span", { class: "small muted" }, t(`ir.step.${id}.how`)))))));

  const sections = tri ? tri.sections.map((s) => {
    const problems = s.findings.filter((f) => f.status === "fail" || f.status === "warn");
    // Errors are said out loud: an unchecked section is not a clean one.
    const unknown = s.findings.filter((f) => f.status === "error").length;
    const others = s.findings.length - problems.length - unknown;
    return h("section", { class: "kq-card card-pad stack gap-2", "aria-labelledby": `ir-${s.id}` },
      h("div", { class: "line wrap" },
        h("h2", { class: "title", id: `ir-${s.id}` }, t(`ir.section.${s.id}`)), h("span", { class: "rs-spacer" }),
        !s.checks ? sev("unknown", t("ir.not_checked"))
          : problems.length ? sev("warn", t("ir.look", { n: problems.length }))
            : unknown ? sev("unknown", t("ir.partly", { n: unknown })) : sev("ok", t("ir.nothing"))),
      h("p", { class: "small muted" }, t(`ir.section.${s.id}.what`)),
      problems.length ? h("ul", { class: "plain stack gap-2" }, problems.map((f) => {
        const lvl = level(f);
        const row = ctx.m.findings.find((x) => x.check_id === f.check_id && x.english === f.summary);
        return h("li", { class: "line wrap" }, sev(lvl, levelWord(lvl)), h("span", {}, said(f)),
          row ? h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => ctx.nav("findings", row.key) }, t("action.see_details")) : null);
      })) : null,
      problems.length && unknown ? h("p", { class: "tiny muted" }, t("ir.partly", { n: unknown })) : null,
      others ? h("p", { class: "tiny muted" }, t("ir.others", { n: others })) : null);
  }) : h("div", { class: "rs-state", role: "note" }, h("span", { class: "line" }, glyph("unknown"), h("span", {}, t("expert.unavailable.body"))));

  const events = tri ? h("section", { class: "kq-card card-pad", "aria-labelledby": "ir-events" },
    h("h2", { class: "title", id: "ir-events" }, t("ir.events")),
    tri.events.length ? h("ol", { class: "plain hist" }, tri.events.map((e) => {
      const lvl = level(e);
      return h("li", {}, mono(when(e.observed_at), "rs-muted"), sev(lvl, levelWord(lvl)), h("span", {}, said(e)));
    })) : h("p", { class: "small muted" }, t("ir.events_none"))) : null;

  return h("div", { class: "page" },
    h("div", { class: "col" }, head, h("div", { class: "line" }, scan), sections, events),
    h("aside", { class: "col", "aria-label": t("ir.steps") }, steps,
      h("section", { class: "kq-card card-pad stack gap-2" }, h("h2", { class: "title" }, t("ir.limits_title")), h("p", { class: "small muted" }, t("ir.limits")))));
}
