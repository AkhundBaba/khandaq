// History: the score trend and drift between scans (trend.js), what was
// changed (audit log), what people decided (◆), and what the monitors saw.
// All of it comes from the agent; nothing is kept locally.
import { glyph, h, mono, sev } from "../dom.js";
import { decisionLine, undoDecision } from "../flows.js";
import { when } from "../format.js";
import { t } from "../i18n.js";
import { level, said } from "../model.js";
import { approver } from "./sections.js";
import { levelWord } from "./common.js";
import { auditTitle } from "./selfupdate.js";
import { trendSection } from "./trend.js";

const OUTCOME_GLYPH = { succeeded: "ok", partial: "warn", failed: "bad", cancelled: "info" };

export function history(ctx) {
  const actions = ctx.audit;
  const decisions = ctx.m.acceptances;
  const events = ctx.events;
  // Until the agent has answered, "nothing here" would not be true yet.
  const loading = !ctx.sideLoaded && ctx.m.online;
  const waiting = () => h("p", { class: "small muted", role: "status" }, t("history.loading"));
  const title = (id) => ctx.actions.get(id)?.title || auditTitle(id) || id;
  // The agent's own update events carry a title of their own.
  const eventTitle = (e) => (e.check_id === "agent.update" || e.check_id === "agent.content" ? [t(`history.ev.${e.check_id}`), " · "] : null);

  return h("div", { class: "page one", "aria-busy": loading ? "true" : null },
    h("div", { class: "col" },
      h("section", { class: "stack gap-2", "aria-labelledby": "h-title" },
        h("h1", { class: "display", id: "h-title" }, t("history.title")),
        h("p", { class: "lede" }, t("history.lede"))),
      trendSection(ctx),
      h("section", { class: "kq-card card-pad", "aria-labelledby": "h-actions" },
        h("h2", { class: "title", id: "h-actions" }, t("history.changes")),
        actions.length ? h("ol", { class: "plain hist" }, actions.map((o) => h("li", {},
          mono(when(o.finished_at), "rs-muted"),
          sev(OUTCOME_GLYPH[o.status] || "info", t(`outcome.${o.status}`)),
          h("span", { class: "stack gap-1" },
            h("span", {}, title(o.action_id), " · ", t("history.items", { n: o.items.length }), o.reboot_required ? [" · ", t("history.restart")] : null),
            h("span", { class: "small muted" }, approver(o)),
            o.items.some((i) => !i.succeeded)
              ? h("ul", { class: "plain glyph-list" }, o.items.filter((i) => !i.succeeded).map((i) => h("li", {}, glyph("bad"), i.name, i.detail ? ` · ${i.detail}` : "")))
              : null))))
          : loading ? waiting() : h("p", { class: "small muted" }, ctx.auditError || t("history.changes_none"))),
      h("section", { class: "kq-card card-pad", "aria-labelledby": "h-decisions" },
        h("h2", { class: "title", id: "h-decisions" }, t("history.decisions")),
        decisions.length ? h("ul", { class: "plain hist" }, decisions.map((a) => h("li", {},
          mono(when(a.at), "rs-muted"),
          mono(a.check_id, "tiny"),
          h("span", { class: "line wrap" }, decisionLine(a), a.subject ? mono(a.subject, "tiny muted") : null,
            h("span", { class: "rs-spacer" }),
            h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => undoDecision(ctx, a) }, t("decide.undo"))))))
          : h("p", { class: "small muted" }, t("history.decisions_none"))),
      h("section", { class: "kq-card card-pad", "aria-labelledby": "h-events" },
        h("h2", { class: "title", id: "h-events" }, t("history.events")),
        events.length ? h("ol", { class: "plain hist" }, events.map((e) => {
          const lvl = level(e);
          return h("li", {}, mono(when(e.observed_at), "rs-muted"), sev(lvl, levelWord(lvl)), h("span", {}, eventTitle(e), said(e)));
        }))
          : loading ? waiting() : h("p", { class: "small muted" }, t(ctx.m.status?.monitors?.length ? "history.events_none" : "history.events_no_monitors")))));
}
