// "I think I've been hacked": calm first steps, large and in order, then what
// the checks and monitors already saw, grouped the way a responder walks through
// it. Read-only apart from "Scan everything now".
import { call } from "../api.js";
import { h, icon, mono, sev } from "../dom.js";
import { errorText, toast } from "../flows.js";
import { when } from "../format.js";
import { t } from "../i18n.js";
import { level, said } from "../model.js";
import { line } from "../parts.js";
import { fixButton, levelWord, logRow } from "./common.js";

const STEPS = ["disconnect", "keep", "note", "passwords", "help", "dont"];
const AGENT_STEPS = ["pause", "keep", "keys"];
/** Findings an AI agent could leave behind: its own settings and servers, start-up items, listeners and tunnels. */
const AGENT_CHECKS = ["sw.ai.", "net.ai.", "os.persistence.", "net.ports.listening"];

const problem = (f) => f.status === "fail" || f.status === "warn";

const group = (id, title, ...body) => h("section", { class: "group", "aria-labelledby": id }, h("h2", { id }, title), body);

/** The steps, one under the other: what to do in large type, how under it. */
const stepList = (id, title, prefix, steps) => group(id, title,
  h("ol", { class: "ir-steps" }, steps.map((s) => h("li", {}, h("b", {}, t(`${prefix}.${s}`)), h("p", {}, t(`${prefix}.${s}.how`))))));

const limits = (key) => group("ir-limits", t("ir.limits_title"), h("p", {}, t(key)));

export function triage(ctx) {
  if (ctx.route.key === "agent") return agentTriage(ctx);
  const tri = ctx.insights?.triage;
  const scan = h("button", { class: "rs-btn rs-btn-primary", type: "button", disabled: !ctx.m.online, title: ctx.m.online ? null : t("scan.disabled_offline") }, icon("scan"), t("ir.scan"));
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

  const seen = tri ? tri.sections.map((s) => {
    const problems = s.findings.filter(problem);
    // Errors are said out loud: an unchecked section is not a clean one.
    const unknown = s.findings.filter((f) => f.status === "error").length;
    const others = s.findings.length - problems.length - unknown;
    const [state, word] = !s.checks ? ["unknown", t("ir.not_checked")]
      : problems.length ? ["warn", t("ir.look", { n: problems.length })]
        : unknown ? ["unknown", t("ir.partly", { n: unknown })] : ["ok", t("ir.nothing")];
    return h("section", { class: "ir-part", "aria-labelledby": `ir-${s.id}` },
      h("div", { class: "row" }, line(state), h("div", { class: "grow" }, h("h3", { id: `ir-${s.id}` }, t(`ir.section.${s.id}`)), h("small", {}, t(`ir.section.${s.id}.what`))), h("b", {}, word)),
      problems.length ? h("ul", { class: "plain" }, problems.map((f) => {
        const lvl = level(f);
        const row = ctx.m.findings.find((x) => x.check_id === f.check_id && x.english === f.summary);
        return h("li", {}, sev(lvl, levelWord(lvl)), h("span", { class: "grow" }, said(f)),
          row ? h("button", { class: "link", type: "button", onclick: () => ctx.nav("findings", row.key) }, t("action.see_details")) : null);
      })) : null,
      problems.length && unknown ? h("p", { class: "rs-muted" }, t("ir.partly", { n: unknown })) : null,
      others ? h("p", { class: "rs-muted" }, t("ir.others", { n: others })) : null);
  }) : h("div", { class: "rs-state", role: "note" }, h("span", { class: "line gap-3" }, line("unknown"), h("span", {}, t("expert.unavailable.body"))));

  return h("div", { class: "page flat ir" },
    h("header", {}, h("h1", { class: "display", id: "ir-title", tabindex: "-1" }, t("ir.title")), h("p", { class: "ir-lede" }, t("ir.lede"))),
    stepList("ir-steps", t("ir.steps"), "ir.step", STEPS),
    h("div", { class: "line wrap gap-3 ir-act" }, scan,
      h("button", { class: "rs-btn", type: "button", onclick: () => ctx.nav("triage", "agent") }, t("ir.agent.button"))),
    h("div", { class: "group" }, seen),
    tri ? group("ir-events", t("ir.events"), tri.events.length ? h("ol", { class: "rows" }, tri.events.map((e) => {
      const lvl = level(e);
      return logRow(e.observed_at, sev(lvl, levelWord(lvl)), said(e));
    })) : h("p", { class: "rs-muted" }, t("ir.events_none"))) : null,
    limits("ir.limits"));
}

/** One timeline line: an event in its own words, or a changed folder or file by name and time. */
function agentLine(ctx, e) {
  const kind = h("span", { class: "rs-muted" }, t(`ir.agent.kind.${e.kind}`));
  if (e.file) {
    const f = e.file;
    const text = f.kind === "transcripts"
      ? t("ir.agent.file.transcripts", { tool: f.tool || "", user: f.user, n: f.files, first: when(f.first), last: when(f.last) })
      : t("ir.agent.file.credentials", { path: f.path, user: f.user });
    return logRow(e.at, kind, [text, f.kind === "transcripts" ? h("small", {}, mono(f.path)) : null]);
  }
  const lvl = level(e.event);
  return logRow(e.at, kind, [sev(lvl, levelWord(lvl)), " ", said(e.event), e.agent ? h("small", {}, t("ir.agent.by", { agent: e.agent })) : null],
    e.event.fix ? fixButton(ctx, e.event) : null);
}

/** "My AI agent did something": what agents were seen doing this week, what is risky now, and what to do next. */
function agentTriage(ctx) {
  const ag = ctx.insights?.triage?.agent || { timeline: [], agents: [] };
  const risky = ctx.m.findings.filter((f) => AGENT_CHECKS.some((p) => f.check_id.startsWith(p)) && problem(f));
  return h("div", { class: "page flat ir" },
    h("button", { class: "link ir-back", type: "button", onclick: () => ctx.nav("triage") }, icon("back", true), t("ir.agent.back")),
    h("header", {}, h("h1", { class: "display", id: "ir-agent-title", tabindex: "-1" }, t("ir.agent.title")), h("p", { class: "ir-lede" }, t("ir.agent.lede"))),
    stepList("ir-agent-steps", t("ir.agent.steps"), "ir.agent.step", AGENT_STEPS),
    group("ir-agent-timeline", t("ir.agent.timeline"),
      ag.agents.length ? h("p", { class: "rs-muted" }, t("ir.agent.agents", { list: ag.agents.join(", ") })) : null,
      ag.timeline.length ? h("ol", { class: "rows" }, ag.timeline.map((e) => agentLine(ctx, e)))
        : h("p", { class: "rs-muted" }, ctx.insights ? t("ir.agent.none") : t("expert.unavailable.body")),
      h("p", { class: "rs-muted" }, t("ir.agent.files_note"))),
    group("ir-agent-now", t("ir.agent.now"),
      h("p", { class: "rs-muted" }, t("ir.agent.now.what")),
      risky.length ? h("ul", { class: "rows" }, risky.map((f) => h("li", { class: "row" }, line(f.level),
        h("div", { class: "grow" }, f.summary, h("small", {}, levelWord(f.level))), fixButton(ctx, f))))
        : h("p", { class: "rs-muted" }, t("ir.nothing"))),
    limits("ir.agent.limits"));
}
