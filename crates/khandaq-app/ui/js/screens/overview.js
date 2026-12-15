// Overview: verdict + score, the strata, what needs you, and the honest side
// cards (what we couldn't check, since the last scan, this computer).
import { diamond, glyph, h, icon, mono, sev } from "../dom.js";
import { ago, clock, duration, isStale } from "../format.js";
import { t } from "../i18n.js";
import { prioritySummary, said } from "../model.js";
import { band, gainIfFixed, isExpert } from "../mode.js";
import { glossed } from "../glossary.js";
import { fixButton, levelWord, offlineState, unknownCard } from "./common.js";
import { priorityRow } from "./expert.js";
import { fixAllButton } from "../remedy.js";
import { homeUpdateLine } from "./selfupdate.js";

export function overview(ctx) {
  const m = ctx.m;
  if (!m.report) return offlineState(ctx);
  const s = m.score;
  const top = m.problems[0];
  const headKey = { safe: "overview.head_safe", incomplete: "overview.head_incomplete", at_risk: "overview.head_at_risk", critical: "overview.head_critical" }[s.verdict];
  const headN = s.verdict === "critical" ? m.counts.crit : m.problems.length;

  // The next best step names the problem to start with, so it replaces "Most important: …".
  const next = nextBest(ctx);
  const old = !m.online || isStale(m);
  // The verdict and the score side by side; under them, the one thing to do next.
  const hero = h("section", { class: "hero hero-stack", "aria-labelledby": "verdict" },
    h("div", { class: "hero-top" },
      h("div", { class: "text" },
        verdictLine(s),
        h("h1", { class: "display", id: "verdict" }, t(headKey, { n: headN })),
        top && next ? null : h("p", { class: "lede" }, top ? t("overview.lede_top", { summary: top.summary }) : t("overview.lede_clear", { n: s.passed }))),
      h("div", { class: `score-box${old ? " is-stale" : ""}` },
        h("div", { class: "kq-score", dir: "ltr" }, String(s.value), h("small", {}, "/ 100")),
        // An old score says so: it is the last scan's, not this computer's now.
        old ? h("div", { class: "rs-mono stale-note" }, glyph("warn"), " ", t("overview.score_stale", { ago: ago(m.report.started_at) })) : null,
        // Results, not checks: one check can pass or fail several things.
        h("div", { class: "rs-mono rs-muted" }, t("overview.counts", { failed: s.failed, warnings: s.warnings, passed: s.passed })),
        h("div", { class: "rs-mono rs-muted" }, t("overview.counts_from", { n: m.runs.length }),
          m.unknownChecks ? [" · ", t("overview.couldnt_run", { n: m.unknownChecks })] : null))),
    next,
    scoreWhy(ctx));

  const strata = h("section", { class: "kq-strata", "aria-label": t("overview.layers") },
    m.domains.map((d) => {
      // What is wrong, in the finding's own words: a check's title ("Application control enforced") reads as good news.
      const lead = d.problems.slice(0, 2).map((f) => f.summary).filter((v, i, a) => a.indexOf(v) === i);
      // Checks that couldn't run are counted on their own layer, problems or not.
      const cant = d.unknownChecks ? t("overview.layer_unknown", { n: d.unknownChecks }) : null;
      const text = d.problems.length
        ? t("overview.layer_problems", { summary: domainCounts(d), items: lead.join("; ") })
        : cant
          ? cant
          : t("overview.layer_clear", { items: d.passed.slice(0, 4).map((f) => f.title).join(", ") });
      return h("button", {
        type: "button",
        class: `kq-layer${d.level === "crit" ? " is-crit" : d.level === "bad" ? " is-bad" : ""}`,
        onclick: () => ctx.nav("findings", null, d.domain),
        "aria-label": `${t(`domain.${d.domain}`)}: ${levelWord(d.level)}. ${text}${d.problems.length && cant ? `. ${cant}` : ""}`,
      },
      h("span", { class: "name" }, t(`domain.${d.domain}`)),
      h("span", { class: "state" }, h("span", { class: `kq-g ${d.level}`, "aria-hidden": "true" }), h("span", { title: text }, text)),
      h("span", { class: "count" }, t("overview.checks", { n: d.checks }),
        // Next to problems, the row's text has no room left: the count says it under the total.
        d.problems.length && cant ? h("span", { class: "cant" }, glyph("unknown"), " ", t("overview.layer_cant", { n: d.unknownChecks })) : null));
    }));

  // Fix first, when the agent ranks; otherwise worst first.
  const ranked = ctx.insights?.priorities?.slice(0, 3);
  const needs = m.problems.slice(0, 3);
  const needsCard = ranked ? h("section", { class: "kq-card stack", "aria-labelledby": "needs" },
    h("div", { class: "card-head" },
      h("h2", { class: "title", id: "needs" }, t("overview.fix_first")),
      h("span", { class: "rs-spacer" }),
      fixAllButton(ctx, m.findings, "rs-btn rs-btn-primary small"),
        // Simple mode has no Expert page in its rail: the full list is Problems.
        isExpert(ctx)
          ? h("button", { class: "rs-btn rs-btn-ghost kq-link small", type: "button", onclick: () => ctx.nav("expert") }, t("overview.fix_first_all", { n: ctx.insights.priorities.length }))
          : m.problems.length ? h("button", { class: "rs-btn rs-btn-ghost kq-link small", type: "button", onclick: () => ctx.nav("findings", null, null) }, t("overview.all_problems", { n: m.problems.length })) : null),
    ranked.length ? h("ol", { class: "plain prio" }, ranked.map((p, i) => priorityRow(ctx, p, i + 1, true)))
      : h("p", { class: "card-foot" }, t("overview.needs_none"))) : h("section", { class: "kq-card stack", "aria-labelledby": "needs" },
    h("div", { class: "card-head" },
      h("h2", { class: "title", id: "needs" }, t("overview.needs")),
      h("span", { class: "rs-spacer" }),
      fixAllButton(ctx, m.findings, "rs-btn rs-btn-primary small"),
      m.problems.length ? h("button", { class: "rs-btn rs-btn-ghost kq-link small", type: "button", onclick: () => ctx.nav("findings", null, null) }, t("overview.all_problems", { n: m.problems.length })) : null),
    needs.length
      ? needs.map((f) => h("div", { class: "kq-fix" },
          sev(f.level, levelWord(f.level)),
          h("div", {}, h("div", { class: "t" }, f.summary), h("div", { class: "s" }, f.remediation || `${t(`domain.${f.domain}`)} · ${f.title}`)),
          h("div", { class: "actions" }, fixButton(ctx, f, true))))
      : h("p", { class: "card-foot" }, t("overview.needs_none")));

  const since = h("section", { class: "kq-card card-pad", "aria-labelledby": "since" },
    h("div", { class: "line base" }, h("h2", { class: "title", id: "since" }, t("overview.since")), h("span", { class: "rs-spacer" }), mono(ctx.checkedAt(), "rs-muted tiny")),
    m.newProblems.length
      ? m.newProblems.slice(0, 4).map((f) => h("div", { class: "line small" }, h("span", { class: "rs-mark" }, t("overview.new")), h("span", {}, said(f))))
      : h("div", { class: "small muted" }, t("overview.no_new")),
    h("div", { class: "line small muted" }, h("span", { class: "rs-mark mark-same" }, t("overview.same")),
      h("span", {}, t("overview.unchanged", { n: m.problems.filter((f) => !isNew(m, f)).length }))));

  const machine = h("section", { class: "kq-card card-pad", "aria-labelledby": "mach" },
    h("h2", { class: "title", id: "mach" }, t("overview.machine")),
    h("dl", { class: "kq-kv" },
      h("dt", {}, t("overview.system")), h("dd", {}, `${m.platform.name}${m.platform.version ? ` ${m.platform.version}` : ""}`),
      h("dt", {}, t("overview.role")), h("dd", {}, (ctx.insights ? t(`role.${ctx.insights.role.role}`) : t(`edition.${m.platform.edition}`)) + (m.platform.wsl ? " · WSL" : "")),
      h("dt", {}, t("overview.checks_label")), h("dd", {}, t("overview.checks_run", { total: m.runs.length, run: m.runs.length - m.unknownChecks, skipped: m.unknownChecks })),
      h("dt", {}, t("overview.scan_took")), h("dd", {}, scanLine(m.scan)),
      h("dt", {}, t("overview.rights")), h("dd", {}, m.elevated ? t("overview.elevated") : t("overview.not_elevated")),
      h("dt", {}, t("overview.service")), h("dd", {}, ctx.info.demo ? t("overview.service_demo") : t("overview.service_running", { version: m.status.agent_version }))));

  return h("div", { class: "page" },
    h("div", { class: "col" }, hero, homeUpdateLine(ctx), strata, needsCard),
    h("aside", { class: "col", "aria-label": t("overview.side") }, unknownCard(ctx, m.unknown), since, hacked(ctx), machine));
}

/**
 * The one thing to do next, in a line: the agent's first priority, else the
 * worst problem; when nothing is wrong but checks could not run, those.
 * Says how many points fixing it gives back when the score knows.
 */
function nextBest(ctx) {
  const m = ctx.m;
  const p = ctx.insights?.priorities?.[0];
  const f = p ? m.problems.find((x) => x.check_id === p.check_id) || null : m.problems[0];
  let text;
  let go;
  if (p || f) {
    text = p ? prioritySummary(m, p) : f.summary;
    go = f ? () => ctx.nav("findings", f.key) : () => ctx.nav("findings");
  } else if (m.unknown.length) {
    text = t("overview.next_best_unknown", { n: m.unknownChecks });
    go = () => { ctx.ui.findings = { filter: "unknown", domain: null, key: null }; ctx.nav("findings"); };
  } else {
    return null;
  }
  const checkId = p?.check_id || f?.check_id;
  const driver = checkId ? m.score.drivers?.find((d) => d.check_id === checkId) : null;
  const gain = driver ? gainIfFixed(m.score, driver.cost) : 0;
  return h("p", { class: "next-best line wrap gap-2" },
    h("b", {}, t("overview.next_best")),
    h("span", {}, glossed(text, "next")),
    gain ? h("span", { class: "rs-chip" }, t("score.gain", { n: gain })) : null,
    h("button", { class: "rs-btn small", type: "button", onclick: go }, t("overview.next_best_go")));
}

/**
 * "What does 71 mean?": a disclosure under the verdict. What the number is,
 * how problems take points off, and which problems cost the most now, each
 * with the points fixing it would give back.
 */
function scoreWhy(ctx) {
  const m = ctx.m;
  const s = m.score;
  const drivers = (s.drivers || []).slice(0, 3);
  const words = (d) => {
    const f = m.problems.find((x) => x.check_id === d.check_id && x.english === d.summary)
      || m.findings.find((x) => x.check_id === d.check_id);
    return f ? f.summary : d.summary;
  };
  return h("details", { class: "score-why small", dataset: { key: "score-why" } },
    h("summary", {}, t("score.what", { value: s.value })),
    h("div", { class: "stack gap-2" },
      h("p", {}, t(`score.band.${band(s.value)}`, { value: s.value })),
      h("p", {}, t("score.how")),
      drivers.length
        ? [h("p", {}, t("score.drivers")),
          h("ul", { class: "plain stack gap-1" }, drivers.map((d) => h("li", { class: "line wrap gap-2" },
            h("span", {}, glossed(words(d), `why:${d.check_id}`)),
            h("span", { class: "rs-chip" }, t("score.gain", { n: gainIfFixed(s, d.cost) })))))]
        : h("p", {}, t("score.full")),
      s.lost > 60 ? h("p", { class: "muted" }, t("score.soft")) : null,
      m.unknownChecks ? h("p", { class: "muted" }, t("score.unknown", { n: m.unknownChecks })) : null,
      s.accepted ? h("p", { class: "muted" }, t("score.accepted", { n: s.accepted })) : null));
}

/** Whether a counted problem is one of this scan's new ones. */
const isNew = (m, f) => m.newProblems.some((p) => p.check_id === f.check_id && p.summary === f.english);

/** "All 131 checks · 10:45 · 13.5 s": which scan, when, and how long. */
function scanLine(s) {
  const args = { run: s.run, total: s.total, time: clock(s.at), took: duration(s.ms) };
  return t(s.run === s.total ? "overview.scan_line_all" : "overview.scan_line", args);
}

/** The way into the incident triage page, always on the overview. */
function hacked(ctx) {
  return h("section", { class: "kq-card card-pad stack gap-2", "aria-labelledby": "ir-card" },
    h("h2", { class: "title line", id: "ir-card" }, glyph("warn"), t("ir.card_title")),
    h("p", { class: "small muted" }, t("ir.card_body")),
    h("div", { class: "line wrap" }, h("button", { class: "rs-btn", type: "button", onclick: () => ctx.nav("triage") }, icon("alert"), t("ir.card_button")),
      h("button", { class: "rs-btn rs-btn-ghost", type: "button", onclick: () => ctx.nav("triage", "agent") }, t("ir.card_agent"))));
}

export const verdictGlyph = (v) => ({ safe: "ok", incomplete: "unknown", at_risk: "warn", critical: "crit" })[v] || "unknown";

/** "● Safe · 2 accepted ◆": the verdict word, plus accepted risks when there are any. */
export const verdictLine = (s) =>
  h("span", { class: "line" }, sev(verdictGlyph(s.verdict), t(`verdict.${s.verdict}`)),
    s.accepted ? h("span", { class: "small muted" }, "· ", t("overview.accepted", { n: s.accepted }), " ", diamond()) : null);

function domainCounts(d) {
  const by = (lvl) => d.problems.filter((f) => f.level === lvl).length;
  const parts = [];
  if (by("crit")) parts.push(t("count.critical", { n: by("crit") }));
  if (by("bad")) parts.push(t("count.high", { n: by("bad") }));
  if (by("warn")) parts.push(t("count.warning", { n: by("warn") }));
  return parts.join(" · ");
}
