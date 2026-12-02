// History's top half: the score over the last 90 days, each domain's trend,
// "what changed between two scans", and the compliance evidence export.
//
// Data comes from the agent (`score_history`, `scan_diff`,
// `compliance_report`). Charts are inline SVG built with DOM calls: no chart
// library, no inline styles (the CSP allows only the app's own stylesheets),
// colours from CSS classes. Each chart is an image with a title and a
// description, and the numbers are also in a table for screen readers and
// keyboard users ("Show the numbers").
import { call, exportReport, inTauri, pickPath } from "../api.js";
import { glyph, h, mono, sev } from "../dom.js";
import { errorText, toast } from "../flows.js";
import { clock, date } from "../format.js";
import { t } from "../i18n.js";
import { DOMAINS, said } from "../model.js";
import { hasOrgFeature } from "./licence.js";

const NS = "http://www.w3.org/2000/svg";
const DAYS = 90;

function s(tag, attrs, ...children) {
  const el = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs || {})) if (v !== undefined && v !== null) el.setAttribute(k, String(v));
  for (const c of children.flat(Infinity)) if (c) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}

const VERDICT_LEVEL = { safe: "ok", incomplete: "unknown", at_risk: "warn", critical: "crit" };

/** Fetches the history once per report; redraws when it arrives. */
function useHistory(ctx) {
  const key = ctx.m.report?.started_at || "none";
  const st = ctx.ui.trend || (ctx.ui.trend = { key: null, data: null, error: null, loading: false, from: null, to: null, diff: null });
  if (st.key !== key && !st.loading && ctx.m.online) {
    st.loading = true;
    call({ cmd: "score_history", days: DAYS })
      .then((d) => { st.data = d; st.error = null; })
      .catch((e) => { st.error = errorText(e); })
      .finally(() => { st.loading = false; st.key = key; ctx.rerender(); });
  }
  return st;
}

const fmt = (p) => `${date(p.at, false)} ${clock(p.at)}`;

/** Polyline points for values over time, in a w × hgt box with padding. */
function scale(points, value, box) {
  const t0 = new Date(points[0].at).getTime();
  const t1 = new Date(points[points.length - 1].at).getTime();
  const span = Math.max(t1 - t0, 1);
  return points.map((p) => {
    const v = value(p);
    const x = box.x + (points.length === 1 ? box.w / 2 : ((new Date(p.at).getTime() - t0) / span) * box.w);
    const y = v == null ? null : box.y + box.h - (Math.max(0, Math.min(100, v)) / 100) * box.h;
    return { x, y, v, p };
  });
}

function path(coords) {
  let d = "";
  let pen = false;
  for (const c of coords) {
    if (c.y == null) { pen = false; continue; }
    d += `${pen ? "L" : "M"}${c.x.toFixed(1)},${c.y.toFixed(1)} `;
    pen = true;
  }
  return d.trim();
}

function describe(points, value, what) {
  const vals = points.map((p) => ({ v: value(p), p })).filter((x) => x.v != null);
  if (!vals.length) return t("trend.no_data");
  const first = vals[0];
  const last = vals[vals.length - 1];
  const lo = vals.reduce((a, b) => (b.v < a.v ? b : a));
  const hi = vals.reduce((a, b) => (b.v > a.v ? b : a));
  return t("trend.describe", { what, from: first.v, from_date: date(first.p.at), to: last.v, to_date: date(last.p.at), low: lo.v, low_date: date(lo.p.at), high: hi.v, n: vals.length });
}

/** The main chart: score 0–100 over time, with the Safe line at 80. */
function scoreChart(points) {
  const W = 720, H = 220;
  const box = { x: 40, y: 12, w: W - 56, h: H - 44 };
  const coords = scale(points, (p) => p.score, box);
  const yAt = (v) => box.y + box.h - (v / 100) * box.h;
  const grid = [0, 50, 80, 100].map((v) => [
    s("line", { x1: box.x, x2: box.x + box.w, y1: yAt(v), y2: yAt(v), class: v === 80 ? "tr-safe" : "tr-grid" }),
    s("text", { x: box.x - 8, y: yAt(v) + 4, class: "tr-axis", "text-anchor": "end" }, String(v)),
  ]);
  // Within one calendar day the dates would all read the same: label the times.
  const tickPoints = [points[0], points[Math.floor((points.length - 1) / 2)], points[points.length - 1]].filter((p, i, a) => a.indexOf(p) === i);
  const oneDay = new Set(tickPoints.map((p) => new Date(p.at).toDateString())).size === 1;
  const ticks = tickPoints
    .map((p) => {
      const c = coords[points.indexOf(p)];
      return s("text", { x: c.x, y: H - 8, class: "tr-axis", "text-anchor": c.x < box.x + 30 ? "start" : c.x > box.x + box.w - 30 ? "end" : "middle" }, oneDay ? clock(p.at) : date(p.at, false));
    });
  const area = coords.length > 1
    ? s("path", { d: `${path(coords)} L${coords[coords.length - 1].x.toFixed(1)},${(box.y + box.h).toFixed(1)} L${coords[0].x.toFixed(1)},${(box.y + box.h).toFixed(1)} Z`, class: "tr-area" })
    : null;
  const dots = coords.length <= 120 ? coords.map((c) => s("circle", { cx: c.x, cy: c.y, r: 3, class: `tr-dot v-${c.p.verdict}` })) : null;
  const last = coords[coords.length - 1];
  const title = t("trend.chart_title", { n: DAYS });
  const desc = describe(points, (p) => p.score, t("trend.score"));
  return s("svg", { viewBox: `0 0 ${W} ${H}`, class: "tr-chart", role: "img", "aria-labelledby": "tr-t tr-d", focusable: "false" },
    s("title", { id: "tr-t" }, title), s("desc", { id: "tr-d" }, desc),
    s("text", { x: box.x + box.w, y: yAt(80) - 4, class: "tr-axis", "text-anchor": "end" }, t("trend.safe_line")),
    grid, area, s("path", { d: path(coords), class: "tr-line" }), dots,
    s("circle", { cx: last.x, cy: last.y, r: 5, class: `tr-now v-${last.p.verdict}` }),
    ticks);
}

/** A small line for one domain. */
function spark(points, domain) {
  const W = 200, H = 48;
  const box = { x: 2, y: 4, w: W - 4, h: H - 8 };
  const value = (p) => (p.domains || {})[domain];
  const coords = scale(points, value, box);
  const name = t(`domain.${domain}`);
  return s("svg", { viewBox: `0 0 ${W} ${H}`, class: "tr-spark", role: "img", "aria-label": describe(points, value, name), preserveAspectRatio: "none", focusable: "false" },
    s("line", { x1: box.x, x2: box.x + box.w, y1: box.y + box.h * 0.2, y2: box.y + box.h * 0.2, class: "tr-safe" }),
    s("path", { d: path(coords), class: `tr-line d-${domain}` }));
}

function domainTrends(points) {
  return h("div", { class: "tr-domains" }, DOMAINS.map((d) => {
    const vals = points.map((p) => (p.domains || {})[d]).filter((v) => v != null);
    if (!vals.length) return null;
    const now = vals[vals.length - 1];
    const delta = now - vals[0];
    return h("div", { class: "tr-domain" },
      h("div", { class: "line" }, h("span", { class: "small" }, t(`domain.${d}`)), h("span", { class: "rs-spacer" }),
        mono(String(now), "tr-val"),
        h("span", { class: `tiny ${delta > 0 ? "tr-up" : delta < 0 ? "tr-down" : "muted"}` },
          delta === 0 ? t("trend.flat") : t(delta > 0 ? "trend.up" : "trend.down", { n: Math.abs(delta) }))),
      spark(points, d));
  }));
}

/**
 * "Show the numbers": the trend as a table, built only when it is opened (it
 * holds a row per scan, ~180 of them, which History need not draw unasked).
 */
function numbersTable(points) {
  const d = h("details", { class: "tr-table" }, h("summary", { class: "small" }, t("trend.show_numbers")));
  d.addEventListener("toggle", () => {
    if (d.open && d.childElementCount === 1) d.append(numbersBody(points));
  });
  return d;
}

function numbersBody(points) {
  const doms = DOMAINS.filter((d) => points.some((p) => (p.domains || {})[d] != null));
  return h("div", { class: "tr-scroll" },
      h("table", { class: "tr-numbers small" },
        h("caption", { class: "sr-only" }, t("trend.chart_title", { n: DAYS })),
        h("thead", {}, h("tr", {}, h("th", { scope: "col" }, t("trend.col_when")), h("th", { scope: "col" }, t("trend.score")),
          h("th", { scope: "col" }, t("trend.col_verdict")), doms.map((d) => h("th", { scope: "col" }, t(`domain.${d}`))))),
        h("tbody", {}, [...points].reverse().map((p) => h("tr", {},
          h("th", { scope: "row" }, mono(fmt(p))), h("td", {}, String(p.score)), h("td", {}, t(`verdict.${p.verdict}`)),
          doms.map((d) => h("td", {}, (p.domains || {})[d] ?? "—")))))));
}

function diffList(title, items, kind) {
  return h("div", { class: "stack gap-1" },
    h("h3", { class: "small" }, title, " ", mono(`(${items.length})`, "muted")),
    items.length
      ? h("ul", { class: "plain stack gap-1" }, items.map((i) => h("li", { class: "line wrap" },
          kind === "resolved" ? glyph("ok") : glyph(i.after === "fail" ? (i.severity === "critical" ? "crit" : "bad") : "warn"),
          h("span", {}, said(i)), mono(i.check_id, "tiny muted"),
          kind === "changed" ? h("span", { class: "tiny muted" }, t("trend.changed_from", { from: t(`trend.status_${i.before}`), to: t(`trend.status_${i.after}`) })) : null)))
      : h("p", { class: "tiny muted" }, t("trend.none")));
}

function driftCard(ctx, st, points) {
  if (points.length < 2) return h("p", { class: "small muted" }, t("trend.drift_need_two"));
  const newest = [...points].reverse();
  st.to ??= newest[0].run_id;
  st.from ??= newest[1].run_id;
  const pick = (id, value, label, onPick) => h("label", { class: "field" }, h("span", {}, label),
    h("select", { id, onchange: (e) => onPick(Number(e.target.value)) },
      newest.map((p) => h("option", { value: String(p.run_id), selected: p.run_id === value }, `${fmt(p)} · ${p.score}`))));
  const compare = h("button", { class: "rs-btn", type: "button" }, t("trend.compare"));
  compare.addEventListener("click", async () => {
    compare.disabled = true;
    try {
      st.diff = await call({ cmd: "scan_diff", from: st.from, to: st.to });
    } catch (e) {
      toast(errorText(e), "bad");
    }
    compare.disabled = false;
    ctx.rerender({ focusId: "tr-diff-h" });
  });
  const d = st.diff;
  return h("div", { class: "stack gap-3" },
    h("div", { class: "line wrap gap-3 tr-pick" },
      pick("tr-from", st.from, t("trend.from"), (v) => { st.from = v; st.diff = null; }),
      pick("tr-to", st.to, t("trend.to"), (v) => { st.to = v; st.diff = null; }),
      compare),
    d ? h("div", { class: "stack gap-3", role: "region", "aria-labelledby": "tr-diff-h" },
      h("h3", { class: "title", id: "tr-diff-h", tabindex: "-1" },
        t("trend.diff_title", { from: fmt(d.from), to: fmt(d.to), a: d.from.score, b: d.to.score })),
      diffList(t("trend.appeared"), d.appeared, "appeared"),
      diffList(t("trend.resolved"), d.resolved, "resolved"),
      diffList(t("trend.changed"), d.changed, "changed")) : null);
}

/**
 * The compliance evidence export (PDF, HTML or CSV). The report is free; the
 * agent signs it only with an organisation key that carries `org.reports`.
 */
function exportCard(ctx) {
  const ui = ctx.ui.exportReport || (ctx.ui.exportReport = { format: "pdf", sign: true });
  const maySign = hasOrgFeature(ctx, "org.reports");
  const signing = ui.sign && maySign;
  const format = h("select", { id: "ex-format", onchange: (e) => { ui.format = e.target.value; } },
    ["pdf", "html", "csv"].map((f) => h("option", { value: f, selected: ui.format === f }, t(`export.format_${f}`))));
  const sign = h("input", { type: "checkbox", id: "ex-sign", checked: signing, disabled: !maySign,
    "aria-describedby": maySign ? null : "ex-sign-org", onchange: (e) => { ui.sign = e.target.checked; } });
  const go = h("button", { class: "rs-btn rs-btn-primary self-start", type: "button", disabled: !ctx.m.online || !inTauri,
    title: inTauri ? null : t("export.preview_only") }, t("export.button"));
  go.addEventListener("click", async () => {
    go.disabled = true;
    try {
      const folder = await pickPath(true);
      if (folder) {
        const saved = await exportReport(ui.format, signing, folder);
        toast(t(signing ? "export.saved_signed" : "export.saved", { path: saved }), "info");
      }
    } catch (e) {
      toast(errorText(e), "bad");
    }
    go.disabled = false;
  });
  const key = ctx.m.status?.evidence_key_id;
  return h("section", { class: "kq-card card-pad stack gap-2", "aria-labelledby": "ex-h" },
    h("h2", { class: "title", id: "ex-h" }, t("export.title")),
    h("p", { class: "small muted" }, t("export.lede")),
    h("div", { class: "line wrap gap-3" },
      h("label", { class: "field" }, h("span", {}, t("export.format")), format),
      h("label", { class: "line small" }, sign, h("span", {}, t("export.sign")))),
    maySign ? null : h("p", { class: "tiny muted", id: "ex-sign-org" }, t("export.sign_org")),
    key && maySign ? h("p", { class: "tiny muted" }, t("export.key", { key })) : null,
    go);
}

/** Score trend, per-domain trend and drift, for the History screen. */
export function trendSection(ctx) {
  const st = useHistory(ctx);
  const points = st.data?.points || [];
  let body;
  if (!st.data && st.error) body = h("p", { class: "small muted" }, st.error);
  else if (!st.data) body = h("p", { class: "small muted" }, t("trend.loading"));
  else if (!points.length) body = h("p", { class: "small muted" }, t("trend.empty"));
  else {
    const last = points[points.length - 1];
    body = h("div", { class: "stack gap-3" },
      h("div", { class: "line wrap" },
        sev(VERDICT_LEVEL[last.verdict] || "unknown", t(`verdict.${last.verdict}`)),
        mono(t("trend.now", { score: last.score }), "tr-val"),
        h("span", { class: "rs-spacer" }),
        mono(t("trend.scans", { n: points.length }), "tiny muted")),
      h("div", { class: "tr-wrap", dir: "ltr" }, scoreChart(points)),
      numbersTable(points),
      h("h3", { class: "small" }, t("trend.domains")),
      domainTrends(points));
  }
  return [
    h("section", { class: "kq-card card-pad stack gap-3", "aria-labelledby": "tr-h" },
      h("h2", { class: "title", id: "tr-h" }, t("trend.title", { n: DAYS })), body),
    h("section", { class: "kq-card card-pad stack gap-3", "aria-labelledby": "tr-drift-h" },
      h("h2", { class: "title", id: "tr-drift-h" }, t("trend.drift")),
      h("p", { class: "small muted" }, t("trend.drift_lede")),
      st.data ? driftCard(ctx, st, points) : null),
    exportCard(ctx),
  ];
}
