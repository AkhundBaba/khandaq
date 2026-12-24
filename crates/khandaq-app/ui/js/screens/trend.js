// History's line: the score over the last 90 days, or one layer's, read by
// pointer or keyboard; "what changed between two scans", and the compliance
// evidence export.
//
// Data comes from the agent (`score_history`, `scan_diff`,
// `compliance_report`). The chart is one SVG stretched to the page's width with
// its words as HTML over it, so it needs no measuring and mirrors right to left.
// Screen readers get a sentence, the slider's values and the table.
import { call, exportReport, inTauri, pickPath } from "../api.js";
import { drawing, h, mono, sev } from "../dom.js";
import { errorText, toast } from "../flows.js";
import { clock, date } from "../format.js";
import { rtl, t } from "../i18n.js";
import { DOMAINS, level, said } from "../model.js";
import { choice, line } from "../parts.js";
import { hasOrgFeature } from "./licence.js";
import { verdictGlyph } from "./overview.js";

const DAYS = 90;
const SAFE = 80;

/** Fetches the history once per report; redraws when it arrives. */
function useHistory(ctx) {
  const key = ctx.m.report?.started_at || "none";
  const st = ctx.ui.trend || (ctx.ui.trend = { key: null, data: null, error: null, loading: false, what: "all", from: null, to: null, diff: null });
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

/** What the line shows: the score, or one layer's own (null where a scan has none). */
const valueOf = (what) => (what === "all" ? (p) => p.score : (p) => (p.domains || {})[what] ?? null);

/**
 * The points on a 1000 wide, `H` high picture: x by time, y between `lo` (a
 * round number under the lowest value) and 100.
 */
export function plot(points, value, H, floor = 100) {
  const known = points.map(value).filter((v) => v != null);
  const lo = Math.max(0, Math.floor((Math.min(floor, ...known) - 4) / 10) * 10);
  const t0 = new Date(points[0].at).getTime();
  const span = new Date(points.at(-1).at).getTime() - t0;
  const y = (v) => Math.round((8 + (1 - (Math.min(100, v) - lo) / (100 - lo)) * (H - 16)) * 10) / 10;
  return { lo, y, dots: points.map((p) => {
    const v = value(p);
    return { p, v, x: span > 0 ? Math.round(((new Date(p.at).getTime() - t0) / span) * 10000) / 10 : 1000, y: v == null ? null : y(v) };
  }) };
}

/** The line through the points; it breaks where a scan has no value. */
export const linePath = (dots) => dots.map((d, i) => (d.y == null ? "" : `${i && dots[i - 1].y != null ? "L" : "M"}${d.x} ${d.y}`)).join("");

function describe(points, value, what) {
  const vals = points.map((p) => ({ v: value(p), p })).filter((x) => x.v != null);
  if (!vals.length) return t("trend.no_data");
  const first = vals[0];
  const last = vals[vals.length - 1];
  const lo = vals.reduce((a, b) => (b.v < a.v ? b : a));
  const hi = vals.reduce((a, b) => (b.v > a.v ? b : a));
  return t("trend.describe", { what, from: first.v, from_date: date(first.p.at), to: last.v, to_date: date(last.p.at), low: lo.v, low_date: date(lo.p.at), high: hi.v, n: vals.length });
}

const H = 240;

/** The line itself, its end marks, and a slider that reads any scan on it. */
function chart(points, what) {
  const value = valueOf(what);
  const { lo, y, dots } = plot(points, value, H, what === "all" ? SAFE : 100);
  const known = dots.filter((d) => d.y != null);
  const last = known.at(-1);
  const svg = drawing(`0 0 1000 ${H}`, "", `${what === "all" ? `<path class="safe" d="M0 ${y(SAFE)}H1000"/>` : ""}<path class="run" d="${linePath(dots)}"/>`);
  svg.setAttribute("preserveAspectRatio", "none");
  const at = (el, d) => {
    el.style.setProperty("--x", `${d.x / 10}%`);
    el.style.setProperty("--y", `${d.y}px`);
    return el;
  };
  const cursor = h("div", { class: "trend-cursor", hidden: true, "aria-hidden": "true" }, h("i"), h("b", { dir: "ltr" }), h("span"));
  const words = (d) => [what === "all" ? t(`verdict.${d.p.verdict}`) : null, fmt(d.p)].filter(Boolean).join(" · ");
  const slider = h("input", { type: "range", class: "trend-scrub", id: "trend-scrub", min: "0", max: String(known.length - 1), step: "1", value: String(known.length - 1), "aria-label": t("trend.scrub"),
    "aria-valuetext": `${last.v}, ${words(last)}` });
  const show = (i) => {
    const d = known[i];
    at(cursor, d).hidden = false;
    cursor.classList.toggle("late", d.x > 760);
    cursor.children[1].textContent = String(d.v);
    cursor.children[2].textContent = words(d);
    slider.value = String(i);
    slider.setAttribute("aria-valuetext", `${d.v}, ${words(d)}`);
  };
  const hide = () => { cursor.hidden = true; };
  slider.addEventListener("input", () => show(Number(slider.value)));
  slider.addEventListener("focus", () => show(Number(slider.value)));
  slider.addEventListener("blur", hide);
  const box = h("div", { class: "trend-line", dir: rtl() ? "rtl" : "ltr" }, svg,
    what === "all" ? at(h("span", { class: "trend-safe" }, t("trend.safe_line")), { x: 0, y: y(SAFE) }) : null,
    at(h("span", { class: "trend-bead" }), last), cursor, slider);
  box.addEventListener("pointermove", (e) => {
    const r = box.getBoundingClientRect();
    const x = ((rtl() ? r.right - e.clientX : e.clientX - r.left) / r.width) * 1000;
    show(known.reduce((best, d, i) => (Math.abs(d.x - x) < Math.abs(known[best].x - x) ? i : best), 0));
  });
  box.addEventListener("pointerleave", () => { if (document.activeElement !== slider) hide(); });
  // Within one calendar day the dates would all read the same: label the times.
  const [a, b] = [points[0], points.at(-1)];
  const day = new Date(a.at).toDateString() === new Date(b.at).toDateString() ? clock : (v) => date(v, false);
  return h("figure", { class: "trend" }, box,
    h("div", { class: "trend-ends rs-muted", "aria-hidden": "true" }, h("span", {}, day(a.at)), h("span", { dir: "ltr" }, `${lo}–100`), h("span", {}, points.length > 1 ? day(b.at) : null)),
    h("figcaption", { class: "sr-only" }, describe(points, value, what === "all" ? t("trend.score") : t(`domain.${what}`))));
}

/**
 * "Show the numbers": the trend as a table, built only when it is opened (it
 * holds a row per scan, ~180 of them, which History need not draw unasked).
 */
function numbersTable(points) {
  const d = h("details", { class: "fold" }, h("summary", {}, t("trend.show_numbers")));
  d.addEventListener("toggle", () => {
    if (d.open && d.childElementCount === 1) d.append(numbersBody(points));
  });
  return d;
}

function numbersBody(points) {
  const doms = DOMAINS.filter((d) => points.some((p) => (p.domains || {})[d] != null));
  return h("div", { class: "trend-table", tabindex: "0", role: "group", "aria-label": t("trend.show_numbers") },
    h("table", {},
      h("caption", { class: "sr-only" }, t("trend.chart_title", { n: DAYS })),
      h("thead", {}, h("tr", {}, h("th", { scope: "col" }, t("trend.col_when")), h("th", { scope: "col" }, t("trend.score")),
        h("th", { scope: "col" }, t("trend.col_verdict")), doms.map((d) => h("th", { scope: "col" }, t(`domain.${d}`))))),
      h("tbody", {}, [...points].reverse().map((p) => h("tr", {},
        h("th", { scope: "row" }, mono(fmt(p))), h("td", {}, String(p.score)), h("td", {}, t(`verdict.${p.verdict}`)),
        doms.map((d) => h("td", {}, (p.domains || {})[d] ?? "—")))))));
}

function diffList(title, items, kind) {
  return h("div", {},
    h("h4", {}, title, " ", mono(`(${items.length})`, "rs-muted")),
    items.length
      ? h("ul", { class: "rows" }, items.map((i) => h("li", { class: "row" },
          line(kind === "resolved" ? "ok" : level({ status: i.after, severity: i.severity })),
          h("div", { class: "grow" }, said(i), h("small", {}, mono(i.check_id, "mono-ltr"),
            kind === "changed" ? [" · ", t("trend.changed_from", { from: t(`trend.status_${i.before}`), to: t(`trend.status_${i.after}`) })] : null)))))
      : h("p", { class: "rs-muted" }, t("trend.none")));
}

function drift(ctx, st, points) {
  if (points.length < 2) return h("p", { class: "rs-muted" }, t("trend.drift_need_two"));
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
  return [
    h("div", { class: "line wrap gap-4 hist-form" },
      pick("tr-from", st.from, t("trend.from"), (v) => { st.from = v; st.diff = null; }),
      pick("tr-to", st.to, t("trend.to"), (v) => { st.to = v; st.diff = null; }),
      compare),
    d ? h("div", { class: "hist-diff", role: "region", "aria-labelledby": "tr-diff-h" },
      h("h3", { id: "tr-diff-h", tabindex: "-1" },
        t("trend.diff_title", { from: fmt(d.from), to: fmt(d.to), a: d.from.score, b: d.to.score })),
      diffList(t("trend.appeared"), d.appeared, "appeared"),
      diffList(t("trend.resolved"), d.resolved, "resolved"),
      diffList(t("trend.changed"), d.changed, "changed")) : null];
}

/**
 * The compliance evidence export (PDF, HTML or CSV). The report is free; the
 * agent signs it only with an organisation key that carries `org.reports`.
 */
function exportSection(ctx) {
  const ui = ctx.ui.exportReport || (ctx.ui.exportReport = { format: "pdf", sign: true });
  const maySign = hasOrgFeature(ctx, "org.reports");
  const signing = ui.sign && maySign;
  const format = h("select", { id: "ex-format", onchange: (e) => { ui.format = e.target.value; } },
    ["pdf", "html", "csv"].map((f) => h("option", { value: f, selected: ui.format === f }, t(`export.format_${f}`))));
  const sign = h("input", { type: "checkbox", id: "ex-sign", checked: signing, disabled: !maySign,
    "aria-describedby": maySign ? null : "ex-sign-org", onchange: (e) => { ui.sign = e.target.checked; } });
  const go = h("button", { class: "rs-btn", type: "button", disabled: !ctx.m.online || !inTauri,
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
  return h("section", { class: "group", "aria-labelledby": "ex-h" },
    h("h2", { id: "ex-h" }, t("export.title")),
    h("p", { class: "rs-muted" }, t("export.lede")),
    h("div", { class: "line wrap gap-4 hist-form" },
      h("label", { class: "field" }, h("span", {}, t("export.format")), format),
      h("label", { class: "line" }, sign, h("span", {}, t("export.sign"))), go),
    maySign ? null : h("p", { class: "rs-muted", id: "ex-sign-org" }, t("export.sign_org")),
    key && maySign ? h("p", { class: "rs-muted" }, t("export.key", { key })) : null);
}

/** The line of the score and of each layer, with its numbers. */
export function trendSection(ctx) {
  const st = useHistory(ctx);
  const points = st.data?.points || [];
  const title = h("h2", { class: "sr-only", id: "tr-h" }, t("trend.title", { n: DAYS }));
  if (!points.length) {
    const say = st.data ? t("trend.empty") : st.error || t(ctx.m.online ? "trend.loading" : "state.offline");
    return h("section", { class: "group", "aria-labelledby": "tr-h" }, title, h("p", { class: "rs-muted", role: "status" }, say));
  }
  const has = (d) => points.some((p) => valueOf(d)(p) != null);
  const what = st.what !== "all" && has(st.what) ? st.what : "all";
  const now = (d) => points.map(valueOf(d)).filter((v) => v != null).at(-1);
  const vals = points.map(valueOf(what)).filter((v) => v != null);
  const delta = vals.at(-1) - vals[0];
  const last = points.at(-1);
  return h("section", { class: "group", "aria-labelledby": "tr-h" }, title,
    choice("tr-h", [["all", t("trend.score")], ...DOMAINS.filter(has).map((d) => [d, [t(`domain.${d}`), " ", mono(String(now(d)))]])], what,
      (v) => { st.what = v; ctx.rerender(); }),
    h("div", { class: "trend-now" },
      h("b", { dir: "ltr" }, String(vals.at(-1))),
      h("div", {}, what === "all" ? sev(verdictGlyph(last.verdict), t(`verdict.${last.verdict}`)) : t(`domain.${what}`),
        h("p", { class: "rs-muted" }, t("trend.title", { n: DAYS }), " · ", delta ? t(delta > 0 ? "trend.up" : "trend.down", { n: Math.abs(delta) }) : t("trend.flat"), " · ", t("trend.scans", { n: points.length })))),
    chart(points, what),
    numbersTable(points));
}

/** What changed between two scans, and the evidence export: History's last two sections. */
export function compareAndExport(ctx) {
  const st = useHistory(ctx);
  return [
    h("section", { class: "group", "aria-labelledby": "tr-drift-h" },
      h("h2", { id: "tr-drift-h" }, t("trend.drift")),
      h("p", { class: "rs-muted" }, t("trend.drift_lede")),
      st.data ? drift(ctx, st, st.data.points || []) : null),
    exportSection(ctx),
  ];
}
