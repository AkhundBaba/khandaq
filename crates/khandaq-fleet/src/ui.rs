//! Server-rendered pages (maud escapes every interpolated value). Html
//! follows design/ux-canvas/FleetOverview.dc.html and FleetMachine.dc.html;
//! styling is classes only, because the CSP forbids inline styles and scripts.
//!
//! Every visible string comes from [`crate::i18n`]. Pashto and Dari pages are
//! `dir="rtl"`; host names, ids, code, numbers and times are wrapped in
//! `dir="ltr"` (or `bdi` for agent-supplied text) so they never reorder, and
//! the brand marks are never mirrored.

use std::collections::HashMap;
use std::sync::OnceLock;

use khandaq_core::{ActionOutcome, Finding, OutcomeStatus, Status};
use khandaq_fleet_proto::Command;
use khandaq_time::{Duration, UtcTimestamp};
use maud::{DOCTYPE, Html, ToHtml, html};

use crate::db::{CommandRow, MachineRow, TokenRow};
use crate::i18n::Lang;
use khandaq_fleet_proto::ai::AiInventory;

use crate::model::{
    self, AiGroup, Counts, DayPoint, FleetVerdict, Freshness, ProblemGroup, ProblemRef, STRATA, Sev, ai_kind_key, domain_key, role_key,
};

const MARK: &str = r#"<path fill="currentColor" d="M36 30H96V70H36A8 8 0 0 1 28 62V38A8 8 0 0 1 36 30ZM160 30H220A8 8 0 0 1 228 38V62A8 8 0 0 1 220 70H160V30ZM36 82H106V122H36A8 8 0 0 1 28 114V90A8 8 0 0 1 36 82ZM150 82H220A8 8 0 0 1 228 90V114A8 8 0 0 1 220 122H150V82ZM36 134H116V174H36A8 8 0 0 1 28 166V142A8 8 0 0 1 36 134ZM140 134H220A8 8 0 0 1 228 142V166A8 8 0 0 1 220 174H140V134ZM36 186H220A8 8 0 0 1 228 194V218A8 8 0 0 1 220 226H36A8 8 0 0 1 28 218V194A8 8 0 0 1 36 186Z"/>"#;
const ICO_LAYERS: &str = r#"<path d="M12 2 2 7l10 5 10-5-10-5Z"/><path d="m2 17 10 5 10-5"/><path d="m2 12 10 5 10-5"/>"#;
const ICO_MONITOR: &str = r#"<rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8"/><path d="M12 17v4"/>"#;
const ICO_ALERT: &str =
    r#"<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4"/><path d="M12 17h.01"/>"#;
const ICO_KEY: &str = r#"<path d="m15.5 7.5 2.3 2.3a1 1 0 0 0 1.4 0l2.1-2.1a1 1 0 0 0 0-1.4L19 4"/><path d="m21 2-9.6 9.6"/><circle cx="7.5" cy="15.5" r="5.5"/>"#;
const ICO_SPARK: &str = r#"<path d="M12 3v4"/><path d="M12 17v4"/><path d="M3 12h4"/><path d="M17 12h4"/><path d="m6 6 2.5 2.5"/><path d="m15.5 15.5 2.5 2.5"/><path d="m18 6-2.5 2.5"/><path d="m8.5 15.5-2.5 2.5"/>"#;
const ICO_SEARCH: &str = r#"<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>"#;
const ICO_REFRESH: &str = r#"<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>"#;

/// Akhund Baba's one-ink mark, copied unmodified from design/brand/akhundbaba.
const AB_MARK_SVG: &str = include_str!("../assets/brand/akhundbaba-logo-mono.svg");
/// Its viewBox; width / height = 2.156 (the clear-space unit in the brand rules).
const AB_VIEWBOX: &str = "48 145.28 451.16 209.22";
pub const AKHUND_BABA_URL: &str = "https://akhundbaba.af";

/// The mark's shapes without the outer `<svg>`, its `role` or its `<title>`:
/// inlined beside the words it is decoration.
fn ab_mark_paths() -> &'static str {
    static PATHS: OnceLock<String> = OnceLock::new();
    PATHS.get_or_init(|| {
        let body = AB_MARK_SVG.split_once("</title>").map_or(AB_MARK_SVG, |(_, b)| b);
        body.rsplit_once("</svg>").map_or(body, |(b, _)| b).trim().to_owned()
    })
}

fn ico(paths: &'static str, large: bool) -> Html {
    html! {
        @if large { svg.rs-ico.rs-ico-lg viewBox="0 0 24 24" aria-hidden="true" { (Html::from_already_escaped_const(paths)) } }
        @else { svg.rs-ico viewBox="0 0 24 24" aria-hidden="true" { (Html::from_already_escaped_const(paths)) } }
    }
}

fn glyph(class: &str) -> Html {
    html! { span class=(format!("kq-g {class}")) aria-hidden="true" {} }
}

fn sev_label(g: &str, word: &str) -> Html {
    html! { span.kq-sev { (glyph(g)) (word) } }
}

fn sev_word(l: Lang, s: &Sev) -> &'static str {
    l.t(s.key)
}

/// Left-to-right island: times, ids, versions, host names.
fn ltr(x: impl ToHtml) -> Html {
    html! { span dir="ltr" { (x) } }
}

/// Agent- or admin-supplied text of unknown direction (finding summaries,
/// owners, labels): isolated so it cannot reorder the sentence around it.
fn bdi(x: impl ToHtml) -> Html {
    html! { bdi { (x) } }
}

fn txt(x: impl ToHtml) -> Html {
    html! { (x) }
}

/// Percent-encodes a query string value.
pub fn enc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nav {
    Overview,
    Machines,
    Problems,
    Ai,
    Tokens,
    Account,
}

/// What every signed-in page needs for its frame.
pub struct Chrome<'a> {
    pub admin: &'a str,
    pub csrf: &'a str,
    pub nav: Nav,
    /// Machines not reporting, for the honesty strip.
    pub stale: usize,
    pub search: &'a str,
    pub lang: Lang,
}

fn head(l: Lang, title: &str) -> Html {
    html! {
        meta charset="utf-8";
        meta name="viewport" content="width=device-width, initial-scale=1";
        title { (l.f("head.title", &[("page", &title)])) }
        link rel="icon" href="/static/favicon.svg" type="image/svg+xml";
        link rel="stylesheet" href="/static/bundle.css";
        link rel="stylesheet" href="/static/kq.css";
        link rel="stylesheet" href="/static/fleet.css";
    }
}

/// The product's name in `l`: one name per language, never both side by side.
pub fn product_name(l: Lang) -> &'static str {
    if l.is_rtl() { "الخندق" } else { "Al-Khandaq" }
}

/// The product lockup. It is a logo, so it keeps its left-to-right order in
/// every language.
/// Brand lockup with the "FLEET" tag and, for 1.0, a "Preview" tag: agents
/// do not report to the console yet. The name is the page language's one
/// name, never both: "Al-Khandaq" in English, "الخندق" in Pashto and Dari.
fn brand(l: Lang) -> Html {
    html! {
        div.rs-brand dir="ltr" {
            svg.kq-mark width="22" height="22" viewBox="0 0 256 256" aria-hidden="true" { (Html::from_already_escaped_const(MARK)) }
            @if l.is_rtl() {
                span.ar lang=(l.code()) dir="rtl" { (product_name(l)) }
            } @else {
                span lang="en" { (product_name(l)) }
            }
            span.rs-mark lang="en" { "FLEET" }
            span.rs-mark.fl-preview lang=(l.code()) dir=(l.dir()) title=(l.t("brand.preview_note")) { (l.t("brand.preview")) }
        }
    }
}

/// "[AB] A product of Akhund Baba · © 2026 Akhund Baba": a quiet one-ink
/// credit at the bottom of every page (endorsed-brand model).
pub fn endorsement(l: Lang) -> Html {
    html! {
        footer.fl-foot {
            a.fl-ab href=(AKHUND_BABA_URL) rel="noopener" target="_blank" {
                svg.fl-ab-mark viewBox=(AB_VIEWBOX) width="90" height="42" aria-hidden="true" focusable="false" {
                    (Html::from_already_escaped_const(ab_mark_paths()))
                }
                span { (l.endorsement()) }
            }
            span.fl-foot-dot aria-hidden="true" { "\u{00B7}" }
            span { (l.copyright()) }
        }
    }
}

pub fn layout(title: &str, c: &Chrome<'_>, main: Html) -> Html {
    let l = c.lang;
    let nav = |n: Nav| (c.nav == n).then_some("page");
    html! {
        (DOCTYPE)
        html lang=(l.code()) dir=(l.dir()) {
            head { (head(l, title)) }
            body {
                a.skip-link href="#main" { (l.t("a11y.skip")) }
                div.rs.kq-root.fl-app {
                    header.rs-topbar.fl-top {
                        (brand(l))
                        form.rs-search.fl-search method="get" action="/machines" role="search" {
                            (ico(ICO_SEARCH, false))
                            label.fl-sr for="q" { (l.t("search.label")) }
                            input #q type="search" name="q" placeholder=(l.t("search.label")) value=(c.search) maxlength="64";
                        }
                        div.rs-spacer {}
                        @if c.stale > 0 {
                            a.rs-strip href="/machines?verdict=unknown" {
                                (glyph("warn"))
                                (l.fn_("strip.stale", c.stale, &[("n", &c.stale)]))
                            }
                        }
                        div.fl-account {
                            a.fl-account-link href="/account" aria-current=[nav(Nav::Account)] title=(l.t("account.title")) {
                                span.fl-avatar aria-hidden="true" { (c.admin.chars().next().unwrap_or('?').to_uppercase()) }
                                bdi { (c.admin) }
                            }
                            a.fl-lang href="/account#language" aria-label=(l.f("account.language_now", &[("lang", &l.native_name())])) {
                                (l.native_name())
                            }
                            form method="post" action="/logout" {
                                input type="hidden" name="csrf" value=(c.csrf);
                                button.rs-btn.rs-btn-ghost type="submit" { (l.t("account.sign_out")) }
                            }
                        }
                    }
                    div.fl-body {
                        nav.rs-rail.fl-rail aria-label=(l.t("nav.sections")) {
                            a href="/" aria-current=[nav(Nav::Overview)] { (ico(ICO_LAYERS, true)) (l.t("nav.overview")) }
                            a href="/machines" aria-current=[nav(Nav::Machines)] { (ico(ICO_MONITOR, true)) (l.t("nav.machines")) }
                            a href="/problems" aria-current=[nav(Nav::Problems)] { (ico(ICO_ALERT, true)) (l.t("nav.problems")) }
                            a href="/ai" aria-current=[nav(Nav::Ai)] { (ico(ICO_SPARK, true)) (l.t("nav.ai")) }
                            a href="/tokens" aria-current=[nav(Nav::Tokens)] { (ico(ICO_KEY, true)) (l.t("nav.enroll")) }
                        }
                        main.fl-main #main tabindex="-1" {
                            div.fl-wrap { (main) }
                        }
                    }
                    (endorsement(l))
                }
            }
        }
    }
}

pub fn login_page(l: Lang, csrf: &str, error: Option<&str>) -> Html {
    html! {
        (DOCTYPE)
        html lang=(l.code()) dir=(l.dir()) {
            head { (head(l, l.t("login.title"))) }
            body {
                a.skip-link href="#main" { (l.t("a11y.skip")) }
                div.rs.kq-root.fl-login {
                    main.kq-card.fl-login-card #main tabindex="-1" {
                        (brand(l))
                        p.fl-note.fl-preview-note { (l.t("brand.preview_note")) }
                        h1 { (l.t("login.heading")) }
                        @if let Some(e) = error {
                            p.fl-error role="alert" { (glyph("warn")) (e) }
                        }
                        form method="post" action="/login" {
                            input type="hidden" name="csrf" value=(csrf);
                            input type="hidden" name="lang" value=(l.code());
                            label.fl-field { (l.t("login.username"))
                                input.fl-input type="text" name="username" autocomplete="username" required maxlength="64" autofocus dir="ltr";
                            }
                            label.fl-field { (l.t("login.password"))
                                input.fl-input type="password" name="password" autocomplete="current-password" required maxlength="1024" dir="ltr";
                            }
                            button.rs-btn.rs-btn-primary.kq-btn-lg type="submit" { (l.t("login.submit")) }
                        }
                        p.fl-note { (l.m("login.no_account", &[("cmd", html! { span.rs-mono dir="ltr" { "khandaq-fleet admin create" } })])) }
                        nav.fl-langs aria-label=(l.t("account.language")) {
                            @for (i, o) in Lang::ALL.into_iter().enumerate() {
                                @if i > 0 { span aria-hidden="true" { "\u{00B7}" } }
                                @if o == l {
                                    span lang=(o.code()) aria-current="true" { (o.native_name()) }
                                } @else {
                                    a.kq-link lang=(o.code()) hreflang=(o.code()) href=(format!("/login?lang={}", o.code())) { (o.native_name()) }
                                }
                            }
                        }
                    }
                    (endorsement(l))
                }
            }
        }
    }
}

pub fn message(c: &Chrome<'_>, title: &str, text: &str) -> Html {
    layout(
        title,
        c,
        html! {
            section.fl-headline {
                h1.fl-h1 { (title) }
                p.fl-lede { (text) }
                p { a.kq-link href="/" { (c.lang.t("message.back")) } }
            }
        },
    )
}

// ---------- account ----------

pub fn account(c: &Chrome<'_>, chosen: Option<Lang>, flash: Option<&str>) -> Html {
    let l = c.lang;
    layout(
        l.t("account.title"),
        c,
        html! {
            section.fl-headline {
                h1.fl-h1 { (l.t("account.title")) }
                p.fl-lede { (l.m("account.signed_in_as", &[("name", bdi(c.admin))])) }
            }
            @if let Some(f) = flash { div.rs-banner.kq-card role="status" { (glyph("info")) (f) } }
            section.kq-card.fl-card #language aria-labelledby="language-h" {
                div.fl-card-head {
                    h2 #language-h { (l.t("account.language")) }
                    span.sub { (l.t("account.language_help")) }
                }
                form.fl-form.fl-lang-form method="post" action="/account/language" {
                    input type="hidden" name="csrf" value=(c.csrf);
                    fieldset.fl-radios {
                        legend.fl-sr { (l.t("account.language")) }
                        @for o in Lang::ALL {
                            label.fl-radio lang=(o.code()) dir=(o.dir()) {
                                input type="radio" name="lang" value=(o.code()) checked[chosen.unwrap_or(l) == o];
                                span { (o.native_name()) }
                            }
                        }
                    }
                    button.rs-btn.rs-btn-primary type="submit" { (l.t("account.save")) }
                }
            }
        },
    )
}

// ---------- shared machine table ----------

fn unknown_reason(l: Lang, m: &MachineRow) -> &'static str {
    if m.revoked_at.is_some() {
        l.t("unknown.revoked")
    } else if m.last_seen.is_none() {
        l.t("unknown.no_report")
    } else {
        l.t("unknown.not_reporting")
    }
}

fn verdict_cell(l: Lang, m: &MachineRow, now: UtcTimestamp, iv: Duration) -> Html {
    let v = FleetVerdict::of(m, now, iv);
    html! {
        @if v == FleetVerdict::Unknown {
            span.fl-inline { (sev_label("unknown", l.t(v.key()))) span.muted { "— " (unknown_reason(l, m)) } }
        } @else {
            (sev_label(v.glyph(), l.t(v.key())))
        }
    }
}

fn last_report_cell(l: Lang, m: &MachineRow, now: UtcTimestamp, iv: Duration) -> Html {
    html! {
        @match m.last_seen {
            None => { (l.t("machines.never")) }
            Some(seen) => {
                @match model::freshness(Some(seen), now, iv) {
                    Freshness::Current => { (l.ago(seen, now)) }
                    Freshness::Late => { span.fl-inline-6 { (l.ago(seen, now)) span.kq-g.warn role="img" aria-label=(l.t("fresh.late")) {} } }
                    Freshness::Stale => { span.fl-inline-6 { (l.ago(seen, now)) span.kq-g.warn role="img" aria-label=(l.t("fresh.stale")) {} } }
                }
            }
        }
    }
}

fn machine_table(l: Lang, rows: &[MachineRow], now: UtcTimestamp, iv: Duration, label_id: &str) -> Html {
    html! {
        div.fl-scroll {
            table.fl-table.w1080 aria-labelledby=(label_id) {
                thead { tr {
                    th.rs-micro scope="col" { (l.t("col.machine")) }
                    th.rs-micro scope="col" { (l.t("col.owner")) }
                    th.rs-micro scope="col" { (l.t("col.system")) }
                    th.rs-micro scope="col" { (l.t("col.role")) }
                    th.rs-micro scope="col" { (l.t("col.verdict")) }
                    th.rs-micro.end scope="col" { (l.t("col.score")) }
                    th.rs-micro scope="col" { (l.t("col.top_problem")) }
                    th.rs-micro.end scope="col" { (l.t("col.last_report")) }
                } }
                tbody {
                    @if rows.is_empty() {
                        tr { td.empty colspan="8" { (l.t("machines.none")) } }
                    }
                    @for m in rows {
                        @let v = FleetVerdict::of(m, now, iv);
                        tr {
                            td.rs-mono.nowrap { a.kq-link dir="ltr" href=(format!("/machines/{}", m.id)) { (m.hostname) } }
                            td.nowrap { @if let Some(o) = &m.owner { (bdi(o)) } @else { span.muted { (l.t("owner.not_set")) } } }
                            td.muted.nowrap { (bdi(&m.platform.name)) }
                            td.muted.nowrap { (l.t(role_key(m.platform.edition))) }
                            td.nowrap { (verdict_cell(l, m, now, iv)) }
                            td.num.muted[v == FleetVerdict::Unknown] {
                                @if v == FleetVerdict::Unknown || m.score.is_none() {
                                    span aria-hidden="true" { "—" } span.fl-sr { (l.t("score.none")) }
                                } @else { (m.score.unwrap_or_default()) }
                            }
                            td.nowrap {
                                @if v == FleetVerdict::Unknown {
                                    span.muted {
                                        @if let Some(seen) = m.last_seen { (l.m("machines.no_data", &[("time", ltr(l.datetime(seen)))])) }
                                        @else { (l.m("machines.waiting", &[("date", ltr(l.date(m.enrolled_at)))])) }
                                    }
                                } @else if let Some(p) = model::top_problem(m) {
                                    span.fl-inline { (glyph(p.sev().glyph)) span.fl-sr { (sev_word(l, &p.sev())) ": " } (bdi(&p.summary)) }
                                } @else {
                                    span.muted { (l.t("problems.none_open")) }
                                }
                            }
                            td.time.end { (last_report_cell(l, m, now, iv)) }
                        }
                    }
                }
            }
        }
    }
}

fn verdict_bar(l: Lang, c: &Counts) -> Html {
    let total = c.total().max(1) as f64;
    let parts = [("crit", c.critical), ("warn", c.at_risk), ("info", c.incomplete), ("ok", c.safe), ("unknown", c.unknown)];
    let gap = 2.0;
    let usable = 1000.0 - gap * (parts.iter().filter(|(_, n)| *n > 0).count().saturating_sub(1)) as f64;
    let mut x = 0.0;
    let mut rects = Vec::new();
    for (class, n) in parts.into_iter().filter(|(_, n)| *n > 0) {
        let w = usable * n as f64 / total;
        rects.push((class, x, w));
        x += w + gap;
    }
    let label = l.f(
        "bar.label",
        &[
            ("total", &c.total()),
            ("critical", &c.critical),
            ("at_risk", &c.at_risk),
            ("incomplete", &c.incomplete),
            ("safe", &c.safe),
            ("unknown", &c.unknown),
        ],
    );
    html! {
        svg.fl-bar viewBox="0 0 1000 10" preserveAspectRatio="none" role="img" aria-label=(label) {
            @for (class, x, w) in rects {
                @if class == "unknown" || class == "info" {
                    rect class=(class) x=(format!("{:.1}", x + 0.75)) y="0.75" width=(format!("{:.1}", (w - 1.5).max(0.5))) height="8.5" rx="2" {}
                } @else {
                    rect class=(class) x=(format!("{x:.1}")) y="0" width=(format!("{w:.1}")) height="10" {}
                }
            }
        }
    }
}

fn legend(l: Lang, c: &Counts) -> Html {
    html! {
        ul.fl-legend aria-label=(l.t("legend.label")) {
            li { a href="/machines?verdict=critical" { (glyph("crit")) (l.t("verdict.critical")) span.fl-n { (c.critical) } } }
            li { a href="/machines?verdict=at_risk" { (glyph("warn")) (l.t("verdict.at_risk")) span.fl-n { (c.at_risk) } } }
            li { a href="/machines?verdict=incomplete" { (glyph("info")) (l.t("verdict.incomplete")) span.fl-n { (c.incomplete) } } }
            li { a href="/machines?verdict=safe" { (glyph("ok")) (l.t("verdict.safe")) span.fl-n { (c.safe) } } }
            li { a href="/machines?verdict=unknown" { (glyph("unknown")) (l.t("verdict.not_reporting")) span.fl-n { (c.unknown) } } }
        }
    }
}

fn problems_table(l: Lang, groups: &[ProblemGroup], label_id: &str, show_hosts: bool) -> Html {
    html! {
        div.fl-scroll {
            table.fl-table.w860 aria-labelledby=(label_id) {
                thead { tr {
                    th.rs-micro scope="col" { (l.t("col.problem")) }
                    th.rs-micro scope="col" { (l.t("col.severity")) }
                    th.rs-micro.end scope="col" { (l.t("col.affected")) }
                    th.rs-micro scope="col" { (l.t("col.layer")) }
                    th.rs-micro scope="col" { (l.t("col.first_seen")) }
                    @if show_hosts { th.rs-micro scope="col" { (l.t("col.machines")) } }
                    th.rs-micro.end scope="col" { (l.t("col.action")) }
                } }
                tbody {
                    @if groups.is_empty() {
                        tr { td.empty colspan="7" { (l.t("problems.empty")) } }
                    }
                    @for g in groups {
                        tr {
                            td.strong.grow { (bdi(&g.summary)) @if show_hosts { br; span.fl-sub { (bdi(&g.title)) } } }
                            td.nowrap { (sev_label(g.sev.glyph, sev_word(l, &g.sev))) }
                            td.num { (g.machines.len()) }
                            td.muted.nowrap { (l.t(domain_key(g.domain))) }
                            td.time { @if let Some(t) = g.first_seen { (ltr(l.date(t))) } @else { "—" } }
                            @if show_hosts {
                                td {
                                    @for (i, (id, host)) in g.machines.iter().take(4).enumerate() {
                                        @if i > 0 { (l.t("list.sep")) }
                                        a.kq-link.rs-mono dir="ltr" href=(format!("/machines/{id}")) { (host) }
                                    }
                                    @if g.machines.len() > 4 { span.muted { " " (l.f("problems.and_more", &[("n", &(g.machines.len() - 4))])) } }
                                }
                            }
                            td.end.nowrap {
                                a.rs-btn href=(format!("/machines?problem={}", g.id)) {
                                    (l.fn_("problems.open", g.machines.len(), &[("n", &g.machines.len())]))
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

// ---------- overview ----------

pub struct Overview<'a> {
    pub now: UtcTimestamp,
    pub interval: Duration,
    pub counts: Counts,
    pub title: String,
    pub lede: String,
    pub groups: &'a [ProblemGroup],
    pub worst: &'a [MachineRow],
    pub unelevated: usize,
}

pub fn overview(c: &Chrome<'_>, o: &Overview<'_>) -> Html {
    let l = c.lang;
    let shown = o.groups.len().min(6);
    layout(
        l.t("nav.overview"),
        c,
        html! {
            section.fl-headline aria-labelledby="fleet-verdict" {
                div.fl-headline-row {
                    h1.fl-h1 #fleet-verdict { (o.title) }
                    span.rs-mono.rs-muted.fl-asof {
                        (l.mn("overview.asof", o.counts.total(), &[("n", txt(o.counts.total())), ("time", ltr(format!("{} UTC", l.datetime(o.now))))]))
                    }
                }
                @if !o.lede.is_empty() { p.fl-lede { (o.lede) } }
                @if o.counts.total() > 0 { (verdict_bar(l, &o.counts)) (legend(l, &o.counts)) }
            }
            section.kq-card.fl-card aria-labelledby="problems" {
                div.fl-card-head {
                    h2 #problems { (l.t("overview.common")) }
                    span.sub { (l.t("overview.common_sub")) }
                    span.rs-spacer {}
                    a.kq-link href="/problems" { (l.fn_("overview.all_problems", o.groups.len(), &[("n", &o.groups.len())])) }
                }
                (problems_table(l, &o.groups[..shown], "problems", false))
            }
            section.kq-card.fl-card #machines aria-labelledby="machines-h" {
                div.fl-card-head {
                    h2 #machines-h { (l.t("nav.machines")) }
                    span.sub { (l.f("overview.machines_sub", &[("shown", &o.worst.len()), ("total", &o.counts.total())])) }
                    span.rs-spacer {}
                    a.kq-link href="/machines" { (l.fn_("overview.all_machines", o.counts.total(), &[("n", &o.counts.total())])) }
                }
                (machine_table(l, o.worst, o.now, o.interval, "machines-h"))
            }
            @if o.unelevated > 0 {
                p.fl-note {
                    (l.fn_("overview.unelevated", o.unelevated, &[("n", &o.unelevated)])) " "
                    a.kq-link href="/machines?elevated=no" { (l.t("overview.see_which")) }
                }
            } @else {
                p.fl-note { (l.t("overview.scores_note")) }
            }
        },
    )
}

// ---------- machines list ----------

pub struct MachineFilter {
    pub q: String,
    pub verdict: Option<FleetVerdict>,
    pub os: Option<String>,
    pub problem: Option<(String, String)>,
    pub unelevated: bool,
}

impl MachineFilter {
    fn url(&self, verdict: Option<FleetVerdict>, os: Option<&str>) -> String {
        let mut q = Vec::new();
        if !self.q.is_empty() {
            q.push(format!("q={}", enc(&self.q)));
        }
        if let Some(v) = verdict {
            q.push(format!("verdict={}", v.slug()));
        }
        if let Some(o) = os {
            q.push(format!("os={o}"));
        }
        if let Some((id, _)) = &self.problem {
            q.push(format!("problem={id}"));
        }
        if self.unelevated {
            q.push("elevated=no".into());
        }
        if q.is_empty() { "/machines".into() } else { format!("/machines?{}", q.join("&")) }
    }
}

pub fn machines(c: &Chrome<'_>, now: UtcTimestamp, iv: Duration, rows: &[MachineRow], counts: &Counts, f: &MachineFilter) -> Html {
    let l = c.lang;
    let os = f.os.as_deref();
    let seg = |v: Option<FleetVerdict>| (f.verdict == v).then_some("true");
    let oseg = |o: Option<&str>| (os == o).then_some("true");
    layout(
        l.t("nav.machines"),
        c,
        html! {
            section.kq-card.fl-card aria-labelledby="machines-h" {
                div.fl-card-head {
                    h2 #machines-h { (l.t("nav.machines")) }
                    span.sub { (l.f("machines.sub", &[("shown", &rows.len()), ("total", &counts.total())])) }
                }
                div.fl-filters {
                    nav.rs-seg aria-label=(l.t("filter.verdict")) {
                        a href=(f.url(None, os)) aria-current=[seg(None)] { (l.t("filter.all")) span.fl-n { (counts.total()) } }
                        a href=(f.url(Some(FleetVerdict::Critical), os)) aria-current=[seg(Some(FleetVerdict::Critical))] { (glyph("crit")) (l.t("verdict.critical")) span.fl-n { (counts.critical) } }
                        a href=(f.url(Some(FleetVerdict::AtRisk), os)) aria-current=[seg(Some(FleetVerdict::AtRisk))] { (glyph("warn")) (l.t("verdict.at_risk")) span.fl-n { (counts.at_risk) } }
                        a href=(f.url(Some(FleetVerdict::Incomplete), os)) aria-current=[seg(Some(FleetVerdict::Incomplete))] { (glyph("info")) (l.t("verdict.incomplete")) span.fl-n { (counts.incomplete) } }
                        a href=(f.url(Some(FleetVerdict::Safe), os)) aria-current=[seg(Some(FleetVerdict::Safe))] { (glyph("ok")) (l.t("verdict.safe")) span.fl-n { (counts.safe) } }
                        a href=(f.url(Some(FleetVerdict::Unknown), os)) aria-current=[seg(Some(FleetVerdict::Unknown))] { (glyph("unknown")) (l.t("verdict.not_reporting")) span.fl-n { (counts.unknown) } }
                    }
                    nav.rs-seg aria-label=(l.t("filter.system")) {
                        a href=(f.url(f.verdict, None)) aria-current=[oseg(None)] { (l.t("filter.any_system")) }
                        a href=(f.url(f.verdict, Some("windows"))) aria-current=[oseg(Some("windows"))] lang="en" { "Windows" }
                        a href=(f.url(f.verdict, Some("linux"))) aria-current=[oseg(Some("linux"))] lang="en" { "Linux" }
                    }
                    @if !f.q.is_empty() {
                        span.fl-filter-note {
                            (l.m("filter.name_contains", &[("q", html! { span.rs-mono dir="ltr" { (f.q) } })])) " · "
                            a.kq-link href=(MachineFilter { q: String::new(), verdict: f.verdict, os: f.os.clone(), problem: f.problem.clone(), unelevated: f.unelevated }.url(f.verdict, os)) { (l.t("filter.clear")) }
                        }
                    }
                    @if let Some((_, summary)) = &f.problem {
                        span.fl-filter-note {
                            (l.m("filter.with_problem", &[("summary", bdi(summary))])) " · "
                            a.kq-link href=(MachineFilter { q: f.q.clone(), verdict: f.verdict, os: f.os.clone(), problem: None, unelevated: f.unelevated }.url(f.verdict, os)) { (l.t("filter.clear")) }
                        }
                    }
                    @if f.unelevated {
                        span.fl-filter-note {
                            (l.t("filter.unelevated")) " · "
                            a.kq-link href=(MachineFilter { q: f.q.clone(), verdict: f.verdict, os: f.os.clone(), problem: f.problem.clone(), unelevated: false }.url(f.verdict, os)) { (l.t("filter.clear")) }
                        }
                    }
                }
                (machine_table(l, rows, now, iv, "machines-h"))
            }
        },
    )
}

// ---------- problems ----------

pub fn problems(c: &Chrome<'_>, groups: &[ProblemGroup], unknown: usize) -> Html {
    let l = c.lang;
    layout(
        l.t("nav.problems"),
        c,
        html! {
            section.kq-card.fl-card aria-labelledby="problems" {
                div.fl-card-head {
                    h2 #problems { (l.t("problems.title")) }
                    span.sub { (l.f("problems.sub", &[("n", &groups.len())])) }
                }
                (problems_table(l, groups, "problems", true))
            }
            @if unknown > 0 {
                p.fl-note {
                    (l.fn_("problems.unknown_note", unknown, &[("n", &unknown)])) " "
                    a.kq-link href="/machines?verdict=unknown" { (l.t("problems.see_which")) }
                }
            }
        },
    )
}

// ---------- AI tools ----------

/// "Which AI tools run where": every AI tool, MCP server, editor extension,
/// exposed AI server, risky setting and unapproved item the machines report.
pub fn ai(c: &Chrome<'_>, groups: &[AiGroup], reporting: usize) -> Html {
    let l = c.lang;
    layout(
        l.t("nav.ai"),
        c,
        html! {
            section.kq-card.fl-card aria-labelledby="ai" {
                div.fl-card-head {
                    h2 #ai { (l.t("ai.title")) }
                    span.sub { (l.f("ai.sub", &[("n", &reporting)])) }
                }
                div.fl-scroll {
                    table.fl-table.w860 aria-labelledby="ai" {
                        thead { tr {
                            th.rs-micro scope="col" { (l.t("ai.col.kind")) }
                            th.rs-micro scope="col" { (l.t("ai.col.name")) }
                            th.rs-micro scope="col" { (l.t("ai.col.detail")) }
                            th.rs-micro.end scope="col" { (l.t("col.affected")) }
                            th.rs-micro scope="col" { (l.t("col.machines")) }
                        } }
                        tbody {
                            @if groups.is_empty() { tr { td.empty colspan="5" { (l.t("ai.empty")) } } }
                            @for g in groups.iter().take(AI_ROWS) {
                                tr {
                                    td.nowrap { (l.t(ai_kind_key(g.kind))) }
                                    td.strong.rs-mono { (bdi(&g.name)) }
                                    td.muted { (bdi(g.details.join(", "))) }
                                    td.num { (g.machines.len()) }
                                    td {
                                        @for (i, (id, host)) in g.machines.iter().take(4).enumerate() {
                                            @if i > 0 { (l.t("list.sep")) }
                                            a.kq-link.rs-mono dir="ltr" href=(format!("/machines/{id}#ai")) { (host) }
                                        }
                                        @if g.machines.len() > 4 { span.muted { " " (l.f("problems.and_more", &[("n", &(g.machines.len() - 4))])) } }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            @if groups.len() > AI_ROWS { p.fl-note { (l.f("problems.and_more", &[("n", &(groups.len() - AI_ROWS))])) } }
            p.fl-note { (l.t("ai.privacy")) }
        },
    )
}

/// Rows on the fleet AI page; problems and the most widespread sort first, so the cut drops rare ones.
/// shortcut: a fixed cap instead of pages, upgrade when fleets report more distinct AI items than this.
const AI_ROWS: usize = 500;

fn ai_section(l: Lang, ai: &AiInventory) -> Html {
    html! {
        section.kq-card.fl-card aria-labelledby="ai" {
            div.fl-card-head {
                h2 #ai { (l.t("ai.machine_title")) }
                span.sub { (l.t("ai.privacy")) }
            }
            div.fl-scroll {
                table.fl-table.w860 aria-labelledby="ai" {
                    thead { tr {
                        th.rs-micro scope="col" { (l.t("ai.col.kind")) }
                        th.rs-micro scope="col" { (l.t("ai.col.name")) }
                        th.rs-micro scope="col" { (l.t("ai.col.detail")) }
                        th.rs-micro.end scope="col" { (l.t("ai.col.users")) }
                    } }
                    tbody {
                        @if ai.items.is_empty() { tr { td.empty colspan="4" { (l.t("ai.none")) } } }
                        @for i in &ai.items {
                            tr {
                                td.nowrap { (l.t(ai_kind_key(i.kind))) }
                                td.strong.rs-mono { (bdi(&i.name)) }
                                td.muted { (bdi(&i.detail)) }
                                td.num { (i.users) }
                            }
                        }
                        @if ai.dropped > 0 { tr { td.muted colspan="4" { (l.f("problems.and_more", &[("n", &ai.dropped)])) } } }
                    }
                }
            }
        }
    }
}

// ---------- machine detail ----------

pub struct MachineDetail<'a> {
    pub now: UtcTimestamp,
    pub interval: Duration,
    pub m: &'a MachineRow,
    pub history: &'a [DayPoint],
    pub fixed: &'a [(ProblemRef, UtcTimestamp)],
    pub first_seen: &'a HashMap<String, UtcTimestamp>,
    pub audit: &'a [ActionOutcome],
    pub commands: &'a [CommandRow],
    pub webhook: Option<String>,
    pub flash: Option<&'a str>,
}

fn strata(l: Lang, report: &khandaq_core::Report, problems: &[ProblemRef]) -> Html {
    html! {
        section.kq-strata aria-label=(l.t("strata.label")) {
            @for d in STRATA {
                @let mine: Vec<&ProblemRef> = problems.iter().filter(|p| p.domain == d).collect();
                @let checks = report.runs.iter().filter(|r| r.findings.first().is_some_and(|f| f.domain == d)).count();
                @let unknown = report.runs.iter().filter(|r| r.findings.iter().any(|f| f.domain == d && f.status == Status::Error)).count();
                @let worst = mine.first().map(|p| p.sev());
                div.kq-layer.is-crit[worst.is_some_and(|s| s.glyph == "crit")].is-bad[worst.is_some_and(|s| s.glyph == "bad")] {
                    span.name { (l.t(domain_key(d))) }
                    span.state {
                        @if let Some(s) = worst {
                            (glyph(s.glyph))
                            span.txt {
                                (l.fn_("strata.problems", mine.len(), &[("n", &mine.len())])) " "
                                @for (i, p) in mine.iter().take(2).enumerate() {
                                    @if i > 0 { "; " }
                                    (bdi(&p.summary))
                                }
                            }
                        } @else if checks == 0 {
                            (glyph("unknown")) span.txt { (l.t("strata.no_checks")) }
                        } @else if unknown > 0 {
                            (glyph("ok")) span.txt { (l.f("strata.clear_unknown", &[("n", &unknown)])) }
                        } @else {
                            (glyph("ok")) span.txt { (l.t("strata.clear")) }
                        }
                    }
                    span.count { (l.fn_("strata.checks", checks, &[("n", &checks)])) }
                }
            }
        }
    }
}

fn history_chart(l: Lang, h: &[DayPoint]) -> Html {
    let (x0, x1, top, bottom) = (40.0, 670.0, 10.0, 110.0);
    let min = h.iter().filter_map(|d| d.score).min().unwrap_or(100);
    let lo: f64 = if min >= 50 { 50.0 } else { 0.0 };
    let y = |s: u8| bottom - (f64::from(s) - lo) / (100.0 - lo) * (bottom - top);
    let step = (x1 - x0) / h.len().max(1) as f64;
    let mut path = String::new();
    let mut prev: Option<f64> = None;
    for (i, d) in h.iter().enumerate() {
        let xs = x0 + step * i as f64;
        match d.score {
            Some(s) => {
                let ys = y(s);
                match prev {
                    Some(py) => path.push_str(&format!("M{xs:.1} {py:.1}V{ys:.1}H{:.1}", xs + step)),
                    None => path.push_str(&format!("M{xs:.1} {ys:.1}H{:.1}", xs + step)),
                }
                prev = Some(ys);
            }
            None => prev = None,
        }
    }
    let label = h
        .iter()
        .map(|d| match d.score {
            Some(s) => l.f("history.point", &[("score", &s), ("day", &l.day(d.date))]),
            None => l.f("history.point_none", &[("day", &l.day(d.date))]),
        })
        .collect::<Vec<_>>()
        .join(l.t("list.sep"));
    let mid = (100.0 + lo) / 2.0;
    let last = h.iter().rev().find_map(|d| d.score);
    html! {
        // A time axis runs left to right in every language; only its labels are translated.
        svg.fl-chart viewBox="0 0 680 140" role="img" dir="ltr" aria-label=(l.f("history.chart", &[("points", &label)])) {
            line.grid x1="40" y1="10" x2="670" y2="10" {}
            line.grid x1="40" y1="60" x2="670" y2="60" {}
            line.grid x1="40" y1="110" x2="670" y2="110" {}
            text.axis x="32" y="14" text-anchor="end" { "100" }
            text.axis x="32" y="64" text-anchor="end" { (mid) }
            text.axis x="32" y="114" text-anchor="end" { (lo) }
            path.line d=(path) {}
            @if let Some(s) = last {
                text.last x="664" y=(format!("{:.0}", (y(s) - 6.0).max(22.0))) text-anchor="end" { (s) }
            }
            @for (i, d) in h.iter().enumerate() {
                text.axis x=(format!("{:.0}", x0 + step * (i as f64 + 0.5))) y="132" text-anchor="middle" { (l.day(d.date)) }
            }
        }
    }
}

fn outcome_word(l: Lang, s: OutcomeStatus) -> (&'static str, &'static str) {
    match s {
        OutcomeStatus::Succeeded => ("ok", l.t("outcome.succeeded")),
        OutcomeStatus::Partial => ("warn", l.t("outcome.partial")),
        OutcomeStatus::Failed => ("bad", l.t("outcome.failed")),
        OutcomeStatus::Cancelled => ("info", l.t("outcome.cancelled")),
    }
}

fn command_word(l: Lang, c: &Command) -> Html {
    match c {
        Command::ScanNow => txt(l.t("cmd.scan")),
        Command::RequestPlan { action_id, .. } => l.m("cmd.plan", &[("action", html! { span.rs-mono dir="ltr" { (action_id) } })]),
    }
}

fn event_row(l: Lang, e: &Finding) -> Html {
    let s = model::sev(e.status, e.severity);
    html! {
        tr {
            td.time { (ltr(l.datetime(e.observed_at))) }
            td.nowrap { (sev_label(s.glyph, sev_word(l, &s))) }
            td.grow { (bdi(&e.summary)) }
            td.rs-mono.muted { (ltr(&e.check_id)) }
        }
    }
}

pub fn machine(c: &Chrome<'_>, d: &MachineDetail<'_>) -> Html {
    let l = c.lang;
    let m = d.m;
    let v = FleetVerdict::of(m, d.now, d.interval);
    let report = m.report.as_ref();
    let problems: Vec<ProblemRef> = report.map(|r| model::problems_of(r, &m.acceptances)).unwrap_or_default();
    let accepted = report.map(|r| model::accepted_of(r, &m.acceptances)).unwrap_or_default();
    let unknowns = report.map(model::unknowns_of).unwrap_or_default();
    let fails = problems.iter().filter(|p| p.status == Status::Fail).count();
    let warns = problems.len() - fails;
    let pending_scan = d.commands.iter().find(|c| c.command == Command::ScanNow && c.acked_at.is_none());
    let utc = |t: UtcTimestamp| ltr(format!("{} UTC", l.datetime(t)));
    layout(
        &m.hostname,
        c,
        html! {
            nav.fl-crumbs aria-label=(l.t("detail.breadcrumb")) {
                ol {
                    li { a.kq-link href="/machines" { (l.t("nav.machines")) } }
                    li aria-hidden="true" { "/" }
                    li.rs-mono aria-current="page" dir="ltr" { (m.hostname) }
                }
            }
            @if let Some(f) = d.flash { div.rs-banner.kq-card role="status" { (glyph("info")) (f) } }
            section.fl-mhead aria-labelledby="machine" {
                div.fl-mhead-id {
                    h1.rs-mono #machine dir="ltr" { (m.hostname) }
                    ul.fl-chips aria-label=(l.t("detail.about")) {
                        li.rs-chip { (bdi(&m.platform.name)) }
                        li.rs-chip { (l.t(role_key(m.platform.edition))) }
                        li.rs-chip {
                            @if let Some(o) = &m.owner { (l.m("detail.owner_chip", &[("owner", bdi(o))])) }
                            @else { (l.t("detail.owner_chip_unset")) }
                        }
                        li.rs-chip.rs-mono dir="ltr" { "khandaq-agent " (m.agent_version) }
                    }
                    span.rs-mono.rs-muted.fl-asof {
                        @match m.last_seen {
                            Some(seen) => {
                                (l.m("detail.last_report", &[("ago", txt(l.ago(seen, d.now))), ("time", utc(seen))]))
                                @if model::freshness(Some(seen), d.now, d.interval) != Freshness::Current { " " span.kq-g.warn role="img" aria-label=(l.t("fresh.late")) {} }
                            }
                            None => { (l.t("detail.no_report")) }
                        }
                    }
                }
                div.fl-mscore {
                    @if v == FleetVerdict::Unknown {
                        span.fl-inline { (sev_label("unknown", l.t(v.key()))) span.rs-muted { "— " (unknown_reason(l, m)) } }
                        @if let Some(s) = m.score { div.kq-score.rs-muted { span dir="ltr" { (s) } small { (l.t("detail.score_when_seen")) } } }
                    } @else {
                        (sev_label(v.glyph(), l.t(v.key())))
                        div.kq-score dir="ltr" { (m.score.unwrap_or_default()) small { "/ 100" } }
                    }
                    span.rs-mono.rs-muted.fl-asof {
                        (l.f("detail.tally", &[("failed", &fails), ("warnings", &warns), ("accepted", &accepted.len()), ("unknown", &unknowns.len())]))
                    }
                }
            }
            div.fl-cols {
                div.fl-col {
                    @if let Some(r) = report { (strata(l, r, &problems)) }
                    section.kq-card.fl-card aria-labelledby="findings" {
                        div.fl-card-head {
                            h2 #findings { (l.t("detail.findings")) }
                            span.sub { (l.f("detail.findings_sub", &[("open", &problems.len()), ("accepted", &accepted.len()), ("fixed", &d.fixed.len())])) }
                        }
                        div.fl-scroll {
                            table.fl-table.w860 aria-labelledby="findings" {
                                thead { tr {
                                    th.rs-micro scope="col" { (l.t("col.severity")) }
                                    th.rs-micro scope="col" { (l.t("col.finding")) }
                                    th.rs-micro scope="col" { (l.t("col.layer")) }
                                    th.rs-micro scope="col" { (l.t("col.check")) }
                                    th.rs-micro scope="col" { (l.t("col.first_seen")) }
                                    th.rs-micro scope="col" { (l.t("col.status")) }
                                } }
                                tbody {
                                    @if problems.is_empty() && accepted.is_empty() && d.fixed.is_empty() {
                                        tr { td.empty colspan="6" { @if report.is_some() { (l.t("detail.no_problems")) } @else { (l.t("detail.no_report_yet")) } } }
                                    }
                                    @for p in &problems {
                                        tr {
                                            td.nowrap { (sev_label(p.sev().glyph, sev_word(l, &p.sev()))) }
                                            td.grow { (bdi(&p.summary)) }
                                            td.muted.nowrap { (l.t(domain_key(p.domain))) }
                                            td.rs-mono.muted.nowrap { (ltr(&p.check_id)) }
                                            td.time { @if let Some(t) = d.first_seen.get(&p.key) { (ltr(l.date(*t))) } @else { "—" } }
                                            td.nowrap { (l.t("status.open")) }
                                        }
                                    }
                                    @for (f, a) in &accepted {
                                        @let s = model::sev(f.status, f.severity);
                                        tr {
                                            td.nowrap { (sev_label(s.glyph, sev_word(l, &s))) }
                                            td.grow { (bdi(&f.summary)) }
                                            td.muted.nowrap { (l.t(domain_key(f.domain))) }
                                            td.rs-mono.muted.nowrap { (ltr(&f.check_id)) }
                                            td.time { @if let Some(t) = d.first_seen.get(&model::problem_key(f)) { (ltr(l.date(*t))) } @else { "—" } }
                                            td.nowrap {
                                                span.fl-inline-6 {
                                                    span.fl-gold aria-hidden="true" { "\u{25C6}" }
                                                    (l.m("status.accepted", &[("who", bdi(&a.by)), ("date", ltr(l.date(a.at)))]))
                                                    @if let Some(r) = a.review_on { " · " (l.m("status.review", &[("date", ltr(l.day(r)))])) }
                                                }
                                            }
                                        }
                                    }
                                    @for (p, at) in d.fixed {
                                        tr {
                                            td.nowrap { (sev_label(p.sev().glyph, sev_word(l, &p.sev()))) }
                                            td.muted.grow { (bdi(&p.summary)) }
                                            td.muted.nowrap { (l.t(domain_key(p.domain))) }
                                            td.rs-mono.muted.nowrap { (ltr(&p.check_id)) }
                                            td.time { @if let Some(t) = d.first_seen.get(&p.key) { (ltr(l.date(*t))) } @else { "—" } }
                                            td.nowrap { span.fl-inline-6 { (glyph("ok")) (l.m("status.fixed", &[("day", ltr(l.day(at.date())))])) } }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    section.kq-card.fl-card aria-labelledby="history" {
                        div.fl-card-head {
                            h2 #history { (l.t("history.title")) }
                            span.sub { (l.t("history.sub")) }
                        }
                        (history_chart(l, d.history))
                        div.fl-scroll {
                            table.fl-table.w640 aria-label=(l.t("history.table")) {
                                thead { tr {
                                    th.rs-micro scope="col" { (l.t("col.date")) }
                                    th.rs-micro scope="col" { (l.t("col.score")) }
                                    th.rs-micro scope="col" { (l.t("col.cause")) }
                                } }
                                tbody {
                                    @for p in d.history.iter().rev() {
                                        tr {
                                            td.time { (ltr(l.day(p.date))) }
                                            td.rs-mono.nowrap {
                                                @match (p.previous, p.score) {
                                                    (Some(a), Some(b)) if a != b => { span dir="ltr" { (a) " \u{2192} " (b) } }
                                                    (_, Some(b)) => { (b) }
                                                    (_, None) => { span.muted { "—" } }
                                                }
                                            }
                                            td.muted[p.score.is_none()] { (p.cause.text(l)) }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    section.kq-card.fl-card aria-labelledby="events" {
                        div.fl-card-head {
                            h2 #events { (l.t("events.title")) }
                            span.sub { (l.t("events.sub")) }
                        }
                        div.fl-scroll {
                            table.fl-table.w860 aria-labelledby="events" {
                                thead { tr {
                                    th.rs-micro scope="col" { (l.t("col.when_utc")) }
                                    th.rs-micro scope="col" { (l.t("col.severity")) }
                                    th.rs-micro scope="col" { (l.t("col.event")) }
                                    th.rs-micro scope="col" { (l.t("col.monitor")) }
                                } }
                                tbody {
                                    @if m.events.is_empty() { tr { td.empty colspan="4" { (l.t("events.none")) } } }
                                    @for e in m.events.iter().take(20) { (event_row(l, e)) }
                                }
                            }
                        }
                    }
                    (ai_section(l, &m.ai))
                    section.kq-card.fl-card aria-labelledby="audit" {
                        div.fl-card-head {
                            h2 #audit { (l.t("audit.title")) }
                            span.sub { (l.t("audit.sub")) }
                        }
                        div.fl-scroll {
                            table.fl-table.w860 aria-labelledby="audit" {
                                thead { tr {
                                    th.rs-micro scope="col" { (l.t("col.finished_utc")) }
                                    th.rs-micro scope="col" { (l.t("col.action")) }
                                    th.rs-micro scope="col" { (l.t("col.result")) }
                                    th.rs-micro.end scope="col" { (l.t("col.items")) }
                                    th.rs-micro scope="col" { (l.t("col.approved_by")) }
                                } }
                                tbody {
                                    @if d.audit.is_empty() { tr { td.empty colspan="5" { (l.t("audit.none")) } } }
                                    @for o in d.audit {
                                        @let (g, w) = outcome_word(l, o.status);
                                        tr {
                                            td.time { (ltr(l.datetime(o.finished_at))) }
                                            td.rs-mono { (ltr(&o.action_id)) }
                                            td.nowrap { span.fl-inline { (glyph(g)) (w) } }
                                            td.num { (l.f("common.n_of_m", &[("n", &o.items.iter().filter(|i| i.succeeded).count()), ("m", &o.items.len())])) }
                                            td.nowrap {
                                                @if let Some(policy) = o.approved_by.strip_prefix("policy:") {
                                                    (l.m("audit.policy", &[("policy", html! { span.rs-mono dir="ltr" { (policy) } })]))
                                                }
                                                @else { span.fl-inline-6 { span.fl-gold aria-hidden="true" { "\u{25C6}" } (bdi(&o.approved_by)) } }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                aside.fl-col.fl-aside aria-label=(l.t("aside.label")) {
                    section.kq-card aria-labelledby="act" {
                        h2 #act { (l.t("actions.title")) }
                        form method="post" action=(format!("/machines/{}/scan", m.id)) {
                            input type="hidden" name="csrf" value=(c.csrf);
                            button.rs-btn.rs-btn-primary type="submit" disabled[m.revoked_at.is_some()] { (ico(ICO_REFRESH, false)) (l.t("actions.scan")) }
                        }
                        @if let Some(p) = pending_scan {
                            span.fl-stamp {
                                (l.m("actions.scan_asked", &[("who", bdi(&p.issued_by)), ("ago", txt(l.ago(p.issued_at, d.now)))])) " · "
                                @if p.delivered_at.is_some() { (l.t("actions.picked_up")) } @else { (l.t("actions.waiting")) }
                            }
                        } @else if let Some(last) = d.commands.first() {
                            span.fl-stamp {
                                (l.m("actions.asked", &[("command", command_word(l, &last.command)), ("who", bdi(&last.issued_by)), ("ago", txt(l.ago(last.issued_at, d.now)))]))
                                @match last.ok { Some(true) => { " · " (l.t("actions.done")) } Some(false) => { " · " (l.t("actions.declined")) } None => {} }
                            }
                        }
                        p { (l.t("actions.note")) }
                    }
                    section.kq-card aria-labelledby="cant" {
                        h2 #cant { (l.t("cant.title")) }
                        @match report {
                            None => { p { (l.t("cant.none_yet")) } }
                            Some(r) => {
                                @if unknowns.is_empty() {
                                    p { (l.f("cant.all_ran", &[("n", &r.runs.len())])) }
                                } @else {
                                    ul { @for f in unknowns.iter().take(8) { li { (bdi(&f.summary)) " " span.rs-mono.rs-muted dir="ltr" { "(" (f.check_id) ")" } } } }
                                    @if !r.elevated { p { (l.t("cant.not_elevated")) } }
                                }
                                span.fl-stamp {
                                    (l.m("cant.last_run", &[
                                        ("time", utc(r.started_at)),
                                        ("n", txt(r.runs.len() - unknowns.iter().map(|f| f.check_id.as_str()).collect::<std::collections::BTreeSet<_>>().len())),
                                        ("total", txt(r.runs.len())),
                                    ]))
                                }
                            }
                        }
                    }
                    section.kq-card aria-labelledby="notify" {
                        h2 #notify { (l.t("notify.title")) }
                        @if let Some(target) = &d.webhook {
                            p { (l.m("notify.on", &[("target", html! { span.rs-mono dir="ltr" { (target) } })])) }
                        } @else {
                            p { (l.m("notify.off", &[("flag", html! { span.rs-mono dir="ltr" { "--webhook-url" } })])) }
                        }
                        @if let Some((at, text)) = &m.last_notice {
                            span.fl-stamp { (l.m("notify.last_sent", &[("time", utc(*at)), ("text", bdi(text))])) }
                        }
                    }
                    section.kq-card aria-labelledby="owner" {
                        h2 #owner { (l.t("owner.title")) }
                        form method="post" action=(format!("/machines/{}/owner", m.id)) {
                            input type="hidden" name="csrf" value=(c.csrf);
                            label.fl-field { (l.t("owner.field"))
                                input.fl-input type="text" name="owner" maxlength="80" dir="auto" value=(m.owner.as_deref().unwrap_or(""));
                            }
                            button.rs-btn type="submit" { (l.t("owner.save")) }
                        }
                    }
                    section.kq-card aria-labelledby="facts" {
                        h2 #facts { (l.t("facts.title")) }
                        dl.kq-kv {
                            dt { (l.t("facts.system")) } dd { (bdi(format!("{} {}", m.platform.name, m.platform.version))) }
                            dt { (l.t("facts.role")) } dd { (l.t(role_key(m.platform.edition))) }
                            dt { (l.t("facts.agent")) } dd dir="ltr" { "khandaq-agent " (m.agent_version) }
                            dt { (l.t("facts.rights")) } dd { @match report { Some(r) if r.elevated => { (l.t("rights.admin")) } Some(_) => { (l.t("rights.standard")) } None => { "—" } } }
                            dt { (l.t("facts.enrolled")) } dd { (ltr(l.date(m.enrolled_at))) }
                            dt { (l.t("facts.id")) } dd { (ltr(&m.id)) }
                            dt { (l.t("facts.key")) } dd { @if let Some(r) = m.revoked_at { (l.m("key.revoked", &[("date", ltr(l.date(r)))])) } @else { (l.t("key.active")) } }
                        }
                        @if m.revoked_at.is_none() {
                            form method="post" action=(format!("/machines/{}/revoke", m.id)) {
                                input type="hidden" name="csrf" value=(c.csrf);
                                button.rs-btn.rs-btn-danger type="submit" { (l.t("facts.revoke")) }
                            }
                            p { (l.t("facts.revoke_note")) }
                        }
                    }
                }
            }
        },
    )
}

// ---------- enrollment tokens ----------

pub struct NewToken {
    pub token: String,
    pub label: String,
}

pub struct TokensPage<'a> {
    pub now: UtcTimestamp,
    pub tokens: &'a [TokenRow],
    pub created: Option<NewToken>,
    pub error: Option<&'a str>,
    pub fingerprint: &'a str,
    pub public_url: Option<&'a str>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenState {
    Revoked,
    UsedUp,
    Expired,
    Active,
}

fn token_state(t: &TokenRow, now: UtcTimestamp) -> TokenState {
    if t.revoked_at.is_some() {
        TokenState::Revoked
    } else if t.uses >= t.max_uses {
        TokenState::UsedUp
    } else if t.expires_at <= now {
        TokenState::Expired
    } else {
        TokenState::Active
    }
}

fn token_word(l: Lang, s: TokenState) -> (&'static str, &'static str) {
    match s {
        TokenState::Revoked => ("info", l.t("token.revoked")),
        TokenState::UsedUp => ("info", l.t("token.used_up")),
        TokenState::Expired => ("info", l.t("token.expired")),
        TokenState::Active => ("ok", l.t("token.active")),
    }
}

pub fn tokens(c: &Chrome<'_>, p: &TokensPage<'_>) -> Html {
    let l = c.lang;
    layout(
        l.t("tokens.title"),
        c,
        html! {
            section.fl-headline {
                h1.fl-h1 { (l.t("tokens.title")) }
                p.fl-lede { (l.t("tokens.lede")) }
            }
            section.kq-card.fl-card aria-labelledby="new" {
                div.fl-card-head { h2 #new { (l.t("tokens.create_title")) } span.sub { (l.t("tokens.create_sub")) } }
                @if let Some(e) = p.error { div.fl-card-body { p.fl-error role="alert" { (glyph("warn")) (e) } } }
                @if let Some(t) = &p.created {
                    div.fl-secret role="status" {
                        span { (l.m("tokens.created", &[("label", html! { strong { bdi { (t.label) } } })])) }
                        code dir="ltr" { (t.token) }
                        span.fl-sub {
                            @if let Some(u) = p.public_url { (l.m("tokens.on_machine_url", &[("url", html! { span.rs-mono dir="ltr" { (u) } })])) }
                            @else { (l.t("tokens.on_machine")) }
                        }
                    }
                }
                form.fl-form method="post" action="/tokens" {
                    input type="hidden" name="csrf" value=(c.csrf);
                    label.fl-field { (l.t("tokens.label")) input.fl-input.w-label type="text" name="label" required maxlength="80" dir="auto" placeholder=(l.t("tokens.label_ph")); }
                    label.fl-field { (l.t("tokens.uses")) input.fl-input.w-num type="number" name="uses" min="1" max="1000" value="1" required dir="ltr"; }
                    label.fl-field { (l.t("tokens.hours")) input.fl-input.w-num type="number" name="hours" min="1" max="720" value="24" required dir="ltr"; }
                    button.rs-btn.rs-btn-primary.kq-btn-lg type="submit" { (l.t("tokens.create")) }
                }
                div.fl-card-body {
                    p { (l.t("tokens.fingerprint")) }
                    p.rs-mono dir="ltr" { (p.fingerprint) }
                }
            }
            section.kq-card.fl-card aria-labelledby="list" {
                div.fl-card-head { h2 #list { (l.t("tokens.list")) } span.sub { (l.t("tokens.newest")) } }
                div.fl-scroll {
                    table.fl-table.w860 aria-labelledby="list" {
                        thead { tr {
                            th.rs-micro scope="col" { (l.t("col.label")) }
                            th.rs-micro scope="col" { (l.t("col.state")) }
                            th.rs-micro.end scope="col" { (l.t("col.used")) }
                            th.rs-micro scope="col" { (l.t("col.expires_utc")) }
                            th.rs-micro scope="col" { (l.t("col.created")) }
                            th.rs-micro.end scope="col" { (l.t("col.action")) }
                        } }
                        tbody {
                            @if p.tokens.is_empty() { tr { td.empty colspan="6" { (l.t("tokens.none")) } } }
                            @for t in p.tokens {
                                @let state = token_state(t, p.now);
                                @let (g, w) = token_word(l, state);
                                tr {
                                    td.strong { (bdi(&t.label)) }
                                    td.nowrap { span.fl-inline { (glyph(g)) (w) } }
                                    td.num { (l.f("common.n_of_m", &[("n", &t.uses), ("m", &t.max_uses)])) }
                                    td.time { (ltr(l.datetime(t.expires_at))) }
                                    td.nowrap.muted { (bdi(&t.created_by)) " · " (ltr(l.date(t.created_at))) }
                                    td.end {
                                        @if state == TokenState::Active {
                                            form method="post" action=(format!("/tokens/{}/revoke", t.id)) {
                                                input type="hidden" name="csrf" value=(c.csrf);
                                                button.rs-btn.rs-btn-danger type="submit" { (l.t("tokens.revoke")) }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::Domain;

    fn chrome(lang: Lang) -> Chrome<'static> {
        Chrome { admin: "amr", csrf: "t", nav: Nav::Overview, stale: 2, search: "", lang }
    }

    #[test]
    fn the_brand_shows_one_name_in_the_page_language() {
        for lang in Lang::ALL {
            let html = message(&chrome(lang), "t", "b").into_string();
            let (latin, arabic) = (html.contains(">Al-Khandaq<"), html.contains(">الخندق<"));
            if lang.is_rtl() {
                assert!(arabic && !latin, "{lang:?}: {html}");
            } else {
                assert!(latin && !arabic, "{lang:?}: {html}");
            }
        }
    }

    #[test]
    fn percent_encoding() {
        assert_eq!(enc("LAP 014&x=<"), "LAP%20014%26x%3D%3C");
    }

    #[test]
    fn values_are_escaped() {
        let c = Chrome { admin: "amr", csrf: "t", nav: Nav::Overview, stale: 0, search: "\"><script>", lang: Lang::En };
        let html = message(&c, "<b>x</b>", "y").into_string();
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;b&gt;x&lt;/b&gt;"));
        assert!(!html.contains("style="), "CSP forbids inline styles");
        assert!(html.starts_with("<!DOCTYPE html><html"), "standards mode");
    }

    #[test]
    fn every_page_has_one_main_landmark_and_a_skip_link_first() {
        for lang in Lang::ALL {
            let pages = [message(&chrome(lang), "t", "b").into_string(), login_page(lang, "t", None).into_string()];
            for html in pages {
                assert_eq!(html.matches("<main").count(), 1, "{html}");
                assert!(html.contains("<main") && html.contains("id=\"main\""), "{html}");
                let body = html.split_once("<body>").expect("body").1;
                assert!(body.starts_with("<a class=\"skip-link\" href=\"#main\">"), "skip link first: {body}");
                assert!(body.contains(lang.t("a11y.skip")));
            }
        }
    }

    #[test]
    fn domains_cover_strata() {
        assert_eq!(STRATA.len(), 4);
        assert!(STRATA.contains(&Domain::Hardware));
    }

    #[test]
    fn pages_declare_language_and_direction() {
        for (l, head) in [
            (Lang::En, r#"<html lang="en" dir="ltr">"#),
            (Lang::Ps, r#"<html lang="ps" dir="rtl">"#),
            (Lang::FaAf, r#"<html lang="fa-AF" dir="rtl">"#),
        ] {
            let page = message(&chrome(l), "x", "y").into_string();
            assert!(page.contains(head), "{}: {}", l.code(), &page[..80]);
            let login = login_page(l, "kql_x", None).into_string();
            assert!(login.contains(head));
            assert!(login.contains(l.t("login.heading")));
            // The brand lockup never flips.
            assert!(page.contains(r#"<div class="rs-brand" dir="ltr">"#));
        }
    }

    #[test]
    fn footer_carries_the_endorsement_in_each_language() {
        for l in Lang::ALL {
            for page in [message(&chrome(l), "x", "y").into_string(), login_page(l, "kql_x", None).into_string()] {
                let foot = &page[page.find("<footer").expect("footer")..];
                assert!(foot.contains(l.endorsement()), "{}", l.code());
                assert!(foot.contains(l.copyright()), "{}", l.code());
                assert!(foot.contains(r#"href="https://akhundbaba.af" rel="noopener" target="_blank""#));
                // Inline one-ink mark: decoration, no role or title, no external fetch.
                assert!(foot.contains(r#"aria-hidden="true" focusable="false""#));
                assert!(foot.contains(r#"fill="currentColor""#));
                assert!(foot.contains(r#"width="90""#));
                assert!(!foot.contains("<title") && !foot.contains("role=\"img\"") && !foot.contains("<img"));
                assert!(!foot.contains("Ltd") && !foot.contains("LLC"));
            }
        }
        let fa = message(&chrome(Lang::FaAf), "x", "y").into_string();
        assert!(fa.contains("محصولی از آخند بابا") && fa.contains("© ۲۰۲۶ آخند بابا"));
        let ps = login_page(Lang::Ps, "kql_x", None).into_string();
        assert!(ps.contains("د آخند بابا محصول"));
        let en = message(&chrome(Lang::En), "x", "y").into_string();
        assert!(en.contains("A product of Akhund Baba") && en.contains("© 2026 Akhund Baba"));
    }

    #[test]
    fn translated_chrome_has_no_english_left() {
        let ps = message(&chrome(Lang::Ps), "x", "y").into_string();
        for english in ["Overview", "Machines", "Problems", "Sign out", "Find a machine", "haven't reported"] {
            assert!(!ps.contains(english), "Pashto page still says {english:?}");
        }
        let fa = account(&chrome(Lang::FaAf), Some(Lang::FaAf), None).into_string();
        assert!(fa.contains(r#"value="fa-AF" checked"#));
        assert!(fa.contains("پښتو") && fa.contains("English") && fa.contains("دری"));
    }
}
