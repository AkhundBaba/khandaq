//! Renders a `Report` as a small self-contained HTML page for "Open last report".

use std::fmt::Write;

use khandaq_core::{Report, Severity, Status, Verdict};

use crate::i18n::{Lang, t, tf};

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// (label key, CSS class) for a status.
fn status_label(s: Status) -> (&'static str, &'static str) {
    match s {
        Status::Fail => ("status.fail", "fail"),
        Status::Warn => ("status.warn", "warn"),
        Status::Pass => ("status.pass", "pass"),
        Status::Error => ("status.unknown", "err"),
        Status::NotApplicable => ("status.na", "na"),
    }
}

fn severity_key(s: Severity) -> &'static str {
    match s {
        Severity::Info => "severity.info",
        Severity::Low => "severity.low",
        Severity::Medium => "severity.medium",
        Severity::High => "severity.high",
        Severity::Critical => "severity.critical",
    }
}

pub fn verdict_key(v: Verdict) -> &'static str {
    match v {
        Verdict::Safe => "verdict.safe",
        Verdict::AtRisk => "verdict.at_risk",
        Verdict::Critical => "verdict.critical",
        Verdict::Incomplete => "verdict.incomplete",
    }
}

/// Font stack and size: Arabic script needs a Naskh face, at least 15px, and
/// no letter-spacing or italics (they break the joins).
fn font(lang: Lang) -> &'static str {
    if lang.is_rtl() { "16px/1.7 'Noto Naskh Arabic','Segoe UI',Tahoma,sans-serif" } else { "14px system-ui,sans-serif" }
}

pub fn render(report: &Report, lang: Lang) -> String {
    let s = &report.score;
    let mut findings: Vec<_> = report.findings().collect();
    let order = |st: Status| match st {
        Status::Fail => 0,
        Status::Warn => 1,
        Status::Error => 2,
        Status::Pass => 3,
        Status::NotApplicable => 4,
    };
    findings.sort_by(|a, b| order(a.status).cmp(&order(b.status)).then(b.severity.cmp(&a.severity)).then(a.check_id.cmp(&b.check_id)));

    let mut rows = String::new();
    for f in findings {
        let (label, class) = status_label(f.status);
        let label = t(lang, label);
        let mut detail = String::new();
        for (k, v) in &f.evidence {
            let _ = write!(detail, "<div class=ev>{}: {}</div>", esc(k), esc(v));
        }
        if let Some(fix) = &f.remediation {
            let _ = write!(detail, "<div class=fix>{}</div>", esc(&tf(lang, "report.fix", &[("fix", fix)])));
        }
        let _ = write!(
            rows,
            "<tr><td class={class}>{label}</td><td>{}</td><td><code dir=ltr>{}</code></td><td>{}{detail}</td></tr>",
            t(lang, severity_key(f.severity)),
            esc(&f.check_id),
            esc(&f.summary)
        );
    }

    let verdict = t(lang, verdict_key(s.verdict));
    let mut heading = tf(lang, "report.heading", &[("score", &s.value), ("verdict", &verdict)]);
    if s.accepted > 0 {
        heading = format!("{heading} · {}", tf(lang, "tray.accepted", &[("n", &s.accepted)]));
    }
    let started = report.started_at.strftime("%Y-%m-%d %H:%M UTC").to_string();
    let elevated = t(lang, if report.elevated { "report.elevated" } else { "report.not_elevated" });
    let summary = tf(
        lang,
        "report.summary",
        &[
            ("failed", &s.failed),
            ("warnings", &s.warnings),
            ("passed", &s.passed),
            ("unknown", &s.unknown),
            ("started", &started),
            ("elevated", &elevated),
        ],
    );
    format!(
        r#"<!doctype html><html lang={lang_code} dir={dir}><head><meta charset=utf-8><title>{title}</title><style>
body{{font:{font};margin:24px;color:#222;background:#fff}}
table{{border-collapse:collapse;inline-size:100%}}td,th{{padding-block:6px;padding-inline:8px;border-block-end:1px solid #ddd;text-align:start;vertical-align:top}}
.fail{{color:#d1242f;font-weight:600}}.warn{{color:#b07800;font-weight:600}}.pass{{color:#2ea043}}.err,.na{{color:#777}}
.ev{{color:#555;font-size:{small}}}.fix{{color:#0a58ca;font-size:{small}}}
</style></head><body>
<h1>{heading}</h1>
<p>{summary}</p>
<table><tr><th>{c_status}</th><th>{c_severity}</th><th>{c_check}</th><th>{c_finding}</th></tr>{rows}</table>
</body></html>
"#,
        lang_code = lang.code(),
        dir = if lang.is_rtl() { "rtl" } else { "ltr" },
        title = esc(t(lang, "report.title")),
        font = font(lang),
        small = if lang.is_rtl() { "15px" } else { "12px" },
        heading = esc(&heading),
        summary = esc(&summary),
        c_status = t(lang, "report.col_status"),
        c_severity = t(lang, "report.col_severity"),
        c_check = t(lang, "report.col_check"),
        c_finding = t(lang, "report.col_finding"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use khandaq_core::{CheckRun, Domain, Finding, Severity, score};

    #[test]
    fn escapes_untrusted_text() {
        let f =
            Finding::new("x.y", Domain::Software, Severity::High, Status::Fail, "<script>alert(1)</script>").evidence("path", "C:\\a&b\"");
        let report = Report {
            started_at: khandaq_time::UtcTimestamp::now(),
            duration_ms: 1,
            elevated: false,
            platform: khandaq_core::PlatformInfo::detect(),
            score: score::compute([&f]),
            runs: vec![CheckRun { check_id: "x.y".into(), title: "x".into(), duration_ms: 1, findings: vec![f] }],
        };
        let html = render(&report, Lang::En);
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("C:\\a&amp;b&quot;"));
        assert!(html.contains("<td class=fail>FAIL</td>"));
        assert!(html.contains("<html lang=en dir=ltr>"));
        assert!(html.contains("<h1>Score ") && html.contains("<th>Severity</th>"));

        for lang in [Lang::Ps, Lang::FaAf] {
            let html = render(&report, lang);
            assert!(html.contains(&format!("<html lang={} dir=rtl>", lang.code())));
            assert!(html.contains("Noto Naskh Arabic"));
            assert!(!html.contains("letter-spacing") && !html.contains("italic"));
            assert!(html.contains(&format!("<td class=fail>{}</td>", t(lang, "status.fail"))));
            assert!(!html.contains("<script>"));
            let body = html.split("<body>").nth(1).unwrap();
            assert!(!body.contains('{'), "unfilled placeholder: {body}");
        }
    }
}
