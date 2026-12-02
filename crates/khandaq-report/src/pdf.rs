//! A plain A4 PDF of the evidence with the standard Helvetica fonts (no
//! embedded font, so the file stays small). Text outside Latin-1 is shown as
//! `?`: finding text is English; a host name in another script is still
//! exact in the signed JSON and HTML formats.

use khandaq_core::Status;
use khandaq_core::controls::ControlState;
use pdf_writer::{Content, Finish, Name, Pdf, Rect, Ref, Str};

use crate::{DISCLAIMER, Evidence, outcome_text, severity_text, state_text, status_text, ts, verdict_text};

const W: f32 = 595.0;
const H: f32 = 842.0;
const MARGIN: f32 = 50.0;
const BOTTOM: f32 = 60.0;

#[derive(Clone, Copy)]
enum Font {
    Regular,
    Bold,
}

#[derive(Clone, Copy)]
enum Colour {
    Text,
    Muted,
    Fail,
    Warn,
    Pass,
}

impl Colour {
    fn rgb(self) -> (f32, f32, f32) {
        match self {
            Colour::Text => (0.11, 0.12, 0.14),
            Colour::Muted => (0.34, 0.38, 0.42),
            Colour::Fail => (0.71, 0.14, 0.09),
            Colour::Warn => (0.71, 0.28, 0.03),
            Colour::Pass => (0.03, 0.46, 0.28),
        }
    }
}

/// Latin-1 (WinAnsi for these code points) bytes; anything else is `?`.
fn latin1(s: &str) -> Vec<u8> {
    s.chars()
        .map(|c| match c {
            '\u{20}'..='\u{7e}' | '\u{a0}'..='\u{ff}' => c as u8,
            '\u{25c6}' => b'*',
            '\u{2013}' | '\u{2014}' => b'-',
            '\u{2018}' | '\u{2019}' => b'\'',
            '\u{201c}' | '\u{201d}' => b'"',
            _ => b'?',
        })
        .collect()
}

/// Rough Helvetica advance width in points; wide enough never to overflow.
fn width(s: &str, size: f32, font: Font) -> f32 {
    let per: f32 = s
        .chars()
        .map(|c| match c {
            'i' | 'j' | 'l' | '.' | ',' | ':' | ';' | '\'' | '|' | '!' => 0.28,
            'f' | 't' | 'r' | 'I' | ' ' | '(' | ')' | '[' | ']' | '-' | '/' => 0.36,
            'm' | 'w' | 'M' | 'W' => 0.86,
            'A'..='Z' => 0.69,
            '0'..='9' => 0.56,
            _ => 0.56,
        })
        .sum();
    per * size * if matches!(font, Font::Bold) { 1.06 } else { 1.0 }
}

fn wrap(s: &str, max: f32, size: f32, font: Font) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in s.split_whitespace() {
        let candidate = if line.is_empty() { word.to_owned() } else { format!("{line} {word}") };
        if width(&candidate, size, font) <= max || line.is_empty() {
            line = candidate;
            // A single word longer than the line: cut it.
            while width(&line, size, font) > max && line.chars().count() > 1 {
                let mut cut = line.len();
                while width(&line[..cut], size, font) > max {
                    cut = line[..cut].char_indices().last().map_or(0, |(i, _)| i);
                }
                if cut == 0 {
                    break;
                }
                lines.push(line[..cut].to_owned());
                line = line[cut..].to_owned();
            }
        } else {
            lines.push(std::mem::take(&mut line));
            line = word.to_owned();
        }
    }
    if !line.is_empty() || lines.is_empty() {
        lines.push(line);
    }
    lines
}

struct Writer {
    pages: Vec<Content>,
    y: f32,
}

impl Writer {
    fn new() -> Self {
        let mut w = Self { pages: Vec::new(), y: 0.0 };
        w.new_page();
        w
    }

    fn new_page(&mut self) {
        self.pages.push(Content::new());
        self.y = H - MARGIN;
    }

    fn need(&mut self, height: f32) {
        if self.y - height < BOTTOM {
            self.new_page();
        }
    }

    fn text_at(&mut self, x: f32, y: f32, s: &str, size: f32, font: Font, colour: Colour) {
        let (r, g, b) = colour.rgb();
        let c = self.pages.last_mut().expect("a page");
        c.set_fill_rgb(r, g, b);
        c.begin_text();
        c.set_font(Name(if matches!(font, Font::Bold) { b"F2" } else { b"F1" }), size);
        c.next_line(x, y);
        c.show(Str(&latin1(s)));
        c.end_text();
    }

    /// A wrapped paragraph starting at `x`, `max` wide.
    fn para(&mut self, x: f32, max: f32, s: &str, size: f32, font: Font, colour: Colour) {
        let lead = size * 1.3;
        for line in wrap(s, max, size, font) {
            self.need(lead);
            self.y -= lead;
            let y = self.y;
            self.text_at(x, y, &line, size, font, colour);
        }
    }

    fn heading(&mut self, s: &str) {
        self.need(40.0);
        self.y -= 14.0;
        self.para(MARGIN, W - 2.0 * MARGIN, s, 13.0, Font::Bold, Colour::Text);
        let y = self.y - 4.0;
        let c = self.pages.last_mut().expect("a page");
        c.set_stroke_rgb(0.82, 0.84, 0.87);
        c.set_line_width(0.6);
        c.move_to(MARGIN, y);
        c.line_to(W - MARGIN, y);
        c.stroke();
        self.y -= 6.0;
    }

    /// A row of cells: (x, width, text, font, colour); wraps each cell.
    fn row(&mut self, cells: &[(f32, f32, &str, Font, Colour)], size: f32) {
        let lead = size * 1.3;
        let wrapped: Vec<Vec<String>> = cells.iter().map(|(_, w, t, f, _)| wrap(t, *w - 4.0, size, *f)).collect();
        let lines = wrapped.iter().map(Vec::len).max().unwrap_or(1);
        self.need(lead * lines as f32 + 3.0);
        let top = self.y;
        for (cell, text) in cells.iter().zip(&wrapped) {
            for (i, line) in text.iter().enumerate() {
                self.text_at(MARGIN + cell.0, top - lead * (i as f32 + 1.0), line, size, cell.3, cell.4);
            }
        }
        self.y = top - lead * lines as f32 - 3.0;
    }
}

fn status_colour(s: Status) -> Colour {
    match s {
        Status::Fail => Colour::Fail,
        Status::Warn => Colour::Warn,
        Status::Pass => Colour::Pass,
        _ => Colour::Muted,
    }
}

pub fn render(e: &Evidence) -> Vec<u8> {
    let mut w = Writer::new();
    let full = W - 2.0 * MARGIN;
    w.para(MARGIN, full, "Al-Khandaq compliance evidence", 20.0, Font::Bold, Colour::Text);
    w.y -= 6.0;
    let s = &e.score;
    let facts: Vec<(&str, String)> = vec![
        ("Host", e.host.clone()),
        ("Install id", e.install_id.clone().unwrap_or_else(|| "-".into())),
        ("Platform", e.platform.clone()),
        ("Report generated", ts(e.generated_at)),
        ("Scan started", ts(e.scan_started_at)),
        ("Score", format!("{}/100", s.value)),
        ("Verdict", verdict_text(s.verdict).into()),
        (
            "Findings",
            format!(
                "{} problems ({} failed, {} warnings), {} passed, {} could not run, {} accepted",
                s.problems, s.failed, s.warnings, s.passed, s.unknown, s.accepted
            ),
        ),
        ("Agent version", e.agent_version.clone()),
        ("Scan elevated", if e.elevated { "yes".into() } else { "no".into() }),
        ("Licensed to", e.licensee.clone().unwrap_or_else(|| "-".into())),
    ];
    let mut facts = facts;
    if e.limited_view {
        facts.push(("View", super::LIMITED_NOTE.into()));
    }
    if let Some(why) = super::score_why(&e.score) {
        facts.push(("Score because", why));
    }
    for (k, v) in &facts {
        let colour = if *k == "Verdict" {
            match s.verdict {
                khandaq_core::Verdict::Safe => Colour::Pass,
                khandaq_core::Verdict::Critical => Colour::Fail,
                _ => Colour::Warn,
            }
        } else {
            Colour::Text
        };
        w.row(&[(0.0, 130.0, k, Font::Regular, Colour::Muted), (130.0, full - 130.0, v, Font::Bold, colour)], 10.0);
    }
    w.y -= 4.0;
    w.para(MARGIN, full, DISCLAIMER, 8.5, Font::Regular, Colour::Muted);

    w.heading("Framework coverage");
    for fw in &e.frameworks {
        w.row(
            &[
                (0.0, 230.0, fw.title, Font::Bold, Colour::Text),
                (
                    230.0,
                    full - 230.0,
                    &format!("{} of {} controls assessed, {} aligned", fw.assessed, fw.controls.len(), fw.aligned),
                    Font::Regular,
                    Colour::Text,
                ),
            ],
            10.0,
        );
        for c in fw.controls.iter().filter(|c| c.state != ControlState::NotAssessed) {
            let colour = match c.state {
                ControlState::Failing => Colour::Fail,
                ControlState::Attention => Colour::Warn,
                ControlState::Aligned => Colour::Pass,
                _ => Colour::Muted,
            };
            w.row(
                &[
                    (12.0, 60.0, c.id, Font::Regular, Colour::Text),
                    (72.0, 200.0, c.topic, Font::Regular, Colour::Text),
                    (272.0, 90.0, state_text(c.state), Font::Bold, colour),
                    (362.0, full - 362.0, &c.checks.join(", "), Font::Regular, Colour::Muted),
                ],
                8.5,
            );
        }
        w.y -= 4.0;
    }

    w.heading("Problems");
    let problems: Vec<_> = e.findings.iter().filter(|f| matches!(f.status, Status::Fail | Status::Warn | Status::Error)).collect();
    if problems.is_empty() {
        w.para(MARGIN, full, "None.", 10.0, Font::Regular, Colour::Muted);
    }
    for f in problems {
        let status = format!("{}{}", status_text(f.status), if f.accepted { " *" } else { "" });
        w.row(
            &[
                (0.0, 70.0, &status, Font::Bold, status_colour(f.status)),
                (70.0, 50.0, severity_text(f.severity), Font::Regular, Colour::Text),
                (120.0, full - 120.0, &f.summary, Font::Regular, Colour::Text),
            ],
            9.5,
        );
        let mut refs = f.controls.clone();
        refs.extend(f.essential_eight.iter().map(|x| format!("E8 {x}")));
        refs.extend(f.attack.iter().map(|x| format!("ATT&CK {x}")));
        let detail = format!("{}  |  {}", f.check_id, if refs.is_empty() { "no framework reference".into() } else { refs.join(", ") });
        w.row(&[(120.0, full - 120.0, &detail, Font::Regular, Colour::Muted)], 8.0);
        if let Some(r) = &f.remediation {
            w.row(&[(120.0, full - 120.0, &format!("Fix: {r}"), Font::Regular, Colour::Muted)], 8.0);
        }
        w.y -= 2.0;
    }
    w.para(MARGIN, full, "* accepted risk: does not lower the score (see Accepted risks).", 8.0, Font::Regular, Colour::Muted);

    w.heading("Accepted risks");
    if e.accepted_risks.is_empty() {
        w.para(MARGIN, full, "None.", 10.0, Font::Regular, Colour::Muted);
    }
    for a in &e.accepted_risks {
        let expiry = match (a.expires_on, a.expired) {
            (None, _) => "no expiry".to_string(),
            (Some(d), true) => format!("lapsed {d}"),
            (Some(d), false) => format!("expires {d}"),
        };
        let item = format!("{}{}", a.check_id, a.subject.as_deref().map(|s| format!(" ({s})")).unwrap_or_default());
        w.row(
            &[
                (0.0, 190.0, &item, Font::Regular, Colour::Text),
                (190.0, 120.0, &a.approved_by, Font::Regular, Colour::Text),
                (310.0, 90.0, &expiry, Font::Bold, if a.expired { Colour::Fail } else { Colour::Text }),
                (400.0, full - 400.0, a.note.as_deref().unwrap_or(""), Font::Regular, Colour::Muted),
            ],
            9.0,
        );
    }

    w.heading("Fixes applied");
    if e.fixes.is_empty() {
        w.para(MARGIN, full, "None in the audit log.", 10.0, Font::Regular, Colour::Muted);
    }
    for x in &e.fixes {
        let result = format!("{}{}", outcome_text(x.status), if x.reboot_required { ", restart needed" } else { "" });
        w.row(
            &[
                (0.0, 115.0, &ts(x.finished_at), Font::Regular, Colour::Muted),
                (115.0, 170.0, &x.action_id, Font::Regular, Colour::Text),
                (285.0, 110.0, &result, Font::Regular, Colour::Text),
                (395.0, full - 395.0, &x.approved_by, Font::Regular, Colour::Text),
            ],
            9.0,
        );
    }

    w.heading("Checks that passed");
    let passed: Vec<String> =
        e.findings.iter().filter(|f| f.status == Status::Pass).map(|f| format!("{} ({})", f.check_title, f.check_id)).collect();
    let mut seen = std::collections::BTreeSet::new();
    let passed: Vec<&String> = passed.iter().filter(|p| seen.insert(p.as_str())).collect();
    if passed.is_empty() {
        w.para(MARGIN, full, "None.", 10.0, Font::Regular, Colour::Muted);
    }
    for p in passed {
        w.row(&[(0.0, full, p, Font::Regular, Colour::Text)], 8.5);
    }

    // Footers once the page count is known.
    let n = w.pages.len();
    let footer_left = format!("Al-Khandaq {} | {} | {}", e.agent_version, e.host, ts(e.generated_at));
    for i in 0..n {
        let (r, g, b) = Colour::Muted.rgb();
        let c = &mut w.pages[i];
        c.set_fill_rgb(r, g, b);
        c.begin_text();
        c.set_font(Name(b"F1"), 8.0);
        c.next_line(MARGIN, 30.0);
        c.show(Str(&latin1(&footer_left)));
        c.end_text();
        let page = format!("Page {} of {n}", i + 1);
        c.begin_text();
        c.set_font(Name(b"F1"), 8.0);
        c.next_line(W - MARGIN - width(&page, 8.0, Font::Regular), 30.0);
        c.show(Str(page.as_bytes()));
        c.end_text();
    }

    let mut pdf = Pdf::new();
    let catalog = Ref::new(1);
    let tree = Ref::new(2);
    let regular = Ref::new(3);
    let bold = Ref::new(4);
    let info = Ref::new(5);
    let first_page = 10;
    let page_ids: Vec<Ref> = (0..n).map(|i| Ref::new(first_page + 2 * i as i32)).collect();
    pdf.catalog(catalog).pages(tree);
    pdf.pages(tree).kids(page_ids.iter().copied()).count(n as i32);
    pdf.type1_font(regular).base_font(Name(b"Helvetica")).encoding_predefined(Name(b"WinAnsiEncoding"));
    pdf.type1_font(bold).base_font(Name(b"Helvetica-Bold")).encoding_predefined(Name(b"WinAnsiEncoding"));
    {
        let mut di = pdf.document_info(info);
        di.title(pdf_writer::TextStr(&format!("Al-Khandaq compliance evidence: {}", e.host)));
        di.producer(pdf_writer::TextStr(&format!("khandaq-agent {}", e.agent_version)));
        let t = e.generated_at;

        di.creation_date(
            pdf_writer::Date::new(t.naive_utc().year() as u16)
                .month(t.naive_utc().month() as u8)
                .day(t.naive_utc().day() as u8)
                .hour(t.naive_utc().hour() as u8)
                .minute(t.naive_utc().minute() as u8)
                .second(t.naive_utc().second() as u8)
                .utc_offset_hour(0)
                .utc_offset_minute(0),
        );
        di.finish();
    }
    for (i, content) in w.pages.into_iter().enumerate() {
        let page_id = page_ids[i];
        let content_id = Ref::new(page_id.get() + 1);
        {
            let mut page = pdf.page(page_id);
            page.media_box(Rect::new(0.0, 0.0, W, H));
            page.parent(tree);
            page.contents(content_id);
            let mut res = page.resources();
            let mut fonts = res.fonts();
            fonts.pair(Name(b"F1"), regular);
            fonts.pair(Name(b"F2"), bold);
        }
        pdf.stream(content_id, &content.finish());
    }
    pdf.set_file_id((e.generated_at.timestamp().to_be_bytes().to_vec(), e.host.as_bytes().to_vec()));
    pdf.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapping_and_latin1() {
        let lines = wrap("the quick brown fox jumps over the lazy dog again and again", 80.0, 10.0, Font::Regular);
        assert!(lines.len() > 2 && lines.iter().all(|l| width(l, 10.0, Font::Regular) <= 80.0));
        let long = wrap(&"x".repeat(300), 100.0, 10.0, Font::Regular);
        assert!(long.len() > 3, "a very long word is cut");
        assert_eq!(latin1("Café ◆ کابل"), b"Caf\xe9 * ????".to_vec());
    }

    #[test]
    fn pdf_has_pages_and_text() {
        let e = crate::tests::sample();
        let bytes = render(&e);
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.starts_with("%PDF-"));
        assert!(text.contains("/Helvetica-Bold") && text.contains("/Type /Pages"));
        assert!(text.contains("WS-042"), "the host is in the document info");
    }
}
