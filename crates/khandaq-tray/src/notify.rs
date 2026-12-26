//! Decides when to show a toast. Pure logic over a persisted `NotifyState`.
//!
//! Rules (design board `Notifications.dc.html`, filtered by the person's
//! level in Settings, `khandaq_core::notify_prefs`):
//! - Toast when a problem appears that was not seen in the last
//!   `FORGET_AFTER_DAYS` days: from a scan, or from live monitoring between
//!   scans. `Important` (the default) takes critical and high, `Critical` only
//!   critical, `All` every severity.
//! - Toast when the verdict gets worse ("your score dropped from 86 to 71").
//! - While a critical problem stays open, remind every `REMIND_AFTER_DAYS`:
//!   the first toast may bundle several problems, and the person must not be
//!   left with silence until the forget window runs out.
//! - When the machine is clean (verdict `Safe`, no failures), "Your computer
//!   is safe" at most once per calendar day. `Incomplete` is never called safe.
//! - Snoozed or in quiet hours, everything but critical toasts waits: the
//!   state does not advance, so the toast shows once the hold ends.
//! - A burst becomes one summary: after a problem toast, non-critical ones wait
//!   `COALESCE_SECS`, then one toast names the worst and counts the rest.
//!   Critical toasts never wait.
//! - Every title starts with the state's glyph and word; toast text cannot be
//!   coloured, so the glyph carries the state.

use std::collections::BTreeMap;

use khandaq_core::notify_prefs::Level;
use khandaq_core::{Finding, Report, Severity, Status, Verdict};
use khandaq_time::{Date, UtcTimestamp};
use serde::{Deserialize, Serialize};

use crate::i18n::{Lang, t, tf};

/// A resolved failure is forgotten this many days after it was last seen; if
/// it comes back later it is toasted again.
pub const FORGET_AFTER_DAYS: i64 = 30;
/// Days between reminders while a critical problem stays open.
pub const REMIND_AFTER_DAYS: i64 = 3;
/// A non-critical problem toast waits this long after the previous one.
pub const COALESCE_SECS: i64 = 600;

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct NotifyState {
    pub last_verdict: Option<Verdict>,
    #[serde(default)]
    pub last_score: Option<u8>,
    /// Fingerprint of every problem toasted (or present) recently -> last day seen.
    pub seen_fails: BTreeMap<String, Date>,
    pub last_safe_toast: Option<Date>,
    /// Last day a toast named open critical problems.
    #[serde(default)]
    pub last_critical_toast: Option<Date>,
    /// When the last problem toast was shown, for coalescing bursts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_problem_toast: Option<UtcTimestamp>,
}

/// How loud a toast is: Critical stays on screen until dismissed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Critical,
    Warning,
    Info,
    Safe,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToastMsg {
    pub title: String,
    pub body: String,
    pub kind: Kind,
    /// `alkhandaq:` link opened by a click on the toast itself.
    pub launch: String,
    /// Button label and its `alkhandaq:` link.
    pub buttons: Vec<(String, String)>,
}

/// How long the agent may be unreachable before the tray says protection
/// is off (`KHANDAQ_SILENT_AFTER_SECS` overrides it, for demos and tests).
pub const SILENT_AFTER: std::time::Duration = std::time::Duration::from_secs(5 * 60);

pub fn silent_after() -> std::time::Duration {
    std::env::var("KHANDAQ_SILENT_AFTER_SECS").ok().and_then(|s| s.parse().ok()).map_or(SILENT_AFTER, std::time::Duration::from_secs)
}

/// The agent's reachability over time: one alert per outage that lasts
/// [`silent_after`], and one when it answers again after that.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Silence {
    down_since: Option<std::time::Instant>,
    alerted: bool,
}

/// What [`Silence::observe`] says to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SilenceEvent {
    /// Unreachable for this long: protection is off.
    Down(std::time::Duration),
    /// Reachable again after an alert.
    Back,
}

impl Silence {
    pub fn observe(&mut self, reachable: bool, now: std::time::Instant, after: std::time::Duration) -> Option<SilenceEvent> {
        if reachable {
            let back = std::mem::take(&mut self.alerted);
            self.down_since = None;
            return back.then_some(SilenceEvent::Back);
        }
        let since = *self.down_since.get_or_insert(now);
        let down = now.saturating_duration_since(since);
        if !self.alerted && down >= after {
            self.alerted = true;
            return Some(SilenceEvent::Down(down));
        }
        None
    }

    /// Whether protection is currently reported as off (the Windows tray turns red).
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn alerted(&self) -> bool {
        self.alerted
    }
}

/// The toast for a [`SilenceEvent`]. Clicking it opens the app.
pub fn silence_toast(ev: SilenceEvent, lang: Lang) -> ToastMsg {
    match ev {
        SilenceEvent::Down(d) => ToastMsg {
            title: t(lang, "tray.silent_title").to_string(),
            body: crate::i18n::tf(lang, "tray.silent_body", &[("minutes", &(d.as_secs() / 60).max(1))]),
            kind: Kind::Critical,
            // Home has "Start protection" then.
            launch: "alkhandaq:overview".into(),
            // A Reminder toast (critical) is only shown with an action.
            buttons: vec![(t(lang, "tray.open_app").to_string(), "alkhandaq:overview".into())],
        },
        SilenceEvent::Back => ToastMsg {
            title: t(lang, "tray.silent_back").to_string(),
            body: t(lang, "tray.silent_back_body").to_string(),
            kind: Kind::Info,
            launch: "alkhandaq:overview".into(),
            buttons: Vec::new(),
        },
    }
}

/// What `decide` needs besides the report.
pub struct Context {
    pub now: UtcTimestamp,
    pub today: Date,
    /// Local time, "10:42".
    pub clock: String,
    pub lang: Lang,
    pub level: Level,
    /// Snoozed or in quiet hours: only critical toasts now.
    pub holding: bool,
}

/// Identity of a problem for de-duplication: check and item ([`Finding::identity`]).
/// A warning has its own, so one that becomes a failure is told.
pub fn fingerprint(f: &Finding) -> String {
    let warn = if f.status == Status::Warn { "warn " } else { "" };
    format!("{warn}{}|{}", f.check_id, f.identity())
}

/// Whether `f` was toasted or present lately. States of older versions hold the summary.
fn seen(state: &NotifyState, f: &Finding) -> bool {
    let (now, text) = (fingerprint(f), format!("{}|{}", f.check_id, f.summary));
    state.seen_fails.keys().any(|before| *before == text || khandaq_core::finding::same_problem(before, &now))
}

/// The problems the app lists and counts (`score.counted`): no notes, nothing
/// accepted, each item once. An older agent does not say, so then every one.
fn counted(report: &Report) -> Vec<&Finding> {
    let s = &report.score;
    let old_agent = s.counted.is_empty() && s.failed > 0;
    report.findings().enumerate().filter(|(i, _)| old_agent || s.counted.contains(i)).map(|(_, f)| f).collect()
}

fn glyph(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "⬤",
        Severity::High => "■",
        Severity::Medium | Severity::Low => "▲",
        Severity::Info => "○",
    }
}

fn verdict_glyph(v: Verdict) -> &'static str {
    match v {
        Verdict::Critical => "⬤",
        Verdict::AtRisk => "▲",
        Verdict::Safe => "●",
        Verdict::Incomplete => "○",
    }
}

fn severity_key(sev: Severity) -> &'static str {
    match sev {
        Severity::Critical => "severity.critical",
        Severity::High => "severity.high",
        Severity::Medium => "severity.medium",
        Severity::Low => "severity.low",
        Severity::Info => "severity.info",
    }
}

fn wanted(level: Level, sev: Severity) -> bool {
    match level {
        Level::Critical => sev == Severity::Critical,
        Level::Important => sev >= Severity::High,
        Level::All => sev > Severity::Info,
    }
}

/// Which of a check's problems this is, as 8 hex digits: FNV-1a of its id and
/// its subject (or, without one, its English summary). The page computes the
/// same (`markOf`, ui/js/model.js); it picks a row and proves nothing.
pub fn mark(f: &Finding) -> String {
    let what = f.evidence.get("subject").unwrap_or(&f.summary);
    let hash = format!("{}|{what}", f.check_id).bytes().fold(0x811c_9dc5_u32, |h, b| (h ^ u32::from(b)).wrapping_mul(0x0100_0193));
    format!("{hash:08x}")
}

/// Longest link: Windows hands a protocol no more than 2,083 characters.
pub const MAX_LINK: usize = 1900;

/// `alkhandaq:problems/<check id>~<mark>~<mark>,<check id>~<mark>`: exactly these problems.
pub fn problems_link(problems: &[&Finding]) -> String {
    let mut checks: Vec<(&str, String)> = Vec::new();
    for f in problems {
        match checks.iter_mut().find(|(id, _)| *id == f.check_id) {
            Some((_, marks)) => marks.push_str(&format!("~{}", mark(f))),
            None => checks.push((&f.check_id, format!("~{}", mark(f)))),
        }
    }
    let list: Vec<String> = checks.into_iter().map(|(id, marks)| format!("{id}{marks}")).collect();
    let link = format!("alkhandaq:problems/{}", list.join(","));
    // shortcut: more than about 50 problems at once open the whole list, which then is
    // nearly the same; name them another way if a toast ever has to carry more.
    if link.len() > MAX_LINK { "alkhandaq:findings".into() } else { link }
}

/// Updates `state` for `report` (and the monitor `events` since the last
/// scan) and returns the toast to show, if any. Finding summaries come from
/// the agent and are not translated.
pub fn decide(state: &mut NotifyState, report: &Report, events: &[Finding], cx: &Context) -> Option<ToastMsg> {
    let mut next = state.clone();
    let toast = decide_inner(&mut next, report, events, cx);
    let non_critical = toast.as_ref().is_some_and(|t| t.kind != Kind::Critical);
    let in_burst = state.last_problem_toast.is_some_and(|at| (cx.now - at).num_seconds() < COALESCE_SECS);
    let is_problem = toast.as_ref().is_some_and(|t| t.kind == Kind::Warning);
    if non_critical && (cx.holding || (in_burst && is_problem)) {
        // Held, not dropped: the toast comes back once the hold ends, counting
        // whatever else appeared in the meantime.
        return None;
    }
    if toast.as_ref().is_some_and(|t| matches!(t.kind, Kind::Critical | Kind::Warning)) {
        next.last_problem_toast = Some(cx.now);
    }
    *state = next;
    toast
}

fn decide_inner(state: &mut NotifyState, report: &Report, events: &[Finding], cx: &Context) -> Option<ToastMsg> {
    let (lang, today) = (cx.lang, cx.today);
    let score = &report.score;
    let verdict = score.verdict;

    state.seen_fails.retain(|_, seen| i64::from((today - *seen).get_days()) <= FORGET_AFTER_DAYS);
    let mut fails: Vec<&Finding> = counted(report).into_iter().filter(|f| f.status == Status::Fail).collect();
    let live: Vec<&Finding> = events.iter().filter(|e| matches!(e.status, Status::Fail | Status::Warn)).collect();
    fails.sort_by_key(|f| std::cmp::Reverse(f.severity));
    let mut new: Vec<&Finding> = fails.iter().chain(&live).copied().filter(|f| wanted(cx.level, f.severity) && !seen(state, f)).collect();
    new.sort_by_key(|f| std::cmp::Reverse(f.severity));
    // The agent's new problems are in the report too: each counts once.
    let mut once = std::collections::BTreeSet::new();
    new.retain(|f| once.insert(fingerprint(f)));
    let worsened = match state.last_verdict {
        Some(prev) => verdict.rank() > prev.rank(),
        None => verdict != Verdict::Safe,
    } && (cx.level != Level::Critical || verdict == Verdict::Critical);
    let previous_score = state.last_score;

    for f in fails.iter().chain(&live) {
        state.seen_fails.insert(fingerprint(f), today);
    }
    state.last_verdict = Some(verdict);
    state.last_score = Some(score.value);

    let open_critical: Vec<&Finding> = fails.iter().copied().filter(|f| f.severity == Severity::Critical).collect();
    let toast = if let Some(lead) = new.first() {
        Some(problem_toast(&new, live.iter().any(|e| std::ptr::eq(*e, *lead)), cx))
    } else if worsened {
        Some(verdict_toast(report, previous_score, &live, cx))
    } else if let Some(lead) = open_critical.first()
        && state.last_critical_toast.is_none_or(|d| i64::from((today - d).get_days()) >= REMIND_AFTER_DAYS)
    {
        Some(ToastMsg {
            title: tf(
                lang,
                "notify.title_reminder",
                &[("glyph", &glyph(Severity::Critical)), ("level", &t(lang, "severity.critical")), ("n", &open_critical.len())],
            ),
            body: tf(lang, "notify.body_reminder", &[("summary", &lead.summary)]),
            kind: Kind::Critical,
            launch: problems_link(&open_critical),
            buttons: vec![(t(lang, "notify.see_all").into(), problems_link(&open_critical))],
        })
    } else if verdict == Verdict::Safe && score.failed == 0 && cx.level != Level::Critical && state.last_safe_toast != Some(today) {
        state.last_safe_toast = Some(today);
        Some(ToastMsg {
            title: format!("{} {}", verdict_glyph(Verdict::Safe), t(lang, "notify.title_safe")),
            body: tf(lang, "notify.body_safe_at", &[("passed", &score.passed), ("time", &cx.clock)]),
            kind: Kind::Safe,
            launch: "alkhandaq:overview".into(),
            buttons: Vec::new(),
        })
    } else {
        None
    };
    if toast.as_ref().is_some_and(|t| t.kind == Kind::Critical) {
        state.last_critical_toast = Some(today);
    }
    toast
}

/// A program frozen until a person decides (`khandaq_av::behaviour::ask`).
fn is_question(f: &Finding) -> bool {
    f.check_id == "av.behaviour" && f.evidence.get("response").is_some_and(|r| r == "held")
}

/// "⬤ Critical: WinRAR has a flaw attackers are using". The toast and its button
/// open the problems it counts; one with a fix is opened at its fix.
fn problem_toast(new: &[&Finding], live: bool, cx: &Context) -> ToastMsg {
    let lang = cx.lang;
    let (lead, more) = (new[0], new.len() - 1);
    if is_question(lead) {
        // It opens the question and nothing else: the answer is given in the app.
        let link = problems_link(&[lead]);
        let mut body = tf(lang, "notify.body_held", &[("time", &cx.clock)]);
        if more > 0 {
            body = format!("{body} {}", tf(lang, "notify.body_and_more", &[("n", &more)]));
        }
        return ToastMsg {
            title: tf(
                lang,
                "notify.title_held",
                &[("glyph", &glyph(lead.severity)), ("process", &lead.evidence.get("process").map_or("?", String::as_str))],
            ),
            body,
            kind: Kind::Critical,
            launch: link.clone(),
            buttons: vec![(t(lang, "notify.decide").into(), link)],
        };
    }
    let title = tf(
        lang,
        "notify.title_problem",
        &[("glyph", &glyph(lead.severity)), ("level", &t(lang, severity_key(lead.severity))), ("summary", &lead.summary)],
    );
    let mut body = Vec::new();
    if more > 0 {
        body.push(tf(lang, "notify.body_and_more", &[("n", &more)]));
    }
    body.push(lead.remediation.clone().unwrap_or_else(|| t(lang, "notify.body_fix_hint").into()));
    body.push(tf(lang, if live { "notify.body_event" } else { "notify.body_found" }, &[("time", &cx.clock)]));
    let link = problems_link(new);
    let label = match (more, &lead.fix) {
        (0, Some(_)) => "notify.fix",
        (0, None) => "notify.details",
        _ => "notify.see_all",
    };
    ToastMsg {
        title,
        body: body.join(" "),
        kind: if lead.severity == Severity::Critical { Kind::Critical } else { Kind::Warning },
        launch: link.clone(),
        buttons: vec![(t(lang, label).into(), link)],
    }
}

/// "▲ At risk: your score dropped from 86 to 71", or the first verdict. Opens
/// what is `new` since the last scan; History when nothing is.
fn verdict_toast(report: &Report, previous: Option<u8>, new: &[&Finding], cx: &Context) -> ToastMsg {
    let lang = cx.lang;
    let s = &report.score;
    let word = t(lang, crate::report_html::verdict_key(s.verdict));
    let glyph = verdict_glyph(s.verdict);
    let link = if new.is_empty() { "alkhandaq:history".to_owned() } else { problems_link(new) };
    let title = match previous {
        Some(from) if from > s.value => {
            tf(lang, "notify.title_dropped", &[("glyph", &glyph), ("verdict", &word), ("from", &from), ("to", &s.value)])
        }
        _ => tf(lang, "notify.title_verdict", &[("glyph", &glyph), ("verdict", &word), ("to", &s.value)]),
    };
    let body = if s.verdict == Verdict::Incomplete {
        tf(lang, "notify.body_incomplete", &[("unknown", &s.unknown), ("score", &s.value)])
    } else {
        tf(lang, "notify.body_counts", &[("failed", &s.failed), ("warnings", &s.warnings)])
    };
    ToastMsg {
        title,
        body,
        kind: match s.verdict {
            Verdict::Critical => Kind::Critical,
            Verdict::Incomplete => Kind::Info,
            _ => Kind::Warning,
        },
        launch: link.clone(),
        buttons: vec![(t(lang, "notify.see_changed").into(), link)],
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_silent_agent_alerts_once_per_outage_and_says_when_it_is_back() {
        use super::{Silence, SilenceEvent};
        use std::time::{Duration, Instant};
        let after = Duration::from_secs(300);
        let t0 = Instant::now();
        let mut s = Silence::default();
        assert_eq!(s.observe(true, t0, after), None);
        assert_eq!(s.observe(false, t0 + Duration::from_secs(30), after), None);
        assert_eq!(s.observe(false, t0 + Duration::from_secs(200), after), None, "not yet {after:?}");
        assert_eq!(s.observe(false, t0 + Duration::from_secs(330), after), Some(SilenceEvent::Down(Duration::from_secs(300))));
        assert!(s.alerted());
        assert_eq!(s.observe(false, t0 + Duration::from_secs(900), after), None, "once per outage");
        assert_eq!(s.observe(true, t0 + Duration::from_secs(960), after), Some(SilenceEvent::Back));
        assert_eq!(s.observe(true, t0 + Duration::from_secs(990), after), None);
        // A blip shorter than the threshold says nothing at all.
        assert_eq!(s.observe(false, t0 + Duration::from_secs(1000), after), None);
        assert_eq!(s.observe(true, t0 + Duration::from_secs(1010), after), None);
        let toast = super::silence_toast(SilenceEvent::Down(Duration::from_secs(420)), crate::i18n::Lang::En);
        assert_eq!(toast.title, "Protection is not running");
        assert!(toast.body.contains("7 minutes"), "{}", toast.body);
        assert_eq!(toast.kind, super::Kind::Critical);
    }

    use super::*;
    use khandaq_core::score;
    use khandaq_core::{CheckRun, Domain};
    use khandaq_time::UtcTimestamp;

    fn finding(sev: Severity, st: Status, s: &str) -> Finding {
        Finding::new(format!("t.{s}"), Domain::Os, sev, st, s)
    }

    fn report(findings: &[(Severity, Status, &str)]) -> Report {
        let findings: Vec<Finding> = findings.iter().map(|(sev, st, s)| finding(*sev, *st, s)).collect();
        let score = score::compute(&findings);
        Report {
            started_at: UtcTimestamp::now(),
            duration_ms: 1,
            elevated: false,
            platform: khandaq_core::PlatformInfo::detect(),
            runs: vec![CheckRun { check_id: "t".into(), title: "t".into(), duration_ms: 1, findings }],
            score,
        }
    }

    fn cx(n: u64) -> Context {
        Context {
            now: UtcTimestamp::now() + khandaq_time::Duration::days(n as i64),
            today: day(n),
            clock: "10:42".into(),
            lang: Lang::En,
            level: Level::Important,
            holding: false,
        }
    }

    fn decide(state: &mut NotifyState, report: &Report, n: u64) -> Option<ToastMsg> {
        super::decide(state, report, &[], &cx(n))
    }

    fn day(n: u64) -> Date {
        khandaq_time::date(2026, 1, 1).unwrap().checked_add(khandaq_time::TimeDelta::days(n.try_into().unwrap()).to_std().unwrap()).unwrap()
    }

    #[test]
    fn a_burst_of_problems_becomes_one_summary_but_critical_never_waits() {
        let mut st = NotifyState::default();
        let at = |secs: i64| Context { now: UtcTimestamp::now() + khandaq_time::Duration::seconds(secs), ..cx(0) };
        let one = report(&[(Severity::High, Status::Fail, "a")]);
        assert!(super::decide(&mut st, &one, &[], &at(0)).is_some());
        let two = report(&[(Severity::High, Status::Fail, "a"), (Severity::High, Status::Fail, "b")]);
        assert_eq!(super::decide(&mut st, &two, &[], &at(60)), None, "inside the window");
        let three =
            report(&[(Severity::High, Status::Fail, "a"), (Severity::High, Status::Fail, "b"), (Severity::High, Status::Fail, "c")]);
        assert_eq!(super::decide(&mut st, &three, &[], &at(120)), None);
        let crit = report(&[
            (Severity::High, Status::Fail, "a"),
            (Severity::High, Status::Fail, "b"),
            (Severity::High, Status::Fail, "c"),
            (Severity::Critical, Status::Fail, "d"),
        ]);
        let t = super::decide(&mut st, &crit, &[], &at(180)).expect("critical alerts at once");
        assert_eq!(t.kind, Kind::Critical);
        assert!(t.body.contains('2'), "counts the waiting problems: {}", t.body);
        let later = report(&[
            (Severity::High, Status::Fail, "a"),
            (Severity::High, Status::Fail, "b"),
            (Severity::High, Status::Fail, "c"),
            (Severity::Critical, Status::Fail, "d"),
            (Severity::High, Status::Fail, "e"),
        ]);
        assert_eq!(super::decide(&mut st, &later, &[], &at(240)), None);
        assert!(super::decide(&mut st, &later, &[], &at(800)).is_some(), "the summary comes after the window");
    }

    #[test]
    fn a_frozen_program_asks_once_and_the_toast_only_opens_the_question() {
        let mut st = NotifyState::default();
        let r = report(&[(Severity::Low, Status::Pass, "ok")]);
        let held = Finding::new("av.behaviour", Domain::Software, Severity::Critical, Status::Fail, "browser.exe (process 7) is frozen")
            .evidence("process", "browser.exe")
            .evidence("response", "held");
        let t = super::decide(&mut st, &r, std::slice::from_ref(&held), &Context { holding: true, ..cx(0) }).expect("not held back");
        assert_eq!(t.title, "⬤ browser.exe is frozen. Let it continue?");
        assert_eq!(t.kind, Kind::Critical);
        assert_eq!((t.launch.as_str(), t.buttons.len()), (problems_link(&[&held]).as_str(), 1));
        assert_eq!(t.buttons[0].1, t.launch, "a link that opens a page, no answer");
        assert!(super::decide(&mut st, &r, &[held], &cx(0)).is_none_or(|t| !t.title.contains("browser.exe")), "once");
    }

    #[test]
    fn new_problem_is_toasted_once_with_glyph_word_and_buttons() {
        let mut st = NotifyState::default();
        let r = report(&[(Severity::High, Status::Fail, "RDP open"), (Severity::Low, Status::Pass, "ok")]);
        let t = decide(&mut st, &r, 0).unwrap();
        assert_eq!(t.title, "■ High: RDP open");
        assert_eq!(t.body, "Open Al-Khandaq to see how to fix it. Found 10:42.");
        assert_eq!(t.kind, Kind::Warning);
        assert_eq!(t.launch, problems_link(&[&r.runs[0].findings[0]]));
        assert_eq!(t.buttons, vec![("Details".to_owned(), t.launch.clone())]);
        assert_eq!(decide(&mut st, &r, 0), None);
        assert_eq!(decide(&mut st, &r, 5), None, "a persisting high problem is not repeated");
    }

    #[test]
    fn critical_is_loud_and_offers_the_fix() {
        let mut st = NotifyState::default();
        let mut r = report(&[(Severity::Critical, Status::Fail, "Defender off")]);
        let f = &mut r.runs[0].findings[0];
        f.remediation = Some("Turn real-time protection on.".into());
        f.fix = Some(khandaq_core::FixRef { action_id: "os.defender.enable".into(), args: Default::default() });
        f.evidence.insert("subject".into(), "C:\\x y".into());
        let t = decide(&mut st, &r, 0).unwrap();
        assert_eq!(t.title, "⬤ Critical: Defender off");
        assert_eq!(t.kind, Kind::Critical);
        assert_eq!(t.body, "Turn real-time protection on. Found 10:42.");
        assert_eq!(t.buttons, vec![("Fix it".to_owned(), problems_link(&[&r.runs[0].findings[0]]))]);
    }

    #[test]
    fn several_new_problems_make_one_toast_led_by_the_worst() {
        let mut st = NotifyState::default();
        let r =
            report(&[(Severity::High, Status::Fail, "a"), (Severity::Critical, Status::Fail, "b"), (Severity::High, Status::Fail, "c")]);
        let t = decide(&mut st, &r, 0).unwrap();
        assert_eq!(t.title, "⬤ Critical: b");
        assert!(t.body.starts_with("And 2 more new problems."), "{}", t.body);
        let f = &r.runs[0].findings;
        assert_eq!(t.launch, problems_link(&[&f[1], &f[0], &f[2]]), "opens the three it counts, worst first");
        assert_eq!(t.buttons, vec![("See problems".to_owned(), t.launch.clone())]);
    }

    #[test]
    fn a_toast_counts_each_problem_once_and_opens_as_many() {
        let mut st = NotifyState::default();
        let mut r = report(&[
            (Severity::High, Status::Fail, "a"),
            (Severity::High, Status::Fail, "b"),
            (Severity::High, Status::Fail, "accepted"),
            (Severity::Info, Status::Fail, "a note"),
        ]);
        r.score.counted = vec![0, 1];
        // The agent also names them as new since the last scan.
        let new = r.runs[0].findings[..2].to_vec();
        let t = super::decide(&mut st, &r, &new, &Context { level: Level::All, ..cx(0) }).unwrap();
        assert!(t.body.starts_with("And 1 more"), "{}", t.body);
        assert_eq!(t.launch, problems_link(&[&new[0], &new[1]]));
    }

    #[test]
    fn another_number_or_an_update_does_not_toast_again() {
        let low = |free: &str| {
            let mut r = report(&[(Severity::High, Status::Fail, "")]);
            let f = &mut r.runs[0].findings[0];
            f.summary = format!("Only {free} free");
            *f = f.clone().key("sum.free", &[("drive", "C:"), ("free", free)]);
            r
        };
        // Kept by an older version, which knew problems by their text.
        let mut st = NotifyState { last_verdict: Some(Verdict::Critical), ..Default::default() };
        let id = low("9 GB").runs[0].findings[0].check_id.clone();
        st.seen_fails.insert(format!("{id}|Only 9 GB free"), day(0));
        for free in ["9 GB", "8 GB", "7 GB"] {
            assert!(decide(&mut st, &low(free), 0).is_none_or(|t| !t.title.contains("free")), "{free}");
        }

        // A warning that became a failure is told.
        let mut st = NotifyState { last_verdict: Some(Verdict::Critical), ..Default::default() };
        let mut warned = low("9 GB").runs[0].findings[0].clone();
        warned.status = Status::Warn;
        st.seen_fails.insert(super::fingerprint(&warned), day(0));
        assert!(decide(&mut st, &low("7 GB"), 0).is_some_and(|t| t.title.contains("free")));
    }

    /// The page finds a problem by the same mark (tests-js/links.test.mjs has these values too).
    #[test]
    fn marks_tell_the_problems_of_one_check_apart() {
        let mut a = finding(Severity::High, Status::Fail, "x");
        a.check_id = "sw.eol".into();
        a.summary = "Office is out of support".into();
        let mut b = a.clone();
        b.summary = "Visio is out of support".into();
        let mut c = a.clone();
        c.evidence.insert("subject".into(), "پښتو".into());
        assert_eq!(problems_link(&[&a, &b]), format!("alkhandaq:problems/sw.eol~{}~{}", mark(&a), mark(&b)));
        assert_eq!([mark(&a), mark(&b), mark(&c)], ["47e6d395", "acdd7689", "ec4fae27"]);
        c.summary = "worded another way".into();
        assert_eq!(mark(&c), "ec4fae27", "the subject holds when the words change");
    }

    #[test]
    fn a_link_too_long_for_windows_opens_the_whole_list() {
        let many: Vec<Finding> = (0..200).map(|i| finding(Severity::High, Status::Fail, &i.to_string())).collect();
        assert_eq!(problems_link(&many.iter().collect::<Vec<_>>()), "alkhandaq:findings");
        assert!(problems_link(&many.iter().take(60).collect::<Vec<_>>()).len() <= MAX_LINK);
    }

    #[test]
    fn open_critical_problems_are_reminded_not_left_silent() {
        let mut st = NotifyState::default();
        let r = report(&[(Severity::Critical, Status::Fail, "Defender off")]);
        assert!(decide(&mut st, &r, 0).is_some());
        assert_eq!(decide(&mut st, &r, 1), None);
        let t = decide(&mut st, &r, REMIND_AFTER_DAYS as u64).unwrap();
        assert_eq!(t.launch, problems_link(&[&r.runs[0].findings[0]]));
        assert_eq!(t.title, "⬤ Critical: 1 problems still open");
        assert_eq!(t.kind, Kind::Critical);
        assert_eq!(decide(&mut st, &r, REMIND_AFTER_DAYS as u64 + 1), None);
    }

    #[test]
    fn level_filters_severities() {
        let r = report(&[(Severity::Medium, Status::Fail, "guest enabled")]);
        let mut st = NotifyState::default();
        let t = decide(&mut st, &r, 0);
        assert!(t.as_ref().is_none_or(|t| !t.title.contains("Medium")), "important skips medium problems: {t:?}");

        let mut st = NotifyState::default();
        let all = Context { level: Level::All, ..cx(0) };
        assert_eq!(super::decide(&mut st, &r, &[], &all).unwrap().title, "▲ Medium: guest enabled");

        let mut st = NotifyState::default();
        let crit = Context { level: Level::Critical, ..cx(0) };
        let high = report(&[(Severity::High, Status::Fail, "RDP open")]);
        assert_eq!(super::decide(&mut st, &high, &[], &crit), None, "critical-only says nothing about high");
    }

    #[test]
    fn monitor_events_are_toasted_between_scans() {
        let mut st = NotifyState::default();
        let clean = report(&[(Severity::High, Status::Pass, "ok")]);
        decide(&mut st, &clean, 0);
        let event = finding(Severity::High, Status::Fail, "New admin account: eve");
        let t = super::decide(&mut st, &clean, std::slice::from_ref(&event), &cx(0)).unwrap();
        assert_eq!(t.title, "■ High: New admin account: eve");
        assert!(t.body.ends_with("Seen by live monitoring at 10:42."), "{}", t.body);
        assert_eq!(super::decide(&mut st, &clean, &[event], &cx(0)), None, "once per event");
    }

    #[test]
    fn worsening_verdict_names_both_scores() {
        let mut st = NotifyState::default();
        decide(&mut st, &report(&[(Severity::High, Status::Pass, "ok")]), 0);
        // Warnings alone push the score under 80: AtRisk without any Fail.
        let warns = report(&[(Severity::Critical, Status::Warn, "w1"), (Severity::High, Status::Warn, "w2")]);
        assert_eq!(warns.score.verdict, Verdict::AtRisk);
        let t = decide(&mut st, &warns, 0).unwrap();
        assert_eq!(t.title, format!("▲ At risk: your score dropped from 100 to {}", warns.score.value));
        assert_eq!(t.buttons[0], ("See what changed".to_owned(), "alkhandaq:history".to_owned()));
        assert_eq!(decide(&mut st, &warns, 0), None);

        // The agent names what is new since the last scan: that is what changed.
        let mut st = NotifyState { last_verdict: Some(Verdict::Safe), last_score: Some(100), ..Default::default() };
        let new = finding(Severity::Low, Status::Warn, "w1");
        let t = super::decide(&mut st, &warns, std::slice::from_ref(&new), &cx(0)).unwrap();
        assert_eq!(t.launch, problems_link(&[&new]));
    }

    #[test]
    fn quiet_hours_hold_toasts_without_losing_them() {
        let mut st = NotifyState::default();
        let r = report(&[(Severity::High, Status::Fail, "RDP open")]);
        let quiet = Context { holding: true, ..cx(0) };
        assert_eq!(super::decide(&mut st, &r, &[], &quiet), None);
        assert_eq!(st, NotifyState::default(), "held: nothing recorded");
        assert_eq!(decide(&mut st, &r, 0).unwrap().title, "■ High: RDP open", "shown once the hold ends");

        let mut st = NotifyState::default();
        let crit = report(&[(Severity::Critical, Status::Fail, "Defender off")]);
        assert!(super::decide(&mut st, &crit, &[], &quiet).is_some(), "critical is never held");
    }

    #[test]
    fn flapping_failure_is_not_repeated_within_forget_window() {
        // Medium problems leave the verdict Safe, so only the problem itself can toast.
        let all = |n| Context { level: Level::All, ..cx(n) };
        let mut st = NotifyState::default();
        let bad = report(&[(Severity::Medium, Status::Fail, "guest enabled")]);
        let good = report(&[(Severity::Medium, Status::Pass, "guest disabled")]);
        assert!(super::decide(&mut st, &bad, &[], &all(0)).is_some());
        super::decide(&mut st, &good, &[], &all(1));
        assert_eq!(super::decide(&mut st, &bad, &[], &all(2)), None);

        super::decide(&mut st, &good, &[], &all(3));
        assert!(super::decide(&mut st, &bad, &[], &all(3 + FORGET_AFTER_DAYS as u64 + 1)).is_some());
    }

    #[test]
    fn safe_toast_at_most_daily() {
        let mut st = NotifyState::default();
        let clean = report(&[(Severity::High, Status::Pass, "ok")]);
        let t = decide(&mut st, &clean, 0).unwrap();
        assert_eq!((t.title.as_str(), t.body.as_str()), ("● Your computer is safe", "1 checks passed at 10:42."));
        assert_eq!(t.kind, Kind::Safe);
        assert_eq!(decide(&mut st, &clean, 0), None);
        assert!(decide(&mut st, &clean, 1).is_some());
    }

    #[test]
    fn incomplete_is_never_called_safe() {
        let mut st = NotifyState::default();
        let r = report(&[(Severity::High, Status::Pass, "ok"), (Severity::High, Status::Error, "tpm")]);
        assert_eq!(r.score.verdict, Verdict::Incomplete);
        let t = decide(&mut st, &r, 0).unwrap();
        assert_eq!(t.title, "○ Incomplete: score 100/100");
        assert_eq!(t.body, "1 checks couldn't run. Security score 100/100.");
        assert_eq!(decide(&mut st, &r, 1), None, "no daily safe toast while incomplete");
    }

    #[test]
    fn state_survives_a_restart_and_reads_old_files() {
        let mut st = NotifyState::default();
        let r = report(&[(Severity::High, Status::Fail, "RDP open")]);
        decide(&mut st, &r, 0);
        let mut reloaded: NotifyState = serde_json::from_str(&serde_json::to_string(&st).unwrap()).unwrap();
        assert_eq!(decide(&mut reloaded, &r, 0), None);
        let old: NotifyState = serde_json::from_str(r#"{"last_verdict":"safe","seen_fails":{},"last_safe_toast":null}"#).unwrap();
        assert_eq!(old.last_score, None);
    }

    #[test]
    fn toasts_are_translated() {
        for lang in [Lang::Ps, Lang::FaAf] {
            let lcx = Context { lang, ..cx(0) };
            let mut st = NotifyState::default();
            let r = report(&[(Severity::High, Status::Fail, "RDP open")]);
            let toast = super::decide(&mut st, &r, &[], &lcx).unwrap();
            assert!(toast.title.starts_with("■ ") && toast.title.ends_with("RDP open"), "{}", toast.title);
            assert!(toast.title.contains(t(lang, "severity.high")), "{}", toast.title);
            assert_eq!(toast.buttons[0].0, t(lang, "notify.details"));

            let mut st = NotifyState::default();
            let clean = report(&[(Severity::High, Status::Pass, "ok")]);
            let toast = super::decide(&mut st, &clean, &[], &lcx).unwrap();
            assert!(toast.body.contains("10:42"), "{lang:?}: Latin digits: {}", toast.body);
            assert!(!toast.body.contains('{') && !toast.title.contains('{'), "{lang:?}: placeholder left: {toast:?}");
        }
    }
}
