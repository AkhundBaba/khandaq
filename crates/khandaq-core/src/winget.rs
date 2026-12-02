//! Reading `winget upgrade` output without depending on its display language.
//!
//! winget has no machine-readable upgrade list, so its table is parsed. The
//! header words are translated ("Name"/"Nom"/"名称"), so nothing here looks
//! for them. Instead:
//!
//! - the table starts below the line of dashes, and its header is the line
//!   above it;
//! - columns start where a header word starts after a gap that every row also
//!   has (so a header word with a space inside cannot add a column);
//! - positions are display columns, not chars: CJK names take two each;
//! - rows end at the first blank line (a second table, "require explicit
//!   targeting", and notes follow one);
//! - a row is kept only if its id is a valid winget id and both versions are
//!   present, which drops the "N upgrades available." footer in any language;
//! - winget shortens values that do not fit with "…": a shortened id or
//!   version cannot be upgraded by exact id, so those rows are reported apart.
//!
//! `os.update.pending` (khandaq-patch) and `sw.winget.upgrades`
//! (khandaq-software) both list upgrades; one scan runs winget once for both
//! through [`crate::runner::shared`] under [`SHARED_KEY`] with [`LIST_ARGS`].

/// Shared-result key for one `winget upgrade` listing per scan.
pub const SHARED_KEY: &str = "winget upgrade --source winget --include-unknown";

/// The listing both checks run. `--source winget` keeps Microsoft Store
/// entries (which need a signed-in user) out; source agreements are accepted
/// so a first run does not stop at a prompt.
pub const LIST_ARGS: [&str; 7] =
    ["upgrade", "--source", "winget", "--include-unknown", "--accept-source-agreements", "--disable-interactivity", "--nowarn"];

/// winget's "no packages found" result: nothing to upgrade.
pub const NO_APPLICATIONS_FOUND: u32 = 0x8A15_0014;
/// "No applicable update found".
pub const UPDATE_NOT_APPLICABLE: u32 = 0x8A15_002B;

/// What one listing run produced; shared between the two checks.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RawList {
    pub code: Option<i32>,
    pub stdout: String,
    /// Set when winget did not answer this time and this is the last good
    /// listing instead: how old it is, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_secs: Option<u64>,
    /// Why the fresh listing failed (set with `stale_secs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_why: Option<String>,
}

impl RawList {
    pub fn new(code: Option<i32>, stdout: String) -> Self {
        Self { code, stdout, stale_secs: None, stale_why: None }
    }
}

/// A listing no older than this is shown (marked stale) when winget fails.
pub const LAST_GOOD_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(7 * 24 * 60 * 60);

/// Last-good key for one scope (`machine` as SYSTEM, `all` otherwise).
pub fn last_good_key(machine_only: bool) -> &'static str {
    if machine_only { "winget-machine" } else { "winget-all" }
}

/// How long to wait for a listing: `normal`, or at most 20 s when a last good
/// listing is on disk to show instead (a stuck winget then costs a scan 20 s, not 35).
pub fn wait_for(key: &str, normal: std::time::Duration) -> std::time::Duration {
    let fallback = std::time::Duration::from_secs(20);
    if normal > fallback && crate::lastgood::load::<RawList>(key, LAST_GOOD_MAX_AGE).is_some() { fallback } else { normal }
}

/// Remembers a listing that parses, and replaces a failed or unreadable one
/// with the last good listing (marked stale). Without a good one the failure
/// stays: unknown, never "nothing waiting". `Ok(None)` (winget missing) passes through.
pub fn remember(key: &str, listing: Listing) -> Listing {
    let failure = match &listing {
        Ok(Some(raw)) => match read(raw) {
            Ok(_) => {
                crate::lastgood::save(key, raw);
                return listing;
            }
            Err(e) => e,
        },
        Ok(None) => return listing,
        Err(e) => e.clone(),
    };
    match crate::lastgood::load::<RawList>(key, LAST_GOOD_MAX_AGE) {
        Some((mut raw, age)) => {
            tracing::warn!(error = %failure, age_s = age.as_secs(), "winget did not answer; using the last good listing");
            raw.stale_secs = Some(age.as_secs());
            raw.stale_why = Some(failure);
            Ok(Some(raw))
        }
        None => listing,
    }
}

/// A listing for planning an upgrade. A good listing no older than `fresh`
/// is used as it is (marked with its age, no `stale_why`): the person is
/// about to approve a plan, and asking winget again as SYSTEM can take
/// minutes. Otherwise `live` asks winget, and a failure falls back to the
/// last good listing like [`remember`] does. With nothing remembered the
/// failure stays.
pub fn for_planning(key: &str, fresh: std::time::Duration, live: impl FnOnce() -> Listing) -> Listing {
    if let Some((mut raw, age)) = crate::lastgood::load::<RawList>(key, fresh)
        && age < fresh
        && read(&raw).is_ok()
    {
        (raw.stale_secs, raw.stale_why) = (Some(age.as_secs()), None);
        return Ok(Some(raw));
    }
    remember(key, live())
}

/// `Ok(None)`: winget is not installed.
pub type Listing = Result<Option<RawList>, String>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upgrade {
    pub name: String,
    pub id: String,
    /// "Unknown", "< 2026.3.1", or a version.
    pub installed: String,
    pub available: String,
    /// Empty when the listing was limited to one source.
    pub source: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Table {
    pub upgrades: Vec<Upgrade>,
    /// This is the last good listing, `stale_secs` old, because winget did not answer.
    pub stale_secs: Option<u64>,
    /// Why winget did not answer.
    pub stale_why: Option<String>,
    /// Names of rows winget shortened with "…" (id or version cut off).
    pub truncated: Vec<String>,
}

/// Display width of one char in a terminal: 2 for East Asian wide and
/// fullwidth forms, 0 for combining marks, otherwise 1.
pub fn char_width(c: char) -> usize {
    let u = c as u32;
    if matches!(u, 0x0300..=0x036F | 0x200B..=0x200F | 0xFE00..=0xFE0F) {
        return 0;
    }
    let wide = matches!(u,
        0x1100..=0x115F | 0x2E80..=0x303E | 0x3041..=0x33FF | 0x3400..=0x4DBF | 0x4E00..=0x9FFF
        | 0xA000..=0xA4CF | 0xAC00..=0xD7A3 | 0xF900..=0xFAFF | 0xFE30..=0xFE4F | 0xFF00..=0xFF60
        | 0xFFE0..=0xFFE6 | 0x1F300..=0x1F64F | 0x1F900..=0x1F9FF | 0x20000..=0x3FFFD);
    if wide { 2 } else { 1 }
}

/// The line as (display column, char) pairs.
fn cells(line: &str) -> Vec<(usize, char)> {
    let mut at = 0;
    line.chars()
        .map(|c| {
            let cell = (at, c);
            at += char_width(c);
            cell
        })
        .collect()
}

/// Text between display columns `from` (inclusive) and `to` (exclusive).
fn slice(cells: &[(usize, char)], from: usize, to: Option<usize>) -> String {
    cells.iter().filter(|(at, _)| *at >= from && to.is_none_or(|t| *at < t)).map(|(_, c)| *c).collect::<String>().trim().to_string()
}

/// Whether display column `col` of `line` is blank (or past its end).
fn blank_at(cells: &[(usize, char)], col: usize) -> bool {
    cells.iter().find(|(at, c)| *at <= col && col < *at + char_width(*c).max(1)).is_none_or(|(_, c)| c.is_whitespace())
}

/// Parses the first table in `winget upgrade` output. `None` when there is
/// no table at all (nothing to upgrade, or an error message).
pub fn parse_table(output: &str) -> Option<Table> {
    // Progress spinners redraw with '\r'; keep what was drawn last.
    let lines: Vec<&str> =
        output.lines().map(|l| l.trim_end_matches('\r')).map(|l| l.rsplit('\r').next().unwrap_or(l).trim_end()).collect();
    let sep = lines.iter().position(|l| l.len() >= 10 && l.chars().all(|c| c == '-'))?;
    let header = lines[..sep].iter().rev().find(|l| !l.trim().is_empty())?;
    let rows: Vec<Vec<(usize, char)>> = lines[sep + 1..].iter().take_while(|l| !l.trim().is_empty()).map(|l| cells(l)).collect();

    // Column starts: a header word that starts after a gap every row shares.
    let head = cells(header);
    let starts: Vec<usize> = head
        .iter()
        .enumerate()
        .filter(|(i, (_, c))| !c.is_whitespace() && (*i == 0 || head[i - 1].1.is_whitespace()))
        .map(|(_, (at, _))| *at)
        .filter(|&at| at == 0 || rows.iter().all(|r| blank_at(r, at - 1)))
        .collect();
    // Name, Id, Version, Available, and Source unless one source was asked for.
    if !(4..=5).contains(&starts.len()) || starts[0] != 0 {
        return None;
    }
    let mut table = Table::default();
    for row in &rows {
        let field = |i: usize| slice(row, starts[i], starts.get(i + 1).copied());
        let up = Upgrade {
            name: field(0),
            id: field(1),
            installed: field(2),
            available: field(3),
            source: if starts.len() == 5 { field(4) } else { String::new() },
        };
        if up.id.contains('…') || up.available.contains('…') {
            table.truncated.push(up.name);
            continue;
        }
        if crate::safe::ids::winget_id(&up.id) && !up.installed.is_empty() && !up.available.is_empty() {
            table.upgrades.push(up);
        }
    }
    Some(table)
}

/// The upgrades in one listing run, or why it could not be read.
pub fn read(list: &RawList) -> Result<Table, String> {
    let stale = |mut t: Table| {
        (t.stale_secs, t.stale_why) = (list.stale_secs, list.stale_why.clone());
        t
    };
    if let Some(table) = parse_table(&list.stdout) {
        return Ok(stale(table));
    }
    match list.code.map(|c| c as u32) {
        Some(0) | Some(NO_APPLICATIONS_FOUND) | Some(UPDATE_NOT_APPLICABLE) => Ok(stale(Table::default())),
        code => {
            let said = list
                .stdout
                .lines()
                .map(|l| l.rsplit('\r').next().unwrap_or(l).trim())
                .rfind(|l| l.len() > 3 && !l.chars().all(|c| "-\\|/ █▒".contains(c)))
                .unwrap_or("no output");
            Err(match code {
                Some(c) => format!("winget failed ({}): {said}", describe(c as i32)),
                None => format!("winget was stopped: {said}"),
            })
        }
    }
}

/// What a winget exit code means for one upgrade.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    Installed,
    /// Installed; Windows must restart to finish.
    InstalledRestartNeeded,
    /// Nothing to do: already current, or no newer version applies.
    NothingToDo,
    Failed,
}

/// Exit codes from winget's documentation (`winget error --output`), with
/// plain words for the ones people can act on.
pub const EXIT_CODES: &[(u32, Exit, &str)] = &[
    (0, Exit::Installed, "installed"),
    (0x8A15_0109, Exit::InstalledRestartNeeded, "installed; restart the computer to finish"),
    (0x8A15_010B, Exit::InstalledRestartNeeded, "installed; the installer is restarting the computer"),
    (0x8A15_002B, Exit::NothingToDo, "no applicable update (already up to date, or this version does not apply)"),
    (0x8A15_004F, Exit::NothingToDo, "the installed version is already this new"),
    (0x8A15_010D, Exit::NothingToDo, "another version is already installed"),
    (0x8A15_010E, Exit::NothingToDo, "a newer version is already installed"),
    (0x8A15_0014, Exit::Failed, "the app is no longer installed, or winget cannot find it"),
    (0x8A15_0101, Exit::Failed, "the app is running; close it and try again"),
    (0x8A15_0111, Exit::Failed, "the app is in use by another app; close it and try again"),
    (0x8A15_0103, Exit::Failed, "a file is in use; close the app and try again"),
    (0x8A15_0102, Exit::Failed, "another installation is in progress; try again later"),
    (0x8A15_010A, Exit::Failed, "restart the computer, then try again"),
    (0x8A15_003A, Exit::Failed, "blocked by Group Policy"),
    (0x8A15_010F, Exit::Failed, "your organisation's policy blocks this installation"),
    (0x8A15_001B, Exit::Failed, "the Microsoft Store is blocked by policy"),
    (0x8A15_001C, Exit::Failed, "this Microsoft Store app is blocked by policy"),
    (0x8A15_0105, Exit::Failed, "the disk is full; free some space and try again"),
    (0x8A15_0106, Exit::Failed, "not enough memory; close other apps and try again"),
    (0x8A15_0107, Exit::Failed, "no internet connection"),
    (0x8A15_0008, Exit::Failed, "downloading the installer failed"),
    (0x8A15_0086, Exit::Failed, "the download was empty; check the internet connection"),
    (0x8A15_0011, Exit::Failed, "the installer's hash does not match its manifest (refused)"),
    (0x8A15_002D, Exit::Failed, "the installer failed its security check (refused)"),
    (0x8A15_0010, Exit::Failed, "no installer applies to this computer"),
    (0x8A15_0104, Exit::Failed, "a dependency is missing"),
    (0x8A15_0110, Exit::Failed, "installing a dependency failed"),
    (0x8A15_010C, Exit::Failed, "the installation was cancelled"),
    (0x8A15_0019, Exit::Failed, "needs administrator rights"),
    (0x8A15_0056, Exit::Failed, "this installer cannot run as administrator; update it from the person's own account"),
    (0x8A15_007D, Exit::Failed, "installed for one person only; update it from that person's account"),
    (0x8A15_0050, Exit::Failed, "the installed version is unknown, so winget will not upgrade it"),
    (0x8A15_0068, Exit::Failed, "pinned in winget"),
    (0x8A15_0114, Exit::Failed, "the installer cannot upgrade the existing install"),
    (0x8A15_008E, Exit::Failed, "the update uses a different install technology; reinstall the app instead"),
    (0x8A15_0041, Exit::Failed, "package agreements were not accepted"),
    (0x8A15_0046, Exit::Failed, "source agreements were not accepted"),
    (0x8A15_0108, Exit::Failed, "the installer failed; contact the app's support"),
    (0x8A15_0113, Exit::Failed, "not supported on this system"),
    (0x8A15_0115, Exit::Failed, "the installer failed with its own error"),
    (0x8A15_006D, Exit::Failed, "a required service is busy; try again later"),
    (0x8A15_0005, Exit::Failed, "cancelled"),
    (0x8A15_006A, Exit::Failed, "stopped because the computer is shutting down"),
];

/// How an exit code counts, and words for it. Unknown codes are failures.
pub fn exit(code: i32) -> (Exit, String) {
    let u = code as u32;
    match EXIT_CODES.iter().find(|(c, _, _)| *c == u) {
        Some((_, kind, words)) => (*kind, words.to_string()),
        // MSI and EXE installers' own codes winget passes on.
        None if u == 3010 => (Exit::InstalledRestartNeeded, "installed; restart the computer to finish".into()),
        None if u == 1641 => (Exit::InstalledRestartNeeded, "installed; the installer is restarting the computer".into()),
        None if u == 1618 => (Exit::Failed, "another installation is in progress; try again later".into()),
        None => (Exit::Failed, format!("failed with code 0x{u:08X}")),
    }
}

/// "0x8A150101: the app is running; …" for logs and outcome details.
pub fn describe(code: i32) -> String {
    let u = code as u32;
    match EXIT_CODES.iter().find(|(c, _, _)| *c == u) {
        Some((_, _, words)) => format!("0x{u:08X}: {words}"),
        None => exit(code).1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const REDIRECTED: &str = include_str!("../tests/fixtures/winget-upgrade-source-winget.txt");
    const WITH_SOURCE: &str = include_str!("../tests/fixtures/winget-upgrade.txt");

    fn row(cols: &[&str]) -> String {
        let widths = [30, 26, 14, 14];
        let mut s = String::new();
        for (i, c) in cols.iter().enumerate() {
            match widths.get(i) {
                Some(w) => {
                    let pad = w - c.chars().map(char_width).sum::<usize>();
                    s += c;
                    s += &" ".repeat(pad);
                }
                None => s += c,
            }
        }
        s + "\n"
    }

    #[test]
    fn reads_the_live_source_limited_listing() {
        let t = parse_table(REDIRECTED).unwrap();
        assert_eq!(t.upgrades.len(), 39, "footer says 39 upgrades");
        let epson = t.upgrades.iter().find(|u| u.id == "EPSON.EpsonScan2").unwrap();
        assert_eq!((epson.installed.as_str(), epson.available.as_str(), epson.source.as_str()), ("Unknown", "6.7.81.0", ""));
        let teams = t.upgrades.iter().find(|u| u.id == "Microsoft.Teams").unwrap();
        assert_eq!(teams.available, "26276.513.5241.9675");
        assert!(t.truncated.is_empty());
    }

    #[test]
    fn reads_the_listing_with_a_source_column() {
        let t = parse_table(WITH_SOURCE).unwrap();
        assert_eq!(t.upgrades.len(), 41);
        assert!(t.upgrades.iter().all(|u| u.source == "winget"));
        let vc = t.upgrades.iter().find(|u| u.id == "Microsoft.VCRedist.2015+.x86").unwrap();
        assert_eq!(vc.name, "Microsoft Visual C++ v14 Redistributable (x86) - 14.50.35719");
    }

    /// German headers, a CJK name (two columns per char), a footer in
    /// another language and a second table: no English is needed.
    #[test]
    fn language_independent_and_wide_chars() {
        let mut s = String::from("   - \r   \\ \r");
        s += &row(&["Name", "ID", "Version", "Verfügbar"]);
        s += &"-".repeat(90);
        s += "\n";
        s += &row(&["微信 WeChat", "Tencent.WeChat", "3.9.12", "4.0.6"]);
        s += &row(&["7-Zip 23.01 (x64)", "7zip.7zip", "23.01", "24.09"]);
        s += "2 Aktualisierungen verfügbar.\n\nDie folgenden Pakete …\n";
        s += &row(&["Name", "ID", "Version", "Verfügbar"]);
        s += &row(&["Discord", "Discord.Discord", "1.0", "1.1"]);
        let t = parse_table(&s).unwrap();
        let ids: Vec<&str> = t.upgrades.iter().map(|u| u.id.as_str()).collect();
        assert_eq!(ids, ["Tencent.WeChat", "7zip.7zip"]);
        assert_eq!(t.upgrades[0].name, "微信 WeChat");
        assert_eq!(t.upgrades[0].available, "4.0.6");
    }

    #[test]
    fn a_header_word_with_a_space_is_one_column() {
        let mut s = row(&["Nombre", "Id. de paquete", "Versión", "Disponible"]);
        s += &"-".repeat(90);
        s += "\n";
        s += &row(&["Git", "Git.Git", "2.47.1", "2.56.0"]);
        let t = parse_table(&s).unwrap();
        assert_eq!(t.upgrades[0].id, "Git.Git");
        assert_eq!(t.upgrades[0].installed, "2.47.1");
    }

    #[test]
    fn truncated_ids_are_set_apart() {
        let mut s = row(&["Name", "Id", "Version", "Available"]);
        s += &"-".repeat(90);
        s += "\n";
        s += &row(&["Visual Studio Build Tools", "Microsoft.VisualStudio.2…", "17.12.1", "17.14.44"]);
        s += &row(&["Git", "Git.Git", "2.47.1", "2.56.0"]);
        let t = parse_table(&s).unwrap();
        assert_eq!(t.upgrades.len(), 1);
        assert_eq!(t.truncated, ["Visual Studio Build Tools"]);
    }

    #[test]
    fn no_table_uses_the_exit_code() {
        let none = RawList::new(Some(NO_APPLICATIONS_FOUND as i32), "Keine Pakete gefunden.\n".into());
        assert_eq!(read(&none).unwrap(), Table::default());
        let bad = RawList::new(Some(0x8A15_0045_u32 as i32), "   -\rFailed to open the source.\n".into());
        let e = read(&bad).unwrap_err();
        assert!(e.starts_with("winget failed (failed with code 0x8A150045): Failed to open the source."), "{e}");
    }

    /// Planning uses a recent good listing without asking winget, asks winget
    /// when there is none, and falls back to an older one when winget fails.
    #[test]
    fn planning_reuses_a_recent_listing_and_survives_a_timeout() {
        let key = format!("plan-test-{}", std::process::id());
        let mut table = row(&["Name", "Id", "Version", "Available"]);
        table += &"-".repeat(90);
        table += "
";
        table += &row(&["Git", "Git.Git", "2.47.1", "2.56.0"]);
        let good = RawList::new(Some(0), table);
        let day = std::time::Duration::from_secs(86_400);
        let timed_out: Listing = Err("winget.exe did not finish within 150 s".into());
        // Nothing known yet: the failure is the answer.
        assert_eq!(for_planning(&key, day, || timed_out.clone()), timed_out);
        // A live answer is remembered ...
        assert_eq!(for_planning(&key, std::time::Duration::ZERO, || Ok(Some(good.clone()))), Ok(Some(good.clone())));
        // ... reused without asking winget again ...
        let reused = for_planning(&key, day, || panic!("winget must not be asked")).unwrap().unwrap();
        assert!(reused.stale_secs.is_some() && reused.stale_why.is_none());
        // ... and served, marked stale, when winget then times out.
        let fallback = for_planning(&key, std::time::Duration::ZERO, || timed_out.clone()).unwrap().unwrap();
        assert!(fallback.stale_secs.is_some());
        assert!(fallback.stale_why.as_deref().unwrap().contains("150 s"));
        for dir in crate::cache::dirs() {
            let _ = std::fs::remove_file(
                dir.join(format!("lastgood-{}.json", key.replace(|c: char| !c.is_ascii_alphanumeric() && c != '-', "_"))),
            );
        }
    }

    /// A listing that parses is remembered; when winget then times out the
    /// remembered list is served, marked stale, instead of an error or a
    /// vanished finding. With nothing remembered the failure stays.
    #[test]
    fn a_failed_listing_falls_back_to_the_last_good_one() {
        let key = format!("winget-test-{}", std::process::id());
        let mut s = row(&["Name", "Id", "Version", "Available"]);
        s += &"-".repeat(90);
        s += "
";
        s += &row(&["Git", "Git.Git", "2.47.1", "2.56.0"]);
        let good = RawList::new(Some(0), s);
        let failed: Listing = Err("winget.exe did not finish within 35 s".into());
        assert_eq!(remember(&key, failed.clone()), failed, "nothing remembered yet: still unknown");
        assert_eq!(remember(&key, Ok(Some(good.clone()))), Ok(Some(good.clone())));
        let back = remember(&key, failed).unwrap().unwrap();
        assert!(back.stale_secs.is_some());
        assert!(back.stale_why.as_deref().unwrap().contains("35 s"));
        let t = read(&back).unwrap();
        assert_eq!(t.upgrades.len(), 1);
        assert!(t.stale_secs.is_some());
        crate::lastgood::clear(&key);
        assert!(remember(&key, Err("x".into())).is_err());
    }

    #[test]
    fn exit_codes() {
        assert_eq!(exit(0).0, Exit::Installed);
        assert_eq!(exit(0x8A15_0109_u32 as i32).0, Exit::InstalledRestartNeeded);
        assert_eq!(exit(3010).0, Exit::InstalledRestartNeeded);
        assert_eq!(exit(0x8A15_002B_u32 as i32).0, Exit::NothingToDo);
        assert_eq!(exit(0x8A15_0101_u32 as i32), (Exit::Failed, "the app is running; close it and try again".into()));
        assert_eq!(exit(0x8A15_003A_u32 as i32).1, "blocked by Group Policy");
        assert_eq!(describe(-1978335189), "0x8A15002B: no applicable update (already up to date, or this version does not apply)");
        assert_eq!(exit(0x8A15_9999_u32 as i32).1, "failed with code 0x8A159999");
        let mut codes: Vec<u32> = EXIT_CODES.iter().map(|e| e.0).collect();
        codes.sort();
        codes.dedup();
        assert_eq!(codes.len(), EXIT_CODES.len(), "duplicate code in the table");
    }

    #[test]
    fn widths() {
        assert_eq!(char_width('a'), 1);
        assert_eq!(char_width('微'), 2);
        assert_eq!(char_width('\u{0301}'), 0);
    }
}
