//! Al-Khandaq's own updates (design: `packaging/UPDATES.md`).
//!
//! One background thread checks both signed channels every
//! `[update] check_hours` (and at once on `check_for_updates`):
//!
//! - **release** (`<base>/<channel>/manifest.json` and `timestamp.json`,
//!   each with its `.sig`): verified with the pinned release-update and
//!   timestamp keys ([`khandaq_update::verify`], then
//!   [`khandaq_update::decide_release`]). The trust state behind it lives in
//!   two ledgers ([`trust`]). A newer version shows in the app's update card
//!   and as a toast. In `mode = "auto"` (or `"security"`, the home default,
//!   for security releases), or when an administrator picks "Install
//!   tonight", it installs in the maintenance window, honouring the update
//!   settings' metered and battery rules; "Install now" installs at once.
//!   The package is downloaded (resumably) to `<cache>\update\<version>\`,
//!   checked against the manifest's size and SHA-256 and, on Windows, its
//!   Authenticode certificate (pinned by thumbprint), then handed to the
//!   detached upgrade helper ([`install`]), which re-hashes it, installs,
//!   health-checks the new version and rolls back to N-1 if it does not
//!   come up. `.kqrelease` files take the same path ([`Service::import_release`]).
//!   On Debian-family Linux with the app installed (`khandaq-desktop`, which
//!   needs the agent package of its own version), the manifest's
//!   `deb-desktop` package is staged too and installed with the agent's in
//!   one apt transaction; without one the agent is not updated alone (apt
//!   would remove the app). Agents before 1.0.4 did exactly that; the first
//!   check after such an upgrade puts the app back ([`removed_by_self_update`]).
//! - **staleness**: online but no valid release manifest for 14 days is the
//!   finding `agent.update.stale` ([`StalenessCheck`]).
//! - **content** (`<base>/content/<channel>/manifest.json`): see [`feeds`].
//!
//! Every step is in the audit log (`agent.update.*`, `agent.content.*`) and
//! History (events `agent.update` and `agent.content`).

pub mod feeds;
mod fetch;
pub mod install;
#[cfg(test)]
mod mirror_tests;
pub mod trust;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread::JoinHandle;
use std::time::Duration;

use khandaq_core::selfupdate::{AvailableRelease, ContentFile, ContentStatus, InstallWhen, SelfUpdateStatus, UpdatePhase, UpgradeResult};
use khandaq_core::{
    ActionOutcome, ActionPlan, Check, CheckContext, CheckError, CheckMeta, Domain, Finding, ItemOutcome, MonitorMeta, PlanItem, Severity,
    Status, StopToken, Targets,
};
use khandaq_time::{Time, TimeDelta, UtcTimestamp, Zoned};
use khandaq_update::{Accepted, Artifact, Decision, Expect, Freshness, Keys, Kind, PublicKey, Signed, Version};
use serde::{Deserialize, Serialize};

use crate::agent::Shared;
use crate::config::{DEV_UPDATES, UpdateConfig};
use crate::paths::Paths;

use fetch::Source;

const SAVED: &str = "selfupdate.json";
const TRUST: &str = "update-trust.json";
/// The first check waits this long after the agent starts.
const FIRST_CHECK: TimeDelta = TimeDelta::minutes(2);
const TICK: Duration = Duration::from_secs(30);
/// Installing "tonight" without a maintenance window: this one.
const DEFAULT_WINDOW: (&str, &str) = ("02:00", "05:00");
const TIMEOUT: Duration = Duration::from_secs(120);
/// No valid release manifest for this long while online: the staleness finding.
pub const STALE_AFTER: TimeDelta = TimeDelta::days(14);
/// "Online": the update source answered within this.
const ONLINE_WITHIN: TimeDelta = TimeDelta::days(2);
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A release the manifest offers and this agent may install.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Offer {
    version: String,
    artifact: Artifact,
    rollback: Option<Artifact>,
    /// Debian: the app package (`deb-desktop`) of `version`, installed with `artifact`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    app: Option<Artifact>,
    /// The running version's app package, for rollback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    app_rollback: Option<Artifact>,
}

/// A downloaded and verified package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Staged {
    version: String,
    package: PathBuf,
    /// The signed size and SHA-256; the helper checks them again right before installing.
    #[serde(default)]
    package_digest: install::Digest,
    rollback: Option<PathBuf>,
    #[serde(default)]
    rollback_digest: Option<install::Digest>,
    signer: String,
    /// Debian: the app package, staged and verified like `package`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    app: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    app_digest: Option<install::Digest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    app_rollback: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    app_rollback_digest: Option<install::Digest>,
}

/// What survives a restart (`state/selfupdate.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Saved {
    #[serde(default)]
    phase: UpdatePhase,
    available: Option<AvailableRelease>,
    offer: Option<Offer>,
    hold: Option<String>,
    staged: Option<Staged>,
    scheduled_for: Option<UtcTimestamp>,
    /// Install at `scheduled_for` regardless of window, metered and battery ("Install now").
    #[serde(default)]
    now: bool,
    last_check: Option<UtcTimestamp>,
    last_error: Option<String>,
    last_result: Option<UpgradeResult>,
    /// The version the "available" toast was shown for.
    notified: Option<String>,
    next_check: Option<UtcTimestamp>,
    installing: Option<String>,
    content_last_check: Option<UtcTimestamp>,
    content_last_error: Option<String>,
    content_hold: Option<String>,
    /// The release source last answered (even with a file that failed to verify).
    #[serde(default)]
    last_reached: Option<UtcTimestamp>,
    /// A release manifest and timestamp last verified (online or imported).
    #[serde(default)]
    last_valid_release: Option<UtcTimestamp>,
    /// Self-update was first seen on, for staleness before any manifest verified.
    #[serde(default)]
    watch_since: Option<UtcTimestamp>,
    /// The agent version the app was put back for (once per version).
    #[serde(default)]
    app_restored: Option<String>,
}

struct Setup {
    cfg: UpdateConfig,
    paths: Paths,
    release_keys: Keys,
    content_keys: Keys,
    /// The install policy in effect (`notify`, `security`, `auto`).
    mode: String,
    ledger: trust::Ledger,
    package: Option<String>,
    install_id: Option<String>,
    dpkg: Dpkg,
}

/// The Linux app's package kind in the manifest, and its Debian package.
pub const APP_KIND: &str = "deb-desktop";
const APP_DEB: &str = "khandaq-desktop";

/// Where dpkg and apt record what is installed (tests use their own).
#[derive(Debug, Clone)]
struct Dpkg {
    info: PathBuf,
    history: PathBuf,
}

impl Default for Dpkg {
    fn default() -> Self {
        Self { info: PathBuf::from("/var/lib/dpkg/info"), history: PathBuf::from("/var/log/apt/history.log") }
    }
}

/// The Linux app (`khandaq-desktop`) on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum App {
    /// Not Debian, or not installed (an agent-only installation).
    No,
    Installed,
    /// Removed when an agent before 1.0.4 upgraded itself to this version
    /// alone: it goes back.
    Removed,
}

fn app_state(s: &Setup) -> App {
    if s.package.as_deref() != Some("deb") {
        return App::No;
    }
    if s.dpkg.info.join(format!("{APP_DEB}.list")).is_file() {
        return App::Installed;
    }
    match std::fs::read_to_string(&s.dpkg.history) {
        Ok(h) if removed_by_self_update(&h, VERSION, &s.paths.cache().join("update")) => App::Removed,
        _ => App::No,
    }
}

/// When the first release check after the agent starts is due. A schedule
/// saved by the previous run (possibly by the version before an upgrade) is
/// kept, so restarts do not add checks. But when an older agent's upgrade
/// removed the app, the check that puts it back runs soon: the saved
/// schedule is up to `check_hours` away.
fn first_check(saved: Option<UtcTimestamp>, now: UtcTimestamp, check_hours: u32, restore_app: bool) -> UtcTimestamp {
    let soon = now + FIRST_CHECK;
    match saved {
        Some(next) if !restore_app => next.min(soon + TimeDelta::hours(i64::from(check_hours))),
        Some(next) => next.min(soon),
        None => soon,
    }
}

/// The Debian version of a package built from `version` (`packaging/build-linux.sh`).
fn deb_version(version: &str) -> String {
    format!("{}-1", version.replace('-', "~"))
}

/// Did the last apt transaction in `history` (`/var/log/apt/history.log`)
/// that touched the app remove it while upgrading the agent to `running`
/// from the self-update folder `update_dir`? The updater of agents before
/// 1.0.4 ran `apt-get install -y <agent .deb>` alone, and apt removed the
/// app, which needs the agent of its own version. A removal by anyone else,
/// or an app installed or removed since, is left alone.
fn removed_by_self_update(history: &str, running: &str, update_dir: &Path) -> bool {
    // "Upgrade: khandaq:amd64 (1.0.2-1, 1.0.4-1), libfoo:amd64 (1, 2)"
    fn packages(value: &str) -> impl Iterator<Item = (&str, &str)> {
        value.split("), ").filter_map(|item| {
            let (name, versions) = item.split_once(" (")?;
            Some((name.split(':').next().unwrap_or(name).trim(), versions.trim_end_matches(')')))
        })
    }
    let target = deb_version(running);
    let dir = update_dir.display().to_string();
    let mut removed = false;
    for entry in history.split(
        "

",
    ) {
        let field = |name: &str| entry.lines().find_map(|l| l.strip_prefix(name)).map(str::trim).unwrap_or("");
        let touches = |name: &str| packages(field(name)).any(|(p, _)| p == APP_DEB);
        if !["Install:", "Upgrade:", "Downgrade:", "Reinstall:", "Remove:", "Purge:"].iter().any(|f| touches(f)) {
            continue;
        }
        let agent_to_running = packages(field("Upgrade:"))
            .chain(packages(field("Downgrade:")))
            .any(|(p, v)| p == "khandaq" && v.rsplit(", ").next() == Some(target.as_str()));
        let ours = field("Commandline:").starts_with("/usr/bin/apt-get install -y --allow-downgrades")
            && field("Commandline:").contains(&format!("{dir}/"));
        removed = (touches("Remove:") || touches("Purge:")) && agent_to_running && ours;
    }
    removed
}

/// What the app needs from a verified release manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AppPick {
    /// Not installed (or not Debian): the agent's package alone.
    None,
    /// Install these with the agent's package.
    With { artifact: Artifact, rollback: Option<Artifact> },
    /// Installed, but the release has no app package.
    Missing,
    /// Removed by an older agent's upgrade to this very version: put the
    /// app back (the agent's package of this version goes along, unchanged).
    Restore { agent: Artifact, app: Artifact },
}

fn pick_app(app: App, m: &khandaq_update::Manifest, running: &Version, d: &Decision) -> AppPick {
    let platform = khandaq_update::platform();
    match (app, d) {
        (App::No, _) => AppPick::None,
        (_, Decision::Available { .. }) => match khandaq_update::select_package(m, running, &platform, APP_KIND) {
            Ok((artifact, rollback)) => AppPick::With { artifact, rollback },
            Err(_) => AppPick::Missing,
        },
        (App::Removed, Decision::UpToDate) => {
            let get = |kind| khandaq_update::select_package(m, running, &platform, kind).map(|(a, _)| a);
            match (get("deb"), get(APP_KIND)) {
                (Ok(agent), Ok(app)) => AppPick::Restore { agent, app },
                _ => AppPick::None,
            }
        }
        _ => AppPick::None,
    }
}

fn app_missing(version: &str) -> String {
    format!(
        "Al-Khandaq {version} has no package of the Linux app (khandaq-desktop) in this channel; the agent is not updated alone \
         because apt would remove the app. Install both packages of {version} by hand, or wait for the next release"
    )
}

#[derive(Default)]
pub struct Service {
    setup: OnceLock<Setup>,
    saved: Mutex<Saved>,
    /// Serialises checks, installs and imports (and the trust file).
    busy: Mutex<()>,
    wake: AtomicBool,
}

/// The pinned keys for `kind`, plus the `dev_*_keys` in development builds.
fn keys(kind: Kind, cfg: &UpdateConfig) -> Keys {
    let mut keys = Keys::pinned(kind);
    if DEV_UPDATES {
        let dev = match kind {
            Kind::Release => &cfg.dev_release_keys,
            Kind::Content => &cfg.dev_content_keys,
        };
        let parse = |v: &Vec<String>| v.iter().filter_map(|k| PublicKey::from_base64(k, true)).collect::<Vec<_>>();
        keys.targets.extend(parse(dev));
        keys.timestamp.extend(parse(&cfg.dev_timestamp_keys));
    }
    keys
}

/// How this copy was installed: `msi`/`exe` (Inno) on Windows, `deb`/`rpm`
/// on Linux, `pkg` or `pkg-agent` on macOS. The installed binary manifest
/// identifies the current Mac variant even when both receipts exist.
fn package_kind() -> Option<String> {
    if cfg!(windows) {
        let exe = std::env::current_exe().ok()?;
        let dir = exe.parent()?;
        return Some(if dir.join("unins000.exe").is_file() { "exe" } else { "msi" }.into());
    }
    if cfg!(target_os = "macos") {
        let receipt = |id: &str| Path::new("/var/db/receipts").join(format!("{id}.plist")).is_file();
        let manifest = std::fs::read_to_string(Path::new(crate::selfcheck::MACOS_LIBEXEC).join(crate::selfcheck::MANIFEST)).ok();
        return mac_package_kind(receipt(MAC_PKG_IDS[0]), receipt(MAC_PKG_IDS[1]), manifest.as_deref()).map(str::to_owned);
    }
    if Path::new("/var/lib/dpkg/info/khandaq.list").is_file() {
        return Some("deb".into());
    }
    let rpm = std::process::Command::new("/usr/bin/rpm").args(["-q", "khandaq"]).output().ok()?;
    rpm.status.success().then(|| "rpm".into())
}

fn mac_package_kind(full_receipt: bool, agent_receipt: bool, manifest: Option<&str>) -> Option<&'static str> {
    let entries = manifest.and_then(|text| crate::selfcheck::parse(text).ok()).filter(|entries| {
        ["khandaq-agent", "khandaq-scan-worker", "khandaq"].iter().all(|required| entries.iter().any(|(_, name)| name == required))
    });
    if let Some(entries) = entries {
        // postinstall starts the agent before Installer commits its receipt.
        return Some(if entries.iter().any(|(_, name)| name == "khandaq-approve") { "pkg" } else { "pkg-agent" });
    }
    if full_receipt {
        Some("pkg")
    } else if agent_receipt {
        Some("pkg-agent")
    } else {
        None
    }
}

impl Service {
    /// `managed`: organisation policy (Group Policy/ADMX, Intune,
    /// `policy.d`) or a fleet applies; it decides the default `mode`.
    pub fn open(&self, paths: &Paths, cfg: &UpdateConfig, install_id: Option<String>, managed: bool) {
        let setup = Setup {
            release_keys: keys(Kind::Release, cfg),
            content_keys: keys(Kind::Content, cfg),
            mode: cfg.effective_mode(managed),
            ledger: trust::Ledger::System,
            cfg: cfg.clone(),
            paths: paths.clone(),
            package: package_kind(),
            install_id,
            dpkg: Dpkg::default(),
        };
        let mut saved: Saved = read_json(&paths.state_dir().join(SAVED)).unwrap_or_default();
        let now = UtcTimestamp::now();
        let restore_due = app_state(&setup) == App::Removed && saved.app_restored.as_deref() != Some(VERSION);
        saved.next_check = Some(first_check(saved.next_check, now, cfg.check_hours, restore_due));
        // After a reinstall the system ledger still knows when a manifest last verified.
        let ledger_seen = trust::load(paths, &setup.ledger).channel(Kind::Release, &cfg.channel).and_then(|c| c.accepted_at);
        saved.last_valid_release = saved.last_valid_release.max(ledger_seen);
        saved.watch_since.get_or_insert(now);
        publish_staleness(Self::disabled(&setup), &saved, now);
        *lock(&self.saved) = saved;
        let _ = self.setup.set(setup);
        write_heartbeat(paths);
    }

    fn setup(&self) -> Result<&Setup, String> {
        self.setup.get().ok_or_else(|| "the update service is still starting".into())
    }

    /// Why self-update is off, if it is.
    fn disabled(s: &Setup) -> Option<String> {
        if !s.cfg.enabled {
            Some("turned off in agent.toml ([update] enabled = false)".into())
        } else if !s.release_keys.usable() {
            Some("this copy of Al-Khandaq was built without automatic updates; install new versions with the installer".into())
        } else if s.package.is_none() {
            Some("not installed from an Al-Khandaq package".into())
        } else {
            None
        }
    }

    fn save(&self, s: &Setup, saved: &Saved) {
        if let Err(e) = write_json(&s.paths, SAVED, saved) {
            tracing::warn!(error = %e, "could not save the self-update state");
        }
    }

    fn update(&self, f: impl FnOnce(&mut Saved)) {
        let mut saved = lock(&self.saved);
        f(&mut saved);
        if let Ok(s) = self.setup() {
            self.save(s, &saved);
        }
    }

    pub fn request_check(&self) {
        self.wake.store(true, Ordering::SeqCst);
    }

    pub fn status(&self) -> SelfUpdateStatus {
        let saved = lock(&self.saved).clone();
        let (channel, mode, disabled, content_enabled) = match self.setup() {
            Ok(s) => (s.cfg.channel.clone(), s.mode.clone(), Self::disabled(s), s.cfg.content && s.content_keys.usable()),
            Err(e) => (String::new(), String::new(), Some(e), false),
        };
        let mut content = content_status(&khandaq_av::content::content_dir(), UtcTimestamp::now());
        content.enabled = content_enabled;
        content.last_check = saved.content_last_check;
        content.last_error = saved.content_last_error.clone();
        content.hold = saved.content_hold.clone();
        if !content_enabled && content.last_error.is_none() {
            content.last_error = Some(match self.setup() {
                Ok(s) if !s.cfg.content => "turned off in agent.toml ([update] content = false)".into(),
                _ => "this copy of Al-Khandaq was built without automatic content updates".into(),
            });
        }
        let stale_since = stale_since(disabled.is_none(), &saved, UtcTimestamp::now());
        SelfUpdateStatus {
            running_version: VERSION.into(),
            channel,
            mode,
            disabled,
            stale_since,
            phase: saved.phase,
            available: saved.available,
            hold: saved.hold,
            scheduled_for: saved.scheduled_for,
            last_check: saved.last_check,
            last_error: saved.last_error,
            last_result: saved.last_result,
            content,
        }
    }

    /// Checks the release channel and records what it offers.
    pub fn check_release(&self, shared: &Shared) -> Result<(), String> {
        let s = self.setup()?;
        if let Some(why) = Self::disabled(s) {
            self.update(|v| {
                v.phase = UpdatePhase::Idle;
                v.last_error = None;
            });
            return Err(format!("self-update is off: {why}"));
        }
        let _busy = lock(&self.busy);
        let now = UtcTimestamp::now();
        let mut reached = false;
        let result = (|| -> Result<(Decision, khandaq_update::Manifest, AppPick), String> {
            let src = Source::new(s.cfg.base(), TIMEOUT);
            let files = fetch_signed(&src, &s.cfg.channel, &mut reached)?;
            let accepted = verify_channel(s, Kind::Release, &files, Freshness::Required, now)?;
            let running = Version::parse(VERSION).map_err(|e| e.to_string())?;
            let package = s.package.as_deref().unwrap_or("msi");
            let d =
                khandaq_update::decide_release(&accepted.manifest, &running, &khandaq_update::platform(), package, s.install_id.as_deref())
                    .map_err(|e| e.to_string())?;
            let app = pick_app(app_state(s), &accepted.manifest, &running, &d);
            Ok((d, accepted.manifest, app))
        })();
        let disabled = Self::disabled(s);
        let (decision, m, app) = match result {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "release check failed");
                self.update(|v| {
                    v.last_check = Some(now);
                    v.last_error = Some(e.clone());
                    if reached {
                        v.last_reached = Some(now);
                    }
                    publish_staleness(disabled.clone(), v, now);
                });
                return Err(e);
            }
        };
        let restore = match &app {
            AppPick::Restore { agent, app } => Some((agent.clone(), app.clone())),
            _ => None,
        };
        self.apply_decision(shared, s, decision, app, &m, now);
        if let Some((agent, app)) = restore {
            self.restore_app(shared, s, &agent, &app);
        }
        Ok(())
    }

    /// Puts the app back after an agent before 1.0.4 upgraded itself alone
    /// and apt removed the app: the agent's and the app's packages of the
    /// running version, from the verified manifest, in one apt transaction
    /// (the agent's is already installed, so only the app changes). Once per
    /// version; a failure is reported like an upgrade's.
    fn restore_app(&self, shared: &Shared, s: &Setup, agent: &Artifact, app: &Artifact) {
        if lock(&self.saved).app_restored.as_deref() == Some(VERSION) {
            return;
        }
        tracing::warn!(version = VERSION, "the Al-Khandaq app was removed by the previous upgrade; reinstalling it");
        let offer = Offer { version: VERSION.into(), artifact: agent.clone(), rollback: None, app: Some(app.clone()), app_rollback: None };
        let staged = stage_online(s, &offer).map(|st| Staged { rollback: None, rollback_digest: None, ..st });
        match staged {
            Ok(st) => {
                self.update(|v| v.app_restored = Some(VERSION.into()));
                self.start_install(shared, s, &st, "policy:self-update");
            }
            // Tried again at the next check.
            Err(e) => {
                tracing::error!(error = %e, "the app package for the reinstall was refused");
                audit(shared, "agent.update.install", &format!("Reinstall the Al-Khandaq app {VERSION}"), VERSION, false, &e, "agent");
            }
        }
    }

    /// Records what a verified release manifest means, schedules it when
    /// the install policy says so, and announces a new version once.
    fn apply_decision(
        &self,
        shared: &Shared,
        s: &Setup,
        decision: Decision,
        app: AppPick,
        m: &khandaq_update::Manifest,
        now: UtcTimestamp,
    ) {
        let disabled = Self::disabled(s);
        let available = |a: Option<&Artifact>, rollback: bool| AvailableRelease {
            version: m.version.clone(),
            notes: m.notes.clone(),
            notes_url: m.notes_url.clone(),
            size_bytes: a.map_or(0, |a| a.size),
            published_at: m.issued_at,
            rollback_available: rollback,
        };
        let mut toast = None;
        let automatic = s.mode == "auto" || (s.mode == "security" && m.security);
        self.update(|v| {
            v.last_check = Some(now);
            v.last_error = None;
            v.last_reached = Some(now);
            v.last_valid_release = Some(now);
            publish_staleness(disabled.clone(), v, now);
            match decision {
                Decision::UpToDate => {
                    v.phase = UpdatePhase::UpToDate;
                    (v.available, v.offer, v.hold, v.scheduled_for) = (None, None, None, None);
                }
                Decision::Available { artifact, .. } if app == AppPick::Missing => {
                    v.available = Some(available(Some(&artifact), false));
                    (v.offer, v.scheduled_for) = (None, None);
                    if v.phase != UpdatePhase::Installing {
                        v.phase = UpdatePhase::Available;
                    }
                    v.hold = Some(app_missing(&m.version));
                }
                Decision::Available { artifact, rollback } => {
                    let rollback_ok = rollback.is_some() || has_kept_package(&s.paths);
                    v.available = Some(available(Some(&artifact), rollback_ok));
                    let same = v.offer.as_ref().is_some_and(|o| o.version == m.version);
                    let (app, app_rollback) = match app {
                        AppPick::With { artifact, rollback } => (Some(artifact), rollback),
                        _ => (None, None),
                    };
                    v.offer = Some(Offer { version: m.version.clone(), artifact, rollback, app, app_rollback });
                    v.hold = None;
                    if !same || matches!(v.phase, UpdatePhase::Idle | UpdatePhase::UpToDate | UpdatePhase::Failed) {
                        v.phase = UpdatePhase::Available;
                    }
                    if automatic && v.phase == UpdatePhase::Available {
                        v.phase = UpdatePhase::Scheduled;
                        v.now = false;
                        v.scheduled_for = Some(next_window_start(&shared.updates.settings(), &Zoned::now()));
                    }
                    if v.notified.as_deref() != Some(&m.version) {
                        v.notified = Some(m.version.clone());
                        toast = Some(m.version.clone());
                    }
                }
                Decision::NotInCohort { cohort, percent } => {
                    let a = m.artifacts.first();
                    v.available = Some(available(a, false));
                    v.phase = UpdatePhase::Available;
                    v.hold = Some(format!("staged rollout: {percent} % of computers so far (this one is in group {cohort})"));
                }
                Decision::Halted => {
                    v.available = Some(available(None, false));
                    (v.offer, v.scheduled_for) = (None, None);
                    v.phase = UpdatePhase::Available;
                    v.hold = Some("the publisher halted this release".into());
                }
                Decision::TooOld { min_version } => {
                    v.available = Some(available(None, false));
                    (v.offer, v.scheduled_for) = (None, None);
                    v.phase = UpdatePhase::Available;
                    v.hold = Some(format!("this version is too old to update itself; install {min_version} or newer by hand first"));
                }
            }
        });
        if let Some(version) = toast {
            event(
                shared,
                "agent.update",
                Severity::Low,
                Status::Warn,
                format!("Al-Khandaq {version} is available"),
                "Open Settings to install it now or tonight.",
                true,
            );
        }
    }

    /// "Install now" / "Install tonight" (an administrator).
    pub fn install(&self, shared: &Shared, when: InstallWhen, by: &str) -> Result<SelfUpdateStatus, String> {
        let s = self.setup()?;
        if let Some(why) = Self::disabled(s) {
            return Err(format!("self-update is off: {why}"));
        }
        let at = match when {
            InstallWhen::Now => UtcTimestamp::now(),
            InstallWhen::Tonight => next_window_start(&shared.updates.settings(), &Zoned::now()),
        };
        {
            let mut v = lock(&self.saved);
            if v.phase == UpdatePhase::Installing {
                return Err("an update is already installing".into());
            }
            let Some(offer) = &v.offer else { return Err("no update is available to install".into()) };
            tracing::info!(version = %offer.version, ?when, by, "self-update install requested");
            v.phase = UpdatePhase::Scheduled;
            v.scheduled_for = Some(at);
            v.now = when == InstallWhen::Now;
            self.save(s, &v);
        }
        self.wake.store(true, Ordering::SeqCst);
        Ok(self.status())
    }

    pub fn cancel(&self) -> bool {
        let mut cancelled = false;
        self.update(|v| {
            if v.phase == UpdatePhase::Scheduled {
                v.phase = UpdatePhase::Available;
                v.scheduled_for = None;
                cancelled = true;
            }
        });
        cancelled
    }

    /// One pass of the background thread.
    pub fn tick(&self, shared: &Shared) {
        let Ok(s) = self.setup() else { return };
        write_heartbeat(&s.paths);
        self.pick_up_result(shared, s);
        let now = UtcTimestamp::now();
        let woken = self.wake.swap(false, Ordering::SeqCst);
        let due = lock(&self.saved).next_check.is_none_or(|n| now >= n);
        if woken || due {
            if Self::disabled(s).is_none() {
                let _ = self.check_release(shared);
            }
            if s.cfg.content {
                let _ = feeds::check(self, shared);
                match khandaq_av::updater::auto_install_if_missing() {
                    Ok(Some(detail)) => {
                        tracing::info!(%detail, "antivirus rule pack installed");
                        let _ =
                            shared.commands.send(crate::agent::Command::Rescan(vec!["av.rules.status".into(), "av.content.age".into()]));
                    }
                    Ok(None) => {}
                    Err(e) => tracing::warn!(error = %e, "could not install the antivirus rule pack; will try again at the next check"),
                }
            }
            // ±10 % jitter so a fleet does not hit the server at once.
            let hours = f64::from(s.cfg.check_hours);
            let jitter = (rand_unit() - 0.5) * 0.2 * hours;
            let next = now + TimeDelta::seconds(((hours + jitter) * 3600.0) as i64);
            self.update(|v| v.next_check = Some(next));
        }
        self.run_schedule(shared, s, now);
    }

    fn run_schedule(&self, shared: &Shared, s: &Setup, now: UtcTimestamp) {
        let (offer, staged, at, now_mode) = {
            let v = lock(&self.saved);
            if v.phase != UpdatePhase::Scheduled {
                return;
            }
            let Some(offer) = v.offer.clone() else { return };
            (offer, v.staged.clone(), v.scheduled_for.unwrap_or(now), v.now)
        };
        let settings = shared.updates.settings();
        let block = if now_mode { None } else { gate(&settings, &Zoned::now()) };
        let staged = match staged.filter(|st| {
            st.version == offer.version
                && st.package.is_file()
                && st.package_digest.sha256.len() == 64
                && st.app.is_some() == offer.app.is_some()
        }) {
            Some(st) => st,
            None => {
                // Download ahead of time, but not over a metered connection or on battery.
                if let Some(why) = block.as_deref().filter(|w| !w.contains("window")) {
                    self.update(|v| v.hold = Some(why.to_string()));
                    return;
                }
                self.update(|v| v.phase = UpdatePhase::Downloading);
                let _busy = lock(&self.busy);
                match stage_online(s, &offer) {
                    Ok(st) => {
                        tracing::info!(version = %st.version, signer = %st.signer, "update package downloaded and verified");
                        self.update(|v| {
                            v.staged = Some(st.clone());
                            v.phase = UpdatePhase::Scheduled;
                            v.hold = None;
                        });
                        st
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "update package refused");
                        audit(
                            shared,
                            "agent.update.install",
                            &format!("Install Al-Khandaq {}", offer.version),
                            &offer.version,
                            false,
                            &e,
                            "agent",
                        );
                        self.update(|v| {
                            v.phase = UpdatePhase::Failed;
                            v.last_error = Some(e);
                        });
                        return;
                    }
                }
            }
        };
        if now < at {
            return;
        }
        if let Some(why) = block {
            // Missed or blocked: try in the next window.
            let next = next_window_start(&settings, &(Zoned::now() + TimeDelta::hours(1)));
            self.update(|v| {
                v.hold = Some(why);
                v.scheduled_for = Some(next);
            });
            return;
        }
        let approver = if now_mode { "administrator" } else { "policy:self-update" };
        self.start_install(shared, s, &staged, approver);
    }

    fn start_install(&self, shared: &Shared, s: &Setup, staged: &Staged, approver: &str) {
        let restore = staged.version == VERSION;
        let summary = if restore {
            format!("Reinstall the Al-Khandaq app {}", staged.version)
        } else {
            format!("Install Al-Khandaq {}", staged.version)
        };
        if staged.app.is_none() && app_state(s) == App::Installed {
            // Installed since the package was staged: the agent alone would remove it.
            let e = app_missing(&staged.version);
            audit(shared, "agent.update.install", &summary, &staged.version, false, &e, approver);
            self.update(|v| {
                v.staged = None;
                v.phase = UpdatePhase::Failed;
                v.last_error = Some(e);
            });
            return;
        }
        let run_id = crate::actions::new_id();
        let state = s.paths.state_dir();
        let cache = s.paths.cache().join("update");
        let plan = install::Plan {
            run_id: run_id.clone(),
            from: VERSION.into(),
            to: staged.version.clone(),
            kind: s.package.clone().unwrap_or_else(|| "msi".into()),
            package: staged.package.clone(),
            package_digest: staged.package_digest.clone(),
            rollback: staged.rollback.clone(),
            rollback_digest: staged.rollback_digest.clone(),
            companion: staged.app.clone(),
            companion_digest: staged.app_digest.clone(),
            rollback_companion: staged.app_rollback.clone(),
            rollback_companion_digest: staged.app_rollback_digest.clone(),
            heartbeat: state.join(install::HEARTBEAT),
            result: state.join(install::RESULT),
            log_dir: s.paths.logs(),
            keep_dir: cache.join("installed"),
            health_timeout_secs: s.cfg.health_timeout_secs,
            simulate: DEV_UPDATES && s.cfg.dev_simulate_install,
        };
        let plan_path = state.join(install::PLAN);
        let started = write_json(&s.paths, install::PLAN, &plan)
            .map_err(|e| format!("writing the upgrade plan: {e}"))
            .and_then(|_| install::spawn_helper(&cache.join("helper"), &plan_path));
        match started {
            Ok(()) => {
                let detail = format!(
                    "package verified (SHA-256, signer {}){}, upgrade helper started{}",
                    staged.signer,
                    if plan.companion.is_some() { ", with the app package (khandaq-desktop)" } else { "" },
                    if restore {
                        ""
                    } else if plan.rollback.is_some() {
                        ", rollback package ready"
                    } else {
                        ", no rollback package"
                    }
                );
                tracing::info!(to = %staged.version, %detail, "self-update started");
                audit(shared, "agent.update.install", &summary, &staged.version, true, &detail, approver);
                if !restore {
                    event(
                        shared,
                        "agent.update",
                        Severity::Low,
                        Status::Pass,
                        format!("Installing Al-Khandaq {}", staged.version),
                        "The agent restarts during the upgrade.",
                        false,
                    );
                }
                self.update(|v| {
                    v.phase = UpdatePhase::Installing;
                    v.installing = Some(run_id);
                    v.hold = None;
                });
            }
            Err(e) => {
                tracing::error!(error = %e, "self-update could not start");
                audit(shared, "agent.update.install", &summary, &staged.version, false, &e, approver);
                self.update(|v| {
                    v.phase = UpdatePhase::Failed;
                    v.last_error = Some(e);
                });
            }
        }
    }

    /// `khandaq self-update import <file>.kqrelease`: verifies the bundle
    /// (timestamp expiry aside, see `packaging/UPDATES.md`), stages its
    /// package for this platform and installs it now or tonight, with the
    /// same helper, re-hash and rollback as an online update. The rollout
    /// cohort is ignored (an administrator chose this); a halt is not.
    pub fn import_release(&self, shared: &Shared, path: &Path, when: InstallWhen, by: &str) -> Result<SelfUpdateStatus, String> {
        let s = self.setup()?;
        if let Some(why) = Self::disabled(s) {
            return Err(format!("self-update is off: {why}"));
        }
        if lock(&self.saved).phase == UpdatePhase::Installing {
            return Err("an update is already installing".into());
        }
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let now = UtcTimestamp::now();
        let result = {
            let _busy = lock(&self.busy);
            import_stage(s, path, now)
        };
        let (offer, staged, m) = match result {
            Ok(r) => r,
            Err(e) => {
                audit(shared, "agent.update.import", &format!("Import release bundle {name}"), &name, false, &e, by);
                return Err(e);
            }
        };
        let detail = format!(
            "{} verified from {name} (package SHA-256 and signer {}); installing {}",
            m.version,
            staged.signer,
            match when {
                InstallWhen::Now => "now",
                InstallWhen::Tonight => "tonight",
            }
        );
        audit(shared, "agent.update.import", &format!("Import release bundle {name}"), &m.version, true, &detail, by);
        let at = match when {
            InstallWhen::Now => now,
            InstallWhen::Tonight => next_window_start(&shared.updates.settings(), &Zoned::now()),
        };
        self.update(|v| {
            v.available = Some(AvailableRelease {
                version: m.version.clone(),
                notes: m.notes.clone(),
                notes_url: m.notes_url.clone(),
                size_bytes: offer.artifact.size,
                published_at: m.issued_at,
                rollback_available: staged.rollback.is_some(),
            });
            v.offer = Some(offer);
            v.staged = Some(staged);
            v.hold = None;
            v.last_error = None;
            v.last_valid_release = Some(now);
            v.phase = UpdatePhase::Scheduled;
            v.scheduled_for = Some(at);
            v.now = when == InstallWhen::Now;
            publish_staleness(None, v, now);
        });
        self.wake.store(true, Ordering::SeqCst);
        Ok(self.status())
    }

    /// The helper's result, once (on the new agent after an upgrade, or on
    /// the old one after a rollback).
    fn pick_up_result(&self, shared: &Shared, s: &Setup) {
        #[derive(Deserialize)]
        struct Written {
            run_id: String,
            result: UpgradeResult,
        }
        let path = s.paths.state_dir().join(install::RESULT);
        let Some(w) = read_json::<Written>(&path) else { return };
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(s.paths.state_dir().join(install::PLAN));
        // Setup closed the tray on every desktop, whichever way it ended, and
        // cannot start it there itself: it ran in the service's session.
        #[cfg(windows)]
        if let Some(tray) = std::env::current_exe().ok().map(|e| e.with_file_name("khandaq-tray.exe")).filter(|p| p.is_file()) {
            crate::ipc::session::start_on_desktops(&tray);
        }
        let r = w.result;
        tracing::info!(run_id = %w.run_id, ok = r.ok, rolled_back = r.rolled_back, detail = %r.detail, "upgrade result");
        audit(shared, "agent.update.result", &format!("Upgrade Al-Khandaq {} to {}", r.from, r.to), &r.to, r.ok, &r.detail, "agent");
        let (sev, status, summary) = if r.ok && r.from == r.to {
            (Severity::Low, Status::Pass, format!("The Al-Khandaq app {} was reinstalled", r.to))
        } else if r.from == r.to {
            (Severity::Medium, Status::Fail, format!("Reinstalling the Al-Khandaq app {} failed", r.to))
        } else if r.ok {
            (Severity::Low, Status::Pass, format!("Al-Khandaq was updated to {}", r.to))
        } else if r.rolled_back {
            (Severity::Medium, Status::Warn, format!("Al-Khandaq {} did not start; went back to {}", r.to, r.from))
        } else {
            (Severity::Medium, Status::Fail, format!("Updating Al-Khandaq to {} failed", r.to))
        };
        event(shared, "agent.update", sev, status, summary, &r.detail, !r.ok);
        self.update(|v| {
            v.installing = None;
            v.phase = if r.ok { UpdatePhase::UpToDate } else { UpdatePhase::Failed };
            if r.ok {
                (v.available, v.offer, v.staged, v.scheduled_for) = (None, None, None, None);
            } else {
                v.last_error = Some(r.detail.clone());
                v.scheduled_for = None;
            }
            v.last_result = Some(r);
        });
    }
}

fn has_kept_package(paths: &Paths) -> bool {
    std::fs::read_dir(paths.cache().join("update").join("installed")).is_ok_and(|mut rd| rd.any(|e| e.is_ok_and(|e| e.path().is_file())))
}

/// The four signed files of the release channel (`dir` = the channel) or
/// a content channel (`dir` = `content/<channel>`). `reached`: the source
/// answered at all (even "not found"), so the machine is online.
fn fetch_signed(src: &Source, dir: &str, reached: &mut bool) -> Result<(Vec<u8>, String, Vec<u8>, String), String> {
    let answered = |r: &Result<Vec<u8>, String>| r.is_ok() || r.as_ref().is_err_and(|e| e.contains("status"));
    let manifest = src.get(&format!("{dir}/manifest.json"), khandaq_update::MAX_MANIFEST as u64);
    *reached |= answered(&manifest);
    let manifest = manifest?;
    let text = |name: &str| -> Result<String, String> {
        let b = src.get(&format!("{dir}/{name}"), khandaq_update::MAX_SIGNATURE as u64)?;
        String::from_utf8(b).map_err(|_| format!("{name} is not text"))
    };
    let sig = text("manifest.json.sig")?;
    let ts = src.get(&format!("{dir}/timestamp.json"), khandaq_update::MAX_TIMESTAMP as u64)?;
    let ts_sig = text("timestamp.json.sig")?;
    Ok((manifest, sig, ts, ts_sig))
}

/// Verifies a channel's files against the pinned keys and both trust
/// ledgers, and saves both when they pass.
fn verify_channel(
    s: &Setup,
    kind: Kind,
    (manifest, sig, ts, ts_sig): &(Vec<u8>, String, Vec<u8>, String),
    freshness: Freshness,
    now: UtcTimestamp,
) -> Result<Accepted, String> {
    let keys = match kind {
        Kind::Release => &s.release_keys,
        Kind::Content => &s.content_keys,
    };
    let store = trust::load(&s.paths, &s.ledger);
    let files = Signed { manifest, signature: sig, timestamp: ts, timestamp_signature: ts_sig };
    let expect = Expect { kind, channel: &s.cfg.channel, now, freshness };
    let a = khandaq_update::verify(files, keys, &store, expect).map_err(|e| e.to_string())?;
    trust::save(&s.paths, &s.ledger, &a.store)?;
    tracing::info!(
        %kind,
        version = %a.manifest.version,
        sequence = a.manifest.sequence,
        key = %a.key_id,
        timestamp_key = %a.timestamp_key_id,
        "manifest and timestamp verified"
    );
    Ok(a)
}

/// Downloads (resumably) and verifies the package and the N-1 package.
fn stage_online(s: &Setup, offer: &Offer) -> Result<Staged, String> {
    let src = Source::new(s.cfg.base(), Duration::from_secs(30 * 60));
    stage(s, offer, |a, dest| src.download(&format!("{}/{}", s.cfg.channel, a.path), dest, a.size))
}

/// Puts the package (and the N-1 package when listed) into
/// `<cache>\update\<version>\` with `fetch`, then checks each against
/// its signed size and SHA-256 and its publisher signature.
fn stage(s: &Setup, offer: &Offer, mut fetch: impl FnMut(&Artifact, &Path) -> Result<(), String>) -> Result<Staged, String> {
    let dir = s.paths.cache().join("update").join(&offer.version);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut get = |a: &Artifact| -> Result<(PathBuf, String), String> {
        let name = a.path.rsplit('/').next().unwrap_or("package");
        let dest = dir.join(name);
        if khandaq_update::verify_file(a, &dest).is_err() {
            fetch(a, &dest)?;
        }
        khandaq_update::verify_file(a, &dest).map_err(|e| {
            let _ = std::fs::remove_file(&dest);
            format!("{}: {e}", a.path)
        })?;
        let signer = publisher(&dest, a, s)?;
        Ok((dest, signer))
    };
    let digest = |a: &Artifact| install::Digest { size: a.size, sha256: a.sha256.clone() };
    let (package, signer) = get(&offer.artifact)?;
    let kept_dir = s.paths.cache().join("update").join("installed");
    // The package kept from the last self-update, if any, hashed now so the
    // helper can tell if it changes before a rollback.
    let kept = |dir: &Path| -> Result<(Option<PathBuf>, Option<install::Digest>), String> {
        let kept = std::fs::read_dir(dir).ok().and_then(|mut rd| rd.find_map(|e| e.ok().map(|e| e.path()).filter(|p| p.is_file())));
        let d = kept.as_deref().map(install::Digest::of).transpose()?;
        Ok((kept, d))
    };
    let (rollback, rollback_digest) = match &offer.rollback {
        Some(a) => (Some(get(a)?.0), Some(digest(a))),
        None => kept(&kept_dir)?,
    };
    let (app, app_digest) = match &offer.app {
        Some(a) => (Some(get(a)?.0), Some(digest(a))),
        None => (None, None),
    };
    let (app_rollback, app_rollback_digest) = match (&offer.app, &offer.app_rollback) {
        (None, _) => (None, None),
        (Some(_), Some(a)) => (Some(get(a)?.0), Some(digest(a))),
        // The kept app package, if it is of the same version as the agent's N-1.
        (Some(_), None) => match kept(&kept_dir.join(install::KEPT_COMPANION))? {
            (Some(p), d) if same_deb_version(&p, rollback.as_deref()) => (Some(p), d),
            _ => (None, None),
        },
    };
    Ok(Staged {
        version: offer.version.clone(),
        package,
        package_digest: digest(&offer.artifact),
        rollback,
        rollback_digest,
        signer,
        app,
        app_digest,
        app_rollback,
        app_rollback_digest,
    })
}

/// `khandaq-desktop_1.0.4-1_amd64.deb` and `khandaq_1.0.4-1_amd64.deb`: the same version.
fn same_deb_version(a: &Path, b: Option<&Path>) -> bool {
    let version = |p: &Path| p.file_name().and_then(|n| n.to_str()).and_then(|n| n.split('_').nth(1)).map(str::to_owned);
    b.is_some_and(|b| version(a).is_some() && version(a) == version(b))
}

/// Verifies a `.kqrelease` and stages its package for this platform.
fn import_stage(s: &Setup, path: &Path, now: UtcTimestamp) -> Result<(Offer, Staged, khandaq_update::Manifest), String> {
    let mut bundle = khandaq_update::bundle::Bundle::open(path).map_err(|e| e.to_string())?;
    let files = (bundle.manifest.clone(), bundle.signature.clone(), bundle.timestamp.clone(), bundle.timestamp_signature.clone());
    let accepted = verify_channel(s, Kind::Release, &files, Freshness::Offline, now)?;
    let m = accepted.manifest;
    let running = Version::parse(VERSION).map_err(|e| e.to_string())?;
    let package = s.package.as_deref().unwrap_or("msi");
    let (artifact, rollback) = match khandaq_update::decide_release_offline(&m, &running, &khandaq_update::platform(), package)
        .map_err(|e| e.to_string())?
    {
        Decision::Available { artifact, rollback } => (artifact, rollback),
        Decision::UpToDate => return Err(format!("Al-Khandaq {} is already installed", m.version)),
        Decision::Halted => return Err(format!("the publisher halted {}; it is not installed", m.version)),
        Decision::TooOld { min_version } => return Err(format!("this version is too old for {}; install {min_version} first", m.version)),
        Decision::NotInCohort { .. } => unreachable!("imports ignore the cohort"),
    };
    // A bundle may leave out the N-1 package; the kept one is used then.
    let rollback = rollback.filter(|a| bundle.has(a));
    let (app, app_rollback) = match app_state(s) {
        App::No => (None, None),
        _ => match khandaq_update::select_package(&m, &running, &khandaq_update::platform(), APP_KIND) {
            Ok((a, r)) if bundle.has(&a) => (Some(a), r.filter(|r| bundle.has(r))),
            _ => return Err(app_missing(&m.version).replace("in this channel", "in this bundle")),
        },
    };
    let offer = Offer { version: m.version.clone(), artifact, rollback, app, app_rollback };
    let staged = stage(s, &offer, |a, dest| bundle.extract(a, dest).map_err(|e| e.to_string()))?;
    Ok((offer, staged, m))
}

/// Installer package ids of the macOS packages (`packaging/build-macos.sh`).
pub const MAC_PKG_IDS: &[&str] = &["org.alkhandaq.pkg", "org.alkhandaq.agent.pkg"];

/// What `pkgutil --check-signature` says about a package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkgSignature {
    /// "Developer ID Installer: Akhund Baba (ABCDE12345)", the leaf certificate.
    pub subject: String,
    pub team: Option<String>,
    pub notarized: bool,
}

/// Reads `pkgutil --check-signature` (English whatever the language). Only
/// a package signed with a certificate Apple issued, and trusted, passes:
/// "Status: signed by a developer certificate issued by Apple for
/// distribution" (or Apple's own); the first certificate in the chain
/// is the signer.
pub fn parse_pkg_signature(text: &str) -> Option<PkgSignature> {
    let status = text.lines().find_map(|l| l.trim().strip_prefix("Status:"))?.trim();
    if !(status.starts_with("signed by a developer certificate issued by Apple") || status == "signed Apple Software") {
        return None;
    }
    let subject = text.lines().map(str::trim).find_map(|l| l.strip_prefix("1. "))?.trim().to_string();
    let team = subject
        .rsplit_once('(')
        .map(|(_, t)| t.trim_end_matches(')').to_string())
        .filter(|t| t.len() == 10 && t.bytes().all(|b| b.is_ascii_alphanumeric()));
    let notarized = text.lines().any(|l| l.trim().starts_with("Notarization: trusted by the Apple notary service"));
    Some(PkgSignature { subject, team, notarized })
}

/// Whether a package signature is the expected publisher: its subject or its
/// team id, case-insensitively.
pub fn pkg_signed_by(sig: &PkgSignature, wanted: &str) -> bool {
    let w = wanted.trim();
    sig.subject.eq_ignore_ascii_case(w) || sig.team.as_deref().is_some_and(|t| t.eq_ignore_ascii_case(w))
}

/// Windows packages must carry an Authenticode signature, macOS packages a
/// Developer ID Installer signature Apple trusts (`pkgutil
/// --check-signature`), of the configured publisher (subject, or team id on
/// macOS), else the manifest's; unsigned only in development builds with
/// `dev_allow_unsigned`. Linux packages rely on the signed manifest.
fn publisher(path: &Path, a: &Artifact, s: &Setup) -> Result<String, String> {
    if matches!(a.package.as_deref(), Some("pkg" | "pkg-agent")) {
        return mac_publisher(path, a, s);
    }
    let windows_package = matches!(a.package.as_deref(), Some("msi" | "exe"));
    if !windows_package {
        return Ok("signed manifest".into());
    }
    let wanted = s.cfg.publisher.as_deref().or(a.authenticode_subject.as_deref());
    let unsigned_ok = DEV_UPDATES && s.cfg.dev_allow_unsigned;
    #[cfg(windows)]
    let found = khandaq_core::safe::authenticode::embedded_signature(path).map(|e| WindowsSigner {
        subject: e.signer.subject,
        thumbprint: khandaq_update::sha256_hex(&e.leaf_der),
        trusted_root: e.trusted_root,
    });
    #[cfg(not(windows))]
    let found: Option<WindowsSigner> = None;
    let pins = khandaq_update::keys::publisher_thumbprints();
    let r = windows_publisher(found, &pins, wanted, unsigned_ok, !DEV_UPDATES);
    if r.as_deref().is_ok_and(|l| l.starts_with("unsigned")) {
        tracing::warn!(path = %path.display(), "installing an UNSIGNED package (update.dev_allow_unsigned)");
    }
    r
}

/// The verified signer of a Windows package.
#[derive(Debug, Clone)]
struct WindowsSigner {
    subject: String,
    /// SHA-256 of the leaf certificate (DER), lower-case hex.
    thumbprint: String,
    /// Chains to a root Windows trusts; `false` for a self-signed certificate.
    trusted_root: bool,
}

/// Decides a Windows package's signer. The certificate must be one of
/// `pins` (`keys/authenticode.sha256`); release builds (`enforce`) refuse
/// everything while the list is empty, development builds skip the pin
/// then. `wanted` (a CN) is an extra check when set. A self-signed
/// certificate (untrusted root) passes only when it is pinned: the pin, not
/// Windows' root store, is then what vouches for it.
fn windows_publisher(
    found: Option<WindowsSigner>,
    pins: &[String],
    wanted: Option<&str>,
    unsigned_ok: bool,
    enforce: bool,
) -> Result<String, String> {
    if enforce && pins.is_empty() {
        return Err("this build pins no publisher certificate, so it cannot install Windows update packages".into());
    }
    match found {
        Some(sig) => {
            if !pins.is_empty() && !pins.contains(&sig.thumbprint) {
                return Err(format!("signed by {:?} with certificate {}, which is not the pinned publisher", sig.subject, sig.thumbprint));
            }
            if !sig.trusted_root && !pins.contains(&sig.thumbprint) {
                return Err(format!("signed by {:?} with an untrusted certificate {} that is not pinned", sig.subject, sig.thumbprint));
            }
            if let Some(w) = wanted
                && !sig.subject.eq_ignore_ascii_case(w)
            {
                return Err(format!("signed by {:?}, expected {w:?}", sig.subject));
            }
            Ok(if pins.is_empty() { format!("{} (certificate not pinned: development build)", sig.subject) } else { sig.subject })
        }
        None if unsigned_ok => Ok("unsigned (development build)".into()),
        None if cfg!(windows) => Err("the package has no valid Authenticode signature".into()),
        None => Err("Windows packages cannot be checked on this platform".into()),
    }
}

fn mac_publisher(path: &Path, a: &Artifact, s: &Setup) -> Result<String, String> {
    let wanted = s.cfg.publisher.as_deref().or(a.authenticode_subject.as_deref());
    let unsigned_ok = DEV_UPDATES && s.cfg.dev_allow_unsigned;
    let found = if cfg!(target_os = "macos") {
        std::process::Command::new("/usr/sbin/pkgutil")
            .arg("--check-signature")
            .arg(path)
            .output()
            .ok()
            .and_then(|o| parse_pkg_signature(&String::from_utf8_lossy(&o.stdout)))
    } else {
        None
    };
    match found {
        Some(sig) if wanted.is_none_or(|w| pkg_signed_by(&sig, w)) => {
            if !sig.notarized {
                tracing::warn!(subject = %sig.subject, "the update package is signed but not notarized");
            }
            Ok(sig.subject)
        }
        Some(sig) => Err(format!("signed by {:?}, expected {:?}", sig.subject, wanted.unwrap_or_default())),
        None if unsigned_ok => {
            tracing::warn!(path = %path.display(), "installing an UNSIGNED package (update.dev_allow_unsigned)");
            Ok("unsigned (development build)".into())
        }
        None if cfg!(target_os = "macos") => Err("the package has no Developer ID Installer signature that macOS trusts".into()),
        None => Err("macOS packages cannot be checked on this platform".into()),
    }
}

/// What holds an automatic install back now, if anything.
fn gate(settings: &khandaq_core::updates::UpdateSettings, now: &khandaq_time::Zoned) -> Option<String> {
    let w = window(settings);
    if !w.contains(now.time()) {
        return Some(format!("waiting for the maintenance window ({}-{})", w.start, w.end));
    }
    if !settings.on_metered && khandaq_patch::wua_metered() {
        return Some("waiting: the connection is metered".into());
    }
    if !settings.on_battery && khandaq_patch::policy::on_battery() {
        return Some("waiting: running on battery".into());
    }
    None
}

fn window(settings: &khandaq_core::updates::UpdateSettings) -> khandaq_core::updates::Window {
    settings
        .window
        .clone()
        .unwrap_or_else(|| khandaq_core::updates::Window { start: DEFAULT_WINDOW.0.into(), end: DEFAULT_WINDOW.1.into() })
}

/// The next time the maintenance window opens at or after `from` (now if open).
fn next_window_start(settings: &khandaq_core::updates::UpdateSettings, from: &khandaq_time::Zoned) -> UtcTimestamp {
    let w = window(settings);
    if w.contains(from.time()) {
        return UtcTimestamp::from(from.timestamp());
    }
    let start = Time::strptime("%H:%M", &w.start).unwrap_or(Time::MIN);
    let today = from.date().to_datetime(start);
    let at = if today > from.datetime() { today } else { today + TimeDelta::days(1) };
    khandaq_time::resolve_local(at, khandaq_time::TimeZone::system())
        .map_or(UtcTimestamp::from(from.timestamp()) + TimeDelta::hours(1), |date| UtcTimestamp::from(date.timestamp()))
}

fn rand_unit() -> f64 {
    let mut b = [0u8; 4];
    let _ = getrandom::fill(&mut b);
    f64::from(u32::from_le_bytes(b)) / f64::from(u32::MAX)
}

pub(crate) fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// Into the state folder: through the locked-down handle when the data
/// folder was prepared, else by path (tests).
pub(crate) fn write_json<T: Serialize>(paths: &Paths, name: &str, value: &T) -> std::io::Result<()> {
    let bytes = serde_json::to_vec_pretty(value).map_err(std::io::Error::other)?;
    match paths.state() {
        Ok(dir) => dir.write_atomic(name, &bytes),
        Err(_) => {
            std::fs::create_dir_all(paths.state_dir())?;
            let tmp = paths.state_dir().join(format!("{name}.new"));
            std::fs::write(&tmp, &bytes)?;
            std::fs::rename(tmp, paths.state_dir().join(name))
        }
    }
}

fn write_heartbeat(paths: &Paths) {
    let hb = install::Heartbeat { version: VERSION.into(), pid: std::process::id(), at: UtcTimestamp::now() };
    if let Err(e) = write_json(paths, install::HEARTBEAT, &hb) {
        tracing::debug!(error = %e, "could not write the heartbeat");
    }
}

/// One audit-log row for an update step.
pub(crate) fn audit(shared: &Shared, action_id: &str, summary: &str, item: &str, ok: bool, detail: &str, approver: &str) {
    let now = UtcTimestamp::now();
    let run_id = crate::actions::new_id();
    let plan = ActionPlan {
        action_id: action_id.into(),
        args: Default::default(),
        summary: summary.into(),
        items: vec![PlanItem { name: item.into(), from: None, to: None }],
        reboot_may_be_required: false,
        warnings: Vec::new(),
        planned_at: now,
    };
    let items = vec![ItemOutcome { name: item.into(), succeeded: ok, detail: Some(detail.into()) }];
    let outcome = ActionOutcome {
        action_id: action_id.into(),
        status: ActionOutcome::status_from(&items),
        started_at: now,
        finished_at: UtcTimestamp::now(),
        items,
        reboot_required: false,
        approved_by: approver.into(),
    };
    let written =
        shared.with_store(|st| st.audit_started(&run_id, &plan, approver, None, now).and_then(|_| st.audit_finished(&run_id, &outcome)));
    if let Err(e) = written {
        tracing::warn!(error = %e, action = action_id, "could not write the audit log");
    }
}

/// A History entry; with `toast`, also announced by the tray and app.
pub(crate) fn event(
    shared: &Shared,
    id: &'static str,
    severity: Severity,
    status: Status,
    summary: String,
    remediation: &str,
    toast: bool,
) {
    let meta = MonitorMeta {
        id,
        title: if id == "agent.content" { "Antivirus content" } else { "Al-Khandaq update" },
        domain: Domain::Software,
        targets: Targets::EVERYWHERE,
        description: "Al-Khandaq's own signed updates.",
        requires_admin: false,
    };
    let e = meta.event(severity, status, summary).remediation(remediation);
    if let Err(err) = shared.with_store(|s| s.insert_event(&e)) {
        tracing::warn!(error = %err, "could not record the update event");
    }
    if toast {
        shared.add_event_problem(e);
    }
}

/// The live content bundle, for status and the Protection screen.
pub fn content_status(root: &Path, now: UtcTimestamp) -> ContentStatus {
    let ptr = khandaq_av::content::read_pointer(root);
    let mut st = ContentStatus { previous: ptr.previous.as_ref().map(|p| p.version.clone()), ..Default::default() };
    if let Some(c) = ptr.current {
        st.version = Some(c.version);
        st.sequence = Some(c.sequence);
        st.issued_at = Some(c.issued_at);
        st.applied_at = Some(c.applied_at);
        st.age_days = Some((now - c.issued_at).num_days());
        st.origin = Some(c.origin);
        st.rules = c.rules;
        st.files = c.files.into_iter().map(|f| ContentFile { path: f.path, role: f.role, license: f.license, source: f.source }).collect();
    }
    st
}

/// When the release channel went stale: online (the source answered within
/// [`ONLINE_WITHIN`]) but no manifest verified for [`STALE_AFTER`]. The
/// value is when the last one did (or when watching began).
fn stale_since(enabled: bool, saved: &Saved, now: UtcTimestamp) -> Option<UtcTimestamp> {
    if !enabled || saved.last_reached.is_none_or(|r| now - r > ONLINE_WITHIN) {
        return None;
    }
    let base = saved.last_valid_release.or(saved.watch_since)?;
    (now - base >= STALE_AFTER).then_some(base)
}

/// What [`StalenessCheck`] reports.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Staleness {
    /// The update service has not read its saved state yet.
    Starting,
    /// Self-update is off, for this reason.
    Off(String),
    /// On; `Some` with when the release channel went stale.
    On(Option<UtcTimestamp>),
}

static STALENESS: Mutex<Staleness> = Mutex::new(Staleness::Starting);

fn publish_staleness(disabled: Option<String>, saved: &Saved, now: UtcTimestamp) {
    *lock(&STALENESS) = match disabled {
        Some(reason) => Staleness::Off(reason),
        None => Staleness::On(stale_since(true, saved, now)),
    };
}

/// `agent.update.stale`: the update source answers, but no valid release
/// manifest has been seen for 14 days (a mirror or network withholding
/// updates, or publishing stopped).
pub struct StalenessCheck {
    meta: CheckMeta,
}

pub const STALE_FINDING: &str = "agent.update.stale";

impl StalenessCheck {
    pub fn new() -> Self {
        Self {
            meta: CheckMeta {
                id: STALE_FINDING,
                title: "Al-Khandaq update information is current",
                domain: Domain::Software,
                targets: Targets::EVERYWHERE,
                severity: Severity::Medium,
                description: "While this computer is online, Al-Khandaq checks that its signed release information has been \
                              verified within the last 14 days. If not, a mirror or network may be holding updates back.",
                requires_admin: false,
                interval: Duration::from_secs(6 * 60 * 60),
            },
        }
    }
}

impl Default for StalenessCheck {
    fn default() -> Self {
        Self::new()
    }
}

impl Check for StalenessCheck {
    fn meta(&self) -> &CheckMeta {
        &self.meta
    }

    fn run(&self, _: &CheckContext) -> Result<Vec<Finding>, CheckError> {
        let state = lock(&STALENESS).clone();
        Ok(vec![staleness_finding(&self.meta, &state, UtcTimestamp::now())])
    }
}

/// Always one finding: a check that returns none is reported as one that
/// could not run, which is wrong when self-update is simply off.
fn staleness_finding(meta: &CheckMeta, state: &Staleness, now: UtcTimestamp) -> Finding {
    match state {
        Staleness::Starting => {
            meta.not_applicable("Not judged yet: Al-Khandaq's update service is still starting").key("sum.agent.update.stale.starting", &[])
        }
        // Nothing is fetched, so nothing can be held back; the Updates screen says why it is off.
        Staleness::Off(reason) => meta
            .not_applicable("Self-update is off, so there is no Al-Khandaq release information to keep current")
            .key("sum.agent.update.stale.off", &[])
            .evidence("reason", reason),
        Staleness::On(None) => meta.pass("Al-Khandaq's signed release information is current").key("sum.agent.update.stale.current", &[]),
        Staleness::On(Some(t)) => {
            let days = (now - *t).num_days().to_string();
            meta.warn(format!("No valid Al-Khandaq release information for {days} days although the update server answers"))
                .key("sum.agent.update.stale.stale", &[("days", &days)])
                .evidence("last_valid", t.to_rfc3339())
                .remediation(
                    "Check that the update server or your [update] mirror is current (its timestamp.json is refreshed \
                 daily). Run `khandaq self-update check` and read the last error with `khandaq self-update`.",
                )
        }
    }
}

/// The background thread: a tick every 30 s, sooner when woken.
pub fn spawn(shared: &Arc<Shared>, stop: &StopToken) -> Option<JoinHandle<()>> {
    let (shared, stop) = (Arc::clone(shared), stop.clone());
    std::thread::Builder::new()
        .name("self-update".into())
        .spawn(move || {
            loop {
                shared.selfupdate.tick(&shared);
                for _ in 0..TICK.as_secs() {
                    if stop.wait(Duration::from_secs(1)) {
                        return;
                    }
                    if shared.selfupdate.wake.load(Ordering::SeqCst) {
                        break;
                    }
                }
            }
        })
        .map_err(|e| tracing::error!(error = %e, "could not start the self-update thread"))
        .ok()
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn mac_updates_follow_the_installed_variant() {
        let hash = "a".repeat(64);
        let agent = ["khandaq-agent", "khandaq-scan-worker", "khandaq"].map(|name| format!("{hash}  {name}\n")).concat();
        let full = format!("{agent}{hash}  khandaq-approve\n");
        for (receipts, expected) in [((false, false), None), ((true, false), Some("pkg")), ((false, true), Some("pkg-agent"))] {
            assert_eq!(mac_package_kind(receipts.0, receipts.1, None), expected);
            assert_eq!(mac_package_kind(receipts.0, receipts.1, Some("damaged")), expected);
        }
        for receipts in [(false, false), (true, false), (false, true), (true, true)] {
            assert_eq!(mac_package_kind(receipts.0, receipts.1, Some(&full)), Some("pkg"));
            assert_eq!(mac_package_kind(receipts.0, receipts.1, Some(&agent)), Some("pkg-agent"));
        }
        assert_eq!(mac_package_kind(true, true, Some(&format!("{hash}  unrelated\n"))), Some("pkg"));
    }

    #[test]
    fn an_app_to_put_back_is_checked_for_soon_after_start() {
        let now = UtcTimestamp::now();
        let soon = now + FIRST_CHECK;
        // First start: soon.
        assert_eq!(first_check(None, now, 6, false), soon);
        assert_eq!(first_check(None, now, 6, true), soon);
        // A saved schedule is kept, so restarts add no checks...
        let saved = now + TimeDelta::hours(6);
        assert_eq!(first_check(Some(saved), now, 6, false), saved);
        // ...but no further away than one interval.
        assert_eq!(first_check(Some(now + TimeDelta::hours(100)), now, 6, false), soon + TimeDelta::hours(6));
        // The saved schedule of the agent before the upgrade does not delay the app's return.
        assert_eq!(first_check(Some(saved), now, 6, true), soon);
        // An earlier check stays earlier.
        let overdue = now - TimeDelta::hours(1);
        assert_eq!(first_check(Some(overdue), now, 6, true), overdue);
        assert_eq!(first_check(Some(overdue), now, 6, false), overdue);
    }

    #[test]
    fn both_mac_variants_require_package_signatures() {
        let paths = Paths::new(std::env::temp_dir().join("khandaq-mac-package-policy-test"));
        let setup = Setup {
            cfg: UpdateConfig::default(),
            paths,
            release_keys: Keys::default(),
            content_keys: Keys::default(),
            mode: "notify".into(),
            ledger: trust::Ledger::System,
            package: None,
            install_id: None,
            dpkg: Dpkg::default(),
        };
        for kind in ["pkg", "pkg-agent"] {
            let artifact = Artifact {
                path: "missing.pkg".into(),
                size: 0,
                sha256: String::new(),
                platform: Some("macos-universal".into()),
                package: Some(kind.into()),
                version: None,
                authenticode_subject: None,
                role: None,
                license: None,
                source: None,
                encoded: None,
            };
            assert!(publisher(Path::new("/nonexistent/khandaq-test-package.pkg"), &artifact, &setup).is_err(), "{kind}");
        }
    }

    #[test]
    fn pkgutil_signatures() {
        let signed = "Package \"Al-Khandaq-1.1.0.pkg\":
   Status: signed by a developer certificate issued by Apple for distribution
   Notarization: trusted by the Apple notary service
   Signed with a trusted timestamp on: 2026-11-01 10:00:00 +0000
   Certificate Chain:
    1. Developer ID Installer: Akhund Baba (ABCDE12345)
       Expires: 2031-01-01 00:00:00 +0000
       SHA256 Fingerprint:
           AA BB
       ------------------------------------------------------------------------
    2. Developer ID Certification Authority
    3. Apple Root CA
";
        let sig = parse_pkg_signature(signed).unwrap();
        assert_eq!(sig.subject, "Developer ID Installer: Akhund Baba (ABCDE12345)");
        assert_eq!(sig.team.as_deref(), Some("ABCDE12345"));
        assert!(sig.notarized);
        assert!(pkg_signed_by(&sig, "abcde12345"));
        assert!(pkg_signed_by(&sig, "Developer ID Installer: Akhund Baba (ABCDE12345)"));
        assert!(!pkg_signed_by(&sig, "ZZZZZ99999"));
        assert!(
            parse_pkg_signature(
                "Package \"x.pkg\":
   Status: no signature
"
            )
            .is_none()
        );
        let untrusted = "   Status: signed by untrusted certificate
   Certificate Chain:
    1. Developer ID Installer: Evil (ABCDE12345)
";
        assert!(parse_pkg_signature(untrusted).is_none());
        assert!(MAC_PKG_IDS.contains(&"org.alkhandaq.pkg"));
    }

    #[test]
    fn tonight_means_the_next_window() {
        let s = khandaq_core::updates::UpdateSettings::default();
        let evening = khandaq_time::CivilDateTime::new(2026, 11, 4, 21, 30, 0, 0)
            .unwrap()
            .to_zoned_datetime(khandaq_time::TimeZone::system())
            .unwrap();
        let at = next_window_start(&s, &evening).to_zoned(khandaq_time::TimeZone::system());
        assert_eq!((at.date().to_string(), at.time().to_string()), ("2026-11-05".into(), "02:00:00".into()));
        let early =
            khandaq_time::CivilDateTime::new(2026, 11, 4, 1, 0, 0, 0).unwrap().to_zoned_datetime(khandaq_time::TimeZone::system()).unwrap();
        assert_eq!(next_window_start(&s, &early).to_zoned(khandaq_time::TimeZone::system()).date().to_string(), "2026-11-04");
        let inside =
            khandaq_time::CivilDateTime::new(2026, 11, 4, 3, 0, 0, 0).unwrap().to_zoned_datetime(khandaq_time::TimeZone::system()).unwrap();
        assert_eq!(next_window_start(&s, &inside), UtcTimestamp::from(inside.timestamp()), "already open: now");
        let mut custom = s.clone();
        custom.window = Some(khandaq_core::updates::Window { start: "22:00".into(), end: "23:30".into() });
        let at = next_window_start(&custom, &evening).to_zoned(khandaq_time::TimeZone::system());
        assert_eq!(at.time().to_string(), "22:00:00");
        assert!(gate(&custom, &evening).unwrap().contains("window"));
    }
}
