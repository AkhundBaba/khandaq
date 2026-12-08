//! The real [`UpdateAgent`]: Windows Update Agent COM API.
//!
//! WUA calls are synchronous and cannot be interrupted, so each call runs on
//! its own MTA thread and the caller waits with a timeout. A timed-out call
//! keeps running in the background; the caller reports it and stops.

use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Duration;

use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, VARIANT_FALSE, VARIANT_TRUE};
use windows::Win32::Networking::NetworkListManager::{
    INetworkCostManager, NLM_CONNECTION_COST_OVERDATALIMIT, NLM_CONNECTION_COST_ROAMING, NLM_CONNECTION_COST_UNRESTRICTED,
    NetworkListManager,
};
use windows::Win32::System::Com::{
    CLSCTX_ALL, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
};
use windows::Win32::System::UpdateAgent::{
    AutomaticUpdates, IAutomaticUpdates2, IDownloadCompletedCallback, IDownloadCompletedCallback_Impl, IDownloadCompletedCallbackArgs,
    IDownloadJob, IDownloadProgressChangedCallback, IDownloadProgressChangedCallback_Impl, IDownloadProgressChangedCallbackArgs,
    IInstallationCompletedCallback, IInstallationCompletedCallback_Impl, IInstallationCompletedCallbackArgs, IInstallationJob,
    IInstallationProgressChangedCallback, IInstallationProgressChangedCallback_Impl, IInstallationProgressChangedCallbackArgs, IUpdate,
    IUpdateCollection, IUpdateSession, UpdateCollection, UpdateSession,
};
use windows::Win32::System::Variant::{VARIANT, VT_DATE};
use windows::core::{BSTR, IUnknown, Ref, implement};

use crate::wua::{
    BatchEvent, CRITERIA, ORC_ABORTED, ORC_SUCCEEDED, ORC_SUCCEEDED_WITH_ERRORS, Stage, UpdateAgent, WuHistory, WuInstallResult, WuUpdate,
    from_ole_date,
};

/// Online search (background refresh, install): a round trip to Windows
/// Update or WSUS that can take minutes.
const SEARCH_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Offline search against the metadata already on disk: 1-3 s on most
/// machines, 23 s measured on a busy developer machine. Under
/// `os.update.pending`'s 60 s limit (it lists winget at the same time), so a
/// busy Windows Update gives this check's own answer (the cached list)
/// rather than "took too long". A search that takes longer is not lost: it
/// keeps running and saves its list for the next scan (launch audit S6: a
/// 45 s wait made every scan take a minute).
pub(crate) const OFFLINE_SEARCH_TIMEOUT: Duration = Duration::from_secs(25);
/// How long to wait when an earlier list is on disk to show instead: a busy
/// Windows Update then costs a scan 20 s, not 45.
const OFFLINE_SEARCH_TIMEOUT_WITH_FALLBACK: Duration = Duration::from_secs(20);

fn offline_search_timeout() -> Duration {
    let have = khandaq_core::lastgood::load::<serde_json::Value>(crate::check::WUA_LAST_GOOD, Duration::from_secs(3 * 24 * 3600)).is_some();
    if have { OFFLINE_SEARCH_TIMEOUT_WITH_FALLBACK } else { OFFLINE_SEARCH_TIMEOUT }
}
/// Reading the Automatic Updates dates or the connection cost; instant.
const QUICK_TIMEOUT: Duration = Duration::from_secs(5);
/// Per update: download plus install of a cumulative update.
const INSTALL_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);
const CLIENT_ID: &str = "Al-Khandaq";
/// How often a running batch is asked for its progress.
const POLL: Duration = Duration::from_millis(500);

pub struct ComAgent;

/// Runs `f` on a fresh MTA thread, waiting at most `timeout`; `gate` bounds
/// how many of these threads can pile up.
fn on_mta_thread<T: Send + 'static>(
    gate: &'static Gate,
    timeout: Duration,
    what: &str,
    f: impl FnOnce() -> windows::core::Result<T> + Send + 'static,
) -> Result<T, String> {
    gated_thread(gate, timeout, what, move || {
        // SAFETY: COM is initialised and torn down on this thread only.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        let ours = hr.is_ok();
        if hr.is_err() && hr != RPC_E_CHANGED_MODE {
            return Err(windows::core::Error::from(hr));
        }
        let r = f();
        if ours {
            unsafe { CoUninitialize() };
        }
        r
    })
    .map_err(|e| match e {
        Waited::Failed(e) => format!("{what}: {} (0x{:08X})", e.message(), e.code().0 as u32),
        Waited::Refused(why) => why,
    })
}

enum Waited<E> {
    Failed(E),
    /// Not started (the gate said no) or not finished in time.
    Refused(String),
}

/// Runs `f` on its own thread under `gate`, waiting at most `timeout`. A call
/// that does not finish in time keeps running (it cannot be interrupted) and
/// is counted as abandoned until it ends.
fn gated_thread<T: Send + 'static, E: Send + 'static>(
    gate: &'static Gate,
    timeout: Duration,
    what: &str,
    f: impl FnOnce() -> Result<T, E> + Send + 'static,
) -> Result<T, Waited<E>> {
    let ticket = gate.enter(what).map_err(Waited::Refused)?;
    let state = Arc::clone(&ticket.state);
    let (tx, rx) = mpsc::channel();
    let spawned = thread::Builder::new().name(format!("wua {what}")).spawn(move || {
        let _ticket = ticket; // Leaves the gate when the call ends, however it ends.
        let _ = tx.send(f());
    });
    if let Err(e) = spawned {
        return Err(Waited::Refused(format!("{what}: could not start a thread: {e}")));
    }
    match rx.recv_timeout(timeout) {
        Ok(r) => r.map_err(Waited::Failed),
        Err(_) => {
            gate.abandon(&state);
            Err(Waited::Refused(format!("{what} did not finish within {}", for_humans(timeout))))
        }
    }
}

const RUNNING: u8 = 0;
const DONE: u8 = 1;
const ABANDONED: u8 = 2;

/// Bounds the threads of one kind of WUA call. WUA calls cannot be
/// interrupted, so a hung one keeps its thread; without a bound every scan
/// would add another.
/// - `exclusive`: one call at a time (WUA serialises searches anyway).
/// - `max_abandoned`: how many timed-out calls may still be running before
///   new ones are refused. A timed-out call stops counting as running, so
///   one hung search does not block every later one for good.
struct Gate {
    exclusive: bool,
    max_abandoned: usize,
    live: AtomicUsize,
    abandoned: AtomicUsize,
}

struct Ticket {
    gate: &'static Gate,
    state: Arc<AtomicU8>,
}

impl Gate {
    const fn new(exclusive: bool, max_abandoned: usize) -> Self {
        Self { exclusive, max_abandoned, live: AtomicUsize::new(0), abandoned: AtomicUsize::new(0) }
    }

    fn enter(&'static self, what: &str) -> Result<Ticket, String> {
        let stuck = self.abandoned.load(Ordering::SeqCst);
        if stuck >= self.max_abandoned {
            return Err(format!("Windows Update is not responding: {stuck} earlier {what} call(s) never finished"));
        }
        if !self.exclusive {
            self.live.fetch_add(1, Ordering::SeqCst);
        } else if self.live.compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            return Err(format!("Windows Update is busy: an earlier {what} has not finished"));
        }
        Ok(Ticket { gate: self, state: Arc::new(AtomicU8::new(RUNNING)) })
    }

    /// The caller stopped waiting: the call no longer holds an exclusive
    /// gate, but counts against `max_abandoned` until it ends.
    fn abandon(&self, state: &AtomicU8) {
        if state.compare_exchange(RUNNING, ABANDONED, Ordering::SeqCst, Ordering::SeqCst).is_ok() {
            self.live.fetch_sub(1, Ordering::SeqCst);
            self.abandoned.fetch_add(1, Ordering::SeqCst);
        }
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let counter = if self.state.swap(DONE, Ordering::SeqCst) == ABANDONED { &self.gate.abandoned } else { &self.gate.live };
        counter.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Offline searches: one at a time; a hung one (WUA busy) frees the slot at
/// its timeout so the next scan tries again, with at most two hung at once.
static OFFLINE_SEARCH: Gate = Gate::new(true, 2);
static HISTORY: Gate = Gate::new(false, 1);
static METERED: Gate = Gate::new(false, 1);
static ONLINE_SEARCH: Gate = Gate::new(false, 2);
static INSTALL: Gate = Gate::new(false, 2);

fn for_humans(d: Duration) -> String {
    match d.as_secs() {
        s if s >= 120 => format!("{} min", s / 60),
        s => format!("{s} s"),
    }
}

/// `VT_DATE` as UTC, `None` for an empty VARIANT (never).
fn variant_date(v: &VARIANT) -> Option<khandaq_time::UtcTimestamp> {
    // SAFETY: the union is read as a date only when its tag says it holds one.
    unsafe {
        let inner = &v.Anonymous.Anonymous;
        (inner.vt == VT_DATE).then(|| inner.Anonymous.date).and_then(from_ole_date)
    }
}

fn session() -> windows::core::Result<IUpdateSession> {
    // SAFETY: plain COM activation on an initialised MTA thread.
    unsafe {
        let s: IUpdateSession = CoCreateInstance(&UpdateSession, None, CLSCTX_INPROC_SERVER)?;
        s.SetClientApplicationID(&BSTR::from(CLIENT_ID))?;
        Ok(s)
    }
}

/// `online: false` searches the metadata cached by the last online search
/// (Windows' own daily one, or [`UpdateAgent::refresh_online`]) without
/// contacting Windows Update or WSUS.
fn search(s: &IUpdateSession, criteria: &str, online: bool) -> windows::core::Result<IUpdateCollection> {
    unsafe {
        let searcher = s.CreateUpdateSearcher()?;
        searcher.SetOnline(if online { VARIANT_TRUE } else { VARIANT_FALSE })?;
        searcher.Search(&BSTR::from(criteria))?.Updates()
    }
}

fn read(u: &IUpdate) -> windows::core::Result<WuUpdate> {
    unsafe {
        let kbs = u.KBArticleIDs()?;
        let kb_ids = (0..kbs.Count()?).map(|i| kbs.get_Item(i).map(|b| b.display().to_string())).collect::<Result<_, _>>()?;
        let cats = u.Categories()?;
        let category_ids =
            (0..cats.Count()?).map(|i| cats.get_Item(i)?.CategoryID().map(|b| b.display().to_string())).collect::<Result<_, _>>()?;
        let size = u.MaxDownloadSize()?;
        // DECIMAL with scale 0 and no sign: the low 64 bits are the value.
        let max_download_size = if size.Hi32 == 0 { size.Anonymous2.Lo64 } else { u64::MAX };
        Ok(WuUpdate {
            update_id: u.Identity()?.UpdateID()?.display().to_string(),
            title: u.Title()?.display().to_string(),
            kb_ids,
            max_download_size,
            reboot_behavior: u.InstallationBehavior()?.RebootBehavior()?.0,
            category_ids,
            msrc_severity: u.MsrcSeverity().map(|b| b.display().to_string()).unwrap_or_default(),
            needs_eula: u.EulaAccepted().is_ok_and(|a| a != VARIANT_TRUE),
        })
    }
}

/// Unrestricted means unmetered; fixed or variable plans, roaming and an
/// exceeded data limit all count as metered (as Windows Update itself treats them).
fn is_metered(cost: u32) -> bool {
    let has = |flag: windows::Win32::Networking::NetworkListManager::NLM_CONNECTION_COST| cost & flag.0 as u32 != 0;
    !has(NLM_CONNECTION_COST_UNRESTRICTED) || has(NLM_CONNECTION_COST_ROAMING) || has(NLM_CONNECTION_COST_OVERDATALIMIT)
}

impl UpdateAgent for ComAgent {
    fn search(&self) -> Result<Vec<WuUpdate>, String> {
        on_mta_thread(&OFFLINE_SEARCH, offline_search_timeout(), "Windows Update search", move || {
            let found = search(&session()?, CRITERIA, false)?;
            let list: Vec<WuUpdate> = unsafe { (0..found.Count()?).map(|i| read(&found.get_Item(i)?)).collect::<Result<_, _>>()? };
            // Saved here too, not only by the caller: a search that outlives its
            // wait still leaves its list for the next scan.
            khandaq_core::lastgood::save(crate::check::WUA_LAST_GOOD, &crate::wua::pending_of(&list));
            Ok(list)
        })
    }

    fn history(&self) -> Result<WuHistory, String> {
        on_mta_thread(&HISTORY, QUICK_TIMEOUT, "Windows Update history", || unsafe {
            let au: IAutomaticUpdates2 = CoCreateInstance(&AutomaticUpdates, None, CLSCTX_INPROC_SERVER)?;
            let results = au.Results()?;
            Ok(WuHistory {
                last_search: variant_date(&results.LastSearchSuccessDate()?),
                last_install: variant_date(&results.LastInstallationSuccessDate()?),
            })
        })
    }

    fn metered(&self) -> Result<bool, String> {
        on_mta_thread(&METERED, QUICK_TIMEOUT, "network cost", || unsafe {
            let costs: INetworkCostManager = CoCreateInstance(&NetworkListManager, None, CLSCTX_ALL)?;
            let mut cost = 0u32;
            costs.GetCost(&mut cost, std::ptr::null())?;
            Ok(is_metered(cost))
        })
    }

    fn refresh_online(&self) -> Result<usize, String> {
        on_mta_thread(&ONLINE_SEARCH, SEARCH_TIMEOUT, "Windows Update online search", || {
            let found = search(&session()?, CRITERIA, true)?;
            Ok(unsafe { found.Count()? }.max(0) as usize)
        })
    }

    fn reboot_pending(&self) -> Result<bool, String> {
        on_mta_thread(&HISTORY, QUICK_TIMEOUT, "Windows Update restart state", || unsafe {
            Ok(session()?.CreateUpdateInstaller()?.RebootRequiredBeforeInstallation()? == VARIANT_TRUE)
        })
    }

    fn install_batch(&self, ids: &[String], on: &dyn Fn(BatchEvent), abort: &dyn Fn() -> bool) -> Result<Vec<WuInstallResult>, String> {
        // UpdateIDs are GUIDs; refuse anything else before it reaches COM.
        if let Some(bad) = ids.iter().find(|id| id.is_empty() || !id.chars().all(|c| c.is_ascii_hexdigit() || c == '-')) {
            return Err(format!("not a Windows Update id: {bad}"));
        }
        let ticket = INSTALL.enter("Windows Update install")?;
        let stop = Arc::new(AtomicBool::new(false));
        let (tx_event, rx_event) = mpsc::channel::<BatchEvent>();
        let (tx_done, rx_done) = mpsc::channel::<Result<Vec<WuInstallResult>, String>>();
        let ids = ids.to_vec();
        let stop2 = Arc::clone(&stop);
        thread::Builder::new()
            .name("wua install".into())
            .spawn(move || {
                let _ticket = ticket; // Leaves the gate when the batch ends, however it ends.
                // SAFETY: COM is initialised and torn down on this thread only.
                let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
                let r = if hr.is_err() && hr != RPC_E_CHANGED_MODE {
                    Err(windows::core::Error::from(hr))
                } else {
                    let r = unsafe { run_batch(&ids, &tx_event, &stop2) };
                    if hr.is_ok() {
                        unsafe { CoUninitialize() };
                    }
                    r
                };
                let r = r.map_err(|e| format!("Windows Update install: {} (0x{:08X})", e.message(), e.code().0 as u32));
                let _ = tx_done.send(r);
            })
            .map_err(|e| format!("could not start a thread: {e}"))?;
        let deadline = std::time::Instant::now() + INSTALL_TIMEOUT;
        loop {
            while let Ok(e) = rx_event.try_recv() {
                on(e);
            }
            if abort() {
                stop.store(true, Ordering::SeqCst);
            }
            match rx_done.recv_timeout(POLL) {
                Ok(r) => {
                    while let Ok(e) = rx_event.try_recv() {
                        on(e);
                    }
                    return r;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => return Err("Windows Update install ended without a result".into()),
                Err(mpsc::RecvTimeoutError::Timeout) if std::time::Instant::now() > deadline => {
                    stop.store(true, Ordering::SeqCst);
                    return Err(format!("Windows Update install did not finish within {}", for_humans(INSTALL_TIMEOUT)));
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    }
}

/// WUA wants callback objects for asynchronous calls; progress is read by
/// polling the job instead, so these do nothing.
#[implement(
    IDownloadProgressChangedCallback,
    IDownloadCompletedCallback,
    IInstallationProgressChangedCallback,
    IInstallationCompletedCallback
)]
struct Quiet;

impl IDownloadProgressChangedCallback_Impl for Quiet_Impl {
    fn Invoke(&self, _: Ref<IDownloadJob>, _: Ref<IDownloadProgressChangedCallbackArgs>) -> windows::core::Result<()> {
        Ok(())
    }
}

impl IDownloadCompletedCallback_Impl for Quiet_Impl {
    fn Invoke(&self, _: Ref<IDownloadJob>, _: Ref<IDownloadCompletedCallbackArgs>) -> windows::core::Result<()> {
        Ok(())
    }
}

impl IInstallationProgressChangedCallback_Impl for Quiet_Impl {
    fn Invoke(&self, _: Ref<IInstallationJob>, _: Ref<IInstallationProgressChangedCallbackArgs>) -> windows::core::Result<()> {
        Ok(())
    }
}

impl IInstallationCompletedCallback_Impl for Quiet_Impl {
    fn Invoke(&self, _: Ref<IInstallationJob>, _: Ref<IInstallationCompletedCallbackArgs>) -> windows::core::Result<()> {
        Ok(())
    }
}

fn result(stage: Stage, result_code: i32, hresult: i32, reboot_required: bool) -> WuInstallResult {
    WuInstallResult { stage, result_code, hresult, reboot_required }
}

/// One online search, then one download and one install of every id still
/// offered, polling progress and aborting once `stop` is set.
///
/// # Safety
/// COM must be initialised on the calling thread.
unsafe fn run_batch(ids: &[String], events: &mpsc::Sender<BatchEvent>, stop: &AtomicBool) -> windows::core::Result<Vec<WuInstallResult>> {
    unsafe {
        let s = session()?;
        let found = search(&s, CRITERIA, true)?;
        let mut offered: Vec<(String, IUpdate)> = Vec::new();
        for i in 0..found.Count()? {
            let u = found.get_Item(i)?;
            offered.push((u.Identity()?.UpdateID()?.display().to_string(), u));
        }
        // Ids no longer offered were installed or replaced since planning.
        let mut results: Vec<WuInstallResult> = ids.iter().map(|_| result(Stage::NotNeeded, ORC_SUCCEEDED, 0, false)).collect();
        let batch: IUpdateCollection = CoCreateInstance(&UpdateCollection, None, CLSCTX_INPROC_SERVER)?;
        // For each batch position, the index into `ids`.
        let mut in_batch: Vec<usize> = Vec::new();
        for (k, id) in ids.iter().enumerate() {
            if let Some((_, u)) = offered.iter().find(|(uid, _)| uid.eq_ignore_ascii_case(id)) {
                // The plan said which updates have licence terms; approving it accepts them.
                if u.EulaAccepted()? != VARIANT_TRUE {
                    u.AcceptEula()?;
                }
                batch.Add(u)?;
                in_batch.push(k);
            }
        }
        if in_batch.is_empty() {
            return Ok(results);
        }
        let quiet: IUnknown = Quiet.into();
        let state = VARIANT::default();

        let downloader = s.CreateUpdateDownloader()?;
        downloader.SetClientApplicationID(&BSTR::from(CLIENT_ID))?;
        downloader.SetUpdates(&batch)?;
        let job = downloader.BeginDownload(&quiet, &quiet, &state)?;
        let mut aborted = false;
        while job.IsCompleted()? != VARIANT_TRUE {
            if stop.load(Ordering::SeqCst) && !aborted {
                job.RequestAbort()?;
                aborted = true;
            }
            if let Ok(p) = job.GetProgress()
                && let Some(&k) = in_batch.get(p.CurrentUpdateIndex().unwrap_or(0).max(0) as usize)
            {
                let pct = p.CurrentUpdatePercentComplete().unwrap_or(0).clamp(0, 100) as u8;
                let _ = events.send(BatchEvent { index: k, stage: Stage::Download, percent: pct });
            }
            thread::sleep(POLL);
        }
        let downloaded = downloader.EndDownload(&job)?;
        let install: IUpdateCollection = CoCreateInstance(&UpdateCollection, None, CLSCTX_INPROC_SERVER)?;
        let mut to_install: Vec<usize> = Vec::new();
        for (b, &k) in in_batch.iter().enumerate() {
            let r = downloaded.GetUpdateResult(b as i32)?;
            let code = r.ResultCode()?.0;
            if code == ORC_SUCCEEDED || code == ORC_SUCCEEDED_WITH_ERRORS {
                install.Add(&batch.get_Item(b as i32)?)?;
                to_install.push(k);
            } else {
                results[k] = result(Stage::Download, code, r.HResult().unwrap_or(0), false);
            }
        }
        if to_install.is_empty() || stop.load(Ordering::SeqCst) {
            for &k in &to_install {
                results[k] = result(Stage::Download, ORC_ABORTED, 0, false);
            }
            return Ok(results);
        }

        let installer = s.CreateUpdateInstaller()?;
        installer.SetClientApplicationID(&BSTR::from(CLIENT_ID))?;
        installer.SetUpdates(&install)?;
        let job = installer.BeginInstall(&quiet, &quiet, &state)?;
        let mut aborted = false;
        while job.IsCompleted()? != VARIANT_TRUE {
            if stop.load(Ordering::SeqCst) && !aborted {
                // Windows Update stops after the update it is installing.
                job.RequestAbort()?;
                aborted = true;
            }
            if let Ok(p) = job.GetProgress()
                && let Some(&k) = to_install.get(p.CurrentUpdateIndex().unwrap_or(0).max(0) as usize)
            {
                let pct = p.CurrentUpdatePercentComplete().unwrap_or(0).clamp(0, 100) as u8;
                let _ = events.send(BatchEvent { index: k, stage: Stage::Install, percent: pct });
            }
            thread::sleep(POLL);
        }
        let installed = installer.EndInstall(&job)?;
        for (b, &k) in to_install.iter().enumerate() {
            let r = installed.GetUpdateResult(b as i32)?;
            results[k] = result(Stage::Install, r.ResultCode()?.0, r.HResult().unwrap_or(0), r.RebootRequired()? == VARIANT_TRUE);
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_cost_flags() {
        assert!(!is_metered(1), "unrestricted");
        assert!(is_metered(2), "fixed plan");
        assert!(is_metered(4), "variable plan");
        assert!(is_metered(1 | 0x40000), "roaming");
        assert!(is_metered(0), "unknown cost is treated as metered");
    }

    /// A call that never returns until `release` is set.
    fn hang(release: &Arc<std::sync::atomic::AtomicBool>) -> impl FnOnce() -> Result<(), ()> + Send + 'static {
        let release = Arc::clone(release);
        move || {
            while !release.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(5));
            }
            Ok(())
        }
    }

    fn refused<T>(r: Result<T, Waited<()>>) -> String {
        match r {
            Err(Waited::Refused(why)) => why,
            _ => panic!("expected a refusal"),
        }
    }

    fn wait_until(done: impl Fn() -> bool) {
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while !done() && std::time::Instant::now() < until {
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Second re-review: a hung offline search left its busy flag set, so
    /// every later scan was refused and served the cached list forever. Now
    /// its slot frees up at the timeout (the next scan searches again), and
    /// hung calls are capped so they cannot pile up.
    #[test]
    fn a_hung_search_frees_its_slot_at_the_timeout_and_hung_calls_are_capped() {
        static GATE: Gate = Gate::new(true, 2);
        let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let short = Duration::from_millis(50);

        let first = refused(gated_thread(&GATE, short, "search", hang(&release)));
        assert!(first.contains("did not finish"), "{first}");
        // Not busy for good: the next call starts (and hangs too).
        let second = refused(gated_thread(&GATE, short, "search", hang(&release)));
        assert!(second.contains("did not finish"), "{second}");
        // Two hung: the third is refused without starting a thread.
        let third = refused(gated_thread(&GATE, short, "search", || Ok::<_, ()>(())));
        assert!(third.contains("2 earlier search call(s) never finished"), "{third}");

        release.store(true, Ordering::SeqCst);
        wait_until(|| GATE.abandoned.load(Ordering::SeqCst) == 0);
        assert!(gated_thread(&GATE, Duration::from_secs(10), "search", || Ok::<_, ()>(7)).is_ok_and(|v| v == 7));
        wait_until(|| GATE.live.load(Ordering::SeqCst) == 0);
        assert_eq!(GATE.live.load(Ordering::SeqCst), 0);
    }

    /// History and network-cost calls started a thread per call with no
    /// bound; one hung call now stops new ones until it ends.
    #[test]
    fn quick_calls_are_guarded_too() {
        static GATE: Gate = Gate::new(false, 1);
        let release = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let long = Duration::from_secs(10);
        // Not exclusive: calls that finish in time never block each other.
        assert!(gated_thread(&GATE, long, "history", || Ok::<_, ()>(1)).is_ok());
        assert!(gated_thread(&GATE, long, "history", || Ok::<_, ()>(2)).is_ok());
        refused(gated_thread(&GATE, Duration::from_millis(50), "history", hang(&release)));
        let why = refused(gated_thread(&GATE, long, "history", || Ok::<_, ()>(3)));
        assert!(why.contains("never finished"), "{why}");
        release.store(true, Ordering::SeqCst);
        wait_until(|| GATE.abandoned.load(Ordering::SeqCst) == 0);
        assert!(gated_thread(&GATE, long, "history", || Ok::<_, ()>(4)).is_ok());
    }

    #[test]
    fn timeouts_read_naturally() {
        assert_eq!(for_humans(Duration::from_secs(45)), "45 s");
        assert_eq!(for_humans(Duration::from_secs(600)), "10 min");
        assert!(OFFLINE_SEARCH_TIMEOUT < crate::check::CHECK_TIMEOUT);
    }

    /// Runs against the real Windows Update Agent: the dates either parse or
    /// are absent; they are never in the future.
    #[test]
    fn reads_automatic_updates_history() {
        match ComAgent.history() {
            Ok(h) => {
                assert!(h.last_search.is_none_or(|d| d <= khandaq_time::UtcTimestamp::now() + khandaq_time::TimeDelta::days(1)), "{h:?}")
            }
            Err(e) => eprintln!("history unavailable here: {e}"),
        }
    }
}
