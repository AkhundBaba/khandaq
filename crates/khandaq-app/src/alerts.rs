//! macOS alerts: the job `khandaq-tray` does on Windows and Linux.
//!
//! After each poll, the agent's report goes through the tray's rules
//! (`khandaq_tray::notify::decide`: a worse verdict, a new failure, or a
//! once-a-day "safe", filtered by the person's level and quiet hours from
//! `notify.json` and the policy overlay) with the tray's strings, and the
//! alert is posted as a macOS notification under the app's bundle id. An
//! agent that stops answering raises the same "agent silent / back" alerts
//! as the tray (`notify::Silence`). The de-duplication state lives next to
//! the language file in the app's state folder. Demo mode never alerts.

use std::path::PathBuf;
use std::sync::{Mutex, Once};
use std::time::Instant;

use khandaq_core::ipc::StatusData;
use khandaq_core::notify_prefs::NotifyPrefs;
use khandaq_tray::notify::{self, NotifyState, Silence};
use serde_json::Value;

/// Must match `CFBundleIdentifier` (tauri.conf.json `identifier`), or macOS
/// attributes the alerts to another app.
const BUNDLE_ID: &str = "org.alkhandaq.app";

fn state_path() -> Option<PathBuf> {
    crate::locale::state_dir().map(|d| d.join("alerts-state.json"))
}

fn load_state() -> NotifyState {
    state_path().and_then(|p| std::fs::read_to_string(p).ok()).and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
}

fn save_state(state: &NotifyState) {
    let Some(path) = state_path() else { return };
    let written = path
        .parent()
        .map_or(Ok(()), std::fs::create_dir_all)
        .and_then(|()| serde_json::to_vec(state).map_err(std::io::Error::from))
        .and_then(|json| {
            let tmp = path.with_extension("json.tmp");
            std::fs::write(&tmp, json).and_then(|()| std::fs::rename(&tmp, &path))
        });
    if let Err(e) = written {
        tracing::warn!(error = %e, "could not save alert state");
    }
}

/// The person's notification settings with the policy overlay applied, as
/// `khandaq-tray` reads them.
fn prefs() -> NotifyPrefs {
    let mut prefs = crate::locale::notify_prefs_file()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .map(|s| NotifyPrefs::parse(&s))
        .unwrap_or_default();
    khandaq_core::managed::current().notifications.apply(&mut prefs);
    prefs
}

fn context(lang: khandaq_tray::i18n::Lang) -> notify::Context {
    let prefs = prefs();
    let now = khandaq_time::Zoned::now();
    notify::Context {
        now: khandaq_time::UtcTimestamp::now(),
        today: now.date(),
        clock: now.strftime("%H:%M").to_string(),
        lang,
        level: prefs.level,
        holding: prefs.holding(khandaq_time::UtcTimestamp::now(), now.time()),
    }
}

fn lang() -> khandaq_tray::i18n::Lang {
    let dir = crate::locale::state_dir().unwrap_or_else(std::env::temp_dir);
    khandaq_tray::i18n::current(&dir)
}

/// Called after every poll of the agent: `status` is its reply, `None` when
/// it did not answer. Raises the alerts the rules call for.
pub fn on_poll(status: Option<&Value>) {
    static SILENCE: Mutex<Option<Silence>> = Mutex::new(None);
    let event = {
        let mut silence = SILENCE.lock().unwrap_or_else(|e| e.into_inner());
        silence.get_or_insert_with(Silence::default).observe(status.is_some(), Instant::now(), notify::silent_after())
    };
    if let Some(ev) = event {
        tracing::warn!(?ev, "agent silent / back");
        let msg = notify::silence_toast(ev, lang());
        show(&msg.title, &msg.body);
    }
    let Some(status) = status else { return };
    let Some(data) = serde_json::from_value::<StatusData>(status.clone()).ok() else { return };
    let Some(report) = data.report else { return };
    let mut state = load_state();
    let before = state.clone();
    let msg = notify::decide(&mut state, &report, &data.new_problems, &context(lang()));
    if state != before {
        save_state(&state);
    }
    if let Some(msg) = msg {
        show(&msg.title, &msg.body);
    }
}

fn show(title: &str, body: &str) {
    if un::show(title, body) {
        return;
    }
    // Not running from the app bundle (a bare binary in development):
    // UNUserNotificationCenter would throw, so use notify-rust.
    static BUNDLE: Once = Once::new();
    BUNDLE.call_once(|| {
        if let Err(e) = notify_rust::set_application(BUNDLE_ID) {
            tracing::warn!(error = %e, "could not attribute alerts to {BUNDLE_ID}");
        }
    });
    if let Err(e) = notify_rust::Notification::new().summary(title).body(body).show() {
        tracing::warn!(error = %e, "could not show an alert");
    }
}

/// UNUserNotificationCenter: the current API, attributed to the bundle the
/// app runs from, so alerts show as Al-Khandaq with its icon. macOS asks the
/// person once whether the app may show alerts.
mod un {
    use std::sync::Once;
    use std::sync::atomic::{AtomicU64, Ordering};

    use block2::RcBlock;
    use objc2::runtime::Bool;
    use objc2_foundation::{NSBundle, NSError, NSString};
    use objc2_user_notifications::{
        UNAuthorizationOptions, UNMutableNotificationContent, UNNotificationRequest, UNNotificationSound, UNUserNotificationCenter,
    };

    pub fn show(title: &str, body: &str) -> bool {
        let bundled = NSBundle::mainBundle().bundleIdentifier().is_some_and(|id| id.to_string() == super::BUNDLE_ID);
        if !bundled {
            return false;
        }
        let center = UNUserNotificationCenter::currentNotificationCenter();
        static ASKED: Once = Once::new();
        ASKED.call_once(|| {
            let done = RcBlock::new(|granted: Bool, _error: *mut NSError| {
                tracing::info!(granted = granted.as_bool(), "notification permission");
            });
            center.requestAuthorizationWithOptions_completionHandler(UNAuthorizationOptions::Alert | UNAuthorizationOptions::Sound, &done);
        });
        let content = UNMutableNotificationContent::new();
        content.setTitle(&NSString::from_str(title));
        content.setBody(&NSString::from_str(body));
        content.setSound(Some(&UNNotificationSound::defaultSound()));
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NSString::from_str(&format!("org.alkhandaq.alert.{}", NEXT.fetch_add(1, Ordering::Relaxed)));
        let request = UNNotificationRequest::requestWithIdentifier_content_trigger(&id, &content, None);
        let added = RcBlock::new(|error: *mut NSError| {
            if !error.is_null() {
                tracing::warn!("macOS refused the alert (notifications may be off for Al-Khandaq)");
            }
        });
        center.addNotificationRequest_withCompletionHandler(&request, Some(&added));
        true
    }
}
