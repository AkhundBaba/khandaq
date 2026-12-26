//! The Linux tray icon: a StatusNotifierItem with a `com.canonical.dbusmenu`
//! menu, spoken over the session bus with zbus (already used for the
//! notifications, so no GTK and no libappindicator).
//!
//! Ubuntu's desktop shows these items through its AppIndicator extension, as
//! do KDE, Xfce, Cinnamon and MATE. Where nothing hosts them (GNOME without
//! the extension), registration fails quietly and the notifications keep
//! working on their own; registration is retried on every poll, so an
//! extension enabled later, or a restarted panel, picks the icon up.
//!
//! The menu mirrors the Windows tray: open the app, the score and counts,
//! Scan now, Open last report, About, Quit. A click on the icon opens the
//! desktop app when it is installed, otherwise it shows the menu.

use std::collections::HashMap;
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use khandaq_core::Report;
use zbus::blocking::Connection;
use zbus::object_server::SignalEmitter;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Structure, Value};

use crate::i18n::{Lang, t, tf};
use crate::icon::{self, Light};

const ITEM_PATH: &str = "/StatusNotifierItem";
const MENU_PATH: &str = "/MenuBar";
const WATCHER: &str = "org.kde.StatusNotifierWatcher";

/// SNI pixmap: width, height, ARGB32 bytes.
type Pixmap = (i32, i32, Vec<u8>);

/// What a menu entry does when clicked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuAction {
    OpenApp,
    /// The app's Home, which has "Start protection" while the service is down.
    StartService,
    ScanNow,
    OpenReport,
    About,
    Quit,
}

const ID_APP: i32 = 1;
const ID_STATUS: i32 = 2;
const ID_COUNTS: i32 = 3;
const ID_SCAN: i32 = 4;
const ID_REPORT: i32 = 5;
const ID_ABOUT: i32 = 6;
const ID_QUIT: i32 = 7;

/// The action behind a dbusmenu item id; `None` for labels and separators.
pub fn action_for(id: i32) -> Option<MenuAction> {
    match id {
        ID_APP => Some(MenuAction::OpenApp),
        // The counts line can be clicked only while offline ("Start the Al-Khandaq service").
        ID_COUNTS => Some(MenuAction::StartService),
        ID_SCAN => Some(MenuAction::ScanNow),
        ID_REPORT => Some(MenuAction::OpenReport),
        ID_ABOUT => Some(MenuAction::About),
        ID_QUIT => Some(MenuAction::Quit),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub id: i32,
    pub label: String,
    pub enabled: bool,
    pub separator: bool,
}

impl Entry {
    fn item(id: i32, label: impl Into<String>, enabled: bool) -> Self {
        Entry { id, label: label.into(), enabled, separator: false }
    }

    fn separator(id: i32) -> Self {
        Entry { id, label: String::new(), enabled: true, separator: true }
    }
}

/// Everything the icon shows at one moment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    pub light: Light,
    /// SNI status `NeedsAttention` (critical verdict or protection down).
    pub attention: bool,
    pub tooltip: String,
    pub entries: Vec<Entry>,
    pub rtl: bool,
}

/// What the last poll found.
pub enum Seen<'a> {
    Connecting,
    /// The agent does not answer; `alerted` once the silence alert fired.
    Offline {
        alerted: bool,
    },
    /// Something answers that is not the agent service.
    Unverified,
    FirstScan,
    Report {
        report: &'a Report,
        scanning: bool,
    },
}

/// The icon, tooltip and menu for `seen`, in `lang`.
pub fn view(lang: Lang, seen: &Seen<'_>, has_app: bool, scan_requested: bool) -> View {
    let (light, attention, tooltip, status, counts, counts_enabled, can_scan, has_report) = match seen {
        Seen::Connecting => (
            Light::Grey,
            false,
            t(lang, "tray.tooltip_connecting").to_string(),
            t(lang, "tray.connecting").to_string(),
            String::new(),
            false,
            false,
            false,
        ),
        Seen::Offline { alerted } => (
            if *alerted { Light::Red } else { Light::Grey },
            *alerted,
            t(lang, "tray.tooltip_offline").to_string(),
            t(lang, "tray.offline").to_string(),
            t(lang, "tray.start_service").to_string(),
            has_app,
            false,
            false,
        ),
        Seen::Unverified => (
            Light::Red,
            true,
            t(lang, "tray.unverified").to_string(),
            t(lang, "tray.unverified").to_string(),
            t(lang, "tray.unverified_hint").to_string(),
            false,
            false,
            false,
        ),
        Seen::FirstScan => (
            Light::Grey,
            false,
            t(lang, "tray.tooltip_first_scan").to_string(),
            t(lang, "tray.first_scan").to_string(),
            String::new(),
            false,
            false,
            false,
        ),
        Seen::Report { report, scanning } => {
            let s = &report.score;
            let verdict = t(lang, crate::report_html::verdict_key(s.verdict));
            let key = if *scanning { "tray.status_scanning" } else { "tray.status" };
            let mut status = tf(lang, key, &[("score", &s.value), ("verdict", &verdict)]);
            if s.accepted > 0 {
                status = format!("{status} · {}", tf(lang, "tray.accepted", &[("n", &s.accepted)]));
            }
            let counts = tf(
                lang,
                "tray.counts",
                &[("failed", &s.failed), ("warnings", &s.warnings), ("passed", &s.passed), ("unknown", &s.unknown)],
            );
            let light = Light::for_verdict(Some(s.verdict));
            let tooltip = tf(lang, "tray.tooltip", &[("verdict", &verdict), ("score", &s.value)]);
            (light, light == Light::Red, tooltip, status, counts, false, !*scanning, true)
        }
    };
    let status = if scan_requested && can_scan { t(lang, "tray.scan_requested").to_string() } else { status };
    let mut entries = Vec::new();
    if has_app {
        entries.push(Entry::item(ID_APP, t(lang, "tray.open_app"), true));
        entries.push(Entry::separator(100));
    }
    entries.push(Entry::item(ID_STATUS, status, false));
    if !counts.is_empty() {
        entries.push(Entry::item(ID_COUNTS, counts, counts_enabled));
    }
    entries.push(Entry::separator(101));
    entries.push(Entry::item(ID_SCAN, t(lang, "action.scan_now"), can_scan && !scan_requested));
    entries.push(Entry::item(ID_REPORT, t(lang, "tray.open_report"), has_report));
    entries.push(Entry::separator(102));
    if has_app {
        entries.push(Entry::item(ID_ABOUT, t(lang, "tray.about"), true));
    }
    entries.push(Entry::item(ID_QUIT, t(lang, "tray.quit"), true));
    View { light, attention, tooltip, entries, rtl: lang.is_rtl() }
}

/// SNI pixmaps are ARGB32 in network byte order; `icon::rgba` is RGBA.
pub fn argb(rgba: &[u8]) -> Vec<u8> {
    rgba.as_chunks::<4>().0.iter().flat_map(|&[r, g, b, a]| [a, r, g, b]).collect()
}

fn owned(v: Value<'_>) -> OwnedValue {
    v.try_to_owned().expect("menu values carry no file descriptors")
}

/// One entry's dbusmenu properties (`a{sv}`).
fn properties(e: &Entry) -> HashMap<String, OwnedValue> {
    let mut p = HashMap::new();
    if e.separator {
        p.insert("type".to_string(), owned(Value::from("separator")));
    } else {
        p.insert("label".to_string(), owned(Value::from(e.label.as_str())));
        p.insert("enabled".to_string(), owned(Value::from(e.enabled)));
    }
    p.insert("visible".to_string(), owned(Value::from(true)));
    p
}

/// One childless menu node, `(ia{sv}av)`, as a variant for the parent's children.
fn node(e: &Entry) -> OwnedValue {
    let children: Vec<Value<'_>> = Vec::new();
    owned(Value::from(Structure::from((e.id, properties(e), children))))
}

/// The layout `GetLayout` returns: the root (id 0) and its children.
#[derive(Debug, serde::Serialize, zbus::zvariant::Type)]
pub struct Layout(i32, HashMap<String, OwnedValue>, Vec<OwnedValue>);

pub fn layout(entries: &[Entry]) -> Layout {
    let mut root = HashMap::new();
    root.insert("children-display".to_string(), owned(Value::from("submenu")));
    Layout(0, root, entries.iter().map(node).collect())
}

struct Shared {
    view: View,
    /// The panel is dark (light ink on it), from `panel_is_dark`.
    dark: bool,
    revision: u32,
    has_app: bool,
}

struct Item {
    shared: Arc<Mutex<Shared>>,
    actions: Sender<MenuAction>,
}

#[zbus::interface(name = "org.kde.StatusNotifierItem")]
impl Item {
    #[zbus(property)]
    fn category(&self) -> String {
        "SystemServices".into()
    }

    #[zbus(property)]
    fn id(&self) -> String {
        "al-khandaq".into()
    }

    #[zbus(property)]
    fn title(&self) -> String {
        "Al-Khandaq".into()
    }

    #[zbus(property)]
    fn status(&self) -> String {
        if self.shared.lock().expect("tray lock").view.attention { "NeedsAttention" } else { "Active" }.into()
    }

    /// Left empty so hosts use the pixmaps, which carry the state badge.
    #[zbus(property)]
    fn icon_name(&self) -> String {
        String::new()
    }

    #[zbus(property)]
    fn icon_pixmap(&self) -> Vec<Pixmap> {
        let (light, dark) = {
            let s = self.shared.lock().expect("tray lock");
            (s.view.light, s.dark)
        };
        icon::SIZES.iter().map(|&n| (n as i32, n as i32, argb(&icon::rgba(light, n, dark)))).collect()
    }

    #[zbus(property)]
    fn tool_tip(&self) -> (String, Vec<Pixmap>, String, String) {
        let tip = self.shared.lock().expect("tray lock").view.tooltip.clone();
        (String::new(), Vec::new(), "Al-Khandaq".into(), tip)
    }

    /// Without the desktop app a click can only show the menu.
    #[zbus(property)]
    fn item_is_menu(&self) -> bool {
        !self.shared.lock().expect("tray lock").has_app
    }

    #[zbus(property)]
    fn menu(&self) -> OwnedObjectPath {
        OwnedObjectPath::try_from(MENU_PATH).expect("valid object path")
    }

    fn activate(&self, _x: i32, _y: i32) {
        if self.shared.lock().expect("tray lock").has_app {
            let _ = self.actions.send(MenuAction::OpenApp);
        }
    }

    fn secondary_activate(&self, _x: i32, _y: i32) {}

    fn context_menu(&self, _x: i32, _y: i32) {}

    fn scroll(&self, _delta: i32, _orientation: String) {}

    #[zbus(signal)]
    async fn new_icon(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_tool_tip(emitter: &SignalEmitter<'_>) -> zbus::Result<()>;

    #[zbus(signal)]
    async fn new_status(emitter: &SignalEmitter<'_>, status: &str) -> zbus::Result<()>;
}

struct Menu {
    shared: Arc<Mutex<Shared>>,
    actions: Sender<MenuAction>,
}

impl Menu {
    fn clicked(&self, id: i32, event: &str) {
        if event != "clicked" {
            return;
        }
        let enabled = self.shared.lock().expect("tray lock").view.entries.iter().any(|e| e.id == id && e.enabled && !e.separator);
        if let (true, Some(action)) = (enabled, action_for(id)) {
            let _ = self.actions.send(action);
        }
    }
}

#[zbus::interface(name = "com.canonical.dbusmenu")]
impl Menu {
    #[zbus(property)]
    fn version(&self) -> u32 {
        3
    }

    #[zbus(property)]
    fn text_direction(&self) -> String {
        if self.shared.lock().expect("tray lock").view.rtl { "rtl" } else { "ltr" }.into()
    }

    #[zbus(property)]
    fn status(&self) -> String {
        "normal".into()
    }

    #[zbus(property)]
    fn icon_theme_path(&self) -> Vec<String> {
        Vec::new()
    }

    /// The whole (one-level) menu, whatever part is asked for.
    fn get_layout(&self, _parent_id: i32, _recursion_depth: i32, _property_names: Vec<String>) -> (u32, Layout) {
        let shared = self.shared.lock().expect("tray lock");
        (shared.revision, layout(&shared.view.entries))
    }

    fn get_group_properties(&self, ids: Vec<i32>, _property_names: Vec<String>) -> Vec<(i32, HashMap<String, OwnedValue>)> {
        let shared = self.shared.lock().expect("tray lock");
        shared.view.entries.iter().filter(|e| ids.is_empty() || ids.contains(&e.id)).map(|e| (e.id, properties(e))).collect()
    }

    fn get_property(&self, id: i32, name: String) -> zbus::fdo::Result<OwnedValue> {
        let shared = self.shared.lock().expect("tray lock");
        let entry =
            shared.view.entries.iter().find(|e| e.id == id).ok_or_else(|| zbus::fdo::Error::InvalidArgs(format!("no item {id}")))?;
        properties(entry).remove(&name).ok_or_else(|| zbus::fdo::Error::InvalidArgs(format!("no property {name}")))
    }

    fn event(&self, id: i32, event_id: String, _data: OwnedValue, _timestamp: u32) {
        self.clicked(id, &event_id);
    }

    fn event_group(&self, events: Vec<(i32, String, OwnedValue, u32)>) -> Vec<i32> {
        for (id, event_id, _, _) in &events {
            self.clicked(*id, event_id);
        }
        Vec::new()
    }

    fn about_to_show(&self, _id: i32) -> bool {
        false
    }

    fn about_to_show_group(&self, _ids: Vec<i32>) -> (Vec<i32>, Vec<i32>) {
        (Vec::new(), Vec::new())
    }

    #[zbus(signal)]
    async fn layout_updated(emitter: &SignalEmitter<'_>, revision: u32, parent: i32) -> zbus::Result<()>;
}

/// Whether the panel is dark. GNOME's top bar is dark in both styles; elsewhere
/// (KDE, Xfce, ...) the portal's colour scheme, 2 = prefer light, follows the
/// panel. Unknown means dark, the common default.
fn panel_is_dark(conn: &Connection) -> bool {
    let gnome = std::env::var("XDG_CURRENT_DESKTOP").is_ok_and(|d| d.split(':').any(|d| d.eq_ignore_ascii_case("GNOME")));
    gnome
        || conn
            .call_method(
                Some("org.freedesktop.portal.Desktop"),
                "/org/freedesktop/portal/desktop",
                Some("org.freedesktop.portal.Settings"),
                "ReadOne",
                &("org.freedesktop.appearance", "color-scheme"),
            )
            .ok()
            .and_then(|m| m.body().deserialize::<OwnedValue>().ok())
            .and_then(|v| u32::try_from(v).ok())
            != Some(2)
}

/// The icon on the session bus.
pub struct Tray {
    conn: Connection,
    name: String,
    shared: Arc<Mutex<Shared>>,
    /// The watcher's unique name we registered with, to notice a restart.
    registered_with: Option<String>,
}

impl Tray {
    /// Publishes the item and menu; `actions` receives menu clicks.
    pub fn start(first: View, has_app: bool, actions: Sender<MenuAction>) -> zbus::Result<Tray> {
        let shared = Arc::new(Mutex::new(Shared { view: first, dark: true, revision: 1, has_app }));
        let name = format!("org.kde.StatusNotifierItem-{}-1", std::process::id());
        let conn = zbus::blocking::connection::Builder::session()?
            .name(name.as_str())?
            .serve_at(ITEM_PATH, Item { shared: Arc::clone(&shared), actions: actions.clone() })?
            .serve_at(MENU_PATH, Menu { shared: Arc::clone(&shared), actions })?
            .build()?;
        let dark = panel_is_dark(&conn);
        shared.lock().expect("tray lock").dark = dark;
        let mut tray = Tray { conn, name, shared, registered_with: None };
        tray.register();
        Ok(tray)
    }

    /// Registers with the watcher unless already registered with the one
    /// running now (it changes when the panel or extension restarts).
    pub fn register(&mut self) {
        let owner: Option<String> = self
            .conn
            .call_method(Some("org.freedesktop.DBus"), "/org/freedesktop/DBus", Some("org.freedesktop.DBus"), "GetNameOwner", &(WATCHER,))
            .ok()
            .and_then(|m| m.body().deserialize::<String>().ok());
        let Some(owner) = owner else {
            if self.registered_with.take().is_some() {
                tracing::info!("the tray host went away");
            }
            return;
        };
        if self.registered_with.as_deref() == Some(owner.as_str()) {
            return;
        }
        match self.conn.call_method(
            Some(WATCHER),
            "/StatusNotifierWatcher",
            Some(WATCHER),
            "RegisterStatusNotifierItem",
            &(self.name.as_str(),),
        ) {
            Ok(_) => {
                tracing::info!("tray icon registered");
                self.registered_with = Some(owner);
            }
            Err(e) => tracing::warn!(error = %e, "could not register the tray icon"),
        }
    }

    /// Shows `view`, telling the host only what changed.
    pub fn show(&mut self, view: View) {
        let dark = panel_is_dark(&self.conn);
        let (icon, tip, status, menu, revision) = {
            let mut shared = self.shared.lock().expect("tray lock");
            let old = &shared.view;
            let changes = (
                old.light != view.light || shared.dark != dark,
                old.tooltip != view.tooltip,
                old.attention != view.attention,
                old.entries != view.entries || old.rtl != view.rtl,
            );
            if changes.3 {
                shared.revision += 1;
            }
            shared.view = view;
            shared.dark = dark;
            (changes.0, changes.1, changes.2, changes.3, shared.revision)
        };
        {
            let server = self.conn.object_server();
            if let Ok(item) = server.interface::<_, Item>(ITEM_PATH) {
                let e = item.signal_emitter();
                if icon {
                    let _ = zbus::block_on(Item::new_icon(e));
                }
                if tip {
                    let _ = zbus::block_on(Item::new_tool_tip(e));
                }
                if status {
                    let s = if self.shared.lock().expect("tray lock").view.attention { "NeedsAttention" } else { "Active" };
                    let _ = zbus::block_on(Item::new_status(e, s));
                }
            }
            if menu && let Ok(m) = server.interface::<_, Menu>(MENU_PATH) {
                let _ = zbus::block_on(Menu::layout_updated(m.signal_emitter(), revision, 0));
            }
        }
        self.register();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn labels(v: &View) -> Vec<(i32, bool)> {
        v.entries.iter().filter(|e| !e.separator).map(|e| (e.id, e.enabled)).collect()
    }

    #[test]
    fn offline_menu_offers_the_app_and_no_scan() {
        let v = view(Lang::En, &Seen::Offline { alerted: true }, true, false);
        assert_eq!((v.light, v.attention), (Light::Red, true));
        assert_eq!(
            labels(&v),
            [
                (ID_APP, true),
                (ID_STATUS, false),
                (ID_COUNTS, true),
                (ID_SCAN, false),
                (ID_REPORT, false),
                (ID_ABOUT, true),
                (ID_QUIT, true)
            ]
        );
        let without_app = view(Lang::En, &Seen::Offline { alerted: false }, false, false);
        assert_eq!(without_app.light, Light::Grey);
        assert_eq!(labels(&without_app), [(ID_STATUS, false), (ID_COUNTS, false), (ID_SCAN, false), (ID_REPORT, false), (ID_QUIT, true)]);
    }

    #[test]
    fn connecting_and_unverified() {
        let c = view(Lang::En, &Seen::Connecting, false, false);
        assert_eq!(c.entries.iter().find(|e| e.id == ID_STATUS).unwrap().label, t(Lang::En, "tray.connecting"));
        assert!(!c.entries.iter().any(|e| e.id == ID_COUNTS), "no empty counts line");
        let u = view(Lang::Ps, &Seen::Unverified, true, false);
        assert!(u.attention && u.rtl);
        assert_eq!(u.tooltip, t(Lang::Ps, "tray.unverified"));
    }

    #[test]
    fn scan_request_shows_until_the_agent_scans() {
        let v = view(Lang::En, &Seen::FirstScan, false, true);
        assert!(!v.entries.iter().find(|e| e.id == ID_SCAN).unwrap().enabled);
    }

    #[test]
    fn clicks_map_to_actions() {
        assert_eq!(action_for(ID_APP), Some(MenuAction::OpenApp));
        assert_eq!(action_for(ID_COUNTS), Some(MenuAction::StartService));
        assert_eq!(action_for(ID_SCAN), Some(MenuAction::ScanNow));
        assert_eq!(action_for(ID_REPORT), Some(MenuAction::OpenReport));
        assert_eq!(action_for(ID_ABOUT), Some(MenuAction::About));
        assert_eq!(action_for(ID_QUIT), Some(MenuAction::Quit));
        assert_eq!(action_for(ID_STATUS), None);
        assert_eq!(action_for(100), None);
    }

    #[test]
    fn pixmap_is_argb() {
        assert_eq!(argb(&[1, 2, 3, 4, 5, 6, 7, 8]), [4, 1, 2, 3, 8, 5, 6, 7]);
        assert_eq!(argb(&icon::rgba(Light::Green, 24, true)).len(), 24 * 24 * 4);
    }

    #[test]
    fn layout_has_the_dbusmenu_shape() {
        use zbus::zvariant::Type;
        assert_eq!(Layout::SIGNATURE.to_string(), "(ia{sv}av)");
        let v = view(Lang::En, &Seen::Connecting, true, false);
        let l = layout(&v.entries);
        assert_eq!(l.2.len(), v.entries.len());
        for child in &l.2 {
            assert_eq!(child.value_signature().to_string(), "(ia{sv}av)");
        }
        let sep = properties(&Entry::separator(9));
        assert_eq!(sep.get("type").map(|v| v.to_string()), Some("\"separator\"".into()));
    }
}
