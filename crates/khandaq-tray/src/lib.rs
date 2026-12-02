//! The parts of `khandaq-tray` other front ends reuse: when to alert
//! (`notify`) and the alert and menu strings in English, Pashto and Dari
//! (`i18n`). On macOS the desktop app raises the alerts itself, with the same
//! rules, because there is no separate tray process there.

pub mod i18n;
pub mod notify;
pub mod report_html;
