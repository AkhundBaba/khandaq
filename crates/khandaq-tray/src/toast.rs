//! Windows toasts under Al-Khandaq's own identity.
//!
//! Toasts are shown with the AppUserModelID [`AUMID`], which [`register`]
//! writes under `HKCU\Software\Classes\AppUserModelId` (display name and icon)
//! and which the installers also set on the Start menu shortcut. Without it
//! Windows shows the toast as "Windows PowerShell", for 5 s, without buttons.
//!
//! Clicks use protocol activation: the toast and each button carry an
//! `alkhandaq:` link, which Windows hands to `khandaq-app.exe` even after this
//! process has gone and the toast sits in Notification Center. The app only
//! navigates on such a link; it never changes anything without the person's
//! approval in the app.

use std::io;
use std::path::Path;

use windows::Data::Xml::Dom::XmlDocument;
use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};
use windows::core::HSTRING;
use winreg::RegKey;
use winreg::enums::HKEY_CURRENT_USER;

use crate::i18n::Lang;
use crate::notify::{Kind, ToastMsg};

pub const AUMID: &str = "org.alkhandaq.app";
pub const PROTOCOL: &str = "alkhandaq";

const ICON_PNG: &[u8] = include_bytes!("../../khandaq-app/icons/128x128.png");

/// Registers the toast identity for this user, and the `alkhandaq:` link
/// handler when the desktop app sits next to this executable. Idempotent;
/// run at every start so a moved or upgraded install stays right.
pub fn register(user_dir: &Path, app_exe: Option<&Path>) -> io::Result<()> {
    let icon = user_dir.join("toast-icon.png");
    if std::fs::read(&icon).ok().as_deref() != Some(ICON_PNG) {
        std::fs::write(&icon, ICON_PNG)?;
    }
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let (id, _) = hkcu.create_subkey(format!(r"Software\Classes\AppUserModelId\{AUMID}"))?;
    id.set_value("DisplayName", &"Al-Khandaq")?;
    id.set_value("IconUri", &icon.display().to_string())?;
    id.set_value("IconBackgroundColor", &"FF101418")?;
    if let Some(exe) = app_exe {
        let (proto, _) = hkcu.create_subkey(format!(r"Software\Classes\{PROTOCOL}"))?;
        proto.set_value("", &"URL:Al-Khandaq")?;
        proto.set_value("URL Protocol", &"")?;
        let (default_icon, _) = proto.create_subkey("DefaultIcon")?;
        default_icon.set_value("", &format!("\"{}\",0", exe.display()))?;
        let (command, _) = proto.create_subkey(r"shell\open\command")?;
        command.set_value("", &format!("\"{}\" \"%1\"", exe.display()))?;
    }
    Ok(())
}

/// The toast's XML: ToastGeneric, protocol activation, buttons, and for
/// critical problems the Reminder scenario, which stays on screen until the
/// person acts on it.
pub fn xml(msg: &ToastMsg, lang: Lang) -> String {
    let (duration, scenario) = match msg.kind {
        Kind::Critical => (" duration=\"long\"", " scenario=\"reminder\""),
        Kind::Warning => (" duration=\"long\"", ""),
        Kind::Info | Kind::Safe => ("", ""),
    };
    let mut out = format!(
        "<toast launch=\"{}\" activationType=\"protocol\"{duration}{scenario}><visual lang=\"{}\"><binding template=\"ToastGeneric\"><text hint-maxLines=\"2\">{}</text><text>{}</text></binding></visual>",
        esc(&msg.launch),
        lang.code(),
        esc(&msg.title),
        esc(&msg.body)
    );
    if !msg.buttons.is_empty() {
        out.push_str("<actions>");
        for (label, link) in &msg.buttons {
            out.push_str(&format!("<action content=\"{}\" activationType=\"protocol\" arguments=\"{}\"/>", esc(label), esc(link)));
        }
        if msg.kind == Kind::Critical {
            // Reminder toasts need a way to close them besides acting.
            out.push_str("<action content=\"\" activationType=\"system\" arguments=\"dismiss\"/>");
        }
        out.push_str("</actions>");
    }
    if msg.kind == Kind::Safe {
        // The all-clear is not worth a sound.
        out.push_str("<audio silent=\"true\"/>");
    }
    out.push_str("</toast>");
    out
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

pub fn show(msg: &ToastMsg, lang: Lang) -> windows::core::Result<()> {
    let doc = XmlDocument::new()?;
    doc.LoadXml(&HSTRING::from(xml(msg, lang)))?;
    let toast = ToastNotification::CreateToastNotification(&doc)?;
    ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(AUMID))?.Show(&toast)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(kind: Kind) -> ToastMsg {
        ToastMsg {
            title: "⬤ Critical: \"WinRAR\" <7.13 & older".into(),
            body: "Update it.".into(),
            kind,
            launch: "alkhandaq:finding/sw.winrar".into(),
            buttons: vec![("Details".into(), "alkhandaq:finding/sw.winrar?subject=a%20b".into())],
        }
    }

    #[test]
    fn critical_is_a_reminder_with_protocol_buttons() {
        let x = xml(&msg(Kind::Critical), Lang::En);
        assert!(
            x.starts_with(
                "<toast launch=\"alkhandaq:finding/sw.winrar\" activationType=\"protocol\" duration=\"long\" scenario=\"reminder\">"
            ),
            "{x}"
        );
        assert!(x.contains("&quot;WinRAR&quot; &lt;7.13 &amp; older"), "escaped: {x}");
        assert!(
            x.contains("<action content=\"Details\" activationType=\"protocol\" arguments=\"alkhandaq:finding/sw.winrar?subject=a%20b\"/>"),
            "{x}"
        );
        assert!(x.contains("arguments=\"dismiss\""), "{x}");
        assert!(!x.contains("silent"), "{x}");
    }

    #[test]
    fn all_clear_is_short_and_silent_and_xml_parses() {
        let mut m = msg(Kind::Safe);
        m.buttons.clear();
        let x = xml(&m, Lang::FaAf);
        assert!(!x.contains("scenario") && !x.contains("<actions>") && x.contains("<audio silent=\"true\"/>"), "{x}");
        assert!(x.contains("<visual lang=\"fa-AF\">"), "{x}");
        for kind in [Kind::Critical, Kind::Warning, Kind::Info, Kind::Safe] {
            let doc = XmlDocument::new().unwrap();
            doc.LoadXml(&HSTRING::from(xml(&msg(kind), Lang::Ps))).unwrap();
        }
    }
}
