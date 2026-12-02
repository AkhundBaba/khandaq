//! Compliance evidence reports (`Request::ComplianceReport`) and the key
//! that signs them.
//!
//! The key is an Ed25519 key made on first use and kept as PKCS#8 in
//! `state/evidence-key.p8`, inside the data folder only SYSTEM / root (and
//! Administrators) can read. The agent signs only bytes it rendered itself
//! from its own state, so no client can get an arbitrary file signed. A
//! verifier compares the signature's `key_id` with the one `khandaq status`
//! shows for that machine (and that an earlier report or the fleet recorded).

use std::sync::{Arc, OnceLock};

use base64::Engine as _;
use khandaq_core::ipc::{ComplianceReport, EvidenceFormat, EvidenceSignature};
use khandaq_time::UtcTimestamp;
use ring::signature::{Ed25519KeyPair, KeyPair as _};

use crate::agent::Shared;

const KEY_FILE: &str = "evidence-key.p8";
/// Fixes in the report: the audit log's newest runs, at most this many.
const MAX_FIXES: u32 = 500;

static KEY: OnceLock<Option<Arc<Ed25519KeyPair>>> = OnceLock::new();

fn load_or_create(shared: &Shared) -> Option<Arc<Ed25519KeyPair>> {
    let paths = &shared.info.get()?.paths;
    let path = paths.state_dir().join(KEY_FILE);
    if let Ok(bytes) = std::fs::read(&path) {
        match Ed25519KeyPair::from_pkcs8(&bytes) {
            Ok(k) => return Some(Arc::new(k)),
            Err(_) => tracing::error!(path = %path.display(), "the evidence key is damaged; making a new one"),
        }
    }
    let rng = ring::rand::SystemRandom::new();
    let pk8 = Ed25519KeyPair::generate_pkcs8(&rng).ok()?;
    if let Err(e) = paths.state().and_then(|dir| dir.write_atomic(KEY_FILE, pk8.as_ref())) {
        tracing::error!(error = %e, "could not save the evidence key; reports cannot be signed");
        return None;
    }
    let key = Ed25519KeyPair::from_pkcs8(pk8.as_ref()).ok()?;
    tracing::info!(key_id = %khandaq_report::key_id(key.public_key().as_ref()), "made the evidence signing key");
    Some(Arc::new(key))
}

fn key(shared: &Shared) -> Option<Arc<Ed25519KeyPair>> {
    KEY.get_or_init(|| load_or_create(shared)).clone()
}

/// The signing key's id, for `status` (made on first call).
pub fn key_id(shared: &Shared) -> Option<String> {
    key(shared).map(|k| khandaq_report::key_id(k.public_key().as_ref()))
}

/// Builds, renders and (with `sign`) signs the evidence report.
///
/// An administrator gets the full report. Anyone else gets a limited one:
/// their own and system-wide findings (as `status` shows them), counts and
/// score of those, no approver names and no licensee, and it is never
/// signed (the key vouches for the whole machine). Signing is refused
/// before this point (`acl::requires_admin`).
///
/// The report itself is free. A signed one, for an auditor to verify, is the
/// organisation feature `org.reports` and needs a key that grants it.
pub fn report(shared: &Shared, format: EvidenceFormat, sign: bool, viewer: &crate::ipc::scope::Viewer) -> Result<ComplianceReport, String> {
    let mut report = shared.with_snapshot(|s| s.report.clone()).ok_or("the agent has not finished its first scan yet")?;
    let mut fixes = shared.with_store(|s| s.audit_log(MAX_FIXES)).map_err(|e| format!("could not read the audit log: {e}"))?;
    let mut acceptances = shared.acceptances();
    let mut licence = shared.licence.status();
    let limited = !viewer.all;
    if limited && sign {
        return Err("a signed report needs an administrator; ask for an unsigned report, or run `khandaq report --sign` from an administrator account".into());
    }
    if sign {
        shared.licence.require_feature(khandaq_licence::feature::ORG_REPORTS)?;
    }
    if limited {
        viewer.report(&mut report);
        report.score = khandaq_core::score::compute_accepting(report.findings(), &acceptances);
        const ADMIN: &str = "administrator";
        for a in &mut acceptances {
            a.by = ADMIN.into();
            a.note = None;
        }
        for f in &mut fixes {
            // A user's own report stays marked as one.
            f.approved_by = if f.approved_by.ends_with(crate::updates::SELF_REPORTED) {
                format!("user{}", crate::updates::SELF_REPORTED)
            } else {
                ADMIN.into()
            };
        }
        licence.licensee = None;
    }
    let (install_id, host) = shared.identity();
    let evidence = khandaq_report::build(khandaq_report::Inputs {
        report: &report,
        host: &host,
        install_id: install_id.as_deref(),
        agent_version: env!("CARGO_PKG_VERSION"),
        acceptances: &acceptances,
        fixes: &fixes,
        licensee: licence.licensee.clone(),
        licence_expires: licence.expires,
        limited,
        generated_at: UtcTimestamp::now(),
    });
    let bytes = khandaq_report::render(&evidence, format);
    let file_name = khandaq_report::file_name(&evidence, format);
    let signature = if sign {
        let key = key(shared).ok_or("the agent has no evidence key (see its log); the report cannot be signed")?;
        Some(sign_bytes(&key, &bytes, &file_name, format, &host, install_id.clone()))
    } else {
        None
    };
    let b64 = base64::engine::general_purpose::STANDARD;
    tracing::info!(format = format.extension(), signed = sign, bytes = bytes.len(), "compliance report generated");
    Ok(ComplianceReport { file_name, format, content_base64: b64.encode(&bytes), signature })
}

fn sign_bytes(
    key: &Ed25519KeyPair,
    bytes: &[u8],
    file: &str,
    format: EvidenceFormat,
    host: &str,
    install_id: Option<String>,
) -> EvidenceSignature {
    khandaq_report::sign(key, bytes, file, format, host, install_id, env!("CARGO_PKG_VERSION"), UtcTimestamp::now())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agent_signatures_verify() {
        let rng = ring::rand::SystemRandom::new();
        let pk8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(pk8.as_ref()).unwrap();
        let bytes = b"%PDF-1.7 evidence";
        let sig = sign_bytes(&key, bytes, "e.pdf", EvidenceFormat::Pdf, "WS-1", Some("abc".into()));
        let ok = khandaq_report::verify(bytes, &sig).unwrap();
        assert_eq!((ok.host.as_str(), ok.key_id.len()), ("WS-1", 16));
        // Round trip through the .sig.json file.
        let json = serde_json::to_string_pretty(&sig).unwrap();
        let back: EvidenceSignature = serde_json::from_str(&json).unwrap();
        assert!(khandaq_report::verify(bytes, &back).is_ok());
        assert!(khandaq_report::verify(b"%PDF-1.7 evidencE", &back).is_err());
    }
}
