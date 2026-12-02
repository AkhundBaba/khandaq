//! The report as a document for other programs: `khandaq scan --json`,
//! `khandaq report --json` and the agent's `state/latest.json`.
//!
//! It is the [`Report`] with four fields in front, so readers that expect a
//! bare report keep working:
//!
//! ```json
//! {"schema": "khandaq.report/1", "product_version": "1.0.0",
//!  "install_id": "3f0c…", "hostname": "DESKTOP-1", "started_at": "…", …}
//! ```
//!
//! The JSON Schema is `docs/schemas/khandaq.report-1.schema.json`. Adding
//! fields keeps `khandaq.report/1`; removing or changing one makes it `/2`.

use serde::{Deserialize, Serialize};

use crate::runner::Report;

/// The `schema` value of this layout.
pub const REPORT_SCHEMA: &str = "khandaq.report/1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportDocument {
    pub schema: String,
    /// Version of the program that wrote the document.
    pub product_version: String,
    /// This installation's public id (random, not secret; `None` for a
    /// one-off `khandaq scan` without an agent).
    #[serde(default)]
    pub install_id: Option<String>,
    pub hostname: String,
    #[serde(flatten)]
    pub report: Report,
}

impl ReportDocument {
    /// The document as it may leave this computer (fleet upload, SARIF/CSV
    /// shared with others): findings that name people show their public
    /// summary and lose the private evidence ([`crate::privacy`]).
    pub fn for_export(&self) -> Self {
        let mut doc = self.clone();
        doc.hostname = crate::privacy::export_host(&doc.hostname);
        for f in doc.report.runs.iter_mut().flat_map(|r| r.findings.iter_mut()) {
            if let std::borrow::Cow::Owned(redacted) = crate::privacy::for_export(f) {
                *f = redacted;
            }
        }
        doc
    }

    pub fn new(report: Report, install_id: Option<String>, hostname: String) -> Self {
        Self { schema: REPORT_SCHEMA.into(), product_version: env!("CARGO_PKG_VERSION").into(), install_id, hostname, report }
    }
}

/// This machine's name (`COMPUTERNAME`, or the kernel host name on Linux).
pub fn hostname() -> String {
    #[cfg(windows)]
    {
        std::env::var("COMPUTERNAME").unwrap_or_default()
    }
    #[cfg(not(windows))]
    {
        std::fs::read_to_string("/proc/sys/kernel/hostname").map(|s| s.trim().to_owned()).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_document_is_a_report_with_four_more_fields() {
        let report = Report {
            started_at: Default::default(),
            duration_ms: 5,
            elevated: false,
            platform: crate::PlatformInfo::detect(),
            runs: vec![],
            score: crate::score::compute(std::iter::empty()),
        };
        let doc = ReportDocument::new(report, Some("abc".into()), "host".into());
        let v = serde_json::to_value(&doc).unwrap();
        assert_eq!(v["schema"], REPORT_SCHEMA);
        assert_eq!(v["install_id"], "abc");
        assert_eq!(v["duration_ms"], 5);
        // Old readers parse it as a plain report.
        let back: Report = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(back.duration_ms, 5);
        let doc: ReportDocument = serde_json::from_value(v).unwrap();
        assert_eq!(doc.hostname, "host");
    }

    /// docs/schemas/khandaq.report-1.schema.json names what the type writes.
    #[test]
    fn the_published_schema_matches_the_type() {
        let schema: serde_json::Value = serde_json::from_str(include_str!("../../../docs/schemas/khandaq.report-1.schema.json")).unwrap();
        assert_eq!(schema["properties"]["schema"]["const"], REPORT_SCHEMA);
        let finding = crate::Finding::new("a.b", crate::Domain::Os, crate::Severity::High, crate::Status::Fail, "x");
        let score = crate::score::compute(std::iter::once(&finding));
        let report = Report {
            started_at: Default::default(),
            duration_ms: 5,
            elevated: false,
            platform: crate::PlatformInfo::detect(),
            runs: vec![crate::CheckRun { check_id: "a.b".into(), title: "A".into(), duration_ms: 1, findings: vec![finding] }],
            score,
        };
        let v = serde_json::to_value(ReportDocument::new(report, None, "h".into())).unwrap();
        let has_all = |obj: &serde_json::Value, required: &serde_json::Value| {
            for key in required.as_array().unwrap() {
                assert!(obj.get(key.as_str().unwrap()).is_some(), "schema requires {key}, the type does not write it");
            }
        };
        has_all(&v, &schema["required"]);
        has_all(&v["score"], &schema["properties"]["score"]["required"]);
        has_all(&v["platform"], &schema["properties"]["platform"]["required"]);
        has_all(&v["runs"][0], &schema["properties"]["runs"]["items"]["required"]);
        has_all(&v["runs"][0]["findings"][0], &schema["$defs"]["finding"]["required"]);
        // Every field the type writes is described.
        for key in v.as_object().unwrap().keys() {
            assert!(schema["properties"].get(key).is_some(), "the schema does not describe {key}");
        }
        for key in v["runs"][0]["findings"][0].as_object().unwrap().keys() {
            assert!(schema["$defs"]["finding"]["properties"].get(key).is_some(), "the schema does not describe finding.{key}");
        }
    }
}
