//! Microphone capture clients: PipeWire `pw-dump` JSON (Stream/Input/Audio
//! nodes) or, without PipeWire, PulseAudio `pactl list source-outputs`.

use serde_json::Value;

/// One app capturing audio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureClient {
    pub app: String,
    pub binary: Option<String>,
    pub pid: Option<u32>,
    /// Actively capturing (PipeWire `running`, PulseAudio not corked).
    pub active: bool,
}

fn prop_str(props: &Value, key: &str) -> Option<String> {
    match props.get(key)? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Capture streams from `pw-dump` output. Streams recording an output
/// (`stream.capture.sink`, e.g. volume meters) are not microphone use.
pub fn parse_pw_dump(json: &str) -> Result<Vec<CaptureClient>, serde_json::Error> {
    let objects: Vec<Value> = serde_json::from_str(json)?;
    Ok(objects
        .iter()
        .filter(|o| o.get("type").and_then(Value::as_str) == Some("PipeWire:Interface:Node"))
        .filter_map(|o| {
            let info = o.get("info")?;
            let props = info.get("props")?;
            if prop_str(props, "media.class").as_deref() != Some("Stream/Input/Audio") {
                return None;
            }
            if props.get("stream.capture.sink").and_then(Value::as_bool) == Some(true)
                || prop_str(props, "stream.capture.sink").as_deref() == Some("true")
            {
                return None;
            }
            let binary = prop_str(props, "application.process.binary");
            let app = prop_str(props, "application.name")
                .or_else(|| binary.clone())
                .or_else(|| prop_str(props, "node.name"))
                .unwrap_or_else(|| "unknown app".into());
            Some(CaptureClient {
                app,
                binary,
                pid: prop_str(props, "application.process.id").and_then(|p| p.parse().ok()),
                active: info.get("state").and_then(Value::as_str) == Some("running"),
            })
        })
        .collect())
}

/// `pactl list source-outputs` (C locale).
pub fn parse_pactl(text: &str) -> Vec<CaptureClient> {
    #[derive(Default)]
    struct Block {
        name: Option<String>,
        binary: Option<String>,
        pid: Option<u32>,
        corked: bool,
        captures_output: bool,
    }
    fn flush(cur: &mut Option<Block>, out: &mut Vec<CaptureClient>) {
        if let Some(b) = cur.take()
            && !b.captures_output
        {
            out.push(CaptureClient {
                app: b.name.or_else(|| b.binary.clone()).unwrap_or_else(|| "unknown app".into()),
                binary: b.binary,
                pid: b.pid,
                active: !b.corked,
            });
        }
    }

    let mut out = Vec::new();
    let mut cur: Option<Block> = None;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with("Source Output #") {
            flush(&mut cur, &mut out);
            cur = Some(Block::default());
            continue;
        }
        let Some(b) = cur.as_mut() else { continue };
        if let Some(v) = t.strip_prefix("Corked:") {
            b.corked = v.trim() == "yes";
        } else if let Some((k, v)) = t.split_once(" = ") {
            let v = v.trim().trim_matches('"').to_string();
            match k.trim() {
                "application.name" => b.name = Some(v),
                "application.process.binary" => b.binary = Some(v),
                "application.process.id" => b.pid = v.parse().ok(),
                "stream.capture.sink" => b.captures_output = v == "true",
                _ => {}
            }
        }
    }
    flush(&mut cur, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pw_dump_fixture() {
        let clients = parse_pw_dump(include_str!("fixtures/pw-dump.json")).unwrap();
        assert_eq!(
            clients,
            [
                CaptureClient { app: "Firefox".into(), binary: Some("firefox".into()), pid: Some(4242), active: true },
                CaptureClient { app: "rec".into(), binary: Some("rec".into()), pid: Some(777), active: false },
            ]
        );
        assert!(parse_pw_dump("not json").is_err());
    }

    #[test]
    fn pactl_fixture() {
        let clients = parse_pactl(include_str!("fixtures/pactl-source-outputs.txt"));
        assert_eq!(
            clients,
            [
                CaptureClient { app: "Zoom".into(), binary: Some("zoom".into()), pid: Some(3100), active: true },
                CaptureClient { app: "arecord".into(), binary: Some("arecord".into()), pid: Some(3200), active: false },
            ]
        );
        assert!(parse_pactl("").is_empty());
    }
}
