use khandaq_time::{SecondsFormat, TimeDelta, UtcTimestamp};
use serde_json::Value;

#[test]
fn existing_timestamp_encodings_and_arithmetic_match_the_previous_library() {
    let fixture: Value = serde_json::from_str(include_str!("legacy-timestamps.json")).unwrap();
    for case in fixture["cases"].as_array().unwrap() {
        let input = case["input"].as_str().unwrap();
        let timestamp: UtcTimestamp = input.parse().unwrap_or_else(|error| panic!("{input}: {error}"));
        assert_eq!(serde_json::to_string(&timestamp).unwrap(), case["serialized"], "{input}");
        assert_eq!(timestamp.to_string(), case["display"], "{input}");
        assert_eq!(timestamp.to_rfc3339(), case["rfc3339"], "{input}");
        assert_eq!(timestamp.timestamp(), case["seconds"].as_i64().unwrap(), "{input}");
        assert_eq!(timestamp.timestamp_millis(), case["millis"].as_i64().unwrap(), "{input}");
        assert_eq!(timestamp.timestamp_micros(), case["micros"].as_i64().unwrap(), "{input}");
        assert_eq!(serde_json::to_value(timestamp.timestamp_nanos_opt()).unwrap(), case["nanos"], "{input}");
        assert_eq!(u64::from(timestamp.timestamp_subsec_nanos()), case["subsec_nanos"].as_u64().unwrap(), "{input}");
        assert_eq!(timestamp.to_rfc3339_opts(SecondsFormat::Secs, true), case["seconds_z"], "{input}");
        assert_eq!(timestamp.to_rfc3339_opts(SecondsFormat::Millis, true), case["millis_z"], "{input}");
        assert_eq!(serde_json::to_string(&(timestamp + TimeDelta::seconds(1))).unwrap(), case["plus_second"], "{input}");
        assert_eq!(serde_json::to_string(&(timestamp - TimeDelta::seconds(1))).unwrap(), case["minus_second"], "{input}");
    }
}

#[test]
fn local_time_resolution_preserves_fold_and_gap_behavior() {
    let zone = khandaq_time::TimeZone::get("America/New_York").unwrap();
    let gap = "2026-03-08T02:30:00".parse().unwrap();
    assert!(khandaq_time::resolve_local(gap, zone.clone()).is_none());
    let fold = "2026-11-01T01:30:00".parse().unwrap();
    let actual = khandaq_time::resolve_local(fold, zone).unwrap();
    assert_eq!(UtcTimestamp::from(actual.timestamp()), "2026-11-01T05:30:00Z".parse().unwrap());
}

#[test]
fn elapsed_time_matches_legacy_fraction_and_leap_second_rules() {
    let fixture: Value = serde_json::from_str(include_str!("legacy-timestamps.json")).unwrap();
    for case in fixture["durations"].as_array().unwrap() {
        let left: UtcTimestamp = case["left"].as_str().unwrap().parse().unwrap();
        let right: UtcTimestamp = case["right"].as_str().unwrap().parse().unwrap();
        let elapsed = left - right;
        assert_eq!(elapsed.num_seconds(), case["seconds"].as_i64().unwrap(), "{case}");
        assert_eq!(elapsed.num_milliseconds(), case["millis"].as_i64().unwrap(), "{case}");
        assert_eq!(serde_json::to_value(elapsed.num_microseconds()).unwrap(), case["micros"], "{case}");
        assert_eq!((right - left).num_milliseconds(), -elapsed.num_milliseconds(), "{case}");
    }
}

#[test]
fn extended_records_have_checked_calendar_conversions() {
    let timestamp: UtcTimestamp = "+10000-01-01T00:00:00Z".parse().unwrap();
    assert!(timestamp.checked_date().is_none());
    assert!(timestamp.checked_naive_utc().is_none());
    assert!(timestamp.checked_to_zoned(khandaq_time::TimeZone::UTC).is_none());
    for input in ["+262143-01-01T00:00:00Z", "-262144-01-01T00:00:00Z", "2026-02-30T12:00:00Z", "bad timestamp", "☃T☃"] {
        assert!(input.parse::<UtcTimestamp>().is_err(), "{input}");
    }
}
