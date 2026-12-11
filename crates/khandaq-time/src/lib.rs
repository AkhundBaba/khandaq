//! Maintained UTC storage and timezone handling with stable signed serialization.

use std::fmt;
use std::ops::{Add, AddAssign, Sub, SubAssign};
use std::str::FromStr;
use std::time::SystemTime;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

pub use jiff::civil::{Date, DateTime as CivilDateTime, Time};
pub use jiff::tz::AmbiguousOffset;
pub use jiff::tz::{Offset, TimeZone};
pub use jiff::{Error, ZonedDateTime as Zoned};

pub fn date(year: i32, month: u32, day: u32) -> Option<Date> {
    Date::new(year.try_into().ok()?, month.try_into().ok()?, day.try_into().ok()?).ok()
}

pub fn time(hour: u32, minute: u32, second: u32) -> Option<Time> {
    Time::new(hour.try_into().ok()?, minute.try_into().ok()?, second.try_into().ok()?, 0).ok()
}

/// Preserves the existing fold choice and rejects nonexistent wall-clock times.
pub fn resolve_local(date: CivilDateTime, zone: TimeZone) -> Option<Zoned> {
    let local = zone.to_ambiguous_zoned_datetime(date);
    if matches!(local.offset(), AmbiguousOffset::Gap { .. }) {
        return None;
    }
    local.earlier().ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UtcTimestamp {
    inner: time::OffsetDateTime,
    // Retain leap-second spelling and arithmetic from existing signed records.
    leap_second: bool,
}

#[derive(Clone, Copy)]
pub enum SecondsFormat {
    Secs,
    Millis,
    Micros,
    Nanos,
    AutoSi,
}

impl UtcTimestamp {
    fn from_inner(inner: time::OffsetDateTime) -> Option<Self> {
        let inner = inner.to_offset(time::UtcOffset::UTC);
        (-262143..=262142).contains(&inner.year()).then_some(Self { inner, leap_second: false })
    }

    pub fn now() -> Self {
        Self { inner: time::OffsetDateTime::now_utc(), leap_second: false }
    }

    pub fn from_timestamp(seconds: i64, nanos: u32) -> Option<Self> {
        let leap_second = nanos >= 1_000_000_000;
        if nanos >= 2_000_000_000 || (leap_second && seconds.rem_euclid(60) != 59) {
            return None;
        }
        let fraction = nanos % 1_000_000_000;
        let inner = time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(seconds) * 1_000_000_000 + i128::from(fraction)).ok()?;
        let mut value = Self::from_inner(inner)?;
        value.leap_second = leap_second;
        Some(value)
    }

    pub fn from_timestamp_millis(millis: i64) -> Option<Self> {
        time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(millis) * 1_000_000).ok().and_then(Self::from_inner)
    }

    pub fn from_timestamp_micros(micros: i64) -> Option<Self> {
        time::OffsetDateTime::from_unix_timestamp_nanos(i128::from(micros) * 1_000).ok().and_then(Self::from_inner)
    }

    pub fn from_ymd_and_hms(year: i32, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> Option<Self> {
        let date =
            time::Date::from_calendar_date(year, time::Month::try_from(u8::try_from(month).ok()?).ok()?, day.try_into().ok()?).ok()?;
        date.with_hms(hour.try_into().ok()?, minute.try_into().ok()?, second.try_into().ok()?)
            .ok()
            .and_then(|date| Self::from_inner(date.assume_utc()))
    }

    pub fn parse_from_rfc3339(text: &str) -> Result<Self, Error> {
        text.parse()
    }

    pub fn parse_from_str(text: &str, format: &str) -> Result<Self, Error> {
        let parsed = jiff::fmt::strtime::BrokenDownTime::parse(format, text)?;
        let offset = parsed.offset().ok_or_else(|| Error::from_args(format_args!("timestamp needs a UTC offset")))?;
        let date = Self::from_civil(parsed.to_datetime()?)?;
        Ok(date - TimeDelta::seconds(i64::from(offset.seconds())))
    }

    pub fn timestamp(self) -> i64 {
        self.inner.unix_timestamp()
    }

    pub fn timestamp_millis(self) -> i64 {
        (self.inner.unix_timestamp_nanos().div_euclid(1_000_000) + i128::from(self.leap_second) * 1_000) as i64
    }

    pub fn timestamp_micros(self) -> i64 {
        (self.inner.unix_timestamp_nanos().div_euclid(1_000) + i128::from(self.leap_second) * 1_000_000) as i64
    }

    pub fn timestamp_subsec_nanos(self) -> u32 {
        self.inner.nanosecond() + u32::from(self.leap_second) * 1_000_000_000
    }

    pub fn naive_utc(self) -> CivilDateTime {
        self.checked_naive_utc().expect("civil timestamp in range")
    }

    /// UTC storage accepts the legacy extended-year range. Civil timezone
    /// operations are bounded by Jiff, so external dates must use this form.
    pub fn checked_naive_utc(self) -> Option<CivilDateTime> {
        CivilDateTime::new(
            self.inner.year().try_into().ok()?,
            self.inner.month() as i8,
            self.inner.day() as i8,
            self.inner.hour() as i8,
            self.inner.minute() as i8,
            self.inner.second() as i8,
            self.inner.nanosecond() as i32,
        )
        .ok()
    }

    pub fn from_civil(value: CivilDateTime) -> Result<Self, Error> {
        let date = time::Date::from_calendar_date(
            i32::from(value.year()),
            time::Month::try_from(value.month() as u8).expect("valid month"),
            value.day() as u8,
        )
        .map_err(|error| Error::from_args(format_args!("{error}")))?;
        date.with_hms_nano(value.hour() as u8, value.minute() as u8, value.second() as u8, value.subsec_nanosecond() as u32)
            .map(|date| Self::from(date.assume_utc()))
            .map_err(|error| Error::from_args(format_args!("{error}")))
    }

    pub fn midnight(value: Date) -> Option<Self> {
        Self::from_civil(value.at(0, 0, 0, 0)).ok()
    }

    pub fn timestamp_nanos_opt(self) -> Option<i64> {
        (self.inner.unix_timestamp_nanos() + i128::from(self.leap_second) * 1_000_000_000).try_into().ok()
    }

    pub fn date(self) -> Date {
        self.naive_utc().date()
    }

    pub fn checked_date(self) -> Option<Date> {
        self.checked_naive_utc().map(|date| date.date())
    }

    pub fn to_zoned(self, zone: TimeZone) -> Zoned {
        self.checked_to_zoned(zone).expect("zoned timestamp in range")
    }

    pub fn checked_to_zoned(self, zone: TimeZone) -> Option<Zoned> {
        jiff::Timestamp::new(self.timestamp(), self.inner.nanosecond() as i32).ok().map(|timestamp| timestamp.to_zoned_datetime(zone))
    }

    pub fn strftime(&self, pattern: &str) -> String {
        self.format_at(self.inner, pattern)
    }

    pub fn strftime_local(&self, pattern: &str) -> String {
        let zone = TimeZone::system();
        let instant = jiff::Timestamp::new(self.timestamp(), self.inner.nanosecond() as i32).unwrap_or_else(|_| {
            if self.inner.year() < -9999 {
                return jiff::Timestamp::MIN;
            }
            // Gregorian weekdays repeat every 400 years. Beyond the recorded
            // transitions, the zone's POSIX rule repeats on the same cycle.
            let year = 2400 + self.inner.year().rem_euclid(400);
            let mapped = self.inner.replace_year(year).expect("same Gregorian calendar year");
            jiff::Timestamp::from_nanosecond(mapped.unix_timestamp_nanos()).expect("surrogate year in zone range")
        });
        let offset = time::UtcOffset::from_whole_seconds(zone.to_offset(instant).seconds()).expect("valid zone offset");
        self.format_at(self.inner.to_offset(offset), pattern)
    }

    fn format_at(self, date: time::OffsetDateTime, pattern: &str) -> String {
        let year = date.year();
        let mapped_year = if (-9999..=9999).contains(&year) { year } else { 2400 + year.rem_euclid(400) };
        let civil = CivilDateTime::new(
            mapped_year as i16,
            date.month() as i8,
            date.day() as i8,
            date.hour() as i8,
            date.minute() as i8,
            date.second() as i8,
            date.nanosecond() as i32,
        )
        .expect("valid Gregorian calendar components");
        let mut fields = jiff::fmt::strtime::BrokenDownTime::from(civil);
        fields.set_offset(Some(Offset::from_seconds(date.offset().whole_seconds()).expect("valid UTC offset")));
        let mut pattern = pattern.to_owned();
        if mapped_year != year {
            pattern = pattern.replace("%Y", &year_text(year));
        }
        if self.leap_second {
            pattern = pattern.replace("%S", "60");
        }
        fields.to_string(&pattern).expect("valid timestamp format")
    }

    pub fn signed_duration_since(self, other: Self) -> TimeDelta {
        let duration = self.inner - other.inner;
        let clock_seconds =
            |date: time::OffsetDateTime| u32::from(date.hour()) * 3600 + u32::from(date.minute()) * 60 + u32::from(date.second());
        let correction = match clock_seconds(self.inner).cmp(&clock_seconds(other.inner)) {
            std::cmp::Ordering::Greater if other.leap_second => 1,
            std::cmp::Ordering::Less if self.leap_second => -1,
            _ => 0,
        };
        TimeDelta(jiff::SignedDuration::new(duration.whole_seconds(), duration.subsec_nanoseconds()))
            + TimeDelta::seconds(i64::from(self.leap_second) - i64::from(other.leap_second) + correction)
    }

    pub fn checked_add_signed(self, duration: TimeDelta) -> Option<Self> {
        let delta = time::Duration::new(duration.0.as_secs(), duration.0.subsec_nanos());
        if !self.leap_second {
            return self.inner.checked_add(delta).and_then(Self::from_inner);
        }
        let fraction = i128::from(self.inner.nanosecond()) + duration.0.as_nanos();
        if (0..1_000_000_000).contains(&fraction) {
            return Some(Self { inner: self.inner.checked_add(delta)?, leap_second: true });
        }
        let adjustment = if fraction < 0 { delta + time::Duration::seconds(1) } else { delta };
        self.inner.checked_add(adjustment).and_then(Self::from_inner)
    }

    pub fn checked_sub_signed(self, duration: TimeDelta) -> Option<Self> {
        self.checked_add_signed(TimeDelta(duration.0.checked_neg()?))
    }

    fn precision(self) -> usize {
        let nanos = self.inner.nanosecond();
        if nanos == 0 {
            0
        } else if nanos.is_multiple_of(1_000_000) {
            3
        } else if nanos.is_multiple_of(1_000) {
            6
        } else {
            9
        }
    }

    pub fn to_rfc3339_opts(self, seconds: SecondsFormat, use_z: bool) -> String {
        let precision = match seconds {
            SecondsFormat::Secs => 0,
            SecondsFormat::Millis => 3,
            SecondsFormat::Micros => 6,
            SecondsFormat::Nanos => 9,
            SecondsFormat::AutoSi => self.precision(),
        };
        let second = if self.leap_second { 60 } else { self.inner.second() };
        let mut text = format!(
            "{}-{:02}-{:02}T{:02}:{:02}:{second:02}",
            year_text(self.inner.year()),
            self.inner.month() as u8,
            self.inner.day(),
            self.inner.hour(),
            self.inner.minute()
        );
        if precision > 0 {
            let fraction = self.inner.nanosecond() / 10u32.pow(9 - precision as u32);
            text.push_str(&format!(".{fraction:0precision$}"));
        }
        text.push_str(if use_z { "Z" } else { "+00:00" });
        text
    }

    pub fn to_rfc3339(self) -> String {
        self.to_rfc3339_opts(SecondsFormat::AutoSi, false)
    }
}

fn year_text(year: i32) -> String {
    if year < 0 {
        format!("-{:04}", year.unsigned_abs())
    } else if year > 9999 {
        format!("+{year}")
    } else {
        format!("{year:04}")
    }
}

impl Default for UtcTimestamp {
    fn default() -> Self {
        Self::from(time::OffsetDateTime::UNIX_EPOCH)
    }
}

impl FromStr for UtcTimestamp {
    type Err = Error;
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let separator = text.find(['T', 't', ' ']);
        let leap_second = separator.is_some_and(|index| text.get(index + 7..index + 9) == Some("60"));
        let mut normalized = text.to_owned();
        if let Some(index) = separator {
            normalized.replace_range(index..index + 1, "T");
            if leap_second {
                normalized.replace_range(index + 7..index + 9, "59");
            }
        }
        let inner = time::OffsetDateTime::parse(&normalized, &time::format_description::well_known::Rfc3339)
            .or_else(|_| {
                let offset_text = normalized.strip_suffix(['Z', 'z']).map_or_else(|| normalized.clone(), |base| format!("{base}+00:00"));
                let pattern = if offset_text.contains('.') {
                    "[year sign:mandatory]-[month]-[day]T[hour]:[minute]:[second].[subsecond][offset_hour sign:mandatory]:[offset_minute]"
                } else {
                    "[year sign:mandatory]-[month]-[day]T[hour]:[minute]:[second][offset_hour sign:mandatory]:[offset_minute]"
                };
                let fields = time::format_description::parse_borrowed::<2>(pattern).expect("valid legacy timestamp format");
                time::OffsetDateTime::parse(&offset_text, &fields)
            })
            .map_err(|error| Error::from_args(format_args!("{error}")))?;
        let mut value = Self::from_inner(inner).ok_or_else(|| Error::from_args(format_args!("timestamp year is out of range")))?;
        value.leap_second = leap_second;
        Ok(value)
    }
}

impl Ord for UtcTimestamp {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.timestamp(), self.timestamp_subsec_nanos()).cmp(&(other.timestamp(), other.timestamp_subsec_nanos()))
    }
}
impl PartialOrd for UtcTimestamp {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl From<time::OffsetDateTime> for UtcTimestamp {
    fn from(value: time::OffsetDateTime) -> Self {
        Self::from_inner(value).expect("timestamp in supported year range")
    }
}
impl From<jiff::Timestamp> for UtcTimestamp {
    fn from(value: jiff::Timestamp) -> Self {
        Self::from(time::OffsetDateTime::from_unix_timestamp_nanos(value.as_nanosecond()).expect("Jiff timestamp in UTC range"))
    }
}
impl From<SystemTime> for UtcTimestamp {
    fn from(value: SystemTime) -> Self {
        Self::from(time::OffsetDateTime::from(value))
    }
}
impl From<UtcTimestamp> for SystemTime {
    fn from(value: UtcTimestamp) -> Self {
        Self::from(value.inner + time::Duration::seconds(i64::from(value.leap_second)))
    }
}
impl fmt::Display for UtcTimestamp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = self.to_rfc3339_opts(SecondsFormat::AutoSi, true);
        write!(formatter, "{} UTC", text.trim_end_matches('Z').replace('T', " "))
    }
}
impl Serialize for UtcTimestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_rfc3339_opts(SecondsFormat::AutoSi, true))
    }
}
impl<'de> Deserialize<'de> for UtcTimestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?.parse().map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct TimeDelta(jiff::SignedDuration);
pub type Duration = TimeDelta;

impl TimeDelta {
    pub const fn zero() -> Self {
        Self(jiff::SignedDuration::ZERO)
    }
    pub const fn seconds(value: i64) -> Self {
        Self(jiff::SignedDuration::from_secs(value))
    }
    pub const fn milliseconds(value: i64) -> Self {
        Self(jiff::SignedDuration::from_millis(value))
    }
    pub const fn microseconds(value: i64) -> Self {
        Self(jiff::SignedDuration::from_micros(value))
    }
    pub const fn nanoseconds(value: i64) -> Self {
        Self(jiff::SignedDuration::from_nanos(value))
    }
    pub const fn minutes(value: i64) -> Self {
        Self(jiff::SignedDuration::from_mins(value))
    }
    pub const fn hours(value: i64) -> Self {
        Self(jiff::SignedDuration::from_hours(value))
    }
    pub const fn days(value: i64) -> Self {
        Self::hours(value.checked_mul(24).expect("duration overflow"))
    }
    pub const fn weeks(value: i64) -> Self {
        Self::days(value.checked_mul(7).expect("duration overflow"))
    }
    pub const fn num_seconds(self) -> i64 {
        self.0.as_secs()
    }
    pub const fn num_minutes(self) -> i64 {
        self.0.as_mins()
    }
    pub const fn num_hours(self) -> i64 {
        self.0.as_hours()
    }
    pub const fn num_days(self) -> i64 {
        self.0.as_hours() / 24
    }
    pub fn num_milliseconds(self) -> i64 {
        self.0.as_millis().try_into().expect("duration milliseconds overflow")
    }
    pub fn num_microseconds(self) -> Option<i64> {
        self.0.as_micros().try_into().ok()
    }
    pub fn to_std(self) -> Result<std::time::Duration, Error> {
        self.0.try_into()
    }
    pub fn from_std(value: std::time::Duration) -> Result<Self, Error> {
        value.try_into().map(Self)
    }
    pub fn abs(self) -> Self {
        Self(self.0.abs())
    }
}

impl Add<TimeDelta> for UtcTimestamp {
    type Output = Self;
    fn add(self, duration: TimeDelta) -> Self {
        self.checked_add_signed(duration).expect("timestamp overflow")
    }
}
impl Sub<TimeDelta> for UtcTimestamp {
    type Output = Self;
    fn sub(self, duration: TimeDelta) -> Self {
        self.checked_sub_signed(duration).expect("timestamp overflow")
    }
}
impl Sub for UtcTimestamp {
    type Output = TimeDelta;
    fn sub(self, other: Self) -> TimeDelta {
        self.signed_duration_since(other)
    }
}
impl AddAssign<TimeDelta> for UtcTimestamp {
    fn add_assign(&mut self, duration: TimeDelta) {
        *self = *self + duration;
    }
}
impl SubAssign<TimeDelta> for UtcTimestamp {
    fn sub_assign(&mut self, duration: TimeDelta) {
        *self = *self - duration;
    }
}
impl Add for TimeDelta {
    type Output = Self;
    fn add(self, other: Self) -> Self {
        Self(self.0 + other.0)
    }
}
impl Sub for TimeDelta {
    type Output = Self;
    fn sub(self, other: Self) -> Self {
        Self(self.0 - other.0)
    }
}
impl std::ops::Mul<i32> for TimeDelta {
    type Output = Self;
    fn mul(self, factor: i32) -> Self {
        Self(self.0 * factor)
    }
}

impl Add<TimeDelta> for Zoned {
    type Output = Self;
    fn add(self, duration: TimeDelta) -> Self {
        self.checked_add(duration.0).expect("zoned timestamp overflow")
    }
}

impl AddAssign<TimeDelta> for Zoned {
    fn add_assign(&mut self, duration: TimeDelta) {
        *self = self.checked_add(duration.0).expect("zoned timestamp overflow");
    }
}

impl Sub<TimeDelta> for Zoned {
    type Output = Self;
    fn sub(self, duration: TimeDelta) -> Self {
        self.checked_sub(duration.0).expect("zoned timestamp overflow")
    }
}

impl Add<TimeDelta> for Date {
    type Output = Self;
    fn add(self, duration: TimeDelta) -> Self {
        self.checked_add(duration.0).expect("date overflow")
    }
}

impl Sub<TimeDelta> for Date {
    type Output = Self;
    fn sub(self, duration: TimeDelta) -> Self {
        self.checked_sub(duration.0).expect("date overflow")
    }
}

impl Add<TimeDelta> for CivilDateTime {
    type Output = Self;
    fn add(self, duration: TimeDelta) -> Self {
        self.checked_add(duration.0).expect("civil timestamp overflow")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persisted_timestamp_precision_and_offsets_are_stable() {
        for text in [
            "2026-11-17T12:00:00Z",
            "2026-11-17T12:00:00.010Z",
            "2026-11-17T12:00:00.000010Z",
            "2026-11-17T12:00:00.000000010Z",
            "1969-12-31T23:59:59.990Z",
        ] {
            let timestamp: UtcTimestamp = serde_json::from_str(&format!("\"{text}\"")).unwrap();
            assert_eq!(serde_json::to_string(&timestamp).unwrap(), format!("\"{text}\""));
        }
        let timestamp: UtcTimestamp = "2026-11-17T13:00:00.010+01:00".parse().unwrap();
        assert_eq!(serde_json::to_string(&timestamp).unwrap(), "\"2026-11-17T12:00:00.010Z\"");
    }

    #[test]
    fn negative_epoch_values_keep_floor_semantics() {
        let timestamp: UtcTimestamp = "1969-12-31T23:59:59.999999999Z".parse().unwrap();
        assert_eq!(timestamp.timestamp(), -1);
        assert_eq!(timestamp.timestamp_millis(), -1);
        assert_eq!(timestamp.timestamp_micros(), -1);
        assert_eq!(timestamp.timestamp_subsec_nanos(), 999_999_999);
    }
}
