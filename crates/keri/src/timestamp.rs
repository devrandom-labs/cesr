//! UTC instants parsed from the RFC-3339 date-times KERI messages carry.
//!
//! KERI bodies stamp `dt` with an RFC 3339 §5.6 `date-time` that always
//! names its offset (keripy `helping.nowIso8601`:
//! `2026-10-01T00:00:00.000000+00:00`). Comparisons across offsets must be
//! made on the UTC instant, never on the text, so every judgment that orders
//! date-times parses them here first.

use core::fmt;

/// A strict RFC-3339 `date-time` failed to parse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TimestampError {
    /// The field or separator starting at byte `at` is not what the
    /// `date-time` grammar requires there (or the text ends before it).
    #[error("RFC-3339 date-time grammar violated at byte {at}")]
    Grammar {
        /// Byte offset of the violation.
        at: usize,
    },
    /// A field parsed but is out of range: month, day of month, hour,
    /// minute, second or offset.
    #[error("RFC-3339 date-time field out of range")]
    FieldRange,
}

/// One instant in UTC, at nanosecond resolution, ordered by time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcTimestamp {
    unix_nanos: i128,
}

impl UtcTimestamp {
    /// The instant `unix_nanos` nanoseconds after the Unix epoch (negative
    /// before it): how a host hands its clock's `now` to a judgment.
    #[must_use]
    pub const fn from_unix_nanos(unix_nanos: i128) -> Self {
        Self { unix_nanos }
    }

    /// Nanoseconds since the Unix epoch.
    #[must_use]
    pub const fn unix_nanos(self) -> i128 {
        self.unix_nanos
    }

    /// Parse an RFC 3339 `date-time`: `YYYY-MM-DDTHH:MM:SS`, an optional
    /// fraction of 1 to 9 digits, then `Z` or `±HH:MM`. Separators are the
    /// upper-case forms KERI emits; leap seconds (`:60`) are rejected.
    ///
    /// # Errors
    ///
    /// [`TimestampError::Grammar`] at the first byte the grammar rejects,
    /// [`TimestampError::FieldRange`] for an impossible field.
    pub fn parse(text: &str) -> Result<Self, TimestampError> {
        let mut cursor = Cursor {
            bytes: text.as_bytes(),
            at: 0,
        };
        let date = cursor.date()?;
        cursor.literal(b'T')?;
        let seconds_of_day = cursor.time_of_day()?;
        let nanos = cursor.fraction()?;
        let offset_seconds = cursor.offset()?;
        if cursor.at != cursor.bytes.len() {
            return Err(TimestampError::Grammar { at: cursor.at });
        }
        let local_seconds = date.days_since_epoch() * 86_400 + seconds_of_day;
        Ok(Self {
            unix_nanos: (local_seconds - offset_seconds) * 1_000_000_000 + nanos,
        })
    }
}

impl fmt::Display for UtcTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}ns UTC", self.unix_nanos)
    }
}

/// A validated calendar date.
#[derive(Debug, Clone, Copy)]
struct CivilDate {
    year: i128,
    month: i128,
    day: i128,
}

impl CivilDate {
    /// Days from 1970-01-01 to this date (Howard Hinnant's
    /// `days_from_civil`, <https://howardhinnant.github.io/date_algorithms.html>).
    /// Every field is bounded by the four-digit grammar, so no step
    /// overflows `i128`.
    const fn days_since_epoch(self) -> i128 {
        let year = if self.month <= 2 {
            self.year - 1
        } else {
            self.year
        };
        let era = year.div_euclid(400);
        let year_of_era = year - era * 400;
        let shifted_month = if self.month > 2 {
            self.month - 3
        } else {
            self.month + 9
        };
        let day_of_year = (153 * shifted_month + 2) / 5 + self.day - 1;
        let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
        era * 146_097 + day_of_era - 719_468
    }
}

/// A forward-only reader over the `date-time` bytes.
struct Cursor<'t> {
    bytes: &'t [u8],
    at: usize,
}

impl Cursor<'_> {
    /// `count` ASCII digits as a number.
    fn digits(&mut self, count: usize) -> Result<i128, TimestampError> {
        let end = self
            .at
            .checked_add(count)
            .ok_or(TimestampError::Grammar { at: self.at })?;
        let field = self
            .bytes
            .get(self.at..end)
            .ok_or(TimestampError::Grammar { at: self.at })?;
        let start = self.at;
        let value = field.iter().try_fold(0i128, |value, byte| {
            if byte.is_ascii_digit() {
                Ok(value * 10 + i128::from(byte - b'0'))
            } else {
                Err(TimestampError::Grammar { at: start })
            }
        })?;
        self.at = end;
        Ok(value)
    }

    fn literal(&mut self, expected: u8) -> Result<(), TimestampError> {
        if self.bytes.get(self.at) != Some(&expected) {
            return Err(TimestampError::Grammar { at: self.at });
        }
        self.step()
    }

    /// Move past one byte already matched.
    fn step(&mut self) -> Result<(), TimestampError> {
        self.at = self
            .at
            .checked_add(1)
            .ok_or(TimestampError::Grammar { at: self.at })?;
        Ok(())
    }

    /// `full-date`: `YYYY-MM-DD`, day checked against the month.
    fn date(&mut self) -> Result<CivilDate, TimestampError> {
        let year = self.digits(4)?;
        self.literal(b'-')?;
        let month = self.digits(2)?;
        self.literal(b'-')?;
        let day = self.digits(2)?;
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let days_in_month = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return Err(TimestampError::FieldRange),
        };
        if !(1..=days_in_month).contains(&day) {
            return Err(TimestampError::FieldRange);
        }
        Ok(CivilDate { year, month, day })
    }

    /// `partial-time` without its fraction, as seconds into the day.
    fn time_of_day(&mut self) -> Result<i128, TimestampError> {
        let hour = self.digits(2)?;
        self.literal(b':')?;
        let minute = self.digits(2)?;
        self.literal(b':')?;
        let second = self.digits(2)?;
        if hour > 23 || minute > 59 || second > 59 {
            return Err(TimestampError::FieldRange);
        }
        Ok(hour * 3_600 + minute * 60 + second)
    }

    /// `time-secfrac`, scaled to nanoseconds; absent is zero.
    fn fraction(&mut self) -> Result<i128, TimestampError> {
        if self.bytes.get(self.at) != Some(&b'.') {
            return Ok(0);
        }
        self.step()?;
        let precision = self
            .bytes
            .get(self.at..)
            .unwrap_or_default()
            .iter()
            .take_while(|byte| byte.is_ascii_digit())
            .count();
        if !(1..=9).contains(&precision) {
            return Err(TimestampError::Grammar { at: self.at });
        }
        let value = self.digits(precision)?;
        let scale = (precision..9).fold(1i128, |scale, _| scale * 10);
        Ok(value * scale)
    }

    /// `time-offset`: `Z` or `±HH:MM`, as seconds east of UTC.
    fn offset(&mut self) -> Result<i128, TimestampError> {
        let sign = match self.bytes.get(self.at) {
            Some(b'Z') => {
                self.step()?;
                return Ok(0);
            }
            Some(b'+') => 1,
            Some(b'-') => -1,
            _ => return Err(TimestampError::Grammar { at: self.at }),
        };
        self.step()?;
        let hours = self.digits(2)?;
        self.literal(b':')?;
        let minutes = self.digits(2)?;
        if hours > 23 || minutes > 59 {
            return Err(TimestampError::FieldRange);
        }
        Ok(sign * (hours * 3_600 + minutes * 60))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offsets_order_as_utc_instants() {
        assert_eq!(
            UtcTimestamp::parse("2026-10-01T00:00:00.000000+00:00"),
            UtcTimestamp::parse("2026-09-30T20:00:00-04:00")
        );
    }

    #[test]
    fn the_epoch_and_a_keripy_stamp_are_exact() {
        assert_eq!(
            UtcTimestamp::parse("1970-01-01T00:00:00Z").map(UtcTimestamp::unix_nanos),
            Ok(0)
        );
        // `date -u -d 2026-10-01T00:00:00Z +%s` = 1790812800.
        assert_eq!(
            UtcTimestamp::parse("2026-10-01T00:00:00.000001+00:00").map(UtcTimestamp::unix_nanos),
            Ok(1_790_812_800_000_001_000)
        );
        assert_eq!(
            UtcTimestamp::parse("1969-12-31T23:59:59.999999999Z").map(UtcTimestamp::unix_nanos),
            Ok(-1)
        );
    }

    #[test]
    fn leap_days_follow_the_gregorian_rule() {
        assert_eq!(
            UtcTimestamp::parse("2026-02-29T00:00:00Z"),
            Err(TimestampError::FieldRange)
        );
        assert_eq!(
            UtcTimestamp::parse("1900-02-29T00:00:00Z"),
            Err(TimestampError::FieldRange)
        );
        assert!(UtcTimestamp::parse("2000-02-29T00:00:00Z").is_ok());
        assert!(UtcTimestamp::parse("2024-02-29T00:00:00Z").is_ok());
    }

    #[test]
    fn grammar_violations_name_their_byte() {
        for (text, at) in [
            ("", 0),
            ("2026-10-01 00:00:00Z", 10),
            ("2026-10-01t00:00:00Z", 10),
            ("2026-10-01T00:00:00z", 19),
            ("2026-10-01T00:00:00", 19),
            ("2026-10-01T00:00:00.Z", 20),
            ("2026-10-01T00:00:00.0000000000Z", 20),
            ("2026-10-01T00:00:00+0000", 22),
            ("2026-10-01T00:00:00Z ", 20),
            ("2026-1x-01T00:00:00Z", 5),
        ] {
            assert_eq!(
                UtcTimestamp::parse(text),
                Err(TimestampError::Grammar { at }),
                "{text:?}"
            );
        }
    }

    #[test]
    fn out_of_range_fields_are_rejected() {
        for text in [
            "2026-13-01T00:00:00Z",
            "2026-00-01T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-10-00T00:00:00Z",
            "2026-10-01T24:00:00Z",
            "2026-10-01T00:60:00Z",
            "2026-10-01T00:00:60Z",
            "2026-10-01T00:00:00+24:00",
            "2026-10-01T00:00:00-00:60",
        ] {
            assert_eq!(
                UtcTimestamp::parse(text),
                Err(TimestampError::FieldRange),
                "{text:?}"
            );
        }
    }
}
