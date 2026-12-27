//! UTC RFC 3339 timestamps and the `30d` duration format, without reading a clock.

use crate::json::{Json, JsonCodec, JsonError};
use std::fmt;

/// Milliseconds since the Unix epoch, printed as `YYYY-MM-DDTHH:MM:SS[.mmm]Z`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Timestamp(pub i64);

const DAY_MS: i64 = 86_400_000;

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + (m <= 2) as i64, m, doy - (153 * mp + 2) / 5 + 1)
}

fn num(s: &str, n: usize) -> Option<i64> {
    (s.len() == n && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse().ok())?
}

fn parse_date(s: &str) -> Option<i64> {
    let mut it = s.split('-');
    let (y, m, d) = (num(it.next()?, 4)?, num(it.next()?, 2)?, num(it.next()?, 2)?);
    let days = days_from_civil(y, m, d);
    (it.next().is_none() && civil_from_days(days) == (y, m, d)).then_some(days)
}

/// True for a real calendar date written `YYYY-MM-DD`.
pub fn is_date(s: &str) -> bool {
    parse_date(s).is_some()
}

impl Timestamp {
    /// Accepts UTC (`Z`) only, so SQLite and Postgres order values the same way (NFR-07).
    pub fn parse(s: &str) -> Option<Self> {
        let (date, time) = s.strip_suffix('Z')?.split_once('T')?;
        let days = parse_date(date)?;
        let (hms, frac) = time.split_once('.').map_or((time, None), |(a, b)| (a, Some(b)));
        let mut it = hms.split(':');
        let (h, m, sec) = (num(it.next()?, 2)?, num(it.next()?, 2)?, num(it.next()?, 2)?);
        if it.next().is_some() || h > 23 || m > 59 || sec > 59 {
            return None;
        }
        let ms = match frac {
            None => 0,
            Some(f) if (1..=9).contains(&f.len()) && f.bytes().all(|b| b.is_ascii_digit()) => format!("{f:0<3}")[..3].parse().ok()?,
            Some(_) => return None,
        };
        Some(Self(days * DAY_MS + ((h * 60 + m) * 60 + sec) * 1000 + ms))
    }

    pub fn plus_days(self, days: u32) -> Self {
        Self(self.0.saturating_add(i64::from(days) * DAY_MS))
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (y, m, d) = civil_from_days(self.0.div_euclid(DAY_MS));
        let ms = self.0.rem_euclid(DAY_MS);
        let s = ms / 1000;
        write!(f, "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)?;
        if ms % 1000 != 0 {
            write!(f, ".{:03}", ms % 1000)?;
        }
        f.write_str("Z")
    }
}

impl JsonCodec for Timestamp {
    fn to_json(&self) -> Json {
        Json::Str(self.to_string())
    }
    fn from_json(j: &Json) -> Result<Self, JsonError> {
        j.as_str().and_then(Self::parse).ok_or_else(|| JsonError("expected a UTC RFC 3339 timestamp".into()))
    }
}

/// Parses a day count such as `30d`.
pub fn parse_days(s: &str) -> Option<u32> {
    let n = s.strip_suffix('d')?;
    let ok = !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit());
    n.parse().ok().filter(|&d| ok && (1..=36_500).contains(&d))
}
