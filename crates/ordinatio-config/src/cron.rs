//! Schedules in the usual five fields: minute, hour, day of month, month, day of week.
//! Times are UTC, so that a schedule means the same on every computer.

use ordinatio_core::Timestamp;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cron {
    minutes: u64,
    hours: u64,
    days: u64,
    months: u64,
    weekdays: u64,
    /// Whether both day fields are limited. Then one match is enough, as in cron.
    either_day: bool,
}

const DAY: i64 = 86_400_000;

fn field(s: &str, min: u32, max: u32) -> Option<u64> {
    let num = |x: &str| x.parse::<u32>().ok().filter(|n| (min..=max).contains(n));
    let mut bits = 0;
    for part in s.split(',') {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => (r, s.parse().ok().filter(|n| *n > 0)?),
            None => (part, 1),
        };
        let (a, b) = match range.split_once('-') {
            _ if range == "*" => (min, max),
            Some((a, b)) => (num(a)?, num(b)?),
            // `5/10` means from 5 to the end
            None if part.contains('/') => (num(range)?, max),
            None => (num(range)?, num(range)?),
        };
        if a > b {
            return None;
        }
        (a..=b).step_by(step).for_each(|n| bits |= 1 << n);
    }
    Some(bits)
}

/// Year, month and day of a number of days since 1970.
fn date(days: i64) -> (u32, u32) {
    let t = Timestamp(days * DAY).to_string();
    (t[5..7].parse().unwrap_or(1), t[8..10].parse().unwrap_or(1))
}

impl Cron {
    pub fn parse(s: &str) -> Option<Self> {
        let f: Vec<&str> = s.split_whitespace().collect();
        let [mi, h, d, mo, w] = f[..] else { return None };
        let mut weekdays = field(w, 0, 7)?;
        if weekdays & 1 << 7 != 0 {
            weekdays |= 1; // both 0 and 7 are Sunday
        }
        Some(Cron {
            minutes: field(mi, 0, 59)?,
            hours: field(h, 0, 23)?,
            days: field(d, 1, 31)?,
            months: field(mo, 1, 12)?,
            weekdays,
            either_day: d != "*" && w != "*",
        })
    }

    fn on(&self, days: i64) -> bool {
        let (month, day) = date(days);
        // 1970 began on a Thursday
        let weekday = (days + 4).rem_euclid(7);
        let (d, w) = (self.days >> day & 1 == 1, self.weekdays >> weekday & 1 == 1);
        self.months >> month & 1 == 1 && if self.either_day { d || w } else { d && w }
    }

    /// The last scheduled minute up to `now`, looking back at most four years.
    pub fn latest(&self, now: Timestamp) -> Option<Timestamp> {
        let today = now.0.div_euclid(DAY);
        let minute = now.0.rem_euclid(DAY) / 60_000;
        for back in 0..=1_462 {
            let day = today - back;
            if !self.on(day) {
                continue;
            }
            let last = if back == 0 { minute } else { 24 * 60 - 1 };
            let hit = (0..=last).rev().find(|m| self.hours >> (m / 60) & 1 == 1 && self.minutes >> (m % 60) & 1 == 1);
            if let Some(m) = hit {
                return Some(Timestamp(day * DAY + m * 60_000));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedules() {
        let at = |c: &str, t: &str| Cron::parse(c).unwrap().latest(Timestamp::parse(t).unwrap()).map(|x| x.to_string()[..16].to_owned());
        let is = |c, t, want: &str| assert_eq!(at(c, t).as_deref(), Some(want), "{c}");
        is("0 3 * * *", "2026-12-25T04:00:00.000Z", "2026-12-25T03:00");
        is("0 3 * * *", "2026-12-25T02:59:59.999Z", "2026-12-24T03:00");
        is("0 3 * * *", "2026-12-25T03:00:00.000Z", "2026-12-25T03:00");
        is("*/15 * * * *", "2026-12-25T10:44:00.000Z", "2026-12-25T10:30");
        is("30 6 * * 1", "2026-12-25T10:00:00.000Z", "2026-12-21T06:30"); // a Monday
        is("30 6 * * 1-5", "2026-12-27T10:00:00.000Z", "2026-12-25T06:30");
        is("0 0 * * 7", "2026-12-25T00:00:00.000Z", "2026-12-20T00:00");
        is("0 0 1 1 *", "2026-12-25T00:00:00.000Z", "2026-01-01T00:00");
        is("0 0 29 2 *", "2026-12-25T00:00:00.000Z", "2024-02-29T00:00");
        is("0 0 1 * 1", "2026-12-25T00:00:00.000Z", "2026-12-21T00:00"); // the 1st, or a Monday
        is("5/20 1,2 * * *", "2026-12-25T02:30:00.000Z", "2026-12-25T02:25");
        assert_eq!(at("0 0 31 2 *", "2026-12-25T00:00:00.000Z"), None);
        for bad in ["", "* * * *", "60 * * * *", "* * 0 * *", "a * * * *", "*/0 * * * *", "5-1 * * * *", "* * * * * *"] {
            assert!(Cron::parse(bad).is_none(), "{bad}");
        }
    }
}
