//! Recurring meetings: the repeat rule and the dates it produces.
//!
//! A series repeats daily, weekly (on chosen weekdays) or monthly (on the
//! first meeting's day of the month), every `interval` periods, until a date
//! or for a number of occurrences. The first meeting's date is always the
//! first occurrence. Occurrences are ordinary meetings, created ahead over a
//! rolling horizon; this module only computes dates.

use serde::{Deserialize, Serialize};
use time::{Date, Duration, Month, Weekday};
use utoipa::ToSchema;

/// Most occurrences one series may have.
pub const MAX_COUNT: u16 = 500;
/// Largest repeat interval.
pub const MAX_INTERVAL: u16 = 52;

/// How often a series repeats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Freq {
    Daily,
    Weekly,
    Monthly,
}

impl Freq {
    /// The stored form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Daily => "daily",
            Self::Weekly => "weekly",
            Self::Monthly => "monthly",
        }
    }

    /// Parse the stored form.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "daily" => Self::Daily,
            "weekly" => Self::Weekly,
            "monthly" => Self::Monthly,
            _ => return None,
        })
    }
}

/// A series' repeat rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Recurrence {
    pub freq: Freq,
    /// Every `interval` days / weeks / months (1–52).
    #[serde(default = "one")]
    pub interval: u16,
    /// Weekly only: ISO weekdays, 1 = Monday … 7 = Sunday. Empty = the first
    /// meeting's weekday.
    #[serde(default)]
    pub weekdays: Vec<u8>,
    /// Last possible date (inclusive), `YYYY-MM-DD`.
    #[schema(value_type = Option<String>)]
    #[serde(default, with = "crate::serde_date::option")]
    pub until: Option<Date>,
    /// Number of occurrences, the first meeting included (1–500).
    #[serde(default)]
    pub count: Option<u16>,
}

const fn one() -> u16 {
    1
}

impl Recurrence {
    /// Check the rule; `Err` says what is wrong.
    ///
    /// # Errors
    /// A human-readable reason when a field is out of range.
    pub fn validate(&self, start: Date) -> Result<(), &'static str> {
        if !(1..=MAX_INTERVAL).contains(&self.interval) {
            return Err("interval must be 1-52");
        }
        if self.weekdays.iter().any(|d| !(1..=7).contains(d)) {
            return Err("weekdays must be 1 (Monday) to 7 (Sunday)");
        }
        if self.freq != Freq::Weekly && !self.weekdays.is_empty() {
            return Err("weekdays only apply to weekly repeats");
        }
        if self.count.is_some_and(|c| !(1..=MAX_COUNT).contains(&c)) {
            return Err("count must be 1-500");
        }
        if self.until.is_some_and(|u| u < start) {
            return Err("until must not be before the first meeting");
        }
        Ok(())
    }

    /// Weekdays the series meets on (weekly), sorted, defaulting to the
    /// start's weekday.
    fn days(&self, start: Date) -> Vec<u8> {
        let mut d: Vec<u8> = if self.weekdays.is_empty() {
            vec![start.weekday().number_from_monday()]
        } else {
            self.weekdays.clone()
        };
        d.sort_unstable();
        d.dedup();
        d
    }

    /// The series' dates from `start` (always the first) through `through`
    /// (inclusive), capped by `until` and `count`. Index `n` of the result is
    /// occurrence `n` (0 = `start`).
    #[must_use]
    pub fn dates(&self, start: Date, through: Date) -> Vec<Date> {
        let last = self.until.map_or(through, |u| u.min(through));
        let max = usize::from(self.count.unwrap_or(MAX_COUNT).min(MAX_COUNT));
        let mut out = Vec::new();
        if start > last || max == 0 {
            return out;
        }
        out.push(start);
        let step = i64::from(self.interval.max(1));
        match self.freq {
            Freq::Daily => {
                let mut d = start;
                while out.len() < max {
                    match d.checked_add(Duration::days(step)) {
                        Some(n) if n <= last => {
                            out.push(n);
                            d = n;
                        }
                        _ => break,
                    }
                }
            }
            Freq::Weekly => {
                let days = self.days(start);
                let monday = start
                    .checked_sub(Duration::days(i64::from(
                        start.weekday().number_days_from_monday(),
                    )))
                    .unwrap_or(start);
                let mut week: i64 = 0;
                'weeks: loop {
                    let Some(week_start) = monday.checked_add(Duration::weeks(week)) else {
                        break;
                    };
                    if week_start > last {
                        break;
                    }
                    for wd in &days {
                        let Some(d) =
                            week_start.checked_add(Duration::days(i64::from(wd.saturating_sub(1))))
                        else {
                            break 'weeks;
                        };
                        if d <= start {
                            continue;
                        }
                        if d > last || out.len() >= max {
                            break 'weeks;
                        }
                        out.push(d);
                    }
                    week = week.saturating_add(step);
                }
            }
            Freq::Monthly => {
                let day = start.day();
                let mut k: i64 = 1;
                while out.len() < max {
                    let Some((y, m)) =
                        add_months(start.year(), start.month(), k.saturating_mul(step))
                    else {
                        break;
                    };
                    // Months without that day (the 31st, Feb 30th) are skipped.
                    if let Ok(d) = Date::from_calendar_date(y, m, day) {
                        if d > last {
                            break;
                        }
                        out.push(d);
                    } else if Date::from_calendar_date(y, m, 1).is_ok_and(|first| first > last) {
                        break;
                    }
                    k = k.saturating_add(1);
                    if k > i64::from(MAX_COUNT).saturating_mul(2) {
                        break;
                    }
                }
            }
        }
        out
    }
}

fn add_months(year: i32, month: Month, add: i64) -> Option<(i32, Month)> {
    let m0 = i64::from(u8::from(month).saturating_sub(1)).checked_add(add)?;
    let y = i64::from(year).checked_add(m0.div_euclid(12))?;
    let m = u8::try_from(m0.rem_euclid(12)).ok()?.checked_add(1)?;
    Some((i32::try_from(y).ok()?, Month::try_from(m).ok()?))
}

/// The ISO weekday number (1 = Monday).
#[must_use]
pub const fn iso_weekday(d: Weekday) -> u8 {
    d.number_from_monday()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use time::macros::date;

    use super::*;

    fn rule(freq: Freq) -> Recurrence {
        Recurrence {
            freq,
            interval: 1,
            weekdays: Vec::new(),
            until: None,
            count: None,
        }
    }

    #[test]
    fn daily_every_other_day_with_count() {
        let r = Recurrence {
            interval: 2,
            count: Some(3),
            ..rule(Freq::Daily)
        };
        assert_eq!(
            r.dates(date!(2026 - 12 - 30), date!(2027 - 12 - 31)),
            [
                date!(2026 - 12 - 30),
                date!(2027 - 01 - 01),
                date!(2027 - 01 - 03)
            ]
        );
    }

    #[test]
    fn weekly_on_chosen_days_until_a_date() {
        // Starts on a Wednesday; Mondays and Wednesdays.
        let r = Recurrence {
            weekdays: vec![3, 1],
            until: Some(date!(2026 - 12 - 14)),
            ..rule(Freq::Weekly)
        };
        assert_eq!(
            r.dates(date!(2026 - 12 - 02), date!(2027 - 06 - 01)),
            [
                date!(2026 - 12 - 02),
                date!(2026 - 12 - 07),
                date!(2026 - 12 - 09),
                date!(2026 - 12 - 14)
            ]
        );
    }

    #[test]
    fn weekly_defaults_to_the_start_weekday_and_respects_interval() {
        let r = Recurrence {
            interval: 2,
            ..rule(Freq::Weekly)
        };
        assert_eq!(
            r.dates(date!(2026 - 12 - 03), date!(2027 - 01 - 01)),
            [
                date!(2026 - 12 - 03),
                date!(2026 - 12 - 17),
                date!(2026 - 12 - 31)
            ]
        );
    }

    #[test]
    fn monthly_skips_months_without_the_day() {
        let r = rule(Freq::Monthly);
        assert_eq!(
            r.dates(date!(2027 - 01 - 31), date!(2027 - 05 - 31)),
            [
                date!(2027 - 01 - 31),
                date!(2027 - 03 - 31),
                date!(2027 - 05 - 31)
            ]
        );
    }

    #[test]
    fn the_horizon_caps_an_open_series() {
        let r = rule(Freq::Daily);
        assert_eq!(
            r.dates(date!(2026 - 12 - 01), date!(2026 - 12 - 05)).len(),
            5
        );
        assert!(
            r.dates(date!(2026 - 12 - 06), date!(2026 - 12 - 05))
                .is_empty()
        );
    }

    #[test]
    fn validation() {
        let start = date!(2026 - 12 - 01);
        assert!(rule(Freq::Weekly).validate(start).is_ok());
        let bad = Recurrence {
            weekdays: vec![8],
            ..rule(Freq::Weekly)
        };
        assert!(bad.validate(start).is_err());
        let bad = Recurrence {
            weekdays: vec![1],
            ..rule(Freq::Daily)
        };
        assert!(bad.validate(start).is_err());
        let bad = Recurrence {
            interval: 0,
            ..rule(Freq::Daily)
        };
        assert!(bad.validate(start).is_err());
        let bad = Recurrence {
            until: Some(date!(2026 - 11 - 30)),
            ..rule(Freq::Daily)
        };
        assert!(bad.validate(start).is_err());
        let r: Recurrence = serde_json::from_str(r#"{"freq":"weekly","weekdays":[1,5]}"#).unwrap();
        assert_eq!(r.interval, 1);
    }
}
