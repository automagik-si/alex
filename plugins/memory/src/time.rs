//! Zero-dependency civil-date arithmetic, ISO-8601 & LongMemEval date parsing,
//! half-open temporal intervals, Allen interval algebra subset, and relative
//! temporal expression resolution.

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fmt;

pub const SECONDS_PER_DAY: i64 = 86_400;

/// UTC timestamp stored as seconds since 1970-01-01T00:00:00Z.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Instant(pub i64);

/// Day of week (ISO order: Monday = 0 .. Sunday = 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Weekday {
    Mon = 0,
    Tue = 1,
    Wed = 2,
    Thu = 3,
    Fri = 4,
    Sat = 5,
    Sun = 6,
}

impl Weekday {
    pub fn from_num_from_monday(n: i64) -> Self {
        match n.rem_euclid(7) {
            0 => Self::Mon,
            1 => Self::Tue,
            2 => Self::Wed,
            3 => Self::Thu,
            4 => Self::Fri,
            5 => Self::Sat,
            _ => Self::Sun,
        }
    }

    pub fn num_from_monday(self) -> i64 {
        self as i64
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "mon" | "monday" => Some(Self::Mon),
            "tue" | "tues" | "tuesday" => Some(Self::Tue),
            "wed" | "weds" | "wednesday" => Some(Self::Wed),
            "thu" | "thur" | "thurs" | "thursday" => Some(Self::Thu),
            "fri" | "friday" => Some(Self::Fri),
            "sat" | "saturday" => Some(Self::Sat),
            "sun" | "sunday" => Some(Self::Sun),
            _ => None,
        }
    }
}

/// Proleptic Gregorian leap-year test.
pub fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

/// Number of calendar days in `(year, month)` where `month` is `1..=12`.
pub fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm: days since 1970-01-01.
pub fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400; // [0, 399]
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// Inverse civil-from-days algorithm: converts days since 1970-01-01 to `(year, month, day)`.
pub fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);
    (year as i32, m as u32, d as u32)
}

impl Instant {
    pub fn from_unix_secs(secs: i64) -> Self {
        Self(secs)
    }

    pub fn unix_secs(self) -> i64 {
        self.0
    }

    pub fn from_ymd(year: i32, month: u32, day: u32) -> Result<Self> {
        Self::from_ymd_hms(year, month, day, 0, 0, 0)
    }

    pub fn from_ymd_hms(
        year: i32,
        month: u32,
        day: u32,
        hour: u32,
        min: u32,
        sec: u32,
    ) -> Result<Self> {
        if !(1..=12).contains(&month) {
            bail!("invalid month {month}");
        }
        let max_day = days_in_month(year, month);
        if day == 0 || day > max_day {
            bail!("invalid day {day} for {year:04}-{month:02}");
        }
        if hour > 23 || min > 59 || sec > 59 {
            bail!("invalid time {hour:02}:{min:02}:{sec:02}");
        }
        let days = days_from_civil(year, month, day);
        let secs = days
            .checked_mul(SECONDS_PER_DAY)
            .and_then(|s| {
                s.checked_add(i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec))
            })
            .context("timestamp overflow")?;
        Ok(Self(secs))
    }

    pub fn days_since_epoch(self) -> i64 {
        self.0.div_euclid(SECONDS_PER_DAY)
    }

    pub fn seconds_of_day(self) -> u32 {
        self.0.rem_euclid(SECONDS_PER_DAY) as u32
    }

    pub fn start_of_day(self) -> Self {
        Self(self.days_since_epoch() * SECONDS_PER_DAY)
    }

    pub fn to_ymd(self) -> (i32, u32, u32) {
        civil_from_days(self.days_since_epoch())
    }

    pub fn to_ymd_hms(self) -> (i32, u32, u32, u32, u32, u32) {
        let (y, m, d) = self.to_ymd();
        let sod = self.seconds_of_day();
        let hour = sod / 3600;
        let min = (sod % 3600) / 60;
        let sec = sod % 60;
        (y, m, d, hour, min, sec)
    }

    /// Weekday for this UTC instant (1970-01-01 was Thursday = 3).
    pub fn weekday(self) -> Weekday {
        Weekday::from_num_from_monday(self.days_since_epoch() + 3)
    }

    pub fn add_seconds(self, secs: i64) -> Self {
        Self(self.0.saturating_add(secs))
    }

    pub fn add_days(self, days: i64) -> Self {
        Self(self.0.saturating_add(days.saturating_mul(SECONDS_PER_DAY)))
    }

    /// Shift by calendar months, clamping the day to the target month's length.
    pub fn add_months(self, delta_months: i32) -> Self {
        let (y, m, d, hh, mm, ss) = self.to_ymd_hms();
        let total_months = i64::from(y) * 12 + i64::from(m as i32 - 1) + i64::from(delta_months);
        let new_y = total_months.div_euclid(12) as i32;
        let new_m = (total_months.rem_euclid(12) + 1) as u32;
        let new_d = d.min(days_in_month(new_y, new_m));
        Self::from_ymd_hms(new_y, new_m, new_d, hh, mm, ss)
            .expect("clamped civil date is always valid")
    }

    pub fn format_iso_date(self) -> String {
        let (y, m, d) = self.to_ymd();
        format!("{y:04}-{m:02}-{d:02}")
    }

    pub fn format_iso_utc(self) -> String {
        let (y, m, d, hh, mm, ss) = self.to_ymd_hms();
        format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
    }

    /// Compact ISO formatting: date-only at exact UTC midnight, full RFC 3339 otherwise.
    pub fn format_iso_compact(self) -> String {
        if self.seconds_of_day() == 0 {
            self.format_iso_date()
        } else {
            self.format_iso_utc()
        }
    }
}

impl fmt::Display for Instant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.format_iso_utc())
    }
}

/// Signed calendar-day delta from `a` to `b` (`b_day - a_day`; positive when `b` is later).
pub fn delta_days(a: Instant, b: Instant) -> i64 {
    b.days_since_epoch() - a.days_since_epoch()
}

/// Parse ISO-8601 (`YYYY-MM-DD`, `YYYY-MM-DDTHH:MM:SSZ`, optional offset/fractions)
/// or LongMemEval haystack/question date (`YYYY/MM/DD (Day) HH:MM`, `YYYY/MM/DD`).
pub fn parse_timestamp(raw: &str) -> Result<Instant> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("empty timestamp");
    }

    // LongMemEval format: "2023/05/20 (Sat) 02:21" or "2023/05/20"
    if s.len() >= 10
        && s.as_bytes()[..10].is_ascii()
        && s.as_bytes()[4] == b'/'
        && s.as_bytes()[7] == b'/'
    {
        return parse_slash_timestamp(s);
    }

    // ISO-8601 format: "YYYY-MM-DD..."
    if s.len() >= 10
        && s.as_bytes()[..10].is_ascii()
        && s.as_bytes()[4] == b'-'
        && s.as_bytes()[7] == b'-'
    {
        return parse_iso_timestamp(s);
    }

    bail!("unrecognized timestamp format `{raw}`")
}

fn parse_u32_exact(s: &str, expected_len: usize, label: &str) -> Result<u32> {
    if s.len() != expected_len || !s.bytes().all(|b| b.is_ascii_digit()) {
        bail!("invalid {label} `{s}`");
    }
    s.parse::<u32>()
        .with_context(|| format!("invalid {label} `{s}`"))
}

fn parse_slash_timestamp(s: &str) -> Result<Instant> {
    let year = parse_u32_exact(&s[0..4], 4, "year")? as i32;
    let month = parse_u32_exact(&s[5..7], 2, "month")?;
    let day = parse_u32_exact(&s[8..10], 2, "day")?;
    let rest = s[10..].trim();
    if rest.is_empty() {
        return Instant::from_ymd(year, month, day);
    }

    let time_part = if let Some(after_open) = rest.strip_prefix('(') {
        let Some((day_tok, after_close)) = after_open.split_once(')') else {
            bail!("unclosed weekday parenthesis in `{s}`");
        };
        if Weekday::parse(day_tok).is_none() {
            bail!("invalid weekday `{day_tok}` in `{s}`");
        }
        after_close.trim()
    } else {
        rest
    };

    if time_part.is_empty() {
        return Instant::from_ymd(year, month, day);
    }
    let (hh, mm, ss) = parse_hms(time_part)?;
    Instant::from_ymd_hms(year, month, day, hh, mm, ss)
}

fn parse_iso_timestamp(s: &str) -> Result<Instant> {
    let year = parse_u32_exact(&s[0..4], 4, "year")? as i32;
    let month = parse_u32_exact(&s[5..7], 2, "month")?;
    let day = parse_u32_exact(&s[8..10], 2, "day")?;
    let rest = &s[10..];
    if rest.is_empty() {
        return Instant::from_ymd(year, month, day);
    }
    let sep = rest.as_bytes()[0];
    if sep != b'T' && sep != b't' && sep != b' ' {
        bail!("expected `T` or space after ISO date in `{s}`");
    }
    let time_and_tz = &rest[1..];
    let (time_raw, tz_offset_secs) = split_tz_offset(time_and_tz)?;
    // Strip optional fractional seconds (e.g. ".123").
    let time_no_frac = match time_raw.split_once('.') {
        Some((main, frac)) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                bail!("invalid fractional seconds in `{s}`");
            }
            main
        }
        None => time_raw,
    };
    let (hh, mm, ss) = parse_hms(time_no_frac)?;
    let local = Instant::from_ymd_hms(year, month, day, hh, mm, ss)?;
    let utc = Instant(local.0 - tz_offset_secs);
    let (utc_y, _, _, _, _, _) = utc.to_ymd_hms();
    if !(1..=9999).contains(&utc_y) {
        bail!("UTC-adjusted year {utc_y} out of supported 4-digit range (0001..=9999) in `{s}`");
    }
    Ok(utc)
}

fn split_tz_offset(s: &str) -> Result<(&str, i64)> {
    if let Some(stripped) = s.strip_suffix('Z').or_else(|| s.strip_suffix('z')) {
        return Ok((stripped, 0));
    }
    // Check for trailing +HH:MM or -HH:MM (len >= 6 after time).
    if s.len() >= 11 {
        let sign_pos = s.len() - 6;
        if s.as_bytes()[sign_pos..].is_ascii() {
            let sign_b = s.as_bytes()[sign_pos];
            if (sign_b == b'+' || sign_b == b'-') && s.as_bytes()[sign_pos + 3] == b':' {
                let tz_h = parse_u32_exact(&s[sign_pos + 1..sign_pos + 3], 2, "tz hour")?;
                let tz_m = parse_u32_exact(&s[sign_pos + 4..sign_pos + 6], 2, "tz minute")?;
                if tz_h > 23 || tz_m > 59 {
                    bail!("invalid timezone offset in `{s}`");
                }
                let mag = i64::from(tz_h) * 3600 + i64::from(tz_m) * 60;
                let signed = if sign_b == b'+' { mag } else { -mag };
                return Ok((&s[..sign_pos], signed));
            }
        }
    }
    Ok((s, 0))
}

fn parse_hms(s: &str) -> Result<(u32, u32, u32)> {
    let parts: Vec<&str> = s.split(':').collect();
    match parts.as_slice() {
        [h, m] => Ok((
            parse_u32_exact(h, 2, "hour")?,
            parse_u32_exact(m, 2, "minute")?,
            0,
        )),
        [h, m, sec] => Ok((
            parse_u32_exact(h, 2, "hour")?,
            parse_u32_exact(m, 2, "minute")?,
            parse_u32_exact(sec, 2, "second")?,
        )),
        _ => bail!("invalid time `{s}` (expected HH:MM or HH:MM:SS)"),
    }
}

/// Half-open temporal interval `[from, to)`, where `to = None` denotes `[from, +inf)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Interval {
    pub from: Instant,
    pub to: Option<Instant>,
}

/// Subset of Allen's interval algebra.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Rel {
    Before,
    After,
    During,
    Overlaps,
    Contains,
}

/// Ordering preference for temporally filtered query results.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Order {
    #[default]
    Relevance,
    Chronological,
    ReverseChronological,
}

/// Temporal query constraints extracted from a question or provided explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TimeQuery {
    pub as_of: Option<Instant>,
    pub between: Option<Interval>,
    pub rel: Option<(Rel, Interval)>,
    pub order: Order,
}

fn le_opt_end(a: Option<Instant>, b: Option<Instant>) -> bool {
    match (a, b) {
        (_, None) => true,
        (None, Some(_)) => false,
        (Some(x), Some(y)) => x <= y,
    }
}

impl Interval {
    pub fn new(from: Instant, to: Option<Instant>) -> Self {
        Self { from, to }
    }

    /// Full UTC calendar day `[day_start, day_start + 1d)`.
    pub fn day(instant: Instant) -> Self {
        let start = instant.start_of_day();
        Self {
            from: start,
            to: Some(start.add_days(1)),
        }
    }

    pub fn is_non_empty(self) -> bool {
        self.to.is_none_or(|t| self.from < t)
    }

    pub fn contains_instant(self, t: Instant) -> bool {
        self.is_non_empty() && self.from <= t && self.to.is_none_or(|end| t < end)
    }

    /// Evaluate Allen relation `self <rel> other` over half-open intervals.
    ///
    /// Laws guaranteed for all intervals:
    /// - `Before` is irreflexive and antisymmetric (`a Before b` => `!(b Before a)`).
    /// - `After` is the exact dual of `Before`.
    /// - `During` implies `Overlaps`.
    /// - `Contains` is the exact dual of `During`.
    /// - `Overlaps` is symmetric.
    pub fn matches(self, rel: Rel, other: Interval) -> bool {
        if !self.is_non_empty() || !other.is_non_empty() {
            return false;
        }
        match rel {
            Rel::Before => self.to.is_some_and(|a_end| a_end <= other.from),
            Rel::After => other.matches(Rel::Before, self),
            Rel::Overlaps => {
                other.to.is_none_or(|b_end| self.from < b_end)
                    && self.to.is_none_or(|a_end| other.from < a_end)
            }
            Rel::During => other.from <= self.from && le_opt_end(self.to, other.to),
            Rel::Contains => other.matches(Rel::During, self),
        }
    }
}

impl TimeQuery {
    pub fn is_unconstrained(&self) -> bool {
        self.as_of.is_none() && self.between.is_none() && self.rel.is_none()
    }

    pub fn matches(&self, card_interval: Interval) -> bool {
        if let Some(t) = self.as_of
            && !card_interval.contains_instant(t)
        {
            return false;
        }
        if let Some(win) = self.between
            && !card_interval.matches(Rel::Overlaps, win)
        {
            return false;
        }
        if let Some((r, target)) = self.rel
            && !card_interval.matches(r, target)
        {
            return false;
        }
        true
    }
}

fn month_start(year: i32, month: u32) -> Option<Instant> {
    Instant::from_ymd(year, month, 1).ok()
}

fn month_interval(year: i32, month: u32) -> Option<Interval> {
    let start = month_start(year, month)?;
    let end = start.add_months(1);
    Some(Interval::new(start, Some(end)))
}

fn year_interval(year: i32) -> Option<Interval> {
    let start = Instant::from_ymd(year, 1, 1).ok()?;
    let end = Instant::from_ymd(year + 1, 1, 1).ok()?;
    Some(Interval::new(start, Some(end)))
}

fn monday_of_week(day: Instant) -> Instant {
    let start = day.start_of_day();
    start.add_days(-start.weekday().num_from_monday())
}

fn parse_month_name(tok: &str) -> Option<u32> {
    match tok {
        "jan" | "january" => Some(1),
        "feb" | "february" => Some(2),
        "mar" | "march" => Some(3),
        "apr" | "april" => Some(4),
        "may" => Some(5),
        "jun" | "june" => Some(6),
        "jul" | "july" => Some(7),
        "aug" | "august" => Some(8),
        "sep" | "sept" | "september" => Some(9),
        "oct" | "october" => Some(10),
        "nov" | "november" => Some(11),
        "dec" | "december" => Some(12),
        _ => None,
    }
}

fn parse_small_count(tok: &str) -> Option<i64> {
    if let Ok(n) = tok.parse::<i64>()
        && (0..=10_000).contains(&n)
    {
        return Some(n);
    }
    match tok {
        "a" | "an" | "one" => Some(1),
        "two" | "couple" => Some(2),
        "three" => Some(3),
        "four" => Some(4),
        "five" => Some(5),
        "six" => Some(6),
        "seven" => Some(7),
        "eight" => Some(8),
        "nine" => Some(9),
        "ten" => Some(10),
        "eleven" => Some(11),
        "twelve" => Some(12),
        _ => None,
    }
}

fn strip_ordinal_suffix(tok: &str) -> &str {
    for suffix in ["st", "nd", "rd", "th"] {
        if let Some(stem) = tok.strip_suffix(suffix)
            && !stem.is_empty()
            && stem.bytes().all(|b| b.is_ascii_digit())
        {
            return stem;
        }
    }
    tok
}

/// Resolve a relative or explicit date expression against `question_date` into a
/// half-open UTC `[from, to)` [`Interval`].
///
/// Supported grammar includes:
/// - `"today"`, `"yesterday"`, `"tomorrow"`, `"day before yesterday"`, `"day after tomorrow"`
/// - `"N days|weeks|months|years ago"`, `"a couple of days ago"`, `"a few days ago"`
/// - `"in N days|weeks|months|years"`
/// - `"past|last N days|weeks|months|years"` (rolling window through `question_date`'s day)
/// - `"last|next|this <weekday>"`
/// - `"this|last|next week|month|year"`, `"last|next <month>"`
/// - Explicit ISO dates (`YYYY-MM-DD`, `YYYY-MM`, `YYYY-MM-DDTHH:MM:SSZ`),
///   LongMemEval slash dates (`YYYY/MM/DD`), and English month dates (`May 2023`, `May 20, 2023`, `20 May 2023`).
pub fn resolve_relative(expr: &str, question_date: Instant) -> Option<Interval> {
    let raw = expr
        .trim()
        .trim_matches(|c: char| matches!(c, '?' | '.' | ',' | ';'));
    if raw.is_empty() {
        return None;
    }

    // 1. Direct ISO / LongMemEval date or timestamp.
    if let Ok(ts) = parse_timestamp(raw) {
        return Some(Interval::day(ts));
    }
    // ISO year-month: YYYY-MM
    if raw.len() == 7
        && raw.is_ascii()
        && raw.as_bytes()[4] == b'-'
        && let (Ok(y), Ok(m)) = (
            parse_u32_exact(&raw[0..4], 4, "year"),
            parse_u32_exact(&raw[5..7], 2, "month"),
        )
        && (1..=12).contains(&m)
    {
        return month_interval(y as i32, m);
    }

    let normalized = raw
        .to_ascii_lowercase()
        .replace(',', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let tokens: Vec<&str> = normalized.split(' ').collect();
    let day = question_date.start_of_day();
    let (qy, qm, _) = day.to_ymd();

    // 2. Fixed single/multi-word phrases.
    match normalized.as_str() {
        "today" | "now" => return Some(Interval::day(day)),
        "yesterday" => return Some(Interval::day(day.add_days(-1))),
        "tomorrow" => return Some(Interval::day(day.add_days(1))),
        "day before yesterday" | "the day before yesterday" => {
            return Some(Interval::day(day.add_days(-2)));
        }
        "day after tomorrow" | "the day after tomorrow" => {
            return Some(Interval::day(day.add_days(2)));
        }
        "a couple of days ago" | "couple of days ago" | "a couple days ago" => {
            return Some(Interval::day(day.add_days(-2)));
        }
        "a few days ago" | "few days ago" => {
            return Some(Interval::new(day.add_days(-4), Some(day)));
        }
        "this week" => {
            let mon = monday_of_week(day);
            return Some(Interval::new(mon, Some(mon.add_days(7))));
        }
        "last week" | "previous week" | "the previous week" => {
            let mon = monday_of_week(day).add_days(-7);
            return Some(Interval::new(mon, Some(mon.add_days(7))));
        }
        "next week" => {
            let mon = monday_of_week(day).add_days(7);
            return Some(Interval::new(mon, Some(mon.add_days(7))));
        }
        "this month" => return month_interval(qy, qm),
        "last month" | "previous month" | "the previous month" => {
            let prev = month_start(qy, qm)?.add_months(-1);
            let (py, pm, _) = prev.to_ymd();
            return month_interval(py, pm);
        }
        "next month" => {
            let next = month_start(qy, qm)?.add_months(1);
            let (ny, nm, _) = next.to_ymd();
            return month_interval(ny, nm);
        }
        "this year" => return year_interval(qy),
        "last year" | "previous year" => return year_interval(qy - 1),
        "next year" => return year_interval(qy + 1),
        _ => {}
    }

    // 3. "N days|weeks|months|years ago"
    if tokens.len() == 3
        && tokens[2] == "ago"
        && let Some(n) = parse_small_count(tokens[0])
    {
        if n == 0 {
            return Some(Interval::day(day));
        }
        match tokens[1] {
            "day" | "days" => return Some(Interval::day(day.add_days(-n))),
            "week" | "weeks" => {
                let mon = monday_of_week(day).add_days(-7 * n);
                return Some(Interval::new(mon, Some(mon.add_days(7))));
            }
            "month" | "months" => {
                let target = month_start(qy, qm)?.add_months(-(n as i32));
                let (ty, tm, _) = target.to_ymd();
                return month_interval(ty, tm);
            }
            "year" | "years" => return year_interval(qy - n as i32),
            _ => {}
        }
    }

    // 4. "in N days|weeks|months|years"
    if tokens.len() == 3
        && tokens[0] == "in"
        && let Some(n) = parse_small_count(tokens[1])
    {
        match tokens[2] {
            "day" | "days" => return Some(Interval::day(day.add_days(n))),
            "week" | "weeks" => {
                let mon = monday_of_week(day).add_days(7 * n);
                return Some(Interval::new(mon, Some(mon.add_days(7))));
            }
            "month" | "months" => {
                let target = month_start(qy, qm)?.add_months(n as i32);
                let (ty, tm, _) = target.to_ymd();
                return month_interval(ty, tm);
            }
            "year" | "years" => return year_interval(qy + n as i32),
            _ => {}
        }
    }

    // 5. Rolling window: "[in] [the] past|last N days|weeks|months|years"
    let rolling = match tokens.as_slice() {
        ["in", "the", kw, n, unit] | ["the", kw, n, unit] | [kw, n, unit]
            if matches!(*kw, "past" | "last") =>
        {
            Some((*n, *unit))
        }
        _ => None,
    };
    if let Some((n_tok, unit)) = rolling
        && let Some(n) = parse_small_count(n_tok)
        && n > 0
    {
        let end = day.add_days(1);
        let start = match unit {
            "day" | "days" => day.add_days(-n),
            "week" | "weeks" => day.add_days(-7 * n),
            "month" | "months" => day.add_months(-(n as i32)),
            "year" | "years" => day.add_months(-(n as i32) * 12),
            _ => return None,
        };
        return Some(Interval::new(start, Some(end)));
    }

    // 6. "last|next|this <weekday>" and "last|next <month>"
    if tokens.len() == 2 {
        if let Some(wd) = Weekday::parse(tokens[1]) {
            let q_wd = day.weekday().num_from_monday();
            let t_wd = wd.num_from_monday();
            match tokens[0] {
                "last" | "previous" => {
                    let mut diff = (q_wd - t_wd).rem_euclid(7);
                    if diff == 0 {
                        diff = 7;
                    }
                    return Some(Interval::day(day.add_days(-diff)));
                }
                "next" => {
                    let mut diff = (t_wd - q_wd).rem_euclid(7);
                    if diff == 0 {
                        diff = 7;
                    }
                    return Some(Interval::day(day.add_days(diff)));
                }
                "this" => {
                    let target = monday_of_week(day).add_days(t_wd);
                    return Some(Interval::day(target));
                }
                _ => {}
            }
        }
        if let Some(m) = parse_month_name(tokens[1]) {
            match tokens[0] {
                "last" | "previous" => {
                    let y = if m < qm { qy } else { qy - 1 };
                    return month_interval(y, m);
                }
                "next" => {
                    let y = if m > qm { qy } else { qy + 1 };
                    return month_interval(y, m);
                }
                "this" => return month_interval(qy, m),
                _ => {}
            }
        }
        // "<Month> <YYYY>" e.g. "may 2023"
        if let Some(m) = parse_month_name(tokens[0])
            && let Ok(y) = parse_u32_exact(tokens[1], 4, "year")
        {
            return month_interval(y as i32, m);
        }
    }

    // 7. "<Month> <D> <YYYY>" or "<D> <Month> <YYYY>"
    if tokens.len() == 3 {
        if let Some(m) = parse_month_name(tokens[0])
            && let Ok(d) = strip_ordinal_suffix(tokens[1]).parse::<u32>()
            && let Ok(y) = parse_u32_exact(tokens[2], 4, "year")
            && let Ok(inst) = Instant::from_ymd(y as i32, m, d)
        {
            return Some(Interval::day(inst));
        }
        if let Ok(d) = strip_ordinal_suffix(tokens[0]).parse::<u32>()
            && let Some(m) = parse_month_name(tokens[1])
            && let Ok(y) = parse_u32_exact(tokens[2], 4, "year")
            && let Ok(inst) = Instant::from_ymd(y as i32, m, d)
        {
            return Some(Interval::day(inst));
        }
    }

    // 8. Standalone 4-digit year ("2023")
    if tokens.len() == 1
        && tokens[0].len() == 4
        && let Ok(y) = parse_u32_exact(tokens[0], 4, "year")
        && (1900..=2199).contains(&y)
    {
        return year_interval(y as i32);
    }

    None
}

/// Heuristically extract a [`TimeQuery`] from a natural-language question and `question_date`.
///
/// Returns `None` when the question carries no explicit temporal constraint or ordering cue.
pub fn extract_time_query(question: &str, question_date: Instant) -> Option<TimeQuery> {
    let lower = question.to_ascii_lowercase();
    let order = if lower.contains("most recent")
        || lower.contains("latest")
        || lower.contains("last time")
        || lower.contains("newest")
    {
        Order::ReverseChronological
    } else if lower.contains("first")
        || lower.contains("earliest")
        || lower.contains("order")
        || lower.contains("chronolog")
    {
        Order::Chronological
    } else {
        Order::Relevance
    };

    // Tokenize words preserving ISO dates and slash dates.
    let words: Vec<&str> = lower
        .split(|c: char| c.is_whitespace() || matches!(c, '?' | '!' | ';' | '"' | '\'' | '(' | ')'))
        .map(|w| w.trim_matches(|c: char| matches!(c, ',' | '.')))
        .filter(|w| !w.is_empty())
        .collect();

    // Scan windows of length 5 down to 1 for relative/explicit date phrases.
    let mut found: Option<(usize, usize, Interval)> = None;
    'outer: for len in (1..=5).rev() {
        if words.len() < len {
            continue;
        }
        for start in 0..=words.len() - len {
            let slice = &words[start..start + len];
            // Avoid matching bare "now" or bare 4-digit numbers unless preceded by preposition.
            if len == 1 && slice[0] == "now" {
                continue;
            }
            if len == 1
                && slice[0].len() == 4
                && slice[0].bytes().all(|b| b.is_ascii_digit())
                && (start == 0
                    || !matches!(
                        words[start - 1],
                        "in" | "during" | "before" | "after" | "since" | "until" | "from"
                    ))
            {
                continue;
            }
            let phrase = slice.join(" ");
            if let Some(interval) = resolve_relative(&phrase, question_date) {
                found = Some((start, start + len, interval));
                break 'outer;
            }
        }
    }

    let mut tq = TimeQuery {
        as_of: None,
        between: None,
        rel: None,
        order,
    };

    if let Some((start, _end, interval)) = found {
        let prev = start.checked_sub(1).map(|i| words[i]);
        match prev {
            Some("before") | Some("prior") | Some("until") => {
                tq.rel = Some((Rel::Before, interval));
            }
            Some("after") | Some("since") => {
                tq.rel = Some((Rel::After, interval));
            }
            Some("during") => {
                tq.rel = Some((Rel::During, interval));
            }
            _ => {
                tq.between = Some(interval);
            }
        }
    }

    if tq.is_unconstrained() && tq.order == Order::Relevance {
        None
    } else {
        Some(tq)
    }
}
