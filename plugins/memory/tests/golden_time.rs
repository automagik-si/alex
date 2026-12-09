use alex_memory::{
    Instant, Interval, Order, Rel, Weekday, delta_days, extract_time_query, parse_timestamp,
    resolve_relative,
};

fn ymd(y: i32, m: u32, d: u32) -> Instant {
    Instant::from_ymd(y, m, d).expect("valid ymd")
}

fn day_range(y: i32, m: u32, d: u32) -> Interval {
    let s = ymd(y, m, d);
    Interval::new(s, Some(s.add_days(1)))
}

fn range(y1: i32, m1: u32, d1: u32, y2: i32, m2: u32, d2: u32) -> Interval {
    Interval::new(ymd(y1, m1, d1), Some(ymd(y2, m2, d2)))
}

#[test]
fn golden_resolve_relative_table_over_40_cases() {
    // Primary anchor: Tuesday, 2023-05-30 23:40 UTC (actual LongMemEval-S question_date!).
    let tue_may30 = parse_timestamp("2023/05/30 (Tue) 23:40").unwrap();
    assert_eq!(tue_may30.weekday(), Weekday::Tue);

    // Secondary anchors for leap year, year rollover, and month-end clamping.
    let leap_day = ymd(2024, 2, 29); // Thursday
    let jan1 = ymd(2024, 1, 1); // Monday
    let mar31 = ymd(2023, 3, 31); // Friday

    let cases: &[(&str, Instant, Interval)] = &[
        // 1..5: Day anchors
        ("today", tue_may30, day_range(2023, 5, 30)),
        ("yesterday", tue_may30, day_range(2023, 5, 29)),
        ("tomorrow", tue_may30, day_range(2023, 5, 31)),
        ("day before yesterday", tue_may30, day_range(2023, 5, 28)),
        ("the day after tomorrow", tue_may30, day_range(2023, 6, 1)),
        // 6..13: N days ago & phrases
        ("1 day ago", tue_may30, day_range(2023, 5, 29)),
        ("a day ago", tue_may30, day_range(2023, 5, 29)),
        ("2 days ago", tue_may30, day_range(2023, 5, 28)),
        ("two days ago", tue_may30, day_range(2023, 5, 28)),
        ("5 days ago", tue_may30, day_range(2023, 5, 25)),
        ("10 days ago", tue_may30, day_range(2023, 5, 20)),
        ("a couple of days ago", tue_may30, day_range(2023, 5, 28)),
        ("a few days ago", tue_may30, range(2023, 5, 26, 2023, 5, 30)),
        // 14..17: N weeks ago (ISO Mon..Sun calendar weeks)
        ("1 week ago", tue_may30, range(2023, 5, 22, 2023, 5, 29)),
        ("a week ago", tue_may30, range(2023, 5, 22, 2023, 5, 29)),
        ("2 weeks ago", tue_may30, range(2023, 5, 15, 2023, 5, 22)),
        ("three weeks ago", tue_may30, range(2023, 5, 8, 2023, 5, 15)),
        // 18..22: N months ago & N years ago (including year rollover & month-end clamp)
        ("1 month ago", tue_may30, range(2023, 4, 1, 2023, 5, 1)),
        ("2 months ago", tue_may30, range(2023, 3, 1, 2023, 4, 1)),
        ("1 month ago", jan1, range(2023, 12, 1, 2024, 1, 1)),
        ("1 month ago", mar31, range(2023, 2, 1, 2023, 3, 1)),
        ("2 years ago", tue_may30, range(2021, 1, 1, 2022, 1, 1)),
        // 23..26: Future "in N ..."
        ("in 3 days", tue_may30, day_range(2023, 6, 2)),
        ("in 1 week", tue_may30, range(2023, 6, 5, 2023, 6, 12)),
        ("in 1 month", tue_may30, range(2023, 6, 1, 2023, 7, 1)),
        ("in 1 year", tue_may30, range(2024, 1, 1, 2025, 1, 1)),
        // 27..30: Rolling windows
        ("past 7 days", tue_may30, range(2023, 5, 23, 2023, 5, 31)),
        (
            "in the last 10 days",
            tue_may30,
            range(2023, 5, 20, 2023, 5, 31),
        ),
        ("last 2 weeks", tue_may30, range(2023, 5, 16, 2023, 5, 31)),
        ("past 1 month", tue_may30, range(2023, 4, 30, 2023, 5, 31)),
        // 31..39: Weekdays (last / next / this)
        ("last monday", tue_may30, day_range(2023, 5, 29)),
        ("last tuesday", tue_may30, day_range(2023, 5, 23)),
        ("last wednesday", tue_may30, day_range(2023, 5, 24)),
        ("last sunday", tue_may30, day_range(2023, 5, 28)),
        ("last fri", tue_may30, day_range(2023, 5, 26)),
        ("next wednesday", tue_may30, day_range(2023, 5, 31)),
        ("next tuesday", tue_may30, day_range(2023, 6, 6)),
        ("next monday", tue_may30, day_range(2023, 6, 5)),
        ("this friday", tue_may30, day_range(2023, 6, 2)),
        // 40..48: this|last|next week|month|year
        ("this week", tue_may30, range(2023, 5, 29, 2023, 6, 5)),
        ("last week", tue_may30, range(2023, 5, 22, 2023, 5, 29)),
        ("next week", tue_may30, range(2023, 6, 5, 2023, 6, 12)),
        ("this month", tue_may30, range(2023, 5, 1, 2023, 6, 1)),
        ("last month", tue_may30, range(2023, 4, 1, 2023, 5, 1)),
        ("next month", tue_may30, range(2023, 6, 1, 2023, 7, 1)),
        ("this year", tue_may30, range(2023, 1, 1, 2024, 1, 1)),
        ("last year", tue_may30, range(2022, 1, 1, 2023, 1, 1)),
        ("next year", tue_may30, range(2024, 1, 1, 2025, 1, 1)),
        // 49..52: Relative months
        ("last april", tue_may30, range(2023, 4, 1, 2023, 5, 1)),
        ("last june", tue_may30, range(2022, 6, 1, 2022, 7, 1)),
        ("next july", tue_may30, range(2023, 7, 1, 2023, 8, 1)),
        ("next february", tue_may30, range(2024, 2, 1, 2024, 3, 1)),
        // 53..59: Explicit ISO, LongMemEval, and English dates + leap day
        ("2023-05-20", tue_may30, day_range(2023, 5, 20)),
        ("2023-05", tue_may30, range(2023, 5, 1, 2023, 6, 1)),
        ("2023-05-20T02:21:00Z", tue_may30, day_range(2023, 5, 20)),
        ("2023/05/20 (Sat) 02:21", tue_may30, day_range(2023, 5, 20)),
        ("May 2023", tue_may30, range(2023, 5, 1, 2023, 6, 1)),
        ("May 20, 2023", tue_may30, day_range(2023, 5, 20)),
        ("20 May 2023", tue_may30, day_range(2023, 5, 20)),
        ("yesterday", leap_day, day_range(2024, 2, 28)),
        ("tomorrow", leap_day, day_range(2024, 3, 1)),
        ("1 year ago", leap_day, range(2023, 1, 1, 2024, 1, 1)),
    ];

    assert!(cases.len() >= 40, "must have >= 40 golden cases");
    for (idx, (expr, anchor, expected)) in cases.iter().enumerate() {
        let got = resolve_relative(expr, *anchor);
        assert_eq!(
            got,
            Some(*expected),
            "case #{idx} failed for expr=`{expr}` anchor={anchor}"
        );
    }

    // Invalid / unparseable inputs must return None.
    for bad in [
        "",
        "   ",
        "sometime soon",
        "2023-02-29",
        "2023-13-01",
        "not a date",
    ] {
        assert_eq!(
            resolve_relative(bad, tue_may30),
            None,
            "expected None for `{bad}`"
        );
    }
}

#[test]
fn longmemeval_haystack_and_iso_timestamp_parsing() {
    let s1 = parse_timestamp("2023/05/20 (Sat) 02:21").unwrap();
    assert_eq!(s1.to_ymd_hms(), (2023, 5, 20, 2, 21, 0));
    assert_eq!(s1.weekday(), Weekday::Sat);
    assert_eq!(s1.format_iso_utc(), "2023-05-20T02:21:00Z");

    let q1 = parse_timestamp("2023/05/30 (Tue) 23:40").unwrap();
    assert_eq!(q1.to_ymd_hms(), (2023, 5, 30, 23, 40, 0));
    assert_eq!(q1.weekday(), Weekday::Tue);
    assert_eq!(delta_days(s1, q1), 10);
    assert_eq!(delta_days(q1, s1), -10);

    // ISO-8601 variants including timezone offset and fractional seconds.
    let iso_z = parse_timestamp("2023-05-20T02:21:00Z").unwrap();
    assert_eq!(iso_z, s1);

    let iso_frac = parse_timestamp("2023-05-20T02:21:00.500Z").unwrap();
    assert_eq!(iso_frac, s1);

    let iso_offset = parse_timestamp("2023-05-20T04:21:00+02:00").unwrap();
    assert_eq!(iso_offset, s1);

    // Invalid calendar dates fail closed.
    assert!(parse_timestamp("2023-02-29").is_err());
    assert!(parse_timestamp("2024-02-29").is_ok());
    assert!(parse_timestamp("2023/05/20 (Blah) 02:21").is_err());
    assert!(parse_timestamp("2023-05-20T25:00:00Z").is_err());
}

#[test]
fn extract_time_query_handles_prepositions_and_ordering() {
    let qdate = parse_timestamp("2023/05/30 (Tue) 23:40").unwrap();

    let tq1 = extract_time_query("What book did I finish before May 25, 2023?", qdate).unwrap();
    assert_eq!(tq1.rel, Some((Rel::Before, day_range(2023, 5, 25))));

    let tq2 = extract_time_query("What did we discuss last week?", qdate).unwrap();
    assert_eq!(tq2.between, Some(range(2023, 5, 22, 2023, 5, 29)));

    let tq3 = extract_time_query("What was the most recent restaurant I tried?", qdate).unwrap();
    assert_eq!(tq3.order, Order::ReverseChronological);

    let tq4 = extract_time_query("Which museum did I visit first in May 2023?", qdate).unwrap();
    assert_eq!(tq4.order, Order::Chronological);
    assert_eq!(tq4.between, Some(range(2023, 5, 1, 2023, 6, 1)));

    assert_eq!(
        extract_time_query("What degree did I graduate with?", qdate),
        None
    );
}

#[test]
fn parse_timestamp_rejects_malformed_unicode_and_year_overflow_without_panicking() {
    // Non-ASCII byte sequences inside fixed-width date or timezone positions must return Err,
    // never panic on UTF-8 slice boundaries.
    for bad in [
        "2023-05-2é",
        "2023/05/2é",
        "2023-05-2é (Sat) 02:21",
        "2023-0é-20",
        "2023-05-20T12:00:00+0é:00",
        "2023-05-20T12:00:00-01:0é",
    ] {
        assert!(
            parse_timestamp(bad).is_err(),
            "expected parse error for malformed Unicode timestamp `{bad}`"
        );
    }
    let anchor = parse_timestamp("2023-05-30T00:00:00Z").unwrap();
    assert_eq!(resolve_relative("2023-é", anchor), None);

    // Offset adjustments that push UTC year outside 0001..=9999 must be rejected so written
    // cards never become unreloadable five-digit years.
    assert!(parse_timestamp("9999-12-31T23:30:00-01:00").is_err());
    assert!(parse_timestamp("0001-01-01T00:30:00+02:00").is_err());

    // Ordinary offsets crossing midnight or year boundaries inside 0001..=9999 still succeed.
    let crossed = parse_timestamp("2023-12-31T23:30:00-02:00").unwrap();
    assert_eq!(crossed.format_iso_utc(), "2024-01-01T01:30:00Z");
    let exact_max = parse_timestamp("9999-12-31T23:59:59Z").unwrap();
    assert_eq!(exact_max.format_iso_utc(), "9999-12-31T23:59:59Z");
}
