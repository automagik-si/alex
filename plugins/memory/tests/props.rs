use alex_memory::dag::build_and_audit;
use alex_memory::{
    Card, CardKind, CardParseError, CardStatus, Instant, Interval, MemoryStore, Polarity, Rel,
    civil_from_days, days_from_civil, delta_days,
};
use proptest::prelude::*;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

fn temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "alex-memory-props-{tag}-{}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn arb_card_id() -> impl Strategy<Value = String> {
    "[a-z][a-z0-9_-]{1,14}".prop_map(|s| format!("c-{s}"))
}

fn arb_entity() -> impl Strategy<Value = String> {
    // Include bare tokens, spaces, commas, quotes, brackets, and Unicode to stress quoting/escaping.
    prop_oneof![
        "[a-z][a-z0-9_-]{0,12}",
        "[a-zA-Z0-9 ,\\[\\]\"'\\\\:-]{1,20}",
        Just("café, \"oat\" [milk]".to_string()),
    ]
}

fn arb_instant() -> impl Strategy<Value = Instant> {
    // Years ~1975..2095 in seconds.
    (157_766_400i64..3_944_678_400i64).prop_map(Instant::from_unix_secs)
}

fn arb_card() -> impl Strategy<Value = Card> {
    let part1 = (
        arb_card_id(),
        prop_oneof![
            Just(CardKind::Fact),
            Just(CardKind::Event),
            Just(CardKind::Preference),
            Just(CardKind::Session),
        ],
        prop_oneof![
            Just(CardStatus::Active),
            arb_card_id().prop_map(CardStatus::SupersededBy),
        ],
        prop::collection::vec(arb_card_id(), 0..3),
        prop::option::of("[a-zA-Z0-9_ -]{1,24}"),
        arb_instant(),
        arb_instant(),
        prop::option::of(0i64..86_400 * 365),
    );
    let part2 = (
        prop::collection::vec(arb_entity(), 0..4),
        prop::collection::vec(arb_entity(), 0..4),
        prop::collection::vec(arb_card_id(), 0..3),
        prop::collection::vec(arb_card_id(), 0..3),
        prop::option::of(prop_oneof![
            Just(Polarity::Like),
            Just(Polarity::Dislike),
            Just(Polarity::Neutral),
        ]),
        prop::option::of("[a-zA-Z0-9 :,\"'()-]{1,32}"),
        prop_oneof![
            Just(String::new()),
            Just("\nleading newline\n---\nbody fence\n".to_string()),
            "[a-zA-Z0-9 .,;:!?\\n\\t\"'#-]{0,160}",
        ],
    );

    (part1, part2).prop_map(
        |(
            (id, kind, status, supersedes, session_id, observed_at, valid_from, valid_span),
            (entities, about, follows, derived_from, polarity, title, body),
        )| Card {
            id,
            kind,
            status,
            supersedes,
            session_id,
            observed_at,
            valid_from,
            valid_to: valid_span.map(|d| valid_from.add_seconds(d)),
            entities,
            about,
            follows,
            derived_from,
            polarity,
            title,
            body,
        },
    )
}

fn simple_card(id: &str, supersedes: Vec<&str>, follows: Vec<&str>, status: CardStatus) -> Card {
    let t = Instant::from_ymd(2023, 5, 20).unwrap();
    Card {
        id: id.to_string(),
        kind: CardKind::Fact,
        status,
        supersedes: supersedes.into_iter().map(String::from).collect(),
        session_id: None,
        observed_at: t,
        valid_from: t,
        valid_to: None,
        entities: vec![],
        about: vec![],
        follows: follows.into_iter().map(String::from).collect(),
        derived_from: vec![],
        polarity: None,
        title: None,
        body: format!("body of {id}\n"),
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn frontmatter_writer_and_parser_roundtrip(card in arb_card()) {
        let md = card.to_markdown();
        let parsed = Card::parse_markdown(&md).expect("serialized card must parse cleanly");
        prop_assert_eq!(parsed, card);
    }

    #[test]
    fn unknown_frontmatter_key_always_rejected(
        card in arb_card(),
        extra_key in "[a-z][a-z0-9_]{2,10}".prop_filter("must not be a known key", |k| {
            !matches!(
                k.as_str(),
                "id" | "kind" | "status" | "supersedes" | "session_id"
                    | "observed_at" | "valid_from" | "valid_to" | "entities"
                    | "about" | "follows" | "derived_from" | "polarity" | "title"
            )
        })
    ) {
        let md = card.to_markdown();
        let injected = md.replacen("---\n", &format!("---\n{extra_key}: bogus\n"), 1);
        let err = Card::parse_markdown(&injected).expect_err("unknown key must be rejected");
        prop_assert_eq!(err, CardParseError::UnknownKey(extra_key));
    }

    #[test]
    fn cycles_are_always_rejected(cycle_len in 1usize..=8, use_supersedes in any::<bool>()) {
        let mut cards = BTreeMap::new();
        for i in 0..cycle_len {
            let id = format!("c-{i}");
            let next = format!("c-{}", (i + 1) % cycle_len);
            let card = if use_supersedes {
                simple_card(&id, vec![next.as_str()], vec![], CardStatus::Active)
            } else {
                simple_card(&id, vec![], vec![next.as_str()], CardStatus::Active)
            };
            cards.insert(id, card);
        }
        let (_, _, issues) = build_and_audit(&cards);
        prop_assert!(
            issues.iter().any(|i| matches!(i, alex_memory::DagIssue::Cycle { .. })),
            "expected Cycle issue for cycle_len={cycle_len}, got {issues:?}"
        );
    }

    #[test]
    fn forks_are_always_rejected(num_contenders in 2usize..=5) {
        let mut cards = BTreeMap::new();
        cards.insert("c-root".to_string(), simple_card("c-root", vec![], vec![], CardStatus::Active));
        for i in 0..num_contenders {
            let cid = format!("c-branch-{i}");
            cards.insert(
                cid.clone(),
                simple_card(&cid, vec!["c-root"], vec![], CardStatus::Active),
            );
        }
        let (_, _, issues) = build_and_audit(&cards);
        prop_assert!(
            issues.iter().any(|i| matches!(
                i,
                alex_memory::DagIssue::SupersessionFork { target, contenders }
                if target == "c-root" && contenders.len() == num_contenders
            )),
            "expected SupersessionFork issue, got {issues:?}"
        );
    }

    #[test]
    fn random_supersession_sequence_has_exactly_one_active_head(
        ops in prop::collection::vec((0usize..6, any::<bool>()), 1..25)
    ) {
        let dir = temp_dir("sup-seq");
        let mut store = MemoryStore::open_rw(&dir).unwrap();
        let mut heads: Vec<String> = Vec::new();
        let mut seq = 0usize;

        for (slot, do_supersede) in ops {
            seq += 1;
            let cid = format!("c-{seq:04}");
            if do_supersede && !heads.is_empty() {
                let target_idx = slot % heads.len();
                let old_id = heads[target_idx].clone();
                let new_card = simple_card(&cid, vec![old_id.as_str()], vec![], CardStatus::Active);
                store.supersede(&old_id, new_card).expect("valid supersession must succeed");
                heads[target_idx] = cid;
            } else {
                let card = simple_card(&cid, vec![], vec![], CardStatus::Active);
                store.put_card(card).expect("new independent card must succeed");
                heads.push(cid);
            }
        }

        // Verify fsck is clean and active heads equal exactly `heads`.
        let report = store.fsck();
        prop_assert!(report.is_clean(), "expected clean fsck, got {report:?}");

        let mut active_ids: Vec<String> = store.active_cards().map(|c| c.id.clone()).collect();
        active_ids.sort();
        let mut expected_heads = heads.clone();
        expected_heads.sort();
        prop_assert_eq!(&active_ids, &expected_heads);

        // Reloading strictly read-only must agree identically.
        let ro = MemoryStore::open_read_only(&dir).unwrap();
        let mut ro_active: Vec<String> = ro.active_cards().map(|c| c.id.clone()).collect();
        ro_active.sort();
        prop_assert_eq!(&ro_active, &expected_heads);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn interval_algebra_laws(
        a0 in -1000i64..1000,
        a_len in prop::option::of(-5i64..500),
        b0 in -1000i64..1000,
        b_len in prop::option::of(-5i64..500),
    ) {
        let a = Interval::new(
            Instant::from_unix_secs(a0),
            a_len.map(|d| Instant::from_unix_secs(a0 + d)),
        );
        let b = Interval::new(
            Instant::from_unix_secs(b0),
            b_len.map(|d| Instant::from_unix_secs(b0 + d)),
        );

        // Law 1: Before is irreflexive and antisymmetric.
        prop_assert!(!a.matches(Rel::Before, a));
        if a.matches(Rel::Before, b) {
            prop_assert!(!b.matches(Rel::Before, a));
            prop_assert!(!a.matches(Rel::Overlaps, b));
        }

        // Law 2: After is the exact dual of Before.
        prop_assert_eq!(a.matches(Rel::After, b), b.matches(Rel::Before, a));

        // Law 3: During ALWAYS implies Overlaps.
        if a.matches(Rel::During, b) {
            prop_assert!(a.matches(Rel::Overlaps, b));
        }

        // Law 4: Contains is the exact dual of During.
        prop_assert_eq!(a.matches(Rel::Contains, b), b.matches(Rel::During, a));

        // Law 5: Overlaps is symmetric.
        prop_assert_eq!(a.matches(Rel::Overlaps, b), b.matches(Rel::Overlaps, a));
    }

    #[test]
    fn civil_date_roundtrip_and_delta_antisymmetry(
        day_a in -100_000i64..100_000,
        day_b in -100_000i64..100_000,
    ) {
        let (y, m, d) = civil_from_days(day_a);
        prop_assert_eq!(days_from_civil(y, m, d), day_a);
        let ia = Instant::from_ymd(y, m, d).unwrap();
        let (yb, mb, db) = civil_from_days(day_b);
        let ib = Instant::from_ymd(yb, mb, db).unwrap();
        prop_assert_eq!(delta_days(ia, ib), day_b - day_a);
        prop_assert_eq!(delta_days(ia, ib), -delta_days(ib, ia));
    }
}
