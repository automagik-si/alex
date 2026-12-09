use alex_memory::{
    AXMK_HEADER_BYTES, AXMK_MAGIC, AXMK_ROW_ALIGN, BruteF16, Card, CardKind, CardStatus, EdgeKind,
    IngestOptions, Instant, Interval, LmeItem, MemoryStore, NullIndex, Order, Polarity, Rel,
    TimeQuery, VectorIndex, aggregate_by_entity, f16_to_f32, f32_to_f16, ingest_lme_file,
    ingest_lme_items, parse_model_digest_hex, parse_timestamp, preferences_for, retrieve,
    retrieve_with_time_query, two_hop, write_axmk_f16,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

fn temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("alex-memory-rt-{tag}-{}-{n}", std::process::id()));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Exact `alex-bench` `item_recall_all_at_5` scoring helper to verify schema compatibility.
fn recall_all_at_5(gold_session_ids: &[String], retrieved_session_ids: &[String]) -> f64 {
    let gold: BTreeSet<&str> = gold_session_ids
        .iter()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .collect();
    if gold.is_empty() {
        return 1.0;
    }
    let mut top5: BTreeSet<&str> = BTreeSet::new();
    for sid in retrieved_session_ids {
        if sid.is_empty() {
            continue;
        }
        top5.insert(sid.as_str());
        if top5.len() == 5 {
            break;
        }
    }
    if gold.iter().all(|g| top5.contains(g)) {
        1.0
    } else {
        0.0
    }
}

#[test]
fn synthetic_two_hop_aggregate_and_preferences_fixtures() {
    let dir = temp_dir("synth-dag");
    let mut rw = MemoryStore::open_rw(&dir).unwrap();

    // Multi-session graph:
    // - c-trip-1 & c-trip-2 both point to `about: [e-japan-trip]`, so `two_hop` over `About` bridges them
    // - c-event-1 <-follows- c-event-2 <-follows- c-event-3 tests 2-hop `Follows` event chain
    // - c-pref-old superseded by c-pref-new tests active-head `preferences_for`
    let mk = |id: &str,
              kind: CardKind,
              day: u32,
              session_id: &str,
              entities: Vec<&str>,
              about: Vec<&str>,
              follows: Vec<&str>,
              polarity: Option<Polarity>,
              body: &str| Card {
        id: id.to_string(),
        kind,
        status: CardStatus::Active,
        supersedes: vec![],
        session_id: Some(session_id.to_string()),
        observed_at: Instant::from_ymd(2023, 5, day).unwrap(),
        valid_from: Instant::from_ymd(2023, 5, day).unwrap(),
        valid_to: None,
        entities: entities.into_iter().map(String::from).collect(),
        about: about.into_iter().map(String::from).collect(),
        follows: follows.into_iter().map(String::from).collect(),
        derived_from: vec![],
        polarity,
        title: None,
        body: body.to_string(),
    };

    rw.put_card(mk(
        "c-trip-1",
        CardKind::Fact,
        10,
        "sess_a",
        vec!["japan", "tokyo"],
        vec!["e-japan-trip"],
        vec![],
        None,
        "Booked flights to Tokyo Haneda for autumn.\n",
    ))
    .unwrap();

    rw.put_card(mk(
        "c-trip-2",
        CardKind::Fact,
        14,
        "sess_b",
        vec!["japan", "kyoto"],
        vec!["e-japan-trip"],
        vec![],
        None,
        "Reserved a ryokan near Arashiyama bamboo grove.\n",
    ))
    .unwrap();

    rw.put_card(mk(
        "c-event-1",
        CardKind::Event,
        12,
        "sess_e1",
        vec!["marathon"],
        vec!["e-running"],
        vec![],
        None,
        "Started 16-week marathon training block.\n",
    ))
    .unwrap();

    rw.put_card(mk(
        "c-event-2",
        CardKind::Event,
        18,
        "sess_e2",
        vec!["marathon"],
        vec!["e-running"],
        vec!["c-event-1"],
        None,
        "Ran first 20km tempo long run.\n",
    ))
    .unwrap();

    rw.put_card(mk(
        "c-event-3",
        CardKind::Event,
        24,
        "sess_e3",
        vec!["marathon"],
        vec!["e-running"],
        vec!["c-event-2"],
        None,
        "Completed half-marathon tune-up race in 1h38m.\n",
    ))
    .unwrap();

    rw.put_card(mk(
        "c-pref-old",
        CardKind::Preference,
        5,
        "sess_p1",
        vec!["user", "japan", "lodging"],
        vec!["e-japan-trip"],
        vec![],
        Some(Polarity::Like),
        "User used to prefer business hotels.\n",
    ))
    .unwrap();

    let mut pref_new = mk(
        "c-pref-new",
        CardKind::Preference,
        22,
        "sess_p2",
        vec!["user", "japan", "lodging"],
        vec!["e-japan-trip"],
        vec![],
        Some(Polarity::Like),
        "User strongly prefers quiet traditional ryokans with onsen.\n",
    );
    pref_new.supersedes = vec!["c-pref-old".to_string()];
    rw.supersede("c-pref-old", pref_new).unwrap();
    drop(rw);

    let store = MemoryStore::open_read_only(&dir).unwrap();

    // 1. `two_hop` over `About` bridges `c-trip-1` -> `e-japan-trip` -> `c-trip-2` + `c-pref-new`
    //    and MUST skip superseded `c-pref-old`.
    let about_neighbors = two_hop(&store, &["c-trip-1".to_string()], &[EdgeKind::About], 10);
    assert!(about_neighbors.contains(&"c-trip-2".to_string()));
    assert!(about_neighbors.contains(&"c-pref-new".to_string()));
    assert!(!about_neighbors.contains(&"c-pref-old".to_string()));
    assert!(!about_neighbors.contains(&"c-trip-1".to_string()));

    // 2. `two_hop` over `Follows` traverses 2 hops from `c-event-1` -> `c-event-2` -> `c-event-3`.
    let follow_neighbors = two_hop(&store, &["c-event-1".to_string()], &[EdgeKind::Follows], 10);
    assert_eq!(
        follow_neighbors,
        vec!["c-event-2".to_string(), "c-event-3".to_string()]
    );

    // 3. `aggregate_by_entity` groups cards by entity for "how many / which" questions.
    let all_ids: Vec<String> = store.active_cards().map(|c| c.id.clone()).collect();
    let agg = aggregate_by_entity(&store, &all_ids);
    let japan_group = agg.iter().find(|(e, _)| e == "japan").unwrap();
    assert_eq!(japan_group.1.len(), 3); // c-trip-1, c-trip-2, c-pref-new
    let marathon_group = agg.iter().find(|(e, _)| e == "marathon").unwrap();
    assert_eq!(marathon_group.1.len(), 3); // c-event-1, c-event-2, c-event-3

    // 4. `preferences_for` returns ONLY active head (supports both `japan` and `e-japan-trip`).
    assert_eq!(
        preferences_for(&store, &["japan".to_string()]),
        vec!["c-pref-new".to_string()]
    );
    assert_eq!(
        preferences_for(&store, &["e-japan-trip".to_string()]),
        vec!["c-pref-new".to_string()]
    );

    // 5. Full `retrieve` query about Tokyo flights pulls in:
    //    - `c-trip-1` (direct lexical hit)
    //    - `c-trip-2` (via `two_hop` over `About`)
    //    - `c-pref-new` (via `preferences_for` + `About`)
    //    and NEVER returns superseded `c-pref-old`.
    let qdate = Instant::from_ymd(2023, 5, 30).unwrap();
    let res = retrieve(&store, "Where am I flying to in Tokyo?", qdate, 5);
    assert!(res.card_ids.contains(&"c-trip-1".to_string()));
    assert!(res.card_ids.contains(&"c-trip-2".to_string()));
    assert!(res.card_ids.contains(&"c-pref-new".to_string()));
    assert!(!res.card_ids.contains(&"c-pref-old".to_string()));

    // 6. Explicit strict `TimeQuery` filtering (`Before` May 15 excludes May 18/22/24 cards).
    let tq = TimeQuery {
        as_of: None,
        between: None,
        rel: Some((
            Rel::Before,
            Interval::day(Instant::from_ymd(2023, 5, 15).unwrap()),
        )),
        order: Order::Chronological,
    };
    let res_before = retrieve_with_time_query(&store, "marathon training", qdate, tq, 5);
    assert!(res_before.card_ids.contains(&"c-event-1".to_string()));
    assert!(!res_before.card_ids.contains(&"c-event-2".to_string()));
    assert!(!res_before.card_ids.contains(&"c-event-3".to_string()));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn axmk_v1_brute_f16_mmap_and_ieee754_roundtrip() {
    // Verify IEEE-754 f16 bit conversions.
    assert_eq!(f32_to_f16(0.0), 0x0000);
    assert_eq!(f32_to_f16(-0.0), 0x8000);
    assert_eq!(f32_to_f16(1.0), 0x3c00);
    assert_eq!(f32_to_f16(-2.0), 0xc000);
    assert_eq!(f32_to_f16(0.5), 0x3800);
    assert_eq!(f32_to_f16(65504.0), 0x7bff);
    assert_eq!(f32_to_f16(f32::INFINITY), 0x7c00);
    assert_eq!(f16_to_f32(0x3c00), 1.0);
    assert_eq!(f16_to_f32(0xc000), -2.0);
    assert_eq!(f16_to_f32(0x3800), 0.5);
    assert_eq!(f16_to_f32(0x7bff), 65504.0);
    assert!((f16_to_f32(0x0001) - 5.9604645e-8).abs() < 1e-12);

    // NullIndex check.
    let null = NullIndex::default();
    assert_eq!(null.dim(), 256);
    assert!(null.search(&vec![1.0; 256], 5).is_empty());

    // Build and mmap-open a 256-dim AXMK v1 index.
    let dir = temp_dir("axmk");
    let path = dir.join("stemkey.axmk");
    let digest =
        parse_model_digest_hex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
            .unwrap();

    let mut v0 = vec![0.0f32; 256];
    v0[0] = 1.0;
    let mut v1 = vec![0.0f32; 256];
    v1[1] = 1.0;
    let mut v2 = vec![0.0f32; 256];
    v2[0] = 0.8;
    v2[1] = 0.6;

    write_axmk_f16(
        &path,
        256,
        digest,
        &[("c-alpha", &v0), ("c-beta", &v1), ("c-gamma", &v2)],
    )
    .unwrap();

    // Verify raw file header magic and 64-byte alignment.
    let raw = fs::read(&path).unwrap();
    assert_eq!(&raw[0..4], &AXMK_MAGIC);
    assert!(raw.len() > AXMK_HEADER_BYTES + 3 * 512);

    let idx = BruteF16::open(&path).unwrap();
    assert_eq!(idx.dim(), 256);
    assert_eq!(idx.count(), 3);
    assert_eq!(idx.row_stride() % AXMK_ROW_ALIGN, 0);
    assert_eq!(idx.model_digest(), &digest);
    assert_eq!(idx.card_id(0), Some("c-alpha"));
    assert_eq!(idx.card_id(1), Some("c-beta"));
    assert_eq!(idx.card_id(2), Some("c-gamma"));
    assert_eq!(idx.card_id(3), None);

    // Zero-copy mmap constructor agrees with safe owned snapshot.
    // SAFETY: `path` is immutable for the lifetime of `idx_mmap`.
    let idx_mmap = unsafe { BruteF16::open_mmap(&path).unwrap() };
    assert_eq!(idx_mmap.card_id(0), Some("c-alpha"));
    assert_eq!(idx_mmap.search(&v0, 3), idx.search(&v0, 3));
    drop(idx_mmap);

    // Owned `BruteF16::open` snapshot stays valid even if the file on disk is overwritten.
    fs::write(&path, b"corrupted-after-open").unwrap();
    assert_eq!(idx.card_id(1), Some("c-beta"));
    let hits = idx.search(&v0, 3);
    assert_eq!(hits.len(), 3);
    assert_eq!(hits[0].0, 0);
    assert!((hits[0].1 - 1.0).abs() < 1e-3);
    assert_eq!(hits[1].0, 2);
    assert!((hits[1].1 - 0.8).abs() < 1e-2);
    assert_eq!(hits[2].0, 1);
    assert!(hits[2].1.abs() < 1e-3);

    // Bad magic fails closed.
    let bad_path = dir.join("corrupt.axmk");
    let mut bad = raw.clone();
    bad[0] = b'X';
    fs::write(&bad_path, bad).unwrap();
    assert!(BruteF16::open(&bad_path).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn vendored_brain_crates_utf16_parity() {
    let u = |s: &str| -> Vec<u16> { s.encode_utf16().collect() };

    // 1. brain-chunking: heading extraction, short fast path, multi-chunk splitting, error guards.
    let short_doc = u("# First title\nA short paragraph.");
    let chunks = brain_chunking::chunk_document(&short_doc, brain_chunking::Options::default())
        .expect("chunk short doc");
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0].pos, 0);
    assert_eq!(chunks[0].heading, Some(u("First title")));
    assert_eq!(chunks[0].token_count, short_doc.len().div_ceil(4));

    let long_doc = u(&format!(
        "# Part One\n{}\n\n# Part Two\n{}",
        "alpha ".repeat(400),
        "beta ".repeat(400)
    ));
    let opts = brain_chunking::Options {
        max_chars: 1200,
        overlap_chars: 150,
        window_chars: 300,
    };
    let multi = brain_chunking::chunk_document(&long_doc, opts).unwrap();
    assert!(multi.len() >= 3);
    assert_eq!(
        brain_chunking::chunk_document(&[0xd800], brain_chunking::Options::default()),
        Err(brain_chunking::InputError::LoneSurrogateInput)
    );

    // 2. brain-docid: SHA-256 over UTF-8 with U+FFFD replacement + 6-hex prefix + normalize_docid.
    let empty_hash = brain_docid::content_hash(&[]);
    assert_eq!(
        empty_hash,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(brain_docid::generate_docid(&[]), "e3b0c4");
    assert_eq!(
        brain_docid::normalize_docid(&u("  \"#abc123\" \u{feff}")),
        u("abc123")
    );

    // 3. brain-ranking: exact bit-level RRF parity with upstream kernel.rs oracle.
    let lists = vec![vec![u("a"), u("x"), u("a")], vec![u("x"), u("a")]];
    let ranked = brain_ranking::fuse(&lists, &[], &brain_ranking::Options::default()).unwrap();
    assert_eq!(
        ranked
            .iter()
            .map(|r| r.first_occurrence)
            .collect::<Vec<_>>(),
        vec![0, 1]
    );
    assert_eq!(
        ranked[0].score.to_bits(),
        (1.0_f64 / 61.0 + 1.0 / 63.0 + 1.0 / 62.0 + 0.05).to_bits()
    );
    assert_eq!(
        ranked[1].score.to_bits(),
        (1.0_f64 / 62.0 + 1.0 / 61.0 + 0.05).to_bits()
    );

    // 4. brain-title-boost: NFD diacritics & stopword/stem parity with upstream kernel.rs oracle.
    assert_eq!(
        brain_title_boost::normalize_for_title_match(&u("CAFÉ cafe\u{301} ĀBCD AİB KÅ")).unwrap(),
        "cafe cafe abcd aib ka"
    );
    assert_eq!(
        brain_title_boost::tokenize_query(&u("para abcd sobre abcd xyz with abcde")).unwrap(),
        vec!["abcd", "abcd", "abcde"]
    );
    assert_eq!(
        brain_title_boost::filename_stem(&u("notes/My-Report.md")).unwrap(),
        "my report"
    );

    // 5. brain-previews: exact 280 UTF-16 unit truncation + ellipsis + printable_sample.
    let exact280 = vec![65u16; 280];
    assert_eq!(brain_previews::truncate_snippet(&exact280).len(), 280);
    let over280 = vec![65u16; 281];
    let trunc = brain_previews::truncate_snippet(&over280);
    assert_eq!(trunc.len(), 281);
    assert_eq!(trunc[280], 0x2026);
    assert_eq!(
        brain_previews::printable_sample(&[65, 0x07, 0x202e, 66]),
        vec![65, 0x3f, 0x3f, 66]
    );
}

#[test]
fn offline_longmemeval_ingest_query_and_recall_at_5_roundtrip() {
    let dir = temp_dir("lme-synth");
    let json_path = dir.join("haystack.json");
    let mem_dir = dir.join("mem");

    // Build a synthetic LongMemEval item including a long multi-chunk session (>3600 chars).
    let long_distractor = format!(
        "Let us discuss classical architecture and structural masonry in detail. {}",
        "Vaulted arches distribute compressive loads evenly across stone piers. ".repeat(70)
    );
    let item = serde_json::json!([{
        "question_id": "synth_q1",
        "question_type": "single-session-user",
        "question": "What degree did I graduate with?",
        "question_date": "2023/05/30 (Tue) 23:40",
        "answer_session_ids": ["answer_grad_1"],
        "haystack_session_ids": ["distractor_arch", "answer_grad_1", "distractor_cooking"],
        "haystack_dates": [
            "2023/05/20 (Sat) 02:21",
            "2023/05/22 (Mon) 14:10",
            "2023/05/25 (Thu) 19:05"
        ],
        "haystack_sessions": [
            [
                {"role": "user", "content": long_distractor},
                {"role": "assistant", "content": "Roman and Gothic vaults solved lateral thrust differently."}
            ],
            [
                {"role": "user", "content": "I am updating my resume after graduating with a Bachelor of Science in Mechanical Engineering."},
                {"role": "assistant", "content": "Congratulations on your Mechanical Engineering degree!"}
            ],
            [
                {"role": "user", "content": "How long should I simmer tomato marinara sauce?"},
                {"role": "assistant", "content": "About 35 to 45 minutes on low heat."}
            ]
        ]
    }]);
    fs::write(&json_path, serde_json::to_string_pretty(&item).unwrap()).unwrap();

    let summary = ingest_lme_file(&json_path, &mem_dir, None, IngestOptions::default()).unwrap();
    assert_eq!(summary.items_processed, 1);
    assert_eq!(summary.sessions_ingested, 3);
    assert_eq!(summary.session_cards_written, 3);
    assert!(
        summary.chunk_cards_written >= 2,
        "long distractor session should produce brain-chunking chunk cards"
    );

    let store = MemoryStore::open_read_only(&mem_dir).unwrap();
    assert!(store.fsck().is_clean());
    let qdate = parse_timestamp("2023/05/30 (Tue) 23:40").unwrap();
    let res = retrieve(&store, "What degree did I graduate with?", qdate, 5);

    assert_eq!(
        res.session_ids.first().map(String::as_str),
        Some("answer_grad_1")
    );
    assert_eq!(
        recall_all_at_5(&["answer_grad_1".to_string()], &res.session_ids),
        1.0
    );
    assert!(!res.context_md.is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn real_longmemeval_s_local_slice_smoke_when_present() {
    let dataset = Path::new("/home/namastex/.cache/alex-bench/datasets/longmemeval_s_cleaned.json");
    if !dataset.exists() {
        // Cleanly skip in CI environments where the 277 MB dataset isn't cached.
        return;
    }

    // Read only the first 3 non-abstention items to keep `cargo test` fast.
    let raw = fs::read_to_string(dataset).expect("read cached longmemeval_s_cleaned.json");
    let all_items: Vec<LmeItem> = serde_json::from_str(&raw).expect("parse LME dataset");
    let slice: Vec<&LmeItem> = all_items
        .iter()
        .filter(|it| !it.question_id.ends_with("_abs") && !it.answer_session_ids.is_empty())
        .take(3)
        .collect();
    assert_eq!(slice.len(), 3);

    for item in slice {
        let dir = temp_dir(&format!("lme-real-{}", item.question_id));
        let mut rw = MemoryStore::open_rw(&dir).unwrap();
        let summary = ingest_lme_items(&mut rw, &[item], IngestOptions::default()).unwrap();
        assert_eq!(summary.sessions_ingested, item.haystack_session_ids.len());
        drop(rw);

        let ro = MemoryStore::open_read_only(&dir).unwrap();
        assert!(ro.fsck().is_clean());
        let qdate = parse_timestamp(&item.question_date).unwrap();
        let res = retrieve(&ro, &item.question, qdate, 5);
        assert!(!res.session_ids.is_empty());
        assert!(res.session_ids.len() <= 5);

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn cli_end_to_end_subcommands_work_and_respect_read_only_seal() {
    use alex_memory::Retrieved;
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_alex-memory");
    let dir = temp_dir("cli-e2e");
    let haystack_path = dir.join("haystack.json");
    let mem_dir = dir.join("mem");

    let item = serde_json::json!({
        "question_id": "cli_q1",
        "question_type": "single-session-user",
        "question": "What instrument do I play?",
        "question_date": "2023/05/30 (Tue) 23:40",
        "answer_session_ids": ["sess_cello"],
        "haystack_session_ids": ["sess_weather", "sess_cello"],
        "haystack_dates": [
            "2023/05/20 (Sat) 09:00",
            "2023/05/24 (Wed) 18:15"
        ],
        "haystack_sessions": [
            [
                {"role": "user", "content": "Will it rain tomorrow morning?"},
                {"role": "assistant", "content": "Expect light showers around 8am."}
            ],
            [
                {"role": "user", "content": "I practiced playing Bach suites on my cello, my favorite musical instrument, for two hours today."},
                {"role": "assistant", "content": "The Bach cello suites are wonderful pieces to play."}
            ]
        ]
    });
    fs::write(&haystack_path, serde_json::to_string_pretty(&item).unwrap()).unwrap();

    // 1. ingest-lme
    let out = Command::new(bin)
        .args([
            "ingest-lme",
            haystack_path.to_str().unwrap(),
            "--out",
            mem_dir.to_str().unwrap(),
        ])
        .output()
        .expect("run ingest-lme");
    assert!(
        out.status.success(),
        "ingest-lme failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. fsck --json
    let out = Command::new(bin)
        .args(["fsck", "--dir", mem_dir.to_str().unwrap(), "--json"])
        .output()
        .expect("run fsck");
    assert!(out.status.success(), "fsck should be clean");

    // 3. query --json
    let out = Command::new(bin)
        .args([
            "query",
            "--dir",
            mem_dir.to_str().unwrap(),
            "--question",
            "What instrument do I play?",
            "--question-date",
            "2023/05/30 (Tue) 23:40",
            "--k",
            "5",
            "--json",
        ])
        .output()
        .expect("run query");
    assert!(
        out.status.success(),
        "query failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let retrieved: Retrieved = serde_json::from_slice(&out.stdout).expect("parse query json");
    assert_eq!(
        retrieved.session_ids.first().map(String::as_str),
        Some("sess_cello")
    );

    // 4. index build --dir ... --embeddings ... --card-ids ... --model-digest ... --dim 8
    //    Pass card IDs in REVERSED order (`[B, A]`) to prove rows stay bound to their declared
    //    card ID rather than silently zipping against sorted store order.
    let store = MemoryStore::open_read_only(&mem_dir).unwrap();
    let mut sorted_ids: Vec<String> = store.active_cards().map(|c| c.id.clone()).collect();
    assert_eq!(sorted_ids.len(), 2);
    sorted_ids.reverse();
    let count = sorted_ids.len();
    let dim: usize = 8;
    let mut emb_bytes = Vec::with_capacity(count * dim * 2);
    for row in 0..count {
        for d in 0..dim {
            let val = if d == row { 1.0f32 } else { 0.0f32 };
            emb_bytes.extend_from_slice(&f32_to_f16(val).to_le_bytes());
        }
    }
    let emb_path = dir.join("emb.f16.bin");
    let ids_path = dir.join("card_ids.txt");
    let axmk_path = dir.join("out.axmk");
    fs::write(&emb_path, &emb_bytes).unwrap();
    fs::write(&ids_path, sorted_ids.join("\n")).unwrap();
    let digest_hex = "a".repeat(64);

    // Raw binary embeddings WITHOUT --card-ids must fail closed.
    let missing_ids = Command::new(bin)
        .args([
            "index",
            "build",
            "--dir",
            mem_dir.to_str().unwrap(),
            "--embeddings",
            emb_path.to_str().unwrap(),
            "--model-digest",
            &digest_hex,
            "--dim",
            "8",
            "--out",
            axmk_path.to_str().unwrap(),
        ])
        .output()
        .expect("run index build without card-ids");
    assert!(
        !missing_ids.status.success(),
        "raw binary index build without --card-ids must fail closed"
    );

    let out = Command::new(bin)
        .args([
            "index",
            "build",
            "--dir",
            mem_dir.to_str().unwrap(),
            "--embeddings",
            emb_path.to_str().unwrap(),
            "--card-ids",
            ids_path.to_str().unwrap(),
            "--model-digest",
            &digest_hex,
            "--dim",
            "8",
            "--out",
            axmk_path.to_str().unwrap(),
        ])
        .output()
        .expect("run index build");
    assert!(
        out.status.success(),
        "index build failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let idx = BruteF16::open(&axmk_path).unwrap();
    assert_eq!(idx.dim(), 8);
    assert_eq!(idx.count(), count as u32);
    let q0 = vec![1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let top0 = idx.search(&q0, 1);
    assert_eq!(top0[0].0, 0);
    assert_eq!(idx.card_id(top0[0].0), Some(sorted_ids[0].as_str()));
    let q1 = vec![0.0, 1.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
    let top1 = idx.search(&q1, 1);
    assert_eq!(top1[0].0, 1);
    assert_eq!(idx.card_id(top1[0].0), Some(sorted_ids[1].as_str()));

    // Self-describing JSONL embeddings also preserve exact card_id binding.
    let jsonl_path = dir.join("emb.jsonl");
    let axmk_jsonl = dir.join("out-jsonl.axmk");
    let jsonl_body = format!(
        "{}\n{}\n",
        serde_json::json!({"card_id": sorted_ids[0], "vector": q0}),
        serde_json::json!({"card_id": sorted_ids[1], "vector": q1}),
    );
    fs::write(&jsonl_path, jsonl_body).unwrap();
    let out_jsonl = Command::new(bin)
        .args([
            "index",
            "build",
            "--dir",
            mem_dir.to_str().unwrap(),
            "--embeddings",
            jsonl_path.to_str().unwrap(),
            "--model-digest",
            &digest_hex,
            "--dim",
            "8",
            "--out",
            axmk_jsonl.to_str().unwrap(),
        ])
        .output()
        .expect("run jsonl index build");
    assert!(
        out_jsonl.status.success(),
        "jsonl index build failed: {}",
        String::from_utf8_lossy(&out_jsonl.stderr)
    );
    let idx_j = BruteF16::open(&axmk_jsonl).unwrap();
    assert_eq!(idx_j.card_id(0), Some(sorted_ids[0].as_str()));
    assert_eq!(idx_j.card_id(1), Some(sorted_ids[1].as_str()));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn chronological_order_applies_before_top_k_and_dedupe_checks_all_keys_atomically() {
    let dir = temp_dir("query-order-dedupe");
    let mut rw = MemoryStore::open_rw(&dir).unwrap();

    // 1. Chronological order before k=1 cutoff:
    //    Older session repeats "orchard" heavily (higher lexical BM25 rank), newer session mentions
    //    "orchard" once. Query "most recent orchard" with k=1 MUST return the newer session.
    let mk_sess = |id: &str, sid: &str, day: u32, body: &str| Card {
        id: id.to_string(),
        kind: CardKind::Session,
        status: CardStatus::Active,
        supersedes: vec![],
        session_id: Some(sid.to_string()),
        observed_at: Instant::from_ymd(2023, 5, day).unwrap(),
        valid_from: Instant::from_ymd(2023, 5, day).unwrap(),
        valid_to: None,
        entities: vec!["orchard".to_string()],
        about: vec![],
        follows: vec![],
        derived_from: vec![],
        polarity: None,
        title: Some("Orchard visit".to_string()),
        body: body.to_string(),
    };

    rw.put_card(mk_sess(
        "c-orchard-old",
        "sess_old",
        5,
        "Visited the apple orchard orchard orchard orchard and picked orchard baskets.\n",
    ))
    .unwrap();
    rw.put_card(mk_sess(
        "c-orchard-new",
        "sess_new",
        25,
        "Stopped by the orchard briefly.\n",
    ))
    .unwrap();
    drop(rw);

    let ro = MemoryStore::open_read_only(&dir).unwrap();
    let qdate = Instant::from_ymd(2023, 5, 30).unwrap();
    let res = retrieve(&ro, "most recent orchard", qdate, 1);
    assert_eq!(res.card_ids, vec!["c-orchard-new".to_string()]);
    assert_eq!(res.session_ids, vec!["sess_new".to_string()]);
    let _ = fs::remove_dir_all(&dir);

    // 2. Deduplication must NOT record body_hash for a card rejected by the per-session check:
    //    Rank order: sess_a chunk 1 (body X) > sess_a chunk 2 (body Y, skipped because sess_a
    //    already taken) > sess_b (body Y, MUST still be selected!).
    let dir2 = temp_dir("query-dedupe-atomic");
    let mut rw2 = MemoryStore::open_rw(&dir2).unwrap();
    rw2.put_card(mk_sess(
        "c-a1",
        "sess_a",
        10,
        "cobalt cobalt cobalt cobalt telescope primary observation.\n",
    ))
    .unwrap();
    rw2.put_card(mk_sess(
        "c-a2",
        "sess_a",
        11,
        "cobalt telescope secondary shared note.\n",
    ))
    .unwrap();
    rw2.put_card(mk_sess(
        "c-b1",
        "sess_b",
        12,
        "cobalt telescope secondary shared note.\n",
    ))
    .unwrap();
    drop(rw2);

    let ro2 = MemoryStore::open_read_only(&dir2).unwrap();
    let res2 = retrieve(&ro2, "cobalt telescope", qdate, 2);
    assert_eq!(res2.card_ids.len(), 2);
    assert!(res2.card_ids.contains(&"c-a1".to_string()));
    assert!(
        res2.card_ids.contains(&"c-b1".to_string()),
        "sess_b card with body Y must not be poisoned by rejected sess_a chunk 2; got {:?}",
        res2.card_ids
    );
    let _ = fs::remove_dir_all(&dir2);
}
