use alex_memory::{
    Card, CardKind, CardStatus, DagIssue, Instant, MemoryStore, Polarity, SupersedeFault, fsck_dir,
    preferences_for, retrieve,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

fn temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "alex-memory-crash-{tag}-{}-{n}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn snapshot_tree(root: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    fn walk(base: &Path, cur: &Path, out: &mut BTreeMap<String, String>) {
        let mut entries: Vec<_> = fs::read_dir(cur)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        entries.sort();
        for p in entries {
            if p.is_dir() {
                walk(base, &p, out);
            } else {
                let rel = p.strip_prefix(base).unwrap().to_string_lossy().to_string();
                let bytes = fs::read(&p).unwrap();
                let digest = format!("{:x}", Sha256::digest(&bytes));
                out.insert(rel, digest);
            }
        }
    }
    walk(root, root, &mut out);
    out
}

fn pref_card(id: &str, body: &str, day: u32, supersedes: Vec<&str>) -> Card {
    let t = Instant::from_ymd(2023, 5, day).unwrap();
    Card {
        id: id.to_string(),
        kind: CardKind::Preference,
        status: CardStatus::Active,
        supersedes: supersedes.into_iter().map(String::from).collect(),
        session_id: Some(format!("sess_{day}")),
        observed_at: t,
        valid_from: t,
        valid_to: None,
        entities: vec!["user".to_string(), "coffee".to_string()],
        about: vec!["e-coffee".to_string()],
        follows: vec![],
        derived_from: vec![],
        polarity: Some(Polarity::Like),
        title: Some("Coffee preference".to_string()),
        body: body.to_string(),
    }
}

#[test]
fn fault_between_supersession_steps_preserves_loader_view_and_repairs_cleanly() {
    let dir = temp_dir("step1-crash");
    let mut rw = MemoryStore::open_rw(&dir).unwrap();

    let v1 = pref_card("c-coffee-v1", "User likes whole-milk lattes.\n", 10, vec![]);
    rw.put_card(v1).unwrap();
    assert!(rw.fsck().is_clean());

    // Inject crash immediately after Step 1 (new card written, old card NOT updated).
    let v2 = pref_card(
        "c-coffee-v2",
        "User now prefers oat-milk flat whites over lattes.\n",
        20,
        vec!["c-coffee-v1"],
    );
    let err = rw
        .supersede_with_fault("c-coffee-v1", v2, SupersedeFault::AfterStep1)
        .expect_err("injected fault must return error");
    assert!(err.to_string().contains("injected fault"));

    // Verify raw disk state: c-coffee-v1 STILL has `status: active`, c-coffee-v2 has `supersedes: [c-coffee-v1]`.
    let raw_v1 = fs::read_to_string(dir.join("cards/c-coffee-v1.md")).unwrap();
    assert!(raw_v1.contains("status: active"));
    let raw_v2 = fs::read_to_string(dir.join("cards/c-coffee-v2.md")).unwrap();
    assert!(raw_v2.contains("supersedes: [c-coffee-v1]"));

    // Snapshot disk BEFORE opening read-only & auditing to verify zero writes.
    let before_ro = snapshot_tree(&dir);

    // Loader MUST trust `supersedes` as source of truth: v1 is ALREADY superseded!
    let ro = MemoryStore::open_read_only(&dir).unwrap();
    assert!(!ro.is_active("c-coffee-v1"));
    assert_eq!(
        ro.effective_status("c-coffee-v1"),
        Some(&CardStatus::SupersededBy("c-coffee-v2".to_string()))
    );
    assert!(ro.is_active("c-coffee-v2"));
    assert_eq!(
        ro.effective_status("c-coffee-v2"),
        Some(&CardStatus::Active)
    );

    // Queries & preferences_for must return ONLY v2, never stale v1.
    let prefs = preferences_for(&ro, &["coffee".to_string()]);
    assert_eq!(prefs, vec!["c-coffee-v2".to_string()]);
    let qdate = Instant::from_ymd(2023, 5, 30).unwrap();
    let res = retrieve(&ro, "What coffee do I prefer?", qdate, 5);
    assert!(res.card_ids.contains(&"c-coffee-v2".to_string()));
    assert!(!res.card_ids.contains(&"c-coffee-v1".to_string()));

    // Read-only fsck detects the single repairable StatusMismatch without mutating disk.
    let report = fsck_dir(&dir).unwrap();
    assert!(!report.is_clean());
    assert!(!report.has_unrepairable());
    assert_eq!(report.dag_issues.len(), 1);
    assert_eq!(
        report.dag_issues[0],
        DagIssue::StatusMismatch {
            card_id: "c-coffee-v1".to_string(),
            disk_status: CardStatus::Active,
            expected_status: CardStatus::SupersededBy("c-coffee-v2".to_string()),
        }
    );

    // Disk must be 100% unmodified throughout open_read_only + query + fsck_dir.
    assert_eq!(snapshot_tree(&dir), before_ro);

    // Now run `fsck --repair` (`MemoryStore::open_rw` -> `repair()`) and prove convergence.
    let mut rw2 = MemoryStore::open_rw(&dir).unwrap();
    let repaired = rw2.repair().unwrap();
    assert!(repaired.is_clean());
    assert_eq!(repaired.repaired_cards, vec!["c-coffee-v1".to_string()]);

    let raw_v1_after = fs::read_to_string(dir.join("cards/c-coffee-v1.md")).unwrap();
    assert!(raw_v1_after.contains("status: superseded_by:c-coffee-v2"));
    assert!(fsck_dir(&dir).unwrap().is_clean());

    // Continue chaining v2 -> v3 after repair and verify clean state.
    let v3 = pref_card(
        "c-coffee-v3",
        "User switched to espresso tonic.\n",
        25,
        vec!["c-coffee-v2"],
    );
    rw2.supersede("c-coffee-v2", v3).unwrap();
    assert!(fsck_dir(&dir).unwrap().is_clean());

    let ro_final = MemoryStore::open_read_only(&dir).unwrap();
    assert_eq!(
        preferences_for(&ro_final, &["coffee".to_string()]),
        vec!["c-coffee-v3".to_string()]
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn open_read_only_write_seal_holds_on_empty_and_populated_dirs() {
    let dir = temp_dir("ro-seal");
    let before_empty = snapshot_tree(&dir);
    let empty_store = MemoryStore::open_read_only(&dir).unwrap();
    assert_eq!(empty_store.card_count(), 0);
    let qdate = Instant::from_ymd(2023, 5, 30).unwrap();
    let empty_res = retrieve(&empty_store, "anything", qdate, 5);
    assert!(empty_res.card_ids.is_empty());
    assert!(empty_res.session_ids.is_empty());
    assert_eq!(snapshot_tree(&dir), before_empty);

    // Populate in rw mode, then snapshot and hammer read-only APIs.
    let mut rw = MemoryStore::open_rw(&dir).unwrap();
    rw.put_card(pref_card("c-p1", "Prefers dark roast.\n", 15, vec![]))
        .unwrap();
    drop(rw);

    let before_pop = snapshot_tree(&dir);
    let ro = MemoryStore::open_read_only(&dir).unwrap();
    let _ = retrieve(&ro, "dark roast coffee", qdate, 5);
    let _ = preferences_for(&ro, &["coffee".to_string()]);
    let _ = ro.fsck();
    let _ = fsck_dir(&dir).unwrap();
    assert_eq!(snapshot_tree(&dir), before_pop);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn structural_corruption_and_unknown_keys_fail_closed() {
    // 1. Unknown front-matter key
    let dir1 = temp_dir("bad-key");
    let mut rw = MemoryStore::open_rw(&dir1).unwrap();
    rw.put_card(pref_card("c-ok", "Valid card.\n", 10, vec![]))
        .unwrap();
    drop(rw);
    let bad_path = dir1.join("cards/c-ok.md");
    let bad_text =
        fs::read_to_string(&bad_path)
            .unwrap()
            .replacen("---\n", "---\nrogue_field: oops\n", 1);
    fs::write(&bad_path, bad_text).unwrap();

    let rep = fsck_dir(&dir1).unwrap();
    assert!(!rep.is_clean());
    assert!(rep.has_unrepairable());
    assert_eq!(rep.parse_errors.len(), 1);
    assert!(MemoryStore::open_read_only(&dir1).is_err());
    let _ = fs::remove_dir_all(&dir1);

    // 2. Manual fork injected on disk fails closed
    let dir2 = temp_dir("disk-fork");
    let mut rw2 = MemoryStore::open_rw(&dir2).unwrap();
    rw2.put_card(pref_card("c-base", "Base.\n", 10, vec![]))
        .unwrap();
    rw2.supersede(
        "c-base",
        pref_card("c-b1", "Branch 1.\n", 12, vec!["c-base"]),
    )
    .unwrap();
    drop(rw2);
    // Inject conflicting second superseder directly on disk.
    let fork_card = pref_card("c-b2", "Branch 2.\n", 13, vec!["c-base"]);
    fs::write(dir2.join("cards/c-b2.md"), fork_card.to_markdown()).unwrap();

    let rep2 = fsck_dir(&dir2).unwrap();
    assert!(rep2.has_unrepairable());
    assert!(
        rep2.dag_issues
            .iter()
            .any(|i| matches!(i, DagIssue::SupersessionFork { .. }))
    );
    assert!(MemoryStore::open_read_only(&dir2).is_err());
    let _ = fs::remove_dir_all(&dir2);

    // 3. Manual cycle injected on disk fails closed
    let dir3 = temp_dir("disk-cycle");
    fs::create_dir_all(dir3.join("cards")).unwrap();
    let mut c1 = pref_card("c-1", "One.\n", 10, vec![]);
    c1.follows = vec!["c-2".to_string()];
    let mut c2 = pref_card("c-2", "Two.\n", 11, vec![]);
    c2.follows = vec!["c-1".to_string()];
    fs::write(dir3.join("cards/c-1.md"), c1.to_markdown()).unwrap();
    fs::write(dir3.join("cards/c-2.md"), c2.to_markdown()).unwrap();

    let rep3 = fsck_dir(&dir3).unwrap();
    assert!(rep3.has_unrepairable());
    assert!(
        rep3.dag_issues
            .iter()
            .any(|i| matches!(i, DagIssue::Cycle { .. }))
    );
    assert!(MemoryStore::open_read_only(&dir3).is_err());
    let _ = fs::remove_dir_all(&dir3);
}

#[test]
fn card_validation_blocks_dot_ids_and_invalid_intervals_before_disk_write() {
    let dir = temp_dir("card-prewrite-guards");
    let mut rw = MemoryStore::open_rw(&dir).unwrap();
    rw.put_card(pref_card("c-v1", "Original.\n", 10, vec![]))
        .unwrap();

    // 1. Leading-dot card IDs would be ignored by the loader on reopen and must be rejected.
    let dot_put = pref_card(".hidden", "Hidden.\n", 11, vec![]);
    assert!(rw.put_card(dot_put).is_err());
    assert!(!dir.join("cards/.hidden.md").exists());

    let dot_sup = pref_card(".v2", "Hidden superseder.\n", 12, vec!["c-v1"]);
    assert!(rw.supersede("c-v1", dot_sup).is_err());
    assert!(rw.is_active("c-v1"));
    assert!(fsck_dir(&dir).unwrap().is_clean());

    // 2. Inverted validity interval (`valid_to < valid_from`) must be rejected pre-write in
    //    both `put_card` and `supersede` so the store never writes an unreloadable card.
    let mut bad_put = pref_card("c-bad-interval", "Bad interval.\n", 15, vec![]);
    bad_put.valid_to = Some(Instant::from_ymd(2023, 5, 10).unwrap());
    assert!(rw.put_card(bad_put).is_err());
    assert!(!dir.join("cards/c-bad-interval.md").exists());

    let mut bad_sup = pref_card("c-bad-sup", "Bad sup interval.\n", 15, vec!["c-v1"]);
    bad_sup.valid_to = Some(Instant::from_ymd(2023, 5, 14).unwrap());
    assert!(rw.supersede("c-v1", bad_sup).is_err());
    assert!(rw.is_active("c-v1"));
    assert!(MemoryStore::open_read_only(&dir).is_ok());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn writer_consistency_after_step1_fault_and_stale_concurrent_handle_fork_prevention() {
    // 1. Same writer after Step-1 fault must refuse a second supersession of `c-v1`.
    let dir1 = temp_dir("step1-same-handle");
    let mut rw = MemoryStore::open_rw(&dir1).unwrap();
    rw.put_card(pref_card("c-v1", "Initial.\n", 10, vec![]))
        .unwrap();

    let v2 = pref_card("c-v2", "First update.\n", 15, vec!["c-v1"]);
    assert!(
        rw.supersede_with_fault("c-v1", v2, SupersedeFault::AfterStep1)
            .is_err()
    );
    // Materialized status on c-v1 remains Active (Step 2 did not run), yet effective status
    // already reflects c-v2 so a follow-up supersession on this handle cannot fork.
    assert_eq!(rw.get("c-v1").unwrap().status, CardStatus::Active);
    assert_eq!(
        rw.effective_status("c-v1"),
        Some(&CardStatus::SupersededBy("c-v2".to_string()))
    );
    let v3 = pref_card("c-v3", "Competing branch.\n", 16, vec!["c-v1"]);
    assert!(rw.supersede("c-v1", v3).is_err());
    assert!(!dir1.join("cards/c-v3.md").exists());
    assert!(MemoryStore::open_read_only(&dir1).is_ok());
    let _ = fs::remove_dir_all(&dir1);

    // 2. Two open read-write handles: handle 2 supersedes c-v1; stale handle 1 must reload
    //    under lock and refuse to fork c-v1 with c-v3.
    let dir2 = temp_dir("stale-handle-fork");
    let mut rw1 = MemoryStore::open_rw(&dir2).unwrap();
    rw1.put_card(pref_card("c-v1", "Base.\n", 10, vec![]))
        .unwrap();
    let mut rw2 = MemoryStore::open_rw(&dir2).unwrap();

    rw2.supersede("c-v1", pref_card("c-v2", "Winner.\n", 12, vec!["c-v1"]))
        .unwrap();
    let err = rw1
        .supersede("c-v1", pref_card("c-v3", "Stale fork.\n", 13, vec!["c-v1"]))
        .expect_err("stale handle must not fork supersession chain");
    assert!(err.to_string().contains("already superseded"));
    assert!(!dir2.join("cards/c-v3.md").exists());
    assert!(fsck_dir(&dir2).unwrap().is_clean());
    let _ = fs::remove_dir_all(&dir2);
}

#[test]
fn flat_store_repair_preserves_layout_and_disk_edits() {
    // 1. Flat directory layout (cards directly in root, no `cards/` subdir) with a repairable
    //    status mismatch must be repaired in place without creating an empty `cards/` subdir.
    let dir_flat = temp_dir("flat-repair");
    let v1 = pref_card("c-flat-1", "Original flat body.\n", 10, vec![]);
    let v2 = pref_card("c-flat-2", "Updated flat body.\n", 15, vec!["c-flat-1"]);
    fs::write(dir_flat.join("c-flat-1.md"), v1.to_markdown()).unwrap();
    fs::write(dir_flat.join("c-flat-2.md"), v2.to_markdown()).unwrap();

    let pre = fsck_dir(&dir_flat).unwrap();
    assert!(!pre.is_clean());
    assert!(!pre.has_unrepairable());

    let mut rw_flat = MemoryStore::open_rw(&dir_flat).unwrap();
    assert!(!dir_flat.join("cards").exists());
    let rep = rw_flat.repair().unwrap();
    assert!(rep.is_clean());
    assert_eq!(rep.repaired_cards, vec!["c-flat-1".to_string()]);
    assert!(!dir_flat.join("cards").exists());

    let ro_flat = MemoryStore::open_read_only(&dir_flat).unwrap();
    assert_eq!(ro_flat.card_count(), 2);
    assert!(fsck_dir(&dir_flat).unwrap().is_clean());
    let _ = fs::remove_dir_all(&dir_flat);

    // 2. Repair must operate on the freshly audited disk card version rather than overwriting
    //    concurrent body edits with a handle's stale cached card.
    let dir_edit = temp_dir("repair-fresh-disk");
    let mut stale_rw = MemoryStore::open_rw(&dir_edit).unwrap();
    stale_rw
        .put_card(pref_card("c-doc-1", "Stale cached body.\n", 10, vec![]))
        .unwrap();

    // Another handle updates c-doc-1's body and leaves a Step-1 supersession mismatch on disk.
    let mut fresh_rw = MemoryStore::open_rw(&dir_edit).unwrap();
    fresh_rw
        .put_card(pref_card("c-doc-1", "Freshly edited body.\n", 10, vec![]))
        .unwrap();
    let _ = fresh_rw.supersede_with_fault(
        "c-doc-1",
        pref_card("c-doc-2", "New head.\n", 20, vec!["c-doc-1"]),
        SupersedeFault::AfterStep1,
    );

    let rep = stale_rw.repair().unwrap();
    assert!(rep.is_clean());
    assert_eq!(rep.repaired_cards, vec!["c-doc-1".to_string()]);

    let on_disk = fs::read_to_string(dir_edit.join("cards/c-doc-1.md")).unwrap();
    assert!(
        on_disk.contains("Freshly edited body."),
        "repair must preserve freshly edited body on disk, got:\n{on_disk}"
    );
    assert!(on_disk.contains("status: superseded_by:c-doc-2"));
    assert_eq!(
        stale_rw.get("c-doc-1").unwrap().body,
        "Freshly edited body.\n"
    );
    let _ = fs::remove_dir_all(&dir_edit);
}
