//! CLI entrypoint for `alex-memory`:
//! - `alex-memory ingest-lme <haystack.json> --out <memory_dir> [--question-id <id>]`
//! - `alex-memory query --dir <memory_dir> --question <text> --question-date <date> [--k 10] [--json]`
//! - `alex-memory fsck --dir <memory_dir> [--repair] [--json]`
//! - `alex-memory index build --dir <memory_dir> --embeddings <f16.bin> --model-digest <hex> [--dim 256] [--out <path>]`

use alex_memory::{
    IngestOptions, MemoryStore, fsck_dir, ingest_lme_file, parse_model_digest_hex, parse_timestamp,
    retrieve, write_axmk_f16_raw,
};
use anyhow::{Context, Result, bail};
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

fn print_help() {
    println!(
        "alex-memory — Zero-Postgres local knowledge & episodic memory CLI\n\n\
USAGE:\n\
  alex-memory ingest-lme <haystack.json> --out <memory_dir> [--question-id <id>]\n\
  alex-memory query --dir <memory_dir> --question <text> --question-date <iso|lme> [--k 10] [--json]\n\
  alex-memory fsck --dir <memory_dir> [--repair] [--json]\n\
  alex-memory index build --dir <memory_dir> --embeddings <f16.bin> --model-digest <hex> [--dim 256] [--out <path>]\n"
    );
}

fn next_arg(args: &[String], idx: &mut usize, flag: &str) -> Result<String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .with_context(|| format!("{flag} requires a value"))
}

fn run_ingest_lme(args: &[String]) -> Result<ExitCode> {
    let mut haystack_path: Option<PathBuf> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut question_id: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(ExitCode::SUCCESS);
            }
            "--out" => out_dir = Some(PathBuf::from(next_arg(args, &mut i, "--out")?)),
            "--question-id" => question_id = Some(next_arg(args, &mut i, "--question-id")?),
            other if other.starts_with('-') => {
                bail!("unknown flag `{other}` for `ingest-lme`");
            }
            pos => {
                if haystack_path.is_some() {
                    bail!("unexpected extra positional argument `{pos}`");
                }
                haystack_path = Some(PathBuf::from(pos));
            }
        }
        i += 1;
    }

    let haystack = haystack_path
        .context("usage: alex-memory ingest-lme <haystack.json> --out <memory_dir>")?;
    let out = out_dir.context("missing --out <memory_dir>")?;
    let summary = ingest_lme_file(
        haystack,
        out,
        question_id.as_deref(),
        IngestOptions::default(),
    )?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(ExitCode::SUCCESS)
}

fn run_query(args: &[String]) -> Result<ExitCode> {
    let mut dir: Option<PathBuf> = None;
    let mut question: Option<String> = None;
    let mut question_date: Option<String> = None;
    let mut k: usize = 10;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(ExitCode::SUCCESS);
            }
            "--dir" => dir = Some(PathBuf::from(next_arg(args, &mut i, "--dir")?)),
            "--question" => question = Some(next_arg(args, &mut i, "--question")?),
            "--question-date" => question_date = Some(next_arg(args, &mut i, "--question-date")?),
            "--k" => {
                let raw = next_arg(args, &mut i, "--k")?;
                k = raw
                    .parse::<usize>()
                    .with_context(|| format!("invalid --k value `{raw}`"))?;
            }
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}` for `query`"),
        }
        i += 1;
    }

    let dir = dir.context("missing --dir <memory_dir>")?;
    let question = question.context("missing --question <text>")?;
    let qdate_str = question_date.context("missing --question-date <iso|lme>")?;
    let qdate = parse_timestamp(&qdate_str)?;

    // Strictly open read-only: zero disk write path at type level.
    let store = MemoryStore::open_read_only(&dir)?;
    let result = retrieve(&store, &question, qdate, k);

    if as_json {
        println!("{}", serde_json::to_string_pretty(&result)?);
    } else {
        println!("cards: {}", result.card_ids.join(", "));
        println!("sessions: {}", result.session_ids.join(", "));
        println!("\n{}", result.context_md);
    }
    Ok(ExitCode::SUCCESS)
}

fn run_fsck(args: &[String]) -> Result<ExitCode> {
    let mut dir: Option<PathBuf> = None;
    let mut repair = false;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(ExitCode::SUCCESS);
            }
            "--dir" => dir = Some(PathBuf::from(next_arg(args, &mut i, "--dir")?)),
            "--repair" => repair = true,
            "--json" => as_json = true,
            other => bail!("unknown flag `{other}` for `fsck`"),
        }
        i += 1;
    }

    let dir = dir.context("missing --dir <memory_dir>")?;
    let report = if repair {
        let mut store = MemoryStore::open_rw(&dir)?;
        store.repair()?
    } else {
        fsck_dir(&dir)?
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!(
            "fsck: scanned={} parse_errors={} dag_issues={} repaired={}",
            report.cards_scanned,
            report.parse_errors.len(),
            report.dag_issues.len(),
            report.repaired_cards.len()
        );
        for err in &report.parse_errors {
            eprintln!("  PARSE ERROR {}: {}", err.path, err.error);
        }
        for issue in &report.dag_issues {
            eprintln!("  DAG ISSUE: {issue}");
        }
    }

    if report.is_clean() {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

fn run_index(args: &[String]) -> Result<ExitCode> {
    let Some(sub) = args.first().map(String::as_str) else {
        bail!(
            "usage: alex-memory index build --dir <memory_dir> --embeddings <f16.bin> --model-digest <hex>"
        );
    };
    if sub != "build" {
        bail!("unknown `index` subcommand `{sub}` (expected: build)");
    }

    let mut dir: Option<PathBuf> = None;
    let mut embeddings_path: Option<PathBuf> = None;
    let mut model_digest_hex: Option<String> = None;
    let mut dim: u16 = 256;
    let mut out_path: Option<PathBuf> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(ExitCode::SUCCESS);
            }
            "--dir" => dir = Some(PathBuf::from(next_arg(args, &mut i, "--dir")?)),
            "--embeddings" => {
                embeddings_path = Some(PathBuf::from(next_arg(args, &mut i, "--embeddings")?))
            }
            "--model-digest" => model_digest_hex = Some(next_arg(args, &mut i, "--model-digest")?),
            "--dim" => {
                let raw = next_arg(args, &mut i, "--dim")?;
                dim = raw
                    .parse::<u16>()
                    .with_context(|| format!("invalid --dim `{raw}`"))?;
            }
            "--out" => out_path = Some(PathBuf::from(next_arg(args, &mut i, "--out")?)),
            other => bail!("unknown flag `{other}` for `index build`"),
        }
        i += 1;
    }

    let dir = dir.context("missing --dir <memory_dir>")?;
    let emb_path = embeddings_path.context("missing --embeddings <f16.bin>")?;
    let digest_hex = model_digest_hex.context("missing --model-digest <hex>")?;
    let digest = parse_model_digest_hex(&digest_hex)?;

    let store = MemoryStore::open_read_only(&dir)?;
    let card_ids: Vec<String> = store.active_cards().map(|c| c.id.clone()).collect();
    let card_id_refs: Vec<&str> = card_ids.iter().map(String::as_str).collect();

    let raw_bytes = fs::read(&emb_path)
        .with_context(|| format!("reading embeddings {}", emb_path.display()))?;
    if !raw_bytes.len().is_multiple_of(2) {
        bail!(
            "embeddings file length ({}) must be a multiple of 2 bytes (f16)",
            raw_bytes.len()
        );
    }
    let f16_words: Vec<u16> = raw_bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();

    let target = out_path.unwrap_or_else(|| dir.join("index.axmk"));
    write_axmk_f16_raw(&target, dim, digest, &card_id_refs, &f16_words)?;
    println!(
        "{{\"status\":\"ok\",\"path\":{},\"rows\":{},\"dim\":{}}}",
        serde_json::to_string(&target.display().to_string())?,
        card_ids.len(),
        dim
    );
    Ok(ExitCode::SUCCESS)
}

fn dispatch() -> Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        print_help();
        return Ok(ExitCode::SUCCESS);
    };
    match cmd {
        "-h" | "--help" | "help" => {
            print_help();
            Ok(ExitCode::SUCCESS)
        }
        "ingest-lme" => run_ingest_lme(&args[1..]),
        "query" => run_query(&args[1..]),
        "fsck" => run_fsck(&args[1..]),
        "index" => run_index(&args[1..]),
        other => bail!("unknown command `{other}` (expected: ingest-lme | query | fsck | index)"),
    }
}

fn main() -> ExitCode {
    match dispatch() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
