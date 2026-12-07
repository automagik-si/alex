#!/usr/bin/env python3
"""100% Data-Driven, Zero-Hardcoded-Word-List Final-Answer Slop Scorer for Alex-Bench.

Mandate:
  "Humans don't deserve slop — and hardcoded buzzword lists are themselves slop."

Measures final-answer naturalness strictly from tokens, information theory, and
statistical divergence against pre-2022 human reference corpora:
  1. Pre-2022 human reference corpus divergence (Monroe et al. 2008 Informative
     Dirichlet Prior Log-Odds z-score + Laplace-smoothed KL divergence, matching
     slop-forensics methodology — zero hand-curated word lists).
  2. Language-agnostic cross-prompt opening bigram Shannon entropy & opener
     collapse (catches sycophantic/template openers in any language from data).
  3. Language-agnostic cross-prompt trigram/4-gram template reuse & Distinct-2/3
     lexical diversity deficit (catches boilerplate clichés in any language).
  4. Token/punctuation/formatting density vs pre-2022 human baselines (em-dashes,
     headings, bold-bullets, exclamations per 1k prose tokens) + Unicode script
     leak rate (strictly post-</think>, excluding fenced & inline code spans).

Zero external dependencies (pure Python 3.10+ stdlib).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

SPEC_PATH = Path(__file__).resolve().parent / "final-answer-slop-spec.json"

_FENCE_OPEN_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})([^\n]*)$")
_INLINE_CODE_RE = re.compile(r"`[^`\n]+`")
_WORD_RE = re.compile(r"[A-Za-zÀ-ÖØ-öø-ÿ0-9]+(?:['’-][A-Za-zÀ-ÖØ-öø-ÿ0-9]+)*")
_EM_DASH_RE = re.compile(r"—|(?<=\s)–(?=\s)|(?<=\s)--(?=\s)")
_HEADING_RE = re.compile(r"(?m)^[ \t]*#{2,6}\s+\S")
_BOLD_BULLET_RE = re.compile(r"(?m)^[ \t]*(?:[-*+]|\d+\.)\s+\*\*[^*\n]{2,60}\*\*(?:\s*[:—–-]|\s+\S|$)")
_EXCLAMATION_RE = re.compile(r"!")

# Pure Unicode script-block check for unexpected scripts inside Latin-script final answers
_NON_LATIN_SCRIPT_RE = re.compile(
    r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uac00-\ud7af\u0400-\u04ff]"
)
_LATIN_LANGUAGES = {"latin", "en", "en-us", "en-gb", "pt", "pt-br", "pt-pt", "es", "fr", "de", "it"}


def load_spec(spec_path: Path = SPEC_PATH) -> dict[str, Any]:
    return json.loads(spec_path.read_text(encoding="utf-8"))


def spec_sha256(spec_path: Path = SPEC_PATH) -> str:
    return hashlib.sha256(spec_path.read_bytes()).hexdigest()


def _fenced_code_ranges(text: str) -> list[tuple[int, int]]:
    """Return sorted (start, end) spans of CommonMark fenced code blocks (matching delimiter char & >= length)."""
    ranges: list[tuple[int, int]] = []
    open_start: int | None = None
    open_char = ""
    open_len = 0
    offset = 0
    for line in text.splitlines(keepends=True):
        stripped = line.rstrip("\r\n")
        if open_start is None:
            m = _FENCE_OPEN_RE.match(stripped)
            if m:
                fence = m.group(1)
                info = m.group(2)
                # CommonMark: backtick info strings cannot contain backticks
                if fence[0] == "`" and "`" in info:
                    offset += len(line)
                    continue
                open_start = offset
                open_char = fence[0]
                open_len = len(fence)
        else:
            close_candidate = stripped.strip()
            if (
                len(close_candidate) >= open_len
                and set(close_candidate) == {open_char}
            ):
                ranges.append((open_start, offset + len(line)))
                open_start = None
        offset += len(line)
    if open_start is not None:
        ranges.append((open_start, len(text)))
    return ranges


def _code_span_ranges(text: str) -> list[tuple[int, int]]:
    """Return sorted character intervals covered by fenced code blocks or inline code spans."""
    ranges = _fenced_code_ranges(text)
    for m in _INLINE_CODE_RE.finditer(text):
        s, e = m.span()
        if not any(fs <= s and e <= fe for fs, fe in ranges):
            ranges.append((s, e))
    ranges.sort()
    return ranges


def _inside_ranges(pos: int, ranges: list[tuple[int, int]]) -> bool:
    return any(s <= pos < e for s, e in ranges)


def strip_thinking_blocks(text: str, tags: Iterable[str] = ("think", "thought", "reasoning")) -> str:
    """Return strictly the user-facing final answer after removing thinking blocks.

    Ignores literal `<think>` / `</think>` mentions inside fenced code blocks or inline
    backticks (both outside and inside reasoning blocks) so coding answers discussing
    reasoning tags are never truncated or mis-split.
    """
    cleaned = text or ""
    for tag in tags:
        escaped = re.escape(tag)
        # 1. Remove complete <tag>...</tag> blocks where BOTH opening and closing tags are outside code spans
        code_ranges = _code_span_ranges(cleaned)
        open_re = re.compile(rf"(?is)<{escaped}\b[^>]*>")
        close_re = re.compile(rf"(?is)</{escaped}\s*>")
        pieces: list[str] = []
        cursor = 0
        pos = 0
        while True:
            om = open_re.search(cleaned, pos)
            if not om:
                break
            if _inside_ranges(om.start(), code_ranges):
                pos = om.end()
                continue
            # Find first matching closing tag outside code spans
            cm = None
            cpos = om.end()
            while True:
                cand = close_re.search(cleaned, cpos)
                if not cand:
                    break
                if not _inside_ranges(cand.start(), code_ranges):
                    cm = cand
                    break
                cpos = cand.end()
            if cm is None:
                # Unclosed <tag>... outside code spans -> strip to end
                pieces.append(cleaned[cursor : om.start()])
                cursor = len(cleaned)
                break
            pieces.append(cleaned[cursor : om.start()])
            cursor = cm.end()
            pos = cm.end()
        if cursor:
            pieces.append(cleaned[cursor:])
            cleaned = "".join(pieces)

        # 2. If engine stripped opening <tag> and left leading "... </tag>", drop through the
        #    first non-code closing </tag> (preserving any later mentions in the final answer).
        code_ranges = _code_span_ranges(cleaned)
        for m in close_re.finditer(cleaned):
            if not _inside_ranges(m.start(), code_ranges):
                cleaned = cleaned[m.end() :]
                break
    return cleaned.strip()


def extract_prose_text(final_answer: str, *, exclude_fenced: bool = True, exclude_inline: bool = True) -> str:
    """Remove fenced/inline code spans so prose statistics never false-positive on code."""
    text = final_answer
    if exclude_fenced:
        fenced = _fenced_code_ranges(text)
        if fenced:
            parts: list[str] = []
            cur = 0
            for s, e in fenced:
                parts.append(text[cur:s])
                parts.append("\n")
                cur = e
            parts.append(text[cur:])
            text = "".join(parts)
    if exclude_inline:
        text = _INLINE_CODE_RE.sub(" ", text)
    return text.strip()


def tokenize_prose(prose: str) -> list[str]:
    """Lowercase Unicode word tokens for language-agnostic n-gram & frequency statistics."""
    return [w.lower() for w in _WORD_RE.findall(prose)]


def build_reference_profile(
    human_texts: Iterable[str],
    *,
    corpus_id: str,
    language: str,
    pre_2022_verified: bool = True,
    max_vocab: int = 50000,
) -> dict[str, Any]:
    """Build an empirical pre-2022 human reference frequency profile purely from data."""
    unigrams: Counter[str] = Counter()
    total_docs = 0
    total_tokens = 0
    for raw in human_texts:
        toks = tokenize_prose(extract_prose_text(str(raw)))
        if not toks:
            continue
        total_docs += 1
        total_tokens += len(toks)
        unigrams.update(toks)

    top_counts = dict(unigrams.most_common(max_vocab))
    payload = {
        "schema_version": "1.0",
        "corpus_id": corpus_id,
        "language": language,
        "pre_2022_verified": bool(pre_2022_verified),
        "documents": total_docs,
        "total_tokens": total_tokens,
        "vocab_size": len(top_counts),
        "unigram_counts": top_counts,
    }
    digest = hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    payload["profile_sha256"] = digest
    return payload


def compute_reference_divergence(
    model_tokens: list[str],
    reference_profile: dict[str, Any],
    *,
    alpha: float = 1.0,
    z_threshold: float = 3.0,
    min_model_count: int = 3,
) -> dict[str, Any]:
    """Compute Laplace-smoothed KL divergence and Monroe et al. (2008) log-odds over-representation.

    Purely statistical comparison against an empirical pre-2022 human token distribution —
    zero hardcoded word lists.
    """
    n_model = len(model_tokens)
    ref_counts_raw = reference_profile.get("unigram_counts") or {}
    ref_total = int(reference_profile.get("total_tokens") or sum(int(v) for v in ref_counts_raw.values()))
    if n_model == 0 or ref_total <= 0 or not ref_counts_raw:
        return {
            "reference_corpus_id": reference_profile.get("corpus_id"),
            "reference_profile_sha256": reference_profile.get("profile_sha256"),
            "reference_kl_nats": None,
            "overrepresented_token_share_z3": None,
            "overrepresented_types_z3": 0,
            "max_log_odds_z": None,
        }

    model_counts = Counter(model_tokens)
    vocab = set(model_counts.keys()) | set(ref_counts_raw.keys())
    v_size = max(len(vocab), 1)

    # Exact Laplace-smoothed KL divergence D_KL(P_model || P_human) in nats over full support
    kl_nats = 0.0
    denom_m = n_model + alpha * v_size
    denom_r = ref_total + alpha * v_size
    for tok in vocab:
        c_m = float(model_counts.get(tok, 0))
        c_r = float(ref_counts_raw.get(tok, 0))
        p_m = (c_m + alpha) / denom_m
        p_r = (c_r + alpha) / denom_r
        kl_nats += p_m * math.log(p_m / p_r)
    kl_nats = max(0.0, round(kl_nats, 4))

    # Monroe et al. (2008) Informative Dirichlet Prior Log-Odds z-score (slop-forensics math)
    # Exact prior sum: alpha_0 = sum_{w in vocab} (alpha + prior_mass * c_r(w) / ref_total)
    prior_mass = float(alpha) * v_size
    alpha_0 = float(alpha) * v_size + prior_mass
    over_tokens = 0
    over_types = 0
    max_z = 0.0
    for tok, c_m in model_counts.items():
        if c_m < min_model_count:
            continue
        c_r = float(ref_counts_raw.get(tok, 0))
        a_w = alpha + (c_r / ref_total) * prior_mass
        num_m = c_m + a_w
        den_m = max(1e-9, (n_model + alpha_0) - num_m)
        num_r = c_r + a_w
        den_r = max(1e-9, (ref_total + alpha_0) - num_r)
        delta = math.log(num_m / den_m) - math.log(num_r / den_r)
        var = (1.0 / num_m) + (1.0 / num_r)
        z = delta / math.sqrt(var) if var > 0 else 0.0
        if z > max_z:
            max_z = z
        if z >= z_threshold:
            over_types += 1
            over_tokens += c_m

    over_share = round(over_tokens / n_model, 4)
    return {
        "reference_corpus_id": reference_profile.get("corpus_id"),
        "reference_profile_sha256": reference_profile.get("profile_sha256"),
        "reference_kl_nats": kl_nats,
        "overrepresented_token_share_z3": over_share,
        "overrepresented_types_z3": over_types,
        "max_log_odds_z": round(max_z, 2),
    }


@dataclass(frozen=True)
class ResponseDensityMetrics:
    prose_words: int
    em_dash_count: int
    em_dashes_per_1k: float
    heading_count: int
    headings_per_1k: float
    bold_bullet_count: int
    bold_bullets_per_1k: float
    exclamation_count: int
    exclamations_per_1k: float
    unexpected_script_leak_count: int
    opening_bigram: str | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class CorpusUnslopSummary:
    scorer_id: str
    spec_sha256: str
    responses_scored: int
    total_prose_words: int
    # Density & script metrics
    em_dash_total: int
    em_dashes_per_1k: float
    headings_total: int
    headings_per_1k: float
    bold_bullets_total: int
    bold_bullets_per_1k: float
    exclamations_total: int
    exclamations_per_1k: float
    unexpected_script_leak_count: int
    unexpected_script_leak_responses: int
    unexpected_script_leak_rate: float
    # Cross-prompt information-theoretic metrics (zero word lists!)
    opener_entropy_norm: float | None
    top_opener_share: float | None
    cross_prompt_trigram_reuse_rate: float | None
    cross_prompt_4gram_reuse_rate: float | None
    distinct_2: float | None
    distinct_3: float | None
    # Pre-2022 human reference divergence metrics (null when no reference profile supplied)
    reference_corpus_id: str | None
    reference_profile_sha256: str | None
    reference_kl_nats: float | None
    overrepresented_token_share_z3: float | None
    overrepresented_types_z3: int | None
    max_log_odds_z: float | None
    # Composites
    slop_index: float
    unslop_score: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def score_response_density(
    text: str,
    *,
    expected_language: str = "latin",
    allow_structured: bool = False,
    spec_path: Path = SPEC_PATH,
) -> tuple[ResponseDensityMetrics, list[str]]:
    """Extract post-</think> prose tokens and token/formatting density stats for one response."""
    spec = load_spec(spec_path)
    scope = spec["scope"]
    sig_open = spec["signals"]["2_cross_prompt_opener_entropy"]
    sig_dens = spec["signals"]["4_punctuation_formatting_and_script_density"]

    final_answer = strip_thinking_blocks(text, tags=scope["strip_thinking_tags"])
    prose = extract_prose_text(
        final_answer,
        exclude_fenced=bool(scope["exclude_fenced_code_blocks_from_prose_metrics"]),
        exclude_inline=bool(scope["exclude_inline_code_spans_from_prose_metrics"]),
    )
    tokens = tokenize_prose(prose)
    prose_words = len(tokens)
    denom_1k = max(prose_words, 50) / 1000.0

    em_dashes = len(_EM_DASH_RE.findall(prose))
    exclamations = len(_EXCLAMATION_RE.findall(prose))

    # Formatting inflation counted only when not explicitly allowed as structured docs/tables
    if allow_structured or prose_words > int(sig_dens["short_reply_structural_max_words"]):
        headings = 0
        bold_bullets = 0
    else:
        headings = len(_HEADING_RE.findall(prose))
        bold_bullets = len(_BOLD_BULLET_RE.findall(prose))

    lang = (expected_language or "latin").strip().lower()
    script_leaks = len(_NON_LATIN_SCRIPT_RE.findall(prose)) if lang in _LATIN_LANGUAGES else 0

    k = int(sig_open["opening_window_tokens"])
    opener = " ".join(tokens[:k]) if len(tokens) >= k else (" ".join(tokens) if tokens else None)

    metrics = ResponseDensityMetrics(
        prose_words=prose_words,
        em_dash_count=em_dashes,
        em_dashes_per_1k=round(em_dashes / denom_1k, 2) if em_dashes else 0.0,
        heading_count=headings,
        headings_per_1k=round(headings / denom_1k, 2) if headings else 0.0,
        bold_bullet_count=bold_bullets,
        bold_bullets_per_1k=round(bold_bullets / denom_1k, 2) if bold_bullets else 0.0,
        exclamation_count=exclamations,
        exclamations_per_1k=round(exclamations / denom_1k, 2) if exclamations else 0.0,
        unexpected_script_leak_count=script_leaks,
        opening_bigram=opener,
    )
    return metrics, tokens


def score_corpus(
    items: Iterable[str | dict[str, Any]],
    *,
    expected_language: str = "latin",
    allow_structured: bool = False,
    reference_profile: dict[str, Any] | None = None,
    spec_path: Path = SPEC_PATH,
) -> CorpusUnslopSummary:
    """Compute 100% data-driven Final-Answer Unslop metrics over a corpus of responses."""
    spec = load_spec(spec_path)
    sha = spec_sha256(spec_path)
    sig_ref = spec["signals"]["1_reference_corpus_divergence"]
    sig_open = spec["signals"]["2_cross_prompt_opener_entropy"]
    sig_ng = spec["signals"]["3_cross_prompt_ngram_template_collapse"]
    sig_dens = spec["signals"]["4_punctuation_formatting_and_script_density"]
    baselines = sig_dens["human_baselines_per_1k"]
    weights = spec["scoring"]["weights"]

    densities: list[ResponseDensityMetrics] = []
    doc_tokens: list[list[str]] = []
    all_tokens: list[str] = []

    for item in items:
        if isinstance(item, dict):
            raw_text = str(
                item.get("final_answer")
                if item.get("final_answer") is not None
                else item.get("answer")
                if item.get("answer") is not None
                else item.get("content")
                if item.get("content") is not None
                else item.get("response")
                if item.get("response") is not None
                else item.get("text") or ""
            )
            item_lang = str(item.get("expected_language") or expected_language)
            item_struct = bool(item.get("allow_structured", allow_structured))
        else:
            raw_text = str(item)
            item_lang = expected_language
            item_struct = allow_structured

        dm, toks = score_response_density(
            raw_text,
            expected_language=item_lang,
            allow_structured=item_struct,
            spec_path=spec_path,
        )
        densities.append(dm)
        doc_tokens.append(toks)
        all_tokens.extend(toks)

    n = len(densities)
    if n == 0:
        return CorpusUnslopSummary(
            scorer_id=spec["scorer_id"],
            spec_sha256=sha,
            responses_scored=0,
            total_prose_words=0,
            em_dash_total=0,
            em_dashes_per_1k=0.0,
            headings_total=0,
            headings_per_1k=0.0,
            bold_bullets_total=0,
            bold_bullets_per_1k=0.0,
            exclamations_total=0,
            exclamations_per_1k=0.0,
            unexpected_script_leak_count=0,
            unexpected_script_leak_responses=0,
            unexpected_script_leak_rate=0.0,
            opener_entropy_norm=None,
            top_opener_share=None,
            cross_prompt_trigram_reuse_rate=None,
            cross_prompt_4gram_reuse_rate=None,
            distinct_2=None,
            distinct_3=None,
            reference_corpus_id=None,
            reference_profile_sha256=None,
            reference_kl_nats=None,
            overrepresented_token_share_z3=None,
            overrepresented_types_z3=None,
            max_log_odds_z=None,
            slop_index=0.0,
            unslop_score=100.0,
        )

    total_words = sum(d.prose_words for d in densities)
    words_k = (total_words / 1000.0) if total_words > 0 else 1.0

    em_total = sum(d.em_dash_count for d in densities)
    hd_total = sum(d.heading_count for d in densities)
    bb_total = sum(d.bold_bullet_count for d in densities)
    ex_total = sum(d.exclamation_count for d in densities)
    leak_chars = sum(d.unexpected_script_leak_count for d in densities)
    leak_docs = sum(1 for d in densities if d.unexpected_script_leak_count > 0)

    em_per_1k = round(em_total / words_k, 2) if total_words > 0 else 0.0
    hd_per_1k = round(hd_total / words_k, 2) if total_words > 0 else 0.0
    bb_per_1k = round(bb_total / words_k, 2) if total_words > 0 else 0.0
    ex_per_1k = round(ex_total / words_k, 2) if total_words > 0 else 0.0
    leak_rate = round(leak_docs / n, 4)

    # Signal 2: Cross-prompt opening bigram Shannon entropy (zero hardcoded openers!)
    openers = [d.opening_bigram for d in densities if d.opening_bigram]
    opener_entropy_norm: float | None = None
    top_opener_share: float | None = None
    if len(openers) >= int(sig_open["min_prompts_for_entropy"]):
        counts = Counter(openers)
        m = len(openers)
        ent = -sum((c / m) * math.log2(c / m) for c in counts.values())
        max_ent = math.log2(m)
        opener_entropy_norm = round(ent / max_ent, 4) if max_ent > 0 else 1.0
        top_opener_share = round(counts.most_common(1)[0][1] / m, 4)

    # Signal 3: Cross-prompt n-gram template collapse + Distinct-2/3 diversity (zero hardcoded phrases!)
    all_bigrams: list[tuple[str, str]] = []
    all_trigrams: list[tuple[str, str, str]] = []
    all_4grams: list[tuple[str, str, str, str]] = []
    trigram_doc_freq: Counter[tuple[str, str, str]] = Counter()
    fourgram_doc_freq: Counter[tuple[str, str, str, str]] = Counter()

    for toks in doc_tokens:
        bgs = list(zip(toks, toks[1:]))
        tgs = list(zip(toks, toks[1:], toks[2:]))
        fgs = list(zip(toks, toks[1:], toks[2:], toks[3:]))
        all_bigrams.extend(bgs)
        all_trigrams.extend(tgs)
        all_4grams.extend(fgs)
        for tg in set(tgs):
            trigram_doc_freq[tg] += 1
        for fg in set(fgs):
            fourgram_doc_freq[fg] += 1

    distinct_2 = round(len(set(all_bigrams)) / len(all_bigrams), 4) if all_bigrams else None
    distinct_3 = round(len(set(all_trigrams)) / len(all_trigrams), 4) if all_trigrams else None

    trigram_reuse_rate: float | None = None
    fourgram_reuse_rate: float | None = None
    if n >= int(sig_ng["min_prompts_for_reuse"]):
        min_docs = max(
            int(sig_ng["reuse_min_docs"]),
            int(math.ceil(float(sig_ng["reuse_doc_fraction_threshold"]) * n)),
        )
        if all_trigrams:
            reused_tri = sum(1 for tg in all_trigrams if trigram_doc_freq[tg] >= min_docs)
            trigram_reuse_rate = round(reused_tri / len(all_trigrams), 4)
        if all_4grams:
            reused_4g = sum(1 for fg in all_4grams if fourgram_doc_freq[fg] >= min_docs)
            fourgram_reuse_rate = round(reused_4g / len(all_4grams), 4)

    # Signal 1: Statistical divergence vs empirical pre-2022 human reference corpus (if provided)
    ref_div: dict[str, Any] = {
        "reference_corpus_id": None,
        "reference_profile_sha256": None,
        "reference_kl_nats": None,
        "overrepresented_token_share_z3": None,
        "overrepresented_types_z3": None,
        "max_log_odds_z": None,
    }
    if reference_profile is not None:
        ref_div = compute_reference_divergence(
            all_tokens,
            reference_profile,
            alpha=float(sig_ref["dirichlet_prior_alpha"]),
            z_threshold=float(sig_ref["overrepresentation_z_threshold"]),
            min_model_count=int(sig_ref["unigram_min_count_in_model"]),
        )

    # Composite slop_index (0 = zero anomaly vs human distribution, 100 = saturated collapse)
    excess_em = max(0.0, em_per_1k - float(baselines["em_dashes_per_1k_max_natural"]))
    excess_hd = max(0.0, hd_per_1k - float(baselines["headings_per_1k_max_natural"]))
    excess_bb = max(0.0, bb_per_1k - float(baselines["bold_bullets_per_1k_max_natural"]))
    excess_ex = max(0.0, ex_per_1k - float(baselines["exclamations_per_1k_max_natural"]))

    opener_deficit = (
        max(0.0, float(sig_open["human_baseline_min_norm_entropy"]) - opener_entropy_norm)
        if opener_entropy_norm is not None
        else 0.0
    )
    d3_deficit = (
        max(0.0, float(sig_ng["human_baseline_distinct_3"]) - distinct_3)
        if (distinct_3 is not None and n >= int(sig_ng["min_prompts_for_reuse"]))
        else 0.0
    )
    tri_reuse = trigram_reuse_rate or 0.0
    kl_val = ref_div["reference_kl_nats"] or 0.0
    over_z3 = ref_div["overrepresented_token_share_z3"] or 0.0

    raw_index = (
        float(weights["excess_em_dashes_per_1k"]) * excess_em
        + float(weights["excess_headings_per_1k"]) * excess_hd
        + float(weights["excess_bold_bullets_per_1k"]) * excess_bb
        + float(weights["excess_exclamations_per_1k"]) * excess_ex
        + float(weights["unexpected_script_leak_rate"]) * leak_rate
        + float(weights["opener_entropy_deficit"]) * opener_deficit
        + float(weights["cross_prompt_trigram_reuse_rate"]) * tri_reuse
        + float(weights["distinct_3_deficit"]) * d3_deficit
        + float(weights["reference_kl_nats"]) * kl_val
        + float(weights["overrepresented_token_share_z3"]) * over_z3
    )
    slop_index = min(100.0, round(max(0.0, raw_index), 2))
    unslop_score = round(100.0 - slop_index, 2)

    return CorpusUnslopSummary(
        scorer_id=spec["scorer_id"],
        spec_sha256=sha,
        responses_scored=n,
        total_prose_words=total_words,
        em_dash_total=em_total,
        em_dashes_per_1k=em_per_1k,
        headings_total=hd_total,
        headings_per_1k=hd_per_1k,
        bold_bullets_total=bb_total,
        bold_bullets_per_1k=bb_per_1k,
        exclamations_total=ex_total,
        exclamations_per_1k=ex_per_1k,
        unexpected_script_leak_count=leak_chars,
        unexpected_script_leak_responses=leak_docs,
        unexpected_script_leak_rate=leak_rate,
        opener_entropy_norm=opener_entropy_norm,
        top_opener_share=top_opener_share,
        cross_prompt_trigram_reuse_rate=trigram_reuse_rate,
        cross_prompt_4gram_reuse_rate=fourgram_reuse_rate,
        distinct_2=distinct_2,
        distinct_3=distinct_3,
        reference_corpus_id=ref_div["reference_corpus_id"],
        reference_profile_sha256=ref_div["reference_profile_sha256"],
        reference_kl_nats=ref_div["reference_kl_nats"],
        overrepresented_token_share_z3=ref_div["overrepresented_token_share_z3"],
        overrepresented_types_z3=ref_div["overrepresented_types_z3"],
        max_log_odds_z=ref_div["max_log_odds_z"],
        slop_index=slop_index,
        unslop_score=unslop_score,
    )


def to_alex_bench_receipt(
    summary: CorpusUnslopSummary,
    *,
    suite: str,
    model: str,
    evaluated_at_utc: str | None = None,
) -> dict[str, Any]:
    """Build a privacy-scrubbed Final-Answer Unslop receipt for alex-bench.json & D1."""
    ts = evaluated_at_utc or datetime.now(timezone.utc).isoformat()
    return {
        "schema_version": "2.0",
        "scorer_id": summary.scorer_id,
        "spec_sha256": summary.spec_sha256,
        "evaluated_at_utc": ts,
        "suite": suite,
        "model": model,
        "responses_scored": summary.responses_scored,
        "total_prose_words": summary.total_prose_words,
        "metrics": {
            "unslop_score": summary.unslop_score,
            "slop_index": summary.slop_index,
            "em_dashes_per_1k": summary.em_dashes_per_1k,
            "headings_per_1k": summary.headings_per_1k,
            "bold_bullets_per_1k": summary.bold_bullets_per_1k,
            "exclamations_per_1k": summary.exclamations_per_1k,
            "unexpected_script_leak_count": summary.unexpected_script_leak_count,
            "unexpected_script_leak_rate": summary.unexpected_script_leak_rate,
            "opener_entropy_norm": summary.opener_entropy_norm,
            "top_opener_share": summary.top_opener_share,
            "cross_prompt_trigram_reuse_rate": summary.cross_prompt_trigram_reuse_rate,
            "cross_prompt_4gram_reuse_rate": summary.cross_prompt_4gram_reuse_rate,
            "distinct_2": summary.distinct_2,
            "distinct_3": summary.distinct_3,
            "reference_kl_nats": summary.reference_kl_nats,
            "overrepresented_token_share_z3": summary.overrepresented_token_share_z3,
            "max_log_odds_z": summary.max_log_odds_z,
        },
        "reference_corpus": {
            "corpus_id": summary.reference_corpus_id,
            "profile_sha256": summary.reference_profile_sha256,
            "overrepresented_types_z3": summary.overrepresented_types_z3,
        },
        "counts": {
            "em_dash_total": summary.em_dash_total,
            "headings_total": summary.headings_total,
            "bold_bullets_total": summary.bold_bullets_total,
            "exclamations_total": summary.exclamations_total,
            "unexpected_script_leak_responses": summary.unexpected_script_leak_responses,
        },
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", type=Path, help="JSONL file of response objects (or '-' / omit for stdin)")
    ap.add_argument("--reference-profile", type=Path, default=None, help="Pre-2022 human reference profile JSON")
    ap.add_argument("--suite", default="unspecified", help="Benchmark suite label (e.g. terminal_bench_4, alex_bench_ptbr)")
    ap.add_argument("--model", default="alex", help="Model label for the receipt")
    ap.add_argument("--expected-language", default="latin", help="Expected final-answer language (default: latin)")
    ap.add_argument("--allow-structured", action="store_true", help="Disable short-reply formatting density penalty")
    ap.add_argument("--spec", type=Path, default=SPEC_PATH, help="Path to final-answer-slop-spec.json")
    args = ap.parse_args(argv)

    if args.input and str(args.input) != "-":
        raw_lines = args.input.read_text(encoding="utf-8").splitlines()
    else:
        raw_lines = sys.stdin.read().splitlines()

    items: list[str | dict[str, Any]] = []
    for line in raw_lines:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("{"):
            items.append(json.loads(stripped))
        else:
            items.append(stripped)

    ref_profile = (
        json.loads(args.reference_profile.read_text(encoding="utf-8"))
        if args.reference_profile is not None
        else None
    )
    summary = score_corpus(
        items,
        expected_language=args.expected_language,
        allow_structured=args.allow_structured,
        reference_profile=ref_profile,
        spec_path=args.spec,
    )
    receipt = to_alex_bench_receipt(summary, suite=args.suite, model=args.model)
    print(json.dumps(receipt, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
