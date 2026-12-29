# Contributing to Alex

Alex follows a **corpo leve** engineering bar: keep Core (`crates/alex-harness`) small and substrate-agnostic, keep optional capabilities isolated under `plugins/`, and keep every pull request small, reviewable, and customer-neutral.

## Target Branch & Architecture Boundaries

- Open pull requests against **`dev`**.
- **Ring Zero (`crates/`):** Core stays minimal (`0 B` bloat for optional capabilities). New optional features belong in `plugins/` (see [RFC 0001](docs/rfcs/0001-core-and-plugins.md)).
- **Customer Neutrality:** Public `automagik-si/alex` must never contain customer, tenant, or vendor-specific names, datasets, or policies.
- **Dependencies:** Avoid adding new external crates unless strictly justified and reviewed.

## Pull Request Review Discipline

These three gates apply to every pull request:

1. **Scope Freeze After First Review**
   - Once a PR receives its first independent review, subsequent commits on that branch are restricted strictly to addressing review findings and CI failures.
   - New features, enhancements, or orthogonal refactors surfaced during review MUST be opened as a separate follow-up PR or GitHub issue — never stacked onto the open PR.
2. **2× Diff-Growth Circuit-Breaker**
   - Measure total diff size as `additions + deletions` against the base branch at the time of first review.
   - If an open PR grows past **2×** its first-reviewed diff size, stop adding commits to it: either split the PR into focused parts or run a full independent re-review from scratch before merging.
3. **Zero Unreviewed Merges**
   - Before merging, every PR needs green required CI checks and a verdict from a reviewer who did not write the change. The reviewer can be a person or a separate agent session.
   - The verdict is a PR comment with `SHIP`, `FIX-FIRST` or `BLOCKED`, the full SHA of the commit reviewed, and each finding with its `file:line`. It says who reviewed (a person or an agent session) and who started the review. Only `SHIP` on the exact PR head being merged allows the merge.
   - A `FIX-FIRST` or `BLOCKED` stays open until its findings are fixed, or answered on the PR and accepted by that reviewer or a maintainer. A second reviewer's `SHIP` does not override it.
   - Any push after the verdict voids it until the delta (or full PR if the 2× circuit-breaker triggers) is re-reviewed.
   - Automated review bots help, but their comments do not count as the verdict.

## Local Verification Before Opening a PR

```bash
cargo check --workspace --all-targets
cargo test --workspace
cargo clippy --workspace --all-targets --no-deps -- -D warnings
cargo clippy -p alex-serve --features mounts,live-tsx --all-targets --no-deps -- -D warnings
```

For scoped plugin PRs, run the affected package tests and clippy locally, and verify full workspace CI passes on GitHub before requesting merge.
