## Summary

<!-- Briefly describe the change and link any relevant RFC or issue. -->

## Scope & Architecture

- [ ] Target branch is `dev`
- [ ] Core boundary respected (`crates/` untouched for plugin-only work; no unnecessary new external crates)
- [ ] Customer-neutral (zero tenant/customer/vendor-specific names, strings, or fixtures)

## Verification

<!-- Paste exact commands run and pass counts (e.g. `cargo test -p ...`, `cargo clippy ...`). -->

## Review Discipline Gate

- [ ] **Scope freeze after first review:** commits after initial review address review findings and CI fixes only (new features and orthogonal refactors moved to a follow-up PR or issue)
- [ ] **2× diff-growth circuit-breaker:** total diff (`additions + deletions`) is within `2×` of the first-reviewed head (otherwise split or re-reviewed from scratch)
- [ ] **Independent review:** a reviewer who did not write the change posted `SHIP` with the full SHA of the exact merge head (zero unreviewed merges)
