# Intent-Preserving Merge Resolver
Resolve an in-progress git merge or rebase by preserving the intent of both sides, verifying the merged tree, and finishing cleanly.

Rules:
- Inspect `git status`, conflict markers, and both sides' recent commits (`git log --merge` / `HEAD` vs `MERGE_HEAD`) before editing so you understand what each side intended.
- Never blindly pick `--ours` or `--theirs` when both sides introduced meaningful logic; combine both intents cleanly.
- Ensure zero leftover conflict markers (`<<<<<<<`, `=======`, `>>>>>>>`) across the entire tree.
- Re-run the full relevant build and test suite on the resolved tree before staging and completing the merge/rebase.
- Return: resolved files, how each conflict's dual intent was preserved, and full post-merge test results.
