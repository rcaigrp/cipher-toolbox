# Cross-check note for PR #557 ("rusting: carry main through 2cdc678c3")

Not a PR comment — a working note for Ryan, describing how to independently verify that
#557 brings rusting level with main, using the very pipeline that PR #556 adds as a skill.

## Why this check is worth doing

#557 claims "Every userspace change main made since rusting's base (44926eb77) was already
ported". That is exactly the kind of claim the port-from-main skill's "find what is not
carried" pipeline exists to test mechanically:

1. Fetch both branches and the PR stack:
   ```sh
   git fetch origin main rusting
   git fetch origin pull/556/head:pr556 pull/557/head:pr557
   base=$(git merge-base origin/main origin/rusting)
   ```
2. Collect the hashes rusting says it carried (cherry-pick trailers and "Ports main's <hash>"
   lines), then list main's commits since the base that appear in neither list:
   ```sh
   git log --format=%b $base..origin/rusting |
       sed -n -e 's/^(cherry picked from commit \([0-9a-f]\{40\}\))$/\1/p' \
           -e "s/.*Ports main's \([0-9a-f]\{9,40\}\).*/\1/p" |
       cut -c1-9 | sort -u >carried
   git rev-list --no-merges --reverse $base..origin/main |
       while read -r c; do
           grep -qx "$(echo "$c" | cut -c1-9)" carried ||
               git log -1 --format='%h %s' "$c"
       done
   ```
   The skill itself warns this list holds false positives (early ports named no hash;
   cherry-picks from a PR branch name the branch's hash, not main's) — each hit needs a
   `git log --grep` check before it counts as missing.
3. The highest-value misses are behavior changes: a new refusal or check main added that
   rusting never got is "a hole in rusting only" (the skill's own words).

## What I ran today (2026-12-09)

- `git fetch origin rusting`: merge-base(main, rusting) is 2cdc678 — rusting already tracks
  main's tip, so the pending list is empty today; the check only gets teeth after main lands
  more commits, or when checking the window between 44926eb77 (the base #557 cites) and
  2cdc678.
- The pipeline above runs cleanly against the live repo (exit 0).
- Fetched pr556 and read `.agents/skills/port-from-main/SKILL.md` in full: accurate and useful;
  the C->Rust mapping table and the "port a behavior change whole, port a C-hazard fix in the
  Rust's own form" rules are the kind of detail that keeps a fork honest.

## Status

- Nothing drafted for posting (and nothing to post without Ryan's go-ahead anyway).
- If Ryan wants: re-run step 1-2 over the 44926eb77..2cdc678 window and diff against the
  commits #557 actually carries; the result would be a short, factual comment if there is a
  real gap.
