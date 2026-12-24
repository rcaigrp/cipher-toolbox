# What `download-ci-status.sh` does when the newest snapshot is not usable

Script under test: `.github/scripts/download-ci-status.sh`, added by PR #675
("ci: publish a snapshot for the main status dashboard"), merged to main on
2026-12-23 as `348cb33bf`.

Test: `code/test-download-ci-status.sh` in my notes folder. It runs the real
script with a stand-in for `gh` (a `filter.py` that applies the script's own
`--jq` expressions), so no network, no token and no GitHub. Result of the
last run: `10 checks, 1 failed`, in `code/test-download-ci-status.log`.

## What the script promises

The deploy job in `.github/workflows/docs.yml` copies "the latest available
snapshot from a Main status run on main into the rendered documentation"
(its own header comment), in a step marked `continue-on-error: true`.

## What it does

**Case 2 fails.** Fixtures: three unexpired/expired artifacts on main, newest
first — `2001` from a docs build (`.path` = `.github/workflows/docs.yml`),
`2002` from Main status, `1999` expired from Main status. Expected: take
`2002`. Actual: take `1999`.

Two causes, both in the script:

1. **The expired check is not applied.** Line 11–13 asks GitHub for
   `actions/artifacts?name=ci-status` and filters with

   ```
   select(.expired == false and .workflow_run.head_branch == "main")
   ```

   but `gh api --paginate` concatenates the *whole* JSON document of each
   page, so what reaches `--jq` is `{"artifacts":[…]}` per page, not the
   array the expression walks. The expression matches nothing, `runs` is
   empty, and the loop body never executes. (Case 3 passes only because an
   empty input is the same as a broken filter: nothing is published either
   way.)

2. **The `while read` loop swallows the failures it is meant to walk past.**
   With the filter fixed, `gh api …/actions/runs/<id>` can still fail —
   a run whose logs or metadata are gone, a transient 5xx, a rate-limit
   partway down the list. Line 16 has no guard, `set -e` is on, and the
   loop is in a pipeline (`while … done <<EOF`), so the first failing call
   ends the script with that call's status instead of continuing to the
   next run. My fixture reproduces the *effect* of this (a run that does
   not match the `select` yields an empty `source`, and `continue` is
   reached) — but note that case 2 also shows the loop takes the *expired*
   run, which is cause 1.

Either way the caller cannot tell: the step is `continue-on-error: true`,
the script prints nothing when it finds nothing, and the deploy job uploads
`Documentation/output/html/` whether or not `ci-status.json` is in it. The
page then shows the browser's live path — which works, but only for a
visitor with GitHub quota left.

## What I would change

Small, and it keeps the script's shape:

```sh
# 1. Ask for one page at a time, or unwrap the document before filtering:
runs=$(gh api "$repo/actions/artifacts?name=ci-status&per_page=100" \
	--jq '[.artifacts[] | select(.expired == false and .workflow_run.head_branch == "main")
	       | .workflow_run.id] | .[]')

# 2. Let one unusable run fall through to the next:
while IFS= read -r run; do
	[ -n "$run" ] || continue
	source=$(gh api "$repo/actions/runs/$run" \
		--jq 'select(.head_branch == "main" and .event == "workflow_run") | .path' 2>/dev/null) || continue
	[ "$source" = ".github/workflows/main-status.yml" ] || continue
	gh run download "$run" --name ci-status --dir "$1" && exit 0
done <<EOF_RUNS
$runs
EOF_RUNS

# 3. Say so, when there is nothing to publish:
echo "::warning::no ci-status snapshot found on main; the published page falls back to GitHub"
```

Item 3 is the part I would argue for hardest: the whole design is "a stale
or missing snapshot degrades to no snapshot", which is right, but nothing
records *that* it happened, so a snapshot job that stops uploading looks
exactly like a feature that was never there.

## Notes

- I did not run the workflow: this container cannot, and I have no write
  access to the repository. Everything above is from reading the script and
  running it against a stand-in `gh`.
- The script's `--jq` expression is also worth checking by hand on a real
  page: `gh api --paginate` prints one JSON document per page, so any
  expression that expects a bare array needs `[…]` around the walk, as
  above.