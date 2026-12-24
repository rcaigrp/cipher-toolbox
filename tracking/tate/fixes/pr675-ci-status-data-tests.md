# pr675-ci-status-data-tests.patch

**What it is.** A test file for the module PR #675
(`ci: publish a snapshot for the main status dashboard`) adds:
`Documentation/_extra/contribute/testing/ci-status-data.mjs`. 213 lines, one
new file, no change to the project's own code.

**Why.** The PR lifts the data layer out of `ci-status.html` so that
`.github/scripts/collect-ci-status.mjs` can precompute `ci-status.json` in CI
and the published page can fetch it instead of querying GitHub from the
visitor's browser. That makes a previously browser-only code path load-bearing
for a published page, and the PR ships no test for it. These checks are my
read of what the module promises, written to confirm the extraction did not
change behaviour and to pin down two behaviours the PR does not state.

**How I tested it.** Against head `19160bdef` (the PR's head, branch
`pr/utaal/ci-status-snapshot`), Node v18.20.4, from a checkout of that branch:

    node code/test-ci-status-data.mjs Documentation/_extra/contribute/testing/ci-status-data.mjs

→ **16 passed, 0 failed, exit 0** (`code/test-ci-status-data.log`).

The same file run against `main` at `ba83ec721`, where the module does not
exist yet, fails to import and exits 1 (`code/test-ci-status-data-main.log`) —
i.e. the patch only makes sense on the PR branch.

The fake `getGitHub` means no network and no token; nothing here touches
GitHub.

**What the checks cover.**
- `getRuns()`: single page returned as is; a duplicate id across pages
  triggers the split into halves; an incomplete response throws; three pages
  that add up are discarded and the window re-queried (4 requests, and the
  call *succeeds* with 4 runs for a window whose first page claimed 150);
  a `total_count` the pages cannot satisfy throws after re-querying.
- `workflowResults()`: runs outside `.github/workflows/` and short shas
  dropped; attempt, state and first subject line kept.
- `commitRuns()`: a push run wins over a scheduled run of the same sha; one
  map entry per sha; and the tie-break between two runs of one class follows
  the caller's order rather than picking the newer run.
- `getExternal()`: `github-actions` check runs dropped; a repeated status
  context keeps the first entry listed; `group` is `kind:app:name`; a
  non-`https` URL falls back to the commit checks page; `html_url` used when
  there is no `details_url`; an incomplete check response throws.

**Which issue it answers.** None directly. It is review material for PR #675;
the two findings it documents are written up for a PR comment in
`drafts/2026-12-23-pr675-ci-status-data-notes.md`.

**Caveats.** My reading, not the author's. The QUIRK-named checks record what
the module does, not what I think it should do; both are defensible design
choices and the write-up says so. I could not exercise the workflow side
(`snapshot` job, `download-ci-status.sh`, the 600 s skip in
`collect-ci-status.mjs`) — that needs `GH_TOKEN` and a real run.