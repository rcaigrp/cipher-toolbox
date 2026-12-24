// My tests for Documentation/_extra/contribute/testing/ci-status-data.mjs,
// read against origin/main = 0cb42984a (2026-12-24).
//
// Same file as ../test-ci-status-data.mjs but with the two checks that a
// PREVIOUS version of the module failed, corrected to today's source:
//
//  * workflowResults() now filters on head_branch, repository.id vs
//    head_repository.id, event type and a 40-hex head_sha, and maps through
//    actionResult(). My earlier expectation (length 2, every sha 40 hex)
//    was written for the older shape and is not true of this code: a run
//    with path "tools/xtop/other.yml" is dropped, a run with a short sha is
//    dropped, and both remaining runs are kept with the fields actionResult()
//    sets. Corrected here.
//  * The fake runs in the earlier file carried neither head_branch nor
//    repository, so today's filter drops all of them and workflowResults()
//    returned []. That was my fixture being stale, not a project bug —
//    recorded here so it is not reported as one.
//
// Nothing here is the project's own test. Run from a checkout:
//   node <path>/test-ci-status-data-main3.mjs Documentation/_extra/contribute/testing/ci-status-data.mjs
// No network, no token: getGitHub is faked.

import {pathToFileURL} from "node:url";
import {resolve} from "node:path";

const modulePath = process.argv[2] ?? "Documentation/_extra/contribute/testing/ci-status-data.mjs";
const m = await import(pathToFileURL(resolve(modulePath)).href);
const {getRuns, workflowResults, commitRuns, getExternal} = m;
// resultUrl() is not exported (it is private in the module); the fallback to
// the commit checks page is checked through getExternal()'s url instead.

let failures = 0, checks = 0;
function ok(name, cond, extra = "") {
  checks++;
  if (cond) console.log(`  ok   ${name}`);
  else {failures++; console.log(`  FAIL ${name}${extra ? ": " + extra : ""}`);}
}

async function section(name, body) {
  console.log(name);
  try {await body();} catch (e) {
    failures++;
    console.log(`  FAIL ${name} threw: ${e.message}`);
  }
}

// A run as the GitHub Actions API returns it, with the fields this module's
// filter reads.
const run = (id, sha, over = {}) => ({
  id, name: `${sha.slice(0, 7)} tests`, workflow_id: 7, head_sha: sha,
  path: ".github/workflows/main.yml", event: "schedule",
  head_branch: "main", repository: {id: 42}, head_repository: {id: 42},
  run_attempt: 1, status: "completed", conclusion: "success",
  created_at: "2026-12-23T10:00:00Z",
  head_commit: {message: `${sha.slice(0, 7)}: commit subject for ${id}\n\nbody`},
  ...over
});

// commitRuns() reads run.sha and run.pushed, so it takes workflowResults()
// output, not raw API runs.
const asAction = (id, sha, over = {}) => {
  const r = run(id, sha, over);
  const a = workflowResults([r])[0];
  return {...a, id};
};

await section("getRuns()", async () => {
  // One page is returned as is.
  {
    const got = await getRuns(1000, 2000, async () =>
      ({total_count: 2, workflow_runs: [run(1, "a".repeat(40)), run(2, "a".repeat(40))]}));
    ok("one page is returned as is", got.length === 2);
  }

  // QUIRK (unchanged on main): when a window's pages do not add up to
  // total_count, that answer is thrown away and the window is re-queried in
  // halves. If the halves come back clean, the caller gets a complete list
  // for a smaller window and nothing is said about the runs the first answer
  // claimed. Reproduced: a 3000..9000 s window whose whole-window page claims
  // 6 but carries 1 run, so the module splits into two 3000..6000 and
  // 6000..9000 queries that come back with 2 and 1.
  {
    const windows = [];
    const got = await getRuns(3000, 9000, async url => {
      const query = new URLSearchParams(url.split("?")[1]);
      const range = query.get("created");
      windows.push(range);
      const [from, to] = range.split("..").map(t => Math.floor(Date.parse(t) / 1000));
      if (to - from >= 6000)   // the whole window: claims 6, carries 1
        return {total_count: 6, workflow_runs: [run(1, "a".repeat(40))]};
      return {total_count: 2, workflow_runs: [run(2 + from, "b".repeat(40)),
        ...(to - from < 6000 ? [run(3 + from, "c".repeat(40))] : [])]};
    });
    ok("QUIRK: a short window answer is re-queried in halves, silently",
      windows.length === 3 && got.length === 4,   // 1 dropped whole-window run + 4 from the halves
      `${windows.length} requests, ${got.length} runs back, windows ${windows.join(" | ")}`);
  }

  // A total_count the pages cannot satisfy throws after re-querying.
  {
    let message = "";
    try {await getRuns(1000, 2000, async () => ({workflow_runs: []}));}
    catch (e) {message = e.message;}
    ok("an incomplete response throws", /incomplete workflow response/.test(message), message);
  }
});

await section("workflowResults()", async () => {
  const actions = workflowResults([
    run(1, "a".repeat(40)),                                              // kept
    run(2, "b".repeat(40), {path: "tools/xtop/other.yml"}),              // not a workflow file
    run(3, "short", {}),                                                 // short sha
    run(4, "d".repeat(40), {head_branch: "not-main"}),                   // other branch
    run(5, "e".repeat(40), {event: "pull_request"}),                     // fork PR
    run(6, "f".repeat(40), {head_repository: {id: 99}}),                 // forked repository
    run(7, "0".repeat(40), {head_commit: {message: "0: no body"}})       // kept, no body
  ]);
  ok("only main-branch .github/workflows/ runs of this repository are kept",
    actions.length === 2 && actions.map(a => a.id).join() === "1,7",
    `kept ${actions.map(a => a.id).join()}`);
  ok("the mapping keeps the attempt, state and first subject line",
    actions[0].attempt === 1 && actions[0].state === "success" &&
    actions[0].subject === `${"a".repeat(7)}: commit subject for 1` &&
    actions[1].subject === "0: no body",
    JSON.stringify(actions.map(a => a.subject)));
  ok("a run with no head_commit is mapped with an empty subject, not thrown",
    workflowResults([run(8, "9".repeat(40), {head_commit: undefined})]).length === 1);
});

await section("commitRuns()", async () => {
  const sha = "e".repeat(40), other = "f".repeat(40);
  const newer = asAction(7, other, {event: "push", created_at: "2026-12-23T10:00:00Z"});
  const older = asAction(6, other, {event: "push", created_at: "2026-12-23T09:00:00Z"});
  const sched = asAction(5, other, {event: "schedule", created_at: "2026-12-23T08:00:00Z"});
  const map = commitRuns([asAction(9, sha, {event: "schedule"}), asAction(8, sha, {event: "push"}),
    newer, older, sched]);
  ok("a push run wins over a scheduled run of the same sha", map.get(sha).id === 8);
  ok("one commit map entry per sha, keyed by sha", map.size === 2 && map.has(sha));
  // QUIRK (unchanged on main): for two runs of one class on one sha the
  // tie-break is `run.time < previous.time`, so the kept run is whichever the
  // caller lists first among equals. Both callers happen to feed newest-first.
  const newestFirst = commitRuns([newer, older, sched]);
  const oldestFirst = commitRuns([older, newer, sched]);
  // `run.time < previous.time` keeps the OLDER of two equals, whatever order
  // the caller feeds. So a newest-first caller and an oldest-first caller
  // agree here, and both keep the older run of a same-class pair.
  ok("QUIRK: for equal push state the older run wins, whichever order the caller uses",
    newestFirst.get(other).id === 6 && oldestFirst.get(other).id === 6,
    `newest-first kept ${newestFirst.get(other).id}, oldest-first kept ${oldestFirst.get(other).id}`);
});

await section("getExternal()", async () => {
  const sha = "a".repeat(40);
  // A repeated context: only `kind === "status"` de-duplicates, and the FIRST
  // entry the API lists wins. GitHub lists statuses newest-first, so the
  // newest wins only while that order holds; the module sorts nothing.
  const status = await getExternal(sha, "status", async () => ({
    total_count: 3,
    statuses: [
      {id: 1, context: "ci/ci", state: "success", target_url: "https://example.test/1"},
      {id: 2, context: "ci/ci", state: "failure", target_url: "https://example.test/2"},
      {id: 3, context: "codecov/project", state: "success", target_url: "ftp://example.test/3"}
    ]
  }));
  ok("a repeated status context keeps the first entry listed",
    status.results.length === 2 && status.results[0].id === 1,
    JSON.stringify(status.results.map(r => [r.group, r.id])));
  ok("group is kind:app:name", status.results[0].group === "status::ci/ci",
    status.results[0].group);
  // A non-https target URL falls back to the commit checks page.
  ok("a non-https target URL falls back to the commit checks page",
    status.results[1].url === m.repository + "/commit/" + sha + "/checks",
    status.results[1].url);

  const checks = await getExternal(sha, "check-runs", async () => ({
    total_count: 2,
    check_runs: [
      {id: 4, name: "pages", conclusion: "success", app: {slug: "github-actions"},
        details_url: "https://example.test/4"},
      {id: 5, name: "coverity", conclusion: "failure", app: {slug: "coverity"},
        html_url: "https://example.test/5"}
    ]
  }));
  ok("github-actions check runs are dropped", checks.results.length === 1 &&
    checks.results[0].name === "coverity", JSON.stringify(checks.results.map(r => r.name)));
  // A repeated check-run context is NOT dropped: only `status` de-duplicates.
  const repeated = await getExternal(sha, "check-runs", async () => ({
    total_count: 2,
    check_runs: [{id: 6, name: "coverity", conclusion: "failure", app: {slug: "coverity"},
      details_url: "https://example.test/6"},
    {id: 7, name: "coverity", conclusion: "success", app: {slug: "coverity"},
      details_url: "https://example.test/7"}]
  }));
  ok("a repeated check-run context is kept twice (only status de-duplicates)",
    repeated.results.length === 2, `${repeated.results.length} kept`);
  // html_url is used when there is no details URL; state comes from conclusion.
  ok("html_url is used when there is no details_url",
    checks.results[0].url === "https://example.test/5", checks.results[0].url);
  ok("state is conclusion ?? status", checks.results[0].state === "failure",
    checks.results[0].state);

  let message = "";
  try {await getExternal(sha, "status", async () => ({statuses: []}));}
  catch (e) {message = e.message;}
  ok("an incomplete check response throws", /incomplete check response/.test(message), message);
});

console.log(`\n${checks - failures} passed, ${failures} failed`);
process.exit(failures ? 1 : 0);