// My tests for PR #675's Documentation/_extra/contribute/testing/ci-status-data.mjs
// (the module the PR lifts out of ci-status.html so that
// .github/scripts/collect-ci-status.mjs can use it too).
//
// Nothing here is the project's own test: it is my read of what the module
// promises, written to check the extraction did not change behaviour and to
// pin down two behaviours the PR does not state anywhere.
// Run from a checkout of pr/utaal/ci-status-snapshot:
//   node <path>/test-ci-status-data.mjs Documentation/_extra/contribute/testing/ci-status-data.mjs
// Uses a fake getGitHub: no network, no token. A check that throws is
// reported as a failure and does not stop the rest of the run.

import {pathToFileURL} from "node:url";
import {resolve} from "node:path";

const modulePath = process.argv[2] ?? "Documentation/_extra/contribute/testing/ci-status-data.mjs";
const m = await import(pathToFileURL(resolve(modulePath)).href);
const {getRuns, workflowResults, commitRuns, getExternal, resultUrl} = m;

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

// A run as the GitHub Actions API returns it.
const run = (id, sha, over = {}) => ({
  id, name: `${sha.slice(0, 7)} tests`, workflow_id: 7, head_sha: sha,
  path: ".github/workflows/main.yml", event: "schedule",
  run_attempt: 1, status: "completed", conclusion: "success",
  created_at: "2026-12-23T10:00:00Z",
  head_commit: {message: `${sha.slice(0, 7)}: commit subject for ${id}\n\nbody`},
  ...over
});

// commitRuns() reads run.sha and run.pushed, so it takes workflowResults()
// output, not raw API runs. The module keeps actionResult() private; this is
// the same mapping written out here so the test does not depend on the export.
const asAction = (id, sha, over = {}) => {
  const r = run(id, sha, over);
  return {id: r.id, time: Math.floor(Date.parse(r.created_at) / 1000),
    group: "action:" + r.workflow_id, name: r.name, sha: r.head_sha,
    subject: r.head_commit.message.split("\n")[0], pushed: r.event === "push",
    attempt: r.run_attempt, state: r.conclusion ?? r.status};
};

// The full-window range string the module builds, so a fake can tell the
// full window from the halves it splits into.
const fullWindow = [1000, 2000].map(t => m.date(t).toISOString().replace(".000Z", "Z")).join("..");

await section("getRuns()", async () => {
  // One page, no splitting: exactly one request.
  {
    let calls = 0;
    const runs = [run(1, "a".repeat(40)), run(2, "b".repeat(40))];
    const got = await getRuns(1000, 2000, async () => {calls++; return {total_count: 2, workflow_runs: runs};});
    ok("one page is returned as is", calls === 1 && got.length === 2 && got[0].id === 1);
  }

  // Three pages that add up, then stop adding up. Page 1 probes
  // total_count 150, so the module fetches pages 2 and 3; the 103 entries it
  // assembles hold fewer ids than the count promises (the list moved under
  // it, or the count is stale). It calls that "results changed" and
  // re-queries the window in halves, throwing away what it had. Here the
  // halves come back clean, so the call succeeds and hands back 4 runs for a
  // window whose own first page claimed 150 — silently.
  {
    const asked = [];
    const pages = [
      {total_count: 150, workflow_runs: Array.from({length: 50}, (_, i) => run(1 + i, "a".repeat(40)))},
      {total_count: 150, workflow_runs: Array.from({length: 33}, (_, i) => run(51 + i, "b".repeat(40)))},
      {total_count: 150, workflow_runs: Array.from({length: 20}, (_, i) => run(84 + i, "c".repeat(40)))}
    ];
    let threw = "", got = null;
    try {
      got = await getRuns(1000, 2000, async path => {
        const query = new URLSearchParams(path.split("?")[1]);
        const page = Number(query.get("page"));
        asked.push(page);
        if (query.get("created") === fullWindow) return pages[page - 1];
        return {total_count: 2, workflow_runs: [run(900, "d".repeat(40)), run(901, "e".repeat(40))]};
      });
    } catch (e) {threw = e.message;}
    ok("QUIRK: three pages that add up are discarded and re-queried, not reported",
      !threw && asked.length === 4 && got.length === 4,
      `threw ${JSON.stringify(threw)}; pages asked for ${asked.join(",")}; ` +
      `returned ${got ? got.length : "?"} runs for a window that claimed 150`);
  }

  // A total_count the pages cannot satisfy (stale-high, or entries the API
  // will not page out) ends in a throw, but only after the window has been
  // re-queried in halves and each half re-queried again: 7 requests here.
  {
    let requests = 0, message = "";
    try {
      await getRuns(1000, 2000, async () => {requests++; return {total_count: 200, workflow_runs: [run(1, "a".repeat(40))]};});
    } catch (e) {message = e.message;}
    ok("a total_count the pages cannot satisfy throws after re-querying",
      /changed during refresh/.test(message) && requests === 4,
      `threw ${JSON.stringify(message)} after ${requests} requests`);
  }

  // A duplicate id is caught even though the count adds up: the full window
  // reports 4 and answers both pages with the same two runs.
  {
    let calls = 0;
    const got = await getRuns(1000, 2000, async path => {
      calls++;
      const query = new URLSearchParams(path.split("?")[1]);
      if (query.get("created") === fullWindow) {
        return {total_count: 4, workflow_runs: [run(1, "a".repeat(40)), run(2, "a".repeat(40))]};
      }
      return {total_count: 2, workflow_runs: [run(100 + calls, "b".repeat(40)), run(200 + calls, "c".repeat(40))]};
    });
    ok("a duplicate id across pages makes it re-query in halves",
      calls === 3 && got.length === 4 && got[0].id !== 1, `requests ${calls}, ${got.length} runs, first id ${got[0] && got[0].id}`);
  }

  // An incomplete response throws rather than returning nothing.
  {
    let message = "";
    try {await getRuns(1000, 2000, async () => ({workflow_runs: []}));}
    catch (e) {message = e.message;}
    ok("an incomplete response throws", /incomplete workflow response/.test(message), message);
  }
});

await section("workflowResults()", async () => {
  const actions = workflowResults([
    run(1, "a".repeat(40)),
    run(2, "b".repeat(40), {path: "tools/xtop/other.yml"}),
    run(3, "short", {}),
    run(4, "d".repeat(40), {head_commit: {message: "d: no body"}})
  ]);
  ok("runs outside .github/workflows/ and short shas are dropped",
    actions.length === 2 && actions.every(a => a.sha.length === 40));
  ok("the mapping keeps the attempt, state and first subject line",
    actions[0].attempt === 1 && actions[0].state === "success" &&
    actions[0].subject === `${"a".repeat(7)}: commit subject for 1` &&
    actions[1].subject === "d: no body");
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
  // For two runs of one class on one sha the tie-break is `run.time <
  // previous.time`, so the winner is whichever the caller lists first among
  // equals. GitHub lists runs newest-first and collect-ci-status.mjs sorts
  // newest-first, so the newer run wins there; the module does not say so.
  const newestFirst = commitRuns([newer, older, sched]);
  const oldestFirst = commitRuns([older, newer, sched]);
  ok("QUIRK: for equal push state the kept run follows the caller's order, not the newer one",
    newestFirst.get(other).id === 6 && oldestFirst.get(other).id === 6,
    `newest-first kept id ${newestFirst.get(other).id}, oldest-first kept id ${oldestFirst.get(other).id}`);
});

// getExternal(sha, kind, getGitHub) fetches one kind for one commit and
// returns {checkedAt, results}; the caller builds the {sha: {kind: entry}}
// map, as collect-ci-status.mjs does.
await section("getExternal()", async () => {
  const sha = "a".repeat(40);
  const status = await getExternal(sha, "status", async () => ({
    total_count: 3,
    statuses: [
      {id: 1, context: "ci/ci", state: "success", target_url: "https://example.test/1"},
      {id: 2, context: "ci/ci", state: "failure", target_url: "https://example.test/2"},
      {id: 3, context: "codecov/project", state: "success", target_url: "ftp://example.test/3"}
    ]
  }));
  // The first entry the API lists for a context wins (`contexts.has(group)`
  // skips later ones). That is the newest only while the API's default
  // newest-first order holds; the module does not sort or say.
  ok("a repeated status context keeps the first entry listed",
    status.results.length === 2 && status.results[0].id === 1,
    JSON.stringify(status.results.map(r => [r.group, r.id])));
  ok("group is kind:app:name", status.results[0].group === "status::ci/ci", status.results[0].group);
  ok("a non-https target URL falls back to the commit checks page",
    status.results[1].url === m.repository + "/commit/" + sha + "/checks", status.results[1].url);

  const checks = await getExternal(sha, "check-runs", async () => ({
    total_count: 2,
    check_runs: [
      {id: 4, name: "pages", conclusion: "success", app: {slug: "github-actions"}, details_url: "https://example.test/4"},
      {id: 5, name: "coverity", conclusion: "failure", app: {slug: "coverity"}, html_url: "https://example.test/5"}
    ]
  }));
  ok("github-actions check runs are dropped", checks.results.length === 1 && checks.results[0].name === "coverity");
  ok("html_url is used when there is no details_url",
    checks.results[0].url === "https://example.test/5", checks.results[0].url);

  let message = "";
  try {await getExternal(sha, "check-runs", async () => ({check_runs: []}));}
  catch (e) {message = e.message;}
  ok("an incomplete check response throws", /incomplete check response/.test(message), message);
});

console.log(`\n${checks - failures} passed, ${failures} failed`);
process.exit(failures ? 1 : 0);