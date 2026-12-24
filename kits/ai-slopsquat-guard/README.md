# ai-slopsquat-guard — slopsquatting / halluSquatting detector for AI-generated output

## The threat

Attackers exploit the fact that LLM coding agents **confidently hallucinate
package names, URLs and endpoints that do not exist**, then register or set up
those predicted names and wait for agents and developers to install or fetch
them. This class goes by several names for the same root flaw:

- **Slopsquatting** (a.k.a. hallucination squatting): registering package names
  that LLMs invent, on PyPI, npm and other registries.
- **HalluSquatting**: registering hallucinated URLs/domains/API endpoints.
- **Phantom domains**: the same trick against domain names an AI model predicts.

The common flaw, per ActiveState's July 2026 analysis (BleepingComputer,
2026-07-24): *an AI coding agent treats a hallucinated identifier as a verified
command* — and agents now often run with shell access. An attacker can compute
what an LLM will output (names, URLs) and pre-own it.

Real, documented cases and research:

- **InfoWorld, 2026-07-24** ("Top AIs invent same fake PyPI and npm package
  names"): research shows top AI coding tools hallucinate *consistent* fake
  package names — predictability is what makes the attack cheap for attackers.
- **Aikido, 2026-02-20** ("What is Slopsquatting? The AI Package Hallucination
  Attack Already Happening"): slopsquatting moved from theoretical to observed
  in the wild; registries have typosquat protections but not hallucination
  protections.
- **BleepingComputer, 2026-07-24** (ActiveState): slopsquatting, phantom
  domains and halluSquatting are one attack class; the defense must treat
  AI-suggested identifiers as untrusted input.
- MITRE ATLAS lists "Package Misdirection" as a technique mapped to LLM
  supply-chain attacks (atlas.mitre.org).

## Who is exposed

- Teams using AI coding agents (Copilot-class assistants, agentic CLIs,
  MCP-connected agents) that can run `pip install` / `npm install` / fetch
  URLs without human review.
- CI pipelines that consume AI-generated `requirements.txt` / `package.json`
  from PRs authored with AI assistance.
- Anyone consuming AI-generated docs, READMEs, tutorials or scripts that cite
  packages and endpoints.
- Security teams that own allow-lists: hallucinated names also break
  allow-listing if the allow-list is generated from AI output.

## The countermeasure

`guard.py` parses AI-generated material (agent transcripts, requirements files,
package.json fragments, READMEs, shell logs) and extracts **every package name
and URL**, then layers three checks — all read-only, nothing is ever installed
or executed:

1. **Rules (always on):**
   - fused-name detection (`react-codeshift` ≈ jscodeshift + react-codemod —
     a real hallucination pattern from the research);
   - generic-suffix smell (`*-utils`, `*-tools`, `*-helpers` — classic
     typosquat/slopsquat hiding spots);
   - URL smells: raw-IP hosts, shortened links, TLDs over-represented in
     hallucination-squat registrations;
   - transcript hints (`404`, "doesn't exist", "no matching distribution")
     that a hallucinated name was retried/replaced — the exact moment a
     slopsquatter wins.
   - a small curated allow-list of known-real packages; everything else is
     escalated rather than trusted.
2. **Registry check (opt-in, `--check-registry`):** read-only existence query
   against `pypi.org/pypi/<name>/json` and `registry.npmjs.org/<name>`. A name
   the AI installs but that does **not exist** on the registry is a HIGH
   finding: either the agent hallucinated (fix the prompt/agent) or someone
   squatted it after this output was generated (block/claim the name).
3. **Optional LLM assessment (pluggable):** sends unknown names to an
   OpenAI-compatible endpoint (`LLM_URL`, default `http://127.0.0.1:8080/v1`,
   `--llm-url` to override, `--no-llm` to skip) for an independent
   real-vs-invented read. Fully degrades to rules-only when no model answers.

### Run

```
python3 guard.py <file>                     # rules + optional LLM
python3 guard.py <file> --check-registry    # + read-only PyPI/npm existence check
python3 guard.py <file> --no-llm --json     # machine-readable, offline
```

Exit code 0 = clean, 1 = suspicious findings, 2 = usage error.

### Samples and tests (all fictional; nothing is installed)

- `samples/benign_requirements.txt`, `samples/benign_readme.md` — clean.
- `samples/agent_transcript_slopsquat.txt` — an agent hallucinating
  `react-codeshift` / `fastapi-jwt-authx`, retrying after 404s, then
  installing `dataframe-utils-pro` and citing a raw-IP endpoint and a `.xyz`
  lookalike domain.
- `python3 tests/test_guard.py` — 14 tests, all passing on this machine
  (extraction, rules, stubbed registry 404 handling, end-to-end exit codes,
  JSON output). The LLM layer was verified end-to-end against a local stub
  OpenAI-compatible server and confirmed to degrade gracefully with no model
  running.

## Non-AI controls that matter (the class-wide defense)

- **Never let an agent install unpinned/unreviewed packages.** Human approval
  for every new dependency; agents get an allow-listed package set.
- **Pin + hash** (`pip install --require-hashes`, lockfiles, `npm ci`), and
  install in **ephemeral sandboxes** with no cloud credentials in env.
- **Egress allow-lists** on build/agent networks: only known registry hosts;
  block raw-IP destinations.
- **Registry-side:** orgs can publish defensive "hallucination traps" —
  register the predicted names *themselves* as empty/monitoring-only packages
  (defensive registration, documented by researchers) so squatters get nothing.
- **Monitor install telemetry** for first-seen packages with no release
  history, zero downloads elsewhere, or install-script network activity.
- **Treat AI output as untrusted input** in CI: diff AI-authored dependency
  changes like any other untrusted PR.

## Status / limits

- The curated known-package list is small by design; unknown ≠ suspicious —
  unknown + a smell pattern or registry absence is what escalates.
- Registry checking is off by default (offline-friendly) and does one GET per
  unknown name.
- The LLM layer only *adds* findings; it never clears them.