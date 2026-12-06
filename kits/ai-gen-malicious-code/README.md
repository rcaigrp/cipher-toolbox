# AI-Generated Malicious Code Triage

## Threat
LLM-generated malicious code is estimated to account for ~50% of detected threats by 2025 (up from ~2% in 2021), per public AI-threat reporting. Attackers use LLMs to lower the bar: fluent phishing, weaponized payloads, and scripting that used to need expert craft.

## Who is exposed
- Build/CI pipelines that ingest AI-generated snippets (commits, PRs, dependency code)
- Developers who paste LLM-produced code into production
- Sandboxes / sandboxes and EDR environments that must triage suspicious code

## How the countermeasure works
Static, never-executes triage of code/text. Rule-based heuristics score obfuscation, remote-download-and-run, shell execution, reverse shells, credential/exfil/persistence/anti-analysis patterns, plus AI-telling prose. Falls back to rules-only when no LLM endpoint answers; LLM-assisted scoring is pluggable via LLM_URL (OpenAI-compatible).

## Run
    python3 triage.py <file> [--json]   # exit 1 if verdict=malicious
    python3 test.py

## Non-AI controls
- Human review of any LLM-generated code before merge/deploy
- Static analysis + sandbox execution in a VM, never on the host
- CI gates: reject unsigned or unattributed code
- Egress and runtime allow-lists; treat "LLM-generated" as untrusted input

## Limits
Heuristic, static, not a sandbox; can mis-classify. Sample files are self-written and benign; triage never executes them.
