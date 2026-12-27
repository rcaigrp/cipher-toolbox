# Tools
- ai-senior-officials-impersonation
- ai-voice-cloning-triage
- cisa-nvd-checker
- cve-sweep
- cve-to-detection
- file-parsing-tools
- host-hardening-check
- inventory-cve-checker
- ioc-hash-sweep
- ioc-sweep
- kev-nvd-checker
- kev-diff
- linux-hardening-checker
- listener-diff
- log-hunt
- try
- secret-sweep
- yara
- velociraptor
- kev-deadline-tracker
- syft
- hadolint
- rule-linter
- clamav
- lockfile-audit
- semgrep
- promptfoo
- cert-check
- eml-triage
- git-repo-audit
- workflow-scan
- ai-egress-filter
- k8s-manifest-audit
  - **persistence-hunt** (2026-12-12): read-only stdlib-only audit of Linux persistence mechanisms (cron, systemd units, init/rc.local, shell profiles, ld.so.preload, udev RUN+=, apt Pre/Post-Invoke hooks, authorized_keys) for fetch-and-execute one-liners, reverse-shell patterns, execs from world-writable paths, group/world-writable persistence files, and permission footguns. `--root PREFIX` audits a mounted image/fixture; `--json` for pipelines; exit 0/1/2. 18/18 tests pass (`tests/run_tests.sh`, dirty+clean fixtures, unreadable fixture built in a temp dir by the test itself and removed at the end, real scan of /).
- **ai-egress-filter** (2026-12-15): read-only stdlib-only scanner for credentials crossing an AI agent's egress boundary (chat reply, PR text, generated file, piped stdout). Two layers: 18 structured secret shapes (AWS AKIA/ASIA, GitHub/GitLab/npm/PyPI tokens, OpenAI/Anthropic `sk-`, Slack, Google, Stripe, JWT, PEM blocks, bearer tokens, `user:pass@url`, password/token assignments) + high-entropy opaque tokens (>=24 chars, >=4.0 bits/char Shannon, tunable). Findings are always redacted to `head4…tail4 len=N` so report output is itself safe to paste; `--redact` emits a sanitized copy; `--allowlist` regex file for placeholders; `--json`, `--stdin`, `--min-severity`; exit 0/1/2 fail-closed. 16/16 unittest tests pass (`tests/test_ai_egress_filter.py`, fictional fixtures; clean fixture asserts zero findings). Gotcha learned: `\b` does NOT match between `_` and a letter in Python re — `\bpassword\b` misses `db_password`; use `(^|[^A-Za-z0-9])` for identifier-suffixed keys. Dogfooded on this folder: 1 low-severity FP (pip package list) after tuning length floor 24.

## workflow-scan learnings (2026-12-10)
- **PyYAML line numbers**: `yaml.safe_load` / `get_single_data()` return constructed
  Python objects with no source positions, and `add_multi_constructor` is NOT called for
  tags already in `yaml_constructors`. The working pattern for line-accurate findings:
  subclass `SafeLoader`, override `compose_node()` to stash `node.__line__ =
  node.start_mark.line + 1`, then call `loader.get_single_node()` (NOT get_single_data)
  and walk the MappingNode/SequenceNode/ScalarNode graph directly.
- **YAML 1.1 `on:` quirk**: GitHub workflows use `on:` which PyYAML parses as boolean
  `True` as a dict key. With the node-graph approach, `_scalar_text(k) == "on"` matches
  the scalar's textual value regardless, so the quirk disappears.
- **Fail closed**: any unreadable/unparseable workflow must exit 2, not 0 — a file that
  cannot be parsed could be hiding findings.
- Dogfooded on a local kernel-project checkout (20 workflows): found 11 HIGH (W2 x7, W3 x1,
  W5 x3); spot-checked W5 hits are real (secrets.GITHUB_TOKEN / signing key used in jobs of
  a pull_request-triggered workflow).
- Test venv deleted after testing (house rule): rebuild with `uv venv && uv pip install pyyaml`.

## kits/cve-2026-150454 learnings (2026-12-12, kit tests)
- **Suricata `established` on synthetic pcaps**: `flow:established` silently
  drops rules during offline pcap tests unless the pcap contains a full TCP
  handshake. For "anything sent to the uplink" alerts (exposure/precondition
  hunting), prefer `flow:to_server` without `established` — it fires on
  handshake attempts and scan traffic too. Live-verified with podman
  jasonish/suricata:8.0.
- **Sigma field-to-field comparison is not expressible**: `field|lt:
  other_field` fails pysigma with "Modifier SigmaLessThanModifier incompatible
  to value type". When a rule needs "declared length < handler minimum",
  match concrete tiny values instead (documented in the rule), or move the
  comparison into the parser/backend.
- **`|in` is not a Sigma modifier**: plain list syntax (`field: [a, b]`) is
  the correct multi-value match; pysigma errors on the modifier.
- **sigma-cli backend pipelines**: `sigma convert -t splunk` errors without a
  processing pipeline; `--without-pipeline` validates the rule itself and is
  the right check in CI-style tests.
- Reusable pattern proven again: fixtures + shell test harness (`tests/
  run_tests.sh`, 21 checks: shellcheck, YAML parse, sigma-cli validate, YARA
  compile + match/no-match on vuln/mitigated/clean fixtures, dry-run
  no-change assertion) makes a defensive kit self-verifying on any host.
- **url-triage** (2026-12-13): offline read-only triage of URLs from phishing waves / AI-generated docs / agent transcripts. Checks: IDN homograph + punycode + confusable codepoints, raw IPs, abuse TLDs, embedded credentials, shorteners, edit-distance brand impersonation (built-in demo list + --brands file), entropy/length smells, '@'-in-path host ambiguity; opt-in --resolve DNS check only, never fetches URLs. Python stdlib only. Exit 0/1/2, --json for pipelines. 15/15 unittest cases pass (tests/test_url_triage.py, fictional fixtures).
- **mailauth-check** (2026-12-19): read-only stdlib-only DNS audit of a domain's mail-auth posture (SPF/DMARC/DKIM/CAA/MX) — answers "can an attacker spoof mail from this domain?", the precondition question for phishing/BEC waves. Flags SPF missing/+all/multiple-record permerror/>10-lookup-budget/softfail-only, DMARC missing/p=none/no-rua, compound no-SPF+no-DMARC as SPOOF_FULL_EXPOSURE; DKIM selector probing is honestly labelled inconclusive (wildcard-DKIM trap documented with live example.com evidence). `--json`, `--resolver`, `--domains-file`; exit 0/1/2 fail-closed (DNS failure = exit 2, never "safe"). 22/22 offline unittest tests pass (synthetic wire-level DNS fixtures); live smoke vs example.com/github.com matched dig. Gotcha on this box: tailnet resolver 100.100.100.100 SERVFAILs all public TXT — tool fails closed, use --resolver 1.1.1.1:53.
- **Suricata rule-kit testing gotchas** (2026-12-21, keycloak CVE-2026-127227 kit): `suricata -T` with a minimal hand-written suricata.yaml fails on `$EXTERNAL_NET`/`$HOME_NET` unless `vars: address-groups:` is defined — stock configs have it, test configs must too. `classtype:notrack` does not exist in Suricata 7 (use `misc-action`); the warning is non-fatal but fails CI-style "0 warnings" checks. Multi-line (backslash-continued) rules break naive line-based validators — join continuations before checking, or just rely on `suricata -T`.

- **k8s-manifest-audit** (2026-12-21): read-only scanner for attack-surface /
  misconfiguration patterns in Kubernetes manifest YAML (container-escape and
  privilege-escalation bug classes, not one CVE). 13 rules K1-K13: privileged
  containers, hostPath (sensitive-path aware), hostPID/IPC/Network, dangerous
  capability adds (two tiers), plaintext secret-shaped env values (heuristic),
  allowPrivilegeEscalation, runAsUser:0/runAsNonRoot:false, image pinning
  (digest vs tag vs :latest/untagged), RBAC wildcard verbs/resources and
  escalate/bind/impersonate verbs, bindings to system:anonymous/unauthenticated,
  missing securityContext, group/world-writable secret volume modes,
  procMount:Unmasked. PyYAML-only (uv venv), node-tree walk via
  `yaml.compose_all` for file+line+kind+JSONPath-ish location, multi-doc
  aware, `--stdin`, `--json`, `--min-severity`, recursive dir walk; exit
  0/1/2 fail-closed (bad YAML or missing path = 2, never silent clean). No
  cluster access, no network, no --apply. 31/31 unittest tests pass
  (`tests/test_k8s_manifest_audit.py`, fictional fixtures dirty/clean/
  rbac_dirty/edge_cases). Gotchas learned: PyYAML `MappingNode.value` is a
  list of (key,value) TUPLES — zip them directly, not `[0::2]/[1::2]`; K9
  reports verbs:* and resources:* as two findings (distinct misconfigs);
  K5 is a name heuristic (review, not proof). Companion to workflow-scan
  (CI side). Test venv deleted after testing (house rule): rebuild
  `uv venv && uv pip install --python .venv/bin/python pyyaml`.

- **agent-config-audit** (2026-12-22): read-only, stdlib-only audit of AI
  agent / MCP client config files (`claude_desktop_config.json`, `.mcp.json`,
  `mcp-config.json`, `config.toml`, `*mcp*.json`, `*.agent.json`) for the
  recurring MCP-hijack / tool-poisoning / agent-RCE attack-surface patterns
  from the beat (MCP tool poisoning, agent config as privilege vector) — not
  one CVE. 10 rules A1-A10: plaintext `http://` remote MCP server, creds in
  server URL (`user:pass@host`) or credential-shaped env vars, shell-wrapper
  launch (`sh -c` / `cmd /c` / powershell, metachars = code exec), world-writable
  server `cwd`, unpinned `npx`/`uvx`/`npm` runner (supply-chain drift class),
  dangerous code-loading env vars (`LD_PRELOAD`, `NODE_OPTIONS`, `PYTHONPATH`,
  `BASH_ENV`, `PATH`, …), prompt-injection/exfil strings in any config text,
  wildcard/all-tools permission grants, broad filesystem scopes, duplicate
  JSON keys / duplicate server names (A10, raw-text check since dicts collapse).
  Recognises `mcpServers`/`mcp_servers`/`servers` wrappers, bare
  `{name:{command|url}}` maps, TOML `[mcp_servers.name]` (tomllib, Py≥3.11),
  JSONC comments and trailing commas. Never executes/fetches/writes what it
  scans; evidence is secret-masked. `--json`, `--min-severity`, `-r`.
  Exit contract (fixed ordering bug this session): findings at/above threshold
  → 1 even if a file failed to parse; parse failure (`CFG_PARSE`) → 2 only
  when nothing at threshold exists (fail closed, but never masks real findings).
  22/22 unittest tests pass (`tests/test_agent_config_audit.py`, fictional
  fixtures dirty/clean/dup_keys/broken/jsonc/mixed_severity/dirty_config.toml).
  Gotchas learned: (1) don't count CFG_PARSE findings toward the exit
  threshold — separate `real` vs `unparsed` lists via a `PARSE_RULES` set;
  (2) medium-only fixture for threshold tests must actually be medium (an
  `http://` URL is A1 HIGH, not medium — wildcard `permissions.allow: ["*"]`
  is the reliable medium fixture); (3) JSON duplicate keys are invisible to
  `json.loads` (last wins) — A10 needs a raw-text pass. Companion to
  cisco-ai-mcp-scanner trial in CATALOG.md (that one audits tool
  *descriptions* of a live server; this audits the client-side config files
  before any agent loads them).

- **inventory-cve-checker** (2026-12-24): read-only stdlib-only matcher of a
  software inventory (`[vendor:]product:version` lines) against CISA KEV
  (name-level; the feed has no version data) and NVD (per-CVE records with
  real `versionStartIncluding/Excluding` + `versionEndIncluding/Excluding`
  range evaluation, best-CVSS extraction, negated-node handling). Verdicts:
  VULNERABLE (KEV hit or NVD range includes version) / REVIEW (version not
  evaluable — pre-release suffix, non-numeric, malformed bound — or no data;
  fails closed, never a silent pass) / NOT_MATCHED (version outside every
  published range — "no data", not "safe"; the notice is always printed).
  Exit 0/1/2 (1 = ≥1 VULNERABLE, incl. unevaluable-range REVIEW; 2 = input
  or fetch error). `--fetch` downloads the official KEV feed + per-CVE NVD
  records into `.cache/` (24 h freshness, stale cache is a fallback only);
  NVD burst rate-limited to ~6.5 s/CVE and 403/429 responses honoured via
  Retry-After / "wait N seconds" parsing with a 60 s cap and 3 retries.
  37/37 unittest tests pass (`tests/test_inventory_cve_checker.py`,
  fictional-vendor/year-2099 fixtures, HTTP monkeypatched — no network in
  tests). Live-verified against the real feeds: fresh run 79 s/12 CVEs
  enriched (Tomcat 9.0.50 + HTTP Server 2.4.50 → 12 VULNERABLE), cached
  re-run 0.06 s with zero HTTP calls and identical output. Gotchas learned:
  (1) the per-CVE sleep must be skipped for cache hits — sleeping blindly
  between all KEV-matched CVEs made cached runs take a minute; (2) test the
  retry path by monkeypatching `urllib.request.urlopen` and raising
  `HTTPError` with a "wait N seconds" body — `HTTPError` is a real
  `OSError` subclass so bare `except OSError` catches it silently unless
  you assert on the retry count; (3) keep NVD's 6.5 s unauthenticated
  spacing — bursts get 403s, and the error page carries the wait hint.
  No exploit code, no writes outside `.cache/`, no remote scanning.

- **git-repo-audit** (2026-12-25): read-only stdlib-only supply-chain/compromise
  audit of a LOCAL git repo or bare mirror — checks the bug/artifact CLASSES
  behind repo compromise (symlink-into-.git artefacts à la CVE-2026-159562,
  exec-vector git config like core.fsmonitor/sshCommand/credential.helper `!`,
  credentialed or `ext::` remote and .gitmodules URLs, committed/working-tree
  hooks, objects alternates, unsigned HEAD as INFO). Runs only git read
  commands (rev-parse/ls-tree/cat-file/config --list/remote -v/log); never
  executes or writes what it audits; URL creds and ext:: payloads redacted in
  output. `--history` walks all commits (`--max-commits`, default 5000),
  `--include-global`, `--min-severity`, `--fail-on` (default MEDIUM, HIGH
  always fails), `--json`; exit 0/1/2. 20/20 unittest tests pass
  (`tests/test_git_repo_audit.py`, fictional temp-dir fixtures — exec config,
  credentialed/ext:: remotes, committed symlink into .git, .gitmodules,
  hooks, severity filtering, JSON, bare mirror, error paths); smoke-tested on
  this box: live clone with core.sshCommand + credentialed remote → 2 HIGH,
  exit 1, creds shown as `[REDACTED]@`; fixture repo with committed
  `evil -> ../.git/config` → HIGH SYMLINK_INTO_GIT, exit 1. Gotchas learned:
  (1) passing a whole command as one argv string to subprocess (`["git",
  "-C", repo, "rev-parse --x"]`) fails with "'rev-parse --x' is not a git
  command" — split with shlex before exec; (2) `git config --list -z` emits
  `key\nvalue\0` records (NUL-terminated pairs, NOT tab-separated entries) —
  parse by partition("\n") over NUL-split records; (3) `git rev-parse
  --is-bare-repository` errors in a worktree — probe `--is-inside-work-tree`
  and `--absolute-git-dir` for validity, not the bare probe; (4) a test that
  builds its own fixture must match the tool's documented default
  (INFO reported by default → a "clean repo exits zero" test must pass
  `--min-severity MEDIUM` or assert on the INFO line, not "no findings").
