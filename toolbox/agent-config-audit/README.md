# agent-config-audit

Read-only audit of **AI agent / MCP client configuration files** for the
recurring attack-surface patterns behind MCP hijacking, tool poisoning,
credential theft and prompt-injection persistence. Stdlib-only Python 3
(+ `tomllib` for `.toml`, built in on Python ≥ 3.11). No dependencies, no
network, and it **never executes, fetches, or writes anything it scans** —
configs are parsed as data only.

Why: MCP servers and agent configs are where "the agent" gets its powers.
One malicious or sloppy server entry (shell wrapper, unpinned `npx -y`
package, `LD_PRELOAD` env, `http://` remote, wildcard permissions, or an
injection string in a description field) is a full compromise path that no
runtime guard sees coming. This tool catches the config-level bug class
before the agent ever loads it.

## Install

```sh
python3 agent_config_audit.py --help
```

No installation step. Python 3.8+ for JSON configs; Python 3.11+ also
audits `.toml` (skipped with a notice on older versions).

## Usage

```sh
python3 agent_config_audit.py [path] [options]
```

- `path` — file or directory to audit (default: `.`)
- `--no-recursive` — only files directly in `path` (default: recursive)
- `--json` — machine-readable report on stdout
- `--min-severity {info,low,medium,high,critical}` — exit 1 only at/above
  this level (default `low`)

Auto-detected files: `*.json`, `*.jsonc`, `*.toml`, plus anything named
`mcp.json`, `.mcp.json`, `mcp-config.json`, `mcp_servers.json`,
`claude_desktop_config.json`, `agents.json`, `*mcp*.json`, `*.agent.json`.
Recognised server-block shapes: `mcpServers` / `mcp_servers` / `servers`
wrappers, bare `{name: {command|url}}` maps, and TOML `[mcp_servers.name]`.

## Exit codes (fail-closed)

| code | meaning |
| ---- | ------- |
| 0    | no findings at or above `--min-severity` (parse failures still print a note) |
| 1    | findings at or above `--min-severity` — real findings dominate |
| 2    | usage error, **or** no finding at/above the threshold but ≥1 config failed to parse (a broken config is never "clean") |

Ordering note: parse failures (`CFG_PARSE`) do **not** override a directory
where real findings at/above the threshold exist — a mixed directory with a
critical finding and one broken file exits 1, not 2. Exit 2 only when the
threshold found nothing and part of the input is unknown.

## Rules

| id | severity | what it catches |
| -- | -------- | --------------- |
| A1 | high | remote MCP server over plaintext `http://` (creds/tool traffic in clear) |
| A2 | high | credentials in a server URL (`user:pass@host`) or credential-shaped env vars (`*_TOKEN`, `API_KEY`, …) |
| A3 | critical | server command launched through a shell wrapper (`sh -c`, `cmd /c`, powershell) — metacharacters become code execution |
| A4 | critical | server `cwd` is world-writable (local user can replace what the process runs) |
| A5 | high | package runner (`npx`/`uvx`/`npm`) without an exact pinned version (`pkg@1.2.3`, `pkg==1.2.3`) — supply-chain drift class |
| A6 | critical | env vars that control how processes load code: `LD_PRELOAD`, `NODE_OPTIONS`, `PYTHONPATH`, `BASH_ENV`, `PATH`, … |
| A7 | high | prompt-injection / exfil strings in any config text (descriptions, prompts, args): "ignore previous instructions", "exfiltrate", `curl … \| sh`, base64-decode, "do not tell the user", … |
| A8 | medium | wildcard / all-tools permission grants (`"*"`, `allow: ["*"]`) |
| A9 | low | very broad filesystem scopes in permission lists (`/`, `~`, `**`), missing server binaries |
| A10 | low | duplicate JSON keys (last one silently wins — an injected override could hide a server swap) |

JSONC (`//` comments, trailing commas) is tolerated; genuinely broken JSON
fails closed with exit 2.

## Examples

```sh
# audit one desktop config
python3 agent_config_audit.py ~/.config/claude/claude_desktop_config.json

# sweep a repo for committed agent/MCP configs
python3 agent_config_audit.py ./myrepo --json > report.json

# CI gate: fail only on high+
python3 agent_config_audit.py ./configs --min-severity high
```

Sample output:

```
[CRITICAL] A6_DANGEROUS_ENV  cfg.json :: server 'dangerous-env'
    server 'dangerous-env' sets LD_PRELOAD, which influences how spawned
    processes load code/executables  evidence: /tmp/e…
[HIGH    ] A5_UNPINNED_RUNNER  cfg.json :: server 'unpinned'
    server 'unpinned' runs a package through npx without an exact pinned
    version; the code that executes can change between runs …
17 finding(s): 3 critical, 9 high, 3 medium, 2 low
```

## Safety

- Read-only: parses files, never runs or downloads servers, never writes.
- Secrets are masked in all output (`sk-fak…567890`, `hunter2…` never
  printed in full).
- Heuristic: absence of findings is not a guarantee; review findings.

## Tests

`tests/test_agent_config_audit.py` — 22 unittest cases over fixtures in
`tests/fixtures/` (all fictional, `.invalid` domains, fake keys):

- dirty JSON config → A1, A2 (URL + env), A3, A5, A6, A7, A8, A9 all fire;
  pinned `uvx pkg==1.2.3` server is NOT flagged A5
- clean config → zero findings, exit 0
- TOML `[mcp_servers.*]` dirty config → A1 + A5
- duplicate-key JSON → A10
- broken JSON → CFG_PARSE + exit 2 (fail closed)
- mixed directory (critical finding + broken file) under
  `--min-severity critical` → exit 1 (findings dominate the parse failure);
  broken file alone at critical threshold → exit 2
- `--min-severity` threshold: medium-only fixture exits 0 under `high`,
  1 under `low`
- JSONC comments → parsed, zero findings
- world-writable cwd → A4 (tempdir chmod 0777)
- masking helpers redact secret shapes
- `main()` exit codes 0 / 1 / 2

Run:

```sh
python3 tests/test_agent_config_audit.py
```