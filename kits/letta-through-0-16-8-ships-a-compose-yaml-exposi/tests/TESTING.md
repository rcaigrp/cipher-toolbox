# Testing record — letta compose exposure kit

Date: 2026-12-12. All tests run on the lab computer only, defensive only.
Tools: `uv venv` (.venv, removed after testing per disk-tidy policy) with
`yara-python 4.5.4` and `pyyaml`.

## Detection rules (`tests/test_rules.py`) — RESULT: ALL CHECKS PASSED (exit 0)

- **YARA** (`detection/yara/letta_compose_exposure.yar`): compiles with
  yara-python 4.5.4. `vulnerable-compose.yaml` and `vulnerable.env` fixtures
  match both rules; `hardened-compose.yaml` fixture matches **neither**
  (anchored regexes reject rotated values like `letta_app_x9f2`).
- **Sigma** (3 rules): all parse as valid YAML with title/logsource/detection/
  condition. Simplified matcher assertions: COPY…PROGRAM rule matches exactly
  the 1 synthetic COPY line and ignores benign lines; default-superuser login
  rule matches the 1 `user=letta` auth line and ignores the rotated user;
  sensitive-path rule matches the 2 `/v1/admin|tools/run` lines and ignores
  `/v1/health`. (Not run through sigma-cli/pysigma — no backend configured;
  rules are hand-verified against the sample logs.)
- **Suricata** (`detection/suricata/letta_exposure.rules`): all 5 alert rules
  pass header-syntax validation (msg/sid/rev/content structure). The suricata
  binary is not installed on this machine, so `suricata -T` was NOT run —
  stated plainly.

## Scripts

- `check_exposure.py` (read-only):
  - On this (clean) machine: exit 0, "VERDICT: CLEAN".
  - With a planted vulnerable `compose.yaml` in the scan path: flags all four
    patterns (default user, default password, published 5432, legacy image),
    prints "VERDICT: EXPOSED", exit 1.
- `mitigate.sh` (dry-run default):
  - Dry-run against sandboxed vulnerable fixtures: exit 0, prints 5 WOULD
    changes, files verified byte-identical afterwards (diff).
  - `--apply` against the same sandbox: exit 0, 5 changes made; resulting
    compose.yaml re-parsed as valid YAML (services intact); port bindings
    rewritten to `127.0.0.1:5432`/`127.0.0.1:8283` with quotes preserved;
    `LETTA_SERVER_SECURE: "true"` inserted inside each service's `environment:`
    block; default `letta`/`letta` creds and the `postgresql://letta:letta@`
    URI replaced with generated values; new creds stored in
    `rotated-credentials.txt` mode 600; `.bak.*` backups kept.
  - Second dry-run after apply: idempotent (no further changes proposed).
  - Sandbox and generated credential file deleted after testing (no key-shaped
    material left in the kit).
- `compose_py_helper.py`: exercised through mitigate.sh apply tests; YAML-safe
  editing verified by re-parsing the output with pyyaml.

## Bugs found and fixed during testing

1. YARA rule 2 used an invalid `it` iterator variable → rewritten.
2. YARA rule 1 matched hardened fixture (`letta_app_…` starts with `letta`) →
   anchored regexes with `\b` boundaries.
3. mitigate.sh first sed-based port rewrite dropped a closing quote on
   `${LETTA_PG_PORT:-5432}:5432` → replaced with regex-based python helper.
4. mitigate.sh appended `LETTA_SERVER_SECURE=true` to YAML at top level,
   breaking structure → helper now inserts inside `environment:` blocks with
   correct indentation (verified by pyyaml re-parse).
5. mitigate.sh did not update `postgresql://letta:letta@` connection URIs →
   now rewritten alongside the credentials.
6. Comment lines mentioning `LETTA_SERVER_SECURE` caused a false "already set"
   → check now ignores commented lines (`^[^#]*LETTA_SERVER_SECURE`).
7. `compose_py_helper.py` `rotate-creds` missed `${VAR:-letta}` fallback
   defaults (the credential compose falls back to) → replaced with a plain
   literal, keyed by USER vs PASSWORD on the line.
8. Same function inserted an unquoted generated password into the YAML
   replacement; a hex password starting "5a…" made `re.sub` treat `\5` as a
   group reference and crash ("invalid group reference 15") → replacements now
   use a lambda (no escape processing) and generated passwords are quoted when
   non-alphanumeric; mitigate.sh shortens generated passwords to 30 hex chars.
9. `set_secure` skipped an `environment:` block whenever ANY line merely
   MENTIONED `LETTA_SERVER_SECURE` (e.g. the fixture's NOTE comment saying the
   flag is absent) → now only real key lines (`^\s*"?LETTA_SERVER_SECURE"?\s*[:=]`)
   count; verified idempotent on rerun.
10. `check_exposure.py` flagged `127.0.0.1:5432:5432` (already loopback-pinned
    by mitigate.sh) as "5432 published to host" → pattern now anchors the host
    side and ignores the three-part/loopback forms and connection URIs.
11. `check_exposure.py` reported "hardening flag present" for any mention of
    `LETTA_SERVER_SECURE`, including comments → now only counts an actual
    `LETTA_SERVER_SECURE: true/1/yes/on` assignment.

## Tool tests (added 2026-12-12, attempt 2)

- `tests/test_tools.sh`: **ALL TOOL CHECKS PASSED (exit 0)** — 21 checks:
  helper `--help` exits 0; rotate-creds on bare, `${VAR:-letta}`, and compose
  fixtures (values, URI, special-char quoting, YAML re-parse via pyyaml);
  set-secure adds to both env blocks and is idempotent; bind-localhost rewrites
  both fixture forms with valid YAML; `bash -n`, `--help`, `--dry-run` on
  mitigate.sh all exit 0.
- End-to-end sandbox (fake `$HOME`, fixtures copied in): `mitigate.sh` dry-run
  byte-identical; `--apply` exit 0 with no traceback, creds file mode 600,
  backups kept; `check_exposure.py` flips from 2 CRITICAL "EXPOSED" (default
  creds + published port) to 1 CRITICAL after apply, the only remaining flag
  being the un-fixable `image: letta/letta` EOL reference (migration required).
- Re-run of `tests/test_rules.py` after the fixes: still ALL CHECKS PASSED
  (exit 0). `check_exposure.py --help` exit 0.
