# class-trusted-exec-backdoor

Foresight kit for the **"trusted-execution" backdoor class**, anchored on the
live anacron case: **CVE-2026-159651** (NVD, published 2026-12-25, CVSS 7.0,
CWE-506) — anacron 2.3-46..2.3-53 ships a local code-execution backdoor where a
*root* scheduler runs a job file a local user can plant, gated by a SHA-256 +
size ("4 KB") check that the attacker can satisfy. Disclosed on oss-security
2026-12-23 (message 2026/12/24/12, Charlie Schaezlein / Google). Fixed in
anacron **2.3-53.1**.

The point of the kit is the **class**, not the one CVE: every "verify before
execute" / allowlist / integrity gate added in front of a privileged execution
path is a candidate for the same gate-bypass bug.

## Contents

```
FORESIGHT.md                              the pattern, variant analysis, what to do now
detections/
  sigma_scheduler_writable_job.yml        root scheduler -> job in writable dir / 4096 B
  anacron_gate_shape.yar                  YARA: shape of the size+SHA-256 exec gate
  hunt.md                                 Splunk / EQL / osquery / auditd hunt queries
scripts/
  check_trusted_exec.sh                   READ-ONLY exposure check (no mitigation performed)
tests/
  run_test.sh                             self-test (plants a 4096 B file under /tmp, cleans up)
```

## What the check script does (and does not do)

`scripts/check_trusted_exec.sh` is **read-only**. It:

1. finds installed cron-family daemons / enabled units (anacron, cron, crond,
   cronie, atd),
2. prints scheduler package versions so you can compare to the fixed 2.3-53.1,
3. checks the job-reading paths (`/etc/cron.d`, `/var/spool/cron`,
   `/var/spool/anacron`, `/etc/anacrontab`, …) for group/world-writable perms or
   symlink following,
4. lists files that are **exactly 4096 bytes** under job + user-writable paths
   (the anacron payload size),
5. computes SHA-256 of job files and, with `--badhash HEX`, flags any file
   matching a hash **you** supply. It never hardcodes a hash — the anacron
   payload hash is not public.
6. reports `fs.protected_symlinks` / `fs.protected_hardlinks` /
   `fs.protected_regular`.

It **never** runs a job, **never** modifies a file, and has **no** `--mitigate`
(the correct mitigation is "upgrade the package", which it only reports).

### Usage

```bash
./scripts/check_trusted_exec.sh                    # local host, read-only
./scripts/check_trusted_exec.sh --badhash <hex>    # also flag a hash you supply
./scripts/check_trusted_exec.sh --json             # machine-readable
./scripts/check_trusted_exec.sh --help
```

Exit codes: `0` nothing notable, `1` something to look at, `2` usage error.

## Tested on this computer (2026-12-24/25)

- `bash -n scripts/check_trusted_exec.sh` → **SYNTAX OK**.
- `tests/run_test.sh` → **ALL TESTS PASSED** (6/6): exit-code sanity, 4096-byte
  finder, `--badhash` match, `--badhash` no-false-positive, `--json`, `--help`.
  The test plants one 4096-byte file under `/tmp` with a unique name and removes
  it; nothing else is touched.
- `yarac detections/anacron_gate_shape.yar` → **compiles**; `yara` against a
  synthetic file containing the gate strings (`path_to_hash`,
  `hash_file_size`, `DEFAULT_SIZE 4096`, `check_exists`, `sha256_hash`,
  `b64_ntop`, "modified from glib source code") → **fires**; against a clean
  file → **silent**.
- Sigma rule parsed with pySigma (`SigmaCollection.from_yaml`) → **loads**,
  valid UUID id, `logsource product=linux service=auditd`, detection block with
  `selection_parent` / `selection_writable_path` / `filter_noise` / `condition`.
  (Backend conversion to a specific SIEM was not run: no backend plugin is
  installed in this environment; the rule structure itself is validated.)

## Sources (primary, read directly)

- NVD record **CVE-2026-159651** (via the cve tool): versions, 4 KB + SHA-256
  gate, runs as root by default, fixed 2.3-53.1, CWE-506, not in KEV.
- openwall oss-security **2026/12/24/12** (2026-12-23, Charlie Schaezlein /
  Google): "backdoor in upstream anacron since Dec 2025", 4 KB payload matching
  a specific sha256 runs as root.
- Debian Salsa commit **2ae4c002** ("add support for checking scripts", Dec 15
  2025, closes bug#1120956): the diff I read to ground the YARA strings —
  `sha256.c`, `base64.c`, `DEFAULT_SIZE 4096`, `path_to_hash`/`hash`/
  `hash_file_size`, `check_exists()`, `sha256_hash()`, `launch_job()`.

## Status / unknowns

- The **specific SHA-256 and payload bytes are not public** (NVD + disclosure
  both say only the author knows them). The kit therefore detects the *shape*
  and the *exposure*, not the exact payload.
- No source I read claims in-the-wild exploitation or attribution; do not treat
  either as established.
