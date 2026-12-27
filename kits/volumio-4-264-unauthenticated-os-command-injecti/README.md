# Volumio `callMethod` Unauthenticated OS Command Injection — Defensive Kit

**Threat:** CVE-2026-160415 — Volumio **< 4.264**: unauthenticated OS command
injection via the Socket.IO `callMethod` handler on **TCP/3000**, executing as
the `volumio` user or **root** (some plugin commands use `sudo`).
**Fixed in 4.264** (released 2026-12-26). A public PoC exists; NVD lists it as
**not** in CISA KEV and `known_exploited: false` (no confirmed in-the-wild use).

- NVD: https://nvd.nist.gov/vuln/detail/CVE-2026-160415 (CVSS **9.3** CRITICAL,
  CVSS:4.0 vector, CWE-78, status *Received*, published 2026-12-26)
- VulnCheck advisory: https://www.vulncheck.com/advisories/volumio-before-4.264-unauthenticated-os-command-injection-via-socket-io-callmethod
- Vendor fix: volumio3-backend PR #368, commit `96d25e92be38834f207995ad86274a4f4aa36dbc`
  (replace `execSync` with `execFileSync`, per-value validation, auth on every
  `callMethod` entry; also fixes the crash-report plugin's `sendCrashReport`).

> **Note on severity:** one secondary blog (Security Arsenal) quotes CVSS 9.8.
> NVD and VulnCheck both say **9.3** — treat 9.3 as the record.
>
> **Unconfirmed:** whether related PR #369 (webradio exec gated on signature
> verification) is included in 4.264; per-device patched version strings beyond
> the Raspberry-Pi changelog; any in-the-wild exploitation.

## Who is exposed

Any **Volumio device running firmware < 4.264** whose **TCP/3000** is reachable
from an untrusted network (internet, guest Wi-Fi, a non-management VLAN, or a
port-forward). The attack needs **no credentials** — network reachability to
port 3000 *is* the exploit path. Devices fully firewalled to a trusted LAN only
are lower risk but should still be patched.

## What this kit is

Defensive material only: detection rules, hunt queries, a read-only exposure
check, and a dry-run-by-default mitigation script. **No exploit or PoC code is
included or referenced as runnable.** Everything here was tested on the lab
computer (see *Testing* below).

## Files

| File | What it does |
|------|--------------|
| `README.md` | This file. |
| `check_exposure.sh` | **Read-only** check of *this* machine: Volumio footprint, version vs 4.264, TCP/3000 listener + bind address, firewall state. Prints a clear verdict (NOT EXPOSED / PATCHED / AFFECTED / INDETERMINATE) and exit code (0/1/2). |
| `mitigate.sh` | Hardening steps from vendor guidance, **dry-run by default**; only changes things with `--apply` (needs root). Blocks non-trusted TCP/3000, points at the 4.264 upgrade, reminders for detection deployment. |
| `hunt.md` | Hunt queries (Splunk SPL, MS KQL, auditd grep/jq, netflow, on-host persistence triage, inventory scoping) for the behavioural class. |
| `detection/volumio_callmethod_dispatch_suspect.yml` | Sigma: volumio `node` parent spawning a shell with injection metacharacters. |
| `detection/volumio_callmethod_injection_egress.yml` | Sigma: volumio `node` parent spawning a shell running wget/curl/nc/socat/base64//dev/tcp/chmod +s. |
| `detection/volumio_callmethod_persistence_touch.yml` | Sigma: volumio `node` parent touching authorized_keys/cron/systemd/passwd/shadow/ld.so.preload. |
| `detection/volumio_socketio_suspicious_request.yml` | Sigma (webserver logs): socket.io path + a plugin method name + shell metacharacters. |
| `detection/volumio_callmethod.rules` | Suricata: plaintext-HTTP `callMethod` to :3000, plugin method names over clear text, websocket upgrade from untrusted source. **Limitations documented inline** (real dispatch is websocket-encrypted). |
| `detection/volumio_callmethod.yar` | YARA: static code-pattern rules to find vulnerable backend installs and the broader `execSync`-on-client-data class; a post-fix marker. |
| `test.sh` | Test harness: syntax-checks scripts, parses Sigma, compiles+matches YARA against synthetic fixtures, `suricata -T` the rules, runs both scripts. |

## How to use

### 1. Check a machine
```bash
./check_exposure.sh          # exit 0 = not exposed / patched, 2 = affected, 1 = investigate
```
Read-only; safe anywhere. On a Volumio device it reads the version from
`/etc/os-release` / the volumio CLI and reports whether it is `< 4.264`.
Generic distro os-release files (e.g. Debian's `VERSION="13 (trixie)"`) are
ignored — only a Volumio-shaped version (major 4, minor >= 200) counts, and
the check filters its own process tree so the kit's directory name cannot
false-positive a Volumio process.

### 2. Harden while you schedule the upgrade
```bash
./mitigate.sh                # dry-run: prints planned changes, changes nothing
VOLUMIO_TRUSTED_CIDR=10.0.0.0/8 ./mitigate.sh          # set your real mgmt segment
sudo VOLUMIO_TRUSTED_CIDR=10.0.0.0/8 ./mitigate.sh --apply   # actually apply
```
This is a **compensating control**, not a fix: it restricts TCP/3000 to a
trusted segment. **You must still upgrade to 4.264.**

### 3. Hunt
Use `hunt.md` queries against your EDR/SIEM/netflow. The core signal is a
`node`/`volumio` process spawning a shell that runs a network tool or writes
persistence. No IOCs exist in the NVD record — these are behavioural.

### 4. Deploy detection
- Sigma `detection/*.yml` → your SIEM/EDR pipeline (process_creation + webserver).
- Suricata `detection/volumio_callmethod.rules` → add `$VOLUMIO_NET` to your
  variables, then load. See the inline caveat: encrypted websocket payloads are
  **not** inspected by these HTTP rules.
- YARA `detection/volumio_callmethod.yar` → scan backend source trees for
  inventory / variant hunting (finds the vulnerable code *pattern*, not active
  exploitation).

## Testing (what was run on this computer)

`bash test.sh` — all checks pass:
- `bash -n` on `check_exposure.sh`, `mitigate.sh`, `test.sh`.
- All 4 Sigma YAMLs parse and carry `title/logsource/detection/level`.
- YARA compiles (yara-python 4.5.4 in the kit `.venv`) and matches a synthetic
  *vulnerable* fixture (unauth dispatch + `execSync` interpolation + sudo) while
  **not** matching a synthetic *fixed* fixture (execFileSync + validation + auth).
- `suricata -T` (Suricata 7.0.10) accepts all rules.
- `check_exposure.sh` runs and returns a valid verdict; version-verdict logic
  tested via `VOLUMIO_VERSION_OVERRIDE` for 4.200 / 3.999 (AFFECTED, exit 2) and
  4.264 (PATCHED, exit 0).
- `mitigate.sh` dry-run exits 0, prints `[DRY-RUN]` markers, and leaves
  listener/iptables state unchanged; rejects an unknown flag with exit 2.

Fixtures are synthetic and created in a temp dir by the test, then removed.
The kit `.venv` (yara-python, pyyaml) is auto-created/re-installed by `test.sh`
when missing and is removed per the disk-tidy rule after the kit is finished.

## Caveats / unknowns
- Suricata rules only see **plaintext** HTTP; the live attack rides the
  engine.io websocket upgrade (often wss). Host-side Sigma rules + perimeter
  SNI/JA4 are the reliable detection path.
- CVSS discrepancy (9.3 vs 9.8) noted above; 9.3 is the NVD/VulnCheck record.
- Per-device patched builds beyond the Raspberry-Pi changelog are unconfirmed —
  verify the actual running build, not just the product family.
