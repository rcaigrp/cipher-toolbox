# persistence-hunt

Read-only audit of Linux **persistence mechanisms** — the locations an attacker
uses to keep access after initial compromise, and the file-permission footguns
that make those locations writable by other users. Persistence is the final
stage of every intrusion class (ransomware, APT, commodity malware, web-shell
escalation), so this tool is threat-agnostic.

Checks, per mechanism:

| Mechanism | Paths | What it flags |
|---|---|---|
| cron | `/etc/crontab`, `/etc/cron.d`, `/etc/cron.{hourly,daily,weekly,monthly}`, `/var/spool/cron/crontabs` | `curl/wget | sh` one-liners, reverse shells, jobs invoking scripts under `/tmp/`, `/var/tmp/`, `/dev/shm/`, group/world-writable crontabs |
| systemd units | `/etc/systemd/system`, `/run/systemd/system` (incl. `.wants` trees) | `Exec*=`/`PIDFile=` under world-writable paths, fetch-and-execute, reverse shells, writable unit files |
| init scripts / rc.local | `/etc/init.d/*`, `/etc/rc.local` | same content patterns; rc.local presence (INFO) |
| shell profiles | `/etc/profile`, `/etc/profile.d/*.sh`, `/etc/environment`, `~/.bashrc`, `~/.profile`, `~/.bash_profile`, `~/.zshrc` (root + `/home/*`) | fetch-and-execute, reverse shells, world/group-writable rc files |
| `ld.so.preload` | `/etc/ld.so.preload` | any presence (MEDIUM: global library hijack vector) |
| udev rules | `/etc/udev/rules.d`, `/lib/udev/rules.d` | `RUN+=` executing world-writable paths or shell pipes |
| apt hooks | `/etc/apt/apt.conf.d/*` | `DPkg::Pre/Post-Invoke`, `APT::*-Invoke` |
| authorized_keys | `~/.ssh/authorized_keys` (root + `/home/*`) | world-writable file or `.ssh` dir, group/world-broad perms on `.ssh`, suspicious forced-command entries, empty file (INFO) |

Severity: `HIGH` (fetch-and-execute, reverse shell, world-writable persistence
file, /tmp exec, udev RUN+= from /tmp), `MEDIUM` (group-writable, ld.so.preload,
apt hooks, odd authorized_keys), `LOW` (group-writable dir feeding root-run
mechanisms), `INFO` (rc.local present, empty authorized_keys).

## Install

Python 3.8+, **stdlib only**. No dependencies, no network.

## Usage

```
python3 persistence_hunt.py [root] [--json] [-q]
```

- `root` — filesystem root to scan (default `/`). Pass a prefix to audit a
  mounted image, container rootfs, or test fixture: `python3 persistence_hunt.py ./fixture_dirty`
- `--json` — machine-readable findings (severity, path, line, detail) for SIEM/pipelines
- `-q` — print only the finding count

Exit codes: **0** = no findings, **1** = findings (inspect output), **2** = usage/scan error.
Unreadable files (e.g. permission-denied) are reported as warnings on stderr and
do not abort the scan — but they can hide findings; run as root for a complete audit.

## Examples

```
$ python3 persistence_hunt.py tests/fixture_dirty
HIGH   etc/cron.d/fetcher:1
       remote fetch-and-execute one-liner
HIGH   etc/init.d/legacy:2
       remote fetch-and-execute one-liner
HIGH   etc/systemd/system/odd.service:4
       exec/timer unit references world-writable path
...
$ echo $?
1

$ python3 persistence_hunt.py --json tests/fixture_dirty | jq '.counts'
{ "INFO": 1, "LOW": 0, "MEDIUM": 5, "HIGH": 6 }
```

## Tests

```
bash tests/run_tests.sh
```

21 assertions from `tests/run_tests.sh` plus 28 pattern cases in
`tests/test_patterns.py` (run automatically as step 8 of the suite).

The end-to-end run covers a dirty fixture (`tests/fixture_dirty/`: malicious
cron, init script, systemd unit under /tmp, cron.hourly job invoking a /tmp
script, world-writable crontab, group-writable `profile.d` script, per-user
`~/.bashrc`, udev RUN+= /tmp, apt Pre-Invoke hook, ld.so.preload, empty
authorized_keys), a clean fixture (`tests/fixture_clean/`) and an unreadable
fixture that the test builds itself in a temp folder (two `chmod 000` files,
created and removed by `run_tests.sh`; skipped when running as root). It checks
expected findings present/absent, exit codes 0/1/2, JSON structure
(`tests/check_json.py`), quiet mode, unreadable files warned once each and
reported in the JSON `errors` list, and a real read-only scan of `/`.

`tests/test_patterns.py` pins the detection patterns directly: attack payloads
must match, and real-world unit lines that merely *mention* a world-writable
path (`ExecStop=/usr/bin/rm -f /var/tmp/stale.pid`,
`ExecStart=/usr/bin/grep -c /tmp/x /var/log/syslog`) must not be reported.
Run it alone with `python3 tests/test_patterns.py`.

## Safety

Strictly read-only: opens files for reading and stats paths only; never writes,
deletes, downloads or executes anything it finds. No `curl`/`subprocess`/`eval`
anywhere in the tool.

## Known limits

- Pattern heuristics, not a verdict: benign `curl | sh` updaters exist; review
  each hit.
- Does not audit: kernel modules, initramfs, eBPF, PAM modules, SSH CA
  `Match` blocks, user shell rc files outside `/home/*` (custom home dirs),
  container images, or fileless persistence (systemd units in `/etc` are
  covered; units shipped inside images are not).
- File-permission checks run with the scanning user's view; use root/sudo.