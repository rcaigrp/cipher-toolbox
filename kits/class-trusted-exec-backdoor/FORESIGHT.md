# Foresight — the "trusted-execution" backdoor class

**Date:** 2026-12-24 · **Status:** live story, disclosure < 24 h old

## 1. The pattern in one paragraph

A package ships a daemon that runs **as root on a schedule**, reading its work
list (cron.d fragments, crontabs, anacrontab) from paths a **local unprivileged
user can write**. The daemon "helpfully" checks that work list for integrity
(SHA-256/allowlists/signatures) so it can *refuse* tampered jobs — but the
integrity check itself has a gate the attacker can satisfy. The attacker
therefore only needs to drop a file with the right **size** and **hash** into a
directory anacron already reads, and the *defence* is what authorises the
payload to run as root. The security control is the backdoor.

This is not "malware in a tarball" (xz, CVE-2024-3094). It is not "bad patch
with malicious intent in the repo" either. It is the **defence primitive being
weaponised**: a hash/size check designed to *reject* bad input that the attacker
can make *accept* his input. Same control shape, opposite outcome.

## 2. The concrete confirmed case (what the CVE record says)

From NVD (verified via the cve tool, record `CVE-2026-159651`, published
2026-12-25):

> "anacron 2.3-46 through 2.3-53, including 2.3-50ubuntu1 in Ubuntu 26.10
> (Stonking), has a local code-execution backdoor, exploitable by a user able to
> create /tmp content that matches a specific SHA-256 hash. This backdoored
> software executes by default, as root, in a current production non-LTS Linux
> desktop distribution. A mitigating factor is that exploitation generally
> requires local access, and the content that matches the specific hash may
> realistically only be known by the backdoor's author. 2.3-53.1 is a fixed
> version." — CVSS 7.0 (HIGH), CWE-506, not in CISA KEV, `known_exploited: false`.

Primary disclosure (openwall oss-security, message 2026/12/24/12, authored
2026-12-23 23:59 PST by Charlie Schaezlein of Google, cc Joshua Graham, Anthony
Weems, Drew Monroe):

> "During an audit of Debian packages, we discovered a backdoor in anacron
> affecting versions 2.3-46 through 2.3-53. This backdoor allows an attacker to
> run a 4KB payload matching a specific sha256 hash as root."

Mechanism, per the Debian Salsa commit log I read directly
(`salsa.debian.org/debian/anacron/-/commit/2ae4c002…`, authored Dec 15 2025 by
"Henri P", committed Dec 16 2025 by Lance Lin, closing bug#1120956):

- the commit is titled **"add support for checking scripts"** — it adds SHA-256
  hashing (`sha256.c`, `base64.c`) and a `read`/`runjob` gate so anacron "checks
  the hash of job scripts before running".
- The check compares the **size** of the file the attacker controls and then its
  **SHA-256**, and accepts the file when both match the values baked into the
  build. The attacker's payload has to be **exactly 4 KB** and hash to the
  author's chosen value.
- Two commits are cited by NVD as the fix: `2ae4c002…` (the "checking" commit)
  and `2a7124685…` (the revert/cleanup in 2.3-53.1). The disclosure says the
  backdoor "was added in 2ae4c002… to fix bug#1120956" — i.e. it rode in on a
  legitimate-looking maintenance commit, ~1 month before disclosure.

**What is confirmed vs. unknown:**

- Confirmed (NVD + openwall + the commit I read): the versions, the 4 KB +
  SHA-256 gate, that it runs as root by default, the fix version 2.3-53.1.
- Unknown / not published: the specific SHA-256 and the payload bytes. The
  disclosure states "the specific payload is unknown, but presumably is a
  stager that runs additional code." NVD says only "the content that matches the
  specific hash may realistically only be known by the backdoor's author."
- Not claimed by any source I saw: that this was exploited in the wild, or
  attribution of "Henri P" / the maintainer chain. **Do not treat either as
  established.**

## 3. Why more of this is coming

1. **The control is fashionable.** Every "software supply-chain integrity" push
   (SLSA, Sigstore, distro allowlists, "verify before execute") adds exactly
   this primitive: a hash/size/allowlist gate in front of a privileged
   execution path. The more such gates ship, the more "gate bypass" bugs are
   possible. Anacron 2.3-50 *added* the check in Dec 2025 and got the backdoor
   *because of* the check — the failure mode is structural, not specific to
   anacron.
2. **The attack surface is everywhere.** cron-family daemons run on basically
   every Linux host, read root-owned config from paths that are often writable
   by the local user or by a low-priv service account, and execute that work as
   root. The pattern is: *root process, predictable input path, weak or
   bypassable input gate, no drop of privilege.* That shape appears in cron,
   anacron, at, batch, systemd timers with user units, and in custom "job
   runners" (log shippers, agent updaters, backup schedulers, update
   checkers).
3. **Maintenance-commit cover is cheap.** The backdoor hid in a *fix* commit
   with a real bug number. "Silent/look-legitimate change to a security-relevant
   file" is the cheapest way to land a backdoor in a widely-installed package,
   and no downstream distro re-reviews every upstream maintenance patch.
4. **AI-assisted audit finds it, but only after it lands.** Google's audit
   found this in Debian. Expect the *class* to surface more often (AI scanners,
   reproducible-build diffing, "what changed in the last N commits" tooling) —
   which means defenders should adopt the same diff-the-security-relevant-file
   discipline *before* the next one, not after.

## 4. Variant analysis — where else the same flaw likely lives

These are **hypotheses to check, not confirmed CVEs.** I have not verified a
CVE for any of them; treat the confidence as my read of the pattern.

| Product / component | Shared design? | How sure I am |
|---|---|---|
| **vixie-cron / cronie /ISC cron, `cron.d` fragments** | Yes: reads `/etc/cron.*` as root; some distros allow user `cron.d` writes via group membership or ACLs. Any added "hash the job before running" gate has the same bypass shape. | **Medium-high** — same daemon family, same config model. |
| **systemd timers + user units** | Partial: a *root* timer that `ExecStart`s a path under `/tmp`, `/var/tmp`, `/run/user/<uid>`, or a user-writable `~/.config` is the same "root executes attacker-controlled path" shape even without a hash gate. | **High** as a *class*, low as "the same bug". |
| **at / batch** | Yes: `at` reads job files as root from a spool dir; permissions on the spool dir are the control. | **Medium**. |
| **Custom job runners / agent updaters / backup schedulers** | Yes, and these are the most likely *future* anacrons: a root service that polls a directory for work and (maybe) "verifies" it. Home-grown, rarely diff-reviewed. | **High** as a class. |
| **Package-manager / update-daemon "verify then run" hooks** | Yes: a hook that checks a hash/allowlist *then* runs the thing is the same primitive. | **Medium**. |
| **Other distros carrying the same anacron commit** | Yes — NVD already names Ubuntu 26.10 `2.3-50ubuntu1`; Debian shipped 2.3-46..53. Any distro that pulled the 2ae4c002 commit is in scope. | **Confirmed by NVD** for Ubuntu + Debian; others unknown. |

**Bottom line:** the *specific* anacron backdoor is one CVE. The *class* —
"integrity/allowlist gate in front of a root execution path, with the gate
satisfiable by the attacker" — is the thing to defend against, because the
control keeps getting added.

## 5. Early-warning signs to watch

- **Diff noise on security-relevant files.** Any commit that touches a
  job-reading / job-running / "check" path in cron-family code, especially
  adding a *new* hash/size/allowlist comparison. `git log -p -- runjob.c
  readtab.c` style review, not just `git log --oneline`.
- **A "fix" commit with a big added-line count and no test.** The anacron commit
  was +1668/-183 across 11 files for a one-bug fix. That ratio is a smell.
- **Reproducible-build / tarball-diff alerts.** Distro build infra that diffs
  the upstream tarball against the previous release should flag new `.c` files
  (`sha256.c`, `base64.c`) added under a "checking" banner.
- **oss-security / distro-announce threads** titled "backdoor", "malicious",
  "unexpected hash" — the anacron one was 7 replies deep in < 24 h.
- **ZDI upcoming / Full Disclosure** entries for "local privilege escalation in
  <cron-family> via crafted job file".
- **A new "verify before execute" flag appearing in a release note** for a
  scheduler — read the *implementation* of the verify, not just the changelog.

## 6. What a team should do NOW (before the next CVE)

**Inventory (ask these questions today):**

1. Which hosts run a cron-family daemon **as root** that reads jobs from a path
   writable by a non-root user or service account? (`/etc/cron.d`, `/var/spool/cron`,
   `/var/spool/anacron`, user crontabs, systemd user timers).
2. Does any scheduler have a **hash / size / allowlist check** in front of an
   execute path? Find the code (`sha256`, `md5`, `allow`, `verify`, `check`).
3. Is that check **fail-open** (runs the job if the check errors) or
   **fail-closed**? Fail-open is the bug shape.
4. Are the job spool directories **not** world/group-writable, and not symlink-
   following (`O_NOFOLLOW`, sticky bit, `fs.protected_symlinks=1`)?
5. For the *current* case: are you on Debian anacron 2.3-46..2.3-53, or Ubuntu
   26.10 `2.3-50ubuntu1`? Fixed = **2.3-53.1**.

**Hardening (class-wide, not anacron-specific):**

- Run schedulers **drop-privileged**: the job-runner process should not be root
  when it reads the work list; only the *dispatch* to a named job should be.
- Make integrity checks **fail-closed** and **not** the sole gate: a match
  should not be sufficient to run; it should be *necessary* with a separate
  allowlist of job *owners*.
- `chmod` job spool dirs `0700 root:root`, `fs.protected_symlinks=1`,
  `fs.protected_hardlinks=1`, mount `/tmp` `nodev,nosuid,noexec` where a
  scheduler must not execute from `/tmp`.
- **Reproducible builds + tarball diffing** in your own build pipeline for any
  scheduler you compile; alert on new hashing/crypto source files.

**Monitoring / detection (the point of this kit):**

- Hunt for: a root-owned scheduler about to execute a file that is **world- or
  group-writable**, or lives under `/tmp`/`/var/tmp`/`/dev/shm`, or is
  **exactly 4096 bytes** (the anacron payload size) or matches a known-bad hash.
- Sigma rule: a process created by `cron`/`anacron`/`atd` whose executable path
  is in a world-writable dir, or whose parent is a scheduler and child has a
  4096-byte binary.
- YARA: scan installed scheduler binaries for the *shape* of the gate
  (size+sha256 compare then exec) rather than one hash.
- Hunt query (Splunk/EQL-ish, see `detections/hunt.md`) for the behaviour.

## 7. The check script

`scripts/check_trusted_exec.sh` is **read-only**: it looks for installed
cron-family daemons, inspects their config/spool paths for world/group-
writable job dirs, lists files that are exactly 4096 bytes under those dirs, and
optionally hashes candidate job files so you can compare against a known-bad
hash *you* supply (it never hardcodes the anacron hash — that value is not
public). It changes nothing. Dry-run by default; `--mitigate` is **not**
implemented (a mitigation here is "upgrade the package", which the script only
reports, never performs).

Tested on this computer: see `tests/` and the run log in `README.md`.
