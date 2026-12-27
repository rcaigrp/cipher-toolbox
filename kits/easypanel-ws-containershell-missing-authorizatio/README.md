# Easypanel `/ws/containerShell` missing authorization — defense kit (CVE-2026-160307)

Defensive kit for **CVE-2026-160307**: Easypanel **up to 2.30.0** is affected by a
**missing authorization** (CWE-862 / CWE-863) in the **Container Shell** component, in the
file/route `/ws/containerShell`. The attack is remote, the **exploit is published**, and it
needs only **low-privilege panel access**. NVD lists CVSS **8.6 HIGH** (the lead's "9.9" is
the researcher's suggested score, not the NVD record), **not** in the CISA KEV catalogue as
of 2026-12-27. NVD status is **Deferred** and the record was **published 2026-12-27**; the
vendor was contacted early and **did not respond**, so **there is no vendor-confirmed fixed
version** — that is the single most important unknown in this kit.

What this means operationally: you cannot patch your way out today. You reduce reachability,
you audit accounts and tokens, and you watch for the host-side effect (a container shell
that should not have been opened).

Who is exposed:
- Any Easypanel instance **≤ 2.30.0** whose panel is reachable by an attacker — including
  panel accounts you issued months ago and never rotated.
- **Every** panel account and API token is a path: the flaw needs low privilege, so a
  read-only or project-only account is enough.
- Blast radius depends on the host: a container shell on a machine with a root-owned
  Docker socket is effectively host root.

Sources (only these; everything else in this kit is inference and is labelled as such):
- [NVD CVE-2026-160307](https://nvd.nist.gov/vuln/detail/CVE-2026-160307) — record checked
  2026-12-27: published 2026-12-27, status Deferred, CVSS 8.6 HIGH, CWE-862/863,
  "Easypanel up to 2.30.0", exploit published, vendor unresponsive.
- [VulDB CVE-2026-160307](https://vuldb.com/cve/CVE-2026-160307) and
  [vuln/465578](https://vuldb.com/vuln/465578) — references attached to the NVD record.
- Researcher write-up referenced by NVD:
  `github.com/Ev3rR3d/easypanel_cve` → `Easypanel_containershell_rce`. **Not downloaded or
  run**; this kit contains no exploit or PoC content.

**Unconfirmed / not established by the material:**
- No confirmed fixed version. A vendor changelog entry for 2.32.2 dated 2026-07-08
  (security hardening for project access checks, file uploads, logs, WordPress actions)
  was seen in investigation material, but **no direct fix-to-CVE mapping** is established —
  do not tell your team "2.32.2 fixes this" on the strength of that.
- No confirmed exploitation in the wild. NVD carries no KEV/CISA flag.
- No verified OpenCVE result count, no verified 2.42.0 release date, no "five months
  stale" characterisation.
- CVE-2026-160311 was checked against NVD and CVE.org on 2026-12-27 and **no record
  exists** — do not cite it.

---

## Files

### `check_exposure.py` — read-only exposure check for THIS host
Run `python3 check_exposure.py`. Exit code 0 = nothing risky found, 1 = findings, 2 = could
not complete. It looks for the Easypanel binary and reads its `--version` output, lists
listeners owned by an easypanel process (`ss -ltnp`), flags a listener on `0.0.0.0`/`::`,
probes `http://127.0.0.1:<port>/ws/containerShell` **on this machine only** to see whether
the route answers without credentials, reports Docker socket presence/mode and the local
container list, and reports whether the service account sits in the `docker` group. It
sends no request to any other host, starts/stops/execs nothing, and writes nothing.
Re-run after every upgrade.

### `mitigate.sh` / `mitigate.py` — hardening, DRY-RUN by default
`./mitigate.sh` prints every action and the command it would run; `./mitigate.sh --apply`
executes them; `./mitigate.sh --json` emits the plan for ticketing. Six actions:
`firewall-panel` (take the panel port off public interfaces via ufw, skipped with a note if
ufw is absent — it will not install anything), `proxy-auth` (nginx/Caddy snippet that
allowlists sources and forces a second factor in front of `/ws/`, plus a 403 for
`/ws/containerShell` from non-admin sources), `audit-accounts` (config locations and the
credential-bearing files to review — it never prints secret values), `docker-socket-audit`
(who can write the socket, i.e. the real blast radius), `auditlog` (the auditd/journald
setup the Sigma rules depend on), `rotate-tokens` (manual UI steps — no CLI path is
confirmed in the material, so none is invented).

### `detection/sigma_cve_2026_160307_easypanel_docker_exec.yml`
Three Sigma rules, behaviour-based so they fire on any variant of the class, not just this
payload: (1) `docker`/`podman` CLI `exec`-style invocation from the panel process context,
(2) a shell spawned with an easypanel parent image, (3) `docker exec` whose session
ancestry is neither `sshd` nor the panel service. Convert with `sigma convert -t <backend>`
against your own backend; the kit ships no converter dependency.

### `detection/easypanel_ws_containershell.yar`
Three YARA rules: the panel's own container-shell route registration (`/ws/containerShell`
with a websocket/`ExecCreate` marker — an inventory and variant-analysis marker, it will
match a stock build), the argv/history shape of a host-driven container shell, and a raw
websocket request line for memory dumps or PCAP-derived files. Fixtures in
`detection/testdata/` are inert text used by the tests.

### `detection/suricata_easypanel_containershell.rules`
Three active rules plus one commented baseline: any request to `/ws/containerShell`
(sid 8310607), a GET to that path **without** a websocket upgrade header — probe/scanner
shape (8310608), and a websocket-upgrade session observed on the response side (8310609).
Monitoring only: the container shell is a legitimate feature, so these alert, they do not
block. Verified with `suricata -T` (3 signatures loaded, 0 failed) on Suricata 7.0.10.

### `hunt.md`
Hunt queries for the host-side effect and the access-log side: Splunk SPL for `docker exec`
with a panel parent (process and auditd variants), SPL for panel access from unknown
sources with user-agent scoring, Microsoft KQL for Windows-hosted Docker/panel, container
exec-creation queries, and plain `grep`/`journalctl`/`jq`/`ss` one-liners you can run on
the panel host with no SIEM. Ends with a hit-vs-noise table and a retention note: extend
the vhost access-log retention **before** you start hunting, or the web side of the hunt is
gone.

### `tests/run_tests.sh`
Runs everything checkable on this machine: Python and bash syntax, Sigma YAML parse plus a
structural check (title/id/logsource/detection/level/condition), YARA compile and two
fixture matches, `suricata -T` on a temp config, both scripts in dry-run (including the
`--json` plan shape), and the exposure-check helpers against a temporary Easypanel fixture
(a fake `easypanel --version` binary and a loopback listener that answers 401) which the
test creates and removes. Latest run: **passed=14 failed=0**.

---

## Class-wide view (what else to check)

`/ws/containerShell` is one route in a family of panel features that all end in "run or
read something privileged on a container or the host": file managers, log tails, upload
handlers, database/WordPress management actions, backup jobs. The bug class is
**missing authorization on a privileged websocket/HTTP handler** — the route checks that
you are logged in and forgets to check that you own the resource.

Where the same pattern probably lives, and what to do about it now:
- **Every other `/ws/` and `/api/` handler** that takes a server/container/service id.
  Enumerate the real path set from your own access logs (`hunt.md` §5d), then test each
  one for cross-project object reference: request an id that belongs to another project
  with a low-priv account. That is an authorization review you are allowed to do on your
  own instance.
- **Object-reference checks in general.** The durable fix is not a per-route middleware
  list; it is a single ownership assertion at the resource layer (every handler resolves
  the id through a scope-filtered query). If your codebase has per-route auth checks, that
  is the smell.
- **Defences that stop the class, not this CVE:** panel behind VPN or an IP allowlist
  (`mitigate.sh` `proxy-auth`/`firewall-panel`); least-privilege panel accounts, with the
  docker group off the service account where the feature set allows; egress and
  syscall-level behaviour detection for "web-facing process spawns a shell" rather than
  signature matching on a path; short token lifetimes so a stale token is not a standing
  path.
- **Negative-day note:** the vendor is unresponsive and the CVE record is Deferred, so the
  next signal is more likely to be a silent release-note fix or a researcher follow-up than
  an official advisory. Watch the Easypanel repo's release notes and oss-security for a
  fix that mentions authorization on websocket handlers, and treat "panel upgraded, exploit
  traffic continues" as the trigger to stop trusting the version story and rely on the
  reachability controls instead.

## What to prepare now
1. Run `check_exposure.py` on every Easypanel host and on the image tag you deploy.
2. Put the panel behind VPN or an allowlist today; do not wait for a patch that the vendor
   has not published (`mitigate.sh`).
3. Audit every panel account and token; revoke what you cannot name; rotate the rest.
   Assume published exploit + low-priv requirement = existing credentials are burned on any
   host that was reachable.
4. Turn on process accounting and the `easypanel_exec` audit key, then deploy the Sigma and
   Suricata rules; run `hunt.md` §5 to build your `/ws/` baseline.
5. Confirm the blast radius: Docker socket ownership, and whether the panel account is in
   the `docker` group.
