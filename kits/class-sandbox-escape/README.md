# class-sandbox-escape

Defence kit for one bug **class**, not one CVE: **the sandbox boundary is broken through the
privileged host-side component that serves the sandbox's requests** — FUSE/virtiofs/9p
daemons, CUSE/device passthrough, file descriptors held across `pivot_root`, and runtime
self-re-exec (`/proc/self/exe`). Triggered on this beat by the chained gVisor escape
reported 2026-12-08 and its direct sibling, Kata Containers' guest-root → host-root escape.

Read `FORESIGHT.md` first: the pattern, the variant analysis (which products share the
design), the early-warning signs to watch, and what a team should do **now**, before the
next CVE. This README is only about what is in the folder and how to run it.

## What is here

```
FORESIGHT.md                     the analysis: pattern, why more is coming, what to do now
mitigate.py                      DRY-RUN-BY-DEFAULT hardening plan (installs nothing unless asked)
checks/
  check_exposure.py              read-only exposure check for this class on the local host
detections/
  broker_path_escape_cron.yml    Sigma/auditd: broker writes an absolute host path
  device_node_in_container_store.yml  Sigma/auditd: device node in a container-writable location
  runtime_privilege_flags.yml    Sigma: containers started with privilege-eroding flags
  broker_containment_disabled.yml Sigma: broker run as root with its own containment off
  broker_strings.yar             YARA: seal-and-re-exec marker + broker option strings
  hunt_queries.md                SIEM-shaped + plain-shell hunts H1–H7 (no SIEM required)
tests/
  test_check_exposure.py         unit tests for the checker (version parsing, severities, exit codes)
  test_detections.py             proves every Sigma rule parses AND converts; YARA positive/negative
  test_mitigate.py               proves mitigate.py is read-only by default
```

## Running it on your own machine

Everything below is **read-only by default** and needs no network.

```sh
# 1. Exposure check (no arguments = inspect the local host only)
python3 checks/check_exposure.py
python3 checks/check_exposure.py --json                 # machine-readable findings
python3 checks/check_exposure.py --scan-image my.image  # device nodes baked into an image
python3 checks/check_exposure.py --yara detections/broker_strings.yar

# 2. Mitigation plan — prints what it WOULD do and changes nothing
python3 mitigate.py
python3 mitigate.py --report /tmp/plan.txt              # also save the plan to a file
python3 mitigate.py --apply-audit                       # only if you actually want the audit rules

# 3. Detections
# Splunk SPL (this box's installed backend):
sigma convert -t splunk --without-pipeline detections/broker_path_escape_cron.yml
# List the targets/pipelines your own sigma install has, then pick one:
#   sigma list targets ; sigma list pipelines
```

Dependencies: `check_exposure.py` and `mitigate.py` run on the Python standard library
alone (3.8+). The optional R9 check (`--yara`) needs `yara-python`, listed in
`checks/requirements.txt` (`uv pip install -r checks/requirements.txt`). The Sigma rules
are plain YAML; converting them needs pySigma plus a backend.

`check_exposure.py` exit codes: `0` = no HIGH findings, `1` = at least one HIGH (or device
nodes found in scanned images), `2` = usage error. It never writes, never runs a container,
never contacts the network.

`mitigate.py` is dry-run by default: it prints observed state, the audit rules it *would*
install, and a numbered list of manual actions it will **never** automate (image
pruning, flag removal, broker reconfiguration are human decisions).

## Tests

```sh
python3 -m pytest tests -q
```

The tests verify: version parsing and pre-fix version detection in the checker; severity
ordering; `/dev/cuse`-style nodes reported HIGH; planted-node fixtures producing a non-zero
exit; every Sigma rule parsing and converting to a non-empty SIEM query; the YARA rule
matching its positive fixture and staying quiet on an ordinary binary; and that
`mitigate.py` shells out to nothing unless `--apply-audit` is given.

## Scope and limits

* Defensive only. No exploit code, no scanning of machines other than the local host.
* Version strings for "known-fixed" come from public reporting named in `FORESIGHT.md`;
  confirm against the vendors' own advisories before you act on them.
* The Sigma rules assume auditd + a log pipeline; adapt field names to your SIEM. The
  hunt queries in `detections/hunt_queries.md` give both SIEM-shaped and plain-shell forms.
