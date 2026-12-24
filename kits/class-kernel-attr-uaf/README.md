# class-kernel-attr-uaf

Defensive foresight kit for the **Linux kernel sysfs/configfs attribute-handler
UAF / double-free class** — attribute `show()`/`store()` handlers that read,
free, or reassign a heap pointer **without holding the subsystem lock**, plus
the fact that **kernfs does not serialise concurrent writes** to the same
attribute through distinct open file descriptions.

Verified anchor CVEs (NVD, re-checked with the CVE tool): CVE-2025-71274 (rpmsg
`driver_override_show` race, CWE-362, 7.8 HIGH), CVE-2026-89831 (f2fs
`critical_task_priority` missing `s_umount`), CVE-2025-21943 (gpio-aggregator
attribute handlers, 4.7 MEDIUM), and CVE-2026-99441 (nvmet-auth DH-HMAC-CHAP
UAF, 8.8 HIGH — the closest confirmed nvmet anchor). CVE-2026-139677 is a
*kernfs* lock-scope/DoS issue kept here as adjacent context, not an instance of
this class. The NVMe DH-HMAC-CHAP sysfs double-free on the beat feed is reported
to Full Disclosure 2026-12-22 but has **no CVE record yet** — treated as
unconfirmed (see FORESIGHT.md).

**Defensive only.** No exploit code, no race-trigger code. `check_exposure.py`
is read-only and only inspects the current machine.

## Contents

| File | What it is |
|---|---|
| `FORESIGHT.md` | The pattern, verified CVEs, variant analysis, early-warning signs, what to do now. |
| `check_exposure.py` | Read-only exposure check (nvmet target, class attributes, writable /sys, CAP_SYS_ADMIN, hardening, version). `--help`, `--json`. |
| `detections/class-kernel-attr-audit.rules` | auditd watch rules for the class's sysfs/configfs attributes + cap/bpf grants. |
| `detections/class-kernel-attr-writes.sigma.yml` | Sigma: unexpected writes to class attributes. |
| `detections/class-kernel-attr-fabric-suricata.rules` | Suricata: NVMe-oF/TLS target-plane precondition (network side). |
| `detections/hunt-queries.md` | Read-only hunt queries to inventory the surface and audit the source. |
| `tests/` | Unit tests for the check script and detection-artifact syntax. |

## Run the check (read-only)

```
python3 check_exposure.py          # human report
python3 check_exposure.py --json   # machine-readable
```

## Run the tests

```
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

## Load detections

- auditd: `sudo auditctl -R detections/class-kernel-attr-audit.rules`
  (remove with `auditctl -d ...` when done).
- Sigma / Suricata: feed through your normal SIEM/IDS pipeline; set
  `$HOME_NET`/`$TARGET_NET` in the Suricata file to your fabric segments first.
