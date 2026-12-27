# Class-wide detections -- artifact drift

These catch the BEHAVIOUR (a fix exists that your inventory cannot see), not one
CVE. All are defensive: read-only queries and log searches.

Files:
- `sigma/` -- Sigma rules for host/process telemetry
- `hunt/` -- log hunt queries (Splunk SPL, Elastic EQL, and grep-able)
- `suricata/` -- not applicable to this class, and that is the point (see below)

## Why there is no network detection here

Every case in this class is a **state mismatch between what exists and what is
running/recorded**, inside your own estate. There is no attacker packet to see,
no C2 beacon, no payload. A Suricata/IDS signature has nothing to match on until
an attacker is already using the gap. So the detection surface for this class is:

1. **Host state** -- Sigma rules on package/database and process events.
2. **Inventory disagreement** -- hunt queries comparing two sources of truth
   (package DB vs. running process vs. image digest vs. advisory).
3. **Upstream signal** -- the advisory itself, watched before a CVE exists.

That third one is the negative-day half: the wolfSSL bypasses were public on
oss-security with **no CVE ids**, so a CVE-fed scanner was structurally blind to
them from day one. Watching the mailing list and vendor release notes is not a
nice-to-have here, it is the only primary detection.

## Sigma rules

| Rule | What it catches | Confidence |
|---|---|---|
| `proc_running_deleted_binary.yml` | a process whose executable was deleted/replaced -- patched, never restarted | High |
| `library_updated_process_not_restarted.yml` | package install followed by continued use of a replaced library | Medium |
| `package_manager_disabled_or_pinned.yml` | update channel closed, so fixes silently stop arriving | Medium |
| `container_floating_tag_running.yml` | container runs from a mutable tag | Medium |
| `single_file_app_deployed_outside_package.yml` | admin tool written to disk by hand, not by a package | Medium |

Tune the `D1`/`D2` severity to your estate. The deleted-binary rule is the
highest-value one: it is a near-certain signal of "the fix is on disk but not in
memory", and it is cheap.

## Hunt queries

`hunt/artifact_drift_hunts.md` has ready-to-run queries for:

- package DB vs. running process start time (installed *after* start => not loaded)
- image digest vs. tag (did the tag move after we pulled?)
- components with no package owner (blind spot list)
- single-file apps deployed with no package or lockfile

## Known blind spots in these detections (stated plainly)

- **Shell-script services**: `/proc/<pid>/exe` resolves to the interpreter, so
  deleting the script produces no deleted-executable event. Verified in
  `tests/test_drift_check.py::test_shell_script_deletion_is_correctly_NOT_flagged`.
- **Statically linked binaries** leave no mapped-library trail at all.
- **Container internals**: from the host you see the image digest, not whether
  the process inside restarted.
- **Cross-suite Debian/Ubuntu**: a mixed host makes "the distro version"
  meaningless; the suite-skew check exists for this, but it only tells you the
  inventory is unreliable, not which packages are wrong.