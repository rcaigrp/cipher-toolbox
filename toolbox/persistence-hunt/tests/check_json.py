#!/usr/bin/env python3
# check_json.py — verify the --json output of persistence_hunt.py.
#
# Usage: check_json.py <json-file> <expected-root-suffix> [--expect-error]
#
# Checks, in order:
#   1. the file is valid JSON and has the documented top-level keys
#      (root, counts, findings, errors — see README "JSON output");
#   2. counts is complete (every severity present) and the per-severity counts
#      add up to the length of the findings list;
#   3. every finding has path/detail/severity, the severity is a known one,
#      and line (when present) is a positive int;
#   4. root ends with the suffix given on the command line (so a caller cannot
#      accidentally check the output of a different scan);
#   5. with --expect-error, the errors list is non-empty and every entry is a
#      string (used for the unreadable-file fixture in run_tests.sh).
#
# Exits 0 on success, non-zero with a message on any failed check.

import json
import sys

SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH")  # must match persistence_hunt.SEVERITIES


def die(msg: str) -> None:
    print(f"json check FAILED: {msg}", file=sys.stderr)
    sys.exit(1)


def main(argv) -> int:
    args = [a for a in argv[1:] if a != "--expect-error"]
    expect_error = "--expect-error" in argv[1:]
    if len(args) != 2:
        print("usage: check_json.py <json-file> <expected-root-suffix> "
              "[--expect-error]", file=sys.stderr)
        return 2

    json_file, root_suffix = args

    try:
        with open(json_file, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except OSError as exc:
        die(f"cannot read {json_file}: {exc.strerror or exc}")
    except json.JSONDecodeError as exc:
        die(f"{json_file} is not valid JSON: {exc}")

    for key in ("root", "counts", "findings", "errors"):
        if key not in data:
            die(f"missing top-level key {key!r} (got {sorted(data)})")
    if not isinstance(data["root"], str) or not data["root"]:
        die(f"root is not a non-empty string: {data['root']!r}")
    if not isinstance(data["findings"], list):
        die("findings is not a list")
    if not isinstance(data["errors"], list):
        die("errors is not a list")

    counts = data["counts"]
    if not isinstance(counts, dict):
        die("counts is not an object")
    missing = [s for s in SEVERITIES if s not in counts]
    if missing:
        die(f"counts is missing severities {missing} (got {sorted(counts)})")
    for sev, n in counts.items():
        if not isinstance(n, int) or isinstance(n, bool) or n < 0:
            die(f"counts[{sev!r}] is not a non-negative int: {n!r}")
    unexpected = sorted(set(counts) - set(SEVERITIES))
    if unexpected:
        die(f"counts has unknown severities {unexpected}")

    findings = data["findings"]
    for i, f in enumerate(findings):
        if not isinstance(f, dict):
            die(f"findings[{i}] is not an object: {f!r}")
        for key in ("path", "detail", "severity"):
            if key not in f or not isinstance(f[key], str) or not f[key]:
                die(f"findings[{i}] is missing a non-empty {key!r}: {f!r}")
        if f["severity"] not in SEVERITIES:
            die(f"findings[{i}] has unknown severity {f['severity']!r}")
        if "line" in f and f["line"] is not None:
            if not isinstance(f["line"], int) or isinstance(f["line"], bool) or f["line"] < 1:
                die(f"findings[{i}].line is not a positive int: {f['line']!r}")

    total = sum(counts.values())
    if total != len(findings):
        die(f"counts sum to {total} but there are {len(findings)} findings")
    for sev in SEVERITIES:
        actual = sum(1 for f in findings if f["severity"] == sev)
        if actual != counts[sev]:
            die(f"counts[{sev}]={counts[sev]} but {actual} findings have that severity")

    if not data["root"].endswith(root_suffix):
        die(f"root {data['root']!r} does not end with expected suffix {root_suffix!r}")

    if expect_error and not data["errors"]:
        die("expected at least one entry in errors (--expect-error) but got none")
    for i, e in enumerate(data["errors"]):
        if not isinstance(e, str) or not e:
            die(f"errors[{i}] is not a non-empty string: {e!r}")

    print(f"json ok: {len(findings)} findings, {total} by severity, "
          f"{len(data['errors'])} unreadable file(s); root={data['root']}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))