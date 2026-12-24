#!/usr/bin/env python3
"""
rls_inventory_check.py — READ-ONLY exposure inventory for the RLS/DLS-bypass class.

What it does (all local, no network, no scanning, nothing modified):
  1. Reads a user-supplied inventory file (JSON or YAML-ish) listing analytics engines
     in the estate and their row/document-level policy config + secondary read paths.
  2. Flags every engine/path combination where a known RLS/DLS bypass pattern applies
     (secondary read path without policy re-attachment, saved-object migration without
     policy diffing, long-lived handles, user-supplied RLS expressions).
  3. Prints a report and exits 0 (informational). If --strict, exits 1 when any HIGH
     finding exists, for use in CI.

It never connects to any engine. It is a checklist automation, not a scanner.

Usage:
  python3 rls_inventory_check.py samples/inventory.example.json
  python3 rls_inventory_check.py inventory.json --strict

Inventory format (JSON): see samples/inventory.example.json
"""

import argparse
import json
import sys

# Known bypass pattern -> description + matched CVE (verified 2026-12-19)
PATTERNS = {
    "secondary_path_no_policy": {
        "severity": "HIGH",
        "why": "Query path can reach storage without re-attaching the row/document policy "
               "(Pinot GAPFILL / lookup-join class: CVE-2026-140126, CVE-2025-48912-adjacent design).",
        "fix": "Re-attach policy at the storage/view layer or block the path for low-privilege roles.",
    },
    "saved_object_migration_no_policy_diff": {
        "severity": "HIGH",
        "why": "Transforms/pipelines/saved searches are migrated or cloned without diffing "
               "security headers before/after (Elasticsearch CVE-2026-139851 class).",
        "fix": "Add a post-migration check that no security header/role was dropped; snapshot configs.",
    },
    "long_lived_reader_handle": {
        "severity": "MEDIUM",
        "why": "PIT/scroll/cursor handles outlive authorization context (CVE-2026-141150 class).",
        "fix": "Minimum TTL; invalidate handles on permission change; monitor open handles.",
    },
    "user_supplied_rls_expression": {
        "severity": "HIGH",
        "why": "RLS predicate is built from user-supplied SQL/expression fragments (Superset "
               "CVE-2025-48912 class: sub-queries escape the parser).",
        "fix": "Parameterize row filters; never concatenate user fragments into policy predicates.",
    },
    "policy_at_broker_only": {
        "severity": "MEDIUM",
        "why": "Single enforcement layer at the broker/coordinator; a second bypass is a full leak.",
        "fix": "Second enforcement at storage (source-DB RLS, per-tenant schemas, pre-filtered views).",
    },
    "malformed_entry": {
        "severity": "LOW",
        "why": "Inventory field is missing, null or the wrong type, so the checks for it could "
               "not run. A blank field silently looks like 'no risk' in a checklist.",
        "fix": "Fix the inventory entry and re-run so the real checks apply.",
    },
    "unpatched_engine": {
        "severity": "HIGH",
        "why": "Engine version below the known-fixed release for a verified RLS/DLS CVE.",
        "fix": "Upgrade. Fixed releases: Elasticsearch 8.19.21/9.4.6/9.5.2; Pinot 1.6.1; Superset 4.1.2.",
    },
}

# product -> list of (fixed_in_version); compared within the same major branch
FIXED_VERSIONS = {
    "elasticsearch": ["8.19.21", "9.4.6", "9.5.2"],
    "pinot": ["1.6.1"],
    "superset": ["4.1.2"],
}


def to_int(v):
    """Tolerant int() for inventory numbers: 120, "120" -> 120; junk/None -> None."""
    if isinstance(v, bool) or v is None:
        return None
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def ver_tuple(v):
    """Parse '8.19.15' -> (8, 19, 15). Unparseable -> None (never a silent 0)."""
    try:
        parts = [int(x) for x in str(v).strip().split(".")[:3]]
    except (TypeError, ValueError):
        return None
    if not parts:
        return None
    return tuple(parts + [0] * (3 - len(parts)))


def fmt_tuple(t):
    s = ".".join(str(x) for x in t)
    return s.rstrip(".0") if s.endswith(".0") else s


def check_engine(engine):
    findings = []
    if not isinstance(engine, dict):
        return str(engine), "", [("malformed_entry",
                                  f"engine entry is not a JSON object (got {type(engine).__name__})")]

    name = engine.get("product", "unknown")
    version = engine.get("version", "")
    paths = engine.get("secondary_read_paths", []) or []   # tolerate null / missing
    if isinstance(paths, str):
        paths = [paths]
    migration_check = bool(engine.get("migration_policy_diff", False))
    handle_ttl = to_int(engine.get("reader_handle_ttl_minutes"))
    rls_from_user_input = bool(engine.get("rls_expression_from_user_input", False))
    broker_only = bool(engine.get("enforcement_broker_only", False))

    if not isinstance(paths, (list, tuple)):
        paths = []
        findings.append(("malformed_entry",
                         "'secondary_read_paths' is neither a list nor a string"))

    for path in paths:
        if isinstance(path, str) and path.lower() in (
            "gapfill", "gap_fill", "lookup_join", "cache_fill", "transform",
            "migration", "export", "remote", "federated", "distributed", "pit", "scroll",
        ):
            findings.append(("secondary_path_no_policy",
                             f"secondary read path '{path}' declared"))
    if not migration_check:
        findings.append(("saved_object_migration_no_policy_diff",
                         "no post-migration security-context diff configured"))
    if handle_ttl is None and engine.get("reader_handle_ttl_minutes") is not None:
        findings.append(("malformed_entry",
                         f"reader_handle_ttl_minutes is not a number: "
                         f"{engine['reader_handle_ttl_minutes']!r}"))
    elif handle_ttl is not None and handle_ttl > 60:
        findings.append(("long_lived_reader_handle",
                         f"reader handle TTL {handle_ttl} min (>60)"))
    if rls_from_user_input:
        findings.append(("user_supplied_rls_expression",
                         "RLS predicate built from user-supplied expressions"))
    if broker_only:
        findings.append(("policy_at_broker_only", "single enforcement layer at broker/coordinator"))

    if name in FIXED_VERSIONS:
        fixed_tups = [ver_tuple(f) for f in FIXED_VERSIONS[name]]
        if not version:
            findings.append(("unpatched_engine",
                             f"{name}: no version declared — cannot rule out an RLS/DLS CVE; "
                             f"known fixes: {', '.join(FIXED_VERSIONS[name])}"))
        else:
            vt = ver_tuple(version)
            if vt is None:
                findings.append(("malformed_entry",
                                 f"version is not a dotted number: {version!r} — verify manually"))
            else:
                # one finding per major branch: the newest fix release in that branch,
                # or "branch not covered" if the inventory has no fix for that branch.
                branch = vt[0]
                same = [f for f, ft in zip(FIXED_VERSIONS[name], fixed_tups) if ft[0] == branch]
                if same:
                    newest = max((ver_tuple(f) for f in same))
                    if vt < newest:
                        findings.append(("unpatched_engine",
                                         f"{name} {fmt_tuple(vt)} < fixed {fmt_tuple(newest)} "
                                         f"(same {branch}.x branch)"))
                else:
                    findings.append(("unpatched_engine",
                                     f"{name} {fmt_tuple(vt)}: {branch}.x branch not covered by a "
                                     f"known fixed release (known fixes: "
                                     f"{', '.join(FIXED_VERSIONS[name])}) — verify manually"))
    return name, version, findings


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("inventory", help="JSON inventory file (see samples/inventory.example.json)")
    ap.add_argument("--strict", action="store_true", help="exit 1 if any HIGH finding")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args()

    try:
        with open(args.inventory) as f:
            data = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        print(f"ERROR: cannot read inventory: {e}", file=sys.stderr)
        return 2

    engines = data.get("engines", []) if isinstance(data, dict) else None
    if not isinstance(engines, list) or not engines:
        print("ERROR: inventory has no 'engines' entries (expected a JSON object "
              "with an 'engines' list)", file=sys.stderr)
        return 2

    all_findings = []
    high = 0
    for eng in engines:
        name, version, findings = check_engine(eng)
        for pid, detail in findings:
            sev = PATTERNS[pid]["severity"]
            if sev == "HIGH":
                high += 1
            all_findings.append((name, version, sev, pid, detail))

    if args.json:
        print(json.dumps([{
            "product": n, "version": v, "severity": s, "pattern": p, "detail": d,
            "why": PATTERNS[p]["why"], "fix": PATTERNS[p]["fix"],
        } for n, v, s, p, d in all_findings], indent=2))
    else:
        print(f"RLS/DLS bypass-class exposure check — {len(engines)} engine(s), "
              f"{len(all_findings)} finding(s), {high} HIGH")
        print("=" * 72)
        for n, v, s, p, d in all_findings:
            print(f"[{s:6}] {n} {v}: {p}")
            print(f"         {d}")
            print(f"         why: {PATTERNS[p]['why']}")
            print(f"         fix: {PATTERNS[p]['fix']}")
        if not all_findings:
            print("No known RLS/DLS-bypass patterns declared in this inventory.")

    if args.strict and high:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
