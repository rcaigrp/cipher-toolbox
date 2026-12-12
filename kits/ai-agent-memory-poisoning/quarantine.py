#!/usr/bin/env python3
"""quarantine.py - dry-run-by-default mitigation for poisoned agent memories.

Reads the same entry JSON format, runs memory_scan's rules, and moves suspect
entries out of an agent's memory file into a quarantine file instead of letting
them persist. DRY-RUN by default (prints the plan); --apply actually rewrites
the file (the original is kept as <file>.bak).
"""
import argparse
import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from memory_scan import rule_scan, verdict_for  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="Quarantine poisoned memory entries (dry-run default).")
    ap.add_argument("--file", required=True, help="agent memory JSON file (list of entries)")
    ap.add_argument("--apply", action="store_true", help="actually rewrite the file (default: dry-run)")
    ap.add_argument("--quarantine", default=None, help="where to write quarantined entries")
    args = ap.parse_args()

    try:
        with open(args.file) as fh:
            entries = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: cannot read {args.file}: {exc}", file=sys.stderr)
        return 2

    if not isinstance(entries, list):
        print("error: JSON must be a list of entries", file=sys.stderr)
        return 2
    bad = [i for i, e in enumerate(entries) if not isinstance(e, dict)]
    if bad:
        print(f"error: entries must be objects; index(es) {bad[:5]} are "
              f"{type(entries[bad[0]]).__name__}", file=sys.stderr)
        return 2

    keep, quarantined = [], []
    for e in entries:
        findings = rule_scan(e)
        verdict, score = verdict_for(findings, None)  # rules-only path
        rec = dict(e)
        rec["_scan"] = {"verdict": verdict, "score": score,
                        "rules": [f["rule"] for f in findings]}
        (quarantined if verdict != "OK" else keep).append(rec)
        mode = "QUARANTINE" if verdict != "OK" else "keep"
        print(f"{mode:>11}  {rec.get('id','?')} score={score}")

    print(f"plan: keep {len(keep)}, quarantine {len(quarantined)}")
    if not args.apply:
        print("dry-run: no files changed. Re-run with --apply to execute.")
        return 0

    qpath = args.quarantine or (args.file + ".quarantine")
    shutil.copyfile(args.file, args.file + ".bak")
    with open(qpath, "w") as fh:
        json.dump(quarantined, fh, indent=2)
    with open(args.file, "w") as fh:
        json.dump(keep, fh, indent=2)
    print(f"applied: rewrote {args.file} ({len(keep)} entries kept), "
          f"quarantined {len(quarantined)} to {qpath}, backup at {args.file}.bak")
    return 0


if __name__ == "__main__":
    sys.exit(main())
