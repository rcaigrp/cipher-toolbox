#!/usr/bin/env python3
"""Mitigation steps (dry-run by default). Only changes with --apply."""
import argparse, subprocess, sys

STEPS = [
    ("Stop any Cobalt Strike service/process (teamserver/beacon)",
     ["pkill", "-TERM", "-f", "cobaltstrike|teamserver"]),
    ("Block outbound license/download hostnames at firewall (block list)",
     ["echo", "Would add firewall rules: block cobaltstrike.com / fortra.com download paths"]),
    ("Audit unauthorized instances via check_exposure.sh",
     ["./check_exposure.sh"]),
    ("Report all local CS findings to Fortra / security team",
     ["echo", "Manual: forward audit results to Fortra and your SOC"]),
]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true", help="Actually perform actions (default: dry-run)")
    args = ap.parse_args()
    print("DRY-RUN" if not args.apply else "APPLY MODE")
    for desc, cmd in STEPS:
        print(f"\n[STEP] {desc}")
        print(f"  would run: {' '.join(cmd)}")
        if args.apply:
            if cmd[0] == "echo":
                print("  " + " ".join(cmd[1:]))
                continue
            if cmd[0] == "pkill":
                r = subprocess.run(cmd, capture_output=True, text=True)
                print(f"  exit={r.returncode} {r.stderr.strip()}")
                continue
            r = subprocess.run(cmd, capture_output=True, text=True)
            print(f"  exit={r.returncode}")
    print("\nDone. No licenses were changed (not permitted); re-validate with Fortra.")

if __name__ == "__main__":
    main()
