#!/usr/bin/env python3
"""Dry-run by default. --apply makes changes (local only)."""
import argparse, shutil, subprocess, sys

STEPS = [
    "Upgrade weborf to >=1.8 (package manager: apt/dnf/pacman/cargo install weborf >=1.8, or build from codeberg tag 1.8)",
    "If 1.7 cannot be upgraded: block PUT/COPY/MOVE at reverse proxy / WAF and drop requests with %0D%0A or '../' in Destination/URI",
    "Run weborf under the weborf-daemon/qweborf path or with -u <non-root user> (default started-by-hand runs as uid 0)",
    "Restrict WebDAV exposure to trusted networks; disable auth-provider if unused",
    "Monitor for %0D%0A sequences in request paths and '../' in COPY/MOVE Destination headers",
]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true")
    args = ap.parse_args()
    print("Mode:", "APPLY" if args.apply else "DRY-RUN")
    for i, s in enumerate(STEPS, 1):
        print(f"[{i}] {s}")
        if args.apply:
            print("     -> (manual step; no automated change performed)")
    if not args.apply:
        print("\nDry-run: nothing changed. Re-run with --apply to acknowledge; steps are manual/defensive actions.")

if __name__ == "__main__":
    main()
