#!/usr/bin/env python3
"""Read-only local inventory for Essential Widgets CVE-2026-142685."""
from pathlib import Path
import re
import subprocess

ROOTS = [Path.cwd(), Path.home()]

def find_plugins():
    found = set()
    for root in ROOTS:
        try:
            found.update(p for p in root.glob("**/wp-content/plugins/essential-widgets") if p.is_dir())
        except (PermissionError, OSError):
            pass
    return sorted(found)

def version(path):
    for file in (path / "essential-widgets.php", path / "readme.txt"):
        try:
            text = file.read_text(errors="ignore")
        except OSError:
            continue
        match = re.search(r"(?im)^\s*(?:Stable tag|Version):\s*([0-9]+(?:\.[0-9]+)+)", text)
        if match:
            return match.group(1)

USAGE = """Usage: check_exposure.py [--help]
Read-only local inventory for Essential Widgets CVE-2026-142685.
Scans . and $HOME for wp-content/plugins/essential-widgets, reports the
version and a REVIEW REQUIRED / VERSION OUTSIDE RANGE / NO INSTALL verdict."""

def main():
    import sys
    if any(a in ("-h","--help") for a in sys.argv[1:]):
        print(USAGE)
        return
    installs = find_plugins()
    issues = []
    print("Essential Widgets local exposure check (read-only)")
    if not installs:
        print("Plugin install: not found under current directory or home")
    for path in installs:
        found_version = version(path)
        print(f"Plugin: {path}")
        print(f"Version: {found_version or 'unknown'}")
        if found_version is None:
            issues.append("version unknown")
        elif tuple(map(int, found_version.split('.'))) <= (3, 2, 1):
            issues.append(f"vulnerable version {found_version}")
        else:
            print("Version is newer than the reported affected range; verify vendor fix")
    try:
        result = subprocess.run(["ss", "-ltn"], capture_output=True, text=True, timeout=5)
        listeners = [line.strip() for line in result.stdout.splitlines()[1:]
                     if "127.0.0.1:" in line or "[::1]:" in line]
        print(f"Loopback TCP listeners: {len(listeners)} (inventory only; not plugin attribution)")
    except (OSError, subprocess.TimeoutExpired):
        print("Loopback TCP listeners: unavailable (ss command missing or failed)")
    print("Risky configuration: not inferred; review plugin state and recent admin changes")
    if issues:
        print("VERDICT: REVIEW REQUIRED — " + "; ".join(issues))
    elif installs:
        print("VERDICT: VERSION OUTSIDE REPORTED RANGE; confirm vendor fix and review admin accounts")
    else:
        print("VERDICT: NO INSTALL FOUND IN SEARCHED LOCATIONS; other WordPress roots may exist")

if __name__ == "__main__":
    main()
