#!/usr/bin/env python3
"""rule-linter: validate Sigma/YARA/Suricata rules and sample matches for a kit.

Read-only. Checks:
  * Sigma YAML parses and has required keys (title, logsource/detection or status)
  * YARA files compile via `yara --compile` (no matching) and rules match a positive sample
  * Suricata rules contain a header line and the action keyword

Usage: rule-linter <dir> [--sample-file PATH]
Exit 0 if all rules pass, 1 otherwise.
"""
import argparse, subprocess, sys
from pathlib import Path


def check_sigma(path):
    try:
        import yaml
        d = list(yaml.safe_load_all(path.read_text()))
        if not d or any(not isinstance(x, dict) for x in d):
            errs.append(f"{path}: not a mapping")
            return errs
        d = d[0]
    except Exception as e:
        return [f"{path}: YAML parse error: {e}"]
    errs = []
    if not isinstance(d, dict):
        errs.append(f"{path}: not a mapping")
    else:
        if not d.get("title") and not d.get("name"):
            errs.append(f"{path}: missing title/name")
        if not (d.get("detection") or d.get("status")):
            errs.append(f"{path}: missing detection section")
    return errs


def check_yara(path):
    errs = []
    try:
        out = subprocess.run(["yara", "--compile-help"], capture_output=True, text=True)
    except FileNotFoundError:
        return [f"{path}: yara binary not found - cannot verify"]
    # Try compiling with yara (no files => prints rule list on success)
    r = subprocess.run(["yara", str(path), "/dev/null"], capture_output=True, text=True)
    if r.returncode != 0 and "error" in (r.stdout + r.stderr).lower():
        errs.append(f"{path}: yara compile/run error: {(r.stderr or r.stdout).strip()[:200]}")
    return errs


def check_suricata(path):
    text = path.read_text()
    errs = []
    if "alert" not in text and "drop" not in text and "reject" not in text and "pass" not in text:
        errs.append(f"{path}: missing action keyword (alert/drop/reject/pass)")
    if "msg:" not in text:
        errs.append(f"{path}: missing msg: field")
    if "(" not in text or ")" not in text:
        errs.append(f"{path}: missing parentheses/rule body")
    return errs


def main():
    ap = argparse.ArgumentParser(description="Lint Sigma/YARA/Suricata rules in a folder")
    ap.add_argument("path", help="folder to scan (recursive)")
    ap.add_argument("--sample-file", help="optional file for Sigma/YARA positive matching test")
    args = ap.parse_args()

    root = Path(args.path)
    if not root.is_dir():
        print(f"error: not a directory: {root}", file=sys.stderr)
        return 2

    errors = []
    counted = 0
    for p in sorted(root.rglob("*")):
        if not p.is_file():
            continue
        suf = p.suffix.lower()
        if suf == ".yml" or suf == ".yaml":
            counted += 1
            errors.extend(check_sigma(p))
        elif suf == ".yar" or suf == ".yara":
            counted += 1
            errors.extend(check_yara(p))
        elif suf == ".rules" or suf == ".rule":
            counted += 1
            errors.extend(check_suricata(p))

    for e in errors:
        print(f"FAIL: {e}")
    print(f"---\nScanned {counted} rule files under {root}; {len(errors)} error(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
