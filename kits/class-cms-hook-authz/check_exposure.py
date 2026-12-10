#!/usr/bin/env python3
"""check_exposure.py — READ-ONLY exposure check for the CMS extension-point
authorization class (hook/AJAX/REST callbacks without capability checks;
nonce-as-authz; location-only guards).

Scans PHP files under a directory tree (e.g. a copy of wp-content/plugins, or any
PHP app dir). It never contacts a network service and never modifies anything.

Findings (severity):
  HIGH    wp_ajax_nopriv_ handler registered, file has no capability check
  HIGH    register_rest_route with permission_callback => '__return_true'
  MEDIUM  wp_ajax_ handler registered, no current_user_can/is_user_logged_in in file
  MEDIUM  check_ajax_referer / wp_verify_nonce used, no capability check in file
          (nonce-as-authz smell)

Usage:
  python3 check_exposure.py <dir> [--json]
Exit code: 0 = no findings, 1 = findings present, 2 = usage error.
"""
import json
import re
import sys
from pathlib import Path

HOOK_RE = re.compile(
    r"add_action\s*\(\s*['\"]wp_ajax_(nopriv_)?([A-Za-z0-9_\-]+)['\"]",
)
REST_RE = re.compile(r"register_rest_route\s*\(", re.S)
RET_TRUE_RE = re.compile(r"['\"]__return_true['\"]")
CAP_RE = re.compile(r"\b(current_user_can|is_user_logged_in|map_meta_cap)\s*\(")
NONCE_RE = re.compile(r"\b(check_ajax_referer|wp_verify_nonce|wp_nonce_field)\s*\(")

MAX_FILE_BYTES = 5 * 1024 * 1024  # skip absurd files


def scan_file(path: Path):
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    findings = []
    has_cap = bool(CAP_RE.search(text))
    hooks = list(HOOK_RE.finditer(text))
    nopriv = [m for m in hooks if m.group(1)]
    priv = [m for m in hooks if not m.group(1)]

    if nopriv:
        sev = "HIGH" if not has_cap else "MEDIUM"
        findings.append((
            sev, str(path),
            f"wp_ajax_nopriv_ handler(s) [{', '.join(sorted({m.group(2) for m in nopriv}))}] "
            + ("with no current_user_can/is_user_logged_in check in file"
               if not has_cap else
               "(file has a capability check elsewhere; verify EVERY nopriv handler checks it)"),
        ))
    if priv and not has_cap:
        findings.append((
            "MEDIUM", str(path),
            f"wp_ajax_ handler(s) [{', '.join(sorted({m.group(2) for m in priv}))}] "
            "with no capability check in file",
        ))
    if REST_RE.search(text):
        for m in REST_RE.finditer(text):
            window = text[m.start():m.start() + 600]
            if RET_TRUE_RE.search(window):
                findings.append((
                    "HIGH", str(path),
                    f"register_rest_route with '__return_true' permission_callback "
                    f"near offset {m.start()}",
                ))
    if not has_cap and NONCE_RE.search(text):
        findings.append((
            "MEDIUM", str(path),
            "nonce verification present but no capability check in file (nonce-as-authz smell)",
        ))
    return findings


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    as_json = "--json" in sys.argv
    if len(args) != 1 or not Path(args[0]).is_dir():
        print(__doc__)
        return 2
    root = Path(args[0])
    all_findings = []
    for path in sorted(root.rglob("*.php")):
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        all_findings.extend(scan_file(path))

    if as_json:
        print(json.dumps({"root": str(root), "findings": [
            {"severity": s, "file": f, "detail": d} for s, f, d in all_findings
        ]}, indent=2))
    else:
        for sev, f, d in all_findings:
            print(f"[{sev}] {f}: {d}")
        if not all_findings:
            print("No authorization-smell findings.")
    return 1 if all_findings else 0


if __name__ == "__main__":
    sys.exit(main())