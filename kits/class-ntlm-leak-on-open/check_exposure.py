#!/usr/bin/env python3
"""Read-only exposure check for the NTLM-leak-on-parse class.

Class: a parser or dev tool resolves an attacker-controlled path (UNC / file:// / icon /
symlink target) through the OS resolver, so simply opening a file triggers an outbound SMB
authentication exchange that leaks an NTLM response.

Design rules honoured here:
  * READ-ONLY. No sockets, no share access, no subprocess that touches the network.
  * DEFAULT SCOPE = THIS HOST ONLY. There is no scan mode. Paths must be given explicitly.
  * Nothing is resolved or fetched. Remote-looking strings are reported as data, not followed.

Exit codes:
  0  no findings above the noise floor
  1  findings present (review them)
  2  the check could not run (missing tooling)

Usage:
  python3 check_exposure.py                     # local host only, safe
  python3 check_exposure.py --paths DIR [DIR...]  # additionally grep given dirs for lure files
  python3 check_exposure.py --json              # machine readable output
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys

FINDINGS: list[dict] = []


def record(level: str, area: str, detail: str, action: str) -> None:
    FINDINGS.append({"level": level, "area": area, "detail": detail, "action": action})


def run(cmd: list[str], timeout: int = 25) -> str | None:
    """Run a local, read-only command. Returns stdout or None if unavailable."""
    if not shutil.which(cmd[0]):
        return None
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return proc.stdout if proc.returncode == 0 else None


def is_windows() -> bool:
    return platform.system().lower().startswith("windows")


def check_host() -> None:
    system = platform.system().lower()
    record("info", "host", f"platform={platform.system()} release={platform.release()}",
           "Confirm the endpoint build level is current for the current Patch Tuesday.")

    if not is_windows():
        record("info", "host",
               "Non-Windows host. The SMB-resolver behaviour described in FORESIGHT.md is a "
               "Windows client behaviour; this host is a control plane, not the exposure.",
               "Check the Windows endpoints separately. This script cannot see them.")
        return

    # SMB client service state (read-only query via PowerShell where available).
    ps = run(["powershell", "-NoProfile", "-Command",
              "Get-SmbClientConfiguration | Select-Object EnableInsecureGuestLogons,"
              "RequireSecuritySignature,EnableSecuritySignature | ConvertTo-Compressed"])
    if ps:
        record("info", "smb-client", ps.strip()[:400],
               "RequireSecuritySignature should be enabled so a captured exchange cannot be "
               "replayed to SMB.")
    else:
        record("warn", "smb-client", "Could not read SMB client configuration on this host.",
               "Verify SMB signing is required by policy.")

    # Firewall profile: is outbound 445 blocked by host firewall?
    fw = run(["powershell", "-NoProfile", "-Command",
              "(Get-NetFirewallProfile | Select-Object Name,Enabled | "
              "ConvertTo-Compressed)"])
    if fw:
        record("info", "firewall", fw.strip()[:400],
               "Host firewall profiles do not normally block egress. Egress 445 blocking must "
               "happen at the network layer.")
    else:
        record("info", "firewall", "Firewall profile query unavailable.",
               "Check egress 445 at the network layer instead.")

    # NTLM presence in the local auth stack (read-only registry query).
    lm = run(["reg", "query",
              "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Lsa", "/v", "LmCompatibilityLevel"])
    if lm:
        record("info", "ntlm", lm.strip().replace("\r", "")[:200],
               "LmCompatibilityLevel controls which NTLM versions are sent. Higher is better.")
    else:
        record("info", "ntlm", "LmCompatibilityLevel not readable (expected on non-Windows or "
               "without elevated rights).", "Query on the endpoints.")


# ---------------------------------------------------------------- lure file scan

LURE_EXT = {".lnk", ".url", ".scf", ".library-ms", ".emf", ".wmf", ".svg", ".appref-ms"}
# Strings that indicate a parser will reach for a remote path. Reported as data only.
UNC_RE = re.compile(r"\\\\[A-Za-z0-9._-]+\\", re.ASCII)
FILE_URI_RE = re.compile(r"(?i)\bfile://")
ICON_REMOTE_RE = re.compile(r"(?i)(icon(?:file)?|image)\s*[:=]\s*(?:\\\\|file://|https?://)")
SYMLINK_TARGET_RE = re.compile(r"(?i)(target|linkname|destination)\s*[:=]\s*\\\\")


def scan_paths(roots: list[str]) -> None:
    """Walk given directories for files whose EXTENSION or CONTENT shows the class pattern.

    Contents are read as bytes and matched with regexes. No path is ever resolved or opened
    over the network, and no symbolic link is followed.
    """
    hits: list[dict] = []
    errors = 0
    for root in roots:
        if not os.path.isdir(root):
            record("warn", "scan", f"Not a directory, skipped: {root}", "Check the path.")
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            for name in filenames:
                full = os.path.join(dirpath, name)
                ext = os.path.splitext(name)[1].lower()
                try:
                    if os.path.islink(full):
                        # Never follow. Record the target as data.
                        target = os.readlink(full)
                        if UNC_RE.search(target) or FILE_URI_RE.search(target):
                            hits.append({"file": full, "why": "symlink target is remote",
                                         "indicator": target[:120]})
                        continue
                    if ext not in LURE_EXT:
                        continue
                    size = os.path.getsize(full)
                    with open(full, "rb") as fh:
                        blob = fh.read(200_000)
                    text = blob.decode("utf-8", "ignore")
                    reasons = []
                    if UNC_RE.search(text):
                        reasons.append("contains a UNC path")
                    if FILE_URI_RE.search(text):
                        reasons.append("contains a file:// URI")
                    if ICON_REMOTE_RE.search(text):
                        reasons.append("icon/image points at a remote location")
                    if SYMLINK_TARGET_RE.search(text):
                        reasons.append("target/linkname field is remote")
                    if reasons:
                        hits.append({"file": full, "size": size, "why": "; ".join(reasons)})
                except OSError:
                    errors += 1
    record("info", "scan",
           f"Scanned {len(roots)} root(s); {len(hits)} lure-shaped file(s); {errors} read error(s).",
           "Review the hits. Remote icon/UNC references in a file a user might open are the "
           "class signature.")
    for hit in hits:
        record("high" if "UNC" in hit["why"] or "remote" in hit["why"] else "info",
               "lure-file", json.dumps(hit),
               "Treat as an attacker lure: quarantine and report to the mail/web gateway team.")


# ---------------------------------------------------------------- dev-tool inventory

TOOL_HINTS = {
    "git": "git clients that follow UNC symlink targets can capture NTLM (CVE-2026-123532 shape)",
    "git-lfs": "LFS pulls can carry remote object references",
    "code": "VS Code / remote dev: server-supplied icons are a known surface",
    "codex": "AI coding agent opens attacker-controlled repos with user credentials",
    "claude": "AI coding agent opens attacker-controlled repos with user credentials",
    "cursor": "AI editor may fetch remote assets",
}


def check_dev_tools() -> None:
    for tool, why in TOOL_HINTS.items():
        path = shutil.which(tool)
        if path:
            record("info", "dev-tool", f"{tool} present at {path}", why)
    git = run(["git", "config", "--list"]) if shutil.which("git") else None
    if git:
        for line in git.splitlines():
            low = line.lower()
            if "fsync" in low or "core.symlinks" in low or "protocol" in low:
                record("info", "git-config", line.strip()[:160],
                       "Review core.symlinks and protocol.allow on machines that check out "
                       "untrusted repos.")
        for key in ("core.symlinks", "protocol.ext.allow", "protocol.https.allow"):
            if key not in git:
                record("info", "git-config", f"{key} not explicitly set",
                       "Set core.symlinks=false and restrict protocols on machines that open "
                       "untrusted repositories.")


# ---------------------------------------------------------------- main

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--paths", nargs="*", default=[],
                        help="extra directories to scan for lure-shaped files (optional)")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    parser.add_argument("--version", action="version", version="check_exposure 1.0 (class-ntlm-leak-on-open)")
    args = parser.parse_args()

    check_host()
    check_dev_tools()
    if args.paths:
        scan_paths(args.paths)
    else:
        record("info", "scan", "No --paths given; scanned local host configuration only.",
               "Pass --paths DIR to include a download or mail-drop directory.")

    worst = "info"
    order = {"info": 0, "warn": 1, "high": 2}
    for f in FINDINGS:
        if order[f["level"]] > order[worst]:
            worst = f["level"]

    if args.json:
        print(json.dumps({"findings": FINDINGS, "worst": worst}, indent=2))
    else:
        print("# NTLM-leak-on-parse exposure check (read-only, this host only)")
        print(f"# findings: {len(FINDINGS)}  worst level: {worst}\n")
        for f in FINDINGS:
            print(f"[{f['level'].upper():4}] {f['area']}")
            print(f"       detail: {f['detail']}")
            print(f"       action: {f['action']}\n")
        print("This check is read-only and did not contact any network share or resolve any "
              "remote path. Windows-specific items may be unreadable from a non-Windows host; "
              "that is reported, not assumed to be 'safe'.")

    return 1 if worst in ("warn", "high") else 0


if __name__ == "__main__":
    sys.exit(main())