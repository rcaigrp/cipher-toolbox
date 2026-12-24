#!/usr/bin/env python3
"""mitigate.py - hardening / workaround steps for the @convex-dev/auth OTP
account-takeover class (GHSA-hmvv-g278-4x95 and follow-ups). DRY-RUN BY
DEFAULT: prints exactly what it would change and touches nothing. Only
--apply makes changes, and only inside the project path you point it at.

What it does (all local, no network):
  1. Reports the current @convex-dev/auth resolution from lockfiles/package.json
     and whether it meets the 0.0.100 floor (or is v2).
  2. Finds verification-code generation call sites and checks code length
     (>=20 chars per the 0.0.98 fix guidance; >=8 digits was the
     CVE-2026-141544 workaround). Report only - never edits your source.
  3. Flags Password-provider `profile` callbacks that assign `email`
     (GHSA-2rvq-qw9x-f762 pattern) for manual review.
  4. With --apply, writes a reminder file (MITIGATION_NOTES.md) into the target
     project summarising the steps a human must take; it never rewrites your
     application code, lockfiles or configs.

Usage:
  mitigate.py [--path DIR] [--apply]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from datetime import date
from pathlib import Path

FIXED_V1 = "0.0.100"
BROKEN = "0.0.97"

VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")

CODE_LEN_MIN = 20      # per the 0.0.98 fix: codes <20 chars rejected without identity binding
CODE_LEN_FALLBACK = 8  # CVE-2026-141544 workaround: >=8-digit codes


def parse_version(s: str):
    m = VERSION_RE.search(s)
    return tuple(int(g) for g in m.groups()) if m else None


def current_resolution(root: Path):
    """Best-effort current version from package.json + lockfiles."""
    out = []
    pj = root / "package.json"
    if pj.is_file():
        try:
            data = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            data = {}
        for field in ("dependencies", "devDependencies"):
            spec = (data.get(field) or {}).get("@convex-dev/auth")
            if spec:
                out.append(("package.json", spec))
    lock = root / "package-lock.json"
    if lock.is_file():
        try:
            data = json.loads(lock.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            data = {}
        for key, meta in (data.get("packages") or {}).items():
            if key.endswith("node_modules/@convex-dev/auth"):
                out.append(("package-lock.json", meta.get("version", "?")))
    # pnpm-lock.yaml / yarn.lock: these were silently skipped, so a pnpm- or
    # yarn-only project reported "none found" even when it pinned a vulnerable
    # version. check_exposure.py already has tested scanners for both formats;
    # reuse them so the two tools can never disagree.
    try:
        from check_exposure import scan_lockfiles as _scan_lockfiles
        for f in _scan_lockfiles(root):
            out.append((f["source"], f["specifier"]))
    except Exception:
        pass
    nm = root / "node_modules" / "@convex-dev" / "auth" / "package.json"
    if nm.is_file():
        try:
            data = json.loads(nm.read_text(encoding="utf-8", errors="replace"))
            out.append(("node_modules", data.get("version", "?")))
        except Exception:
            pass
    return out


def meets_floor(spec: str) -> str:
    v = parse_version(re.sub(r"^[\^~>=<\s]*", "", spec))
    if v is None:
        return "UNKNOWN"
    if v[0] >= 2:
        return "OK (v2 line)"
    if v == (0, 0, 97):
        return "BROKEN (0.0.97, no TS build output)"
    if v >= (0, 0, 100):
        return "OK"
    if v >= (0, 0, 95):
        return "VULNERABLE (0.0.95-0.0.99: incomplete fixes; rate-limit bypass <0.0.99)"
    if v >= (0, 0, 25):
        return "VULNERABLE (0.0.25-0.0.96)"
    return "outside affected range - verify separately"


CODE_CALL_RE = re.compile(
    r"(generateVerificationToken|verificationCode|verification_code|otpCode|otp_code)\s*[\(=:]\s*['\"]([^'\"]*)['\"]",
    re.I,
)

PROFILE_EMAIL_RE = re.compile(r"profile\s*[:=][^;\n]{0,120}\bemail\b\s*[:=]", re.I)

SOURCE_SUFFIXES = {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build", ".next"}


def scan_code_calls(root: Path):
    hits = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            if Path(fn).suffix not in SOURCE_SUFFIXES:
                continue
            p = Path(dirpath) / fn
            try:
                lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            except Exception:
                continue
            text = "\n".join(lines).lower()
            if "convex" not in text and "auth" not in text:
                continue
            for i, line in enumerate(lines, 1):
                for m in CODE_CALL_RE.finditer(line):
                    value = m.group(2)
                    short = len(value) < CODE_LEN_MIN
                    hits.append({
                        "file": str(p), "line": i, "call": m.group(1),
                        "value_len": len(value),
                        "finding": (f"code literal is {len(value)} chars (<{CODE_LEN_MIN}); "
                                    f"use secrets/token_hex for >=20 chars"
                                    if short else "length OK"),
                    })
                if PROFILE_EMAIL_RE.search(line):
                    hits.append({
                        "file": str(p), "line": i, "call": "profile-callback",
                        "value_len": None,
                        "finding": "profile callback may assign email - GHSA-2rvq-qw9x-f762 pattern, review manually",
                    })
    return hits


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--path", default=".", help="project directory (default: cwd)")
    ap.add_argument("--apply", action="store_true",
                    help="actually write MITIGATION_NOTES.md into the project (default: dry-run)")
    args = ap.parse_args()

    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2

    mode = "APPLY" if args.apply else "DRY-RUN"
    print(f"mitigate.py [{mode}] for {root}")
    print(f"Target floor: @convex-dev/auth >= {FIXED_V1} (v1 line) or v2. Never {BROKEN}.\n")

    # 1. version status
    res = current_resolution(root)
    print("[1] Current @convex-dev/auth resolution:")
    if not res:
        print("    none found under this path (package.json / lockfiles / node_modules)")
    for src, spec in res:
        print(f"    {src}: {spec!r} -> {meets_floor(spec)}")

    # 2/3. code scans (report only, never auto-edit)
    hits = scan_code_calls(root)
    print("\n[2/3] Verification-code / profile-callback scan:")
    if not hits:
        print("    no matching call sites found")
    for h in hits:
        print(f"    {h['file']}:{h['line']} ({h['call']}): {h['finding']}")

    print("\n[4] Steps a human must take (this script never edits your app code):")
    print(f"    a. Upgrade @convex-dev/auth to >={FIXED_V1} (or migrate to v2); "
          f"confirm the lockfile actually resolves >= {FIXED_V1}.")
    print("    b. Self-hosted / local Convex deployments: you did NOT receive the "
          "server-side phone sign-in fix - the package upgrade is your only protection.")
    print(f"    c. Generate verification tokens with >= {CODE_LEN_MIN} chars of entropy "
          f"(e.g. secrets.token_hex(16)); >= {CODE_LEN_FALLBACK}-digit codes was the "
          "interim workaround for the rate-limit-bypass issue.")
    print("    d. Review Password-provider `profile` callbacks that rewrite email.")
    print("    e. Run detection/hunt.md over the full exposure window; invalidate sessions "
          "on accounts matching the takeover pattern.")
    print("    f. Plan the v2 migration; details/PoCs expected ~30 days after the Dec 12 advisory.")

    notes = root / "MITIGATION_NOTES.md"
    if args.apply:
        notes.write_text(
            f"# @convex-dev/auth mitigation notes ({date.today().isoformat()})\n\n"
            f"Generated by mitigate.py --apply for {root}\n\n"
            f"Floor: >= {FIXED_V1} (v1) or v2. Never {BROKEN}.\n\n"
            "Checklist:\n"
            f"- [ ] Upgrade @convex-dev/auth to >={FIXED_V1}; verify lockfile\n"
            "- [ ] Self-hosted/local: server-side phone fix does NOT apply; upgrade only\n"
            f"- [ ] >= {CODE_LEN_MIN}-char verification tokens (secrets module), not short literals\n"
            "- [ ] Review profile callbacks assigning email\n"
            "- [ ] Hunt per detection/hunt.md; invalidate suspect sessions\n"
            "- [ ] Plan v2 migration\n",
            encoding="utf-8",
        )
        print(f"\nAPPLY: wrote {notes}")
    else:
        print(f"\nDRY-RUN: would write {notes} with the checklist above. "
              "Re-run with --apply to create it. No files were modified.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
