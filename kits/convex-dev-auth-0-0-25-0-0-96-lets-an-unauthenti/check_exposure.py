#!/usr/bin/env python3
"""check_exposure.py - READ-ONLY exposure check for @convex-dev/auth on THIS machine.

Checks, and prints a clear verdict for:
  1. Installed @convex-dev/auth versions (node_modules, package.json deps,
     package-lock.json / pnpm-lock.yaml / yarn.lock resolutions) vs the fixed
     floor (0.0.100 for v1; 0.0.97 is broken - shipped without TS build output).
  2. Risky config markers in auth-related source files: short hardcoded
     verification codes / weak token generation, Password-provider profile
     callbacks that rewrite emails.
  3. Convex-related services listening on this machine (read-only /proc/net scan).

It never modifies anything, never contacts the network, and never touches any
machine other than the one it runs on. Exit code: 0 = nothing bad found,
1 = findings that need action, 2 = error.

Usage: check_exposure.py [--path DIR] [--json]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

# ---------------------------------------------------------------- versions ---

V1_AFFECTED_MIN = (0, 0, 25)   # first affected v1 release per advisory range
FIXED_V1 = (0, 0, 100)         # correct floor: 0.0.98 was an incomplete fix
BROKEN_RELEASE = (0, 0, 97)    # shipped without TypeScript build output

VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")


def parse_version(s: str):
    m = VERSION_RE.search(s)
    if not m:
        return None
    return tuple(int(g) for g in m.groups())


def fmt(v) -> str:
    return ".".join(str(x) for x in v)


def classify_v1(v):
    """Return (severity, note) for a 0.0.x version."""
    if v < V1_AFFECTED_MIN:
        return ("ok", "older than the affected 0.0.25-0.0.96 range (verify separately)")
    if v == BROKEN_RELEASE:
        return ("critical", "0.0.97 shipped without TypeScript build output - broken, do not pin")
    if v < FIXED_V1:
        return ("critical", f"in the affected/vulnerable range; upgrade to {fmt(FIXED_V1)}+")
    if v >= FIXED_V1:
        return ("ok", "at or above the fixed floor 0.0.100")
    return ("unknown", "unrecognised version")


# ------------------------------------------------------- package.json scan ---

def iter_package_jsons(root: Path):
    skip_dirs = {".git", ".venv", "venv", "__pycache__", "dist", "build", ".next", "node_modules"}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        if "package.json" in filenames:
            yield Path(dirpath) / "package.json"


def scan_package_json_files(root: Path):
    findings = []
    for pj in iter_package_jsons(root):
        try:
            data = json.loads(pj.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        deps = {}
        for field in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            deps.update(data.get(field) or {})
        spec = deps.get("@convex-dev/auth")
        if spec:
            findings.append({
                "file": str(pj),
                "source": "package.json",
                "specifier": spec,
            })
    return findings


# ------------------------------------------------------ node_modules scan ----

def scan_node_modules(root: Path):
    findings = []
    nm_root = root / "node_modules" / "@convex-dev" / "auth"
    pkg = nm_root / "package.json"
    if pkg.is_file():
        try:
            data = json.loads(pkg.read_text(encoding="utf-8", errors="replace"))
            findings.append({
                "file": str(pkg),
                "source": "installed node_modules",
                "specifier": data.get("version", "?"),
                "resolved": True,
            })
        except Exception:
            findings.append({"file": str(pkg), "source": "installed node_modules", "specifier": "?", "resolved": True})
    # nested installs (monorepos, transitive)
    for dirpath, dirnames, filenames in os.walk(root / "node_modules" if (root / "node_modules").is_dir() else root):
        target = Path(dirpath) / "@convex-dev" / "auth" / "package.json"
        if target.is_file() and str(target.parent.parent.parent) != str(nm_root):
            try:
                data = json.loads(target.read_text(encoding="utf-8", errors="replace"))
                findings.append({
                    "file": str(target),
                    "source": "nested node_modules",
                    "specifier": data.get("version", "?"),
                    "resolved": True,
                })
            except Exception:
                pass
        # do not descend into the auth package itself
        if dirpath.endswith(os.path.join("@convex-dev", "auth")):
            dirnames[:] = []
    return findings


# ----------------------------------------------------------- lockfile scan ---

def scan_lockfiles(root: Path):
    findings = []
    # package-lock.json / npm: resolved versions under packages["node_modules/@convex-dev/auth"]
    for lock in (root / "package-lock.json", root / "npm-shrinkwrap.json"):
        if not lock.is_file():
            continue
        try:
            data = json.loads(lock.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            continue
        pkgs = data.get("packages") or {}
        for key, meta in pkgs.items():
            if key.endswith("node_modules/@convex-dev/auth"):
                findings.append({"file": str(lock), "source": "package-lock.json",
                                 "specifier": meta.get("version", "?"), "resolved": True})
    # pnpm-lock.yaml / yarn.lock: textual scan (no yaml dep needed).
    # pnpm writes the scoped package name WITHOUT a trailing '@' in the
    # "packages:" key (v6) and under "importers:" (v9), so match those
    # layouts as well as the "@scope/name@range" form.
    pnpm = root / "pnpm-lock.yaml"
    if pnpm.is_file():
        try:
            text = pnpm.read_text(encoding="utf-8", errors="replace")
        except Exception:
            text = ""
        seen = set()
        patterns = (
            # v6: "  /@convex-dev/auth/0.0.96:"
            re.compile(r"/@convex-dev/auth/([0-9][0-9A-Za-z.\-]*)"),
            # v9 importer block: quoted package name, then an indented version:
            re.compile(
                r"@convex-dev/auth[\"']?:[\s\S]{0,200}?\n\s+version:\s*[\"']?"
                r"([0-9][^\s\"']*)"
            ),
            # v9 resolution entry: "/@convex-dev/auth@0.0.96(...)"
            re.compile(r"/@convex-dev/auth@([0-9][0-9A-Za-z.\-]*)"),
            # generic "@convex-dev/auth@<version|range>"
            re.compile(r"@convex-dev/auth@([0-9][^\s\"'()]*)"),
        )
        for pat in patterns:
            for m in pat.finditer(text):
                key = m.group(1)
                if key in seen:
                    continue
                seen.add(key)
                findings.append({"file": str(pnpm), "source": "pnpm-lock.yaml",
                                 "specifier": key})
    yarn = root / "yarn.lock"
    if yarn.is_file():
        try:
            text = yarn.read_text(encoding="utf-8", errors="replace")
        except Exception:
            text = ""
        # Classic yarn.lock: a selector line naming the package (quoted in v1
        # lockfiles, unquoted in berry) then indented "key: value" lines. The
        # selector's version part is a *range* (e.g. "^0.0.96"), so allow an
        # optional leading operator. The tail excludes ':' so the colon that
        # ends the selector is still available to the pattern.
        sel = r"""(?:["']?@convex-dev/auth@[\^~>=<v ]*[0-9][^\n"':]*["']?)"""
        blk = r"""[ \t]*\n(?:[ \t]+[^\n]*\n)*?[ \t]+version[ \t]+["']?([0-9][^\s"']*)["']?"""
        for m in re.finditer(r"^" + sel + r":" + blk, text, re.M):
            findings.append({"file": str(yarn), "source": "yarn.lock",
                             "specifier": m.group(1)})
    return findings


# ------------------------------------------------------- risky config scan ---

RISKY_PATTERNS = [
    (re.compile(r"generateVerificationToken\s*\(\s*['\"]([^'\"]{1,19})['\"]\s*\)"),
     "critical", "generateVerificationToken called with a short hardcoded value (<20 chars)"),
    (re.compile(r"\b(Math\.random|random\.randint|rand\(\))\b[^\n]{0,60}\b(code|token)\b", re.I),
     "high", "possible weak RNG used to build a verification code/token"),
    (re.compile(r"profile\s*[:=][^;\n]{0,80}\bemail\b[^;\n]{0,40}=", re.I),
     "medium", "Password-provider profile callback may rewrite the email field (GHSA-2rvq-qw9x-f762 pattern; review manually)"),
]

SOURCE_GLOBS = ("*.ts", "*.tsx", "*.js", "*.jsx", "*.mjs", "*.cjs")


def scan_risky_config(root: Path):
    findings = []
    skip_dirs = {".git", ".venv", "node_modules", "dist", "build", ".next"}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs]
        for fn in filenames:
            if not any(fn.endswith(g.lstrip("*")) for g in SOURCE_GLOBS):
                continue
            p = Path(dirpath) / fn
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            if "convex" not in text.lower() and "auth" not in text.lower():
                continue  # only look at auth/convex-related source
            for i, line in enumerate(text.splitlines(), 1):
                for rx, sev, note in RISKY_PATTERNS:
                    if rx.search(line):
                        findings.append({"file": str(p), "line": i, "severity": sev, "note": note})
    return findings


# --------------------------------------------------------- listening ports ---

def scan_listening():
    """Read-only scan of /proc/net/tcp + udp for LISTEN sockets, any interface."""
    results = []
    for proto, path in (("tcp", "/proc/net/tcp"), ("tcp6", "/proc/net/tcp6"),
                        ("udp", "/proc/net/udp"), ("udp6", "/proc/net/udp6")):
        try:
            with open(path) as f:
                next(f)  # header
                for line in f:
                    parts = line.split()
                    if len(parts) < 4:
                        continue
                    local = parts[1]
                    state = parts[3]
                    # TCP: state 0A = LISTEN. UDP has no state; report all.
                    if proto.startswith("tcp") and state != "0A":
                        continue
                    addr_hex, _, port_hex = local.rpartition(":")
                    port = int(port_hex, 16)
                    results.append({"proto": proto, "port": port})
        except FileNotFoundError:
            continue
        except Exception:
            continue
    # de-dup
    seen = set()
    out = []
    for r in results:
        key = (r["proto"], r["port"])
        if key not in seen:
            seen.add(key)
            out.append(r)
    return sorted(out, key=lambda r: r["port"])


CONVEX_HINT_PORTS = {3210: "convex local dev (typical)"}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--path", default=".", help="directory to scan (default: cwd)")
    ap.add_argument("--json", action="store_true", help="emit JSON instead of text")
    args = ap.parse_args()

    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2

    pkg_findings = scan_package_json_files(root)
    nm_findings = scan_node_modules(root)
    lock_findings = scan_lockfiles(root)
    version_findings = pkg_findings + nm_findings + lock_findings

    evaluated = []
    for f in version_findings:
        spec = f["specifier"]
        # strip range operators for comparison
        cleaned = re.sub(r"^[\^~>=<\s]*", "", spec)
        v = parse_version(cleaned)
        if v is None:
            sev, note = "unknown", f"could not parse version from {spec!r}"
        elif v[0] == 0 and v[1] == 0:
            sev, note = classify_v1(v)
        elif v[0] >= 2:
            sev, note = "ok", "v2 line (stable); these advisories target the legacy 0.0.x v1 branch"
        else:
            sev, note = "unknown", f"version {fmt(v)} outside known ranges - verify manually"
        evaluated.append({**f, "version": fmt(v) if v else None, "severity": sev, "note": note})

    risky = scan_risky_config(root)
    listeners = scan_listening()
    convex_listeners = [l for l in listeners if l["port"] in CONVEX_HINT_PORTS or l["port"] in (8000, 8001, 8002, 8003, 8004)]

    # verdict
    crit = [e for e in evaluated if e["severity"] == "critical"]
    high = [e for e in risky if e["severity"] in ("critical", "high")]
    if crit or high:
        verdict = "ACTION REQUIRED"
        exit_code = 1
    elif evaluated or risky or listeners:
        verdict = "REVIEW"
        exit_code = 0
    else:
        verdict = "NOTHING FOUND (no @convex-dev/auth usage or listeners detected in scanned path)"
        exit_code = 0

    result = {
        "path": str(root),
        "verdict": verdict,
        "fixed_floor_v1": fmt(FIXED_V1),
        "broken_release": fmt(BROKEN_RELEASE),
        "package_findings": evaluated,
        "risky_config": risky,
        "listeners": listeners,
        "convex_hint_listeners": convex_listeners,
    }

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"@convex-dev/auth exposure check - {root}")
        print(f"Fixed floor for v1 users: {fmt(FIXED_V1)} (never {fmt(BROKEN_RELEASE)} - broken build)")
        print("-" * 70)
        if evaluated:
            print("Installed / declared versions:")
            for e in evaluated:
                print(f"  [{e['severity'].upper():8}] {e['version'] or e['specifier']:<24} {e['note']}")
                print(f"             {e['file']} ({e['source']}, specifier {e['specifier']!r})")
        else:
            print("No @convex-dev/auth found in package.json, node_modules or lockfiles under this path.")
        print("-" * 70)
        if risky:
            print("Risky config markers (manual review):")
            for r in risky:
                print(f"  [{r['severity'].upper():8}] {r['file']}:{r['line']} - {r['note']}")
        else:
            print("No risky config markers found in auth/convex-related source files.")
        print("-" * 70)
        if listeners:
            print(f"Listening sockets on this machine ({len(listeners)}):")
            for l in listeners:
                hint = CONVEX_HINT_PORTS.get(l["port"], "")
                print(f"  {l['proto']:<5} :{l['port']:<6} {hint}")
        else:
            print("No listening sockets visible.")
        print("-" * 70)
        print(f"VERDICT: {verdict}")

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
