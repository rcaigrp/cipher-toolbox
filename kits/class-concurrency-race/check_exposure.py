#!/usr/bin/env python3
"""class-concurrency-race exposure checker (READ-ONLY).

Looks for software on this host that belongs to the concurrency/race
condition class covered by kits/class-concurrency-race/FORESIGHT.md:
  * Chromium/Chrome/Electron/CEF-embedded browsers (the 2026-12 Chromium
    batch is mostly CWE-362/367),
  * Node/Python services with predictable-temp-file or shared-state
    anti-patterns in their own source (CWE-377 / CWE-362 shapes),
  * webkitgtk / librewolf / firefox (same UAF+race class, different engine).

It only reads files and runs `dpkg-query`/`--version` style probes that the
user opted into with --deep. It never connects to the network and never
writes. Exit codes: 0 = nothing found, 1 = findings, 2 = error.
"""
import argparse
import os
import re
import shutil
import subprocess
import sys

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}

# binaries -> (label, family)
BROWSER_BINS = {
    "google-chrome": ("Google Chrome", "chromium"),
    "chromium": ("Chromium", "chromium"),
    "chromium-browser": ("Chromium (distro wrapper)", "chromium"),
    "electron": ("Electron runtime", "chromium-embedded"),
    "firefox": ("Firefox", "firefox"),
    "epiphany": ("Epiphany (WebKitGTK)", "webkitgtk"),
    "midori": ("Midori (WebKitGTK)", "webkitgtk"),
}

# package name patterns (dpkg) that are the same class via embedded engines
DPKG_PATTERNS = [
    ("chrome", "Google Chrome (dpkg)"),
    ("chromium", "Chromium (dpkg)"),
    ("electron", "Electron (dpkg)"),
    ("webkit2gtk", "WebKitGTK (dpkg)"),
    ("cef", "CEF / Chromium Embedded (dpkg)"),
    ("slack", "Slack (Chromium embedded, dpkg)"),
    ("teams-for-linux", "Teams for Linux (Electron, dpkg)"),
]

# source anti-patterns (regex, finding-id, severity, note)
SOURCE_PATTERNS = [
    (re.compile(r"\bmktemp\s+-[pu]\s|mkstemp\s*\(|tempfile\.(mkstemp|NamedTemporaryFile|TemporaryFile)\s*\("),
     "SECURE-TMPFILE", "info",
     "uses the secure temp-file API (mkstemp/NamedTemporaryFile): good, CWE-377 resistant"),
    (re.compile(r"""["']/(?:tmp|var/tmp)/[^"'\s]*%d|/tmp/[^"'\s]*['"]\s*\+\s*|\btime\(\)[^\n]*\/tmp\/|\/tmp\/[A-Za-z0-9_]*(?:pid|time|date|count|uid|name)[A-Za-z0-9_]*\.|\.tmp['"]\s*\+\s*\w+"""),
     "PREDICTABLE-TMPPATH", "high",
     "path under /tmp built from predictable material (pid/time/counter/name): CWE-377/363 shape"),
    (re.compile(r"""\bos\.remove\s*\(|os\.unlink\s*\(|shutil\.rmtree\s*\("""),
     "UNLINK-THEN-USE", "medium",
     "removes a temp path then keeps using the name: TOCTOU shape (CWE-367)"),
    (re.compile(r"""open\s*\(\s*["']/(?:tmp|var/tmp)/|fs\.openSync\s*\(\s*["']/tmp/|open\s*\(\s*["']\.\/[A-Za-z0-9_.-]*\.(?:lock|pid|sock)"""),
     "OPEN-ABS-TMP", "medium",
     "opens an absolute /tmp path (or a local lock/pid file) directly: check it is O_EXCL/mkstemp, else CWE-377"),
    (re.compile(r"""(?<![.\w])(?:global|static)\s+\w+\s*=|(?<![.\w])(?:self|this)\.\w+\s*(?:\+|-)?=\s*"""),
     "SHARED-MUTABLE-STATE", "info",
     "module/class-level mutable state: fine single-threaded, audit if this process spawns threads/asyncio tasks"),
    (re.compile(r"""threading\.Thread|concurrent\.futures|ThreadPoolExecutor|multiprocessing\.|Promise\s*\(|asyncio\.gather"""),
     "HAS-CONCURRENCY", "info",
     "process actually uses threads/tasks: shared-state findings above are worth a manual review"),
]

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}
SRC_EXT = {".py", ".js", ".ts", ".c", ".cc", ".cpp", ".h", ".go", ".rs"}
MAX_FILE_BYTES = 2 * 1024 * 1024


def run(cmd):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return p.returncode, p.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return 127, ""


def check_installed_browsers(deep):
    findings = []
    for name, (label, family) in BROWSER_BINS.items():
        path = shutil.which(name)
        if not path:
            continue
        version = "unknown"
        if deep:
            flag = "--version" if name != "electron" else "--version"
            rc, out = run([path, flag])
            m = re.search(r"\d+\.\d+[\d.]*", out)
            version = m.group(0) if m else "unknown"
        findings.append({
            "severity": "medium" if version == "unknown" else "info",
            "finding": "BROWSER-INSTALLED" if version == "unknown" else "BROWSER-VERSION",
            "detail": f"{label} at {path}, version {version} ({family} family)"
                      + ("" if deep else " [use --deep to get the version]"),
        })
    return findings


def check_dpkg():
    rc, out = run(["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Status}\n"])
    findings = []
    if rc != 0:
        return findings  # not a dpkg host; fine
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 2 or "install ok installed" not in parts[2]:
            continue
        pkg, ver = parts[0], parts[1]
        low = pkg.lower()
        for pat, label in DPKG_PATTERNS:
            if pat in low:
                findings.append({
                    "severity": "info",
                    "finding": "EMBEDDED-ENGINE-PKG",
                    "detail": f"{label}: {pkg} {ver} — same UAF/race class ships inside this package",
                })
                break
    return findings


def check_sources(root):
    findings = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in SRC_EXT or fn == "check_exposure.py":
                continue  # never match this checker's own regexes
            path = os.path.join(dirpath, fn)
            try:
                if os.path.getsize(path) > MAX_FILE_BYTES:
                    continue
                with open(path, "r", errors="replace") as f:
                    text = f.read()
            except OSError:
                continue
            has_conc = any(p[0].search(text) for p in SOURCE_PATTERNS if p[1] == "HAS-CONCURRENCY")
            for rx, fid, sev, note in SOURCE_PATTERNS:
                if fid == "SHARED-MUTABLE-STATE" and not has_conc:
                    continue  # only report shared state when concurrency is present
                m = rx.search(text)
                if m:
                    line = text.count("\n", 0, m.start()) + 1
                    findings.append({
                        "severity": sev,
                        "finding": fid,
                        "detail": f"{path}:{line} — {note}",
                    })
    return findings


def main():
    ap = argparse.ArgumentParser(description="Read-only exposure check for the concurrency/race class.")
    ap.add_argument("--path", default=".", help="directory to scan for source anti-patterns (default: cwd)")
    ap.add_argument("--deep", action="store_true", help="also run --version on installed browser binaries")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args()

    findings = check_installed_browsers(args.deep) + check_dpkg() + check_sources(args.path)

    sev_counts = {"high": 0, "medium": 0, "info": 0}
    for f in findings:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1

    if args.json:
        import json
        print(json.dumps({"findings": findings, "counts": sev_counts}, indent=2))
    else:
        print(f"class-concurrency-race exposure check — path={os.path.abspath(args.path)}")
        print(f"browser binaries: {len(check_installed_browsers(False))} found on PATH")
        if not findings:
            print("CLEAN: nothing in this class found.")
        for f in sorted(findings, key=lambda x: SEVERITY_ORDER[x["severity"]]):
            print(f"  [{f['severity'].upper():6}] {f['finding']}: {f['detail']}")
        print(f"totals: high={sev_counts['high']} medium={sev_counts['medium']} info={sev_counts['info']}")
        if sev_counts["high"]:
            print("HIGH findings are CWE-377/363 shapes in scanned source: review them; they are class patterns, not proof of a bug.")

    return 1 if sev_counts["high"] else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"error: {e}", file=sys.stderr)
        sys.exit(2)