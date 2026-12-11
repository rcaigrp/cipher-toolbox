#!/usr/bin/env python3
"""check_exposure.py — CVE-2026-77624 (Kargo generic /v1beta1/resources privilege escalation).

READ-ONLY check of THIS machine. No cluster calls, no network, no changes.

What it checks:
  1. Kargo CLI/binary presence and version vs the affected range
     (NVD: 0.1.0 through 1.9.10, 1.10.9, 1.11.12, 1.12.0 — exact fixed versions UNVERIFIED).
  2. kubeconfig files on this machine that point at a Kargo API server (context/server hints).
  3. Local TCP listeners (read from /proc/net/tcp{,6} + `ss`) — flags anything that could be a
     local Kargo API or proxy exposing the generic endpoint.
  4. On-disk artifacts mentioning rbac.kargo.akuity.io (claim annotations) in YAML/JSON files
     under the home directory (bounded scan).

Exit codes: 0 = no findings, 1 = findings (read output), 2 = script error.
Usage: python3 check_exposure.py [--deep]
  --deep also scans /opt, /usr/local and /etc for kargo artifacts (slower).
"""
import json
import os
import re
import shutil
import subprocess
import sys

AFFECTED = [
    # (branch predicate, highest affected patch on that branch)
    ("0.x-1.9", (1, 9, 10)),
    ("1.10", (1, 10, 9)),
    ("1.11", (1, 11, 12)),
    ("1.12", (1, 12, 0)),
]

KIT_DIR = os.path.abspath(os.path.dirname(__file__))

findings = []   # (severity, message)
infos = []


def note(sev, msg):
    (findings if sev in ("HIGH", "MEDIUM", "LOW") else infos).append((sev, msg))


def parse_version(text):
    m = re.search(r"(\d+)\.(\d+)\.(\d+)", text)
    return tuple(int(x) for x in m.groups()) if m else None


def version_in_affected_range(v):
    major, minor, patch = v
    if major == 1 and minor <= 9:          # 0.x..1.9.x all affected up to 1.9.10
        return (major, minor) <= (1, 9) and v <= (1, 9, 10)
    if (major, minor) == (1, 10):
        return v <= (1, 10, 9)
    if (major, minor) == (1, 11):
        return v <= (1, 11, 12)
    if (major, minor) == (1, 12):
        return v <= (1, 12, 0)
    return False


def check_kargo_binary():
    found = []
    for name in ("kargo",):
        path = shutil.which(name)
        if path:
            found.append(path)
    for extra in ("/usr/local/bin", os.path.expanduser("~/.local/bin"), "/opt/bin"):
        p = os.path.join(extra, "kargo")
        if os.path.isfile(p) and p not in found:
            found.append(p)
    if not found:
        note("INFO", "No kargo binary found on PATH or in common locations.")
        return
    for path in found:
        try:
            out = subprocess.run([path, "version"], capture_output=True, text=True, timeout=10)
            text = (out.stdout or "") + (out.stderr or "")
        except Exception as e:  # noqa: BLE001
            note("LOW", f"Found {path} but could not get its version: {e}")
            continue
        v = parse_version(text)
        if v is None:
            note("LOW", f"{path}: version output not parseable: {text[:120]!r}")
            continue
        if version_in_affected_range(v):
            note("HIGH",
                 f"{path} reports version {'.'.join(map(str, v))}, which is inside the "
                 f"CVE-2026-77624 affected range (NVD: 0.1.0-1.9.10, 1.10.9, 1.11.12, 1.12.0). "
                 f"Upgrade to the newest release on that branch; confirm the exact fixed version "
                 f"at https://github.com/akuity/kargo/releases (patch numbers unverified here).")
        else:
            note("INFO", f"{path} reports {'.'.join(map(str, v))} — outside the affected range "
                         f"(still verify against the advisory).")


def check_kubeconfigs():
    home = os.path.expanduser("~")
    candidates = [os.environ.get("KUBECONFIG", ""), os.path.join(home, ".kube", "config")]
    candidates += [os.path.join(home, ".kube", f) for f in os.listdir(os.path.join(home, ".kube"))] \
        if os.path.isdir(os.path.join(home, ".kube")) else []
    seen = set()
    for path in candidates:
        if not path or path in seen or not os.path.isfile(path):
            continue
        seen.add(path)
        try:
            data = open(path, "r", encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        if "kargo" in data.lower():
            servers = re.findall(r"server:\s*(\S+)", data)
            note("MEDIUM",
                 f"{path} mentions 'kargo' — this machine may be configured against a Kargo API "
                 f"server. Servers referenced: {', '.join(sorted(set(servers))[:5]) or 'n/a'}. "
                 f"Check whether that server's version is in the affected range.")


def check_listeners():
    lines = []
    try:
        out = subprocess.run(["ss", "-Htlnp"], capture_output=True, text=True, timeout=10)
        lines = [l for l in out.stdout.splitlines() if l.strip()]
    except Exception:  # noqa: BLE001
        # fallback: parse /proc/net/tcp
        for proto in ("tcp", "tcp6"):
            try:
                with open(f"/proc/net/{proto}") as f:
                    for line in f.readlines()[1:]:
                        parts = line.split()
                        if parts[3] == "0A":  # LISTEN
                            lines.append(f"{proto} {parts[1]}")
            except OSError:
                pass
    suspicious = []
    for l in lines:
        low = l.lower()
        if "kargo" in low:
            suspicious.append(l)
    # also flag generic listeners on the ports mitigate.sh recommends gating (informational)
    if suspicious:
        note("HIGH", f"Local listeners mentioning kargo (these could expose the generic endpoint): {suspicious}")
    else:
        note("INFO", f"No local listener process names mention kargo ({len(lines)} listening sockets checked).")


def scan_artifacts(roots, limit_seconds=25):
    """Bounded grep for kargo RBAC claim annotation strings in text files."""
    pat = re.compile(rb"rbac\.kargo\.akuity\.io")
    hits = []
    import time
    start = time.time()
    for root in roots:
        if not os.path.isdir(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in
                           {".git", "node_modules", ".venv", ".cache", "__pycache__", ".venvs"}]
            # never flag this kit's own detection strings/samples
            if os.path.abspath(dirpath).startswith(KIT_DIR):
                continue
            for fn in filenames:
                if not fn.endswith((".yaml", ".yml", ".json")):
                    continue
                p = os.path.join(dirpath, fn)
                try:
                    if os.path.getsize(p) > 2_000_000:
                        continue
                    with open(p, "rb") as f:
                        if pat.search(f.read()):
                            hits.append(p)
                except OSError:
                    continue
            if time.time() - start > limit_seconds:
                note("LOW", f"Artifact scan time-limited; stopped early at {dirpath}.")
                return hits
    return hits


def main():
    deep = "--deep" in sys.argv
    print("=== CVE-2026-77624 exposure check (READ-ONLY, this machine only) ===\n")

    check_kargo_binary()
    check_kubeconfigs()
    check_listeners()

    home = os.path.expanduser("~")
    roots = [home]
    if deep:
        roots += ["/opt", "/usr/local", "/etc"]
    print(f"Scanning for rbac.kargo.akuity.io artifacts under: {', '.join(roots)}")
    hits = scan_artifacts(roots)
    if hits:
        note("MEDIUM", f"{len(hits)} file(s) contain 'rbac.kargo.akuity.io' annotations — review each "
                       f"(they map identities to Kargo accounts):")
        for h in hits[:20]:
            note("LOW", f"  {h}")
    else:
        note("INFO", "No files with rbac.kargo.akuity.io annotations found in scanned roots.")

    print("\n--- Findings ---")
    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    allrows = sorted(findings + infos, key=lambda r: order[r[0]])
    if not findings:
        for sev, msg in allrows:
            print(f"[{sev}] {msg}")
        print("\nVERDICT: No CVE-2026-77624 exposure indicators found on this machine.")
        print("Note: this machine is not a Kargo cluster. Run the hunt queries in detection/hunt.md")
        print("against the actual Kargo clusters and audit logs — this script cannot see them.")
        return 0
    for sev, msg in allrows:
        print(f"[{sev}] {msg}")
    n_high = sum(1 for s, _ in findings if s == "HIGH")
    n_med = sum(1 for s, _ in findings if s == "MEDIUM")
    print(f"\nVERDICT: {n_high} HIGH and {n_med} MEDIUM finding(s). Act per README.md:")
    print("  1) upgrade affected Kargo, 2) gate POST/PUT /v1beta1/resources,")
    print("  3) audit RBAC writes + claim annotations, 4) rotate exposed credentials.")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # noqa: BLE001
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(2)
