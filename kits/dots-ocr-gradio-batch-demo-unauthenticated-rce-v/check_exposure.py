#!/usr/bin/env python3
"""
check_exposure.py — READ-ONLY exposure check for the dots.ocr batch Gradio demo
CVE-2026-160205 (unauthenticated code injection / sandbox escape in
demo/demo_gradio_batch.py; demo bound to 0.0.0.0 with no authentication).

WHAT THIS DOES
  * Looks for dots.ocr checkouts / copies of demo_gradio_batch.py on this machine.
  * For each copy, reports: is it in the affected commit range, is server_name
    bound to a non-loopback address, is auth= given to gr.Blocks.launch(), is
    user code passed to exec().
  * Lists local listening sockets and flags TCP listeners on non-loopback that
    look like a Gradio / Python HTTP app (7860 default, plus any --server-name
    / --server-port argument seen in a local process command line).
  * Reports whether dots.ocr is installed as a Python package (version only —
    upstream has NO fixed release: the vulnerable file has never changed
    upstream, so "installed" == "affected until the demo file is changed").

WHAT THIS DOES NOT DO
  * It never opens a socket, never sends a single network packet, never imports
    gradio/dots.ocr, never touches another machine. It only reads files,
    reads /proc, and runs `ss -tulnp`.

Usage:
  python3 check_exposure.py [--json] [--search-root DIR ...] [--deep]

Exit codes: 0 = nothing suspicious found, 1 = at least one finding,
2 = script error / could not complete.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

# ---------------------------------------------------------------- config

# VulnCheck lists the affected range as 06a4a1ba3ceae3ba1b9d59ec03986d2367d0f839
# (commit that ADDED demo/demo_gradio_batch.py, 2025-08-26) .. 36d7248878f181c6257
# dc1cbd799ae940970444f (newest master commit as of 2026-12-26). There is no
# fixed commit / no tagged release: the file has not been modified upstream.
AFFECTED_COMMIT = "36d7248878f181c6257dc1cbd799ae940970444f"

DEFAULT_SEARCH_ROOTS = [
    "/home", "/opt", "/srv", "/data", "/workspace", "/root", "/var/www",
    "/tmp", os.path.expanduser("~"),
]

DEMO_BASENAME = "demo_gradio_batch.py"

# Loopback / clearly-local bind addresses. Anything else (0.0.0.0, ::, a LAN or
# public IP, or a hostname) is treated as remotely reachable.
LOCAL_ONLY = {"127.0.0.1", "localhost", "::1", "[::1]"}

# Gradio's default port.
GRADIO_DEFAULT_PORT = 7860

SKIP_DIR_PARTS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "site-packages-arch",
    ".cache", "lost+found", "proc", "sys", "dev", "run",
}

MAX_FILE_BYTES = 4 * 1024 * 1024

# ------------------------------------------------------------- helpers

def run_cmd(argv: list[str], timeout: int = 10) -> str:
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return (p.stdout or "") + (p.stderr or "")
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return ""


def is_local_address(addr: str) -> bool:
    a = (addr or "").strip().strip("[]").lower()
    if a in {"127.0.0.1", "localhost", "::1"}:
        return True
    if a.startswith("::ffff:127."):
        return True
    return False


def find_demo_files(roots: list[str], deep: bool) -> list[Path]:
    found: list[Path] = []
    seen: set[str] = set()
    for root in roots:
        root = os.path.abspath(root)
        if not os.path.isdir(root):
            continue
        if os.path.realpath(root) in seen:
            continue
        for dirpath, dirnames, filenames in os.walk(root, topdown=True):
            dirnames[:] = [
                d for d in dirnames
                if d not in SKIP_DIR_PARTS and not d.startswith(".venv")
            ]
            if not deep:
                # keep the walk shallow-ish so this stays fast on a busy box
                depth = os.path.relpath(dirpath, root).count(os.sep)
                if depth >= 8:
                    dirnames[:] = []
                    continue
            for fn in filenames:
                if fn == DEMO_BASENAME or (fn.startswith("demo_gradio") and fn.endswith(".py")) \
                        or (fn.endswith(".py") and "gradio_batch" in fn):
                    path = Path(dirpath) / fn
                    key = os.path.realpath(str(path))
                    if key in seen:
                        continue
                    seen.add(key)
                    found.append(path)
                    if len(found) > 400:
                        return found
    return found


def analyse_source(path: Path) -> dict:
    """Static read of the demo file. No import, no execution."""
    out = {
        "path": str(path),
        "readable": False,
        "size": None,
        "server_name_literals": [],
        "binds_non_loopback": None,
        "launch_calls": 0,
        "auth_kwarg_present": None,
        "exec_calls": 0,
        "safe_builtins_defined": None,
        "safe_builtins_allows_introspection_prives": None,
        "path_class_in_namespace": None,
        "signals": [],
    }
    try:
        size = path.stat().st_size
    except OSError:
        out["signals"].append("stat failed (unreadable?)")
        return out
    out["size"] = size
    if size > MAX_FILE_BYTES:
        out["signals"].append("file larger than scan limit; skipped content checks")
        return out
    try:
        src = path.read_text(encoding="utf-8", errors="replace")
        out["readable"] = True
    except OSError as e:
        out["signals"].append(f"could not read: {e}")
        return out

    lines = src.splitlines()

    # gradio launch() calls and their server_name / auth arguments
    launch_re = re.compile(r"\.launch\s*\(")
    name_re = re.compile(r"server_name\s*=\s*([A-Za-z_][\w.]*|\"[^\"]*\"|'[^']*')")
    auth_re = re.compile(r"\bauth\s*=")
    port_re = re.compile(r"server_port\s*=\s*(\S+)")
    # Read each launch(...) call to its matching closing parenthesis (a fixed
    # line window is unreliable: calls span many lines and comments).
    for i, line in enumerate(lines):
        m0 = launch_re.search(line)
        if not m0:
            continue
        out["launch_calls"] += 1
        depth = 0
        buf = []
        for j in range(i, min(len(lines), i + 400)):
            buf.append(lines[j])
            depth += lines[j].count("(") - lines[j].count(")")
            if depth <= 0:
                break
        call = "\n".join(buf)
        for nm in name_re.finditer(call):
            out["server_name_literals"].append(
                {"line": i + 1, "value": nm.group(1)})
        for pm in port_re.finditer(call):
            out.setdefault("server_port_values", []).append(
                {"line": i + 1, "value": pm.group(1)})
        if auth_re.search(call):
            out["auth_kwarg_present"] = True
        else:
            out["auth_kwarg_present"] = False

    # does the code bind non-loopback?
    vals = [v["value"].strip("\"'") for v in out["server_name_literals"]]
    if vals:
        out["binds_non_loopback"] = any(
            v and not is_local_address(v) for v in vals
        )

    out["exec_calls"] = len(re.findall(r"(?<![\w.])exec\s*\(", src))
    out["safe_builtins_defined"] = "_safe_builtins" in src

    # the allow-list inside _safe_builtins(): harmless-looking names are fine.
    # What matters is what is injected ALONGSIDE the restricted builtins.
    ns_block = "\n".join(re.findall(r"ns\s*=\s*\{(.{0,600}?)\}", src, re.S))
    out["path_class_in_namespace"] = bool(re.search(r"\"Path\"\s*:\s*Path", ns_block))
    out["io_module_in_namespace"] = bool(re.search(r"\"io\"\s*:\s*io", ns_block))
    out["module_objects_in_namespace"] = sorted(
        set(re.findall(r"\"(\w+)\"\s*:\s*(\w+),", ns_block)) and
        [m[0] for m in re.findall(r"\"(\w+)\"\s*:\s*(\w+),", ns_block)]
    )

    return out


def git_repo_info(path: Path) -> dict:
    info: dict = {"is_git_checkout": False}
    top = run_cmd(["git", "-C", str(path.parent), "rev-parse", "--show-toplevel"]).strip()
    if not top:
        return info
    info["is_git_checkout"] = True
    info["toplevel"] = top.splitlines()[0]
    info["head"] = run_cmd(
        ["git", "-C", str(path.parent), "rev-parse", "HEAD"]
    ).strip().splitlines()[0:1] or [""]
    info["head"] = info["head"][0] if info["head"] else ""
    info["head_matches_affected"] = info["head"].startswith(AFFECTED_COMMIT[:12])
    log = run_cmd(
        ["git", "-C", str(path.parent), "log", "-1", "--format=%h %ad %an",
         "--", path.name],
    ).strip()
    info["last_change_to_file"] = log.splitlines()[0] if log else ""
    remote = run_cmd(["git", "-C", str(path.parent), "remote", "get-url", "origin"]).strip()
    info["origin"] = remote.splitlines()[0] if remote else ""
    return info


def listening_sockets() -> list[dict]:
    """Parse `ss -tulnp` (local sockets only)."""
    if not shutil.which("ss"):
        return []
    out = run_cmd(["ss", "-tulnpH"], timeout=15)
    socks = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        proto, recvq, sendq, local, peer, rest = parts[0], parts[1], parts[2], parts[3], parts[4], " ".join(parts[5:])
        if ":" not in local:
            continue
        addr, _, port = local.rpartition(":")
        socks.append({
            "proto": proto,
            "local_addr": addr,
            "port": port,
            "local_only": is_local_address(addr),
            "process": rest,
        })
    return socks


def process_cmdlines() -> list[dict]:
    procs = []
    proc = Path("/proc")
    if not proc.is_dir():
        return procs
    for pid_dir in proc.iterdir():
        if not pid_dir.name.isdigit():
            continue
        try:
            cmd = (pid_dir / "cmdline").read_bytes().replace(b"\0", b" ").decode(
                "utf-8", "replace").strip()
            stat = (pid_dir / "stat").read_text()
            owner = stat.rsplit(")", 1)[-1].split()[1] if ")" in stat else ""
        except OSError:
            continue
        if not cmd:
            continue
        procs.append({"pid": pid_dir.name, "uid": owner, "cmd": cmd})
    return procs


def demo_like_processes(procs: list[dict]) -> list[dict]:
    hits = []
    pat = re.compile(r"demo_gradio_batch\.py|gradio\s+(run|cli)|--server-name|--server-port", re.I)
    for p in procs:
        if pat.search(p["cmd"]):
            binds = re.findall(r"--server-name[= ]+([^\s]+)", p["cmd"])
            port = re.findall(r"--server-port[= ]+([^\s]+)", p["cmd"])
            hits.append({
                **p,
                "binds": binds,
                "port": port,
                "exposed": any(not is_local_address(b) for b in binds) if binds else None,
            })
    return hits


def installed_dots_ocr() -> list[dict]:
    res = []
    pip = run_cmd([sys.executable, "-m", "pip", "list", "--format", "json"], timeout=60)
    try:
        data = json.loads(pip)
    except Exception:
        data = []
    for pkg in data:
        if "dots" in str(pkg.get("name", "")).lower() and "ocr" in str(pkg.get("name", "")).lower():
            res.append({"name": pkg.get("name"), "version": pkg.get("version"), "via": sys.executable})
    return res


# ---------------------------------------------------------------- verdict

def build_findings(demos: list[dict], socks: list[dict], procs: list[dict],
                   pkgs: list[dict]) -> list[dict]:
    findings = []
    for d in demos:
        a = d["analysis"]
        g = d["git"]
        sev = "INFO"
        detail = []
        if a.get("exec_calls"):
            detail.append(f"exec() call sites: {a['exec_calls']}")
        if a.get("safe_builtins_defined"):
            detail.append("_safe_builtins() restricted-builtins sandbox present")
        if a.get("path_class_in_namespace"):
            detail.append("pathlib.Path injected into the user-script namespace "
                          "(the escape vector named in the NVD description)")
        if a.get("binds_non_loopback"):
            sev = "CRITICAL"
            detail.append("launch(server_name=...) is NOT loopback -> remotely reachable")
        elif a["launch_calls"] and a.get("auth_kwarg_present") is False:
            # Unauthenticated launch() alone is a weakness, not remote code
            # execution: call it HIGH only when the exec()/sandbox-escape shape
            # of the upstream demo is present too.
            if a.get("exec_calls"):
                sev = "HIGH"
                detail.append("launch() with no auth= kwarg AND exec() call sites "
                              "(unauthenticated code-execution shape)")
            else:
                sev = "MEDIUM"
                detail.append("launch() with no auth= kwarg (no exec() in this copy, "
                              "so not the RCE shape)")
        elif a["launch_calls"]:
            sev = "MEDIUM"
        if not a["launch_calls"]:
            sev = "INFO"
            detail.append("no gradio launch() call recognised in this copy")
        if g.get("head_matches_affected"):
            sev = sev if sev in ("CRITICAL", "HIGH") else "MEDIUM"
            detail.append(f"HEAD {g['head'][:12]} matches affected commit range "
                          f"06a4a1b..{AFFECTED_COMMIT[:7]} (no upstream fix exists)")
        findings.append({
            "file": d["file"], "severity": sev, "detail": detail, "git": g,
            "signals": {k: v for k, v in a.items() if v not in (None, [], {}, "")},
        })

    for s in socks:
        if s["local_only"]:
            continue
        if s["port"] == str(GRADIO_DEFAULT_PORT):
            findings.append({
                "file": "listening socket",
                "severity": "CRITICAL",
                "detail": [f"non-loopback listener on {s['local_addr']}:{s['port']} "
                           f"(Gradio default port) proc: {s['process'] or 'unknown'}"],
                "git": {}, "signals": {},
            })

    for p in procs:
        if p.get("exposed"):
            findings.append({
                "file": f"process {p['pid']}",
                "severity": "CRITICAL",
                "detail": [f"demo-like process bound to {p['binds']} port {p['port']} "
                           f"cmd: {p['cmd'][:200]}"],
                "git": {}, "signals": {},
            })

    for pkg in pkgs:
        findings.append({
            "file": "python package",
            "severity": "HIGH",
            "detail": [f"{pkg['name']} {pkg['version']} installed ({pkg['via']}) — "
                       f"upstream has no fixed release; treat any bundled demo as affected"],
            "git": {}, "signals": {},
        })
    return findings


SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def main() -> int:
    ap = argparse.ArgumentParser(description="Read-only exposure check for CVE-2026-160205")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--search-root", action="append", default=None,
                    help="extra (or replacement) directory to search; repeatable")
    ap.add_argument("--deep", action="store_true", help="no depth limit when searching")
    args = ap.parse_args()

    roots = args.search_root or DEFAULT_SEARCH_ROOTS
    demos: list[dict] = []
    for f in find_demo_files(roots, args.deep):
        try:
            if f.stat().st_size == 0:
                continue
        except OSError:
            pass
        demos.append({"file": str(f), "analysis": analyse_source(f),
                      "git": git_repo_info(f)})

    socks = listening_sockets()
    procs = process_cmdlines()
    demo_procs = demo_like_processes(procs)
    pkgs = installed_dots_ocr()
    findings = build_findings(demos, socks, demo_procs, pkgs)
    findings.sort(key=lambda x: SEV_ORDER.get(x["severity"], 9))

    result = {
        "checked_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "cve": "CVE-2026-160205",
        "scope": "this host only, read-only, no network requests",
        "search_roots": roots,
        "demo_files_found": len(demos),
        "demo_files": demos,
        "demo_like_processes": demo_procs,
        "listeners": socks,
        "dots_ocr_packages": pkgs,
        "findings": findings,
    }

    if args.json:
        print(json.dumps(result, indent=2, default=str))
    else:
        print(f"# CVE-2026-160205 exposure check — {result['checked_at']}")
        print(f"# scope: this host only, read-only, no network requests")
        print(f"# searched: {', '.join(roots)}")
        print()
        if not findings:
            print("VERDICT: OK — nothing matching the vulnerable pattern found on this host.")
            print("  - no demo/demo_gradio_batch.py copies found in the searched roots")
            print("  - no non-loopback listener on the Gradio default port")
            print("  - no dots.ocr package installed under this interpreter")
            print("  - re-run with --deep or --search-root after new checkouts appear.")
        else:
            worst = findings[0]["severity"]
            print(f"VERDICT: {worst} — {len(findings)} finding(s)")
            print()
            for f in findings:
                print(f"[{f['severity']}] {f['file']}")
                for d in f["detail"]:
                    print(f"    - {d}")
                g = f.get("git") or {}
                if g:
                    print(f"    git: repo={g.get('toplevel','-')} head={g.get('head','-')[:12]} "
                          f"origin={g.get('origin','-')} last-change-to-file={g.get('last_change_to_file','-')}")
                print()
            print("Next step: run  ./mitigate.sh   (dry-run by default)  and read README.md.")

    return 1 if findings else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(2)
    except Exception as e:  # pragma: no cover
        print(f"ERROR: {type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(2)
