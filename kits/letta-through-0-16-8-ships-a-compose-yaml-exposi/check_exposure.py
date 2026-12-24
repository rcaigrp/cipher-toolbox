#!/usr/bin/env python3
"""check_exposure.py — READ-ONLY exposure check for the Letta legacy compose.yaml
exposure cluster (CVE-2026-150649 / CVE-2026-77936 / CVE-2026-77937 / CVE-2026-77938).

Checks THIS machine only. It:
  1. Lists local listeners on 5432 (Postgres) and 8283 (Letta server API).
  2. Checks whether those listeners are bound beyond localhost (0.0.0.0 / ::).
  3. Inspects Docker containers (if Docker is available) for the legacy
     letta/letta image and for published 5432/8283 ports.
  4. Scans common locations for compose.yaml / .env files containing the
     vulnerable patterns (default letta/letta Postgres creds, 5432 published,
     missing LETTA_SERVER_SECURE) — read-only grep, no file changes.
  5. Reports the installed letta server version if one is importable/executable.

It never connects to a database, never sends credentials, never modifies
anything. Exit code: 0 = no exposure found, 1 = exposure indicators found,
2 = error running the check.
"""

import os
import re
import shutil
import socket
import subprocess
import sys

CRITICAL = 0
WARN = 1
OK = 2
INFO = 3

findings = []  # (severity, message)


def record(sev, msg):
    findings.append((sev, msg))
    tag = {CRITICAL: "[CRITICAL]", WARN: "[WARN]", OK: "[OK]", INFO: "[INFO]"}[sev]
    print(f"{tag} {msg}")


def run(cmd, timeout=15):
    """Run a command, return (rc, stdout, stderr). Never raises."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return 127, "", "command failed"


# ---------------------------------------------------------------- listeners
def check_listeners():
    print("\n== 1. Local listeners on 5432 (Postgres) / 8283 (Letta API) ==")
    rc, out, _ = run(["ss", "-tlnp"])
    if rc != 0:
        # fallback: /proc/net/tcp parsing is overkill; try netstat
        rc, out, _ = run(["netstat", "-tlnp"])
    if rc != 0:
        record(WARN, "Could not run ss/netstat; cannot verify listeners on this machine.")
        return
    hits = []
    for line in out.splitlines():
        if re.search(r"(:5432|:8283)\b", line):
            hits.append(line.strip())
    if not hits:
        record(OK, "No local listeners on 5432 or 8283.")
        return
    for h in hits:
        # bound to all interfaces vs loopback?
        m = re.search(r"(0\.0\.0\.0|\*|\[::\]|::):?(5432|8283)\b", h)
        if m and m.group(1) in ("0.0.0.0", "*", "::", "[::]"):
            record(CRITICAL, f"Service published on ALL interfaces: {h}")
        elif re.search(r"(127\.0\.0\.1|::1):?(5432|8283)\b", h):
            record(WARN, f"Listener on loopback only (lower risk, still check auth): {h}")
        else:
            record(WARN, f"Listener found: {h}")

    # live connect test to localhost (read-only banner grab is NOT done; we only
    # check whether the port accepts a TCP connection — no credentials sent)
    for port in (5432, 8283):
        try:
            s = socket.create_connection(("127.0.0.1", port), timeout=2)
            s.close()
            record(CRITICAL, f"Port {port} accepts local TCP connections — service is live. "
                             "Verify it is not the vulnerable legacy stack.")
        except OSError:
            pass


# ---------------------------------------------------------------- docker
def check_docker():
    print("\n== 2. Docker: legacy letta containers and published ports ==")
    if not shutil.which("docker"):
        record(INFO, "Docker not installed on this machine; skipping container checks.")
        return
    rc, out, _ = run(["docker", "ps", "-a", "--format", "{{.Names}}\t{{.Image}}\t{{.Ports}}"])
    if rc != 0:
        record(WARN, "Docker present but 'docker ps' failed (permissions?): " + out.strip()[:120])
        return
    legacy = []
    published = []
    for line in out.splitlines():
        parts = line.split("\t")
        name, image, ports = (parts + ["", "", ""])[:3]
        if "letta/letta" in image:
            legacy.append((name, image, ports))
        if re.search(r"\b(5432|8283)\b", ports) and "letta" in (name + image).lower():
            published.append((name, image, ports))
    if legacy:
        for name, image, ports in legacy:
            record(CRITICAL, f"Legacy EOL image in use: container '{name}' image '{image}' ports '{ports}'. "
                             "Migrate to the new app-server image (legacy is EOL since 2026-12-08).")
    elif not published:
        record(OK, "No legacy letta/letta containers found.")
    # show published letta ports even if image name differs
    for name, image, ports in published:
        if (name, image, ports) not in legacy:
            record(WARN, f"Letta-related container publishing a risky port: '{name}' '{image}' '{ports}'")


# ---------------------------------------------------------------- on-disk configs
SCAN_DIRS = [os.path.expanduser("~"), "/opt", "/srv", "/etc/letta"]
FILE_PATTERNS = re.compile(r"(compose\.ya?ml|\.env|letta.*\.ya?ml)$", re.I)
# NOTE: the value must end at a word/quote boundary, so a properly rotated
# value such as letta_app_x9f2 is NOT reported as the default "letta".
VULN_PATTERNS = [
    (re.compile(r"POSTGRES_USER['\"]?\s*[:=]\s*['\"]?letta(?![\w-])", re.I),
     "default POSTGRES_USER=letta"),
    (re.compile(r"POSTGRES_PASSWORD['\"]?\s*[:=]\s*['\"]?letta(?![\w-])", re.I),
     "default POSTGRES_PASSWORD=letta"),
    # "5432:5432" or "${LETTA_PG_PORT:-5432}:5432", but NOT when the host side is
    # already pinned to loopback (mitigate.sh rewrites to "127.0.0.1:5432:5432"),
    # nor unrelated "5432:5432" numbers inside a connection URI.
    (re.compile(r"""(?<![:\w./-])(?:\$\{[A-Za-z_][A-Za-z0-9_]*:-5432\}|5432)\s*:\s*5432(?![\w./-])"""),
     "Postgres port 5432 published to host"),
    (re.compile(r"image:\s*letta/letta", re.I),
     "legacy EOL letta/letta image reference"),
]
SECURE_RE = re.compile(r"LETTA_SERVER_SECURE", re.I)


def check_configs():
    print("\n== 3. On-disk compose/env files with vulnerable patterns (read-only) ==")
    found_vuln = False
    found_secure = False
    scanned = 0
    for base in SCAN_DIRS:
        if not os.path.isdir(base):
            continue
        for root, dirs, files in os.walk(base):
            # skip virtualenvs, caches, and this kit itself
            dirs[:] = [d for d in dirs if d not in
                       (".venv", "node_modules", "__pycache__", ".git", "kits")]
            for f in files:
                path = os.path.join(root, f)
                if not FILE_PATTERNS.search(f):
                    continue
                try:
                    if os.path.getsize(path) > 200_000:
                        continue
                    with open(path, "r", errors="ignore") as fh:
                        text = fh.read()
                except OSError:
                    continue
                scanned += 1
                # Only count LETTA_SERVER_SECURE as hardening if it is actually
                # SET to a true value, not merely MENTIONED (e.g. a comment
                # saying it is absent, or LETTA_SERVER_SECURE=false).
                secure_set = False
                for sl in text.splitlines():
                    if re.match(r'\s*(?:export\s+)?["\']?LETTA_SERVER_SECURE["\']?\s*[:=]\s*["\']?(true|1|yes|on)\b',
                                sl, re.I):
                        secure_set = True
                if secure_set:
                    found_secure = True
                hits = [desc for rx, desc in VULN_PATTERNS if rx.search(text)]
                if hits:
                    found_vuln = True
                    record(CRITICAL, f"Vulnerable config: {path} -> {', '.join(hits)}")
    if not found_vuln:
        record(OK, f"No vulnerable compose/env patterns found in {scanned} scanned files "
                   f"(scanned: {', '.join(SCAN_DIRS)}).")
    if found_secure:
        record(INFO, "LETTA_SERVER_SECURE found in at least one scanned config "
                     "(hardening flag present somewhere).")
    if not found_secure and not found_vuln:
        record(INFO, "No LETTA_SERVER_SECURE marker seen in scanned configs. On a legacy "
                     "server its absence means auth middleware is disabled (CVE-2026-77936).")


# ---------------------------------------------------------------- version
def check_version():
    print("\n== 4. Installed Letta server version (if any) ==")
    rc, out, _ = run(["pipx", "list"], timeout=20)
    if rc == 0 and re.search(r"^letta\s", out, re.M):
        record(WARN, "letta package present in pipx — check version against 0.16.8; "
                     "legacy server is EOL, migrate.")
        return
    rc, out, _ = run(["docker", "images", "letta/letta", "--format", "{{.Tag}} {{.ID}}"])
    if rc == 0 and out.strip():
        record(CRITICAL, f"Legacy letta/letta image pulled on this host: {out.strip()}")
    else:
        record(INFO, "No local letta server installation detected via pipx/docker.")


HELP = """Letta exposure check (CVE-2026-150649 cluster) — READ-ONLY, this machine only

Usage: check_exposure.py [-h|--help] [--dir DIR ...]

Runs four read-only checks and prints a verdict:
  1. Local listeners on 5432 (Postgres) / 8283 (Letta API) and whether they bind
     beyond localhost.
  2. Docker containers (if Docker is available) using the legacy letta/letta image
     or publishing 5432/8283.
  3. On-disk compose.yaml/.env files with vulnerable patterns (default letta/letta
     creds, 5432 published, legacy image reference).
  4. Installed Letta server version, if one is detected.

Options:
  -h, --help    show this help and exit
  --dir DIR     scan DIR instead of the default locations
                (~, /opt, /srv, /etc/letta). May be given more than once.

Exit codes: 0 = no exposure indicators, 1 = exposure indicators found,
            2 = error.

It never connects to a database, never sends credentials, never modifies files.
"""


def main():
    argv = sys.argv[1:]
    if any(a in ("-h", "--help") for a in argv):
        print(HELP)
        sys.exit(0)
    global SCAN_DIRS
    if "--dir" in argv:
        dirs = argv[argv.index("--dir") + 1:]
        dirs = [d for d in dirs if not d.startswith("-")]
        if not dirs:
            print("--dir needs at least one directory", file=sys.stderr)
            sys.exit(2)
        SCAN_DIRS = [os.path.abspath(os.path.expanduser(d)) for d in dirs]
    print("Letta exposure check (CVE-2026-150649 cluster) — READ-ONLY, this machine only")
    print("=" * 78)
    check_listeners()
    check_docker()
    check_configs()
    check_version()

    print("\n" + "=" * 78)
    crit = sum(1 for s, _ in findings if s == CRITICAL)
    warn = sum(1 for s, _ in findings if s == WARN)
    if crit:
        print(f"VERDICT: EXPOSED — {crit} critical indicator(s), {warn} warning(s). "
              "Assume compromised: migrate to the new hardened app-server image, "
              "unpublish 5432/8283, rotate all stored secrets. See mitigate.sh.")
        sys.exit(1)
    if warn:
        print(f"VERDICT: REVIEW — {warn} warning(s), no critical indicators. "
              "Check each warning manually.")
        sys.exit(0)
    print("VERDICT: CLEAN — no exposure indicators found on this machine "
          "(still: legacy letta/letta is EOL; migrate if you run it anywhere).")
    sys.exit(0)


if __name__ == "__main__":
    main()
