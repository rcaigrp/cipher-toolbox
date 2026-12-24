#!/usr/bin/env python3
"""check_exposure.py — READ-ONLY exposure check for THIS machine only.

Context: CVE-2026-152654 / SNWLID-2026-0024 — SonicWall SMA 1000 (6210/7210/8200v,
12.4.x <= 12.4.3-03670) management console REST API authentication bypass. This script
checks whether THIS host looks like an SMA management endpoint or an exposed admin
touchpoint. It never contacts any other machine and changes nothing.

Verdicts:
  VULNERABLE-EXPOSED : mgmt ports listening and bound beyond loopback (review hardening)
  AT-RISK            : mgmt ports listening on loopback only (local services only)
  NOT-AFFECTED-HOST  : nothing SMA-like found on this machine (this script cannot tell
                       you about remote appliances — inventory those separately)

Exit codes: 0 = nothing alarming, 1 = at-risk/exposed findings, 2 = error.
"""

import os
import re
import subprocess
import sys

# Management-plane ports commonly associated with SMA management access.
MGMT_PORTS = {22: "SSH", 443: "HTTPS (mgmt console/API)", 80: "HTTP"}

# Firmware version strings to look for in local files (defensive inventory only).
VERSION_RE = re.compile(r"12\.[0-9]+\.[0-9]+-[0-9]+")


def run(cmd, timeout=10):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return out.stdout
    except Exception:
        return ""


def listening_sockets():
    """Return list of (proto, local_addr, port, proc) for LISTEN sockets."""
    rows = []
    ss = run(["ss", "-tulnpH"])
    if ss.strip():
        for line in ss.splitlines():
            parts = line.split()
            if len(parts) >= 5:
                local = parts[3] if len(parts) >= 5 else parts[0]
                # ss columns: Netid State Recv-Q Send-Q Local:Port Peer ...
                # With -H, index 4 is Local Address:Port when Peer is present.
                # Be defensive: find the field containing ':'.
                local = None
                for p in parts:
                    if ":" in p and not p.startswith("["):
                        local = p
                        break
                if local is None:
                    continue
                try:
                    addr, port_s = local.rsplit(":", 1)
                    port = int(port_s)
                except ValueError:
                    continue
                proc = parts[-1] if len(parts) > 5 else "?"
                rows.append(("tcp", addr, port, proc))
    else:
        # Fallback: parse /proc/net/tcp (hex addr, hex port; state 0A = LISTEN).
        for path in ("/proc/net/tcp", "/proc/net/tcp6"):
            try:
                with open(path) as f:
                    next(f)
                    for line in f:
                        p = line.split()
                        if len(p) >= 4 and p[3] == "0A":
                            local = p[1]
                            port = int(local.split(":")[1], 16)
                            rows.append(("tcp", local, port, "?"))
            except OSError:
                pass
    return rows


def is_loopback(addr):
    """True if the bind address is loopback-only."""
    a = addr.strip("[]").lower()
    return a.startswith("127.") or a == "::1"


def firmware_hints():
    """Look for obvious local firmware/version artifacts. Read-only, bounded."""
    hints = []
    candidates = [
        "/etc/version", "/etc/sma-version", "/etc/release",
        "/opt/sonicwall", "/etc/sonicwall",
    ]
    for c in candidates:
        if os.path.exists(c):
            hints.append(f"found version-ish path: {c}")
            if os.path.isfile(c):
                try:
                    if os.path.getsize(c) < 4096:
                        with open(c, errors="ignore") as f:
                            data = f.read()
                        for m in VERSION_RE.findall(data):
                            hints.append(f"  version string in {c}: {m}")
                except OSError:
                    pass
    return hints


def main():
    print("=" * 72)
    print("SMA 1000 mgmt-plane exposure check (CVE-2026-152654 / SNWLID-2026-0024)")
    print("READ-ONLY — checks THIS machine only, contacts nothing remote.")
    print("=" * 72)

    sock_rows = listening_sockets()
    mgmt_listeners = []
    for _proto, addr, port, proc in sock_rows:
        if port in MGMT_PORTS:
            mgmt_listeners.append((addr, port, MGMT_PORTS[port], proc))

    print("\n[1] Management-port listeners on this host (22/80/443):")
    if not mgmt_listeners:
        print("    none found.")
    else:
        for addr, port, name, proc in sorted(mgmt_listeners, key=lambda r: r[1]):
            scope = "loopback" if is_loopback(addr) else "ALL/EXTERNAL interface"
            print(f"    {name:32s} port {port:<5} bound {addr} ({scope}) {proc}")

    print("\n[2] Local firmware/version artifacts (SMA strings, if any):")
    hints = firmware_hints()
    if hints:
        for h in hints:
            print(f"    {h}")
        print("    NOTE: if any hint shows 12.4.x <= 12.4.3-03670, this host is in the")
        print("    affected range per the advisory. The FIXED build is not stated in the")
        print("    material available — confirm it in SNWLID-2026-0024 before planning.")
    else:
        print("    none found (this script cannot determine remote appliance versions).")

    print("\n[3] Verdict:")
    exposed = [m for m in mgmt_listeners if not is_loopback(m[0])]
    if exposed:
        print("    VULNERABLE-EXPOSED: management ports are bound on non-loopback")
        print("    interfaces. If this host is an SMA 1000 in the affected range, or a")
        print("    workstation that can reach SMA mgmt planes from untrusted networks,")
        print("    restrict access NOW (see mitigate.py dry-run) and patch per advisory.")
        verdict_code = 1
    elif mgmt_listeners:
        print("    AT-RISK: management ports listen on loopback only. Local exposure")
        print("    only; still review what services those are and why they exist.")
        verdict_code = 1
    else:
        print("    NOT-AFFECTED-HOST (locally): no SMA-like management listeners found.")
        print("    This does NOT clear remote appliances — inventory SMA 1000 6210/7210/")
        print("    8200v on 12.4.x separately and check SNWLID-2026-0024 for the fix.")
        verdict_code = 0

    print("\nDone. No changes were made; nothing remote was contacted.")
    return verdict_code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # pragma: no cover
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(2)