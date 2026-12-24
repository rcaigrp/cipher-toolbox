#!/usr/bin/env python3
"""check_exposure.py — READ-ONLY exposure check for the management-plane class.

Enumerates, on the local machine only:
  * listening TCP sockets and whether they bind 0.0.0.0/[::] (internet-reachable if not firewalled)
  * which known management-plane services own those sockets
  * known management-plane ports bound on a wildcard address
  * world-readable secret-shaped files under common mgmt config locations (metadata only, no contents)

Never connects to any remote host, never changes anything. Exit code 0 = nothing
notable found, 1 = findings present (so it can gate CI/audit cron).
"""
import os
import re
import socket
import sys

MGMT_PORTS = {
    8443: "HTTPS-alt (vCenter/Proxmox/Synology-class mgmt UI)",
    9392: "Symantec/Veritas-class management",
    9393: "Backup/management service (alt)",
    8080: "HTTP-alt (Tomcat/Jenkins/agent-class mgmt)",
    5985: "WinRM HTTP",
    5986: "WinRM HTTPS",
    3000: "Grafana/dev mgmt UI default",
    9090: "Prometheus/alertmanager mgmt",
    4443: "HTTPS-alt (Pulse/Check Point-class)",
}
# process-name fragments that indicate a management plane
MGMT_PROC = re.compile(
    r"(vpxd|pg_bdbrs|acronis|veeam|commvault|ndmp|pfclient|tomcat|jenkins|"
    r"grafana|prometheus|proxmox|pve|cockpit|webmin|cisco|netscaler)", re.I)
SECRET_FILES = (
    "/etc/shadow",
    "/etc/hosts.equiv",
    "/root/.ssh/id_rsa",
    "/root/.ssh/authorized_keys",
)


def listeners():
    """Parse /proc/net/tcp{,6} — read-only, no ports contacted."""
    out = []
    for path, af in (("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp6")):
        try:
            with open(path) as fh:
                next(fh)
                for line in fh:
                    f = line.split()
                    local, state = f[1], f[3]
                    if state != "0A":  # LISTEN only
                        continue
                    addr, port_s = local.rsplit(":", 1)
                    port = int(port_s, 16)
                    wildcard = addr in ("00000000", "00000000000000000000000000000000", "::")
                    out.append((port, af, wildcard))
        except OSError:
            pass
    # dedupe
    return sorted(set(out))


def owner_of(port):
    """Best-effort pid/name for a listening port via /proc/*/fd (read-only)."""
    try:
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            fds = f"/proc/{pid}/fd"
            try:
                for fd in os.listdir(fds):
                    try:
                        link = os.readlink(f"{fds}/{fd}")
                    except OSError:
                        continue
                    m = re.match(r"socket:\[(\d+)\]", link)
                    if m:
                        ino = m.group(1)
                        # match inode against this port's sockets
                        if inode_for_port(port) == ino:
                            try:
                                with open(f"/proc/{pid}/comm") as c:
                                    return c.read().strip()
                            except OSError:
                                return "?"
            except OSError:
                continue
    except OSError:
        pass
    return "?"


def inode_for_port(port):
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(path) as fh:
                next(fh)
                for line in fh:
                    f = line.split()
                    if f[3] != "0A":
                        continue
                    _, ports = f[1].rsplit(":", 1)
                    if int(ports, 16) == port:
                        return f[9]
        except OSError:
            pass
    return None


def readable_secret_files():
    found = []
    for p in SECRET_FILES:
        try:
            st = os.stat(p)
            mode = st.st_mode
            # world-readable?
            if mode & 0o004:
                found.append((p, oct(mode & 0o777)))
        except (OSError, PermissionError):
            pass
    return found


def main():
    findings = []
    print("== Management-plane exposure check (read-only) ==")
    socks = listeners()
    if not socks:
        print("no listening TCP sockets visible")
    for port, af, wildcard in socks:
        owner = owner_of(port)
        note = MGMT_PORTS.get(port)
        tag = []
        if wildcard:
            tag.append("WILDCARD-BIND")
        if note:
            tag.append(f"KNOWN-MGMT-PORT ({note})")
        if MGMT_PROC.search(owner):
            tag.append(f"MGMT-SERVICE({owner})")
        status = " ".join(tag) if tag else "ok"
        print(f"  port {port:>5} [{af}] bind={'*' if wildcard else 'local'} owner={owner} -> {status}")
        if wildcard and (note or MGMT_PROC.search(owner)):
            findings.append(f"mgmt service on wildcard port {port} (owner={owner})")
    for path, mode in readable_secret_files():
        print(f"  world-readable secret file: {path} mode={mode}")
        findings.append(f"world-readable secret file {path}")
    if findings:
        print(f"\nFINDINGS ({len(findings)}):")
        for f in findings:
            print(f"  - {f}")
        print("Action: put these behind a jump host/VPN + firewall; see FORESIGHT.md §5.")
        return 1
    print("\nNo exposure findings on this host.")
    return 0


if __name__ == "__main__":
    sys.exit(main())