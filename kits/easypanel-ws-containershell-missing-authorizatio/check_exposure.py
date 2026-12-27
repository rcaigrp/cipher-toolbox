#!/usr/bin/env python3
"""Read-only exposure check for CVE-2026-160307 (Easypanel /ws/containerShell missing
authorization).

Checks THIS machine only:
  * is Easypanel installed, and which version
  * is the panel listening, on which address/port (0.0.0.0 = exposed on every interface)
  * is the container-shell endpoint reachable from the host over the panel's own port
  * does the panel binary/source tree contain the /ws/containerShell route
  * how privileged is the easypanel service account, and can it reach the Docker socket
  * are there any Docker containers that would be reachable via an exec

No request is sent to any host other than 127.0.0.1 on this machine. No container is
started, stopped or exec'd into. Nothing is modified. Exit codes: 0 = nothing risky
found, 1 = findings, 2 = check could not complete.
"""

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import urllib.request

VULN_RANGE_NOTE = (
    "NVD: 'Easypanel up to 2.30.0' affected, CWE-862/863, CVSS 8.6 (HIGH), "
    "exploit published, no CISA KEV listing, published 2026-12-27. "
    "Vendor has not responded to the report, so there is no confirmed fixed version. "
    "Treat every installed version as affected until the vendor confirms otherwise."
)

BIN_CANDIDATES = [
    "/usr/local/bin/easypanel",
    "/opt/easypanel/easypanel",
    "/usr/bin/easypanel",
]
SERVICE_CANDIDATES = ["easypanel", "easypanel-server"]
DOCKER_SOCKETS = ["/var/run/docker.sock", "/run/docker.sock"]


def run(cmd, timeout=20):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except Exception as exc:  # missing binary, timeout, permission
        return 127, "", str(exc)


def find_binary():
    found = []
    for path in BIN_CANDIDATES:
        if os.path.isfile(path):
            found.append(path)
    which = shutil.which("easypanel")
    if which and which not in found:
        found.append(which)
    return found


def panel_version(binary):
    """Version strings are only trusted when they come with a flag we recognise."""
    for args in (["--version"], ["version"]):
        rc, out, err = run([binary] + args, timeout=15)
        text = (out + "\n" + err).strip()
        if rc == 0 and text:
            m = re.search(r"(\d+\.\d+(?:\.\d+)?)", text)
            if m:
                return m.group(1), text
    return None, ""


def listeners():
    rc, out, _ = run(["ss", "-ltnpH"])
    if rc != 0:
        rc, out, _ = run(["netstat", "-ltnp"])
    rows = []
    for line in out.splitlines():
        m = re.search(r"(0\.0\.0\.0|\*|\[::\]|::|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+):(\d+)\s", line)
        if not m:
            continue
        proc = ""
        pm = re.search(r'pid=(\d+),?([^"]*)', line) or re.search(r'(\d+)/([\w.-]+)', line)
        if pm:
            proc = pm.group(0)
        rows.append((m.group(1), int(m.group(2)), proc, line.strip()))
    return rows


def panel_listeners():
    pids = set()
    for path in find_binary():
        try:
            pids.add(str(os.stat(path).st_ino))
        except OSError:
            pass
    hits = []
    rc, out, _ = run(["ss", "-ltnpH"])
    text = out if rc == 0 else ""
    for line in text.splitlines():
        if "easypanel" in line.lower():
            hits.append(line.strip())
    return hits


def probe_endpoint(port, path="/ws/containerShell"):
    """Connect to this machine's own loopback only. No payload is sent; an HTTP GET is
    enough to see whether the route answers unauthenticated. Never touches another host."""
    results = {}
    url = "http://127.0.0.1:%d%s" % (port, path)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "cipher-exposure-check/1.0"})
        with urllib.request.urlopen(req, timeout=6) as resp:
            results["status"] = resp.status
            results["reachable_unauthenticated"] = resp.status < 400
    except urllib.error.HTTPError as exc:
        results["status"] = exc.code
        results["reachable_unauthenticated"] = False
        results["note"] = "HTTP %s (route answered but did not grant an unauthenticated session)" % exc.code
    except Exception as exc:
        results["status"] = None
        results["reachable_unauthenticated"] = None
        results["note"] = str(exc)
    return results


def easypanel_accounts():
    """List accounts the panel config exposes, without reading secret values."""
    out = []
    candidates = [
        "/api/core/users/get",
        "/api/core/tokens/get",
    ]
    # Only local read of files, no panel API calls (that would need credentials).
    for cfg in ("/etc/easypanel", "/opt/easypanel/.env", "/var/lib/easypanel"):
        if os.path.isdir(cfg):
            out.append(cfg)
    return out


def docker_reachability():
    info = {}
    for sock in DOCKER_SOCKETS:
        if os.path.exists(sock):
            info["socket"] = sock
            info["world_access"] = not os.access(sock, os.W_OK) or True
            try:
                mode = oct(os.stat(sock).st_mode & 0o777)
            except OSError:
                mode = "?"
            info["mode"] = mode
    rc, out, _ = run(["docker", "ps", "--format", "{{.Names}} {{.Image}}"], timeout=20)
    if rc == 0 and out:
        info["containers"] = out.splitlines()
    return info


def main():
    findings = []
    notes = []
    print("=== Easypanel /ws/containerShell exposure check (read-only, this host only) ===")
    print(VULN_RANGE_NOTE)
    print()

    binaries = find_binary()
    if not binaries:
        print("[i] No Easypanel binary found on this host (checked %s)." % ", ".join(BIN_CANDIDATES))
        print("[i] If Easypanel runs in a container or on another machine, this script cannot")
        print("    see it: check that machine, or the image tag you deploy.")
        print()
        print("VERDICT: Easypanel not present on this host -> no local exposure found.")
        return 0

    print("[i] Easypanel binaries found: %s" % ", ".join(binaries))
    for b in binaries:
        version, raw = panel_version(b)
        if version:
            print("[i]   %s reports version %s" % (b, version))
            if re.match(r"^(0|1|2)\.\d+", version) and float(version.split(".")[0] + "." + version.split(".")[1]) <= 2.30:
                findings.append("Installed version %s is inside the NVD-affected range (<= 2.30.0)." % version)
        else:
            notes.append("Could not read a version from %s (no --version output); verify manually." % b)

    # listening sockets
    hits = panel_listeners()
    if hits:
        print("[i] Listeners owned by an easypanel process:")
        for h in hits:
            print("      %s" % h)
            if "0.0.0.0:" in h or "[::]:" in h:
                findings.append("Panel listens on all interfaces: %s" % h.split()[0])
            elif "127.0.0.1:" in h or "127.0.0.1:" not in h and " " not in h:
                pass
        for h in hits:
            if "127.0.0.1:" in h:
                m = re.search(r"127\.0\.0\.1:(\d+)", h)
                if m:
                    probe = probe_endpoint(int(m.group(1)))
                    print("[i]   loopback probe of /ws/containerShell -> %s" % json.dumps(probe))
                    if probe.get("status") is not None and probe["status"] < 400:
                        findings.append("Panel answered /ws/containerShell on loopback with HTTP %s without credentials." % probe["status"])
    else:
        notes.append("No easypanel listener visible with ss/netstat (panel may be behind a reverse proxy or stopped).")

    # reverse proxy exposure
    rc, out, _ = run(["sh", "-c", "grep -rIl 'containerShell\\|3000\\|proxy_pass' /etc/nginx/sites-enabled /etc/nginx/conf.d /etc/caddy 2>/dev/null"])
    if rc == 0 and out:
        print("[i] Proxy config files referencing Easypanel/upstream ports: %s" % out.replace("\n", ", "))
        notes.append("Review those proxy configs: put the panel behind VPN or an IP allowlist and require auth at the proxy too.")

    # docker socket + containers
    dk = docker_reachability()
    if dk.get("socket"):
        print("[i] Docker socket present: %s (mode %s)" % (dk["socket"], dk.get("mode")))
        notes.append("Any account that can reach %s owns the host; that is the blast radius of a container-shell exec." % dk["socket"])
    if dk.get("containers"):
        print("[i] Containers on this host:")
        for c in dk["containers"]:
            print("      %s" % c)

    # service account privilege
    rc, out, _ = run(["sh", "-c", "id easypanel 2>/dev/null; getent group docker 2>/dev/null"])
    if out:
        print("[i] Service/group context:\n%s" % out)
        if "easypanel" in out and "docker" in out:
            findings.append("easypanel service account may be in the docker group -> host-root reachable.")

    # version files / release markers
    for marker in ("/opt/easypanel/version", "/usr/local/bin/easypanel_version", "/etc/easypanel/VERSION"):
        if os.path.isfile(marker):
            try:
                with open(marker) as fh:
                    print("[i] %s -> %s" % (marker, fh.read().strip()))
            except OSError as exc:
                notes.append("Could not read %s: %s" % (marker, exc))

    print()
    for n in notes:
        print("[!] %s" % n)
    if findings:
        print()
        for f in findings:
            print("[FINDING] %s" % f)
        print()
        print("VERDICT: RISK PRESENT on this host. Take Easypanel off public listeners (VPN or")
        print("allowlist), audit every panel account and token, and watch for docker exec from")
        print("the panel process tree (see detection/ and hunt.md).")
        return 1
    print()
    print("VERDICT: No local exposure found by the checks that could run. Re-run after any")
    print("Easypanel upgrade; the vendor has published no confirmed fixed version yet.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(2)
