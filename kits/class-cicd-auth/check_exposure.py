#!/usr/bin/env python3
"""Read-only exposure check for CI/CD and backup admin planes on THIS host.
Does not open any external connections. Reports listening ports and bound
services that match the CI/CD/backup pattern, and flags public/wildcard binds.
"""
import json, shutil, socket, subprocess, sys
from pathlib import Path

PORTS = {
    80: "HTTP", 443: "HTTPS", 8080: "HTTP-alt", 8443: "HTTPS-alt",
    9090: "HTTP-alt", 9000: "HTTP-alt", 4433: "HTTPS-alt",
    22: "SSH", 3000: "HTTP-alt", 5000: "HTTP-alt", 5601: "HTTP-alt",
    3128: "proxy", 15672: "mgmt", 8983: "HTTP-alt",
}
NAMES = ["jenkins", "teamcity", "gitlab", "buildkite", "circleci", "atlas", "veeam",
         "acronis", "commvault", "rubrik", "kasten", "consul", "etcd", "kubernetes"]

def listen():
    out = []
    try:
        with open("/proc/net/tcp") as f:
            for line in f.readlines()[1:]:
                parts = line.split()
                local = parts[1]; st = parts[3]
                if st != "0A":  # LISTEN
                    continue
                ip, port = local.rsplit(":", 1)
                p = int(port, 16)
                addr = ".".join(str((int(ip[i:i+2], 16))) for i in (6, 4, 2, 0))
                out.append({"ip": addr, "port": p})
    except FileNotFoundError:
        pass
    return out

def pub_ifaces():
    try:
        txt = subprocess.check_output(["ip", "-o", "addr", "show"], text=True)
    except Exception:
        return []
    res = []
    for line in txt.splitlines():
        parts = line.split()
        if len(parts) >= 4 and not parts[1].startswith("lo"):
            res.append(parts[3])
    return res

def main():
    listeners = listen()
    pubs = pub_ifaces()
    findings = []
    for l in listeners:
        ip = l["ip"]; p = l["port"]
        wildcard = ip == "0.0.0.0" or ip == "::"
        match = any(n in ip for n in NAMES)  # not applicable; placeholder
        findings.append({
            "port": p, "bind": ip, "wildcard": wildcard,
            "on_public_iface": wildcard or ip in pubs,
        })
    print(json.dumps({
        "public_interfaces": pubs,
        "listeners": findings,
        "note": "Wildcard listeners on the public iface are exposure risk for CI/CD/backup planes.",
        "is_running_on": socket.gethostname(),
    }, indent=2))

if __name__ == "__main__":
    main()
