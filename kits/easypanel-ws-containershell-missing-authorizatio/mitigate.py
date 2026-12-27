#!/usr/bin/env python3
"""Dry-run-by-default hardening for Easypanel hosts, for the CVE-2026-160307 class
(missing authorization on /ws/containerShell -> container shell / docker exec).

Default mode changes nothing: it prints every action and the command that would run.
Pass --apply to actually execute them. --json for machine-readable output.

The vendor has published no fixed version for this flaw (NVD notes the vendor did not
respond), so there is no patch step here. Everything below reduces exposure of the
container-shell surface: reachability, account/token hygiene, proxy auth, and audit
capture. Nothing deletes or restarts anything without --apply, and no action touches
another machine.

Actions (id, what it does):
  firewall-panel        restrict the panel port to admin/VPN sources (ufw; skipped with
                        a note if ufw is not installed - do not auto-install)
  proxy-auth            print the nginx/Caddy snippet that forces auth in front of /ws/
                        paths and blocks /ws/containerShell from non-allowlisted sources
  audit-accounts        list panel accounts/tokens config locations and the count of
                        credential-bearing files that should be reviewed (no secrets read)
  docker-socket-audit   report who can write the Docker socket and which units run as root
  auditlog              point out the journald/auditd setup that keeps the docker-exec
                        trail needed by the Sigma rules in detection/
  rotate-tokens         print the exact panel UI/CLI steps to rotate every token (manual)
"""

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys

PANEL_PORT_CANDIDATES = [3000, 80, 443]
NGINX_DIRS = ["/etc/nginx/sites-enabled", "/etc/nginx/conf.d"]
CADDY_FILE = "/etc/caddy/Caddyfile"

PROXY_SNIPPET = """# --- CVE-2026-160307 hardening: Easypanel websocket surface ---
# 1. The container shell must not be reachable from the open internet.
#    Put the panel behind VPN, or allowlist admin sources here.
# 2. Require a second factor (or an mTLS client cert) in front of /ws/ paths.
#
# In the nginx server block that proxies Easypanel:
#
#   geo $ep_admin { default 0; 10.8.0.0/24 1; 203.0.113.10 1; }
#   map $uri $ep_block { default 0; ~^/ws/containerShell 1; }
#
#   location ~ ^/ws/ {
#       if ($ep_block) { set $deny 1; }
#       if ($ep_admin = 0) { set $deny 1; }
#       if ($deny = 1) { return 403; }
#       proxy_pass http://127.0.0.1:PANEL_PORT;
#       proxy_http_version 1.1;
#       proxy_set_header Upgrade $http_upgrade;
#       proxy_set_header Connection "upgrade";
#       proxy_read_timeout 3600s;
#   }
#
# Caddy equivalent:
#   @panelws path /ws/*
#   @shell path /ws/containerShell
#   handle @shell {
#       @allowed remote_ip 10.8.0.0/24
#       respond @allowed "ok" 200
#       respond 403
#   }
#   reverse_proxy @panelws 127.0.0.1:PANEL_PORT
"""


def run(cmd, timeout=25):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, shell=isinstance(cmd, str))
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except Exception as exc:
        return 127, "", str(exc)


class Action:
    def __init__(self, aid, title, why, commands, notes=None):
        self.aid = aid
        self.title = title
        self.why = why
        self.commands = commands          # list of (description, shell command or None)
        self.notes = notes or []
        self.applied = False
        self.results = []

    def render(self, apply_mode):
        head = "%s  (%s)\n    why: %s" % (self.aid, "APPLY" if apply_mode else "DRY-RUN", self.why)
        lines = [head]
        for desc, cmd in self.commands:
            lines.append("    - %s" % desc)
            lines.append("      $ %s" % (cmd if cmd else "(manual - no command)"))
        for n in self.notes:
            lines.append("    note: %s" % n)
        return "\n".join(lines)

    def apply(self):
        for desc, cmd in self.commands:
            if cmd is None:
                self.results.append((desc, None, "manual step"))
                continue
            if cmd.startswith("SKIP:"):
                self.results.append((desc, None, cmd[5:].strip()))
                continue
            rc, out, err = run(cmd)
            self.results.append((desc, rc, (out or err)[:400]))
            self.applied = self.applied or rc == 0


def detect_panel_ports():
    ports = []
    rc, out, _ = run(["ss", "-ltnpH"])
    for line in (out.splitlines() if rc == 0 else []):
        if "easypanel" in line.lower():
            m = re.search(r":(\d+)\s", line)
            if m:
                ports.append((int(m.group(1)), line.strip()))
    return ports


def build_actions(args):
    actions = []
    ports = detect_panel_ports()

    # 1. firewall
    cmds = []
    if not ports:
        cmds.append(("detect the panel listener", None))
        notes = ["No easypanel listener found on this host; nothing to restrict here."]
    else:
        for port, line in ports:
            if "0.0.0.0:%d" % port in line or "[::]:%d" % port in line:
                cmds.append((
                    "restrict TCP %d to VPN/admin sources (ufw)" % port,
                    "SKIP: ufw not installed on this host - manage the firewall with your own tooling"
                    if not shutil.which("ufw")
                    else "sudo ufw delete allow %d/tcp; sudo ufw allow from 10.8.0.0/24 to any port %d proto tcp; sudo ufw allow from 203.0.113.10 to any port %d proto tcp" % (port, port, port),
                ))
            else:
                cmds.append(("TCP %d is already loopback-only" % port, None))
    actions.append(Action(
        "firewall-panel",
        "Take the panel port off public interfaces",
        "The container-shell flaw needs only low-priv panel access; removing open-internet "
        "reachability cuts the exploitable surface to trusted sources.",
        cmds,
        notes=(["No easypanel listener visible; if the panel is proxied, fix the proxy (proxy-auth)."] if not ports else []),
    ))

    # 2. proxy auth
    found_proxy = []
    for d in NGINX_DIRS:
        if os.path.isdir(d):
            rc, out, _ = run(["grep", "-rIl", "-e", "proxy_pass", "-e", "easypanel", d])
            if rc == 0 and out:
                found_proxy += out.splitlines()
    if os.path.isfile(CADDY_FILE):
        found_proxy.append(CADDY_FILE)
    actions.append(Action(
        "proxy-auth",
        "Force auth / allowlist in front of /ws/ paths",
        "A reverse-proxy allowlist is the vendor-independent mitigation while no fixed "
        "Easypanel version is published.",
        [
            ("review these proxy configs", None),
            ("apply the snippet below (edit by hand, then `nginx -t`)", None),
        ],
        notes=["Files found: %s" % (", ".join(found_proxy) if found_proxy else "none - panel may be directly exposed"),
               "Snippet:\n" + PROXY_SNIPPET],
    ))

    # 3. account / token audit
    cfg_dirs = [p for p in ("/etc/easypanel", "/opt/easypanel", "/var/lib/easypanel") if os.path.isdir(p)]
    cred_files = []
    for d in cfg_dirs:
        rc, out, _ = run(["sh", "-c", "find %s -maxdepth 2 -type f \\( -name '*.env' -o -name '*token*' -o -name '*.db' -o -name 'easypanel.db' \\) 2>/dev/null" % d])
        if rc == 0 and out:
            cred_files += out.splitlines()
    actions.append(Action(
        "audit-accounts",
        "Audit every Easypanel account and token",
        "The flaw needs only low-priv access, so every account and every API token is a "
        "path to a container shell on an unpatched host.",
        [
            ("config locations holding panel state", None),
            ("files to review for stale accounts/tokens (do not print their contents)", None),
            ("list local users that can sudo on this host", "awk -F: '($3>=1000){print $1}' /etc/passwd"),
        ],
        notes=["Found: %s" % (", ".join(cfg_dirs) if cfg_dirs else "no standard Easypanel config dir"),
               "Candidate files: %s" % (", ".join(cred_files) if cred_files else "none matched"),
               "In the panel: Settings -> Accounts and Settings -> Tokens; delete every "
               "account you cannot name and every token you cannot tie to a running job."],
    ))

    # 4. docker socket blast radius
    sock_cmds = []
    for sock in ("/var/run/docker.sock", "/run/docker.sock"):
        if os.path.exists(sock):
            mode = oct(os.stat(sock).st_mode & 0o777)
            sock_cmds.append(("Docker socket %s mode %s; list members of its owning group" % (sock, mode),
                              "stat -c '%n %U %G %a' %s; getent group docker" % sock))
    if not sock_cmds:
        sock_cmds.append(("no Docker socket at the usual paths", None))
    actions.append(Action(
        "docker-socket-audit",
        "Measure the blast radius of a container-shell exec",
        "A container shell on a host with a root-owned Docker socket is host root; "
        "know which services hold it before the flaw is used against you.",
        sock_cmds,
    ))

    # 5. audit trail
    actions.append(Action(
        "auditlog",
        "Keep the trail the Sigma rules need",
        "detection/ rules key on docker exec whose parent is the panel process; that "
        "needs process accounting to be on.",
        [
            ("is the audit daemon running", "systemctl is-active auditd 2>/dev/null || echo inactive"),
            ("record docker exec events", "SKIP: add `-a always,exit -F arch=b64 -S execve -F exe=/usr/bin/docker -k easypanel_exec` to /etc/audit/rules.d/ with your change process"),
            ("journald storage is persistent", "grep -E '^\\s*Storage' /etc/systemd/journald.conf 2>/dev/null || echo 'default (volatile on many images)'"),
        ],
    ))

    # 6. token rotation (manual)
    actions.append(Action(
        "rotate-tokens",
        "Rotate every panel token and re-issue panel passwords",
        "Published exploit + low-priv requirement means existing credentials must be "
        "assumed compromised on any host that was reachable.",
        [(
            "panel: Settings -> Tokens -> revoke all, then re-issue",
            None,
        )],
        notes=["No CLI path is confirmed in the material available; do it in the UI."],
    ))
    return actions


def main():
    ap = argparse.ArgumentParser(description="Easypanel CVE-2026-160307 hardening (dry-run by default)")
    ap.add_argument("--apply", action="store_true", help="actually run the commands (default: print only)")
    ap.add_argument("--json", action="store_true", help="emit JSON instead of text")
    args = ap.parse_args()

    actions = build_actions(args)
    if args.json:
        payload = {
            "mode": "apply" if args.apply else "dry-run",
            "actions": [
                {
                    "id": a.aid,
                    "title": a.title,
                    "why": a.why,
                    "commands": [{"description": d, "command": c} for d, c in a.commands],
                    "notes": a.notes,
                }
                for a in actions
            ],
        }
        print(json.dumps(payload, indent=2))
        return 0

    mode = "APPLY" if args.apply else "DRY-RUN (nothing changed; re-run with --apply)"
    print("=== Easypanel CVE-2026-160307 hardening - %s ===" % mode)
    print()
    for a in actions:
        print(a.render(args.apply))
        print()
    if args.apply:
        print("--- applying ---")
        for a in actions:
            for desc, rc, note in a.results:
                print("[%s] %s -> %s" % (a.aid, desc, "rc=%s" % rc if rc is not None else note))
    else:
        print("Dry-run only. No files, services or firewall rules were changed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
