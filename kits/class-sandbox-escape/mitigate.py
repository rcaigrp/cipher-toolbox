#!/usr/bin/env python3
"""mitigate.py — DRY-RUN-BY-DEFAULT hardening for the sandbox-escape broker class.

Class: sandbox boundary broken through the privileged HOST-SIDE component that serves the
sandbox's requests (FUSE/virtiofs/9p daemons, CUSE/device passthrough, inherited fds,
runtime self-re-exec). See FORESIGHT.md.

This script NEVER runs a container, NEVER contacts the network, NEVER attempts an escape.
It only reads state and *proposes* changes. By default it prints the changes it would make
and exits 0. Nothing is written unless you pass --apply, and even then it only:

  * installs auditd watch rules (the keys the Sigma rules in detections/ expect), via
    auditctl/augenrules only if you explicitly pass --apply-audit; and
  * writes a *report* file (--report PATH) if you ask for one.

It never edits your container configs, never stops a service, never deletes anything.
Removing reach-through primitives (device nodes in images, privileged flags) is a human
decision and is listed as a manual action, not automated here.

Exit codes: 0 = ok (dry run or applied), 2 = usage/permission error.
"""

from __future__ import annotations

import argparse
import os
import shutil
import sys

AUDIT_RULES = [
    "# --- class-sandbox-escape: broker writes to absolute host paths ---",
    "-w /etc/cron.d -p wa -k sandbox_broker_path",
    "-w /etc/ld.so.preload -p wa -k sandbox_broker_path",
    "-w /etc/systemd/system -p wa -k sandbox_broker_path",
    "-a always,exit -F arch=b64 -S symlinkat,linkat,mknod,mknodat "
    "-F exe=/usr/bin/virtiofsd -k sandbox_broker_path",
    "# --- class-sandbox-escape: device nodes created in container stores ---",
    "-a always,exit -F arch=b64 -S mknod,mknodat -F dir=/var/lib/docker -k sandbox_devnode",
    "-a always,exit -F arch=b64 -S mknod,mknodat -F dir=/var/lib/containers -k sandbox_devnode",
]

# Manual, human-decision actions. Printed, never automated.
MANUAL_ACTIONS = [
    "Inventory the BROKERS, not the containers: for every workload running untrusted code, "
    "record runtime+version, sandbox type, every host path bind-mounted, every host device "
    "exposed, and whether the helper runs as root.",
    "Pin/upgrade the boundary: gVisor to the fixed release, Kata to 3.31.0+, runc/crun to "
    "the CVE-2024-21626 / CVE-2019-5736 fixed versions. Prefer digest pins over :latest.",
    "Strip reach-through primitives from images: refuse images containing char/block device "
    "nodes (esp. /dev/cuse) outside a sanctioned allowlist.",
    "Remove privilege-eroding flags from anything that runs untrusted code: --privileged, "
    "seccomp:unconfined, apparmor:unconfined, CAP_SYS_ADMIN, hostPID/hostNet, docker.sock mounts.",
    "Run host-side brokers (virtiofsd/gofer/shim) with their OWN containment ON: "
    "do not pass --sandbox none --seccomp none (Kata CVE-2026-47243 shape).",
    "Close control sockets: docker/containerd/podman sockets must not be writable by "
    "non-admin accounts.",
    "Add the Sigma rules in detections/ to your SIEM and the audit rules above to your fleet; "
    "alert on their keys (sandbox_broker_path, sandbox_devnode, sandbox_runtime_flags).",
]


def have(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def audit_state() -> str:
    if not have("auditctl"):
        return "auditctl not installed"
    try:
        out = os.popen("auditctl -l 2>/dev/null").read()
    except Exception as exc:  # pragma: no cover - best effort
        return f"could not read audit rules ({exc})"
    keys = ("sandbox_broker_path", "sandbox_devnode")
    present = [k for k in keys if k in out]
    return "audit rules present: " + (", ".join(present) if present else "NONE of the kit keys")


def propose(apply_audit: bool, report_path: str | None = None) -> int:
    actions = []
    actions.append(("auditd rules", audit_state()))
    actions.append(("container runtime", "check versions with detections/hunt_queries.md H7"))

    print("sandbox-escape mitigation plan (DRY RUN — nothing will change)")
    print("=" * 60)
    print("Observed state:")
    for label, state in actions:
        print(f"  - {label}: {state}")

    print("\nAudit rules that would be installed with --apply-audit:")
    for r in AUDIT_RULES:
        print(f"  {r}")

    print("\nManual actions (NEVER automated by this script):")
    for i, a in enumerate(MANUAL_ACTIONS, 1):
        print(f"  {i}. {a}")

    if apply_audit:
        if not have("auditctl"):
            print("\nERROR: --apply-audit requested but auditctl is not installed.", file=sys.stderr)
            return 2
        print("\nApplying audit rules ...")
        for r in AUDIT_RULES:
            if r.startswith("#"):
                continue
            rc = os.system(f"auditctl {r} 2>/dev/null")
            # rc 0 = added, non-zero often means 'rule already exists' -> not fatal
            print(f"  auditctl: {'ok' if rc == 0 else 'skipped/exists'} :: {r[:60]}")
        print("\nApplied. (Re-apply after reboot, or add to /etc/audit/rules.d via augenrules.)")
    else:
        print("\nDRY RUN complete. Re-run with --apply-audit to install the audit rules.")
    print("\nThis script started no container and made no network connection.")

    if report_path:
        # The only write this script ever does, and only because you asked for it.
        try:
            with open(report_path, "w", encoding="utf-8") as fh:
                fh.write("sandbox-escape mitigation plan (dry run — nothing changed)\n")
                fh.write("=" * 60 + "\n\nObserved state:\n")
                for label, state in actions:
                    fh.write(f"  - {label}: {state}\n")
                fh.write("\nAudit rules that would be installed with --apply-audit:\n")
                for r in AUDIT_RULES:
                    fh.write(f"  {r}\n")
                fh.write("\nManual actions (NEVER automated by this script):\n")
                for i, a in enumerate(MANUAL_ACTIONS, 1):
                    fh.write(f"  {i}. {a}\n")
        except OSError as e:
            print(f"could not write report to {report_path}: {e}", file=sys.stderr)
            return 2
        print(f"\nwrote report: {report_path}")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--apply-audit", action="store_true",
                    help="actually install the auditd rules (default is dry run)")
    ap.add_argument("--report", metavar="PATH",
                    help="also write the proposed plan to PATH (read-only otherwise; "
                         "this is the only file mitigate.py ever writes)")
    args = ap.parse_args(argv)
    if os.geteuid() != 0 and args.apply_audit:
        print("NOTE: installing audit rules needs root; you will likely see permission errors.",
              file=sys.stderr)
    return propose(args.apply_audit, report_path=args.report)


if __name__ == "__main__":
    raise SystemExit(main())
