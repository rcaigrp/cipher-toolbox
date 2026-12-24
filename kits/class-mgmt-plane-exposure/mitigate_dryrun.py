#!/usr/bin/env python3
"""mitigate_dryrun.py — DRY-RUN mitigation for the management-plane class.

Default mode prints exactly what it WOULD do. Only with --apply does it change
anything, and --apply additionally requires the env var I_KNOW=this_modifies_the_host.
Mitigations covered (class-level, no per-CVE logic):
  * wildcard bind on a known mgmt port -> suggest firewall/rebind (never auto-firewall)
  * world-readable secret file -> chmod 600 (on --apply)
  * report which services should move behind a jump host
Exit 0 clean, 1 findings.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from check_exposure import listeners, owner_of, MGMT_PORTS, MGMT_PROC, readable_secret_files  # noqa: E402


def main():
    apply = "--apply" in sys.argv
    if apply and os.environ.get("I_KNOW") != "this_modifies_the_host":
        print("Refusing --apply without I_KNOW=this_modifies_the_host")
        return 2
    actions = []
    for port, af, wildcard in listeners():
        owner = owner_of(port)
        interesting = wildcard and (port in MGMT_PORTS or MGMT_PROC.search(owner))
        if not interesting:
            continue
        actions.append(
            f"port {port} owner={owner}: rebind service to 127.0.0.1 or a mgmt-VLAN IP; "
            f"restrict with host firewall to admin CIDR (no auto-change)"
        )
    for path, mode in readable_secret_files():
        if apply:
            os.chmod(path, 0o600)
            actions.append(f"chmod 600 {path} (DONE)")
        else:
            actions.append(f"chmod 600 {path} (would do; mode now {mode})")
    if not actions:
        print("Nothing to mitigate.")
        return 0
    print(f"{'APPLY' if apply else 'DRY-RUN'} plan:")
    for a in actions:
        print(f"  - {a}")
    return 1 if not apply else 0


if __name__ == "__main__":
    sys.exit(main())