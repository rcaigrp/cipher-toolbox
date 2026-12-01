# host-hardening-check

Read-only Linux host hardening check. Stdlib-only Python 3.

Checks: SSH config (PermitRootLogin / PasswordAuthentication), firewall presence
(ufw/iptables/nft), listening services, /etc/shadow perms+group, unattended-upgrades
config, key sysctls, SUID binary count. Never changes anything.

Usage:
  python3 harden_check.py                 # JSON to stdout, exit 1 if any check is "fail"
  python3 harden_check.py --no-json       # human-readable
  python3 harden_check.py --fail-on warn  # exit 1 also on warnings

Tests:
  python3 tests/test_harden_check.py

Notes:
- "unknown" means the check could not be completed on this host (missing tool or
  insufficient permission) — not a failure.
- The "listening_services" check parses `ss -tln` output and reports public-facing
  listeners (0.0.0.0 / ::).
- Exit codes: 0 = no check at or worse than --fail-on, 1 = at least one.
