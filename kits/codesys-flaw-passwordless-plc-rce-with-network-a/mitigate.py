#!/usr/bin/env python3
"""CODESYS online-service hardening plan. DRY-RUN by default.
This script does NOT modify firewall/rules. Use it as a checklist.
With --apply it still does NOT change system state (firewall rules are
site-specific and must be authored by the OT owner); it prints the plan.
"""
import sys
APPLY = '--apply' in sys.argv
W = "="*64
print(W)
print("CODESYS hardening plan" + (" (APPLY requested — no firewall changes made)" if APPLY else " (dry-run)"))
print(W)
print("""
1. Inventory: list all CODESYS-based PLCs and online-service exposure.
2. Apply fixes: Control/Visualization/engineering -> 3.5.22.50
   Visualization -> 4.11.0.0
   Linux-based products -> monitor 4.24.0.0 (planned this month)
3. Network: firewall online services (default ports 850/851/852) to trusted hosts only.
4. Segment OT/PLC network; VPN + strong auth for remote access.
5. Never expose runtimes to untrusted networks / the Internet.
6. Expect manufacturer firmware updates to lag — do not wait on device-maker releases.
""")
if APPLY:
    print("--apply acknowledged but deliberately NOT changing firewall/system state.")
    print("Apply the firewall rules manually, e.g. conceptual:")
    print("  iptables -A INPUT -p tcp --dport 851 -s <trusted-CIDR> -j ACCEPT")
    print("  iptables -A INPUT -p tcp --dport 851 -j DROP")
