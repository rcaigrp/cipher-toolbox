#!/usr/bin/env bash
# mitigate.sh — CVE-2026-98432 hardening / workaround. DRY-RUN BY DEFAULT.
#
# Default mode prints exactly what it WOULD change and touches nothing.
# With --apply it:
#   1. Installs the nftables reducing control: drop inbound IPv4 TCP packets
#      carrying IP header options (closes the option-parsing path the UAF lives
#      in). Reduces, does not eliminate, exposure — see README caveats:
#        - can break legitimate traffic using IP options (rare, but real)
#        - does NOT cover pod-to-pod traffic on OpenShift/kubernetes
#        - is a bridge until reboot, not a patch
#   2. Prints (never runs) the package-update + reboot steps for this distro.
#      Patching + reboot is the only complete fix.
#
# Read-only mode needs no root. Apply mode needs root (sudo).
set -u
export PATH="$PATH:/usr/sbin:/sbin"

usage() {
  cat <<'EOF'
mitigate.sh - CVE-2026-98432 (Linux IPv4 TCP use-after-free) mitigation.

Default mode is a DRY-RUN: it prints exactly what it WOULD change and touches
nothing, contacts nothing, and needs no root.

Usage: ./mitigate.sh [--apply | -h|--help]

Options:
  (none)      DRY-RUN. Print the planned change; change nothing.
  --apply     Apply the nftables control. Requires root (sudo). The kernel
              update + reboot that actually fixes the bug is only PRINTED,
              never executed.
  -h, --help  Show this help and exit (nothing is run, no root needed).

Exit codes:
  0  requested mode completed (0 = dry-run printed, or control applied)
  1  --apply could not proceed (e.g. not root)
  2  usage error
EOF
}

APPLY=0
for arg in "$@"; do
  case "$arg" in
    --apply)      APPLY=1 ;;
    -h|--help)    usage; exit 0 ;;
    *)            echo "ERROR: unknown argument: $arg" >&2; echo >&2; usage >&2; exit 2 ;;
  esac
done

NFT_TABLE="inet cipher_cve_2026_98432"
NFT_SET="tcp_with_ipopts"
NFT_RULE="ip protocol tcp ip options != 0 drop"

echo "=== CVE-2026-98432 mitigation — mode: $([ $APPLY -eq 1 ] && echo APPLY || echo DRY-RUN) ==="
echo "Kernel: $(uname -r)   Date: $(date -u '+%Y-%m-%d %H:%M UTC')"
echo

# ---------------------------------------------------------------- 1. nftables
cat <<EOF
--- Step 1: nftables reducing control ---
Would create table/set and rule (inbound hook, priority filter-10 so it runs
before most ACCEPT-heavy distro rulesets):

  table $NFT_TABLE {
    set $NFT_SET { type ipv4_addr; }   # reserved for allow-listing trusted peers
    chain input {
      type filter hook input priority -10; policy accept;
      $NFT_RULE
      comment "CVE-2026-98432: drop inbound IPv4 TCP with IP header options"
    }
  }
EOF

if [ "$APPLY" -eq 0 ]; then
  echo "DRY-RUN: nothing changed. To apply: sudo $0 --apply"
else
  if ! command -v nft >/dev/null 2>&1; then
    echo "ERROR: nft not installed. Install nftables first (apt/dnf install nftables)."
    exit 1
  fi
  if [ "$(id -u)" -ne 0 ]; then echo "ERROR: --apply requires root. Re-run with sudo."; exit 1; fi
  nft list tables 2>/dev/null | grep -q "$NFT_TABLE" && { echo "Table $NFT_TABLE already exists; leaving it as-is."; }
  nft add table "$NFT_TABLE"
  nft "add set $NFT_TABLE $NFT_SET" "{ type ipv4_addr; }"
  nft add chain "$NFT_TABLE" input "{ type filter hook input priority -10; policy accept; }"
  nft add rule "$NFT_TABLE" input "$NFT_RULE" comment "\"CVE-2026-98432: drop inbound IPv4 TCP with IP header options\""
  echo "Applied. Current ruleset:"
  nft list table "$NFT_TABLE"
  echo
  echo "To remove later:  nft delete table $NFT_TABLE"
fi
echo

# ------------------------------------------------- 2. patch + reboot (manual)
echo "--- Step 2: kernel update + reboot (the only complete fix) ---"
echo "Fixed upstream stable releases: 5.10.272 5.15.223 6.1.190 6.6.159 6.12.113 6.18.56 7.2.10"
if command -v apt-get >/dev/null 2>&1; then
  echo "This host uses apt. Would run (NOT executed by this script):"
  echo "  sudo apt-get update && sudo apt-get install --only-upgrade linux-generic linux-image-generic"
  echo "  # Ubuntu: rebuild third-party DKMS modules if prompted; then:"
  echo "  sudo reboot   # package install alone does NOT load the new kernel"
elif command -v dnf >/dev/null 2>&1; then
  echo "This host uses dnf. Would run (NOT executed by this script):"
  echo "  sudo dnf update kernel\\*   # or match the RHSA from Red Hat's security bulletin"
  echo "  sudo reboot"
else
  echo "No apt/dnf found. Identify your distro's fixed kernel package (see README table)"
  echo "and its security tracker, update, then reboot."
fi
echo
echo "Reminder: MPTCP settings are NOT a mitigation. Reboot after patching is mandatory."
echo "Done (mode: $([ $APPLY -eq 1 ] && echo APPLIED || echo DRY-RUN))."
