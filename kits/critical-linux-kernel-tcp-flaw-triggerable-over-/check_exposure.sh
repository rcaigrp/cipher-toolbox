#!/usr/bin/env bash
# check_exposure.sh — READ-ONLY exposure check for CVE-2026-98432
# (Linux IPv4 TCP use-after-free in ip_options_build(), CVSS 9.8, NVD 2026-10-15;
#  triggerable over one ordinary TCP connection per Dec-2026 Project Zero test).
#
# Runs on THIS machine only. Changes nothing, contacts nothing.
# Exit codes: 0 = not exposed / patched, 1 = exposed (unpatched kernel or unknown),
#             2 = usage error.
set -u
export PATH="$PATH:/usr/sbin:/sbin"

usage() {
  cat <<'USAGE'
check_exposure.sh - READ-ONLY exposure check for CVE-2026-98432
(Linux IPv4 TCP use-after-free in ip_options_build(), CVSS 9.8).

Inspects THIS machine only: kernel version against the fixed-release table,
installed kernel packages, MPTCP/hardening sysctls, wildcard TCP listeners,
and whether an nftables 'ip options' rule is present. Changes nothing and
contacts nothing, so it needs no root.

Usage: ./check_exposure.sh [-h|--help]

Options:
  -h, --help   Show this help and exit (no checks are run).

Exit codes:
  0  not exposed - kernel at or above a fixed release
  1  exposed, or exposure could not be determined (verify manually)
  2  usage error
USAGE
}

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  "") ;;
  *) echo "check_exposure.sh: unknown option '$1'" >&2
     echo "usage: check_exposure.sh [-h|--help]" >&2
     exit 2 ;;
esac

# First fixed upstream stable releases (per the CVE record / source article):
FIXED="5.10.272 5.15.223 6.1.190 6.6.159 6.12.113 6.18.56 7.2.10"
# Distro kernel package versions from the source article (unverified against
# distro trackers here — treat as a hint, not ground truth):
UBUNTU_FIXED="5.15.0-203.213 6.8.0-149.149 7.0.0-43.43"
# Debian fixed kernel package versions (README "Who is exposed"); used when the
# running kernel is a distro build, since the upstream stable table does not
# describe distro revisions.
DEBIAN_FIXED="6.1.190-1 6.12.113-1"

ver_ge() { # ver_ge A B -> true if version A >= B (numeric component-wise)
  [ "$(printf '%s\n%s' "$1" "$2" | sort -V | head -n1)" = "$2" ]
}

KERNEL=$(uname -r)
# Strip distro suffix (e.g. 6.1.0-28-amd64 -> 6.1.0) for the stable-version compare
BASE_KERNEL=$(echo "$KERNEL" | sed -E 's/-[a-zA-Z0-9._+-]+$//')

echo "=== CVE-2026-98432 exposure check (read-only) — $(hostname 2>/dev/null || echo unknown) ==="
echo "Date: $(date -u '+%Y-%m-%d %H:%M UTC')"
echo
echo "--- Kernel ---"
echo "Running kernel:        $KERNEL  (base: $BASE_KERNEL)"

# Determine the relevant fixed version: the first fixed release in the running
# series, else any fixed release the kernel is already at or above.
SERIES_FIXED=""
MATCHED_FIX=""
for f in $FIXED; do
  fs="${f%.*}"; fb="${f##*.}"            # series prefix / patch level
  if [ "$BASE_KERNEL" = "${fs%.*}.*" ] || ver_ge "$BASE_KERNEL" "$fs"; then :; fi
  # simple series match: same major.minor as fixed release
  fmm=$(echo "$f" | cut -d. -f1,2)
  kmm=$(echo "$BASE_KERNEL" | cut -d. -f1,2)
  if [ "$fmm" = "$kmm" ]; then
    SERIES_FIXED="$f"
    if ver_ge "$BASE_KERNEL" "$f"; then MATCHED_FIX="$f"; fi
  fi
done

# Distro kernels carry a package revision the upstream stable table does not
# describe ("6.1.0-28-amd64", "7.0.0-48-generic"), so those are compared against
# the distro package list instead. A bare upstream version uses the stable table.
case "$KERNEL" in
  *-amd64|*-arm64|*-generic|*-cloud-amd64|*-ubuntu*) DISTRO=1 ;;
  *) DISTRO=0 ;;
esac

# Split "6.1.0-28-amd64" into the upstream part ("6.1.0") and revision ("28").
if [ "$DISTRO" -eq 1 ]; then
  # Split on the FIRST hyphen only. (Two sed substitutions would both match and
  # produce garbage such as "7.0.048" from "7.0.0-48".)
  UPSTREAM_PART=${KERNEL%%-*}
  REV_PART=${KERNEL#*-}
  [ "$REV_PART" = "$KERNEL" ] && REV_PART=""
  # Keep the leading numeric revision ("43.43", "28", "1"); drop the rest.
  REV_PART=$(printf '%s' "$REV_PART" | sed -E 's/^([0-9]+(\.[0-9]+)*).*/\1/')
else
  UPSTREAM_PART="$BASE_KERNEL"
  REV_PART=""
fi

# Only well-formed dotted numerics may be compared: dpkg accepts junk such as
# "48" or "28-amd64" as greater than nearly anything, so validate the shape.
is_numver() { printf '%s' "$1" | grep -qE '^[0-9]+(\.[0-9]+)+$'; }
# ge_ver A B -> success if version A >= version B
ge_ver() { [ "$(printf '%s\n%s' "$1" "$2" | sort -V | head -n1)" = "$2" ]; }
# max_ver A B -> echo the greater of two versions
max_ver() { printf '%s\n%s' "$1" "$2" | sort -V | tail -n1; }

# A fix released for a NEWER kernel series does not cover an older kernel:
# 6.1.189 is below the 6.1-series fix 6.1.190 and must not be called patched
# just because 5.10.272 < 6.1.189. Returns 0 when a fix of the same major.minor
# series sits above the running kernel.
# Same kernel series (first two components), used to decide whether a fixed
# release actually speaks to THIS kernel rather than to some other series.
same_series() { # same_series <A> <B>
  [ "$(printf '%s' "$1" | cut -d. -f1,2)" = "$(printf '%s' "$2" | cut -d. -f1,2)" ]
}

series_blocks() { # series_blocks <running> <fixed-version>
  r_series=$(printf '%s' "$1" | cut -d. -f1,2)
  f_series=$(printf '%s' "$2" | cut -d. -f1,2)
  [ "$r_series" = "$f_series" ] || return 1
  ge_ver "$f_series" "$1"
}

EXPOSED=1
FIX_DETAIL=""
MATCHED_FIX=""

if [ "$DISTRO" -eq 1 ]; then
  OS_ID=$(. /etc/os-release 2>/dev/null && printf '%s' "${ID:-}" || printf 'unknown')
  case "$OS_ID" in
    ubuntu) DIST_TABLE="$UBUNTU_FIXED"; DIST_LABEL="Ubuntu kernel package versions" ;;
    debian) DIST_TABLE="$DEBIAN_FIXED"; DIST_LABEL="Debian kernel package versions" ;;
    *)      DIST_TABLE="$UBUNTU_FIXED $DEBIAN_FIXED"
            DIST_LABEL="Ubuntu/Debian kernel package versions" ;;
  esac
  echo "Distro kernel: $OS_ID (revision ${REV_PART:-none parsed})"

  # Block any fixed release of the SAME series that is NEWER than us: e.g. a
  # 6.1.0 kernel with revision 28 is below Debian's 6.1.190-1, and the
  # upstream-number compare alone (6.1.0 >= 6.1) would wrongly call it patched.
  # The distro tables span several kernel series (Ubuntu 5.15/6.8/7.0,
  # Debian 6.1/6.12), so a candidate only counts when it belongs to the same
  # series as the running kernel ("6.1.0" -> "6.1", "7.0.0" -> "7.0").
  REV_BLOCKED=0
  if is_numver "$REV_PART"; then
    for f in $DIST_TABLE; do
      up_f=${f%%-*}; rev_f=${f#*-}
      [ "$rev_f" = "$f" ] && rev_f=""
      if [ "$up_f" = "$UPSTREAM_PART" ] && [ -n "$rev_f" ] \
         && dpkg --compare-versions "$REV_PART" lt "$rev_f" 2>/dev/null; then
        REV_BLOCKED=1
      fi
    done
  fi

  if is_numver "$UPSTREAM_PART" && [ "$REV_BLOCKED" -eq 0 ]; then
    for f in $DIST_TABLE; do
      up_f=${f%%-*}
      is_numver "$up_f" || continue
      # Same series only: first two components must be equal.
      [ "$(printf '%s' "$UPSTREAM_PART" | cut -d. -f1,2)" = "$(printf '%s' "$up_f" | cut -d. -f1,2)" ] || continue
      # A fixed release only says something about the series it belongs to.
      same_series "$UPSTREAM_PART" "$up_f" || continue
      if series_blocks "$UPSTREAM_PART" "$f"; then continue; fi
      if ge_ver "$UPSTREAM_PART" "$up_f"; then
        # Keep the highest fixed release this kernel actually satisfies.
        if [ -z "$MATCHED_FIX" ] || [ "$(max_ver "$f" "$MATCHED_FIX")" = "$f" ]; then
          MATCHED_FIX="$f"
        fi
      fi
    done
  fi
else
  DIST_LABEL="upstream stable releases"
  for f in $FIXED; do
    # A fixed release only says something about the series it belongs to:
    # 6.1.189 is not proven patched by the 5.15-series fix, and a fix in the
    # running kernel's own series above it does not apply either.
    same_series "$BASE_KERNEL" "$f" || continue
    if series_blocks "$BASE_KERNEL" "$f"; then continue; fi
    if ge_ver "$BASE_KERNEL" "$f"; then
      if [ -z "$MATCHED_FIX" ] || [ "$(max_ver "$f" "$MATCHED_FIX")" = "$f" ]; then
        MATCHED_FIX="$f"
      fi
    fi
  done
fi

if [ -n "$MATCHED_FIX" ]; then
  FIX_DETAIL="kernel is at or above fixed release $MATCHED_FIX ($DIST_LABEL)"
  echo "Fixed release for this series: $MATCHED_FIX ($DIST_LABEL) - this kernel is at or above it."
  VERDICT="LIKELY PATCHED"
  EXPOSED=0
else
  echo "No fixed release for $KERNEL in the $DIST_LABEL table."
  echo "Kernel may be newer than the table or a distro build: check the distro's"
  echo "kernel package against its security tracker (see README)."
  VERDICT="UNKNOWN - verify package version manually"
  EXPOSED=1
fi
echo

echo

echo "--- Installed kernel packages (compare against distro tracker) ---"
if command -v dpkg-query >/dev/null 2>&1; then
  dpkg-query -W -f='${Package} ${Version}\n' 'linux-image*' 2>/dev/null | grep -E 'linux-image-[0-9]' | sed 's/^/  installed: /' || echo "  (none found)"
  echo "  Distro fixed candidates (from README - verify on your own tracker):"
  echo "    Ubuntu: $UBUNTU_FIXED"
  echo "    Debian: $DEBIAN_FIXED"
elif command -v rpm >/dev/null 2>&1; then
  rpm -q kernel 2>/dev/null | sed 's/^/  installed: /' || echo "  (rpm kernel query failed)"
  echo "  RHEL: match via Red Hat security bulletin (RHSA not confirmed in sources)"
else
  echo "  (no dpkg/rpm available)"
fi
echo

echo "--- MPTCP setting (NO LONGER a mitigating factor) ---"
MPTCP=$(cat /proc/sys/net/ipv4/mptcp.enabled 2>/dev/null || echo "sysctl absent (MPTCP not compiled/loaded)")
echo "net.ipv4.mptcp.enabled: $MPTCP"
echo "NOTE: CVE-2026-98432 triggers over a plain single TCP connection; MPTCP-off"
echo "      does NOT reduce exposure. Do not use this as a triage answer."
echo

echo "--- Related hardening sysctls ---"
for s in net.ipv4.tcp_syncookies net.ipv4.tcp_max_syn_backlog; do
  v=$(cat /proc/sys/${s//./\/} 2>/dev/null || echo "absent")
  echo "$s = $v"
done
[ "$(cat /proc/sys/net/ipv4/tcp_syncookies 2>/dev/null)" = "1" ] \
  && echo "  (SYN cookies on: good baseline; the bug still applies to handshakes that complete)" \
  || echo "  (WARNING: SYN cookies appear off)"
echo

echo "--- Inbound IPv4 TCP exposure (listeners) ---"
LISTENERS=$( (ss -ltnH 2>/dev/null || netstat -ltn 2>/dev/null) | grep -E '0\.0\.0\.0:\[?|:::*:|\*' | head -20 )
if [ -n "$LISTENERS" ]; then
  echo "$LISTENERS" | sed 's/^/  /'
  echo "  Any service bound to 0.0.0.0/:: that accepts inbound IPv4 TCP is in scope."
else
  echo "  (no wildcard listeners found via ss/netstat — check with your firewall too)"
fi
echo

echo "--- nftables workaround (drop inbound IPv4 TCP with IP options) ---"
if command -v nft >/dev/null 2>&1; then
  if sudo -n nft list ruleset 2>/dev/null | grep -q 'ip options'; then
    echo "  An 'ip options' rule exists in the current ruleset (verify it matches the kit's mitigate.sh rule)."
  else
    echo "  No 'ip options' rule detected (or no permission to read ruleset)."
    echo "  Reducing control only: sudo ./mitigate.sh --apply   (see README caveats)"
  fi
else
  echo "  nft binary not found; cannot check. Kernel may still be using iptables/nft via other tools."
fi
echo

echo "=== VERDICT: $EXPOSED ==="
if [ -n "$FIX_DETAIL" ]; then echo "Reason: $FIX_DETAIL"; fi
if [ "$EXPOSED" -eq 1 ]; then
  cat <<'EOF'
This host appears UNPATCHED or UNVERIFIED for CVE-2026-98432.
Actions (priority order):
  1. Patch kernel to the fixed release for your series (see README table) and REBOOT.
  2. Until reboot: apply the nftables reducing control (./mitigate.sh --apply) on
     internet-facing hosts, accepting the breakage caveats in the README.
  3. Alert on kernel oops/KASAN traces naming ip_options_build (detection/ in this kit).
EOF
else
  cat <<'EOF'
This host appears patched for CVE-2026-98432 (kernel at/above the fixed stable release).
Still recommended: confirm the distro package build matches its security tracker, and keep
the kernel-oops detection rule deployed so a sibling bug in this class is caught early.
EOF
fi
exit "$EXPOSED"
