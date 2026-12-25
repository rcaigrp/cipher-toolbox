#!/usr/bin/env bash
# mitigate.sh — hardening / workaround steps for the Adoptium-Temurin CI
# signing-key + package-repo compromise (incident of 2026-12-24).
#
# DRY-RUN BY DEFAULT: every action is only printed. Nothing changes unless you
# pass --apply. Only files this user can write are touched; anything needing
# root is printed as a command for you to run yourself. No network access.
#
# Usage:
#   bash mitigate.sh                        # dry run: show what would change
#   bash mitigate.sh --apply                # apply the safe local changes
#   bash mitigate.sh --apply --only apt,rpm,egress
#   bash mitigate.sh --list                 # list step ids
#
# Step ids and what --apply does:
#   apt      — disable sources that pull from packages.adoptium.net
#   aptconf  — turn off APT::Get::AllowUnauthenticated
#   rpm      — set gpgcheck=1 in adoptium yum/dnf/zypper stanzas
#   verify   — print sha256 of local Temurin/OpenJDK tarballs for comparison
#   egress   — print a hosts/dnsmasq fragment blocking the probe domain
#   ci       — print the setup-java hardening snippet
#   docker   — print digest-pinning guidance for legacy adoptopenjdk images
#   report   — re-run the read-only exposure check
set -u

KITDIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
APPLY=0
ONLY=""
NEXT_ONLY=0

for arg in "$@"; do
  if [ "$NEXT_ONLY" = 1 ]; then ONLY="$arg"; NEXT_ONLY=0; continue; fi
  case "$arg" in
    --apply)   APPLY=1 ;;
    --dry-run) APPLY=0 ;;
    --only)    NEXT_ONLY=1 ;;
    --list)    echo "apt aptconf rpm verify egress ci docker report"; exit 0 ;;
    -h|--help) sed -n '3,26p' "$KITDIR/mitigate.sh"; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

# ROOT lets a test point the script at a fake tree; empty means the real host.
ROOT=${ROOT:-}
P() { if [ -n "$ROOT" ]; then echo "$ROOT/${1#/}"; else echo "$1"; fi; }

want() { [ -z "$ONLY" ] || [[ ",$ONLY," == *",$1,"* ]]; }
actions=0
applied=0

info() { want "$1" && echo "[INFO]  $1: $2"; }
act()  { # act <id> <description> <command...>
  local id=$1 desc=$2; shift 2
  want "$id" || return 0
  actions=$((actions + 1))
  if [ "$APPLY" -eq 1 ]; then
    echo "[APPLY] $id: $desc"
    if "$@"; then applied=$((applied + 1)); else echo "        FAILED (rc=$?)"; fi
  else
    echo "[DRY]   $id: $desc"
    printf '        $ %s\n' "$*"
  fi
}

echo "=================================================================="
echo "Adoptium/Temurin compromise — local mitigation ($([ "$APPLY" -eq 1 ] && echo APPLY || echo DRY-RUN))"
echo "Defensive only: no network calls, no credentials, nothing remote."
echo "=================================================================="

# ---------------------------------------------------------------- apt repos
for f in "$(P /etc/apt/sources.list)" $(ls "$(P /etc/apt/sources.list.d)"/*.list \
         "$(P /etc/apt/sources.list.d)"/*.sources 2>/dev/null); do
  [ -f "$f" ] || continue
  grep -qi 'packages\.adoptium\.net' "$f" || continue
  info apt "$f pulls from packages.adoptium.net"
  act apt "disable $f" mv "$f" "$f.disabled"
  info apt "apt packages are not individually signed, so a signature check does not \
protect you here; keep installs from this repo paused until Adoptium confirms \
credential rotation AND a completed repository review."
done

# ------------------------------------------------- apt AllowUnauthenticated
for f in "$(P /etc/apt/apt.conf)" $(ls "$(P /etc/apt/apt.conf.d)"/* 2>/dev/null); do
  [ -f "$f" ] || continue
  grep -qi 'AllowUnauthenticated[^;]*true' "$f" || continue
  info aptconf "$f enables APT::Get::AllowUnauthenticated"
  act aptconf "comment the AllowUnauthenticated line in $f" \
    sed -i -E 's/^([[:space:]]*)(APT::Get::AllowUnauthenticated)/\1#mitigate\t\2/' "$f"
done

# --------------------------------------------------------------- rpm/zypper
# shellcheck disable=SC2045  # iterating over ls is intentional: it collapses
# the non-matching globs into nothing, which a bare glob loop would not.
for f in $(ls "$(P /etc/yum.repos.d)"/*adoptium*.repo \
              "$(P /etc/zypp/repos.d)"/*adoptium*.repo 2>/dev/null); do
  [ -f "$f" ] || continue
  if grep -qiE '^[[:space:]]*gpgcheck[[:space:]]*=[[:space:]]*0' "$f"; then
    info rpm "$f has an adoptium repo with gpgcheck=0"
    act rpm "set gpgcheck=1 in adoptium stanzas of $f" \
      sed -i -E '/^\[/{s//&/}; s/^([[:space:]]*gpgcheck[[:space:]]*)=[[:space:]]*0/\1=1/' "$f"
    info rpm "note: the sed above flips gpgcheck in the whole file; adoptium repo \
files contain adoptium stanzas only. Verify with: grep -n gpgcheck $f"
  else
    info rpm "$f present"
  fi
done

z="$(P /etc/zypp/repos.d/adoptium.repo)"
if [ -f "$z" ] && ! grep -qiE '^[[:space:]]*pkg_gpgcheck[[:space:]]*=' "$z"; then
  info rpm "$z (zypper) present — keep gpgcheck=1 and set pkg_gpgcheck=1"
  act rpm "ensure pkg_gpgcheck=1 in $z" \
    bash -c "grep -q 'pkg_gpgcheck' '$z' || printf '\npkg_gpgcheck=1\n' >> '$z'"
fi

# ------------------------------------------------- local artifact checksums
tarballs=$(ls "$(P /opt)"/*jdk*.tar.gz "$(P /usr/local)"/*jdk*.tar.gz \
             "$(P /home)"/*/*jdk*.tar.gz "$PWD"/*jdk*.tar.gz 2>/dev/null)
if [ -n "$tarballs" ]; then
  info verify "local JDK tarballs found; print their sha256 for offline comparison"
  echo "[INFO]  compare against the official Adoptium release checksums you trust"
  echo "        (fetched out-of-band, not from the marketplace listing):"
  act verify "sha256sum of local JDK tarballs" \
    bash -c "printf '%s\n' $tarballs | xargs -r sha256sum"
else
  info verify "no local OpenJDK/Temurin tarball found to re-check (nothing to do here)"
fi

# --------------------------------------------------------------- egress hint
if want egress; then
  echo "[INFO]  egress: block the probe domain on build runners and dev machines."
  echo "        Append to /etc/hosts (needs root — run yourself):"
  echo "            0.0.0.0 dnslog.cn"
  echo "            0.0.0.0 probe957.dnslog.cn"
  echo "        or a dnsmasq line:"
  echo "            address=/dnslog.cn/0.0.0.0"
  echo "        Wildcards (dnslog.cn + every subdomain) at the egress proxy/"
  echo "        firewall are stronger than /etc/hosts."
fi

# ------------------------------------------------------------- CI hardening
if want ci; then
  echo "[INFO]  ci: setup-java hardening (add to the java setup step):"
  cat <<'CI'
    - uses: actions/setup-java@v4        # v6 preferred
      with:
        distribution: 'temurin'
        java-version: '17'
        verify-signature: true           # v6+: fail the job, not a warning
        force-download: true             # do not reuse an unverified cached JDK
CI
  echo "        Caveat: setup-java treats a failed signature check as a warning by"
  echo "        default, and a cached JDK is used without rechecking — set both."
  echo "        Also: signing keys / GPG secrets must not be reachable from build"
  echo "        jobs; move them to an isolated KMS/hardware signer, and never let"
  echo "        the bot token reach cloud or publish surfaces."
fi

# --------------------------------------------------------------- docker pin
if want docker; then
  echo "[INFO]  docker: pin legacy adoptopenjdk/* images to pre-incident digests."
  echo "        Example: adoptopenjdk/centos7_build_image@sha256:<pre-incident-digest>"
  echo "        The official eclipse-temurin image is built by Docker outside the"
  echo "        leaked login's reach, so prefer migrating to eclipse-temurin."
  echo "        List locally present images with (read-only):"
  echo "            docker image ls --format '{{.Repository}}:{{.Tag}} {{.ID}}'"
fi

# ------------------------------------------------------------------ report
# Run the exposure check as a printed command (not as an "action" that can fail
# on a clean-but-unprotected host) so --apply always ends with rc 0 unless a
# real change failed.
if want report; then
  echo "[INFO]  report: re-run the read-only exposure check:"
  printf '        $ python3 %s\n' "$KITDIR/check_exposure.py"
fi

echo "=================================================================="
if [ "$APPLY" -eq 1 ]; then
  echo "APPLIED $applied/$actions action(s)."
  if [ "$applied" -lt "$actions" ]; then
    echo "Some actions failed — re-read the output above."; exit 1
  fi
else
  echo "DRY-RUN only — $actions action(s) would run. Re-run with --apply to execute."
  echo "No step here restores trust in an artifact pulled on 2026-12-24: re-verify it."
fi
echo "=================================================================="
exit 0
