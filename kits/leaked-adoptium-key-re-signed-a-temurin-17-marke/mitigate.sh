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
    --only=*)  ONLY="${arg#--only=}" ;;
    --list)    sed -n '/^#   apt      /,/^#   report   /p' "$KITDIR/mitigate.sh" \
                 | sed 's/^#   //' | sed 's/ — .*//'; exit 0 ;;
    -h|--help) sed -n '3,25p' "$KITDIR/mitigate.sh"; exit 0 ;;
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
done
info apt "apt packages are not individually signed, so a signature check does not protect you here; keep installs from this repo paused until Adoptium confirms credential rotation AND a completed repository review."

# ---------------------------------------------------------------- apt conf
for f in "$(P /etc/apt/apt.conf)" $(ls "$(P /etc/apt/apt.conf.d)"/* 2>/dev/null); do
  [ -f "$f" ] || continue
  grep -qE 'APT::Get::AllowUnauthenticated[[:space:]]+"?(true|1)' "$f" || continue
  info aptconf "$f enables APT::Get::AllowUnauthenticated"
  act aptconf "comment the AllowUnauthenticated line in $f" \
      sed -i 's/^\(.*AllowUnauthenticated.*\)/#\1/' "$f"
done

# ---------------------------------------------------------------- rpm / zypper
fix_gpgcheck() { # fix_gpgcheck <file>
  python3 - "$1" <<'PY'
import re, sys
path = sys.argv[1]
lines = open(path, encoding="utf-8").read().splitlines(keepends=True)
insec = False
changed = 0
for i, line in enumerate(lines):
    m = re.match(r"\s*\[(.+)\]", line)
    if m:
        insec = "adoptium" in m.group(1).lower()
        continue
    if insec and re.match(r"\s*gpgcheck\s*=\s*0", line):
        lines[i] = re.sub(r"=\s*0", "=1", line)
        changed += 1
if changed:
    open(path, "w", encoding="utf-8").writelines(lines)
print(f"        set gpgcheck=1 in {changed} adoptium stanza(s) of {path}")
PY
}
for f in $(ls "$(P /etc/yum.repos.d)"/*.repo 2>/dev/null); do
  [ -f "$f" ] || continue
  grep -qi adoptium "$f" || continue
  if grep -qE '^[[:space:]]*gpgcheck[[:space:]]*=[[:space:]]*0' "$f"; then
    info rpm "$f has an adoptium repo with gpgcheck=0"
    act rpm "set gpgcheck=1 in adoptium stanzas of $f" bash -c "$(declare -f fix_gpgcheck); fix_gpgcheck '$f'"
  fi
done
for f in $(ls "$(P /etc/zypp/repos.d)"/*.repo 2>/dev/null); do
  [ -f "$f" ] || continue
  grep -qi adoptium "$f" || continue
  info rpm "$f (zypper) present — keep gpgcheck=1 and set pkg_gpgcheck=1"
  act rpm "ensure pkg_gpgcheck=1 in $f" bash -c \
    "grep -qE '^[[:space:]]*pkg_gpgcheck' '$f' || echo 'pkg_gpgcheck=1' >> '$f'"
done

# ---------------------------------------------------------------- artifacts
shopt -s nullglob
found=0
for f in "$HOME"/Downloads/OpenJDK*.tar.gz "$HOME"/OpenJDK*.tar.gz \
         ./OpenJDK*.tar.gz ./downloads/OpenJDK*.tar.gz; do
  [ -f "$f" ] || continue
  found=1
  info verify "local artifact: $f"
  act verify "print sha256 of $f" sha256sum "$f"
done
[ "$found" = 1 ] || info verify "no local OpenJDK/Temurin tarball found to re-verify"
info verify "compare against the .sha256sums.txt attached to the Adoptium GitHub release (NOT the marketplace listing), then check the GPG signature. This script never downloads anything."

# ---------------------------------------------------------------- egress block
info egress "block the probe domain at the host/network egress. dnslog.cn is an interactive probe service the payloads called back to; the observed payload host was 78.47.239.97, used with a spoofed 'Host: ci.adoptium.net' header."
cat <<'FRAGMENT'
        # /etc/hosts.d/adoptium-incident.conf (merge into /etc/hosts or dnsmasq):
        0.0.0.0 dnslog.cn
        0.0.0.0 probe957.dnslog.cn
        # egress firewall: deny 78.47.239.97
FRAGMENT

# ---------------------------------------------------------------- CI guidance
info ci "GitHub Actions hardening for Java toolchains (actions/setup-java v6+):"
cat <<'SNIPPET'
      - uses: actions/setup-java@v6
        with:
          distribution: temurin
          java-version: "17"
          verify-signature: true   # a failed check is only a WARNING by default
          force-download: true     # a cached JDK is used WITHOUT re-verifying
SNIPPET
info ci "Root-cause class: never echo secrets in workflows, keep signing keys out of general CI (isolated runner / KMS / hardware), and give build bots least privilege (not cloud + package repo + Docker creds on one account)."

# ---------------------------------------------------------------- docker
info docker "The legacy build image adoptopenjdk/centos7_build_image was tagged during the incident (tag 'probe654-test'). Pin legacy adoptopenjdk images to a pre-incident digest:"
cat <<'PIN'
      image: adoptopenjdk/openjdk11:alpine-jre@sha256:<pre-incident-digest>
PIN
info docker "Prefer the official eclipse-temurin images: they are built by Docker outside the leaked login's reach."

# ---------------------------------------------------------------- re-check
act report "re-run the read-only exposure check" python3 "$KITDIR/check_exposure.py"

echo "=================================================================="
if [ "$APPLY" -eq 1 ]; then
  echo "Applied $applied of $actions action(s). Re-run check_exposure.py to confirm."
else
  echo "DRY-RUN only — $actions action(s) would run. Re-run with --apply to execute."
fi
echo "No step here restores trust in an artifact pulled on 2026-12-24: re-verify it."
echo "=================================================================="
