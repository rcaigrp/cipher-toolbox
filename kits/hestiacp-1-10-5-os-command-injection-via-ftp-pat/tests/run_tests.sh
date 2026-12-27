#!/usr/bin/env bash
# Test harness for the HestiaCP CVE-2026-160185 (FTP-path command injection) kit.
#
# Defensive only: every fixture is inert text, and mitigate.py is only ever run
# WITHOUT --apply, so this harness changes nothing on this machine.
#
# Runs, in order:
#   1. dependency check (python3 + the 'yara' and 'yaml' Python modules)
#   2. --help of both tools
#   3. tests/test_kit.py     - YARA rule compile + match/no-match on fixtures,
#                              Sigma rule YAML validation and condition logic
#   4. tests/test_scripts.py - check_exposure.py against a synthetic HestiaCP tree
#                              (--data-root) and a throwaway local listener, plus
#                              mitigate.py in DRY-RUN mode
#   5. yara CLI over realistic full-script samples (only if the 'yara' binary is present)
#   6. suricata syntax check of the panel-exposure rule (only if 'suricata' is present)
#
# Every assertion prints PASS/FAIL. Exit code is 0 only if every assertion passed.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KIT="$(dirname "$HERE")"
YAR="$KIT/detection/hestiacp_ftp_path_injection.yar"
SURIRULE="$KIT/detection/hestiacp_panel_exposure.rules"

PASS=0
FAIL=0
ok()  { printf 'PASS  %s\n' "$1"; PASS=$((PASS+1)); }
bad() { printf 'FAIL  %s\n' "$1"; FAIL=$((FAIL+1)); }

echo "== 1. dependencies"
if command -v python3 >/dev/null 2>&1; then ok "python3 present ($(python3 -V 2>&1))"; else bad "python3 missing"; fi
if python3 -c "import yara, yaml" >/dev/null 2>&1; then
  ok "python modules: yara, yaml"
else
  bad "python modules missing (pip install yara-python pyyaml)"
  python3 -c "import yara, yaml" 2>&1 | tail -3
fi

echo
echo "== 2. --help"
for tool in check_exposure.py mitigate.py; do
  if python3 "$KIT/$tool" --help >/dev/null 2>&1; then ok "$tool --help exits 0"; else bad "$tool --help failed"; fi
done

echo
echo "== 3. tests/test_kit.py (YARA + Sigma)"
if python3 "$HERE/test_kit.py"; then
  ok "test_kit.py exit 0"
else
  bad "test_kit.py failed (see output above)"
fi

echo
echo "== 4. tests/test_scripts.py (tools, DRY-RUN only)"
if python3 "$HERE/test_scripts.py"; then
  ok "test_scripts.py exit 0"
else
  bad "test_scripts.py failed (see output above)"
fi

echo
echo "== 5. yara CLI over realistic samples"
# Full-script-shaped inert samples: the 1.10.5 construction and the 1.10.6 construction.
if command -v yara >/dev/null 2>&1; then
  YTD="$(mktemp -d)"
  cat > "$YTD/v-change-web-domain-ftp-path" <<'SH'
#!/bin/bash
# info: change path for ftp user.
# v-change-web-domain-ftp-path
if [ $# -ne 4 ]; then
    echo "Usage: v-change-web-domain-ftp-path USER DOMAIN FTP_USER FTP_PATH"
    exit $E_ARGS
fi
user="$1"; domain="$2"; ftp_user="$3"; ftp_path="$4"
HOMEDIR="/home"
ftp_path_a=$(readlink -f "$HOMEDIR/$user/web/$domain/$ftp_path")
if [ -z "$(echo $ftp_path_a | grep $HOMEDIR/$user/web/$domain)" ]; then
    echo "Error: absolute path $ftp_path_a is invalid"
    exit $E_INVALID
fi
str=$(echo $FTP_USER | tr ':' '\n' | grep -n '' | grep ":$ftp_user$" | cut -f 1 -d:)
sed -i "$str s%$old_path%$ftp_path_a%g" /etc/passwd
SH
  cat > "$YTD/v-change-web-domain-ftp-path.fixed" <<'SH'
#!/bin/bash
# v-change-web-domain-ftp-path
ftp_path_a=$(readlink -f "$HOMEDIR/$user/web/$domain/$ftp_path")
if ! usermod -d "$ftp_path_a" -- "$ftp_user"; then
    echo "Error: could not change home directory for $ftp_user"
    exit $E_INVALID
fi
SH
  HITS="$(yara -w "$YAR" "$YTD" 2>/dev/null)"
  if grep -q "unsafe_sed_passwd .*/v-change-web-domain-ftp-path$" <<<"$HITS"; then
    ok "unsafe_sed rule matches the 1.10.5-shaped full-script sample"
  else
    bad "unsafe_sed rule did NOT match the 1.10.5-shaped sample; got: ${HITS:-none}"
  fi
  if grep -q "_patched .*/v-change-web-domain-ftp-path.fixed$" <<<"$HITS"; then
    ok "patched rule matches the 1.10.6-shaped full-script sample"
  else
    bad "patched rule did NOT match the 1.10.6-shaped sample; got: ${HITS:-none}"
  fi
  if grep -q "unsafe_sed_passwd .*/v-change-web-domain-ftp-path.fixed$" <<<"$HITS"; then
    bad "unsafe_sed rule FALSE-POSITIVED on the patched sample"
  else
    ok "unsafe_sed rule does not fire on the patched sample"
  fi
  rm -rf "$YTD"
else
  echo "  (skip: yara binary not installed; test_kit.py covered the rule via python-yara)"
fi

echo
echo "== 6. suricata rule syntax"
if command -v suricata >/dev/null 2>&1; then
  SBD="$(mktemp -d)"
  cp "$SURIRULE" "$SBD"/ 2>/dev/null
  cat > "$SBD/rules.yaml" <<EOF
%YAML 1.1
---
default-rule-path: $SBD
rule-files:
  - hestiacp_panel_exposure.rules
EOF
  if suricata -T -c "$SBD/rules.yaml" -l "$SBD" >/dev/null 2>&1; then
    ok "suricata -T accepts hestiacp_panel_exposure.rules (1 rule loaded)"
  else
    bad "suricata -T rejected hestiacp_panel_exposure.rules"
    suricata -T -c "$SBD/rules.yaml" -l "$SBD" 2>&1 | tail -5
  fi
  rm -rf "$SBD"
else
  echo "  (skip: suricata not installed; test_kit.py did a basic syntax check)"
fi

echo
echo "== sigma backend conversion"
if command -v sigma >/dev/null 2>&1 && [ -n "$(sigma list targets 2>/dev/null | tail -n +2)" ]; then
  if sigma convert -t text "$KIT"/detection/*.yml >/dev/null 2>&1; then
    ok "sigma convert accepted both .yml rules"
  else
    bad "sigma convert rejected a rule"
  fi
else
  echo "  (skip: sigma-cli has no query backend installed here; test_kit.py validated the YAML"
  echo "        and exercised the detection condition against synthetic events instead)"
fi

echo
echo "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
exit 0