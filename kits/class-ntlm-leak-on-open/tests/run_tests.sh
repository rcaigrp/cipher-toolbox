#!/usr/bin/env bash
# Test harness for the class-ntlm-leak-on-open kit.
#
# Runs, in order:
#   1. fixture build
#   2. YARA rule compile + match/no-match assertions against the fixtures
#   3. Sigma rule YAML validation + conversion to a real query
#   4. Suricata rule syntax check (only if the suricata binary is present)
#   5. the read-only exposure checker, on this host
#
# Every assertion prints PASS/FAIL. Exit code is 0 only if every assertion passed.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KIT="$(dirname "$HERE")"
FX="$KIT/test_files"
YARA="$KIT/detections/ntlm_leak.yar"
PASS=0
FAIL=0

ok()   { printf 'PASS  %s\n' "$1"; PASS=$((PASS+1)); }
bad()  { printf 'FAIL  %s\n' "$1"; FAIL=$((FAIL+1)); }

echo "== 1. fixtures"
if bash "$HERE/make_fixtures.sh" >/dev/null 2>&1; then
  ok "fixtures built in $FX"
else
  bad "fixture build failed"
fi

echo
echo "== 2. YARA compile"
if yara -w "$YARA" "$FX" >/dev/null 2>&1 || yara "$YARA" "$FX" >/dev/null 2>&1; then
  ok "ntlm_leak.yar compiles"
else
  bad "ntlm_leak.yar failed to compile"
  yara "$YARA" "$FX" 2>&1 | head -20
fi

# Helper: expect a rule to match at least one file in a given fixture.
expect_hit() {  # $1=rule  $2=fixture  $3=label
  local out
  out=$(yara -w "$YARA" "$2" 2>/dev/null | awk '{print $1}' | sort -u)
  if echo "$out" | grep -qx "$1"; then
    ok "$1 matches $3 ($(echo "$2" | xargs basename))"
  else
    bad "$1 did NOT match $3; rules seen: ${out:-none}"
  fi
}

# Helper: expect a rule NOT to match a clean fixture.
expect_no_hit() {  # $1=rule  $2=fixture  $3=label
  local out
  out=$(yara -w "$YARA" "$2" 2>/dev/null | awk '{print $1}' | sort -u)
  if echo "$out" | grep -qx "$1"; then
    bad "$1 matched clean fixture $3 (false positive)"
  else
    ok "$1 correctly ignores $3"
  fi
}

echo
echo "== 3. YARA positive assertions (class shapes must fire)"
expect_hit Lnk_ShellFile_RemoteReference      "$FX/test_remote.lnk"            "remote-reference .LNK"
expect_hit ShortcutFamily_RemotePath_Lure      "$FX/test_remote.url"           ".URL with UNC icon"
expect_hit ShortcutFamily_RemotePath_Lure      "$FX/test_remote.scf"           ".SCF with UNC icon"
expect_hit ShortcutFamily_RemotePath_Lure      "$FX/test_remote.library-ms"    ".library-ms with UNC path"
expect_hit Svg_RemoteAsset_Reference           "$FX/test_remote.svg"           "SVG with remote asset"
expect_hit XmlRemoteNamespaceReference         "$FX/test_remote_ns.xml"        "XML with UNC schemaLocation"
expect_hit RepoUncSymlinkTarget                "$FX/malicious_repo.git"        "repo index w/ UNC symlink target"

echo
echo "== 4. YARA negative assertions (clean files must not fire)"
expect_no_hit Lnk_ShellFile_RemoteReference    "$FX/benign_local.lnk"          "local .URL-style file"
expect_no_hit ShortcutFamily_RemotePath_Lure   "$FX/benign_local.lnk"          "local shortcut"
expect_no_hit Metafile_RemotePath_Lure         "$FX/benign_metafile.emf"       "clean metafile header"
expect_no_hit XmlRemoteNamespaceReference      "$FX/benign_ns.xml"             "clean namespace"
expect_no_hit RepoUncSymlinkTarget             "$FX/benign_repo.git"           "repo w/ local symlink target"
expect_no_hit Svg_RemoteAsset_Reference        "$FX/benign.txt"                "plain text"

echo
echo "== 5. Sigma rules"
if command -v sigma >/dev/null 2>&1; then
  for rule in "$KIT"/detections/*.yml; do
    name=$(basename "$rule")
    if python3 -c "import yaml,sys; yaml.safe_load(open(sys.argv[1]))" "$rule" 2>/dev/null; then
      ok "$name is valid YAML"
    else
      bad "$name is not valid YAML"
      continue
    fi
    # Convert with a pipeline that actually exists on this install (splunk_windows).
    # --without-pipeline keeps the conversion honest about rules that need field mapping.
    out=$(sigma convert -t splunk -p splunk_windows --without-pipeline "$rule" 2>&1); rc=$?
    if [ $rc -eq 0 ] && [ -n "$(echo "$out" | tail -n +2)" ]; then
      ok "$name converts to a Splunk query (rc=0)"
    else
      out2=$(sigma convert -t text -I "$rule" 2>&1); rc2=$?
      if [ $rc2 -eq 0 ] && [ -n "$(echo "$out2" | tail -n +2)" ]; then
        ok "$name converts via the text backend"
      else
        bad "$name failed conversion: $(echo "$out" | head -3)"
      fi
    fi
  done
else
  echo "SKIP  sigma CLI not installed; YAML validity checked instead"
  for rule in "$KIT"/detections/*.yml; do
    python3 -c "import yaml,sys; yaml.safe_load(open(sys.argv[1])); print('PASS  '+sys.argv[1].split('/')[-1]+' valid YAML')" "$rule" \
      && PASS=$((PASS+1)) || bad "$(basename "$rule") invalid YAML"
  done
fi

echo
echo "== 6. Suricata rules"
SURICATA_RULES="$KIT/detections/suricata_ntlm_445_egress.rules"
N_ALERTS=$(grep -c '^alert ' "$SURICATA_RULES" 2>/dev/null || echo 0)
if command -v suricata >/dev/null 2>&1; then
  if suricata -T -c /etc/suricata/suricata.yaml -S "$SURICATA_RULES" >/dev/null 2>&1; then
    ok "suricata rules pass 'suricata -T' (engine validation)"
  else
    bad "suricata rules failed 'suricata -T' (check the rule file)"
  fi
else
  echo "SKIP  the suricata engine is not installed on this host and is not packaged in the"
  echo "      Debian 12 repos here, so 'suricata -T' could NOT be run. The rules below were"
  echo "      instead checked with the structural linter, which is not an engine validation."
fi

# Structural lint always runs: it catches the class of typo that silently kills a rule.
lint_out=$(python3 "$HERE/lint_suricata.py" "$SURICATA_RULES" 2>&1); lint_rc=$?
if [ $lint_rc -eq 0 ]; then
  ok "suricata rules pass the structural lint ($N_ALERTS alert rules)"
else
  bad "suricata rules failed the structural lint: $(echo "$lint_out" | head -3)"
fi

# The linter must actually fail on a broken rule, or the pass above means nothing.
BADRULES="$(mktemp /tmp/bad_suricata_XXXX.rules)"
printf 'alert tcp $HOME_NET any -> $EXTERNAL_NET 445 (msg:"x"; clastype:Attempted-Reconnect; rev:1;)\n' \
  > "$BADRULES"
if python3 "$HERE/lint_suricata.py" "$BADRULES" >/dev/null 2>&1; then
  bad "linter did NOT catch the 'clastype' typo in a known-bad rule (linter is broken)"
else
  ok "linter catches the 'clastype' typo in a known-bad rule"
fi
rm -f "$BADRULES"
echo
echo "== 7. read-only exposure checker"
if python3 "$KIT/check_exposure.py" --version >/dev/null 2>&1; then
  ok "check_exposure.py --version runs"
else
  bad "check_exposure.py --version failed"
fi

out=$(python3 "$KIT/check_exposure.py" 2>&1); rc=$?
if [ $rc -eq 0 ] || [ $rc -eq 1 ]; then
  ok "check_exposure.py local-host run completed (exit $rc)"
else
  bad "check_exposure.py local-host run crashed (exit $rc)"
fi

# With a fixture directory: must report the symlink with the remote target.
out2=$(python3 "$KIT/check_exposure.py" --paths "$FX" 2>&1); rc2=$?
if echo "$out2" | grep -q "symlink target is remote"; then
  ok "check_exposure.py flagged the remote-target symlink in the fixtures"
else
  bad "check_exposure.py did not flag the remote-target symlink"
fi
if [ $rc2 -eq 0 ] || [ $rc2 -eq 1 ]; then
  ok "check_exposure.py --paths run completed (exit $rc2)"
else
  bad "check_exposure.py --paths crashed (exit $rc2)"
fi

echo
echo "== summary"
echo "PASS=$PASS  FAIL=$FAIL"
[ $FAIL -eq 0 ]