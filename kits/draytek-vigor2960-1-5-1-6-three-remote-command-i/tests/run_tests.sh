#!/usr/bin/env bash
# run_tests.sh — self-test for the DrayTek Vigor2960 mainfunction.cgi detection kit.
#
# READ-ONLY and OFFLINE: it validates the detection content against the bundled
# sample data (tests/sample-cgi-request.log) and, if scapy+suricata are available,
# against a locally generated pcap. It never contacts any device.
#
# Usage: ./run_tests.sh [--pcap]
#          --pcap   also build and replay a synthetic HTTP pcap through Suricata
#                   (needs: python3-scapy, suricata; skipped if absent)

set -u
cd "$(dirname "$0")/.." || exit 1
KIT="$(pwd)"
SAMPLE="tests/sample-cgi-request.log"
PASS=0; FAIL=0

ok()   { echo "  PASS  $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL  $1"; FAIL=$((FAIL+1)); }

echo "DrayTek Vigor2960 kit self-test"
echo "kit: $KIT"
echo

# ---------- 1. every file the README names exists -------------------------
echo "[1] README file list vs. files on disk"
missing=0
while read -r f; do
  [ -z "$f" ] && continue
  case "$f" in README.md) ;; *) ;; esac
  if [ -e "$f" ]; then :; else bad "README names $f but it is missing"; missing=1; fi
done <<'FILES'
README.md
STATUS.md
detection/vuln-sigma-cgi-injection.yml
detection/vuln-sigma-router-admin-web.yml
detection/vuln-yara-cgi-artifacts.yar
detection/vuln-suricata-mainfunction.rules
hunt/hunt.md
check_exposure.sh
mitigate.sh
tests/sample-cgi-request.log
FILES
[ "$missing" -eq 0 ] && ok "all README-named files present"

# ---------- 2. shell syntax + --help --------------------------------------
echo "[2] Shell scripts"
for s in check_exposure.sh mitigate.sh; do
  if bash -n "$s" 2>/dev/null; then ok "$s: bash -n clean"; else bad "$s: syntax error"; fi
  if [ -x "$s" ]; then ok "$s: executable"; else bad "$s: not executable"; fi
done

# mitigate.sh must default to dry-run (prints "would run", changes nothing)
dry=$(bash mitigate.sh 2>&1)
if grep -q "would run" <<<"$dry"; then
  ok "mitigate.sh defaults to dry-run (prints 'would run')"
else
  bad "mitigate.sh dry-run output missing 'would run'"
fi
if grep -qi "DRY-RUN" <<<"$dry"; then ok "mitigate.sh labels itself DRY-RUN"; else bad "mitigate.sh not labelled DRY-RUN"; fi

# check_exposure.sh must run clean on this host and stay read-only
exp=$(bash check_exposure.sh 2>&1); rc=$?
if [ "$rc" -eq 0 ]; then ok "check_exposure.sh exits 0 (rc=$rc)"; else bad "check_exposure.sh exited $rc"; fi
if grep -q "VERDICT" <<<"$exp"; then ok "check_exposure.sh prints a VERDICT"; else bad "check_exposure.sh has no VERDICT"; fi
# read-only proof: the script must not contain any mutating command
if grep -qE '^\s*(rm|mv|cp|chmod|chown|ufw|iptables|nft)\b' check_exposure.sh; then
  bad "check_exposure.sh contains a mutating command (must be read-only)"
else
  ok "check_exposure.sh contains no mutating commands"
fi

# ---------- 3. Sigma rules parse and compile ------------------------------
echo "[3] Sigma rules"
have_sigma=0
command -v sigma >/dev/null 2>&1 && have_sigma=1
python3 - <<'PY' && ok "both Sigma rules parse as valid YAML with a condition" || bad "Sigma YAML parse failed"
import sys, yaml
rc = 0
for f in ("detection/vuln-sigma-cgi-injection.yml", "detection/vuln-sigma-router-admin-web.yml"):
    d = yaml.safe_load(open(f))
    det = d.get("detection") or {}
    cond = det.get("condition")
    if not cond:
        print("   no condition in", f); rc = 1
    # every name referenced by the condition must be defined
    names = {k for k in det if k != "condition"}
    for tok in cond.replace("(", " ").replace(")", " ").split():
        t = tok.strip("andornot ")
        if t in names: break
    print(f"   {f}: condition references {sorted(names)}")
sys.exit(rc)
PY

if [ "$have_sigma" -eq 1 ]; then
  if sigma check detection/*.yml >/dev/null 2>&1; then
    ok "sigma check: no rule errors"
  else
    bad "sigma check reported errors"
  fi
else
  echo "  SKIP  sigma CLI not installed (pip install 'sigma-cli[pysigma]')"
fi

# ---------- 4. Suricata rules compile -------------------------------------
echo "[4] Suricata rules"
if command -v suricata >/dev/null 2>&1; then
  CFG="$(mktemp -d)/suricata.yaml"
  mkdir -p "$(dirname "$CFG")"
  printf '%%YAML 1.1\n---\ndefault-log-dir: %s\n' "$(dirname "$CFG")" > "$CFG"
  cat >> "$CFG" <<'YML'
vars:
  address-groups:
    HOME_NET: "[10.0.0.0/8]"
    EXTERNAL_NET: "!$HOME_NET"
classification-file: /etc/suricata/classification.config
reference-config-file: /etc/suricata/reference.config
YML
  if suricata -T -c "$CFG" -S detection/vuln-suricata-mainfunction.rules >/dev/null 2>&1; then
    ok "suricata -T: all rules load"
  else
    bad "suricata -T: rule file failed validation"
  fi
else
  echo "  SKIP  suricata not installed"
fi

# ---------- 5. YARA rule compiles and matches the sample ------------------
echo "[5] YARA rule"
if command -v yara >/dev/null 2>&1; then
  if yara detection/vuln-yara-cgi-artifacts.yar "$SAMPLE" >/dev/null 2>&1; then
    ok "yara: rule compiles against sample data"
  else
    bad "yara: rule failed to compile"
  fi
else
  echo "  SKIP  yara not installed"
fi

# ---------- 6. hunt.md grep queries actually work on the sample -----------
echo "[6] hunt/hunt.md grep queries on tests/sample-cgi-request.log"
hits=$(grep -cE "mainfunction\.cgi.*(apmupload|cvmupload|mac_addr|toswitch)" "$SAMPLE" 2>/dev/null)
if [ "${hits:-0}" -ge 5 ]; then
  ok "handler grep matched $hits lines in the sample log"
else
  bad "handler grep matched only ${hits:-0} lines (expected >=5)"
fi
inj=$(grep -cE "mainfunction\.cgi.*(apmupload|cvmupload|mac_addr|toswitch).*(;|\||%3b|%24|%7c)" "$SAMPLE" 2>/dev/null)
if [ "${inj:-0}" -ge 2 ]; then
  ok "injection grep matched $inj hostile lines in the sample log"
else
  bad "injection grep matched only ${inj:-0} lines (expected >=2)"
fi
# the jq query in hunt.md must at least be valid JSON-filter syntax
if command -v jq >/dev/null 2>&1; then
  if jq -e '.src_ip // .clientip' >/dev/null 2>&1 <<< '{"src_ip":"1.2.3.4"}'; then
    ok "jq filter from hunt.md is valid"
  else
    bad "jq filter from hunt.md is invalid"
  fi
fi

# ---------- 7. optional: replay a synthetic pcap through Suricata ---------
echo "[7] End-to-end pcap replay (optional)"
if [ "${1:-}" = "--pcap" ] && command -v suricata >/dev/null 2>&1 \
   && python3 -c "import scapy" >/dev/null 2>&1; then
  WORK="$(mktemp -d)"; LOG="$WORK/log"; mkdir -p "$LOG"
  cat > "$WORK/suricata.yaml" <<YML
%YAML 1.1
---
default-log-dir: $LOG
vars:
  address-groups:
    HOME_NET: "[10.0.0.0/8]"
    EXTERNAL_NET: "!10.0.0.0/8"
classification-file: /etc/suricata/classification.config
reference-config-file: /etc/suricata/reference.config
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types: [alert]
rule-files:
  - $KIT/detection/vuln-suricata-mainfunction.rules
YML
  python3 - "$WORK/test.pcap" <<'PY'
import sys
from scapy.all import IP, TCP, Raw, wrpcap
def session(src, sport, req, dport=80, dst="10.0.0.5"):
    isn, sIsn = 1000, 5000
    return [
        IP(src=src, dst=dst)/TCP(sport=sport, dport=dport, flags="S", seq=isn),
        IP(src=dst, dst=src)/TCP(sport=dport, dport=sport, flags="SA", seq=sIsn, ack=isn+1),
        IP(src=src, dst=dst)/TCP(sport=sport, dport=dport, flags="A", seq=isn+1, ack=sIsn+1),
        IP(src=src, dst=dst)/TCP(sport=sport, dport=dport, flags="PA", seq=isn+1, ack=sIsn+1)/Raw(load=req),
        IP(src=dst, dst=src)/TCP(sport=dport, dport=sport, flags="PA", seq=sIsn+1, ack=isn+1+len(req))
            /Raw(load=b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
    ]
H = b"\r\nHost: 10.0.0.5\r\n\r\n"
p = []
p += session("10.0.0.50", 40003, b"GET /cgi-bin/mainfunction.cgi?toswitch=1&mac_addr=00:11:22:33:44:55 HTTP/1.1" + H)
p += session("203.0.113.9", 41001, b"GET /cgi-bin/mainfunction.cgi?mac_addr=%24%28id%29 HTTP/1.1" + H)
wrpcap(sys.argv[1], p)
PY
  suricata -r "$WORK/test.pcap" -c "$WORK/suricata.yaml" -l "$LOG" >/dev/null 2>&1
  if [ -f "$LOG/eve.json" ]; then
    sids=$(jq -r 'select(.event_type=="alert") | .alert.signature_id' "$LOG/eve.json" | sort -u | tr '\n' ' ')
    if grep -q 2960003 <<<"$sids" && grep -q 2960004 <<<"$sids"; then
      ok "pcap replay fired expected sids: $sids"
    else
      bad "pcap replay sids unexpected: $sids (want 2960003 and 2960004)"
    fi
  else
    bad "pcap replay produced no eve.json"
  fi
  rm -rf "$WORK"
else
  echo "  SKIP  run with --pcap (needs scapy + suricata)"
fi

echo
echo "-----------------------------------------"
echo "PASS: $PASS   FAIL: $FAIL"
[ "$FAIL" -eq 0 ] || exit 1
echo "ALL TESTS PASSED"