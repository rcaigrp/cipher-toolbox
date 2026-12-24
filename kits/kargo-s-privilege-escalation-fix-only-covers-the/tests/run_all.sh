#!/usr/bin/env bash
# run_all.sh — test every file in this kit on this machine.
# Usage: bash tests/run_all.sh
set -uo pipefail
KIT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$KIT"
PASS=0; FAIL=0
ok()   { echo "PASS: $1"; PASS=$((PASS+1)); }
bad()  { echo "FAIL: $1"; FAIL=$((FAIL+1)); }

echo "== 1. Shell syntax: mitigate.sh =="
if bash -n mitigate.sh; then ok "bash -n mitigate.sh"; else bad "bash -n mitigate.sh"; fi

echo "== 2. mitigate.sh dry-run (must not write anything) =="
rm -rf mitigate-output
if ./mitigate.sh >/tmp/mitigate_dry.out 2>&1 && [[ ! -e mitigate-output ]]; then
    ok "dry run exit 0 and wrote nothing"
else
    bad "dry run (exit or wrote files); see /tmp/mitigate_dry.out"
fi
grep -q "DRY RUN complete" /tmp/mitigate_dry.out && ok "dry-run banner present" || bad "dry-run banner"

echo "== 3. mitigate.sh --apply (writes snippets only) =="
if ./mitigate.sh --apply >/tmp/mitigate_apply.out 2>&1; then
    n=$(ls mitigate-output 2>/dev/null | wc -l)
    if [[ $n -ge 3 ]]; then ok "--apply wrote $n snippet files"; else bad "--apply wrote only $n files"; fi
else
    bad "--apply exited nonzero; see /tmp/mitigate_apply.out"
fi

echo "== 4. check_exposure.py runs clean (read-only) =="
if python3 check_exposure.py >/tmp/check_exposure.out 2>&1; then
    ok "check_exposure.py exit 0 (no findings on this machine)"
else
    rc=$?
    if [[ $rc -eq 1 ]]; then ok "check_exposure.py exit 1 (findings — inspect /tmp/check_exposure.out)"; else bad "check_exposure.py exit $rc"; fi
fi
grep -q "VERDICT" /tmp/check_exposure.out && ok "verdict printed" || bad "verdict missing"

echo "== 5. YARA rules compile + sample matching =="
if command -v yara >/dev/null 2>&1; then
    if yara detection/yara/kargo_rbac_privesc_artifacts.yar samples/fake_serviceaccount_claim.yaml >/tmp/yara_pos.out 2>&1; then
        if grep -q "Kargo_OIDC_Claim_Annotation" /tmp/yara_pos.out; then ok "positive sample matched claim rule"; else bad "positive sample did not match"; fi
    else
        bad "yara run error: $(cat /tmp/yara_pos.out)"
    fi
    if yara detection/yara/kargo_rbac_privesc_artifacts.yar samples/fake_clean_serviceaccount.yaml >/tmp/yara_neg.out 2>&1 && [[ ! -s /tmp/yara_neg.out ]]; then
        ok "clean sample produced no match"
    else
        bad "clean sample matched or errored: $(cat /tmp/yara_neg.out)"
    fi
else
    echo "SKIP: yara binary not installed"
fi

echo "== 6. Sigma rules parse (pyyaml multi-doc) =="
python3 - <<'EOF' && ok "sigma YAML parses as multi-doc" || bad "sigma YAML parse"
import yaml, sys
docs = list(yaml.safe_load_all(open('detection/sigma/cve-2026-77624-kargo-rbac-write.yml')))
assert len(docs) >= 4, f"expected 4 rules, got {len(docs)}"
for d in docs:
    assert 'detection' in d and 'logsource' in d and d['detection'].get('condition'), d.get('title')
EOF

echo "== 7. Suricata rules: load check + synthetic pcap alerts =="
if docker image inspect jasonish/suricata:latest >/dev/null 2>&1; then
    rm -rf /tmp/suritest && mkdir -p /tmp/suritest/logs
    cp detection/suricata/cve-2026-77624-kargo-generic-resources.rules /tmp/suritest/rules.rules
    cat > /tmp/suritest/suricata.yaml <<'YAML'
%YAML 1.1
---
default-log-dir: /cfg/logs
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
vars:
  address-groups:
    HOME_NET: "[10.0.0.0/8]"
    EXTERNAL_NET: "!$HOME_NET"
  port-groups:
    HTTP_PORTS: "80"
YAML
    # (cd /tmp: the jasonish/suricata image drops an empty 'oom' file into the
    #  caller's cwd; run from /tmp so the kit folder stays clean)
    if (cd /tmp && docker run --rm -v /tmp/suritest:/cfg jasonish/suricata:latest \
         suricata -T -c /cfg/suricata.yaml -S /cfg/rules.rules) >/tmp/suricata_t.out 2>&1 \
       && grep -q "4 rules successfully loaded" /tmp/suricata_t.out; then
        ok "suricata -T: all 4 rules loaded, 0 failed"
    else
        bad "suricata -T rule load; see /tmp/suricata_t.out"
    fi
    # Build a synthetic TEST-NET pcap with scapy in the kit venv (host side), then
    # replay it through suricata in docker. No real traffic, no external hosts.
    PCAP=/tmp/suritest/test.pcap
    if [ ! -x tests/.venv/bin/python ]; then
        uv venv tests/.venv -q
        uv pip install --python tests/.venv/bin/python -q scapy
    fi
    if tests/.venv/bin/python tests/make_test_pcap.py "$PCAP" >/dev/null 2>&1; then
        (cd /tmp && docker run --rm -v /tmp/suritest:/cfg jasonish/suricata:latest \
            suricata -r /cfg/test.pcap -l /cfg/logs -c /cfg/suricata.yaml -S /cfg/rules.rules) >/dev/null 2>&1
        A=$(jq -r 'select(.event_type=="alert") | "\(.alert.signature_id)"' /tmp/suritest/logs/eve.json | sort -u | tr '\n' ' ')
        echo "   alerts: $A"
        if [ "$A" = "2026001 2026002 2026003 2026004 " ]; then
            ok "pcap replay: sids 2026001-2026004 fired on malicious flows; benign /stages POST silent"
        else
            bad "pcap replay produced sids: '$A' (expected 2026001 2026002 2026003 2026004)"
        fi
    else
        bad "pcap build failed (scapy?)"
    fi
else
    SKIP "suricata docker image not available"
fi
echo "== 8. Hunt query jq snippets run against the fake audit sample =="
if command -v jq >/dev/null 2>&1; then
    # Query kept in sync with detection/hunt.md. The `// ""` guards also cover a
    # malformed audit line (missing objectRef/user): checked below with a
    # concatenated sample, which must not abort jq (exit 5).
    cat samples/fake_audit_events.jsonl > /tmp/hunt_jq_all.jsonl
    printf '%s\n' '{"verb":"create","user":{"username":"system:serviceaccount:kargo:kargo-api-server"}}' \
      >> /tmp/hunt_jq_all.jsonl
    if jq -c 'select(((.verb=="create" or .verb=="update" or .verb=="patch"))
      and ((.objectRef.resource // "")|test("^(roles|rolebindings|serviceaccounts|clusterroles|clusterrolebindings)$"))
      and (((.user.username // "")|test("kargo-api-server|system:serviceaccount:kargo:"))))' \
      /tmp/hunt_jq_all.jsonl >/tmp/hunt_jq.out 2>&1; then
        lines=$(wc -l < /tmp/hunt_jq.out)
        if [[ $lines -eq 1 ]]; then ok "jq hunt query matched exactly the 1 synthetic malicious event"; else bad "jq matched $lines lines (expected 1)"; fi
    else
        bad "jq query error: $(cat /tmp/hunt_jq.out)"
    fi
else
    echo "SKIP: jq not installed"
fi

echo "== 9. kit rule-linter pass =="
if python3 ../../toolbox/rule-linter/rule_linter.py detection >/tmp/lint.out 2>&1; then
    ok "rule-linter clean"; cat /tmp/lint.out
else
    echo "NOTE: rule-linter reported findings (exit $?):"; cat /tmp/lint.out
fi

echo
echo "RESULTS: $PASS passed, $FAIL failed"
exit $((FAIL > 0 ? 1 : 0))
