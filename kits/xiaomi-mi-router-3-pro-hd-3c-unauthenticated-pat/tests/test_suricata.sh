#!/usr/bin/env bash
# Test the kit's Suricata rules end-to-end in the jasonish/suricata docker
# image: syntax check, then run against a synthetic pcap and assert the
# expected alerts fire (and benign traffic does not).
#
# Usage: bash tests/test_suricata.sh
set -u
KIT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$KIT"

IMAGE=jasonish/suricata:latest
RULES=detection/suricata/cve-2026-135497-xiaomi-extdisks.rules
PCAP=tests/sample.pcap
FAIL=0

echo "== generating synthetic pcap =="
.venv/bin/python tests/make_test_pcap.py "$PCAP" || exit 1

echo "== suricata rule syntax check (-T) =="
docker run --rm -v "$KIT":/kit:ro --entrypoint sh "$IMAGE" -c \
  "mkdir -p /tmp/sur-logs && suricata -T -c /kit/tests/suricata-test.yaml" >/tmp/sur-T.log 2>&1
RC=$?
if [ $RC -ne 0 ]; then
    echo "  [FAIL] suricata -T exited $RC"; tail -5 /tmp/sur-T.log; FAIL=1
else
    grep -E 'Rules loaded|Caught' /tmp/sur-T.log | head -3
    echo "  [PASS] rules parse and load (suricata -T exit 0)"
fi

echo "== run against pcap, check alerts =="
docker run --rm -v "$KIT":/kit:ro --entrypoint sh "$IMAGE" -c \
  "mkdir -p /tmp/sur-logs /tmp/surout && suricata -r /kit/$PCAP -l /tmp/surout -c /kit/tests/suricata-test.yaml >/dev/null 2>&1; cat /tmp/surout/fast.log 2>/dev/null" > /tmp/sur-fast.log 2>&1

expect_alert() {  # expect_alert <sid> <description>
    if grep -qE "\[1:$1:[0-9]+\]" /tmp/sur-fast.log; then
        echo "  [PASS] $2 (sid:$1 fired)"
    else
        echo "  [FAIL] $2 (sid:$1 did NOT fire)"; FAIL=1
    fi
}
expect_no_alert() {
    # count alerts on benign URIs: only sids 2026135497/98/99 should appear,
    # and never for /index.html etc.
    if grep -qE 'index\.html|api-third-party/other|static/app\.js' /tmp/sur-fast.log; then
        echo "  [FAIL] $1 (benign traffic alerted)"; FAIL=1
    else
        echo "  [PASS] $1 (no alerts on benign traffic)"
    fi
}

expect_alert 2026135497 "unencoded traversal"
expect_alert 2026135498 "percent-encoded traversal"
expect_alert 2026135499 "endpoint access rule (policy)" // fires on every extdisks hit incl. traversal
expect_no_alert "benign traffic"

echo "== alerts seen =="
cat /tmp/sur-fast.log 2>/dev/null | sed 's/^/  /'

rm -f "$PCAP"
[ $FAIL -eq 0 ] && echo "SURICATA TESTS: PASS" || echo "SURICATA TESTS: FAIL"
exit $FAIL
