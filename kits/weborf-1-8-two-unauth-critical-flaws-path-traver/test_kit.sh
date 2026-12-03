#!/bin/bash
# Small self-check: runs the kit on sample data (read-only).
set -u
cd "$(dirname "$0")"
T=$(mktemp -d)
printf 'GET /x%%0D%%0A HTTP/1.1\r\n' > "$T/crlf.txt"
printf 'Destination: /a/../b\r\n' > "$T/trav.txt"
fail=0
bash check_exposure.sh > "$T/out.txt" || fail=1
grep -q "=== VERDICT ===" "$T/out.txt" || { echo "FAIL: check_exposure.sh missing verdict"; fail=1; }
python3 mitigate.py > "$T/dry.txt" || fail=1
grep -q "DRY-RUN" "$T/dry.txt" || { echo "FAIL: mitigate.py dry-run"; fail=1; }
yara detection/weborf_webdav.yar "$T/crlf.txt" > "$T/y1.txt" || fail=1
grep -q Weborf_Encoded_CRLF_Artifacts "$T/y1.txt" || { echo "FAIL: CRLF yara"; fail=1; }
yara detection/weborf_webdav.yar "$T/trav.txt" > "$T/y2.txt" || fail=1
grep -q Weborf_WebDAV_Traversal_Artifacts "$T/y2.txt" || { echo "FAIL: traversal yara"; fail=1; }
if [ -x tools/.venv/bin/sigma ]; then
  tools/.venv/bin/sigma check detection/weborf_crlf_traversal.yml > "$T/s.txt" || fail=1
  grep -q "No rule errors" "$T/s.txt" || { echo "FAIL: sigma"; fail=1; }
fi
rm -rf "$T"
[ "$fail" -eq 0 ] && echo "TESTS PASS" || { echo "TESTS FAIL"; exit 1; }
