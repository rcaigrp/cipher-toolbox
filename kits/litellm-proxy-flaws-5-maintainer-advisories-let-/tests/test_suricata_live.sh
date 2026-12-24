#!/usr/bin/env bash
# Live detection test: run Suricata (af-packet on loopback) against the kit's
# local echo server, send raw requests with benign and attack-shaped
# Content-Type headers, and check eve.json for the expected alerts.
# Everything stays on 127.0.0.1. Requires: sudo (suricata), python3.
# Usage: tests/test_suricata_live.sh [kit-root] [port]
set -u
KIT="${1:-$(cd "$(dirname "$0")/.." && pwd)}"
PORT="${2:-0}"   # 0 = pick a free TCP port
WORK=$(mktemp -d)
FAIL=0

if [ "$PORT" = "0" ]; then
  PORT=$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)
fi

# Build a minimal Suricata config in $WORK: default-log-dir must be writable,
# and suricata's rules-file parser rejects a bare scalar appended to the yaml
# doc, so the kit's rules are loaded via the -S flag instead of being
# concatenated into the config.
{
  printf '%%YAML 1.1\n---\n'
  echo 'default-log-dir: '"$WORK"
  echo 'default-route: af-packet'
  cat <<'YAML'
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
YAML
} > "$WORK/suricata.yaml"

RULES="$KIT/detection/litellm_body_parser_confusion.rules"

echo "== 1. rule config test"
if sudo suricata -T -c "$WORK/suricata.yaml" -S "$RULES" -l "$WORK" >/dev/null 2>&1; then
  echo "[ok] rules load cleanly"
else
  echo "[FAIL] suricata -T rejected the rules"
  sudo suricata -T -c "$WORK/suricata.yaml" -S "$RULES" -l "$WORK" 2>&1 | tail -5
  exit 1
fi

echo "== 2. start suricata on lo"
sudo suricata -c "$WORK/suricata.yaml" -S "$RULES" -i lo --pidfile "$WORK/sur.pid" >"$WORK/sur.log" 2>&1 &
SUR=$!
for i in $(seq 1 15); do [ -f "$WORK/sur.pid" ] && break; sleep 1; done
if [ ! -f "$WORK/sur.pid" ]; then echo "[FAIL] suricata did not start"; cat "$WORK/sur.log"; kill $SUR 2>/dev/null; exit 1; fi

echo "== 3. start local echo server on 127.0.0.1:$PORT"
python3 "$KIT/tests/echo_server.py" "$PORT" >"$WORK/srv.log" 2>&1 &
SRV=$!
for i in $(seq 1 10); do
  grep -q "listening on" "$WORK/srv.log" 2>/dev/null && break
  if ! kill -0 $SRV 2>/dev/null; then echo "[FAIL] echo server died:"; cat "$WORK/srv.log"; break; fi
  sleep 0.5
done
if ! grep -q "listening on" "$WORK/srv.log" 2>/dev/null; then
  echo "[FAIL] echo server never started listening"; cat "$WORK/srv.log"
  sudo kill "$(cat "$WORK/sur.pid")" 2>/dev/null; kill $SRV 2>/dev/null
  rm -rf "$WORK"; exit 1
fi

echo "== 4. send raw requests"
python3 "$KIT/tests/send_test_requests.py" "$PORT" || FAIL=1
sleep 3

echo "== 5. stop and collect"
sudo kill "$(cat "$WORK/sur.pid")" 2>/dev/null; wait "$SUR" 2>/dev/null
kill $SRV 2>/dev/null
# eve lands directly in default-log-dir (=$WORK); eve-log is a buffered output,
# so give it a moment to flush after shutdown.
EVE="$WORK/eve.json"
for i in $(seq 1 10); do [ -s "$EVE" ] && break; sleep 0.5; done

python3 - "$EVE" <<'PY' || FAIL=1
import json, sys, collections
seen = collections.Counter()
try:
    lines = open(sys.argv[1])
except FileNotFoundError:
    print("[FAIL] no eve.json produced"); sys.exit(1)
for line in lines:
    e = json.loads(line)
    if e.get("event_type") == "alert":
        seen[e["alert"]["signature_id"]] += 1
expect = {1000001: "plain + mixed-case form CT alerts",
          1000002: "mixed-case CT alert"}
ok = True
for sid, desc in expect.items():
    if seen.get(sid, 0) >= 1:
        print(f"[ok] sid {sid} fired ({desc}) x{seen[sid]}")
    else:
        print(f"[FAIL] sid {sid} never fired ({desc})"); ok = False
print("[info] all sids seen:", dict(seen))
sys.exit(0 if ok else 1)
PY

rm -rf "$WORK"
if [ "$FAIL" -eq 0 ]; then echo "SURICATA LIVE TEST PASS"; else echo "SURICATA LIVE TEST FAIL"; exit 1; fi