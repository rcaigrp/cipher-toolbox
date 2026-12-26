#!/usr/bin/env bash
# tests/test_rules_e2e.sh — END-TO-END check that detection/suricata/
# cve-2026-160205.rules actually ALERT on the traffic they claim to see.
#
# tests/test_rules.sh only proves the rules PARSE (suricata -T). This one
# feeds them real HTTP and asserts the expected sids fire, and that a benign
# request does not.
#
# Everything stays on 127.0.0.1: a throwaway HTTP server
# (tests/fixture_http_server.py) serves fixed inert strings, tcpdump records
# the loopback conversation, and Suricata replays that pcap. No outbound
# connections, no sensor, no real interface traffic.
#
#   tests/test_rules_e2e.sh
#
# Needs: suricata >= 7 (pcap replay + eve-log), python3, tcpdump. Capturing
# loopback needs packet-capture rights: the script uses `sudo -n tcpdump`
# when not already root and SKIPs (exit 2) if that is unavailable.
# Exit 0 = every expected sid matched and the benign control did not,
#        2 = a dependency is missing (SKIP).
set -u

KIT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RULES="$KIT/detection/suricata/cve-2026-160205.rules"
FIXTURE="$KIT/tests/fixture_http_server.py"
PY="${PYTHON:-$(command -v python3 || true)}"
PCAP="$KIT/tests/_loopback_traffic.pcap"     # written next to the kit, then removed

for dep in suricata tcpdump; do
  command -v "$dep" >/dev/null 2>&1 || { echo "SKIP: $dep not installed"; exit 2; }
done
[ -z "$PY" ] && { echo "SKIP: python3 not installed"; exit 2; }
if [ "$(id -u)" -ne 0 ] && ! sudo -n tcpdump -D >/dev/null 2>&1; then
  echo "SKIP: no passwordless capture rights for tcpdump (sudo -n)"; exit 2
fi
[ -f "$FIXTURE" ] || { echo "SKIP: fixture $FIXTURE missing"; exit 2; }

TMP="$(mktemp -d)"
cleanup() { rm -rf "$TMP" "$PCAP"; pkill -f "fixture_http_server.py $PORT" >/dev/null 2>&1 || true; }
PORT=39999
trap cleanup EXIT

# 127.0.0.0/8 sits in HOME_NET so the $EXTERNAL_NET -> $HOME_NET rules apply to
# loopback traffic. No real host is addressed.
cat > "$TMP/suricata.yaml" <<'YAML'
%YAML 1.1
---
default-log-dir: TMPDIR/logs
stats:
  enabled: no
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: logs/eve.json
      types:
        - alert
default-rule-path: TMPDIR
rule-files:
  - rules.rules
classification-file: /etc/suricata/classification.config
reference-config-file: /etc/suricata/reference.config
vars:
  address-groups:
    HOME_NET: "[127.0.0.0/8,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]"
    EXTERNAL_NET: "!$HOME_NET"
YAML
sed -i "s|TMPDIR|$TMP|g" "$TMP/suricata.yaml"
cp "$RULES" "$TMP/rules.rules"

# ---------------------------------------------------------------------------
# 1. capture a real loopback HTTP conversation with the localhost fixture
# ---------------------------------------------------------------------------
cat > "$TMP/fixture_driver.py" <<PY
import os, signal, socket, subprocess, sys, time
PY
cat >> "$TMP/fixture_driver.py" <<PY
FIXTURE = "$FIXTURE"
PORT = $PORT
PCAP = "$PCAP"
PY
cat >> "$TMP/fixture_driver.py" <<'PY'
import signal

# (request, expect) — the benign one is the negative control
REQUESTS = [
    b"POST /run/advanced_script HTTP/1.1\r\nHost: 127.0.0.1\r\n"
    b"Content-Type: application/json\r\nContent-Length: 43\r\n\r\n"
    b'{"data":["__class__","__globals__"],"fn":"run"}',
    b"POST /queue/join HTTP/1.1\r\nHost: 127.0.0.1\r\n"
    b"Content-Type: application/json\r\nContent-Length: 53\r\n\r\n"
    b'{"data":["__class__","__globals__","__builtins__"]}x',
    b"GET /config HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: application/json\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/html\r\n\r\n",
    b"GET /benign HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
]


def wait_listening(proc):
    for _ in range(60):                       # wait until the port is listening
        out = subprocess.run(["ss", "-ltn", f"sport = :{PORT}"],
                             capture_output=True, text=True).stdout
        if f":{PORT}" in out:
            return True
        if proc.poll() is not None:
            return False
        time.sleep(0.05)
    return False


def one(payload):
    s = socket.create_connection(("127.0.0.1", PORT), timeout=3)
    s.sendall(payload)
    s.settimeout(3)
    try:
        s.recv(512)
    except OSError:
        pass
    s.close()


# capture on loopback with tcpdump. Needs packet-capture rights, so run it
# with sudo -n if we are not root already (the test is loopback-only).
sudo = [] if os.geteuid() == 0 else ["sudo", "-n"]
cap = subprocess.Popen(
    sudo + ["tcpdump", "-n", "-U", "-i", "lo", "-c", "40", "-w", PCAP],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(1.0)

srv = subprocess.Popen([sys.executable, FIXTURE, str(PORT)],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
if not wait_listening(srv):
    raise SystemExit("fixture never started listening")

for payload in REQUESTS:
    one(payload)
    time.sleep(0.25)

time.sleep(0.5)
try:
    srv.kill()
except Exception:
    pass
time.sleep(0.3)
cap.send_signal(signal.SIGINT)
try:
    cap.wait(timeout=10)
except subprocess.TimeoutExpired:
    cap.kill()
    cap.wait()
print(f"captured {len(REQUESTS)} loopback requests -> {PCAP}")
PY

echo "==> capturing loopback conversation (fixture on 127.0.0.1:$PORT)"
rm -f "$PCAP"
"$PY" "$TMP/fixture_driver.py" || { echo "FAIL: capture step"; exit 1; }
[ -s "$PCAP" ] || { echo "FAIL: no pcap written"; exit 1; }

# ---------------------------------------------------------------------------
# 2. replay it through suricata and check the alerts
# ---------------------------------------------------------------------------
echo "==> replaying pcap through suricata"
# -k none: loopback checksums are not verified by the kernel on lo, so
# tcpdump records them unchecked; skip the check so the rules still run.
suricata -k none -r "$PCAP" -c "$TMP/suricata.yaml" -l "$TMP" > "$TMP/suricata.out" 2>&1
rc=$?
if [ $rc -ne 0 ]; then
  echo "FAIL: suricata exited $rc"; tail -20 "$TMP/suricata.out"; exit 1
fi
if [ ! -s "$TMP/logs/eve.json" ]; then
  echo "FAIL: suricata logged no alerts at all"
  grep -iE "detect:|pcap:|error" "$TMP/suricata.out" | head
  exit 1
fi

echo "==> alerts seen:"
"$PY" - "$TMP/logs/eve.json" <<'PY'
import json, sys
sids, msgs = set(), []
with open(sys.argv[1]) as fh:
    for line in fh:
        try: rec = json.loads(line)
        except Exception: continue
        if rec.get("event_type") != "alert": continue
        a = rec["alert"]
        sids.add(a["signature_id"])
        msgs.append(f'  sid {a["signature_id"]}: {a["signature"]}')
print("\n".join(msgs) or "  (none)")

expected = {20260205, 20260206, 20260208, 20260209}
missing = expected - sids
bad = 0
if missing:
    print(f"FAIL: signatures that never fired: {sorted(missing)}"); bad = 1
if 20260207 in sids:
    print("FAIL: 20260207 fired on the benign control (over-broad)"); bad = 1
if not bad:
    print("OK: all 4 signatures fired on their traffic; benign control clean")
sys.exit(bad)
PY
verdict=$?
echo "test_rules_e2e exit=$verdict"
exit $verdict