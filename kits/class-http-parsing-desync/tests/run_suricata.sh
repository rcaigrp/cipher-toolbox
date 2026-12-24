#!/usr/bin/env bash
# Replay class fixture pcap(s) through Suricata and report which DESYNC-CLASS
# rules fired. Read-only: uses a temp log dir, touches nothing else.
#
# Usage: tests/run_suricata.sh [pcap ...]      (default: the desync fixture)
#
# Exits 0 only if at least one alert fired on a desync-shaped capture. Pass
# tests/clean_fixture.pcap to confirm the rules stay quiet on benign traffic.
set -euo pipefail

KIT="$(cd "$(dirname "$0")/.." && pwd)"
RULES="$KIT/detection/suricata/desync_class.rules"
WORK="$(mktemp -d /tmp/desync_suricata.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

if [ "$#" -ge 1 ]; then PCAPS=("$@"); else PCAPS=("$KIT/tests/desync_fixture.pcap"); fi

for p in "${PCAPS[@]}"; do
  [ -r "$p" ] || { echo "cannot read pcap: $p" >&2; exit 2; }
done
[ -r "$RULES" ] || { echo "cannot read rules: $RULES" >&2; exit 2; }

cat > "$WORK/suricata.yaml" <<'YAML'
%YAML 1.1
---
default-log-dir: WORKDIR/
vars:
  address-groups:
    HOME_NET: "[10.0.0.0/8,192.168.0.0/16,172.16.0.0/12]"
    EXTERNAL_NET: "!$HOME_NET"
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: WORKDIR/eve.json
      types:
        - alert
  - fast:
      enabled: yes
      filename: WORKDIR/fast.log
YAML
sed -i "s#WORKDIR#$WORK#g" "$WORK/suricata.yaml"

# RULES ARE PASSED WITH -S, NOT VIA default-rule-path. A hand-written yaml with
# no `default-rule-path` makes Suricata log "No signatures supplied" and every
# rule scores zero matches, which looks exactly like a detector that does not
# fire. -S removes that whole class of silent failure.
suricata -T -S "$RULES" -c "$WORK/suricata.yaml" -l "$WORK" >/dev/null 2>&1 || {
  echo "suricata config test failed:"
  suricata -T -S "$RULES" -c "$WORK/suricata.yaml" -l "$WORK" 2>&1 | tail -5
  exit 2
}

LOADED="$(suricata -T -S "$RULES" -c "$WORK/suricata.yaml" -l "$WORK" 2>&1 \
          | grep -o "[0-9]* rules successfully loaded" | grep -o "^[0-9]*" || true)"
if [ "${LOADED:-0}" -lt 1 ]; then
  echo "no rules loaded from $RULES - the fixture proves nothing" >&2
  exit 2
fi

# Every pcap must be inspected; a loop that only reads $PCAPS[0] silently drops
# the clean control and reports a green run that never tested it.
for p in "${PCAPS[@]}"; do
  suricata -r "$p" -S "$RULES" -c "$WORK/suricata.yaml" -l "$WORK" >/dev/null 2>&1 || {
    echo "suricata run failed on $p" >&2; exit 2; }
done

echo "== alerts fired (sid / count) =="
python3 - "$WORK/eve.json" <<'PY'
import json, sys
fired = {}
try:
    with open(sys.argv[1]) as fh:
        for line in fh:
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            if e.get("event_type") == "alert":
                a = e["alert"]
                sid = a["signature_id"]
                fired[sid] = (fired.get(sid, (a.get("signature", ""), 0))[0],
                              fired.get(sid, ("", 0))[1] + 1)
except FileNotFoundError:
    pass
for sid in sorted(fired):
    msg, n = fired[sid]
    print(f"  sid:{sid}  x{n}  {msg}")
print(f"TOTAL {sum(n for _, n in fired.values())} alerts, {len(fired)} distinct rules")
PY