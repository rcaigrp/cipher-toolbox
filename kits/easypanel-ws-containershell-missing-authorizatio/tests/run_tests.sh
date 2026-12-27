#!/usr/bin/env bash
# Test for the Easypanel CVE-2026-160307 kit. Runs on this machine only.
# Checks: python/bash syntax, Sigma YAML validity + pySigma/Sigma conversion if the
# tools are installed, YARA compile + match on a synthetic fixture, Suricata rule
# syntax via `suricata -T`, and both scripts in dry-run (plus check_exposure.py's
# version/probe helpers against a temporary Easypanel fixture that is removed at the end).
set -uo pipefail
export PYTHONDONTWRITEBYTECODE=1
KIT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$KIT"
pass=0; fail=0
ok(){ echo "PASS  $1"; pass=$((pass+1)); }
no(){ echo "FAIL  $1"; fail=$((fail+1)); }

# --- syntax ---
python3 -c "import ast;ast.parse(open('check_exposure.py').read());ast.parse(open('mitigate.py').read())" \
  && ok "python syntax (check_exposure.py, mitigate.py)" || no "python syntax"
bash -n mitigate.sh && ok "bash syntax (mitigate.sh)" || no "bash syntax"

# --- Sigma YAML ---
if python3 -c "import yaml,sys; list(yaml.safe_load_all(open('detection/sigma_cve_2026_160307_easypanel_docker_exec.yml')))" 2>/dev/null; then
  ok "sigma rules parse as YAML"
  n=$(python3 -c "import yaml;print(len(list(yaml.safe_load_all(open('detection/sigma_cve_2026_160307_easypanel_docker_exec.yml')))))")
  [ "$n" -ge 3 ] && ok "sigma document count = $n (>=3)" || no "sigma document count = $n"
else
  echo "SKIP  sigma YAML parse (PyYAML not in this interpreter)"
fi
# Sigma: validate structure with PyYAML, and try a real conversion when a backend exists
if python3 -c "import yaml" 2>/dev/null || .venv/bin/python -c "import yaml" 2>/dev/null; then
  py=$(command -v python3); [ -x .venv/bin/python ] && py=.venv/bin/python
  if sigma list targets 2>/dev/null | grep -qi lucene; then
    tgt=lucene
  elif sigma list targets 2>/dev/null | grep -qi elastic; then
    tgt=elasticsearch
  else
    tgt=""
  fi
  if [ -n "$tgt" ]; then
    sigma convert -t "$tgt" --without-pipeline -r detection/sigma_cve_2026_160307_easypanel_docker_exec.yml >/dev/null 2>&1 \
      && ok "sigma-cli converts rules to $tgt" || no "sigma-cli converts rules to $tgt"
  else
    echo "SKIP  sigma-cli convert (no query backend plugin installed in this venv)"
  fi
  $py - <<'PY'
import yaml, sys
rules = list(yaml.safe_load_all(open('detection/sigma_cve_2026_160307_easypanel_docker_exec.yml')))
need = {'title','id','status','logsource','detection','level'}
bad = []
for i, r in enumerate(rules, 1):
    missing = need - set(r or {})
    if missing:
        bad.append('rule %d missing %s' % (i, sorted(missing)))
    det = (r or {}).get('detection') or {}
    if not any(k in det for k in ('condition',)) and 'condition' not in det:
        bad.append('rule %d has no condition' % i)
    ls = (r or {}).get('logsource') or {}
    if not ls.get('category'):
        bad.append('rule %d has no logsource.category' % i)
if bad:
    print('  sigma structural problems: %s' % '; '.join(bad)); sys.exit(1)
print('  sigma structural check ok for %d rules' % len(rules))
PY
  [ $? -eq 0 ] && ok "sigma rules structurally valid (title/id/logsource/detection/level)" || no "sigma rules structurally valid"
else
  echo "SKIP  sigma structural check (PyYAML missing)"
fi

# --- YARA ---
if command -v yara >/dev/null 2>&1; then
  yara detection/easypanel_ws_containershell.yar detection/testdata >/dev/null 2>&1 \
    && ok "yara compiles against testdata" || no "yara compiles against testdata"
  yara detection/easypanel_ws_containershell.yar detection/testdata 2>/dev/null | grep -q Easypanel_ContainerShell_WS_Request_Line \
    && ok "yara matches WS request-line fixture" || no "yara matches WS request-line fixture"
  yara detection/easypanel_ws_containershell.yar detection/testdata 2>/dev/null | grep -q Easypanel_Host_Exec_Argv_Shape \
    && ok "yara matches argv-shape fixture" || no "yara matches argv-shape fixture"
else
  echo "SKIP  yara (not installed)"
fi

# --- Suricata ---
if command -v suricata >/dev/null 2>&1; then
  tmpd=$(mktemp -d); mkdir -p "$tmpd/rules" "$tmpd/logs"
  cp detection/suricata_easypanel_containershell.rules "$tmpd/rules/"
  cat > "$tmpd/suricata.yaml" <<'YAML'
%YAML 1.1
---
default-log-dir: logs/
vars:
  address-groups:
    HOME_NET: "[192.168.1.0/24]"
    EXTERNAL_NET: "!$HOME_NET"
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
YAML
  ( cd "$tmpd" && suricata -T -c suricata.yaml -S rules/suricata_easypanel_containershell.rules --runmode=single -v ) > "$tmpd/test.log" 2>&1
  rc=$?
  if [ $rc -eq 0 ]; then ok "suricata -T accepts the rules"; else no "suricata -T (rc=$rc): $(grep -iE 'error|invalid' "$tmpd/test.log" | head -3)"; fi
  rm -rf "$tmpd"
else
  echo "SKIP  suricata -T (not installed)"
fi

# --- dry runs ---
out=$(./mitigate.sh 2>&1); rc=$?
[ $rc -eq 0 ] && grep -q "DRY-RUN" <<<"$out" && ok "mitigate.sh dry-run exit 0 and prints DRY-RUN" || no "mitigate.sh dry-run (rc=$rc)"
grep -q "Dry-run only. No files" <<<"$out" && ok "mitigate.sh states nothing was changed" || no "mitigate.sh dry-run summary line"
outj=$(./mitigate.sh --json 2>&1); rcj=$?
[ $rcj -eq 0 ] && jq -e '.mode=="dry-run" and (.actions|length==6)' <<<"$outj" >/dev/null \
  && ok "mitigate.sh --json emits 6-action dry-run plan" || no "mitigate.sh --json (rc=$rcj)"

outc=$(python3 check_exposure.py 2>&1); rcc=$?
if [ $rcc -eq 0 ] || [ $rcc -eq 1 ]; then
  grep -q "VERDICT:" <<<"$outc" && ok "check_exposure.py exits $rcc and prints a verdict" || no "check_exposure.py verdict"
else
  no "check_exposure.py unexpected exit $rcc"
fi

# --- fixture test of the exposure-check helpers (temp fixture, removed at the end) ---
fix=$(mktemp -d)
mkdir -p "$fix/bin"
printf '#!/bin/sh\necho "easypanel 2.30.0"\n' > "$fix/bin/easypanel"; chmod +x "$fix/bin/easypanel"
python3 - "$fix" <<'PY' > "$fix/listener.log" 2>&1 &
import http.server, socketserver, sys
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(401); self.end_headers(); self.wfile.write(b"unauthorized")
    def log_message(self, *a): pass
socketserver.TCPServer(("127.0.0.1", 3000), H).serve_forever()
PY
lp=$!; sleep 1
res=$(python3 - "$fix" <<'PY'
import importlib.util, sys, json
spec = importlib.util.spec_from_file_location("ce", "check_exposure.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
b = sys.argv[1] + "/bin/easypanel"
ver, _ = m.panel_version(b)
probe = m.probe_endpoint(3000)
print(json.dumps({"bin": bool(m.find_binary()), "ver": ver, "status": probe.get("status"), "unauth": probe.get("reachable_unauthenticated")}))
PY
)
kill "$lp" 2>/dev/null; wait "$lp" 2>/dev/null
if grep -q '"ver": "2.30.0"' <<<"$res" && grep -q '"status": 401' <<<"$res" && grep -q '"unauth": false' <<<"$res"; then
  ok "check_exposure helpers: version parsed, probe classified 401 as not-unauthenticated ($res)"
else
  no "check_exposure helpers fixture ($res)"
fi
rm -rf "$fix"

rm -rf "$KIT/__pycache__" "$KIT/detection/__pycache__"
echo
echo "passed=$pass failed=$fail"
[ "$fail" -eq 0 ]
