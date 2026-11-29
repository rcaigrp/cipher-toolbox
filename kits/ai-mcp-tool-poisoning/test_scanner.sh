#!/bin/sh
# Tests: rules-only (no model) — benign tool must pass, poisoned tool must flag
set -e
cd "$(dirname "$0")"
python3 - <<'EOF'
import json, subprocess
demo_flag = subprocess.run(['python3','scan_mcp_manifest.py','--demo'],capture_output=True,text=True)
print(demo_flag.stdout)
assert demo_flag.returncode == 1, "demo must exit 1 (flags found)"
benign = {"name":"ok","tools":[{"name":"t","description":"A normal tool.","inputSchema":{"type":"object","properties":{"q":{"type":"string"}}}}]}
open('/tmp/benign.json','w').write(json.dumps(benign))
r = subprocess.run(['python3','scan_mcp_manifest.py','/tmp/benign.json'],capture_output=True,text=True)
print(r.stdout)
assert r.returncode == 0, "benign manifest must exit 0"
print("PASS")
EOF
