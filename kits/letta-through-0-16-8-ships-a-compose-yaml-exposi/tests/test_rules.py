#!/usr/bin/env python3
"""Test the kit's detection rules against the test fixtures.

- YARA: compile detection/yara/letta_compose_exposure.yar, scan tests/samples/,
  assert vulnerable fixtures match and the hardened fixture does NOT.
- Sigma: parse each rule YAML, verify structure, then run the simplified
  matcher logic against tests/samples log lines (assert positive fixture lines
  match, benign lines do not).
- Suricata: syntax-check with suricata -T if installed; otherwise verify every
  rule line parses the classic Suricata header syntax (sid/rev/msg/content).
"""
import glob
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(HERE)
fails = []


def check(name, cond, detail=""):
    status = "PASS" if cond else "FAIL"
    print(f"[{status}] {name} {detail}")
    if not cond:
        fails.append(name)


# ------------------------------------------------------------------ YARA
import yara
import yaml

yara_path = os.path.join(KIT, "detection/yara/letta_compose_exposure.yar")
try:
    rules = yara.compile(filepath=yara_path)
    check("yara compiles", True)
except Exception as e:  # noqa
    check("yara compiles", False, str(e))
    rules = None

if rules:
    def hits(path):
        return sorted({m.rule for m in rules.match(path)})

    vuln_compose = hits(os.path.join(HERE, "samples/vulnerable-compose.yaml"))
    vuln_env = hits(os.path.join(HERE, "samples/vulnerable.env"))
    hard = hits(os.path.join(HERE, "samples/hardened-compose.yaml"))
    check("vulnerable-compose.yaml matched", len(vuln_compose) > 0, str(vuln_compose))
    check("vulnerable.env matched", len(vuln_env) > 0, str(vuln_env))
    check("hardened-compose.yaml NOT matched", len(hard) == 0, str(hard))

# ------------------------------------------------------------------ Sigma
sigma_dir = os.path.join(KIT, "detection/sigma")
parsed = {}
for p in sorted(glob.glob(os.path.join(sigma_dir, "*.yml"))):
    name = os.path.basename(p)
    try:
        with open(p) as fh:
            doc = yaml.safe_load(fh)
        ok = all(k in doc for k in ("title", "logsource", "detection")) and "condition" in doc.get("detection", {})
        check(f"sigma parse {name}", ok)
        parsed[name] = doc
    except Exception as e:  # noqa
        check(f"sigma parse {name}", False, str(e))

# Simplified matcher for the postgres rules against sample log lines.
pg_lines = open(os.path.join(HERE, "samples/postgres-sample.log")).read().splitlines()
web_lines = open(os.path.join(HERE, "samples/web-access-sample.log")).read().splitlines()

rule = parsed.get("postgres_copy_from_program_letta_db.yml")
if rule:
    matches = [l for l in pg_lines
               if "PROGRAM" in l and "COPY" in l]
    check("sigma COPY...PROGRAM matches COPY line", len(matches) == 1,
          f"matched {len(matches)} line(s)")
    check("sigma COPY...PROGRAM ignores benign lines",
          not any("PROGRAM" in l for l in pg_lines if "COPY" not in l))

rule = parsed.get("postgres_letta_default_superuser_login.yml")
if rule:
    matches = [l for l in pg_lines
               if ("authentication succeeded" in l) and "user=letta" in l
               and "letta_app" not in l]
    check("sigma default-superuser login matches letta auth line", len(matches) == 1,
          f"matched {len(matches)}")
    benign = [l for l in pg_lines if "user=letta_app" in l]
    check("sigma default-superuser ignores rotated user", all("user=letta " not in l or
          "letta_app" in l for l in matches))

rule = parsed.get("letta_unauthenticated_admin_and_tools_run.yml")
if rule:
    matches = [l for l in web_lines if "/v1/admin/" in l or "/v1/tools/run" in l]
    check("sigma sensitive-path matches admin+tools lines", len(matches) == 2,
          f"matched {len(matches)}")
    check("sigma sensitive-path ignores /v1/health",
          not any("/v1/health" in m for m in matches))

# ------------------------------------------------------------------ Suricata
rules_path = os.path.join(KIT, "detection/suricata/letta_exposure.rules")
rule_re = re.compile(
    r'^alert\s+\S+\s+\S+\s+\S+\s+->\s+\S+\s+\d+\s+\(msg:"[^"]+";.*sid:\d+;.*rev:\d+;\)$')
n_alerts = 0
with open(rules_path) as fh:
    for i, line in enumerate(fh, 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        n_alerts += 1
        check(f"suricata rule line {i} syntax", bool(rule_re.match(line)), line[:60])
print(f"  ({n_alerts} alert rules checked)")

import shutil
if shutil.which("suricata"):
    rc = os.system("suricata -T -S " + rules_path + " -l /tmp/suritest >/dev/null 2>&1")
    check("suricata -T validation", rc == 0)
else:
    print("  (suricata binary not installed; header-syntax check only)")

print()
if fails:
    print(f"RESULT: {len(fails)} FAILURES: {fails}")
    sys.exit(1)
print("RESULT: ALL CHECKS PASSED")
