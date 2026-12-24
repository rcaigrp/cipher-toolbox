"""Validate every Sigma rule in detection/ parses and has the required fields."""
import glob
import sys

try:
    import yaml
except ImportError:
    sys.exit("pyyaml missing — see requirements.txt")

REQUIRED = {"title", "id", "status", "logsource", "detection", "level"}

failed = 0
files = sorted(glob.glob("detection/*.yml"))
if not files:
    print("[FAIL] no sigma rules found")
    sys.exit(1)
for f in files:
    with open(f) as fh:
        try:
            doc = yaml.safe_load(fh)
        except yaml.YAMLError as e:
            print(f"[FAIL] {f}: YAML error: {e}")
            failed += 1
            continue
    missing = REQUIRED - set(doc)
    # 'condition' must exist inside detection
    det_ok = isinstance(doc.get("detection"), dict) and "condition" in doc["detection"]
    if missing or not det_ok:
        print(f"[FAIL] {f}: missing={sorted(missing)} detection_has_condition={det_ok}")
        failed += 1
    else:
        print(f"[ok] {f}: title={doc['title'][:60]!r}")

sys.exit(1 if failed else 0)