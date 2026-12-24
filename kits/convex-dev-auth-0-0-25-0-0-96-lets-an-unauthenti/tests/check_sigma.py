import re
import sys

import yaml

EXPECTED = {
    "title": str,
    "id": str,
    "status": str,
    "description": str,
    "logsource": dict,
    "detection": dict,
}

def check(path: str) -> list[str]:
    errors = []
    try:
        with open(path, "r", encoding="utf-8") as f:
            doc = yaml.safe_load(f)
    except yaml.YAMLError as e:
        return [f"YAML parse error: {e}"]
    if not isinstance(doc, dict):
        return ["top level is not a mapping"]
    for key, typ in EXPECTED.items():
        if key not in doc:
            errors.append(f"missing required field: {key}")
        elif not isinstance(doc[key], typ):
            errors.append(f"field {key!r} has wrong type (expected {typ.__name__})")
    if "id" in doc and doc["id"]:
        if not re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", str(doc["id"])):
            errors.append(f"id {doc['id']!r} is not a UUID")
    det = doc.get("detection")
    if isinstance(det, dict):
        if "condition" not in det:
            errors.append("detection has no 'condition'")
    return errors

def main() -> int:
    if len(sys.argv) < 2:
        print("usage: check_sigma.py FILE.yml [FILE.yml ...]", file=sys.stderr)
        return 2
    rc = 0
    for path in sys.argv[1:]:
        errs = check(path)
        if errs:
            rc = 1
            for e in errs:
                print(f"FAIL {path}: {e}")
        else:
            print(f"OK   {path}")
    return rc

if __name__ == "__main__":
    sys.exit(main())
