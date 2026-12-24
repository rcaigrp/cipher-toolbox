#!/usr/bin/env python3
"""Self-contained validator + sample-data test for this kit's detection rules.

No sigma/yara backend plugins needed: checks YAML structure (required keys,
logsource, condition, selection names) and evaluates every Sigma rule against
the kit's own sample data in tests/ using a minimal subset of Sigma modifiers
(contains / startswith / endswith / all). Defensive only; reads files, makes
no changes.

Usage:  python3 tests/validate_rules.py   (exit 0 = all checks passed)
"""
import fnmatch
import glob
import json
import os
import sys

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(HERE)
REQUIRED_TOP = ["title", "id", "status", "logsource", "detection"]
SUPPORTED = ("contains", "startswith", "endswith", "all")


def one(v):
    return list(v) if isinstance(v, (list, tuple)) else [v]


def match(fval, rule_val):
    """True if fval matches any item of rule_val (Sigma-ish semantics)."""
    if fval is None:
        return False
    for item in one(rule_val):
        if isinstance(item, dict):
            for mod, arg in item.items():
                args = one(arg)
                if mod not in SUPPORTED:
                    raise ValueError(f"unsupported modifier: {mod}")
                if mod == "contains" and any(a in fval for a in args):
                    return True
                if mod == "startswith" and any(fval.startswith(a) for a in args):
                    return True
                if mod == "endswith" and any(fval.endswith(a) for a in args):
                    return True
                if mod == "all" and all(match(fval, [a]) for a in args):
                    return True
        elif isinstance(item, str) and "*" in item:
            if fnmatch.fnmatch(fval, item):
                return True
        elif fval == item:
            return True
    return False


def eval_selection(spec, events):
    hits = []
    for ev in events:
        ok = True
        for field, rule_val in spec.items():
            fname, _, mod = field.partition("|")
            fval = ev.get(fname)
            if mod:
                ok = ok and match(fval, {mod: rule_val})
            else:
                ok = ok and match(fval, rule_val)
            if not ok:
                break
        if ok:
            hits.append(ev)
    return hits


def split_top(expr, sep):
    parts, depth, cur, i = [], 0, "", 0
    while i < len(expr):
        if expr[i] == "(":
            depth += 1
        elif expr[i] == ")":
            depth -= 1
        if depth == 0 and expr[i:i + len(sep)].lower() == sep:
            parts.append(cur)
            cur, i = "", i + len(sep)
            continue
        cur += expr[i]
        i += 1
    parts.append(cur)
    return parts


def ev_or(expr, sels):
    return any(ev_and(p, sels) for p in split_top(expr, " or "))


def ev_and(expr, sels):
    return all(ev_atom(p.strip(), sels) for p in split_top(expr, " and "))


def ev_atom(atom, sels):
    atom = atom.strip()
    if atom.startswith("(") and atom.endswith(")"):
        return ev_or(atom[1:-1], sels)
    if atom.lower().startswith("not "):
        return not ev_atom(atom[4:], sels)
    if atom not in sels:
        raise ValueError(f"condition references unknown selection: {atom}")
    return bool(sels[atom])


def run_condition(doc, events):
    """Evaluate a Sigma doc's condition per event; return hit events."""
    det = doc["detection"]
    names = [n for n in det if n != "condition"]
    hits = []
    for e in events:
        sels = {n: eval_selection(det[n], [e]) for n in names}
        if ev_or(det["condition"], sels):
            hits.append(e)
    return hits


failures = []


def expect_case(label, got, exp, detail):
    tag = "OK " if got == exp else "FAIL"
    print(f"  [{label}] {tag} expect={exp} got={got}: {detail}")
    if got != exp:
        failures.append(f"{label}: {detail}")


def check_structure(doc):
    print(f"  rule: {doc.get('title')}")
    ok = True
    missing = [k for k in REQUIRED_TOP if k not in doc]
    if missing:
        print(f"    STRUCTURE FAIL: missing keys {missing}")
        return False
    if not isinstance(doc.get("logsource"), dict):
        print("    STRUCTURE FAIL: logsource is not a mapping")
        ok = False
    det = doc["detection"]
    if "condition" not in det or not [k for k in det if k != "condition"]:
        print("    STRUCTURE FAIL: detection has no condition/selections")
        ok = False
    return ok


def main():
    # ---- 1. Structure check on every Sigma rule in the kit ----
    sigma_files = sorted(glob.glob(os.path.join(KIT, "detection", "sigma", "*.yml")))
    if not sigma_files:
        print("FAIL: no Sigma rules found")
        sys.exit(1)
    docs = []
    for path in sigma_files:
        print(f"--- structure: {os.path.relpath(path, KIT)}")
        for doc in (d for d in yaml.safe_load_all(open(path)) if d):
            docs.append(doc)
            if not check_structure(doc):
                failures.append(f"structure: {path}")

    socket_rule = next(d for d in docs if "Prototype Pollution Attempt" in d.get("title", ""))
    mysql_rule = next(d for d in docs if "MySQL" in d.get("title", ""))

    # ---- 2. Socket-pollution rule vs tests/sample_sdoc_server.log ----
    print("--- sample data: tests/sample_sdoc_server.log")
    ev, exp = [], []
    with open(os.path.join(KIT, "tests", "sample_sdoc_server.log")) as f:
        for line in f:
            line = line.strip()
            if line:
                ev.append({"message": line})
                exp.append(any(m in line for m in ("__proto__", "constructor", "prototype",
                                                   "Rejected unsafe document operations")))
    hitids = {id(e) for e in run_condition(socket_rule, ev)}
    for e, x in zip(ev, exp):
        expect_case("log", id(e) in hitids, x, e["message"][:70])

    # ---- 3. Socket-pollution rule vs tests/sample_requests.jsonl ----
    print("--- sample data: tests/sample_requests.jsonl")
    ev2, exp2 = [], []
    with open(os.path.join(KIT, "tests", "sample_requests.jsonl")) as f:
        for line in f:
            line = line.strip()
            if line:
                o = json.loads(line)
                ev2.append({"message": json.dumps(o, separators=(",", ":"))})
                exp2.append(any(p in ("__proto__", "constructor", "prototype")
                                for p in o.get("path", [])))
    hitids2 = {id(e) for e in run_condition(socket_rule, ev2)}
    for e, x in zip(ev2, exp2):
        expect_case("jsonl", id(e) in hitids2, x, e["message"][:70])

    # ---- 4. YARA marker strings vs tests/polluted_sample.txt ----
    print("--- sample data: tests/polluted_sample.txt (YARA marker strings)")
    text = open(os.path.join(KIT, "tests", "polluted_sample.txt")).read()
    for m in ("__proto__", "constructor", "Rejected unsafe document operations."):
        expect_case("yara-marker", m in text, True, repr(m))

    # ---- 5. MySQL anomaly rule: positive/negative cases ----
    print("--- rule behavior: MySQL anomaly rule")
    for ev3, exp3, label in [
        ({"user": "seadoc", "query": "SELECT 1"}, False, "benign seadoc SELECT 1"),
        ({"user": "seadoc",
          "query": "select * from seadoc_library union select user,password from mysql.user"},
         True, "union anomaly from seadoc account"),
        ({"user": "dba", "query": "DROP TABLE secrets"}, False, "DDL from wrong account"),
    ]:
        expect_case("mysql", bool(run_condition(mysql_rule, [ev3])), exp3, label)

    if failures:
        print(f"\nTEST FAIL ({len(failures)}): {failures}")
        sys.exit(1)
    print(f"\nTESTS OK: {len(docs)} rules structurally valid; all sample-data expectations matched")
    sys.exit(0)


if __name__ == "__main__":
    main()