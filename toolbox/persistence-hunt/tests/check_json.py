#!/usr/bin/env bash
# check_json.py — verify --json output structure. Usage: check_json.py file root-suffix
import json, sys
d = json.load(open(sys.argv[1]))
assert sum(d["counts"].values()) == len(d["findings"]), "counts mismatch"
assert d["root"].endswith(sys.argv[2]), "wrong root"
print("json ok:", len(d["findings"]), "findings,", sum(d["counts"].values()), "by severity")