#!/usr/bin/env python3
import sys, json
sys.path.insert(0, ".")
from triage import triage, SAMPLES

fails = 0
for label, txt in SAMPLES:
    r = triage(txt)
    print(label, "->", r["band"], r["score"], r["mode"])
    if label.startswith("suspicious") and r["band"] != "high":
        fails += 1
        print("  FAIL: suspicious case not high")
    if label.startswith("benign") and r["band"] == "high":
        fails += 1
        print("  FAIL: benign case flagged high")
print("RESULT:", "PASS" if fails == 0 else f"FAIL ({fails})")
sys.exit(0 if fails == 0 else 1)
