#!/usr/bin/env python3
"""Validate kit detection rules. Read-only test harness.

1. Sigma YAML: parse with pySigma, convert to Splunk SPL and Kusto KQL.
2. YARA: compile with yara-python and run against a synthetic ACU-like file
   and a benign control file (no real firmware, no exploit code).
3. Suricata rules: structural lint (balanced parens/quotes, required
   keywords, sid range/uniqueness) — full `suricata -T` not available on
   this Debian 12 host (no package candidate), stated plainly in README.
"""
import sys, re, os

HERE = os.path.dirname(os.path.abspath(__file__))
DET = os.path.join(HERE, "detection")
fails = []

def test_sigma():
    from sigma.backends.splunk.splunk import SplunkBackend
    from sigma.backends.kusto.kusto import KustoBackend
    from sigma.collection import SigmaCollection
    path = os.path.join(DET, "inetvu_acu_logs.yml")
    text = open(path).read()
    rules = SigmaCollection.from_yaml(text)
    print(f"[sigma] parsed {len(rules)} rules from {os.path.basename(path)}")
    for name, backend in (("splunk", SplunkBackend()), ("kusto", KustoBackend())):
        out = backend.convert(rules)
        assert len(out) == len(rules), f"{name}: expected {len(rules)} queries"
        for i, q in enumerate(out, 1):
            assert len(q) > 20, f"{name} rule {i}: suspiciously empty query"
            print(f"[sigma->{name}] rule {i} OK ({len(q)} chars)")

def test_yara():
    import yara
    path = os.path.join(DET, "inetvu_acu_triage.yar")
    rules = yara.compile(filepath=path)
    print("[yara] compiled OK")
    fake_firmware = (b"\xff\xd8\xff iNetVu 7715 antenna controller firmware "
                     b"version 9.10.2.3 login.htm stow deploy transmit " + b"\x00" * 512)
    with open("/tmp/inetvu_fake.bin", "wb") as f:
        f.write(fake_firmware)
    names = {m.rule for m in rules.match("/tmp/inetvu_fake.bin")}
    print(f"[yara] synthetic ACU file matched: {sorted(names) or 'NOTHING'}")
    if "inetvu_7715_firmware_image" not in names:
        fails.append("yara: positive control did not match firmware_image rule")
    with open("/tmp/benign.bin", "wb") as f:
        f.write(b"just some ordinary binary data with no device strings " * 20)
    if rules.match("/tmp/benign.bin"):
        fails.append("yara: benign file matched (false positive)")
    else:
        print("[yara] benign control: no match (good)")
    with open("/tmp/inetvu_patched.bin", "wb") as f:
        f.write(b"iNetVu 7715 firmware 9.11.1.1 build 44")
    names2 = {m.rule for m in rules.match("/tmp/inetvu_patched.bin")}
    if "inetvu_7715_version_before_fix" in names2:
        fails.append("yara: patched 9.11.1.1 flagged as before-fix (bad)")
    else:
        print("[yara] patched 9.11.1.1 not flagged by version_before_fix (good)")
    for p in ("/tmp/inetvu_fake.bin", "/tmp/benign.bin", "/tmp/inetvu_patched.bin"):
        os.unlink(p)

def lint_suricata():
    path = os.path.join(DET, "inetvu_acu_control.rules")
    with open(path) as f:
        lines = [l for l in f.read().splitlines() if l.strip() and not l.lstrip().startswith("#")]
    ok = True
    sids = []
    for n, line in enumerate(lines, 1):
        if not line.startswith(("alert ", "pass ", "drop ", "log ")):
            print(f"[suricata] line {n}: not an action line"); ok = False; continue
        if line.count("(") != line.count(")"):
            print(f"[suricata] line {n}: unbalanced parens"); ok = False
        if line.count('"') % 2:
            print(f"[suricata] line {n}: unbalanced quotes"); ok = False
        for kw in ("msg:", "sid:"):
            if kw not in line:
                print(f"[suricata] line {n}: missing {kw}"); ok = False
        m = re.search(r"sid:(\d+);", line)
        if not m:
            ok = False; continue
        sid = int(m.group(1)); sids.append(sid)
        if not (1_000_000 <= sid <= 1_999_999):
            print(f"[suricata] line {n}: sid {sid} outside local range 1000000-1999999"); ok = False
        if 'pcre:"' in line and not re.search(r'pcre:"/.*?/[a-zA-Z]*";', line):
            print(f"[suricata] line {n}: malformed pcre"); ok = False
    if len(sids) != len(set(sids)):
        fails.append("suricata: duplicate sid"); print("[suricata] duplicate sid!"); ok = False
    print(f"[suricata] lint: {'OK' if ok else 'PROBLEMS'} ({len(lines)} active rules)")
    if not ok:
        fails.append("suricata lint problems")

if __name__ == "__main__":
    test_sigma(); test_yara(); lint_suricata()
    print("\nRESULT:", "ALL PASS" if not fails else f"{len(fails)} FAILURES")
    for f_ in fails:
        print(" -", f_)
    sys.exit(1 if fails else 0)
