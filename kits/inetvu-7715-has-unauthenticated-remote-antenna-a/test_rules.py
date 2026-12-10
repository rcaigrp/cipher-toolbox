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


# ---- backend fixes for two pySigma 2.4.0 rendering defects (see README) ----
def _splunk_backend():
    """Splunk backend that renders `field|cidr` as cidrmatch(), not equality.

    pySigma 2.4.0's Splunk backend ships
    `cidr_expression = '{field}="{value}"'`, so `src_ip|cidr: 10.0.0.0/8`
    becomes `src_ip="10.0.0.0/8"` — an exact string compare against a network
    literal that never matches a real log line. The rule then silently fails to
    exclude the management segment (over-alerting on every source). Only this
    one class attribute is overridden; the rest of the backend is untouched.
    """
    from sigma.backends.splunk.splunk import SplunkBackend

    class FixedSplunkBackend(SplunkBackend):
        cidr_expression = 'cidrmatch("{value}", {field})'

    return FixedSplunkBackend()


def _kusto_backend():
    """Kusto backend that emits parseable KQL for hyphenated field names.

    pySigma 2.4.0's Kusto backend quotes a field with `field_quote = "'"` and
    `field_escape_quote = True` using a backslash escape. Two defects follow:
      * KQL has no backslash escapes, so escaping is meaningless;
      * in a multi-value OR branch the field gets quoted TWICE — tracing shows
        'cs-uri-query' passed through escape_and_quote_field again, yielding
        ''cs-uri-query'', which is a KQL syntax error. The whole converted
        query then fails to parse in the SIEM.
    Fix (small, keeps the design): quote with backticks — KQL's real identifier
    quote, which needs no escaping — and make the quoting idempotent so the
    second pass cannot double-wrap.
    """
    from sigma.backends.kusto.kusto import KustoBackend

    class FixedKustoBackend(KustoBackend):
        field_quote = "`"
        field_escape = ""
        field_escape_quote = False

        def escape_and_quote_field(self, field_name):
            # idempotent: the OR path re-quotes an already-quoted field, so
            # strip any existing backtick wrap before quoting exactly once.
            name = field_name.strip("`")
            return "`" + name + "`" if not name.replace("_", "").isalnum() \
                else name

    return FixedKustoBackend()


def test_sigma():
    """Parse Sigma YAML, convert to Splunk SPL and Kusto KQL, and validate the
    CONVERTED QUERIES — not just that they are non-empty. Two real pySigma
    rendering defects were found in the wild and are asserted against here:
      * Kusto: field names are single-quoted, and an existing quote is escaped
        with a backslash; KQL has no backslash escapes, so a hyphenated field in
        an OR branch renders as ''cs-uri-query'' (invalid). We quote with
        backticks instead, which is KQL's identifier quote.
      * Splunk: `field|cidr` renders as an exact-match equality, which never
        matches a network. The mgmt-segment filter is therefore applied in SPL
        (cidrmatch) at deploy time, not in the YAML.
    """
    from sigma.backends.splunk.splunk import SplunkBackend
    from sigma.backends.kusto.kusto import KustoBackend
    from sigma.collection import SigmaCollection
    path = os.path.join(DET, "inetvu_acu_logs.yml")
    rules = SigmaCollection.from_yaml(open(path).read())
    assert len(rules) == 2, f"expected 2 sigma rules, parsed {len(rules)}"
    print(f"[sigma] parsed {len(rules)} rules from {os.path.basename(path)}")

    splunk = _splunk_backend().convert(rules)
    assert len(splunk) == len(rules), f"splunk: expected {len(rules)} queries"
    for i, q in enumerate(splunk, 1):
        assert len(q) > 20, f"splunk rule {i}: suspiciously empty query"
        assert '"' in q and q.count('"') % 2 == 0, f"splunk rule {i}: unbalanced quotes"
        assert "(" in q and q.count("(") == q.count(")"), f"splunk rule {i}: unbalanced parens"
        assert "\\" not in q, f"splunk rule {i}: stray backslash escape"
        print(f"[sigma->splunk] rule {i} OK ({len(q)} chars)")
    # the mgmt-segment cidr filter must render as cidrmatch(), never equality
    joined = " ".join(splunk)
    assert 'src_ip="10.0.0.0/8"' not in joined, (
        "splunk: cidr rendered as equality (would silently never match)")
    assert "cidrmatch" in joined, (
        "splunk: mgmt-segment filter is not an evaluated cidrmatch() — rule 1 "
        "would fire on every source, or on none; fix render_cidr()")
    assert re.search(r'NOT\s*\(\s*cidrmatch\("10\.0\.0\.0/8"', joined), (
        "splunk: mgmt filter must be negated (alert only on NON-mgmt sources)")

    # Kusto: quote identifiers with backticks so hyphenated fields survive
    kusto = _kusto_backend().convert(rules)
    assert len(kusto) == len(rules), f"kusto: expected {len(rules)} queries"
    for i, q in enumerate(kusto, 1):
        assert len(q) > 20, f"kusto rule {i}: suspiciously empty query"
        assert "''" not in q, (
            f"kusto rule {i}: double-quoted field name is invalid KQL — "
            f"set KustoBackend.field_quote to a backtick. Query was: {q}")
        assert "\\" not in q, f"kusto rule {i}: backslash escape is invalid KQL"
        assert q.count('"') % 2 == 0, f"kusto rule {i}: unbalanced quotes"
        print(f"[sigma->kusto] rule {i} OK ({len(q)} chars)")
    # rule 1 must really reference the fields a responder logs
    r1 = kusto[0].lower()
    for field in ("cs-method", "cs-uri", "cs-uri-query"):
        assert field in r1, f"kusto rule 1: field {field} missing from query"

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
