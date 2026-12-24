#!/usr/bin/env python3
"""Tests for mailauth_check.py — fully offline.

Pure-function tests for SPF/DMARC/DKIM/posture evaluation plus wire-level
round-trips of the DNS query builder and response parser using synthetic
packets (no network, no real domains).
"""
import struct
import sys
import unittest

import mailauth_check as mc

# --- synthetic DNS helpers (fictional domain "example.invalid") ------------


def synth_response(name, qtype, rdatas, rcode=0, qid=0xABCD):
    """Build a plausible DNS response packet for one name/type.

    rdatas: list of strings. For TXT they become one char-string each;
    for MX, strings are host names; for CAA, strings are 'tag value'.
    Pass qid=<the query's id> when the packet must survive dns_query's
    id-match check (dns_query uses a random qid, not this default).
    """
    # question section
    q = mc.encode_qname(name) + struct.pack(">HH", qtype, 1)
    # anchor section: build rdata, then answer record
    anchor = b""
    answers = b""
    for rd in rdatas:
        if qtype == mc.QTYPE["TXT"]:
            payload = bytes([len(rd)]) + rd.encode()
        elif qtype == mc.QTYPE["MX"]:
            payload = struct.pack(">H", 10) + mc.encode_qname(rd)
        elif qtype == mc.QTYPE["CAA"]:
            tag, _, value = rd.partition(" ")
            payload = bytes([0]) + bytes([len(tag)]) + tag.encode() + value.encode()
        else:
            payload = rd.encode()
        rec = (mc.encode_qname(name)
               + struct.pack(">HHIH", qtype, 1, 300, len(payload)) + payload)
        answers += rec
    header = struct.pack(">HHHHHH", qid, 0x8180 | rcode, 1, len(rdatas), 0, 0)
    return header + q + answers


class WireTests(unittest.TestCase):
    def test_encode_qname(self):
        self.assertEqual(mc.encode_qname("example.com"),
                         b"\x07example\x03com\x00")
        self.assertEqual(mc.encode_qname("example.com."),
                         b"\x07example\x03com\x00")

    def test_build_query_roundtrip(self):
        pkt = mc.build_query("mail.example.com", "TXT", qid=0x1234)
        self.assertEqual(pkt[:2], b"\x12\x34")
        self.assertIn(b"\x04mail", pkt)
        self.assertIn(struct.pack(">HH", mc.QTYPE["TXT"], 1), pkt)

    def test_parse_txt_response(self):
        pkt = synth_response("example.com", mc.QTYPE["TXT"],
                             ["v=spf1 -all", "hello"])
        resp = mc.parse_response(pkt)
        self.assertEqual(resp["rcode"], 0)
        self.assertEqual(len(resp["answers"]), 2)
        self.assertEqual(resp["answers"][0]["rdata"], "v=spf1 -all")

    def test_parse_nxdomain(self):
        pkt = synth_response("_dmarc.example.com", mc.QTYPE["TXT"], [],
                             rcode=3)
        resp = mc.parse_response(pkt)
        self.assertEqual(resp["rcode"], 3)
        self.assertEqual(resp["answers"], [])

    def test_parse_mx_and_caa(self):
        pkt = synth_response("example.com", mc.QTYPE["MX"], ["mail.example.com"])
        resp = mc.parse_response(pkt)
        self.assertEqual(resp["answers"][0]["rdata"],
                         {"preference": 10, "host": "mail.example.com"})
        pkt = synth_response("example.com", mc.QTYPE["CAA"],
                             ["issue letsencrypt.org"])
        resp = mc.parse_response(pkt)
        self.assertEqual(resp["answers"][0]["rdata"]["tag"], "issue")


class SpfTests(unittest.TestCase):
    def test_missing_spf(self):
        f, info = mc.evaluate_spf(["some other txt"], True)
        self.assertEqual(f, [])  # absence handled by caller
        self.assertEqual(info["all_mechanism"], None)

    def test_good_spf(self):
        f, info = mc.evaluate_spf(["v=spf1 include:_spf.example.org -all"], True)
        self.assertEqual(f, [])
        self.assertEqual(info["all_mechanism"], "-all")

    def test_plus_all_is_high(self):
        f, _ = mc.evaluate_spf(["v=spf1 +all"], True)
        codes = {x["code"] for x in f}
        self.assertIn("SPF_ALLOW_ALL", codes)
        self.assertTrue(any(x["severity"] == mc.HIGH for x in f))

    def test_softfail_only(self):
        f, info = mc.evaluate_spf(["v=spf1 ~all"], True)
        self.assertEqual([x["code"] for x in f], ["SPF_SOFTFAIL_ONLY"])
        self.assertEqual(info["all_mechanism"], "~all")

    def test_multiple_records_high(self):
        f, _ = mc.evaluate_spf(
            ["v=spf1 include:a -all", "v=spf1 include:b -all"], True)
        self.assertIn("SPF_MULTIPLE_RECORDS", {x["code"] for x in f})
        self.assertTrue(any(x["severity"] == mc.HIGH for x in f))

    def test_lookup_budget(self):
        rec = "v=spf1 include:a1 include:a2 include:a3 include:a4 include:a5 " \
              "include:a6 include:a7 include:a8 include:a9 include:a10 include:a11 -all"
        f, info = mc.evaluate_spf([rec], True)
        self.assertIn("SPF_LOOKUP_BUDGET", {x["code"] for x in f})
        self.assertEqual(info["lookups_declared"], 11)

    def test_budget_counts_a_and_mx(self):
        # RFC 7208: a, mx, exists, redirect, include each count as a lookup
        f, info = mc.evaluate_spf(["v=spf1 mx a include:x -all"], True)
        self.assertEqual(info["lookups_declared"], 3)


class DmarcTests(unittest.TestCase):
    def test_good(self):
        f, info = mc.evaluate_dmarc(
            ["v=DMARC1; p=reject; rua=mailto:dmarc@example.org; pct=100"])
        self.assertEqual(f, [])
        self.assertEqual(info["policy"], "reject")
        self.assertEqual(info["rua"], "dmarc@example.org")
        self.assertEqual(info["pct"], 100)

    def test_none_policy_medium(self):
        f, info = mc.evaluate_dmarc(["v=DMARC1; p=none; rua=mailto:d@example.org"])
        self.assertEqual([x["code"] for x in f], ["DMARC_POLICY_NONE"])
        self.assertEqual(f[0]["severity"], mc.MED)

    def test_no_policy_high(self):
        f, _ = mc.evaluate_dmarc(["v=DMARC1"])
        self.assertIn("DMARC_NO_POLICY", {x["code"] for x in f})

    def test_no_rua_low(self):
        f, info = mc.evaluate_dmarc(["v=DMARC1; p=reject"])
        self.assertEqual([x["code"] for x in f], ["DMARC_NO_RUA"])
        self.assertEqual(f[0]["severity"], mc.LOW)


class DkimTests(unittest.TestCase):
    def test_found(self):
        f, info = mc.evaluate_dkim(["v=DKIM1; k=rsa; p=AAA"], ["default"])
        self.assertEqual(f, [])
        self.assertEqual(len(info["present"]), 1)

    def test_not_found_is_low_and_worded_carefully(self):
        f, info = mc.evaluate_dkim([], ["default", "google"])
        self.assertEqual([x["code"] for x in f],
                         ["DKIM_NOT_FOUND_COMMON_SELECTORS"])
        self.assertEqual(f[0]["severity"], mc.LOW)
        self.assertIn("NOT proof", f[0]["detail"])


class DomainResultTests(unittest.TestCase):
    def base(self, **kw):
        dns = {"root_txt": ["v=spf1 -all"], "dmarc_txt": ["v=DMARC1; p=reject; rua=mailto:d@x.org"],
               "dkim_txt": ["v=DKIM1; p=AAA"], "selectors_checked": ["default"],
               "caa": [{"flags": 0, "tag": "issue", "value": "letsencrypt.org"}],
               "mx_count": 2}
        dns.update(kw)
        return mc.evaluate_domain_result("example.com", dns)

    def test_good_posture_no_findings(self):
        r = self.base()
        self.assertEqual(r["findings"], [])
        self.assertEqual(mc.posture_grade(r), "GOOD")

    def test_no_spf_no_dmarc_is_worst(self):
        r = self.base(root_txt=["unrelated txt"], dmarc_txt=[],
                      dkim_txt=[])
        codes = {f["code"] for f in r["findings"]}
        self.assertIn("SPF_MISSING", codes)
        self.assertIn("DMARC_MISSING", codes)
        self.assertIn("SPOOF_FULL_EXPOSURE", codes)
        self.assertEqual(mc.posture_grade(r), "WEAK")

    def test_none_policy_not_good(self):
        r = self.base(dmarc_txt=["v=DMARC1; p=none"])
        self.assertEqual(mc.posture_grade(r), "WEAK")

    def test_findings_sorted_by_severity(self):
        r = self.base(dmarc_txt=["v=DMARC1; p=none"])
        r["findings"].append(mc.finding(mc.LOW, "X_LOW", "low"))
        r["findings"].append(mc.finding(mc.HIGH, "X_HIGH", "high"))
        r = mc.evaluate_domain_result("example.com", {
            "root_txt": ["v=spf1 +all"], "dmarc_txt": ["v=DMARC1; p=none"],
            "dkim_txt": [], "selectors_checked": [], "caa": [], "mx_count": 0})
        sevs = [f["severity"] for f in r["findings"]]
        self.assertEqual(sevs, sorted(sevs, key=lambda s: {mc.HIGH: 0, mc.MED: 1, mc.LOW: 2}[s]))


class RegressionTests(unittest.TestCase):
    """Regressions found in review — each one silently broke a shipped behaviour."""

    # --- --domains-file must strip trailing "# ..." comments, not keep them ----
    def test_domains_file_strips_trailing_comment(self):
        """Runs main()'s real --domains-file path with the network stubbed out,
        so this tests the shipped parsing code and not a copy of it."""
        import io, os, tempfile

        seen = []

        def fake_collect_dns(domain, resolvers, timeout, selectors):
            seen.append(domain)
            return {"root_txt": ["v=spf1 -all"],
                    "dmarc_txt": ["v=DMARC1; p=reject; rua=mailto:d@x.org"],
                    "dkim_txt": [], "selectors_checked": [],
                    "caa": [], "mx_count": 0}

        fd, path = tempfile.mkstemp(suffix=".txt")
        with os.fdopen(fd, "w") as fh:
            fh.write("# fleet list\nexample.com\n\ngithub.com  # inline comment\n")
        real, real_out = mc.collect_dns, sys.stdout
        mc.collect_dns = fake_collect_dns
        sys.stdout = io.StringIO()          # keep main()'s JSON out of the report
        try:
            rc = mc.main(["--domains-file", path, "--json"])
        finally:
            mc.collect_dns, sys.stdout = real, real_out
            os.unlink(path)
        self.assertEqual(rc, 0)
        self.assertEqual(seen, ["example.com", "github.com"])

    # --- dns_query must fall past a SERVFAIL resolver to the next one ---------
    def test_dns_query_retries_past_servfail_resolver(self):
        """First resolver SERVFAILs (as this box's 100.100.100.100 does); the
        second answers. The audit must succeed, not fail closed on resolver #1."""
        good = synth_response("example.com", mc.QTYPE["TXT"], ["v=spf1 -all"])
        servfail = synth_response("example.com", mc.QTYPE["TXT"], [], rcode=2)

        class FakeSock:
            """Echoes the query's id back, the way a real resolver does."""
            def __init__(self):
                self.n = 0
                self.qid = 0xABCD
            def settimeout(self, t):
                pass
            def sendto(self, data, addr):
                self.qid = struct.unpack(">H", data[:2])[0]
            def recvfrom(self, n):
                pkt = servfail if self.n == 0 else good
                self.n += 1
                q = struct.pack(">H", self.qid)
                return (q + pkt[2:], ("1.2.3.4", 53))

        resp = mc.dns_query("example.com", "TXT",
                            [("240.0.0.1", 53), ("1.1.1.1", 53)], sock=FakeSock())
        self.assertEqual(resp["rcode"], 0)
        self.assertEqual(resp["answers"][0]["rdata"], "v=spf1 -all")

    def test_dns_query_fails_closed_when_all_resolvers_servfail(self):
        servfail = synth_response("example.com", mc.QTYPE["TXT"], [], rcode=2)

        class DeadSock:
            def __init__(self):
                self.qid = 0xABCD
            def settimeout(self, t):
                pass
            def sendto(self, data, addr):
                self.qid = struct.unpack(">H", data[:2])[0]
            def recvfrom(self, n):
                return (struct.pack(">H", self.qid) + servfail[2:],
                        ("1.2.3.4", 53))

        with self.assertRaises(RuntimeError):
            mc.dns_query("example.com", "TXT",
                         [("240.0.0.1", 53), ("1.1.1.1", 53)], sock=DeadSock())

    # --- a bad --resolver must fail closed with exit 2, not a traceback -------
    def test_bad_resolver_raises_valueerror_not_traceback(self):
        with self.assertRaises(ValueError):
            mc.read_resolvers("1.1.1.1:abc")

    def test_resolver_without_port_is_host_only(self):
        self.assertEqual(mc.read_resolvers("1.1.1.1"), [("1.1.1.1", 53)])

    def test_resolver_port_out_of_range(self):
        with self.assertRaises(ValueError):
            mc.read_resolvers("1.1.1.1:99999")


if __name__ == "__main__":
    unittest.main(verbosity=2)