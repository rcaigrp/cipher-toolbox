#!/usr/bin/env python3
"""Tests for eml_triage.py — builds synthetic phishing/clean .eml files and
asserts the verdicts and signal classes. Standard library only."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "eml_triage.py")
SAMPLES = os.path.join(HERE, "test_data")

PHISHING_EML = """\
Received: from mail.evil-collect.test (unknown [198.51.100.66])
\tby mx.example.test with ESMTP id 1A2B3C
\tfor <victim@example.test>; Tue, 08 Dec 2026 22:10:00 +0000
Authentication-Results: mx.example.test;
\tspf=fail (198.51.100.66); dkim=fail (reason=no key) header.d=example.test;
\t dmarc=fail action=reject header.from=example.test
From: "IT Security Desk" <no-reply@rnicrosoft-verify.test>
To: victim@example.test
Reply-To: it-helpdesk@mail-drop-evil.test
Subject: Urgent: Your account will be suspended in 24 hours
Date: Tue, 08 Dec 2026 22:11:00 +0000
MIME-Version: 1.0
Content-Type: text/html; charset=utf-8

<html><body>
<p>Unusual sign-in activity detected. Verify your account immediately or your
account will be suspended in 24 hours.</p>
<p><a href="http://198.51.100.66/login?u=victim">Click here to verify</a> or
<a href="https://bit.ly/3xYzFake">https://bit.ly/3xYzFake</a></p>
<p>Press Win + R and paste this into the box, then run in PowerShell:
powershell -enc SQBFAFgA...</p>
</body></html>
"""

PHISHING_EML_BYTES = PHISHING_EML.replace(
    "http://198.51.100.66/login?u=victim",
    "http://198.51.100.66/login?u=v%C3%ADctim",
)

ATTACH_EML = """\
From: billing@supplier-on-line.test
To: victim@example.test
Subject: Invoice overdue - see attached
Date: Tue, 08 Dec 2026 09:00:00 +0000
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="BOUND"

--BOUND
Content-Type: text/plain

Your invoice is overdue. Please pay immediately.
--BOUND
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="invoice_2026.pdf.exe"
Content-Transfer-Encoding: base64

TVoBAA==
--BOUND--
"""

CLEAN_EML = """\
Received: from mail-relay-2.corp.example.test (mail-relay-2.corp.example.test [203.0.113.10])
\tby mx.example.test with ESMTP id 4D5E6F
\tfor <victim@example.test>; Tue, 08 Dec 2026 08:00:00 +0000
Authentication-Results: mx.example.test;
\tspf=pass smtp.mailfrom=corp.example.test; dkim=pass header.d=corp.example.test;
\tdmarc=pass
From: Jane Coworker <jane.coworker@corp.example.test>
To: victim@example.test
Subject: Re: project sync
Date: Tue, 08 Dec 2026 08:01:00 +0000
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Hi, can we move the project sync to Thursday? Thanks.
"""

MALFORMED_EML = "\x00\x01\x02 not even close to mail"


def write_samples(d):
    paths = {}
    for name, content in [
        ("phish_auth.lure.eml", PHISHING_EML_BYTES),
        ("phish_attachment.eml", ATTACH_EML),
        ("clean.eml", CLEAN_EML),
        ("malformed.eml", MALFORMED_EML),
    ]:
        p = os.path.join(d, name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(content)
        paths[name] = p
    return paths


class TestEmlTriage(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="eml-triage-test-")
        self.paths = write_samples(self.tmp)

    def run_tool(self, *args, expect=None):
        res = subprocess.run([sys.executable, TOOL, *args],
                             capture_output=True, text=True)
        if expect is not None:
            self.assertEqual(res.returncode, expect,
                             f"rc={res.returncode} stderr={res.stderr}")
        return res

    def test_phishing_auth_lure_is_suspicious(self):
        r = self.run_tool(self.paths["phish_auth.lure.eml"], "--json", expect=0)
        data = json.loads(r.stdout)[0]
        self.assertEqual(data["verdict"], "SUSPICIOUS")
        sigs = {f["signal"] for f in data["findings"]}
        for expected in ["spf_fail", "dkim_fail", "dmarc_fail",
                         "replyto_mismatch", "ip_literal_url",
                         "shortener_url", "clickfix_instruction",
                         "lure_wording", "percent_encoded_url"]:
            self.assertIn(expected, sigs, f"missing signal {expected} in {sigs}")

    def test_attachment_phishing(self):
        r = self.run_tool(self.paths["phish_attachment.eml"], "--json", expect=0)
        data = json.loads(r.stdout)[0]
        self.assertEqual(data["verdict"], "SUSPICIOUS")
        sigs = {f["signal"] for f in data["findings"]}
        self.assertIn("double_extension", sigs)
        self.assertIn("dangerous_attachment", sigs)

    def test_clean_message_is_benign(self):
        r = self.run_tool(self.paths["clean.eml"], "--json", expect=0)
        data = json.loads(r.stdout)[0]
        self.assertEqual(data["verdict"], "BENIGN", data["findings"])
        self.assertEqual(data["score"], 0)

    def test_malformed_message_handled_gracefully(self):
        # Garbage bytes must not crash: parsed as an empty message, the tool
        # flags missing auth/Received headers and exits cleanly.
        r = self.run_tool(self.paths["malformed.eml"], "--json", expect=0)
        data = json.loads(r.stdout)[0]
        self.assertIn(data["verdict"], ("ERROR", "REVIEW", "LOW"))

    def test_missing_file_exit_2(self):
        self.run_tool(os.path.join(self.tmp, "nope.eml"), expect=2)

    def test_directory_scan_and_min_score(self):
        # directory scan with --min-score: suspicious present -> exit 1
        r = self.run_tool(self.tmp, "--min-score", "8", "--json", expect=1)
        data = json.loads(r.stdout)
        verdicts = {d["file"].split(os.sep)[-1]: d["verdict"] for d in data}
        self.assertIn("phish_auth.lure.eml", verdicts)
        # clean-only directory with --min-score: exit 0
        clean_only = os.path.join(self.tmp, "clean_only")
        os.makedirs(clean_only, exist_ok=True)
        import shutil
        shutil.copy(self.paths["clean.eml"], clean_only)
        self.run_tool(clean_only, "--min-score", "8", expect=0)

    def test_indicator_match(self):
        ind = os.path.join(self.tmp, "iocs.txt")
        with open(ind, "w") as fh:
            fh.write("# test indicators\n")
            fh.write("domain:mail-drop-evil.test\n")
            fh.write("url:bit.ly/3xy\ntext:win + r\n")
        r = self.run_tool(self.paths["phish_auth.lure.eml"],
                          "--indicators", ind, "--json", expect=0)
        data = json.loads(r.stdout)[0]
        self.assertEqual(data["verdict"], "SUSPICIOUS")
        self.assertTrue(any(f["signal"] == "indicator_match" for f in data["findings"]))

    def test_help(self):
        r = self.run_tool("--help", expect=0)
        self.assertIn("--indicators", r.stdout)
        self.assertIn("read-only", r.stdout.lower() + r.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)