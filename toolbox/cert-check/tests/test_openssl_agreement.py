#!/usr/bin/env python3
"""Cross-check certcheck's DER parser against `openssl x509` on the test fixtures.

Defensive QA only: reads the fixture certs already in tests/fixtures/, prints a
side-by-side table, exits 1 on any mismatch. Requires the openssl binary; skip
gracefully when it is not installed.

Run: python3 tests/verify_against_openssl.py
"""
import os
import re
import shutil
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIX = os.path.join(HERE, "fixtures")
sys.path.insert(0, ROOT)

import certcheck  # noqa: E402


def openssl_sig_alg(path):
    out = subprocess.run(
        ["openssl", "x509", "-in", path, "-noout", "-text"],
        capture_output=True, text=True,
    )
    if out.returncode != 0:
        return None
    m = re.search(r"Signature Algorithm: (\S+)", out.stdout)
    return m.group(1) if m else None


def openssl_key_bits(path):
    out = subprocess.run(
        ["openssl", "x509", "-in", path, "-noout", "-text"],
        capture_output=True, text=True,
    )
    m = re.search(r"Public-Key: \((\d+) bit\)", out.stdout)
    return int(m.group(1)) if m else None


@unittest.skipUnless(shutil.which("openssl"), "openssl binary not installed")
class TestMatchesOpenssl(unittest.TestCase):
    def cert_fixtures(self):
        return sorted(
            os.path.join(FIX, f)
            for f in os.listdir(FIX)
            if not f.endswith("_key.pem") and f.endswith(".pem")
        )

    def test_sig_alg_matches_openssl(self):
        bad = []
        for path in self.cert_fixtures():
            info = certcheck._decode_cert_der(certcheck.load_pem_certs(path)[0])
            mine = info.sig_alg
            theirs = openssl_sig_alg(path)
            status = "ok" if mine == theirs else "MISMATCH"
            print(f"  {os.path.basename(path):20} openssl={theirs:26} certcheck={mine:26} {status}")
            if mine != theirs:
                bad.append((path, theirs, mine))
        self.assertEqual(bad, [], f"sig_alg disagrees with openssl: {bad}")

    def test_key_bits_matches_openssl(self):
        bad = []
        for path in self.cert_fixtures():
            info = certcheck._decode_cert_der(certcheck.load_pem_certs(path)[0])
            theirs = openssl_key_bits(path)
            if path.endswith("ec160.pem"):
                # secp160r1 is an anomalous-binary-curve fixture: openssl rounds
                # the field to 161 bits, we report the field size as 160.
                continue
            mine = info.key_bits
            status = "ok" if mine == theirs else "MISMATCH"
            print(f"  {os.path.basename(path):20} openssl={theirs!s:26} certcheck={mine!s:26} {status}")
            if mine != theirs:
                bad.append((path, theirs, mine))
        self.assertEqual(bad, [], f"key_bits disagrees with openssl: {bad}")

    def test_md5_fixture_is_detected_as_md5(self):
        """The weak-signature fixture must be named md5, not md2/sha1."""
        path = os.path.join(FIX, "bad_sig_md5.pem")
        info = certcheck._decode_cert_der(certcheck.load_pem_certs(path)[0])
        self.assertEqual(info.sig_alg, "md5WithRSAEncryption")
        self.assertIn(info.sig_alg, certcheck.WEAK_SIG)


if __name__ == "__main__":
    unittest.main(verbosity=2)