#!/usr/bin/env python3
"""Unit tests for cert-check (certcheck.py).

Stdlib unittest only; runs offline. Fixtures in tests/fixtures/ are synthetic
certificates generated for this test suite (never real infrastructure).

Run:  python3 -m unittest discover -s tests -v
      python3 tests/test_certcheck.py
"""
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FIX = os.path.join(HERE, "fixtures")
sys.path.insert(0, ROOT)

import certcheck  # noqa: E402

CLI = [sys.executable, os.path.join(ROOT, "certcheck.py")]


def _run_cli(*args):
    return subprocess.run(CLI + list(args), capture_output=True, text=True)


def _sev(results, name_part):
    for r in results:
        if name_part in r["target"]:
            return r["severity"]
    raise AssertionError(f"no result for {name_part!r} in {results!r}")


def _findings(results, name_part):
    for r in results:
        if name_part in r["target"]:
            return r["findings"]
    raise AssertionError(f"no result for {name_part!r}")


class TestPemParsing(unittest.TestCase):
    def test_load_pem_certs_finds_one_block(self):
        ders = certcheck.load_pem_certs(os.path.join(FIX, "clean.pem"))
        self.assertEqual(len(ders), 1)
        self.assertTrue(ders[0][0] == 0x30)  # SEQUENCE

    def test_load_pem_certs_skips_key_blocks(self):
        ders = certcheck.load_pem_certs(os.path.join(FIX, "clean_key.pem"))
        self.assertEqual(ders, [])

    def test_is_private_key_detects_pkcs8(self):
        self.assertTrue(certcheck.is_private_key(os.path.join(FIX, "clean_key.pem")))

    def test_is_private_key_false_for_cert(self):
        self.assertFalse(certcheck.is_private_key(os.path.join(FIX, "clean.pem")))


class TestDerParsing(unittest.TestCase):
    def _info(self, name):
        der = certcheck.load_pem_certs(os.path.join(FIX, name))[0]
        info = certcheck._parse_der_cert(der)
        return info

    def test_subject_and_dates(self):
        info = self._info("clean.pem")
        self.assertIn("localhost", info.subject)
        self.assertTrue(info.not_after_dt is not None)
        self.assertTrue(info.not_before_dt is not None)
        self.assertTrue(info.not_before_dt < info.not_after_dt)

    def test_key_bits(self):
        info = self._info("clean.pem")
        self.assertEqual(info.key_type, "RSA")
        self.assertEqual(info.key_bits, 2048)
        info2 = self._info("weak_key1024.pem")
        self.assertEqual(info2.key_bits, 1024)

    def test_sig_alg_present(self):
        info = self._info("clean.pem")
        self.assertIn("sha", info.sig_alg.lower())

    def test_parse_garbage_raises(self):
        with self.assertRaises(certcheck.DERError):
            certcheck._parse_der_cert(b"\x30\x00" + b"\xff" * 64)


class TestScanFiles(unittest.TestCase):
    def scan(self, **kw):
        opts = dict(warn_days=30, expect_host=None, include_keys=False)
        opts.update(kw)
        return certcheck.scan_files(FIX, **opts)

    def test_expires_and_weak_key_are_flagged(self):
        res = self.scan()
        self.assertEqual(_sev(res, "expired.pem"), "fail")
        self.assertEqual(_sev(res, "weak_key1024.pem"), "fail")
        self.assertEqual(_sev(res, "expiring_soon.pem"), "warn")
        self.assertEqual(_sev(res, "clean.pem"), "info")  # self-issued -> info, never fail

    def test_expired_finding_text(self):
        self.assertTrue(any("EXPIRED" in f for f in _findings(self.scan(), "expired.pem")))

    def test_expiring_soon_finding_text(self):
        self.assertTrue(
            any("expires in" in f for f in _findings(self.scan(), "expiring_soon.pem"))
        )

    def test_weak_key_finding_text(self):
        self.assertTrue(
            any("weak RSA key size" in f for f in _findings(self.scan(), "weak_key1024.pem"))
        )

    def test_ec_p256_not_flagged_short_key(self):
        # P-256 is an acceptable EC key; regression test for the generic
        # "short key" (<2048 bits) branch firing on EC certs.
        fs = _findings(self.scan(), "ec256.pem")
        self.assertFalse(any("short key" in f for f in fs), fs)
        self.assertFalse(any("weak EC" in f for f in fs), fs)

    def test_ec_p192_flagged_weak(self):
        # P-192 is a ~80-bit-security curve; it must be a hard fail.
        res = self.scan()
        self.assertEqual(_sev(res, "ec192.pem"), "fail")
        fs = _findings(res, "ec192.pem")
        self.assertTrue(any("weak EC key" in f for f in fs), fs)

    def test_ec_secp160_flagged_weak(self):
        res = self.scan()
        self.assertEqual(_sev(res, "ec160.pem"), "fail")
        self.assertTrue(
            any("weak EC key" in f for f in _findings(res, "ec160.pem")),
            _findings(res, "ec160.pem"),
        )

    def test_ec_p224_is_acceptable(self):
        # P-224 is 112-bit security: acceptable, must NOT be flagged weak.
        res = self.scan()
        self.assertNotEqual(_sev(res, "ec224.pem"), "fail")
        fs = _findings(res, "ec224.pem")
        self.assertFalse(any("weak EC" in f for f in fs), fs)

    def test_ec_curve_field_sizes_are_not_doubled(self):
        # Regression: _ec_bits_from_point used to multiply the point length by
        # 8 instead of 4, reporting P-192 as 392 bits and P-224 as 456, which
        # made every weak EC key look strong.
        for name, curve, bits in (
            ("ec192.pem", "P-192", 192),
            ("ec224.pem", "P-224", 224),
            ("ec256.pem", "P-256", 256),
        ):
            info = self._info(name)
            self.assertEqual(info.key_type, "EC", name)
            self.assertEqual(info.curve, curve, name)
            self.assertEqual(info.key_bits, bits, name)

    def test_weak_signature_algorithm_flagged(self):
        res = self.scan()
        self.assertEqual(_sev(res, "bad_sig_md5.pem"), "fail")
        self.assertTrue(
            any("weak signature algorithm" in f for f in _findings(res, "bad_sig_md5.pem")),
            _findings(res, "bad_sig_md5.pem"),
        )

    def _info(self, name):
        der = certcheck.load_pem_certs(os.path.join(FIX, name))[0]
        return certcheck._parse_der_cert(der)

    def test_key_files_not_reported_by_default(self):
        res = self.scan()
        for r in res:
            self.assertNotIn("_key.pem", r["target"])

    def test_key_files_reported_with_include_keys(self):
        res = self.scan(include_keys=True)
        self.assertEqual(_sev(res, "clean_key.pem"), "warn")

    def test_warm_days_threshold(self):
        # 14d-left cert is not a warn when threshold is 7 days
        res = self.scan(warn_days=7)
        self.assertNotEqual(_sev(res, "expiring_soon.pem"), "warn")

    def test_empty_dir_is_no_results(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(self.scan_for(d), [])

    def scan_for(self, d):
        return certcheck.scan_files(d, warn_days=30, expect_host=None, include_keys=False)

    def test_corrupt_cert_file_is_unknown_not_crash(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "corrupt.pem")
            with open(p, "wb") as fh:
                fh.write(b"-----BEGIN CERTIFICATE-----\nZm9vYmFy\n-----END CERTIFICATE-----\n")
            res = certcheck.scan_files(d, warn_days=30, expect_host=None, include_keys=False)
            self.assertEqual(_sev(res, "corrupt.pem"), "unknown")


class TestHostMatching(unittest.TestCase):
    def _info(self, name):
        der = certcheck.load_pem_certs(os.path.join(FIX, name))[0]
        return certcheck._parse_der_cert(der)

    def test_exact_host_match(self):
        info = self._info("clean.pem")
        self.assertTrue(certcheck._host_matches_any(info.san + [info.subject], "localhost"))

    def test_no_match(self):
        info = self._info("clean.pem")
        self.assertFalse(certcheck._host_matches_any(info.san + [info.subject], "example.com"))

    def test_wildcard_match(self):
        # hand-built SAN list exercises the wildcard path without a fixture
        self.assertTrue(certcheck._host_matches_any(["*.example.com"], "www.example.com"))
        self.assertFalse(certcheck._host_matches_any(["*.example.com"], "a.b.example.com"))
        self.assertFalse(certcheck._host_matches_any(["*.example.com"], "example.com"))


class TestReadableDt(unittest.TestCase):
    def test_utctime(self):
        self.assertEqual(certcheck._readable_dt("240601000000Z"), "2024-06-01 00:00:00Z")

    def test_gentime(self):
        self.assertEqual(certcheck._readable_dt("20280101000000Z"), "2028-01-01 00:00:00Z")

    def test_passthrough(self):
        self.assertEqual(certcheck._readable_dt("garbage"), "garbage")


class TestCLI(unittest.TestCase):
    def test_help(self):
        r = _run_cli("--help")
        self.assertEqual(r.returncode, 0)
        self.assertIn("live", r.stdout)
        self.assertIn("files", r.stdout)

    def test_files_mode_exit_and_json(self):
        r = _run_cli("files", FIX, "--json", "--warn-days", "30")
        self.assertEqual(r.returncode, 1)  # fail-level findings present
        data = json.loads(r.stdout)
        results = data["results"]
        self.assertGreaterEqual(len(results), 4)
        self.assertIn("summary", data)
        sevs = {os.path.basename(x["target"]): x["severity"] for x in results}
        self.assertEqual(sevs["expired.pem"], "fail")
        self.assertEqual(sevs["weak_key1024.pem"], "fail")
        self.assertEqual(sevs["expiring_soon.pem"], "warn")

    def test_fail_on_fail_ignores_warn_only(self):
        import tempfile

        with tempfile.TemporaryDirectory() as d:
            import shutil

            shutil.copy(os.path.join(FIX, "expiring_soon.pem"), d)
            r = _run_cli("files", d, "--fail-on", "fail")
            self.assertEqual(r.returncode, 0)  # warn < fail -> pass

    def test_missing_dir_exit_2(self):
        r = _run_cli("files", "/nonexistent-dir-xyz")
        self.assertEqual(r.returncode, 2)

    def test_live_requires_target(self):
        r = _run_cli("live")
        self.assertNotEqual(r.returncode, 0)  # argparse error

    def test_live_target_parsing_offline_validation(self):
        # _norm_target is pure; exercise it without network
        t = certcheck._norm_target("https://example.com:8443")
        self.assertEqual(t.host, "example.com")
        self.assertEqual(t.port, 8443)
        t2 = certcheck._norm_target("example.com")
        self.assertEqual(t2.port, 443)
        with self.assertRaises(SystemExit):
            certcheck._norm_target("host:notaport")

    def test_tls_hygiene_modern_ok(self):
        self.assertEqual(
            certcheck.assess_tls_hygiene("TLSv1.2", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
            [],
        )
        self.assertEqual(
            certcheck.assess_tls_hygiene("TLSv1.3", "TLS_AES_256_GCM_SHA384"),
            [],
        )

    def test_tls_hygiene_old_version_fails(self):
        findings = certcheck.assess_tls_hygiene("TLSv1", "TLS_RSA_WITH_AES_256_CBC_SHA256")
        self.assertTrue(any("outdated TLS version" in t for t, _ in findings))
        self.assertTrue(all(lvl == "fail" for _, lvl in findings))

    def test_tls_hygiene_weak_cipher_fails(self):
        for cipher in (
            "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
            "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
            "TLS_NULL_WITH_NULL_NULL",
        ):
            findings = certcheck.assess_tls_hygiene("TLSv1.2", cipher)
            self.assertTrue(
                any("weak cipher suite" in t for t, _ in findings),
                f"expected weak-cipher finding for {cipher}",
            )

    def test_tls_hygiene_sha1_cipher_warns(self):
        findings = certcheck.assess_tls_hygiene("TLSv1.2", "TLS_RSA_WITH_AES_128_CBC_SHA")
        self.assertEqual(findings, [("SHA-1 based cipher suite (legacy): TLS_RSA_WITH_AES_128_CBC_SHA", "warn")])

    def test_tls_hygiene_unknown_not_flagged(self):
        self.assertEqual(certcheck.assess_tls_hygiene(None, None), [])


class TestSignatureOidTable(unittest.TestCase):
    """The signature-algorithm OID table must not drift from the real OIDs.

    Regression: OID_SIG was shifted by one, so an MD5 cert (1.2.840.113549.1.1.4)
    was reported as "md2WithRSAEncryption", a SHA-256 cert (.11) as SHA-384, and a
    real SHA-1 cert (.5) as SHA-256 -- i.e. a weak cert could be labelled with a
    strong algorithm. Names below are the ones `openssl asn1parse` gives.
    """

    # oid -> name openssl reports for it
    KNOWN = {
        "1.2.840.113549.1.1.1": "rsaEncryption",
        "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
        "1.2.840.113549.1.1.3": "md4WithRSAEncryption",
        "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
        "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.10": "RSASSA-PSS",
        "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
        "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
        "1.3.14.3.2.3": "md5WithRSAEncryption",
        "1.2.840.10045.4.1": "ecdsa-with-SHA1",
        "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
        "1.3.101.112": "ED25519",
        "1.3.101.113": "ED448",
    }

    def test_every_known_oid_maps_to_the_right_name(self):
        bad = {
            oid: (name, certcheck.OID_SIG.get(oid))
            for oid, name in self.KNOWN.items()
            if certcheck.OID_SIG.get(oid) != name
        }
        self.assertEqual(bad, {}, f"OID_SIG disagrees with openssl: {bad}")

    # Two distinct OIDs legitimately name the same algorithm: 1.2.840.113549.1.1.4
    # and the legacy X.9.3 OID 1.3.14.3.2.3 are both MD5-with-RSA, so they share a
    # display name. Everything else in the table must be unique.
    ALLOWED_ALIASES = {frozenset({"1.2.840.113549.1.1.4", "1.3.14.3.2.3"})}

    def test_no_name_is_assigned_to_two_oids(self):
        seen = {}
        for oid, name in certcheck.OID_SIG.items():
            group = frozenset(
                o for o in certcheck.OID_SIG if certcheck.OID_SIG[o] == name
            )
            if group in self.ALLOWED_ALIASES:
                continue
            if oid in group and len(group) > 1:
                self.fail(
                    f"{name!r} is claimed by more than one OID: {sorted(group)}; "
                    "a shifted table would mislabel weak algorithms"
                )
            seen[name] = oid

    def test_weak_algorithms_are_named_weak_and_flagged(self):
        # Each of these OIDs must resolve to a name that WEAK_SIG then flags.
        for oid in ("1.2.840.113549.1.1.4", "1.2.840.113549.1.1.5", "1.2.840.10045.4.1"):
            name = certcheck.OID_SIG.get(oid)
            self.assertIn(name, certcheck.WEAK_SIG, f"{oid} -> {name} not flagged weak")

    def test_strong_algorithms_are_not_flagged(self):
        for oid in ("1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12",
                    "1.2.840.113549.1.1.13", "1.2.840.10045.4.3.2"):
            name = certcheck.OID_SIG.get(oid)
            self.assertNotIn(name, certcheck.WEAK_SIG, f"{oid} -> {name} wrongly weak")

    def test_md5_fixture_reports_md5(self):
        der = certcheck.load_pem_certs(os.path.join(FIX, "bad_sig_md5.pem"))[0]
        info = certcheck._parse_der_cert(der)
        self.assertEqual(info.sig_alg, "md5WithRSAEncryption")


if __name__ == "__main__":
    unittest.main(verbosity=2)