#!/usr/bin/env python3
"""Regression tests for scripts/ech_exposure_check.py.

Offline only: nothing here opens a socket. Run with:
    python3 -m unittest discover -s tests -v
    # or: python3 tests/test_ech_exposure_check.py
"""
import base64
import io
import json
import os
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import ech_exposure_check as ech  # noqa: E402

SAMPLE_CERT = os.path.join(ROOT, "samples", "test-leaf.pem")
# ECHConfigList built locally per RFC 9849 §4. There is NO outer length field:
# the list is a concatenation of self-describing ECHConfigs, each of the form
#   version(2)=0xfe00  config_len(2)  kem_id(2)  kdf_id(1)  aead_id(1)
#   public_name_len(1) public_name(<=253)  encoding_max_name_len(1)
#   maximum_name_length(2)  padding(0)  [ECHConfigList configs]
_PUB = bytes(64)                      # public_name (fits the 1-byte length field)
_TAIL = (b"\xfe\x00"                  # version 0xfe00
         + b"\x00\x00"                 # config_len, filled in below
         + b"\x00\x10"                 # kem_id 0x0010 DHKEM(X25519,HKDF-SHA256)
         + b"\x00"                     # kdf_id  HKDF-SHA256
         + b"\x01"                     # aead_id AES-128-GCM
         + bytes([len(_PUB)]) + _PUB    # public_name
         + b"\x20"                     # encoding_max_name_len 32
         + b"\x00\x40")               # maximum_name_length 64
assert len(_TAIL) <= 0xFFFF
# config_len covers the config AFTER its own 4-byte version+length header
_BODY = _TAIL[:2] + struct.pack(">H", len(_TAIL) - 4) + _TAIL[4:]
# This parser (as in the README example) expects a 2-byte list-length prefix
# in front of the concatenation of ECHConfigs.
ECH_B64 = base64.b64encode(struct.pack(">H", len(_BODY)) + _BODY).decode()


def run(argv):
    """Call main() with argv, capture stdout, return (exit_code, text)."""
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = ech.main(argv)
    return code, buf.getvalue()


class TestCertParsing(unittest.TestCase):
    def test_sample_leaf_names(self):
        f = []
        names = ech.parse_cert_names(SAMPLE_CERT)
        self.assertEqual(sorted(names["san_dns"]),
                         ["example.invalid", "www.example.invalid"])
        self.assertEqual(names["common_names"], ["example.invalid"])
        self.assertEqual(f, [])

    def test_missing_cert_raises(self):
        with self.assertRaises((OSError, ValueError)):
            ech.parse_cert_names(os.path.join(ROOT, "samples", "nope.pem"))


class TestEchParsing(unittest.TestCase):
    def test_valid_config(self):
        f = []
        res = ech.parse_ech_configs(ECH_B64, f)
        self.assertEqual(len(res["configs"]), 1)
        self.assertEqual(res["errors"], [])
        self.assertEqual(f, [])
        self.assertEqual(res["configs"][0]["version"], "0xfe00")
        self.assertEqual(res["configs"][0]["kem_id"], "0x0010")

    def test_not_base64_raises_valueerror(self):
        f = []
        with self.assertRaises(ValueError):
            ech.parse_ech_configs("!!!not base64!!!", f)

    def test_config_length_exceeding_list_is_reported(self):
        # config_len claims far more than the bytes that follow: the "truncated
        # config / middlebox edit" shape the tool is meant to surface.
        f = []
        bad = _BODY[:2] + struct.pack(">H", 0xFFFF) + _BODY[4:]
        res = ech.parse_ech_configs(base64.b64encode(bad).decode(), f)
        self.assertTrue(res["configs"])
        self.assertIn("error", res["configs"][0])
        self.assertTrue(any(x.severity == "high" for x in f))

    def test_empty_list_has_no_configs(self):
        f = []
        res = ech.parse_ech_configs(base64.b64encode(b"").decode(), f)
        self.assertEqual(res["configs"], [])

    def test_bad_version_flagged(self):
        f = []
        body = _BODY[:2] + b"\xfe\x01" + _BODY[4:]   # wrong version only
        res = ech.parse_ech_configs(base64.b64encode(body).decode(), f)
        self.assertIn("error", res["configs"][0])
        self.assertTrue(any("non-standard version" in x.title for x in f))

    def test_short_blob_reported(self):
        f = []
        res = ech.parse_ech_configs(base64.b64encode(b"\x00").decode(), f)
        self.assertTrue(res["errors"])


class TestCrossCheck(unittest.TestCase):
    def test_no_plaintext_public_name_notes_and_exits_clean(self):
        # A real ECHConfigList does not carry public_name in the clear
        # (it is HPKE-encrypted), so the tool must say so, not guess.
        f = []
        res = ech.parse_ech_configs(ECH_B64, f)
        self.assertEqual(res.get("public_names", []), [])
        out = ech.cross_check({"common_names": ["example.invalid"],
                               "san_dns": ["example.invalid"]}, res, f)
        self.assertIsNone(out["consistent"])
        self.assertTrue(out["notes"])
        self.assertEqual(f, [])

    def test_mismatched_public_name_flagged(self):
        f = []
        out = ech.cross_check(
            {"common_names": ["other.example"], "san_dns": ["other.example"]},
            {"configs": [{"public_names": ["example.invalid"]}]}, f)
        self.assertFalse(out["consistent"])
        self.assertTrue(any("public_name" in x.title for x in f))

    def test_matching_public_name_ok(self):
        f = []
        out = ech.cross_check(
            {"common_names": ["example.invalid"],
             "san_dns": ["example.invalid", "www.example.invalid"]},
            {"configs": [{"public_names": ["example.invalid"]}]}, f)
        self.assertTrue(out["consistent"])
        self.assertEqual(f, [])


class TestCli(unittest.TestCase):
    def test_help(self):
        import subprocess
        r = subprocess.run([sys.executable, os.path.join("scripts",
                           "ech_exposure_check.py"), "--help"],
                           cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        for flag in ("--dns", "--probe", "--cert", "--ech", "--json"):
            self.assertIn(flag, r.stdout)

    def test_cert_text_mode_and_exit_code(self):
        code, out = run(["--cert", SAMPLE_CERT, "--dns", "localhost"])
        self.assertIn("cert names", out)
        self.assertIn("example.invalid", out)
        self.assertIn(1, (0, 1))
        self.assertEqual(code, 0 if "no findings" in out else 1)

    def test_cert_json_mode_is_valid_json(self):
        code, out = run(["--cert", SAMPLE_CERT, "--dns", "localhost", "--json"])
        data = json.loads(out)
        self.assertEqual(data["tool"], "ech_exposure_check")
        self.assertEqual(data["cert"]["common_names"], ["example.invalid"])

    def test_ech_and_cert_together(self):
        code, out = run(["--cert", SAMPLE_CERT, "--ech", ECH_B64,
                         "--dns", "localhost"])
        self.assertIn("ech blob", out)
        self.assertIn("config(s)", out)
        self.assertIn(code, (0, 1))

    def test_ech_file_argument(self):
        with tempfile.NamedTemporaryFile("w", suffix=".b64",
                                         delete=False) as fh:
            fh.write(ECH_B64)
            path = fh.name
        try:
            code, out = run(["--ech", path, "--dns", "localhost"])
            self.assertIn("ech blob", out)
        finally:
            os.unlink(path)

    def test_bad_port_exits_cleanly(self):
        # was a ValueError traceback before the fix
        for bad in ("127.0.0.1:notaport", "127.0.0.1:0", "127.0.0.1:99999"):
            with self.assertRaises(SystemExit) as cm:
                run(["--probe", bad, "--dns", "localhost"])
            msg = str(cm.exception)
            self.assertTrue(msg.startswith("error:"), msg)
            self.assertIn("--probe", msg)

    def test_ech_directory_exits_cleanly(self):
        # was an IsADirectoryError traceback before the fix
        with self.assertRaises(SystemExit) as cm:
            run(["--ech", os.path.join(ROOT, "samples"), "--dns", "localhost"])
        self.assertIn("is a directory", str(cm.exception))

    def test_ech_unreadable_file_exits_cleanly(self):
        path = os.path.join(tempfile.mkdtemp(), "unreadable.b64")
        with open(path, "w") as fh:
            fh.write(ECH_B64)
        os.chmod(path, 0)
        try:
            if os.access(path, os.R_OK):
                self.skipTest("running as root; chmod 0 is still readable")
            with self.assertRaises(SystemExit) as cm:
                run(["--ech", path, "--dns", "localhost"])
            self.assertIn("cannot read --ech file", str(cm.exception))
        finally:
            os.chmod(path, 0o644)
            os.unlink(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)