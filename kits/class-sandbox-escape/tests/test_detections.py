#!/usr/bin/env python3
"""test_detections.py — verify the kit's detection assets on this computer.

What this proves (and what it does not):
  * every Sigma rule parses with pySigma AND converts to a real SIEM query
    (here: the loki backend, which is installed) with non-empty output;
  * every Sigma rule contains no CVE id in its detection logic (tags and
    metadata excepted) — the point of the kit is class-wide behaviour, not one id;
  * the YARA file compiles, and behaves as expected against synthetic samples:
      - a binary containing the containment marker  -> matches the marker rule
      - a binary with 3+ containment-disable strings -> matches that rule
      - a plain binary                                -> no false positive
  * the check script still runs read-only after the R9 (--yara) addition.

Run:  python3 -m pytest tests/test_detections.py -q   (from the kit folder)
Skips, with a printed reason, when a dependency is missing — never silently.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import unittest

KIT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DETECTIONS = os.path.join(KIT, "detections")
CHECK = os.path.join(KIT, "checks", "check_exposure.py")
YARA_FILE = os.path.join(DETECTIONS, "broker_strings.yar")


def sigma_rules():
    if not os.path.isdir(DETECTIONS):
        return []
    return sorted(f for f in os.listdir(DETECTIONS) if f.endswith((".yml", ".yaml")))


class TestSigmaRules(unittest.TestCase):
    def test_rules_exist(self):
        rules = sigma_rules()
        self.assertGreaterEqual(len(rules), 4, f"expected >=4 Sigma rules, found {rules}")

    def test_rules_parse_and_convert(self):
        """pySigma must parse each rule AND convert it to a real LogQL query."""
        try:
            from sigma.collection import SigmaCollection
        except ImportError:
            self.skipTest("pySigma not installed (uv pip install pySigma)")
        try:
            from sigma.backends.loki.loki import LogQLBackend
        except ImportError:
            self.skipTest("pySigma-backend-loki not installed")

        for name in sigma_rules():
            with self.subTest(rule=name):
                path = os.path.join(DETECTIONS, name)
                with open(path, "r", encoding="utf-8") as fh:
                    text = fh.read()
                self.assertTrue(text.startswith("---"), f"{name}: missing YAML document start")
                try:
                    collection = SigmaCollection.from_yaml(text)
                except Exception as e:  # noqa: BLE001
                    self.fail(f"{name}: failed to parse: {e}")
                self.assertEqual(len(collection.rules), 1, f"{name}: expected 1 rule")
                rule = collection.rules[0]
                self.assertTrue(rule.title, f"{name}: empty title")
                self.assertTrue(rule.detection.detections,
                                f"{name}: empty detection section")
                try:
                    query = LogQLBackend().convert(collection)
                except Exception as e:  # noqa: BLE001
                    self.fail(f"{name}: LogQL conversion failed: {e}")
                if isinstance(query, (list, tuple)):
                    self.assertTrue(query, f"{name}: converted to an empty query")
                    self.assertTrue(all(isinstance(q, str) and q.strip() for q in query),
                                    f"{name}: an empty/blank LogQL line in {query}")
                else:
                    self.assertTrue(str(query).strip(),
                                    f"{name}: converted to an empty query")

    def test_no_cve_in_detection_logic(self):
        """Detection logic must key on behaviour, not on a CVE id."""
        cve = re.compile(r"CVE-\d{4}-\d+", re.I)
        for name in sigma_rules():
            path = os.path.join(DETECTIONS, name)
            with open(path, "r", encoding="utf-8") as fh:
                text = fh.read()
            # everything from "detection:" on is the matching logic
            idx = text.lower().find("\ndetection:")
            logic = text[idx:] if idx >= 0 else text
            matches = cve.findall(logic)
            self.assertEqual(matches, [], f"{name}: CVE id(s) {matches} inside detection logic")


class TestYara(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            import yara  # noqa: F401
        except ImportError:
            raise unittest.SkipTest("yara-python not installed")

    def test_compiles(self):
        import yara
        self.assertTrue(os.path.isfile(YARA_FILE), f"missing {YARA_FILE}")
        yara.compile(filepath=YARA_FILE)  # raises on error

    def test_marker_matched_on_synthetic_binary(self):
        import yara
        rules = yara.compile(filepath=YARA_FILE)
        blob = b"\x7fELF\x02\x01\x01\x00" + b"junk" + b"runc_cloned:/proc/self/exe" + b"\0" * 64
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(blob)
            p = fh.name
        try:
            found = {m.rule for m in rules.match(p)}
            self.assertIn("Broker_ContainmentMarker_runc", found)
        finally:
            os.unlink(p)

    def test_privilege_strings_matched(self):
        import yara
        rules = yara.compile(filepath=YARA_FILE)
        blob = (b"\x7fELF\x02\x01\x01\x00" + b"--privileged\x00seccomp:unconfined\x00"
                b"apparmor:unconfined\x00hostPID\x00" + b"\0" * 32)
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(blob)
            p = fh.name
        try:
            found = {m.rule for m in rules.match(p)}
            self.assertIn("Sandbox_ContainmentDisableStrings", found)
        finally:
            os.unlink(p)

    def test_plain_binary_no_false_positive(self):
        import yara
        rules = yara.compile(filepath=YARA_FILE)
        blob = b"\x7fELF\x02\x01\x01\x00" + b"an ordinary program with no container strings" * 4
        with tempfile.NamedTemporaryFile(delete=False) as fh:
            fh.write(blob)
            p = fh.name
        try:
            self.assertEqual(len(rules.match(p)), 0)
        finally:
            os.unlink(p)


class TestCheckScriptStillWorks(unittest.TestCase):
    def test_runs_readonly_with_yara_flag(self):
        script = CHECK
        args = [sys.executable, script, "--no-daemons"]
        if os.path.isfile(YARA_FILE):
            try:
                import yara  # noqa: F401
                has_yara = True
            except ImportError:
                has_yara = False
            if has_yara:
                args += ["--yara", YARA_FILE]
        p = subprocess.run(args, capture_output=True, text=True, timeout=300)
        self.assertEqual(p.returncode, 0, f"unexpected exit {p.returncode}: {p.stdout[-300:]}")
        self.assertIn("READ-ONLY", p.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
