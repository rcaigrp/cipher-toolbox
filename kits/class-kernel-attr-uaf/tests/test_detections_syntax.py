#!/usr/bin/env python3
"""Validate the detection artifacts are well-formed. Defensive only."""
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
DET = os.path.join(os.path.dirname(HERE), "detections")


class TestAuditdRules(unittest.TestCase):
    def test_watch_lines_wellformed(self):
        p = os.path.join(DET, "class-kernel-attr-audit.rules")
        self.assertTrue(os.path.exists(p))
        bad = []
        n_watch = 0
        for i, line in enumerate(open(p), 1):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            # -w <path> -p <perms> -k <key>
            if s.startswith("-w "):
                n_watch += 1
                toks = s.split()
                if "-p" not in toks or "-k" not in toks:
                    bad.append((i, s))
            elif s.startswith("-a "):
                # capability/bpf audit rules: must carry -k
                if "-k" not in s.split():
                    bad.append((i, s))
        self.assertEqual(bad, [], f"malformed rule lines: {bad}")
        self.assertGreater(n_watch, 0)


class TestSigmaYaml(unittest.TestCase):
    def test_parses(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("pyyaml not installed; skipping YAML parse")
        p = os.path.join(DET, "class-kernel-attr-writes.sigma.yml")
        data = yaml.safe_load(open(p))
        self.assertIn("title", data)
        self.assertIn("detection", data)
        self.assertIn("condition", data["detection"])
        # Must reference at least one class path.
        names = data["detection"]["selection_attr_paths"]["name|contains"]
        self.assertTrue(any("nvmet" in n or "nvme" in n for n in names))


class TestSuricataRules(unittest.TestCase):
    def test_sid_present(self):
        p = os.path.join(DET, "class-kernel-attr-fabric-suricata.rules")
        body = open(p).read()
        sids = re.findall(r"sid:(\d+);", body)
        self.assertTrue(len(sids) >= 1)
        self.assertTrue(all(re.fullmatch(r"\d+", s) for s in sids))


if __name__ == "__main__":
    unittest.main(verbosity=2)
