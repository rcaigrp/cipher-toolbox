import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(HERE)
SCRIPT = os.path.join(KIT, "rls_inventory_check.py")


def run(payload, *flags):
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
        json.dump(payload, f)
        path = f.name
    try:
        p = subprocess.run([sys.executable, SCRIPT, path, *flags],
                           capture_output=True, text=True)
        return p.returncode, p.stdout, p.stderr
    finally:
        os.unlink(path)


class TestRlsInventoryCheck(unittest.TestCase):
    def test_example_inventory_findings(self):
        with open(os.path.join(KIT, "samples/inventory.example.json")) as f:
            payload = json.load(f)
        rc, out, err = run(payload)
        self.assertEqual(rc, 0)
        self.assertIn("14 finding", out)
        self.assertIn("unpatched_engine", out)
        # 8.19.15 must be flagged against 8.19.21, not against 9.5.2
        self.assertIn("8.19.15 < fixed 8.19.21", out)
        # patched superset 4.1.2 must NOT be flagged unpatched
        self.assertNotIn("superset 4.1.2 < fixed", out)

    def test_clean_inventory(self):
        payload = {"engines": [{
            "product": "pinot", "version": "1.6.1",
            "rls_policies": [], "secondary_read_paths": [],
            "migration_policy_diff": True, "reader_handle_ttl_minutes": 10,
            "rls_expression_from_user_input": False, "enforcement_broker_only": False,
        }]}
        rc, out, err = run(payload)
        self.assertEqual(rc, 0)
        self.assertIn("No known RLS/DLS-bypass patterns", out)

    def test_strict_exit_code(self):
        payload = {"engines": [{
            "product": "elasticsearch", "version": "8.19.1",
            "secondary_read_paths": ["pit"], "migration_policy_diff": False,
        }]}
        rc, out, err = run(payload, "--strict")
        self.assertEqual(rc, 1)

    def test_json_output_parses(self):
        payload = {"engines": [{
            "product": "superset", "version": "3.0.0",
            "rls_expression_from_user_input": True,
        }]}
        rc, out, err = run(payload, "--json")
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertTrue(any(d["pattern"] == "user_supplied_rls_expression" for d in data))
        self.assertTrue(any(d["pattern"] == "unpatched_engine" for d in data))

    def test_version_comparison_picks_one_finding_per_branch(self):
        # 9.x has two known fixes (9.4.6 and 9.5.2). One finding per branch, naming
        # that branch's newest known fix -- not one finding per fix release.
        payload = {"engines": [{"product": "elasticsearch", "version": "9.4.5",
                                "migration_policy_diff": True, "secondary_read_paths": []}]}
        rc, out, err = run(payload)
        self.assertEqual(rc, 0)
        self.assertIn("9.4.5 < fixed 9.5.2 (same 9.x branch)", out)
        self.assertEqual(out.count("unpatched_engine"), 1)

        # 8.x has a single known fix.
        payload = {"engines": [{"product": "elasticsearch", "version": "8.19.15",
                                "migration_policy_diff": True, "secondary_read_paths": []}]}
        rc, out, err = run(payload)
        self.assertIn("8.19.15 < fixed 8.19.21 (same 8.x branch)", out)

    def test_patch_releases_not_flagged(self):
        payload = {"engines": [{"product": "pinot", "version": "1.6.1", "migration_policy_diff": True}]}
        rc, out, err = run(payload)
        self.assertEqual(rc, 0)
        self.assertNotIn("unpatched_engine", out)

    def test_unparseable_version_reported_not_crashed(self):
        payload = {"engines": [{"product": "pinot", "version": "1.6.1-rc1",
                                "migration_policy_diff": True}]}
        rc, out, err = run(payload)
        self.assertEqual(rc, 0)
        self.assertIn("malformed_entry", out)

    def test_missing_version_is_flagged(self):
        payload = {"engines": [{"product": "pinot", "migration_policy_diff": True}]}
        rc, out, err = run(payload)
        self.assertEqual(rc, 0)
        self.assertIn("no version declared", out)

    def test_null_and_wrong_type_fields_do_not_crash(self):
        payload = {"engines": [
            {"product": "elasticsearch", "version": "8.19.15",
             "secondary_read_paths": None, "rls_policies": None},
            "elasticsearch-not-a-dict",
            {"product": "pinot", "version": "1.6.1", "migration_policy_diff": True,
             "reader_handle_ttl_minutes": "120"},
        ]}
        rc, out, err = run(payload)
        self.assertEqual(rc, 0)
        self.assertIn("malformed_entry", out)          # the string entry is reported, not fatal
        self.assertIn("TTL 120 min", out)              # numeric string still checked

    def test_non_object_json_is_error(self):
        for payload in ([1, 2], "just a string"):
            rc, out, err = run(payload)
            self.assertEqual(rc, 2)
            self.assertIn("'engines'", err)

    def test_engines_as_object_is_error(self):
        rc, out, err = run({"engines": {"a": {"product": "pinot"}}})
        self.assertEqual(rc, 2)


    def test_missing_file(self):
        p = subprocess.run([sys.executable, SCRIPT, "/nonexistent/x.json"],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)
        self.assertIn("ERROR", p.stderr)


if __name__ == "__main__":
    unittest.main()