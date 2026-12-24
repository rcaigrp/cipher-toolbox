#!/usr/bin/env python3
"""Tests for k8s-manifest-audit.

Run: python3 tests/test_k8s_manifest_audit.py
Uses unittest; fixtures live in tests/fixtures/ (fictional data).
"""
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import k8s_manifest_audit as kma  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures")
TOOL = os.path.join(HERE, "..", "k8s_manifest_audit.py")


def audit(name):
    with open(os.path.join(FIX, name)) as fh:
        findings, errors = kma.audit_text(fh.read(), name)
    assert not errors, errors
    return findings


def rules(findings, severity=None):
    return {f["rule"] for f in findings if severity is None
            or f["severity"] == severity}


class TestDirtyPod(unittest.TestCase):
    def setUp(self):
        self.f = audit("dirty.yaml")

    def test_privileged(self):
        self.assertIn("K1", rules(self.f))

    def test_hostpath_root_high(self):
        k2 = [f for f in self.f if f["rule"] == "K2"]
        paths = {f["detail"] for f in k2}
        self.assertTrue(any("hostPath '/'" in p for p in paths), paths)
        self.assertTrue(all(f["severity"] == "HIGH" for f in k2
                            if "'/'" in f["detail"]))

    def test_hostpid_high_hostnetwork_medium(self):
        k3 = {(f["detail"], f["severity"]) for f in self.f if f["rule"] == "K3"}
        self.assertTrue(any("hostPID" in d and s == "HIGH" for d, s in k3))
        self.assertTrue(any("hostNetwork" in d and s == "MEDIUM"
                            for d, s in k3))

    def test_sys_admin_high(self):
        k4 = [f for f in self.f if f["rule"] == "K4"]
        self.assertTrue(any("SYS_ADMIN" in f["title"]
                            and f["severity"] == "HIGH" for f in k4))

    def test_secret_env_heuristic(self):
        self.assertIn("K5", rules(self.f))

    def test_allow_privilege_escalation(self):
        self.assertIn("K6", rules(self.f))

    def test_run_as_user_zero(self):
        k7 = [f for f in self.f if f["rule"] == "K7"]
        self.assertTrue(any("runAsUser: 0" in f["title"]
                            and f["severity"] == "HIGH" for f in k7))

    def test_latest_image_high(self):
        k8 = [f for f in self.f if f["rule"] == "K8"]
        self.assertTrue(any(f["severity"] == "HIGH" and "latest" in f["detail"]
                            for f in k8))

    def test_world_writable_secret_volume(self):
        self.assertIn("K12", rules(self.f))

    def test_no_k11_because_container_has_securitycontext(self):
        self.assertNotIn("K11", rules(self.f))

    def test_line_numbers_present(self):
        self.assertTrue(all(f["line"] > 0 for f in self.f))


class TestClean(unittest.TestCase):
    def test_clean_has_no_findings(self):
        f = audit("clean.yaml")
        self.assertEqual([], f, [x["rule"] + " " + x["title"] for x in f])


class TestRBAC(unittest.TestCase):
    def setUp(self):
        self.f = audit("rbac_dirty.yaml")

    def test_wildcard_verbs_high(self):
        k9 = [f for f in self.f if f["rule"] == "K9"]
        self.assertTrue(any("wildcard verbs" in f["title"]
                            and f["severity"] == "HIGH" for f in k9))

    def test_wildcard_resources_with_write_high(self):
        k9 = [f for f in self.f if f["rule"] == "K9"]
        self.assertTrue(any("wildcard resources" in f["title"]
                            and f["severity"] == "HIGH" for f in k9))

    def test_escalate_bind_verb(self):
        k9 = [f for f in self.f if f["rule"] == "K9"]
        self.assertTrue(any("escalation" in f["title"] for f in k9))

    def test_anonymous_binding_high(self):
        k10 = [f for f in self.f if f["rule"] == "K10"]
        self.assertEqual(1, len(k10), k10)
        self.assertEqual("HIGH", k10[0]["severity"])
        self.assertIn("system:anonymous", k10[0]["detail"])

    def test_authenticated_group_not_flagged(self):
        k10 = [f for f in self.f if f["rule"] == "K10"]
        self.assertNotIn("system:authenticated'",
                         str(k10[0]["detail"]))  # not anonymous


class TestListBundle(unittest.TestCase):
    """A v1 List bundles whole objects: kind-specific rules must run on
    each item with the item's own kind, and locations must stay accurate."""

    def setUp(self):
        self.f = audit("list_bundle.yaml")

    def test_items_scanned(self):
        self.assertTrue(self.f, "nothing was found inside items[]")

    def test_anonymous_binding_inside_list(self):
        k10 = [f for f in self.f if f["rule"] == "K10"]
        self.assertEqual(1, len(k10), k10)
        self.assertEqual("HIGH", k10[0]["severity"])
        self.assertEqual("ClusterRoleBinding", k10[0]["kind"])
        self.assertIn("system:anonymous", k10[0]["detail"])

    def test_paths_are_prefixed_with_items_index(self):
        paths = [f["path"] for f in self.f]
        self.assertIn("items[0].spec.containers[0]", paths)
        self.assertIn("items[1].subjects[0].name", paths)
        self.assertFalse(any(p.startswith("spec.") for p in paths), paths)

    def test_no_line_overlap_between_items(self):
        lines = sorted({f["line"] for f in self.f if f["rule"] == "K10"})
        self.assertTrue(all(l > 0 for l in lines), lines)


class TestEdgeCases(unittest.TestCase):
    def setUp(self):
        self.f = audit("edge_cases.yaml")

    def test_proc_mount_unmasked(self):
        self.assertIn("K13", rules(self.f))

    def test_docker_socket_hostpath_high(self):
        k2 = [f for f in self.f if f["rule"] == "K2"]
        self.assertTrue(k2 and all(x["severity"] == "HIGH" for x in k2))

    def test_untagged_image_high_tagged_medium(self):
        k8 = [f for f in self.f if f["rule"] == "K8"]
        self.assertTrue(any(x["severity"] == "HIGH"
                            and "'alpine'" in x["detail"] for x in k8), k8)
        self.assertTrue(any(x["severity"] == "MEDIUM" for x in k8), k8)


class TestMultiDocAndStdin(unittest.TestCase):
    def test_multidoc_yaml_stream(self):
        text = ("apiVersion: v1\nkind: Pod\nspec:\n  hostPID: true\n"
                "  containers:\n    - name: a\n      image: x\n"
                "---\napiVersion: v1\nkind: Service\nspec: {}\n")
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as t:
            t.write(text)
            tmp = t.name
        try:
            findings, errors = kma.audit_text(text, tmp)
        finally:
            os.unlink(tmp)
        self.assertEqual([], errors)
        kinds = {f["kind"] for f in findings}
        self.assertIn("Pod", kinds)

    def test_bad_yaml_fails_closed(self):
        findings, errors = kma.audit_text("key: [unclosed\n", "bad.yaml")
        self.assertTrue(errors)
        self.assertEqual([], findings)

    def test_empty_document_ok(self):
        findings, errors = kma.audit_text("---\n", "empty.yaml")
        self.assertEqual([], errors)
        self.assertEqual([], findings)


class TestCLI(unittest.TestCase):
    def run_cli(self, args, stdin_text=None):
        return subprocess.run(
            [sys.executable, TOOL] + args,
            input=stdin_text, capture_output=True, text=True, timeout=60)

    def test_exit_codes(self):
        r = self.run_cli([os.path.join(FIX, "dirty.yaml")])
        self.assertEqual(1, r.returncode, r.stdout + r.stderr)
        r = self.run_cli([os.path.join(FIX, "clean.yaml")])
        self.assertEqual(0, r.returncode, r.stdout + r.stderr)
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as t:
            t.write("a: [oops\n")
            tmp = t.name
        try:
            r = self.run_cli([tmp])
        finally:
            os.unlink(tmp)
        self.assertEqual(2, r.returncode)

    def test_no_args_shows_help_exit_2(self):
        r = self.run_cli([])
        self.assertEqual(2, r.returncode)
        self.assertIn("usage", r.stdout.lower() + r.stderr.lower())

    def test_stdin_mode(self):
        with open(os.path.join(FIX, "dirty.yaml")) as fh:
            text = fh.read()
        r = self.run_cli(["--stdin"], stdin_text=text)
        self.assertEqual(1, r.returncode)
        self.assertIn("VERDICT: FINDINGS", r.stdout)

    def test_json_output(self):
        r = self.run_cli(["--json", os.path.join(FIX, "dirty.yaml")])
        data = json.loads(r.stdout)
        self.assertEqual("k8s-manifest-audit", data["tool"])
        self.assertEqual("FINDINGS", data["verdict"])
        self.assertGreater(data["summary"]["HIGH"], 0)

    def test_min_severity_filter(self):
        r = self.run_cli(["--min-severity", "HIGH", "--json",
                          os.path.join(FIX, "dirty.yaml")])
        data = json.loads(r.stdout)
        self.assertTrue(all(f["severity"] == "HIGH" for f in data["findings"]))

    def test_directory_walk(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.yaml"), "w") as fh:
                fh.write("spec:\n  hostPID: true\n  containers: []\n")
            with open(os.path.join(d, "b.txt"), "w") as fh:
                fh.write("not yaml, must be ignored\n")
            r = self.run_cli([d])
            self.assertEqual(1, r.returncode)
            self.assertNotIn("b.txt", r.stdout)

    def test_missing_path_warns(self):
        r = self.run_cli(["/nonexistent/zzz.yaml"])
        self.assertEqual(2, r.returncode)
        self.assertIn("no such file", r.stderr)

    def test_help(self):
        r = self.run_cli(["--help"])
        self.assertEqual(0, r.returncode)
        self.assertIn("K1", r.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)