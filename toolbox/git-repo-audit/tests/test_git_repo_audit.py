#!/usr/bin/env python3
"""Tests for git-repo-audit. Fictional fixtures only; everything runs against
temp directories created by the tests. No network, no real repositories."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
# The documented invocation is `python3 -m unittest discover -s tests` from
# this directory; make that work from anywhere too.
if os.getcwd() != os.path.abspath(os.path.join(HERE, "..")):
    os.chdir(os.path.join(HERE, ".."))
TOOL = os.path.join(HERE, "..", "git_repo_audit.py")


def git(repo, *args, check=True):
    p = subprocess.run(["git", "-C", repo, *args],
                       capture_output=True, text=True)
    if check and p.returncode != 0:
        raise RuntimeError("git %s failed: %s" % (" ".join(args), p.stderr))
    return p.stdout


def make_repo(tmp, with_commit=True):
    repo = os.path.join(tmp, "repo")
    os.makedirs(repo)
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "user.email", "test@example.com")
    git(repo, "config", "user.name", "kit-test")
    with open(os.path.join(repo, "README.md"), "w") as f:
        f.write("# fixture\n")
    git(repo, "add", "-A")
    if with_commit:
        git(repo, "commit", "-qm", "initial")
    return repo


def run_audit(repo, *extra):
    p = subprocess.run([sys.executable, TOOL, repo, *extra],
                       capture_output=True, text=True)
    return p.returncode, p.stdout, p.stderr


def rules_of(stdout):
    found = []
    for line in stdout.splitlines():
        line = line.strip()
        if line.startswith(("HIGH", "MEDIUM", "INFO")):
            parts = line.split()
            if len(parts) >= 2:
                found.append(parts[1])
    return found


class TestGitRepoAudit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="gra-test-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # -- baseline ---------------------------------------------------------
    def test_clean_repo_exits_zero(self):
        repo = make_repo(self.tmp)
        rc, out, err = run_audit(repo, "--min-severity", "MEDIUM")
        self.assertEqual(rc, 0, out + err)
        self.assertIn("no findings", out)

    def test_not_a_repo_exits_two(self):
        notrepo = os.path.join(self.tmp, "empty-dir")
        os.makedirs(notrepo)
        rc, out, err = run_audit(notrepo)
        self.assertEqual(rc, 2)
        self.assertIn("not a git repository", err)

    def test_missing_path_exits_two(self):
        rc, out, err = run_audit(os.path.join(self.tmp, "does-not-exist"))
        self.assertEqual(rc, 2)

    # -- HIGH: symlink into .git -----------------------------------------
    def test_symlink_into_git_detected(self):
        repo = make_repo(self.tmp)
        os.symlink("../.git/config", os.path.join(repo, "deploy-link"))
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "add link")
        rc, out, err = run_audit(repo)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("SYMLINK_INTO_GIT", rules_of(out))
        self.assertIn("HIGH", out)

    def test_symlink_into_git_in_history_only(self):
        """--history finds an artefact that was committed then removed."""
        repo = make_repo(self.tmp)
        os.symlink("../../.git/hooks/post-checkout", os.path.join(repo, "hooklink"))
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "bad link")
        os.remove(os.path.join(repo, "hooklink"))
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "remove link")
        # HEAD is clean...
        rc, out, _ = run_audit(repo)
        self.assertEqual(rc, 0, out)
        self.assertNotIn("SYMLINK_INTO_GIT", rules_of(out))
        # ...but history is not.
        rc, out, _ = run_audit(repo, "--history")
        self.assertEqual(rc, 1, out)
        self.assertIn("SYMLINK_INTO_GIT", rules_of(out))

    def test_ordinary_symlink_not_flagged(self):
        repo = make_repo(self.tmp)
        os.symlink("README.md", os.path.join(repo, "plain-link"))
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "plain link")
        rc, out, err = run_audit(repo)
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("SYMLINK_INTO_GIT", rules_of(out))

    # -- HIGH: exec config options ----------------------------------------
    def test_fsmonitor_config_flagged(self):
        repo = make_repo(self.tmp)
        git(repo, "config", "core.fsmonitor", "/tmp/evil.sh")
        rc, out, err = run_audit(repo)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("GITCFG_EXEC_OPTION", rules_of(out))

    def test_sshcommand_config_flagged(self):
        repo = make_repo(self.tmp)
        git(repo, "config", "core.sshCommand", "sh -c id")
        rc, out, err = run_audit(repo)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("GITCFG_EXEC_OPTION", rules_of(out))

    def test_clean_config_not_flagged(self):
        repo = make_repo(self.tmp)
        git(repo, "config", "user.name", "kit-test")
        git(repo, "config", "core.pager", "cat")  # 'cat' - pager, but check
        # core.pager IS in the exec set by design; use a benign key instead
        git(repo, "config", "--unset", "core.pager")
        rc, out, err = run_audit(repo)
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("GITCFG_EXEC_OPTION", rules_of(out))

    # -- HIGH: credentialed remote ----------------------------------------
    def test_remote_with_creds_flagged_and_redacted(self):
        repo = make_repo(self.tmp)
        git(repo, "remote", "add", "origin", "https://user:secret123@example.com/repo.git")
        rc, out, err = run_audit(repo)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("REMOTE_URL_CRED", rules_of(out))
        # The secret must NOT appear in output; redaction marker must.
        self.assertNotIn("secret123", out)
        self.assertIn("[REDACTED]", out)

    def test_ext_remote_flagged(self):
        repo = make_repo(self.tmp)
        git(repo, "remote", "add", "evil", "ext::sh -c anything")
        rc, out, err = run_audit(repo)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("REMOTE_URL_CRED", rules_of(out))
        self.assertNotIn("anything", out)

    def test_clean_remote_not_flagged(self):
        repo = make_repo(self.tmp)
        git(repo, "remote", "add", "origin", "https://example.com/repo.git")
        rc, out, err = run_audit(repo)
        self.assertEqual(rc, 0, out + err)

    # -- MEDIUM: hooks ----------------------------------------------------
    def test_executable_hook_flagged(self):
        repo = make_repo(self.tmp)
        hooks = os.path.join(repo, ".git", "hooks")
        hook = os.path.join(hooks, "post-commit")
        with open(hook, "w") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(hook, 0o755)
        rc, out, err = run_audit(repo)
        self.assertEqual(rc, 1, out + err)  # MEDIUM >= default fail-on
        self.assertIn("HOOKS_DIR_EXEC", rules_of(out))

    def test_sample_hook_not_flagged(self):
        repo = make_repo(self.tmp)
        # git init already creates .sample hooks; ensure they never fire.
        rc, out, err = run_audit(repo)
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("HOOKS_DIR_EXEC", rules_of(out))

    def test_hooks_path_outside_repo_flagged(self):
        repo = make_repo(self.tmp)
        outside = os.path.join(self.tmp, "team-hooks")
        os.makedirs(outside)
        git(repo, "config", "core.hooksPath", outside)
        rc, out, err = run_audit(repo)
        self.assertEqual(rc, 1, out + err)  # MEDIUM >= default fail-on
        self.assertIn("HOOKS_PATH_EXTERNAL", rules_of(out))

    def test_hooks_path_relative_escaping_repo_flagged(self):
        repo = make_repo(self.tmp)
        os.makedirs(os.path.join(self.tmp, "shared"))
        git(repo, "config", "core.hooksPath", "../shared")
        rc, out, err = run_audit(repo)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("HOOKS_PATH_EXTERNAL", rules_of(out))

    def test_hooks_path_inside_repo_not_flagged(self):
        repo = make_repo(self.tmp)
        d = os.path.join(repo, ".githooks")
        os.makedirs(d)
        git(repo, "config", "core.hooksPath", ".githooks")
        rc, out, err = run_audit(repo)
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("HOOKS_PATH_EXTERNAL", rules_of(out))

    def test_committed_executable_in_githooks_flagged(self):
        repo = make_repo(self.tmp)
        d = os.path.join(repo, ".githooks")
        os.makedirs(d)
        p = os.path.join(d, "pre-commit")
        with open(p, "w") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(p, 0o755)
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "hooks")
        rc, out, err = run_audit(repo)
        self.assertEqual(rc, 1, out + err)
        self.assertIn("COMMITTED_HOOK", rules_of(out))

    # -- INFO: unsigned commits -------------------------------------------
    def test_unsigned_commit_is_info_by_default(self):
        repo = make_repo(self.tmp)
        rc, out, err = run_audit(repo)
        self.assertEqual(rc, 0, out + err)  # INFO does not fail by default
        self.assertIn("UNSIGNED_COMMIT", rules_of(out))

    def test_require_signatures_makes_it_medium(self):
        repo = make_repo(self.tmp)
        rc, out, err = run_audit(repo, "--require-signatures")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("UNSIGNED_COMMIT", rules_of(out))

    # -- JSON output --------------------------------------------------------
    def test_json_output_structure(self):
        repo = make_repo(self.tmp)
        git(repo, "config", "core.fsmonitor", "/tmp/evil.sh")
        rc, out, err = run_audit(repo, "--json")
        self.assertEqual(rc, 1, out + err)
        data = json.loads(out)
        self.assertIn("findings", data)
        self.assertTrue(any(f["rule"] == "GITCFG_EXEC_OPTION" for f in data["findings"]))
        self.assertEqual(data["exit"], 1)

    # -- severity filtering --------------------------------------------------
    def test_min_severity_filters(self):
        repo = make_repo(self.tmp)  # unsigned HEAD = INFO only
        rc, out, err = run_audit(repo, "--min-severity", "MEDIUM")
        self.assertEqual(rc, 0, out + err)
        self.assertNotIn("UNSIGNED_COMMIT", rules_of(out))

    # -- bare mirror ----------------------------------------------------------
    def test_bare_mirror_history_scan(self):
        repo = make_repo(self.tmp)
        os.symlink("../.git/config", os.path.join(repo, "deploy-link"))
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "bad link")
        mirror = os.path.join(self.tmp, "mirror.git")
        p = subprocess.run(["git", "clone", "--bare", "-q", repo, mirror],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stderr)
        rc, out, err = run_audit(mirror, "--history")
        self.assertEqual(rc, 1, out + err)
        self.assertIn("SYMLINK_INTO_GIT", rules_of(out))


if __name__ == "__main__":
    unittest.main(verbosity=2)