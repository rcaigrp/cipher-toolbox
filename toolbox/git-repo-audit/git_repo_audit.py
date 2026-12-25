#!/usr/bin/env python3
"""git-repo-audit - read-only supply-chain/compromise audit of a LOCAL git repo.

Audit a clone or mirror you are about to trust (feed to CI/CD, an Argo CD
repo-server, a build system, or a human reviewer) against the bug/artifact
CLASSES that have enabled repository compromise repeatedly:

  HIGH
    GITCFG_EXEC_OPTION   git config (local, or --include-global) carries a
                         command-executing option: core.fsmonitor,
                         core.sshCommand, core.pager, core.editor,
                         core.gitProxy, credential.helper starting with '!',
                         filter.<name>.clean/.smudge, alias.* starting with '!'.
                         Any of these makes `git` run arbitrary commands.
    SYMLINK_INTO_GIT     a tracked symlink (tree mode 120000) whose target
                         points into the repository's .git directory - the
                         artefact class behind CVE-2026-159562 (repo-server
                         follows committed symlinks into .git and lets a
                         committed git config run commands on fetch).
    REMOTE_URL_CRED      a configured remote URL embeds credentials
                         (user:pass@) or uses the ext:: transport.
    GITMODULES_URL       a committed .gitmodules entry uses ext:: transport or
                         embeds credentials in its URL.
  MEDIUM
    SYMLINK_META_FILE    a tracked symlink targets .gitmodules/.gitattributes
                         (submodule/filter redirection artefacts).
    COMMITTED_HOOK       a tracked file in a hook-like location
                         (.githooks/, hooks/) with the executable bit set.
    HOOKS_DIR_EXEC       an executable (non-.sample) file in <gitdir>/hooks.
    HOOKS_PATH_EXTERNAL  core.hooksPath points outside the repository.
    UNSIGNED_COMMIT      (with --require-signatures) HEAD is not signed.
  INFO
    UNSIGNED_COMMIT      HEAD commit has no valid signature (advisory only
                         unless --require-signatures).
    ALTERNATES           <gitdir>/objects/info/alternates exists (object-store
                         redirection; legitimate in some setups - review).

Usage:
  python3 git_repo_audit.py [repo_path]            # audit HEAD tree + config
  python3 git_repo_audit.py --history repo_path    # also walk all commits
  python3 git_repo_audit.py --json repo_path
  python3 git_repo_audit.py --min-severity HIGH repo_path
  python3 git_repo_audit.py --fail-on INFO repo_path

Exit codes:
  0  no findings at/above the exit threshold (default: HIGH or MEDIUM)
  1  at least one finding at/above the threshold
  2  usage error / not a git repository / git failed

Read-only guarantee: only git read commands are run (rev-parse, ls-tree,
cat-file, rev-list, config --list, remote -v, log). Nothing is written, no
network access, no checkout. Findings redact URL credentials before printing.
"""

import argparse
import json
import os
import re
import shlex
import subprocess
import sys

SEVERITIES = ("INFO", "MEDIUM", "HIGH")
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# A symlink target "points into .git" when a path component is exactly .git
# (absolute or relative, e.g. ../.git/config, /repo/.git/HEAD) or the target
# lives under a .git/ tree (e.g. ../mirror.git/.git/config).
RE_GIT_DIR_TARGET = re.compile(r"(^|/)\.git(/|$)")
# Meta-files whose redirection is its own artefact class (kit YARA parity).
RE_META_TARGET = re.compile(r"\.(gitmodules|gitattributes)$")

# git config options that execute commands (value or key dependent).
EXEC_CONFIG_KEYS = {
    "core.fsmonitor", "core.sshcommand", "core.pager", "core.editor",
    "core.gitproxy", "credential.helper",
}
# Key prefixes that are exec vectors when the VALUE starts with '!'
EXEC_VALUE_PREFIX_KEYS = ("alias.",)
# filter.<name>.clean / .smudge run arbitrary commands (defined in config,
# referenced by .gitattributes).
RE_FILTER_KEY = re.compile(r"^filter\.[^.]+\.(clean|smudge|process)$")

REPO_DIR_NAME = ".git"
HOOK_LIKE_DIRS = (".githooks/", "hooks/")
MAX_CONFIG_VALUE_SHOW = 120


def run_git(repo, *args, check=False):
    """Run a read-only git command; return (rc, stdout, stderr).

    Accepts argv items as strings; each string is shell-split (shlex) so
    callers can write self.git("rev-parse --is-inside-work-tree"). Never uses
    a shell - shlex.split only tokenises."""
    argv = []
    for a in args:
        argv.extend(shlex.split(a) if isinstance(a, str) else [str(a)])
    try:
        p = subprocess.run(
            ["git", "-C", repo, *argv],
            capture_output=True, text=True, timeout=120,
        )
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 127, "", str(e)


def redact_url(url):
    """Mask userinfo (user:pass@) in a URL so reports are safe to paste."""
    m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*://)([^/@]*)@", url)
    if m:
        return url[: m.end(1)] + "[REDACTED]@" + url[m.end():]
    return url


def redact_ext(url):
    """ext:: transport URLs can carry arbitrary commands - mask the payload."""
    if url.startswith("ext::"):
        return "ext::[REDACTED]"
    return url


class Finding:
    def __init__(self, rule, severity, detail, path=None):
        self.rule = rule
        self.severity = severity
        self.detail = detail
        self.path = path

    def to_dict(self):
        return {
            "rule": self.rule,
            "severity": self.severity,
            "detail": self.detail,
            "path": self.path,
        }

    def __str__(self):
        loc = " at %s" % self.path if self.path else ""
        return "%-6s %-22s %s%s" % (self.severity, self.rule, self.detail, loc)


class GitRepoAudit:
    def __init__(self, repo, include_global=False, history=False,
                 max_commits=5000, require_signatures=False):
        self.repo = os.path.abspath(repo)
        self.include_global = include_global
        self.history = history
        self.max_commits = max_commits
        self.require_signatures = require_signatures
        self.findings = []
        self.errors = []

    # -- helpers ---------------------------------------------------------
    def add(self, rule, severity, detail, path=None):
        self.findings.append(Finding(rule, severity, detail, path))

    def git(self, *args, check=False):
        rc, out, err = run_git(self.repo, *args)
        if rc != 0 and check:
            self.errors.append("git %s: %s" % (" ".join(args), err.strip() or "rc=%d" % rc))
        return rc, out, err

    # -- individual checks ------------------------------------------------
    def check_repo_valid(self):
        rc, out, _ = self.git("rev-parse --is-inside-work-tree", check=False)
        rc2, gitdir, _ = self.git("rev-parse --absolute-git-dir")
        if rc != 0 and rc2 != 0:
            return None
        bare = False
        rc3, isbare, _ = self.git("rev-parse --is-bare-repository")
        if rc3 == 0:
            bare = isbare.strip() == "true"
        return {"gitdir": gitdir.strip(), "bare": bare}

    def check_config(self):
        """Scan local (and optionally global) git config for exec options."""
        scopes = ["--local"] + (["--global"] if self.include_global else [])
        for scope in scopes:
            rc, out, _ = self.git("config", scope, "--list", "-z")
            if rc != 0:
                continue  # e.g. no global config file - not an error
            # With -z, git prints each setting as "key\n" followed by the
            # value, records separated by NUL (key\nvalue\0key\nvalue\0...).
            records = out.split("\0")
            for rec in records:
                if not rec:
                    continue
                key, _, value = rec.partition("\n")
                k = key.lower()
                hit = None
                if k in EXEC_CONFIG_KEYS:
                    hit = "%s=%s" % (key, value[:MAX_CONFIG_VALUE_SHOW])
                    if k == "credential.helper" and not value.startswith("!"):
                        hit = None  # non-shell helper: not an exec vector
                elif RE_FILTER_KEY.match(k):
                    hit = "%s=%s" % (key, value[:MAX_CONFIG_VALUE_SHOW])
                elif k.startswith(EXEC_VALUE_PREFIX_KEYS) and value.startswith("!"):
                    hit = "%s=%s" % (key, value[:MAX_CONFIG_VALUE_SHOW])
                if hit:
                    self.add("GITCFG_EXEC_OPTION", "HIGH",
                             "%s config carries exec option: %s" % (scope, hit))

    def check_hooks_path(self):
        """core.hooksPath: where git loads hooks from for this repo."""
        key = "core.hookspath"
        rc, out, _ = self.git("config", "--local", "--get", key)
        source = "--local"
        if rc != 0 and self.include_global:
            rc, out, _ = self.git("config", "--global", "--get", key)
            source = "--global"
        if rc != 0 or not out.strip():
            return
        value = out.strip()
        resolved = os.path.realpath(os.path.join(self.repo, value)
                                    if not os.path.isabs(value) else value)
        # Only "external" counts: a hooksPath inside the repo (e.g. a
        # committed .githooks/ directory) is the normal, benign pattern.
        rel = os.path.relpath(resolved, self.repo)
        inside = not (rel == os.pardir or rel.startswith(os.pardir + os.sep))
        if inside:
            return  # a hooks dir inside the repo (e.g. committed .githooks/) is normal
        self.add("HOOKS_PATH_EXTERNAL", "MEDIUM",
                 "%s config redirects hooks outside the repo: core.hooksPath=%r"
                 " (resolves to %s)" % (source, value, resolved))

    def check_remotes(self):
        rc, out, _ = self.git("remote", "-v")
        if rc != 0:
            return
        seen = set()
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            name, url = parts[0], parts[1]
            if url in seen:
                continue
            seen.add(url)
            if url.startswith("ext::"):
                self.add("REMOTE_URL_CRED", "HIGH",
                         "remote %r uses ext:: transport: %s" % (name, redact_ext(url)),
                         path=self.repo)
            elif "://" in url:
                m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*://)([^/@]*)@", url)
                if m:
                    self.add("REMOTE_URL_CRED", "HIGH",
                             "remote %r URL embeds credentials: %s" % (name, redact_url(url)),
                             path=self.repo)

    def check_hooks_dir(self, gitdir):
        hooks = os.path.join(gitdir, "hooks")
        if not os.path.isdir(hooks):
            return
        for name in sorted(os.listdir(hooks)):
            if name.endswith(".sample"):
                continue
            p = os.path.join(hooks, name)
            if os.path.isfile(p) and os.access(p, os.X_OK):
                self.add("HOOKS_DIR_EXEC", "MEDIUM",
                         "executable hook (non-sample): %s" % name, path=p)

    def check_alternates(self, gitdir):
        p = os.path.join(gitdir, "objects", "info", "alternates")
        if os.path.isfile(p):
            self.add("ALTERNATES", "INFO",
                     "object-store alternates file present: %s" % p, path=p)

    def _tree_symlinks(self, rev):
        """Yield (path, target) for every mode-120000 entry in rev's tree."""
        rc, out, _ = self.git("ls-tree", "-r", rev)
        if rc != 0:
            return
        for line in out.splitlines():
            # format: "<mode> <type> <object>\t<path>"
            meta, _, path = line.partition("\t")
            fields = meta.split()
            if len(fields) < 3 or fields[0] != "120000":
                continue
            rc2, target, _ = self.git("cat-file", "blob", fields[2])
            if rc2 == 0:
                yield path, target.strip()

    def check_symlink_artefacts(self, revs):
        """Symlink targets into .git / meta-files (the CVE-2026-159562 class)."""
        seen_targets = set()
        for rev in revs:
            for path, target in self._tree_symlinks(rev):
                key = (rev, path, target)
                if key in seen_targets:
                    continue
                seen_targets.add(key)
                if RE_GIT_DIR_TARGET.search(target):
                    self.add("SYMLINK_INTO_GIT", "HIGH",
                             "symlink target points into .git: %s -> %s" % (path, target),
                             path="rev:%s:%s" % (rev, path))
                elif RE_META_TARGET.search(target):
                    self.add("SYMLINK_META_FILE", "MEDIUM",
                             "symlink targets a git meta-file: %s -> %s" % (path, target),
                             path="rev:%s:%s" % (rev, path))

    def check_committed_hooks(self, rev):
        """Executable tracked files in hook-like locations."""
        rc, out, _ = self.git("ls-tree", "-r", rev)
        if rc != 0:
            return
        for line in out.splitlines():
            meta, _, path = line.partition("\t")
            fields = meta.split()
            if len(fields) < 3:
                continue
            mode = fields[0]
            if not (mode == "100755" or mode == "100644" and False):
                if mode != "100755":
                    continue
            if any(path.startswith(d) or ("/" + d) in path for d in HOOK_LIKE_DIRS):
                self.add("COMMITTED_HOOK", "MEDIUM",
                         "executable file in hook-like location: %s" % path,
                         path="rev:%s:%s" % (rev, path))

    def check_gitmodules(self, rev):
        rc, out, _ = self.git("cat-file", "blob", "%s:.gitmodules" % rev)
        if rc != 0:
            return  # no .gitmodules at this rev - fine
        in_subsection = False
        for line in out.splitlines():
            line = line.strip()
            if line.startswith("[") and line.endswith("]"):
                in_subsection = line.lower().startswith("[submodule ")
                continue
            if not in_subsection or "=" not in line:
                continue
            key, _, value = line.partition("=")
            if key.strip().lower() != "url":
                continue
            value = value.strip()
            if value.startswith("ext::"):
                self.add("GITMODULES_URL", "HIGH",
                         ".gitmodules url uses ext:: transport: %s" % redact_ext(value),
                         path="rev:%s:.gitmodules" % rev)
            elif "://" in value and re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://[^/@]*@", value):
                self.add("GITMODULES_URL", "HIGH",
                         ".gitmodules url embeds credentials: %s" % redact_url(value),
                         path="rev:%s:.gitmodules" % rev)

    def check_signature(self):
        rc, out, _ = self.git("log", "-1", "--format=%G?", "HEAD")
        if rc != 0 or not out.strip():
            return
        status = out.strip()
        if status in ("U", "N", "E", "R"):  # unsigned / no sig / expired / revkey
            sev = "MEDIUM" if self.require_signatures else "INFO"
            self.add("UNSIGNED_COMMIT", sev,
                     "HEAD commit is not signed (git status %r)%s"
                     % (status, " [-require-signatures]" if self.require_signatures else ""),
                     path="HEAD")

    # -- driver -----------------------------------------------------------
    def run(self):
        info = self.check_repo_valid()
        if info is None:
            return 2, "not a git repository: %s" % self.repo
        self.gitdir = info["gitdir"]

        # HEAD-dependent checks need at least one commit.
        rc, head, _ = self.git("rev-parse", "--verify", "HEAD")
        has_head = rc == 0
        if has_head:
            revs = ["HEAD"]
            if self.history:
                rc2, out, _ = self.git("rev-list", "--all",
                                       "--max-count=%d" % self.max_commits)
                if rc2 == 0:
                    revs = out.split() or ["HEAD"]
            self.check_symlink_artefacts(revs)
            self.check_committed_hooks("HEAD")
            self.check_gitmodules("HEAD")
            self.check_signature()
        else:
            self.findings  # empty repo: nothing committed to audit
            self.errors.append("repository has no commits (nothing to audit beyond config)")

        self.check_config()
        self.check_hooks_path()
        self.check_remotes()
        self.check_hooks_dir(self.gitdir)
        self.check_alternates(self.gitdir)
        return 0, None


def main(argv=None):
    ap = argparse.ArgumentParser(
        prog="git_repo_audit.py",
        description="Read-only supply-chain/compromise audit of a local git "
                    "repo or mirror (symlink-into-.git artefacts, exec-vector "
                    "git config, credentialed remotes/submodules, hooks). "
                    "Runs only git read commands; never writes, never networks.",
    )
    ap.add_argument("repo", nargs="?", default=".",
                    help="path to the git repository to audit (default: cwd)")
    ap.add_argument("--history", action="store_true",
                    help="walk all commits (rev-list --all) instead of HEAD only")
    ap.add_argument("--max-commits", type=int, default=5000,
                    help="cap for --history walks (default 5000)")
    ap.add_argument("--include-global", action="store_true",
                    help="also audit the user's global git config")
    ap.add_argument("--require-signatures", action="store_true",
                    help="treat an unsigned HEAD commit as MEDIUM instead of INFO")
    ap.add_argument("--min-severity", choices=SEVERITIES, default="INFO",
                    help="lowest severity to report (default INFO)")
    ap.add_argument("--fail-on", choices=SEVERITIES, default="MEDIUM",
                    help="lowest severity that makes the exit code 1 "
                         "(default MEDIUM; HIGH always fails)")
    ap.add_argument("--json", action="store_true", help="emit JSON on stdout")
    args = ap.parse_args(argv)

    if not os.path.isdir(args.repo):
        print("error: not a directory: %s" % args.repo, file=sys.stderr)
        return 2

    auditor = GitRepoAudit(
        args.repo,
        include_global=args.include_global,
        history=args.history,
        max_commits=args.max_commits,
        require_signatures=args.require_signatures,
    )
    rc, err = auditor.run()
    if rc == 2:
        print("error: %s" % err, file=sys.stderr)
        return 2

    min_rank = SEV_RANK[args.min_severity]
    fail_rank = SEV_RANK[args.fail_on]
    findings = [f for f in auditor.findings if SEV_RANK[f.severity] >= min_rank]

    if args.json:
        print(json.dumps({
            "repo": auditor.repo,
            "history": args.history,
            "findings": [f.to_dict() for f in findings],
            "errors": auditor.errors,
            "exit": 1 if any(SEV_RANK[f.severity] >= fail_rank for f in findings) else 0,
        }, indent=2))
    else:
        print("git-repo-audit: %s" % auditor.repo)
        if not findings:
            print("  no findings at/above %s" % args.min_severity)
        for f in findings:
            print("  " + str(f))
        for e in auditor.errors:
            print("  note: %s" % e)
        high = sum(1 for f in findings if f.severity == "HIGH")
        med = sum(1 for f in findings if f.severity == "MEDIUM")
        info = sum(1 for f in findings if f.severity == "INFO")
        print("  summary: %d HIGH, %d MEDIUM, %d INFO" % (high, med, info))

    exit_code = 1 if any(SEV_RANK[f.severity] >= fail_rank for f in findings) else 0
    return exit_code


if __name__ == "__main__":
    sys.exit(main())