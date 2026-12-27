#!/usr/bin/env python3
"""persistence_hunt.py — read-only audit of Linux persistence mechanisms.

Scans the classic boot/login/background-execution locations an attacker uses to
keep access (cron, systemd units, init scripts, rc.local, shell profiles,
ld.so.preload, udev rules, apt hooks, authorized_keys) and flags:

  * remote-fetch-and-execute one-liners (curl/wget | sh, /dev/tcp, nc -e)
  * root-run mechanisms pointing at world-writable paths or scripts
  * group/world-writable persistence files or directories
  * /etc/ld.so.preload presence (always review)
  * suspicious udev RUN+= rules and apt Pre/Post-Invoke hooks
  * authorized_keys permission problems

Stdlib only. Read-only: never modifies, deletes or downloads anything.
Scan another filesystem tree (e.g. a mounted image or a test fixture) with
--root PREFIX.

Exit codes: 0 = no findings, 1 = findings, 2 = usage/scan error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys

SEVERITIES = ("INFO", "LOW", "MEDIUM", "HIGH")

# ---------------------------------------------------------------- patterns ---

RE_FETCH_EXEC = re.compile(
    r"(?:curl|wget)\b[^\n|;&]{0,200}?\|\s*(?:sudo\s+)?(?:ba|z|k|dash)?sh\b", re.I)
RE_REVERSE_SHELL = re.compile(r"/dev/(?:tcp|udp)/|\bnc\s+-[a-z]*e\b|\bbash\s+-i\s*>&\b", re.I)
# A directive's *payload* is what the first word of the value is: systemd takes
# the value's first field as the program to run, so the tmp path only matters
# when it is that program (an attacker dropping /tmp/.x/stage.sh) or when a
# shell is used to interpret it (sh -c '/tmp/x.sh'). Matching a tmp path
# anywhere on the line would flag every benign unit that merely mentions
# /tmp (e.g. ExecStop=/usr/bin/rm -f /var/tmp/stale.pid), so the payload is
# anchored instead. This mirrors the cron check, which requires RE_SHELL_INVOKE
# before it trusts a /tmp path.
RE_TMP_EXEC = re.compile(
    r"\b(?:Exec(?:Start|StartPre|StartPost|Stop|StopPost)|Command|PIDFile)\s*="
    r"\s*(?:[@\-:]{1,2})?"
    r"(?:/tmp/|/var/tmp/|/dev/shm/)"          # payload itself is under a tmp dir
    r"|(?:/usr)?/bin/(?:sh|bash|dash|zsh|python[0-9.]*|perl|ruby)\b[^=\n]*"
    r"(?:/tmp/|/var/tmp/|/dev/shm/)", re.I)  # a shell runs something in a tmp dir
RE_SHELL_INVOKE = re.compile(r"\b(?:sh|bash|dash|zsh|python\d?|perl|ruby)\b.*\b(?:-c|-e)\b", re.I)
RE_UDEV_RUN_TMP = re.compile(r"RUN[+]?=.*(?:/tmp/|/var/tmp/|/dev/shm/|\|\s*(?:ba)?sh)", re.I)
RE_APT_HOOK = re.compile(
    r"DPkg::(?:Pre|Post)-Invoke|APT::Update::(?:Pre|Post)-Invoke|"
    r"APT::Install::(?:Pre|Post)-Invoke", re.I)

WORLD_WRITABLE_EXEC_DIRS = ("/tmp/", "/var/tmp/", "/dev/shm/")

# Directories walked recursively for unit/rule files: rel path under root.
CRON_SPOOLDIRS = ("var/spool/cron/crontabs", "var/spool/cron")
SYSTEMD_DIRS = ("etc/systemd/system", "run/systemd/system")
UDEV_DIRS = ("etc/udev/rules.d", "lib/udev/rules.d")
APT_CONF_DIRS = ("etc/apt/apt.conf.d",)


class Scanner:
    def __init__(self, root: str, quiet: bool = False):
        self.root = os.path.abspath(root)
        self.quiet = quiet
        self.findings: list[dict] = []
        self.checked = 0
        self.errors: list[str] = []

    # ------------------------------------------------------------- helpers --
    def p(self, rel: str) -> str:
        return os.path.join(self.root, rel)

    def exists(self, rel: str) -> bool:
        return os.path.exists(self.p(rel))

    def add(self, sev: str, rel: str, detail: str, line: int | None = None):
        if sev not in SEVERITIES:
            raise ValueError(f"bad severity {sev}")
        self.findings.append({"severity": sev, "path": rel,
                              "line": line, "detail": detail})

    def is_world_writable(self, path: str) -> bool:
        try:
            return bool(os.stat(path).st_mode & stat.S_IWOTH)
        except OSError:
            return False

    def is_group_writable(self, path: str) -> bool:
        try:
            return bool(os.stat(path).st_mode & stat.S_IWGRP)
        except OSError:
            return False

    def read_lines(self, rel: str):
        """Yield (lineno, text); record and skip unreadable files."""
        try:
            with open(self.p(rel), "r", encoding="utf-8", errors="replace") as fh:
                for i, line in enumerate(fh, 1):
                    yield i, line
        except OSError as exc:
            self._error(f"{rel}: {exc.strerror}")

    def _error(self, msg: str):
        """Record a read error once (the same file is often checked twice)."""
        if msg not in self.errors:
            self.errors.append(msg)

    def check_content(self, rel: str):
        """Line-level pattern scan shared by script-ish files."""
        for lineno, line in self.read_lines(rel):
            s = line.strip()
            if not s or s.startswith("#"):
                continue
            if RE_FETCH_EXEC.search(line):
                self.add("HIGH", rel, "remote fetch-and-execute one-liner", lineno)
            elif RE_REVERSE_SHELL.search(line):
                self.add("HIGH", rel, "reverse-shell pattern", lineno)
            elif RE_TMP_EXEC.search(line):
                self.add("HIGH", rel, "exec/timer unit references world-writable path", lineno)

    def check_writable(self, rel: str, as_script: bool = True):
        """Flag group/world-writable persistence files (and writable dirs)."""
        full = self.p(rel)
        try:
            st = os.stat(full)
        except OSError:
            return
        if st.st_mode & stat.S_IWOTH:
            self.add("HIGH", rel, "world-writable persistence file")
        elif st.st_mode & stat.S_IWGRP:
            # Group-writable persistence files are a finding on their own (a
            # same-group user can rewrite anything root will run); `as_script`
            # only raises the severity for files executed as a shell script.
            self.add("MEDIUM", rel, "group-writable persistence file"
                     + (" (executed as a script)" if as_script else ""))

    def check_writable_tree(self, rel: str):
        """Flag writable directories that feed root-run mechanisms."""
        try:
            st = os.stat(self.p(rel))
        except OSError:
            return
        if not stat.S_ISDIR(st.st_mode):
            return
        if self.is_world_writable(rel):
            self.add("HIGH", rel, "world-writable directory feeds root-run mechanisms")
        elif self.is_group_writable(rel):
            self.add("LOW", rel, "group-writable directory feeds root-run mechanisms")

    # -------------------------------------------------------------- checks --
    def scan(self):
        self.check_ld_so_preload()
        self.check_cron()
        self.check_systemd()
        self.check_init_and_rc()
        self.check_profiles()
        self.check_shell_rcs()
        self.check_authorized_keys()
        self.check_udev()
        self.check_apt_hooks()
        self.checked += 9

    def check_ld_so_preload(self):
        rel = "etc/ld.so.preload"
        if self.exists(rel):
            self.add("MEDIUM", rel,
                     "ld.so.preload exists — global library hijack vector; "
                     "verify every entry")

    def check_cron(self):
        self.check_writable_tree("etc/cron.d")
        self.check_writable_tree("var/spool/cron/crontabs")
        files = ["etc/crontab", "etc/cron.hourly/x", "etc/cron.daily/x",
                 "etc/cron.weekly/x", "etc/cron.monthly/x"]
        for d in ("etc/cron.hourly", "etc/cron.daily", "etc/cron.weekly",
                  "etc/cron.monthly", "etc/cron.d"):
            dirpath = self.p(d)
            if os.path.isdir(dirpath):
                try:
                    for name in sorted(os.listdir(dirpath)):
                        files.append(f"{d}/{name}")
                except OSError as exc:
                    self._error(f"{d}: {exc.strerror}")
        for spool in CRON_SPOOLDIRS:
            dirpath = self.p(spool)
            if os.path.isdir(dirpath):
                try:
                    for name in sorted(os.listdir(dirpath)):
                        files.append(f"{spool}/{name}")
                except OSError as exc:
                    self._error(f"{spool}: {exc.strerror}")
        for rel in files:
            if not self.exists(rel) or os.path.isdir(self.p(rel)):
                continue
            self.check_content(rel)
            self.check_writable(rel)
            for lineno, line in self.read_lines(rel):
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                for wwd in WORLD_WRITABLE_EXEC_DIRS:
                    if wwd in s and RE_SHELL_INVOKE.search(s):
                        self.add("MEDIUM", rel,
                                 f"cron entry invokes a script under {wwd}", lineno)
                        break

    def check_systemd(self):
        for base in SYSTEMD_DIRS:
            dirpath = self.p(base)
            if not os.path.isdir(dirpath):
                continue
            self.check_writable_tree(base)
            for dirpath_, _dirs, names in os.walk(dirpath):
                for name in sorted(names):
                    if not (name.endswith((".service", ".timer", ".socket",
                                           ".mount", ".path"))):
                        continue
                    rel = os.path.relpath(os.path.join(dirpath_, name), self.root)
                    self.check_content(rel)
                    self.check_writable(rel, as_script=False)

    def check_init_and_rc(self):
        initd = "etc/init.d"
        dirpath = self.p(initd)
        if os.path.isdir(dirpath):
            try:
                for name in sorted(os.listdir(dirpath)):
                    rel = f"{initd}/{name}"
                    if os.path.isfile(self.p(rel)):
                        self.check_content(rel)
                        self.check_writable(rel, as_script=False)
            except OSError as exc:
                self._error(f"{initd}: {exc.strerror}")
        if self.exists("etc/rc.local") and os.access(self.p("etc/rc.local"), os.X_OK):
            rel = "etc/rc.local"
            self.check_content(rel)
            self.add("INFO", rel, "rc.local is executable and runs at boot — review contents")

    def check_profiles(self):
        self.check_writable_tree("etc/profile.d")
        for rel in ("etc/profile", "etc/environment"):
            if self.exists(rel):
                self.check_content(rel)
                self.check_writable(rel, as_script=False)
        dirpath = self.p("etc/profile.d")
        if os.path.isdir(dirpath):
            try:
                for name in sorted(os.listdir(dirpath)):
                    rel = f"etc/profile.d/{name}"
                    if name.endswith(".sh") and os.path.isfile(self.p(rel)):
                        self.check_content(rel)
                        self.check_writable(rel)
            except OSError as exc:
                self._error(f"etc/profile.d: {exc.strerror}")

    def check_shell_rcs(self):
        homes = []
        if self.exists("root"):
            homes.append("root")
        home_dir = self.p("home")
        if os.path.isdir(home_dir):
            try:
                homes.extend(f"home/{u}" for u in sorted(os.listdir(home_dir)))
            except OSError as exc:
                self._error(f"home: {exc.strerror}")
        for home in homes:
            for rc in (".bashrc", ".profile", ".bash_profile", ".zshrc"):
                rel = f"{home}/{rc}"
                if not self.exists(rel):
                    continue
                self.check_content(rel)
                self.check_writable(rel)

    def check_authorized_keys(self):
        homes = []
        if self.exists("root"):
            homes.append("root")
        home_dir = self.p("home")
        if os.path.isdir(home_dir):
            try:
                homes.extend(f"home/{u}" for u in sorted(os.listdir(home_dir)))
            except OSError:
                pass
        for home in homes:
            ssh_dir = f"{home}/.ssh"
            ak = f"{ssh_dir}/authorized_keys"
            if not self.exists(ak):
                continue
            self.check_writable(ak, as_script=False)
            if self.is_world_writable(ssh_dir):
                self.add("HIGH", ssh_dir, "world-writable .ssh directory")
            try:
                st = os.stat(self.p(ssh_dir))
                if stat.S_ISDIR(st.st_mode) and st.st_mode & 0o077:
                    self.add("MEDIUM", ssh_dir,
                             ".ssh directory permissions broader than 0700")
            except OSError:
                pass
            n = 0
            for lineno, line in self.read_lines(ak):
                s = line.strip()
                if s and not s.startswith("#"):
                    n += 1
                    if RE_TMP_EXEC.search(s) or RE_REVERSE_SHELL.search(s):
                        self.add("MEDIUM", ak, "authorized_keys entry with "
                                 "suspicious forced-command/pattern", lineno)
            if n == 0:
                self.add("INFO", ak, "authorized_keys present but contains no keys")

    def check_udev(self):
        for base in UDEV_DIRS:
            dirpath = self.p(base)
            if not os.path.isdir(dirpath):
                continue
            try:
                names = sorted(os.listdir(dirpath))
            except OSError as exc:
                self._error(f"{base}: {exc.strerror}")
                continue
            for name in names:
                if not name.endswith(".rules"):
                    continue
                rel = f"{base}/{name}"
                for lineno, line in self.read_lines(rel):
                    s = line.strip()
                    if s.startswith("#"):
                        continue
                    if RE_UDEV_RUN_TMP.search(s):
                        self.add("HIGH", rel, "udev RUN+= rule executes a "
                                 "world-writable path or shell pipe", lineno)
                    self.check_writable(rel, as_script=False)

    def check_apt_hooks(self):
        for base in APT_CONF_DIRS:
            dirpath = self.p(base)
            if not os.path.isdir(dirpath):
                continue
            try:
                names = sorted(os.listdir(dirpath))
            except OSError as exc:
                self._error(f"{base}: {exc.strerror}")
                continue
            for name in names:
                rel = f"{base}/{name}"
                if not os.path.isfile(self.p(rel)):
                    continue
                for lineno, line in self.read_lines(rel):
                    if RE_APT_HOOK.search(line):
                        self.add("MEDIUM", rel, "apt Pre/Post-Invoke hook — "
                                 "runs on every apt operation; verify", lineno)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="persistence_hunt.py",
        description="Read-only audit of Linux persistence mechanisms "
                    "(cron, systemd, init, profiles, ld.so.preload, udev, "
                    "apt hooks, authorized_keys). Nothing is modified.",
        epilog="Exit codes: 0 = clean, 1 = findings, 2 = error.")
    ap.add_argument("root", nargs="?", default="/",
                    help="filesystem root to scan (default: /; use a prefix "
                         "to audit a mounted image or test fixture)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("-q", "--quiet", action="store_true",
                    help="print only the finding count")
    args = ap.parse_args(argv)

    root = args.root
    if not os.path.isdir(root):
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2

    sc = Scanner(root, quiet=args.quiet)
    try:
        sc.scan()
    except Exception as exc:  # fail closed on unexpected errors
        print(f"error: scan failed: {exc}", file=sys.stderr)
        return 2

    findings = sorted(sc.findings, key=lambda f: (SEVERITIES.index(f["severity"]),
                                                  f["path"], f["line"] or 0))
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES}

    if args.json:
        print(json.dumps({"root": root, "counts": counts,
                          "findings": findings, "errors": sc.errors}, indent=2))
    elif args.quiet:
        print(f"{len(findings)} finding(s)")
    else:
        if not findings:
            print(f"No persistence findings under {root}.")
        for f in findings:
            loc = f["path"] + (f":{f['line']}" if f["line"] else "")
            print(f"{f['severity']:6s} {loc}\n       {f['detail']}")
        print(f"\n{len(findings)} finding(s): " +
              ", ".join(f"{s}={counts[s]}" for s in SEVERITIES if counts[s]))
    for e in sc.errors[:10]:
        print(f"warning: unreadable {e}", file=sys.stderr)
    if sc.errors:
        print(f"warning: {len(sc.errors)} file(s) could not be read; "
              "result may be incomplete", file=sys.stderr)

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())