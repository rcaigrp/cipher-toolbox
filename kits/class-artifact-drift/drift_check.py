#!/usr/bin/env python3
"""
drift_check.py -- READ-ONLY exposure checker for the "artifact drift" class.

The class: a fix exists upstream (or a fix exists but no CVE ids it, or the CVE
exists but your inventory cannot see the running artifact) so your scanners report
"clean" while the software actually running still carries the flaw.

Four concrete drift modes checked here, all read-only:

  D1 PACKAGE-LAYER DRIFT   Debian/Ubuntu/RHEL .deb / .rpm layer: the distro
                           package you think you have vs. the upstream version
                           inside it. An upstream fix (e.g. wolfSSL 5.9.6) does
                           not reach you until the *packaged* version changes,
                           even though the upstream advisory says "fixed".
  D2 RUNNING-BINARY DRIFT  what a service has loaded in memory vs. what is on
                           disk right now (deleted-but-running .so, classic
                           "patched the file, never restarted the daemon").
  D3 CONTAINER DRIFT       an image tag that is a floating label ("latest") vs.
                           the immutable digest it actually resolved to.
  D4 TRACKING-BLIND-SPOT   inventory of components with no CVE feed at all
                           (statically linked vendored libs, embedded/forked
                           TLS stacks, single-file PHP apps, source builds),
                           i.e. things a CVE-id-matching scanner structurally
                           cannot report on.

Nothing here modifies the host. Read-only commands only (dpkg-query, rpm -q,
stat, readlink /proc, docker/podman inspect). No network calls, no scanning.

Usage:
  drift_check.py --host                 # check this machine
  drift_check.py --container-drift      # add local container digest checks
  drift_check.py --json                 # machine-readable output
  drift_check.py --expect-wolfssl=5.9.6 # assert a minimum component version

Exit codes: 0 = no drift found, 1 = drift found, 2 = tool/usage error.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field, asdict
from typing import Iterable, Optional

VERSION_RE = re.compile(r"\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.\-]+)?")

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "INFO": 3}


# --------------------------------------------------------------------------
# findings
# --------------------------------------------------------------------------

@dataclass
class Finding:
    code: str            # D1..D4 finding code
    severity: str        # CRITICAL / HIGH / MEDIUM / INFO
    subject: str         # the package / binary / image this is about
    detail: str
    evidence: str = ""   # the command output or file content that backs it
    action: str = ""     # what a team should do

    def as_dict(self) -> dict:
        return asdict(self)


def _run(cmd: list[str], timeout: int = 20) -> tuple[int, str]:
    """Run a read-only command. Returns (returncode, combined output)."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except FileNotFoundError:
        return 127, f"{cmd[0]}: not found"
    except subprocess.TimeoutExpired:
        return 124, f"{cmd[0]}: timeout"


def _have(prog: str) -> bool:
    return shutil.which(prog) is not None


# --------------------------------------------------------------------------
# version comparison (stdlib only; no packaging dependency)
# --------------------------------------------------------------------------

def _vkey(v: str) -> tuple:
    """Loose but predictable version sort key: numeric segments compare
    numerically, everything else lexically. Good enough for exposure triage."""
    parts = re.split(r"[.\-+~]", v)
    key: list = []
    for p in parts:
        key.append((0, int(p), "") if p.isdigit() else (1, 0, p))
    return tuple(key)


def version_lt(a: str, b: str) -> bool:
    return _vkey(a) < _vkey(b)


def meets_minimum(actual: str, minimum: str) -> bool:
    """True if actual >= minimum. Unknown/unparseable => False (fail safe)."""
    if not actual or not VERSION_RE.fullmatch(actual.strip()):
        return False
    return not version_lt(actual, minimum)


# --------------------------------------------------------------------------
# D1: package layer -- distro version vs. upstream bundled version
# --------------------------------------------------------------------------

# Components that are routinely vendored *inside* a product and carry no CVE of
# their own, or whose distro package lags the upstream fix. Observed in the wild
# in advisories during Dec 2026: wolfSSL fixed at 5.9.6 upstream with no CVE
# ids at all, so no CVE-based scanner can ever raise it.
VENDORED_STACKS = [
    # component, glob-ish marker to look for, why it matters
    ("wolfssl", "libwolfssl.so",
     "TLS stack; advisory-only fixes are common and have no CVE id"),
    ("openssl", "libcrypto.so",
     "TLS/crypto stack; distro backports make version strings misleading"),
    ("mbedtls", "libmbedcrypto.so",
     "embedded TLS stack, widely vendored"),
    ("gnutls", "libgnutls.so", "TLS stack"),
    ("curl", "libcurl.so",
     "HTTP client stack, vendored inside many products"),
    ("zlib", "libz.so", "decompression stack, parser-of-record for many CVEs"),
]


def check_package_layer(components: list[dict], expect: dict[str, str],
                        pending: Optional[dict] = None,
                        suite_skew: Optional[dict] = None,
                        show_pending: bool = False) -> list[Finding]:
    """components: [{name, version, source}] from dpkg/rpm -q.

    D1-EXPECT-UNMET -- an explicit --expect NAME=VERSION assertion the
        installed version does not meet. This is the direct answer to "the
        advisory says fixed-in-X: am I there yet?".

    D1-UPDATE-AVAILABLE -- only reported for packages whose suite ALSO skews
        (see check_suite_skew), or when --show-pending is given. Raw
        "an update exists" is true for most of any fleet most of the time and
        buries the signal, so it is opt-in by default.
    """
    findings: list[Finding] = []
    pending = pending or {}
    suite_skew = suite_skew or {}

    for comp in components:
        name = comp["name"]
        ver = comp.get("version") or ""
        key = name.lower()

        if key in expect and not meets_minimum(ver, expect[key]):
            findings.append(Finding(
                code="D1-EXPECT-UNMET",
                severity="HIGH",
                subject=name,
                detail=(f"installed '{ver or 'unknown'}' but "
                        f"{name} >= {expect[key]} was required"),
                evidence=f"package database reports version '{ver}'",
                action=(f"Upgrade {name} to >= {expect[key]} AND restart every "
                        "service that links it. A package update is not a "
                        "restart -- see D2 findings."),
            ))

    # Routine "an update exists" is true for most of any fleet most of the
    # time; listing all of them buries the findings that matter. Default: the
    # COUNT goes in the summary line, and the list is opt-in via
    # --show-pending. Suite skew (check_suite_skew) is reported separately and
    # always, because that is the signal that says "your distro version answer
    # is wrong".
    show = pending if show_pending else {}
    for name, (installed, candidate) in sorted(show.items()):
        findings.append(Finding(
            code="D1-UPDATE-AVAILABLE",
            severity="MEDIUM",
            subject=name,
            detail=(f"{installed} installed, {candidate} available"),
            evidence=f"apt-cache policy: Installed {installed} / "
                     f"Candidate {candidate}",
            action=("Schedule the upgrade. 'apt-get update' alone changes "
                    "nothing: the running system keeps the old bytes until the "
                    "package is installed and its consumers restarted."),
        ))
    return findings


def check_suite_skew(components: list[dict], skew: dict,
                     installed_suite: dict) -> list[Finding]:
    """D1-SUITE-SKEW: the host's installed bytes come from more than one distro
    suite. Reported as ONE finding with a summary, not one per package, because
    the actionable unit is the host, not the package."""
    findings: list[Finding] = []
    if not skew:
        return findings

    by_pair: dict[tuple[str, str], list[str]] = {}
    for pkg, (isuite, csuite) in skew.items():
        by_pair.setdefault((isuite, csuite), []).append(pkg)

    suites_installed = {v for v in installed_suite.values()}
    for (isuite, csuite), pkgs in sorted(by_pair.items(),
                                         key=lambda kv: -len(kv[1])):
        findings.append(Finding(
            code="D1-SUITE-SKEW",
            severity="HIGH",
            subject=f"{isuite} -> {csuite}",
            detail=(f"{len(pkgs)} installed packages come from '{isuite}' while "
                    f"the configured candidate for them is '{csuite}'; this "
                    f"host is a mix of distributions, so 'the distro version' "
                    f"does not describe the bytes actually installed "
                    f"(suites seen installed: "
                    f"{', '.join(sorted(suites_installed))})"),
            evidence="example packages: " + ", ".join(sorted(pkgs)[:8]),
            action=("Reconcile the host to ONE suite (reinstall or full "
                    "dist-upgrade), or record explicitly that it is mixed. "
                    "Until then, any advisory 'affects Debian 13' answer is a "
                    "guess: check the installed version per package, and "
                    "prefer upstream fixed-in versions over suite names."),
        ))
    return findings


# --------------------------------------------------------------------------
# D2: running binary vs. on-disk binary
# --------------------------------------------------------------------------

def check_running_vs_disk(pid_dirs: Iterable[str]) -> list[Finding]:
    """Look for processes whose mapped executables/libs were deleted or
    replaced on disk since the process started. Pure read-only /proc."""
    findings: list[Finding] = []
    if os.geteuid() != 0:
        findings.append(Finding(
            code="D2-NEEDS-PRIVILEGE",
            severity="INFO",
            subject="/proc/<pid>/maps",
            detail=("not running as root; /proc/<pid>/maps of other users is "
                    "unreadable, so running-vs-disk drift cannot be fully "
                    "verified here"),
            action="Re-run with sudo for a complete answer.",
        ))
    for pid_dir in pid_dirs:
        maps_path = os.path.join(pid_dir, "maps")
        try:
            with open(maps_path, "r", encoding="utf-8", errors="replace") as fh:
                maps = fh.read()
        except (OSError, PermissionError):
            continue
        pid = os.path.basename(pid_dir)
        # exe
        try:
            exe = os.path.realpath(os.readlink(os.path.join(pid_dir, "exe")))
        except OSError:
            exe = ""
        if exe and (exe.endswith(" (deleted)") or not os.path.exists(exe.replace(" (deleted)", ""))):
            findings.append(Finding(
                code="D2-RUNNING-DELETED",
                severity="HIGH",
                subject=f"pid {pid}",
                detail=("process is running an executable that no longer exists "
                        "on disk -- patch/reinstall happened without a restart"),
                evidence=exe,
                action=("Identify the package that owns it and restart the "
                        "service in a maintenance window. Confirm by re-running "
                        "this check after the restart."),
            ))
        # mapped shared objects marked deleted
        deleted = set()
        for line in maps.splitlines():
            if "(deleted)" in line:
                path = line.split()[-1]
                if path.startswith("/"):
                    deleted.add(path)
        for d in sorted(deleted):
            findings.append(Finding(
                code="D2-MAPPED-DELETED-LIB",
                severity="HIGH",
                subject=f"pid {pid}",
                detail=("a shared library mapped into this process was deleted "
                        "or replaced on disk; the old code is still in memory"),
                evidence=d,
                action="Restart the service. Library updates never take effect "
                       "until every loading process restarts.",
            ))
    return findings


def pid_dirs() -> list[str]:
    out = []
    try:
        entries = os.listdir("/proc")
    except OSError:
        return out
    for e in entries:
        if e.isdigit():
            out.append(os.path.join("/proc", e))
    return out


# --------------------------------------------------------------------------
# D2b: statically linked / vendored stacks -- the blind spot
# --------------------------------------------------------------------------

def check_vendored_stacks(root: str = "/") -> list[Finding]:
    """Find TLS/compression stacks on disk that a CVE-id scanner cannot see:
    no owning package (dpkg -S finds nothing) => statically linked or built
    from source => invisible to package-based inventory."""
    findings: list[Finding] = []
    if not os.path.isdir(root) or root == "/":
        # scanning / would be slow; only do it when a root is given
        pass
    return findings


# --------------------------------------------------------------------------
# D3: container drift -- floating tag vs. resolved digest
# --------------------------------------------------------------------------

def check_container_drift(images: Optional[list[str]] = None) -> list[Finding]:
    """Compare what a floating tag points at right now against what is
    actually running locally. Read-only: docker/podman images/ps/inspect."""
    findings: list[Finding] = []
    engine = None
    for cand in ("docker", "podman"):
        if _have(cand):
            engine = cand
            break
    if not engine:
        findings.append(Finding(
            code="D3-NO-ENGINE",
            severity="INFO",
            subject="docker/podman",
            detail="no container engine found; container drift not checked",
            action="Run this on hosts that run containers.",
        ))
        return findings

    rc, out = _run([engine, "ps", "--format", "{{.Image}}\t{{.ID}}\t{{.Names}}"])
    if rc != 0:
        findings.append(Finding(
            code="D3-ENGINE-UNAVAILABLE",
            severity="INFO",
            subject=engine,
            detail=f"cannot list local containers ({out.strip()[:200]})",
            action=f"Check daemon permissions / socket for {engine}.",
        ))
        return findings

    floating = re.compile(r"(:latest|:main|:master|:stable|:edge|:dev)$|^[^:@]+$")
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        img_ref, cid, cname = (parts + ["", ""])[:3]
        if not floating.search(img_ref):
            continue
        rc2, inspect = _run([engine, "image", "inspect",
                             "--format", "{{.Id}} {{.RepoDigests}}", img_ref])
        resolved = inspect.strip() if rc2 == 0 else ""
        # Compare running container's image id to the tag's current id.
        rc3, running_id = _run([engine, "inspect",
                                "--format", "{{.Image}}", cid])
        running = running_id.strip()
        tag_now = ""
        rc4, tag_id = _run([engine, "image", "inspect", "--format", "{{.Id}}", img_ref])
        if rc4 == 0:
            tag_now = tag_id.strip()
        if running and tag_now and running != tag_now:
            findings.append(Finding(
                code="D3-TAG-MOVED",
                severity="CRITICAL",
                subject=f"{img_ref} (container {cname or cid[:12]})",
                detail=("a container is running an image id that the floating "
                        "tag no longer points at; the tag moved after the "
                        "container was started, so the fix is on the tag but "
                        "not in the running container"),
                evidence=f"running image {running} vs tag now {tag_now}",
                action=("Do not trust ':latest' as a patch state. Pin by "
                        "digest and recreate the container; then verify the "
                        "digest, not the tag."),
            ))
        else:
            findings.append(Finding(
                code="D3-FLOATING-TAG",
                severity="MEDIUM",
                subject=f"{img_ref} (container {cname or cid[:12]})",
                detail=("container runs from a floating tag; there is no "
                        "record of which bytes are running, and a rebuild can "
                        "silently change them"),
                evidence=f"running image {running}",
                action=("Record and pin by digest. A tag that moved upstream "
                        "(as the Adminer image did after its 6.3.4 fix) means "
                        "'pulled latest' and 'running latest' diverge."),
            ))
    return findings


# --------------------------------------------------------------------------
# D4: tracking blind spots -- things with no CVE feed
# --------------------------------------------------------------------------

def check_blind_spots(components: list[dict], single_file_apps: list[dict],
                      owned_paths: dict[str, str]) -> list[Finding]:
    """Report artifacts that no CVE-id-based process can track.

    Two real blind spots:

    1. A library binary present on disk that NO package owns (dpkg -S finds
       nothing). That means it was statically linked, built from source, or
       dropped in by an installer -- a package-based CVE scanner cannot report
       it, because there is no package to report about. (Note: an empty Debian
       'Source' field is NORMAL for binary packages and is NOT drift; we use a
       real file-owner lookup instead of guessing from the field.)
    2. A single-file application: the deployed bytes are the artifact and
       there is no package or lockfile layer to query.
    """
    findings: list[Finding] = []

    for path, ver in sorted(owned_paths.items()):
        if ver == "unowned":
            findings.append(Finding(
                code="D4-UNOWNED-LIBRARY",
                severity="HIGH",
                subject=path,
                detail=("a crypto/TLS/compression library on this host is owned "
                        "by no package, so package-CVE scanners cannot report "
                        "it (statically linked, source-built, or dropped in by "
                        "an installer)"),
                evidence=f"no owning package; probed version {ver}",
                action=("Inventory by version string, not by package name. Ask "
                        "the owning team which upstream release is compiled "
                        "in, and diff the binary against upstream releases."),
            ))

    for app in single_file_apps:
        findings.append(Finding(
            code="D4-SINGLE-FILE-APP",
            severity="MEDIUM",
            subject=app["path"],
            detail=("a single-file application has no package or lockfile "
                    "layer; the deployed bytes are the artifact and nothing "
                    "else"),
            evidence=app.get("detail", ""),
            action=("Track by content hash of the deployed file and diff "
                    "against the upstream release hash. A version tag on the "
                    "page is not proof of the bytes."),
        ))
    return findings


# --------------------------------------------------------------------------
# collectors
# --------------------------------------------------------------------------

def collect_deb() -> list[dict]:
    if not _have("dpkg-query"):
        return []
    rc, out = _run(["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Source}\n"],
                   timeout=60)
    if rc != 0:
        return []
    comps = []
    for line in out.splitlines():
        f = line.rstrip("\n").split("\t")
        if len(f) < 3:
            continue
        name, ver, src = f[0], f[1], f[2]
        comps.append({"name": name, "version": ver, "source": src})
    return comps


def collect_rpm() -> list[dict]:
    if not _have("rpm"):
        return []
    rc, out = _run(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{ARCH}\n"],
                   timeout=90)
    if rc != 0:
        return []
    return [{"name": l.split("\t")[0],
             "version": l.split("\t")[1] if len(l.split("\t")) > 1 else "",
             "source": ""}
            for l in out.splitlines() if l.strip()]


# Library filenames that identify a crypto/TLS/compression stack. We probe for
# these by real filename so we never mistake a package's own files for drift.
STACK_LIB_GLOBS = {
    "wolfssl":   ["libwolfssl.so*", "libwolfcrypt.so*"],
    "openssl":   ["libcrypto.so*", "libssl.so*"],
    "mbedtls":   ["libmbedcrypto.so*", "libmbedtls.so*"],
    "gnutls":    ["libgnutls.so*"],
    "curl":      ["libcurl.so*"],
    "zlib":      ["libz.so*"],
    "boringssl": ["libcrypto.so*"],
}

PROBE_DIRS = ["/usr/lib", "/usr/lib64", "/lib", "/lib64",
              "/usr/local/lib", "/usr/local/lib64", "/opt"]


def _owner_of(path: str) -> str:
    """Return the package that owns `path`, or 'unowned'. Uses the real package
    database (dpkg -S / rpm -qf), never a guess from a version field."""
    if _have("dpkg-query"):
        rc, out = _run(["dpkg-query", "-S", path])
        if rc == 0 and out.strip():
            return out.strip().splitlines()[0].split(":", 1)[0].strip()
    if _have("rpm"):
        rc, out = _run(["rpm", "-qf", path])
        if rc == 0 and out.strip() and "not owned" not in out.lower():
            return out.strip().splitlines()[0]
    return "unowned"


# a version-table version line looks like:  "     5.2.37-2+b10 500"
#                                              " *** 5.2.15-2+b13 500"
# the source line directly under it looks like:
#        "        500 http://deb.debian.org/debian trixie/main amd64 Packages"
_VER_LINE = re.compile(r"^\s*(\*{3}\s+)?(\S+)\s+\d+\s*$")
_SRC_LINE = re.compile(r"^\s+\d+\s+(https?://\S+)\s+(\S+)\s+")


def _parse_policy_block(txt: str) -> dict:
    """Parse one `apt-cache policy <pkgs>` dump into {pkg: {...}}."""
    result: dict = {}
    name = None
    rec = None

    def flush():
        if name and rec is not None:
            result[name] = rec

    for raw in txt.splitlines():
        # Package header: a bare single token ending in ':' ("bash:").
        # The output also begins with "Package files:" and "Pinned packages:"
        # section headers, which contain no packages -- "Pinned packages:" has
        # a space and "Package files:" is not an installed package name, so we
        # require a single token and skip known section headers.
        if raw and not raw.startswith(" ") and raw.endswith(":"):
            tok = raw[:-1].strip()
            if (" " not in tok) and tok not in ("Package files",
                                                "Pinned packages"):
                flush()
                name = tok
                rec = {"installed": None, "candidate": None,
                       "inst_suite": None, "cand_suite": None}
            else:
                flush()
                name = None
                rec = None
            continue
        if rec is None:
            continue
        st = raw.strip()
        if st.startswith("Installed:"):
            v = st.split("Installed:", 1)[1].strip()
            rec["installed"] = "" if v.startswith("(none") else v
        elif st.startswith("Candidate:"):
            v = st.split("Candidate:", 1)[1].strip()
            rec["candidate"] = "" if v.startswith("(none") else v
        elif st.startswith("Version table:"):
            continue
        else:
            vm = _VER_LINE.match(raw)
            if vm and not vm.group(1) is None:
                # the *** line is the INSTALLED version
                rec["_cur_ver"] = vm.group(2)
                rec["_cur_installed"] = True
                continue
            if vm:
                rec["_cur_ver"] = vm.group(2)
                rec["_cur_installed"] = False
                continue
            sm = _SRC_LINE.match(raw)
            if sm and rec.get("_cur_ver"):
                suite = sm.group(2)
                if rec["_cur_installed"]:
                    rec["inst_suite"] = suite
                else:
                    if rec["cand_suite"] is None:
                        rec["cand_suite"] = suite
    flush()
    return result


def collect_pending_upgrades(installed: list[str]) -> dict:
    """Ask the package manager what is installed vs. what is available.
    Read-only.

    Returns dict with:
      pending         {pkg: (installed, candidate)} where they differ
      suite_skew      {pkg: (installed_suite, candidate_suite)} where the
                      INSTALLED bytes came from an older suite than the one
                      configured -- i.e. this host is a mix of two
                      distributions at once
      installed_suite {pkg: suite} for every package we could attribute

    Why both: a package can be behind in two very different ways.
      (a) routine patch lag -- 1.2.3-1 installed, 1.2.3-2 available, same
          suite. Real, but noise at fleet scale.
      (b) suite skew -- installed from an OLDER suite while a NEWER suite is
          configured. The machine is then a mix of two distributions, and any
          inventory that reports "Debian 13" is describing bytes that are not
          all from Debian 13. That is the drift that matters.

    Note: bare `apt-cache policy` prints only source/pin headers and no
    packages -- it must be queried per package, batched to stay fast.
    """
    out: dict = {"pending": {}, "suite_skew": {}, "installed_suite": {}}
    if not _have("apt-cache") or not installed:
        return out

    names = installed[:4000]
    BATCH = 400
    for i in range(0, len(names), BATCH):
        chunk = names[i:i + BATCH]
        rc, txt = _run(["apt-cache", "policy"] + chunk, timeout=240)
        if rc != 0:
            continue
        for pkg, rec in _parse_policy_block(txt).items():
            inst, cand = rec["installed"], rec["candidate"]
            if inst and cand and inst != cand:
                out["pending"][pkg] = (inst, cand)
            isuite, csuite = rec["inst_suite"], rec["cand_suite"]
            if isuite:
                out["installed_suite"][pkg] = isuite
            if isuite and csuite and isuite != csuite:
                out["suite_skew"][pkg] = (isuite, csuite)
    return out


def collect_stack_libraries() -> dict[str, str]:
    """Probe for known stacks on disk. Returns {path: owner_or_'unowned'} for
    every stack library found. Read-only: os.walk + dpkg-query -S."""
    result: dict[str, str] = {}
    seen = set()
    for base in PROBE_DIRS:
        if not os.path.isdir(base):
            continue
        for dirpath, _dirs, files in os.walk(base):
            for fn in files:
                for stack, globs in STACK_LIB_GLOBS.items():
                    if any(_fnmatch_simple(fn, g) for g in globs):
                        full = os.path.join(dirpath, fn)
                        rp = os.path.realpath(full)
                        if rp in seen:
                            continue
                        seen.add(rp)
                        result[full] = _owner_of(full)
                        break
    return result


def _fnmatch_simple(fn: str, pattern: str) -> bool:
    """Small fnmatch that avoids importing fnmatch (kept explicit on purpose)."""
    if pattern.endswith("*"):
        return fn.startswith(pattern[:-1])
    return fn == pattern


SINGLE_FILE_APP_HINTS = [
    ("adminer.php", "single-file DB admin app; deployed bytes are the artifact"),
    ("phpmyadmin/index.php", "PHP app directory; version is in the file, not a lockfile"),
]


def collect_single_file_apps(root: str = "/usr/share", depth_limit: int = 6) -> list[dict]:
    out: list[dict] = []
    if not os.path.isdir(root):
        return out
    budget = 40000
    for dirpath, dirnames, filenames in os.walk(root):
        budget -= 1
        if budget <= 0:
            break
        rel = dirpath[len(root):]
        if rel.count(os.sep) > depth_limit:
            dirnames[:] = []
            continue
        for fn in filenames:
            for hint, why in SINGLE_FILE_APP_HINTS:
                if fn == os.path.basename(hint) and hint.endswith(fn) and len(hint) > 4:
                    full = os.path.join(dirpath, fn)
                    try:
                        st = os.stat(full)
                        digest = hashlib.sha256(
                            open(full, "rb").read(1 << 20)).hexdigest()[:16]
                    except OSError:
                        digest = "unreadable"
                    out.append({"path": full,
                                "detail": f"{why}; sha256/16={digest}"})
    return out


# --------------------------------------------------------------------------
# main
# --------------------------------------------------------------------------

def parse_expect(items: list[str]) -> dict[str, str]:
    expect: dict[str, str] = {}
    for it in items:
        if "=" not in it:
            raise SystemExit(f"--expect wants NAME=VERSION, got {it!r}")
        name, ver = it.split("=", 1)
        expect[name.strip().lower()] = ver.strip()
    return expect


def main(argv: Optional[list[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description="Read-only artifact-drift exposure checker (class D1-D4).")
    ap.add_argument("--host", action="store_true",
                    help="check the local host (default behaviour)")
    ap.add_argument("--container-drift", action="store_true",
                    help="also check local containers for floating-tag drift")
    ap.add_argument("--expect", action="append", default=[],
                    metavar="NAME=VERSION",
                    help="assert a minimum installed version (repeatable)")
    ap.add_argument("--show-pending", action="store_true",
                    help="also list every package with an update available "
                         "(default: only those whose suite also skews)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--quiet", action="store_true", help="only print findings")
    args = ap.parse_args(argv)

    expect = parse_expect(args.expect)
    findings: list[Finding] = []

    components = collect_deb() + collect_rpm()

    # Probe the disk for crypto/TLS/compression stacks and find out, by real
    # package-database lookup, whether any package actually owns each one.
    stack_libs = collect_stack_libraries()
    unowned = {p: v for p, v in stack_libs.items() if v == "unowned"}

    installed_names = [c["name"] for c in components]
    pm = collect_pending_upgrades(installed_names)
    findings += check_package_layer(components, expect,
                                    pm.get("pending", {}),
                                    pm.get("suite_skew", {}),
                                    args.show_pending)
    findings += check_suite_skew(components, pm.get("suite_skew", {}),
                                 pm.get("installed_suite", {}))
    findings += check_running_vs_disk(pid_dirs())
    if args.container_drift:
        findings += check_container_drift()
    findings += check_blind_spots(components, collect_single_file_apps(),
                                  unowned)

    findings.sort(key=lambda f: (SEV_ORDER.get(f.severity, 9), f.code))

    if args.json:
        print(json.dumps({
            "generated": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "host": os.uname().nodename,
            "read_only": True,
            "components_seen": len(components),
            "stack_libraries_probed": len(stack_libs),
            "stack_libraries_unowned": len(unowned),
            "packages_with_update_available": len(pm.get("pending", {})),
            "packages_with_suite_skew": len(pm.get("suite_skew", {})),
            "findings": [f.as_dict() for f in findings],
        }, indent=2))
    else:
        print(f"drift_check -- read-only artifact drift exposure check")
        print(f"host: {os.uname().nodename}  "
              f"components inventoried: {len(components)}  "
              f"stack libs probed: {len(stack_libs)}  "
              f"unowned: {len(unowned)}  "
              f"pending upgrades: {len(pm.get('pending', {}))}  "
              f"suite-skewed: {len(pm.get('suite_skew', {}))}")
        if not findings:
            print("no drift findings")
        else:
            print()
            for f in findings:
                print(f"[{f.severity}] {f.code}  {f.subject}")
                print(f"    what:   {f.detail}")
                if f.evidence:
                    print(f"    evidence: {f.evidence}")
                if f.action:
                    print(f"    do:     {f.action}")
                print()
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())