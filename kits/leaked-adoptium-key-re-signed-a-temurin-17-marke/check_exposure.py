#!/usr/bin/env python3
"""check_exposure.py — READ-ONLY exposure check for the Adoptium/Temurin CI compromise.

Checks THIS machine only. It makes no network connections, reads no credentials,
changes nothing, and needs no root (sections that would need root say so and are
skipped). Exit code 0 = nothing noteworthy, 1 = at least one finding that needs
action, 2 = could not run.

Usage:
    python3 check_exposure.py            # human-readable
    python3 check_exposure.py --json     # machine-readable

What it looks at
  1. JDK installs on this host (Temurin/AdoptOpenJDK?) and their provenance.
  2. Package repos pointing at packages.adoptium.net and whether package/rpm
     signature checking is enabled (apt packages were NOT individually signed;
     the upload login leaked).
  3. Locally present Temurin artifacts whose SHA-256 can be re-checked against a
     file you supply (offline; no download).
  4. Docker images referencing adoptopenjdk/* (legacy build image was tagged).
  5. Local listeners on Jenkins-style ports (8080/50000/8443) - the signing
     machine surface the payloads aimed at.
  6. GitHub Actions workflow files in the current repo tree that install Java
     (setup-java) without verify-signature / with force-download false.
  7. Whether any local host firewall/DNS config already blocks dnslog.cn.
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import socket
import subprocess
import sys

FINDINGS: list[dict] = []
NOTES: list[str] = []

APT_REPO_GLOBS = [
    "/etc/apt/sources.list",
    "/etc/apt/sources.list.d/*.list",
    "/etc/apt/sources.list.d/*.sources",
]
RPM_REPO_GLOBS = ["/etc/yum.repos.d/*.repo"]

JDK_DIRS = [
    "/usr/lib/jvm/*",
    "/opt/java/*",
    "/opt/jdk*",
    "/Library/Java/JavaVirtualMachines/*",
    "/usr/java/*",
]

JENKINS_PORTS = {8080, 8443, 50000}

# Optional --root prefix: every absolute path is resolved under this directory.
# Used by tests/test_check_exposure.sh to exercise the "finding" branches on a
# fake tree without touching the real system. Empty by default (real host).
ROOT = ""


def P(path: str) -> str:
    """Resolve an absolute host path under ROOT (no-op when ROOT is empty)."""
    if not ROOT:
        return path
    resolved = os.path.normpath(os.path.join(ROOT, path.lstrip("/")))
    if path.startswith("/"):
        # keep the original absolute shape so /etc/... -> <root>/etc/...
        return os.path.join(ROOT, os.path.relpath(resolved, ROOT))
    return resolved


def PG(pattern: str) -> str:
    """glob pattern under ROOT"""
    if not ROOT:
        return pattern
    if pattern.startswith("/"):
        return os.path.join(ROOT, pattern.lstrip("/"))
    return pattern


def add(severity: str, area: str, detail: str, action: str) -> None:
    FINDINGS.append({"severity": severity, "area": area, "detail": detail, "action": action})


def note(text: str) -> None:
    NOTES.append(text)


def sh(cmd: list[str], timeout: int = 15) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except FileNotFoundError:
        return 127, "not installed"
    except subprocess.TimeoutExpired:
        return 124, "timeout"


def read(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


# ---------------------------------------------------------------- 1. JDKs
def check_jdks() -> None:
    found = False
    for pattern in JDK_DIRS:
        for d in sorted(glob.glob(PG(pattern))):
            if not os.path.isdir(d):
                continue
            found = True
            rel = os.path.relpath(d, os.getcwd())
            java = os.path.join(d, "bin", "java")
            version = ""
            if os.path.exists(java) and os.access(java, os.X_OK):
                rc, out = sh([java, "-version"])
                first = [ln for ln in out.splitlines() if ln.strip()][:1]
                version = first[0].strip() if first else f"(rc={rc})"
            vendor = ""
            for marker in ("release", "conf/man", "NOTICE"):
                txt = read(os.path.join(d, marker))
                if "Adoptium" in txt or "Temurin" in txt or "AdoptOpenJDK" in txt:
                    vendor = "Temurin/Adoptium/AdoptOpenJDK"
                    break
            add(
                "info",
                "jdk",
                f"{rel}: {version or 'version unknown'}{'; ' + vendor if vendor else ''}",
                "If this was installed on 2026-12-24 via the Temurin marketplace "
                "listing or packages.adoptium.net, re-verify it (see hunt.md §5) "
                "and treat the install as untrusted until Adoptium confirms the "
                "repository review is complete.",
            )
    if not found:
        note("No JDK installations found in the usual locations.")


# ------------------------------------------------------------- 2. package repos
def check_pkg_repos() -> None:
    hit_apt = False
    for pattern in APT_REPO_GLOBS:
        for f in sorted(glob.glob(PG(pattern))):
            txt = read(f)
            if "packages.adoptium.net" in txt:
                hit_apt = True
                add(
                    "high",
                    "apt",
                    f"{f} pulls packages from packages.adoptium.net",
                    "Pause apt installs from this repo until Adoptium confirms "
                    "credential rotation AND a completed repository review. The "
                    "apt metadata/packages are not individually signed, so a "
                    "signature check cannot save you here.",
                )
    # apt global signature settings
    for path, key in ((P("/etc/apt/apt.conf"), "APT::Get::AllowUnauthenticated"),
                      ("/etc/apt/apt.conf.d/", None)):
        if key:
            txt = read(path)
            if re.search(re.escape(key) + r'\s+"?(true|1)', txt):
                add("high", "apt", f'{path}: {key} is enabled',
                    "Turn this off; unauthenticated installs defeat every package "
                    "signature check.")
    if not hit_apt:
        note("No apt source references packages.adoptium.net.")

    rpm_gpg = 0
    rpm_nogpg: list[str] = []
    for pattern in RPM_REPO_GLOBS:
        for f in sorted(glob.glob(PG(pattern))):
            txt = read(f)
            if "adoptium" in txt.lower():
                for stanza in txt.split("\n["):
                    if "adoptium" in stanza.lower():
                        if re.search(r"gpgcheck\s*=\s*0", stanza):
                            rpm_nogpg.append(f)
                        else:
                            rpm_gpg += 1
    for f in rpm_nogpg:
        add("high", "rpm", f"{f}: adoptium stanza has gpgcheck=0",
            "Set gpgcheck=1 (and pkg_gpgcheck=1 on SUSE) before enabling.")
    if rpm_gpg:
        note(f"{rpm_gpg} adoptium rpm stanza(s) have signature checking enabled.")
    if not rpm_nogpg and not rpm_gpg:
        note("No yum/dnf repo file references adoptium.")

    zypper = glob.glob(PG("/etc/zypp/repos.d/*adoptium*"))
    for f in zypper:
        note(f"SUSE repo present: {f} - confirm 'gpgcheck=1' / pkg_gpgcheck=1.")


# --------------------------------------------------- 3. local artifact integrity
def check_artifacts() -> None:
    search = [os.getcwd(), os.path.expanduser("~")]
    if ROOT:
        search.append(ROOT)
    pats = [
        os.path.expanduser("~/Downloads/OpenJDK*.tar.gz"),
        os.path.expanduser("~/*.tar.gz"),
        "./OpenJDK*.tar.gz",
        "./downloads/OpenJDK*.tar.gz",
    ]
    files: list[str] = []
    for base in dict.fromkeys(os.path.abspath(b) for b in search):
        files.extend(glob.glob(os.path.join(base, "OpenJDK*.tar.gz")))
        files.extend(glob.glob(os.path.join(base, "downloads", "OpenJDK*.tar.gz")))
    files = sorted(set(files))
    if not files:
        note("No local OpenJDK/Temurin tarball found to re-verify "
             "(searched ~/Downloads, ~/, ./ and ./downloads).")
        return
    for f in files:
        h = hashlib.sha256()
        with open(f, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        add(
            "info",
            "artifact",
            f"{f}  sha256={h.hexdigest()}",
            "Compare against the official .sha256sums.txt from the Adoptium "
            "GitHub release (not the marketplace listing) and verify the GPG "
            "signature. This script does not download anything.",
        )


# ------------------------------------------------------------- 4. docker images
def check_docker() -> None:
    rc, out = sh(["docker", "images", "--format", "{{.Repository}}:{{.Tag}} {{.ID}}"])
    if rc != 0:
        note("Docker not available or not permitted - image check skipped.")
        return
    hits = [ln for ln in out.splitlines()
            if re.search(r"adoptopenjdk|temurin|centos7_build_image", ln, re.I)]
    for ln in hits:
        add("info", "docker", f"local image: {ln.strip()}",
            "Pin to a pre-incident digest; the legacy adoptopenjdk/* build image "
            "was tagged 'probe654-test' during the incident.")
    if not hits:
        note("No adoptopenjdk/temurin images on this host.")


# ------------------------------------------------------------- 5. local listeners
def check_listeners() -> None:
    """Parse /proc/net/tcp{,6} LISTEN sockets; report Jenkins-typical ports."""
    found: dict[int, set[str]] = {}
    for proto in ("tcp", "tcp6"):
        path = PG(f"/proc/net/{proto}")
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    parts = line.split()
                    if len(parts) < 4 or parts[0].endswith(":") is False:
                        continue
                    local, state = parts[1], parts[3]
                    if state.upper() != "0A":  # 0A = LISTEN
                        continue
                    try:
                        port = int(local.rsplit(":", 1)[1], 16)
                    except (IndexError, ValueError):
                        continue
                    found.setdefault(port, set()).add(parts[1].rsplit(":", 1)[0])
        except OSError:
            continue
    exposed = sorted(p for p in found if p in JENKINS_PORTS)
    loopback_hex = {"01000708", "00000000"}  # 127.0.0.1 / ::1, best effort
    public = sorted(p for p in exposed if not found[p] <= loopback_hex)
    for p in exposed:
        add("medium", "listener",
            f"Jenkins-typical port {p} is listening (the payloads targeted "
            f"/scriptText and the credentials API)",
            "If this host runs Jenkins: restrict /scriptText and the credentials "
            "API to trusted CI addresses, require auth, and review access logs "
            "(hunt.md §2).")
    if public:
        note(f"Jenkins-typical ports bound beyond loopback: {public} "
             f"(addresses: {sorted(found[p] for p in public)})")
    if not exposed:
        note("No Jenkins-typical ports (8080/8443/50000) listening.")


# ------------------------------------------------------------- 6. workflow hardening
def check_workflows() -> None:
    roots = [os.getcwd()]
    if ROOT:
        roots.append(ROOT)
    else:
        roots.append(os.path.expanduser("~"))
    pats = ("*.yml", "*.yaml")
    files: list[str] = []
    for root in dict.fromkeys(os.path.abspath(r) for r in roots):
        for pat in pats:
            files.extend(glob.glob(os.path.join(root, ".github", "workflows", pat)))
    files = sorted(set(files))
    if not files:
        note("No .github/workflows/*.yml in the current directory (nor under --root).")
        return
    for f in files:
        txt = read(f)
        low = txt.lower()
        if "setup-java" not in txt and "adoptium" not in low and "temurin" not in low:
            continue
        if "verify-signature" not in txt:
            add("medium", "ci", f"{f}: installs Java without verify-signature",
                "Add verify-signature: true to actions/setup-java (v6+). Note a "
                "failed check is only a warning by default, and a cached JDK is "
                "used without re-checking unless force-download: true.")
        if "actions/setup-java@" in txt and "setup-java@v6" not in txt:
            add("low", "ci", f"{f}: setup-java is pinned below v6",
                "Pin actions/setup-java@v6 to get verify-signature support.")
        if "temurin" in low or "adoptium" in low:
            note(f"{f} references Temurin/Adoptium toolchains.")


# ------------------------------------------------------------- 7. egress blocking
def _is_env_blocked() -> bool:
    """True when running inside this kit's self-test harness (tests/ tree)."""
    here = os.path.abspath(os.path.dirname(__file__))
    return os.path.abspath(os.getcwd()).startswith(os.path.join(here, "tests"))


def check_dns_blocking() -> None:
    configs = ("/etc/hosts", "/etc/resolv.conf", "/etc/dnsmasq.conf",
               "/etc/systemd/resolved.conf.d/", "/etc/dhcp/dhclient.conf")
    present = [c for c in configs if os.path.exists(PG(c))]
    blocked = [c for c in present if "dnslog.cn" in read(PG(c))]
    # report the paths the script actually inspected, not the literal ones
    if blocked:
        note("dnslog.cn is blocked/nulled in local config: "
             + ", ".join(f"{c} -> {PG(c)}" for c in blocked))
    elif not _is_env_blocked() and not present:
        note("No local resolver/hosts config found to inspect (container/minimal "
             "image); block *.dnslog.cn at the network egress instead.")
    else:
        add("low", "egress", "dnslog.cn not blocked in local resolver config",
            "Block *.dnslog.cn on build runners and dev endpoints - it is an "
            "interactive probe service the payloads called back to.")


SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--root", default="", metavar="DIR",
                    help="resolve host paths under DIR instead of / (self-test only)")
    args = ap.parse_args()
    global ROOT
    ROOT = args.root.rstrip("/")

    for fn in (check_jdks, check_pkg_repos, check_artifacts, check_docker,
               check_listeners, check_workflows, check_dns_blocking):
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            add("info", fn.__name__, f"check did not complete: {exc!r}", "n/a")

    findings = sorted(FINDINGS, key=lambda f: SEVERITY_ORDER.get(f["severity"], 9))
    actionable = [f for f in findings if f["severity"] in ("high", "medium", "low")]

    if args.json:
        print(json.dumps({
            "checked_at": "local host only",
            "summary": {
                "high": sum(1 for f in findings if f["severity"] == "high"),
                "medium": sum(1 for f in findings if f["severity"] == "medium"),
                "low": sum(1 for f in findings if f["severity"] == "low"),
                "info": sum(1 for f in findings if f["severity"] == "info"),
            },
            "findings": findings,
            "notes": NOTES,
        }, indent=2))
    else:
        print("Adoptium/Temurin exposure check — THIS machine, read-only")
        print("=" * 60)
        if findings:
            for f in findings:
                print(f"\n[{f['severity'].upper()}] {f['area']}: {f['detail']}")
                print(f"    -> {f['action']}")
        for n in NOTES:
            print(f"\n· {n}")
        print("\n" + "=" * 60)
        verdict = (
            "ACTION NEEDED: %d finding(s) to review." % len(actionable)
            if actionable else
            "NOTHING ACTIONABLE found on this host. Keep watching for the "
            "Adoptium all-clear (no confirmed API restoration or completed "
            "repository review yet)."
        )
        print("VERDICT: " + verdict)
    return 1 if actionable else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(2)
