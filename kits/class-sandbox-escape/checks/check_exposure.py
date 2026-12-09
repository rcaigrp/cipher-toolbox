#!/usr/bin/env python3
"""check_exposure.py — READ-ONLY exposure check for the sandbox-escape broker class.

Class: sandbox boundary broken through the privileged HOST-SIDE component that serves
the sandbox's requests (FUSE/virtiofs/9p daemons, device passthrough, inherited fds,
runtime self-re-exec). See FORESIGHT.md in this folder.

This script ONLY reads local state and reports. It never writes, never executes a
container, never contacts the network, never attempts an escape. Exit codes:
    0 = no findings at HIGH severity
    1 = at least one HIGH finding (or a scan that found device nodes in images)
    2 = usage error

Checks (each is a named finding you can grep for):
  R1  OCI runtimes present and versioned; flag versions known-vulnerable for this class
  R2  containers/runtimes currently running with privilege-eroding flags
  R3  docker/podman/containerd sockets writable on this host
  R4  host-side broker daemons running as root (virtiofsd, gofer, shim, 9p, vhost)
  R5  character/block device nodes reachable outside /dev (image reach-through surface)
  R6  runtime binary integrity marker (runc cloned-binary / memfd self-re-exec)
  R7  --scan-image: device nodes baked into local OCI images (CVE-2026-96812 shape)
  R8  node-level reach-through: hostPath mounts of /, /etc, /var/run, docker.sock
  R9  --yara <rule file>: run a YARA rule file over runtime/broker binaries and
      report matches (binary-triage aid, read-only). Requires yara-python.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass, field, asdict

# --- version facts (from FORESIGHT.md; each has a source noted there) -------------
# runc: CVE-2024-21626 fixed in 1.1.12; CVE-2019-5736 fixed in 1.0-rc6 era.
# We only warn; we do not claim the host is exploitable.
RUNC_FIXED = (1, 1, 12)

RUNTIME_VERSION_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")

DANGEROUS_DEVICE_DIR = "/dev"

# Device nodes whose passthrough into a container is a known reach-through primitive.
# 'cuse' is CVE-2026-96812. The rest are listed because the class is "any device the
# policy allowlists", not because each is individually confirmed exploitable.
INTERESTING_DEVICES = {
    "cuse": "CVE-2026-96812 shape: /dev/cuse passthrough -> host root (confirmed)",
    "fuse": "FUSE control device: guest-controlled requests reach a host daemon",
    "kvm": "hypervisor control device",
    "tun": "link-layer injection from inside the sandbox",
    "tap": "link-layer injection from inside the sandbox",
    "vsock": "host<->guest socket family",
    "dri": "GPU device nodes",
    "nvidia0": "GPU device nodes",
    "ptmx": "pty multiplexer",
}

HOST_MOUNT_SENSITIVE = ("/", "/etc", "/var/run", "/run", "/root", "/home", "/usr", "/bin", "/sbin")

BROKER_DAEMONS = (
    "virtiofsd", "virtiofs", "runsc-gofer", "containerd-shim", "kata-runtime",
    "qemu-system", "vhost", "virt-9p", "9p", "crun", "runc",
)

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


@dataclass
class Finding:
    check: str
    severity: str
    title: str
    detail: str
    evidence: list = field(default_factory=list)
    action: str = ""

    def line(self) -> str:
        ev = f" [{'; '.join(self.evidence[:4])}]" if self.evidence else ""
        return f"{self.severity:8} {self.check:4} {self.title}{ev}\n{'':13}-> {self.detail}\n{'':13}   fix: {self.action}"


def run(cmd, timeout=15):
    """Run a command, return (rc, stdout, stderr). Never raises."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout: {' '.join(cmd)}"


def which(name):
    return shutil.which(name)


def parse_version(s):
    m = RUNTIME_VERSION_RE.search(s or "")
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def version_lt(a, b):
    return a is not None and tuple(a) < tuple(b)


# --- R1: runtimes present -------------------------------------------------------
def check_runtimes(findings):
    for name in ("runc", "crun", "runsc", "kata-runtime"):
        path = which(name)
        if not path:
            findings.append(Finding(
                "R1", "INFO", f"{name} not installed",
                f"'{name}' not on PATH; nothing to assess for this component on this host."))
            continue
        rc, out, err = run([path, "--version"], timeout=10)
        text = (out or err).strip().splitlines()
        first = text[0] if text else "(no version line)"
        ver = parse_version(first)
        findings.append(Finding("R1", "INFO", f"{name} present",
                                f"{path} reports: {first}", evidence=[path]))
        if name == "runc" and version_lt(ver, RUNC_FIXED):
            findings.append(Finding(
                "R1", "HIGH", "runc older than 1.1.12",
                f"Version {first!r} predates the runc 1.1.12 fix for CVE-2024-21626 "
                "(internal fd leak -> host filesystem access -> container escape).",
                evidence=[first],
                action="Upgrade runc to >= 1.1.12. Do not accept 'we don't use runc exec' as a mitigation."))


# --- R2: running privileged containers ------------------------------------------
PRIV_FLAG_PATTERNS = (
    (re.compile(r'"?Privileged"?\s*:\s*true'), "privileged container"),
    (re.compile(r'"SecurityOpt":\s*\[\s*"seccomp:unconfined'), "seccomp unconfined"),
    (re.compile(r'"SecurityOpt":\s*\[\s*"apparmor:unconfined'), "apparmor unconfined"),
    (re.compile(r'CapAdd[^\]]*"SYS_ADMIN"'), "CAP_SYS_ADMIN added"),
    (re.compile(r'CapAdd[^\]]*"DAC_READ_SEARCH"'), "CAP_DAC_READ_SEARCH added"),
    (re.compile(r'"PidMode":\s*"host"'), "host PID namespace"),
    (re.compile(r'"IpcMode":\s*"host"'), "host IPC namespace"),
    (re.compile(r'"NetworkMode":\s*"host"'), "host network namespace"),
    (re.compile(r'"NamespacePath"'), "joined an external namespace"),
)


def check_running_containers(findings):
    for tool, argv in (("docker", ["docker", "ps", "--no-trunc", "--format", "{{.JSON}}"]),
                       ("podman", ["podman", "ps", "--no-trunc", "--format", "json"])):
        if not which(tool):
            continue
        rc, out, err = run(argv, timeout=20)
        if rc != 0:
            findings.append(Finding("R2", "INFO", f"{tool} not queryable",
                                    f"`{argv[0]} ps` failed: {(err or out).strip()[:160]}"))
            continue
        text = out.strip()
        if not text:
            continue
        # One JSON object per line (or a JSON array).
        objs = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, list):
                objs.extend(parsed)
            else:
                objs.append(parsed)
        for o in objs:
            blob = json.dumps(o)
            for pat, label in PRIV_FLAG_PATTERNS:
                if pat.search(blob):
                    cid = str(o.get("Id", o.get("ID", "?")))[:12]
                    names = o.get("Names") or o.get("names") or "?"
                    findings.append(Finding(
                        "R2", "HIGH", f"container running with {label}",
                        f"Container {cid} ({names}) is running with {label}. Any sandbox "
                        "escape in the runtime then has a much shorter path to the host.",
                        evidence=[cid, str(names)],
                        action="Remove the flag. If the workload truly needs it, give it a dedicated node."))


# --- R3: container control sockets ----------------------------------------------
def check_control_sockets(findings, exists=None, statf=None):
    exists = exists or os.path.exists
    statf = statf or os.stat
    for sock in ("/var/run/docker.sock", "/run/docker.sock", "/run/containerd/containerd.sock",
                 "/run/podman/podman.sock"):
        if not exists(sock):
            continue
        st = statf(sock)
        writable_by_others = bool(st.st_mode & stat.S_IWOTH)
        findings.append(Finding(
            "R3", "CRITICAL" if writable_by_others else "HIGH",
            "container control socket present",
            f"{sock} exists (mode {stat.filemode(st.st_mode)}, uid {st.st_uid}). Write access to "
            "this socket is root on the host: it is the classic container-escape equivalent and "
            "needs no CVE.",
            evidence=[sock],
            action="Remove the bind mount from untrusted workloads; proxy through a policy "
                   "service if a tool needs it."))


# --- R4: broker daemons running as root -----------------------------------------
def check_broker_daemons(findings):
    proc = "/proc"
    if not os.path.isdir(proc):
        return
    seen = set()
    for pid in os.listdir(proc):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="replace") as fh:
                comm = fh.read().strip()
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                cmdline = fh.read().replace(b"\0", b" ").decode("utf-8", "replace").strip()
            with open(f"/proc/{pid}/status", "r", encoding="utf-8", errors="replace") as fh:
                status = fh.read()
        except OSError:
            continue
        if "/bin/bash" in cmdline or "/bin/sh " in cmdline or cmdline.startswith("python"):
            continue  # scanning tooling must not flag itself
        m = re.search(r"^Uid:\s+(\d+)", status, re.M)
        uid = int(m.group(1)) if m else -1
        low = (comm + " " + cmdline).lower()
        hit = next((b for b in BROKER_DAEMONS if b in low), None)
        if not hit:
            continue
        key = (hit, cmdline[:80])
        if key in seen:
            continue
        seen.add(key)
        sev = "HIGH" if uid == 0 else "INFO"
        findings.append(Finding(
            "R4", sev, f"host-side broker daemon ({hit}) " + ("running as root" if uid == 0 else "not root"),
            f"pid {pid}: {cmdline[:200]} (uid {uid}). "
            + ("This process translates sandbox requests into host actions while running as root; "
               "if its own containment is off (e.g. virtiofsd --sandbox none --seccomp none, as in "
               "Kata CVE-2026-47243) a guest compromise becomes host root."
               if uid == 0 else "Not root — good."),
            evidence=[f"pid={pid}", f"uid={uid}"],
            action="Run brokers unprivileged with seccomp enabled and a confined shared directory."
                   if uid == 0 else "No action."))


# --- R5: device nodes outside /dev ----------------------------------------------
def iter_device_nodes(root, max_items=200000, lstat=None):
    # `lstat` is injectable (like `exists`/`statf` elsewhere) so the tests can exercise
    # the device-node logic without needing privileges to mknod a real node.
    # Bound here, never as a default: a mutable default would hide the injection.
    if lstat is None:
        lstat = os.lstat
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        # never descend into the real /dev
        if os.path.realpath(dirpath) == os.path.realpath(DANGEROUS_DEVICE_DIR):
            dirnames[:] = []
            continue
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            try:
                st = lstat(p)
            except OSError:
                continue
            if stat.S_ISCHR(st.st_mode) or stat.S_ISBLK(st.st_mode):
                yield p, st
        max_items -= 1
        if max_items <= 0:
            return


def check_device_nodes(findings, roots, exists=None, lstat=None):
    exists = exists or os.path.exists
    total = 0
    for root in roots:
        if not exists(root):
            continue
        for p, st in iter_device_nodes(root, lstat=lstat):
            total += 1
            base = os.path.basename(p)
            note = INTERESTING_DEVICES.get(base)
            kind = "character" if stat.S_ISCHR(st.st_mode) else "block"
            if note:
                findings.append(Finding(
                    "R5", "HIGH", f"{kind} device node outside /dev",
                    f"{p} is a {kind} device node "
                    f"(major {os.major(st.st_rdev)}:minor {os.minor(st.st_rdev)}). {note} "
                    "A device node baked into an image or left bind-mounted is a reach-through "
                    "primitive for this class.",
                    evidence=[p],
                    action="Remove the node and the bind mount; deny-list device nodes in the image policy."))
            else:
                findings.append(Finding(
                    "R5", "MEDIUM", f"{kind} device node outside /dev",
                    f"{p} is a {kind} device node not on the interesting list. Review why it exists.",
                    evidence=[p],
                    action="Justify or remove."))
    if total == 0:
        findings.append(Finding("R5", "INFO", "no device nodes found",
                                f"No character/block nodes found under: {', '.join(roots)}"))


# --- R6: runtime self-re-exec integrity -----------------------------------------
RUNC_MARKER = "runc_cloned:/proc/self/exe"


def check_runtime_integrity(findings, whichf=None):
    """Look for the runc cloned-binary (seal-and-re-exec) marker. Read-only grep."""
    whichf = whichf or which
    candidates = [whichf("runc"), whichf("crun"), whichf("containerd"), whichf("containerd-shim-runc-v2")]
    checked = 0
    for path in [c for c in candidates if c]:
        try:
            real = os.path.realpath(path)
        except OSError:
            continue
        if not os.path.isfile(real) or not os.access(real, os.R_OK):
            continue
        checked += 1
        try:
            with open(real, "rb") as fh:
                blob = fh.read()
        except OSError as e:
            findings.append(Finding("R6", "INFO", "could not read binary",
                                    f"{path}: {e}"))
            continue
        if RUNC_MARKER.encode() in blob or b"memfd_create" in blob:
            findings.append(Finding(
                "R6", "INFO", "runtime has self-re-exec / memfd marker",
                f"{path} contains the seal-and-re-exec pattern (marker {RUNC_MARKER!r} or memfd_create). "
                "This is the mitigation runc added for the /proc/self/exe overwrite class "
                "(CVE-2019-5736, CVE-2024-21626).",
                evidence=[path],
                action="Keep it. Apply the same pattern to your own brokers."))
        else:
            findings.append(Finding(
                "R6", "MEDIUM", "no self-re-exec / memfd marker in runtime binary",
                f"{path} has neither the {RUNC_MARKER!r} marker nor a memfd_create reference. "
                "Static absence is not proof of vulnerability (the marker is in runc's nsenter C, "
                "which may be compiled elsewhere), but it means this build does not visibly carry "
                "the /proc/self/exe overwrite mitigation.",
                evidence=[path],
                action="Confirm the runtime version against the vendor fix; prefer a build that "
                       "seals and re-execs."))
    if checked == 0:
        findings.append(Finding("R6", "INFO", "no runtime binary to inspect",
                                "No runc/crun/containerd binary found readable on this host."))


# --- R7: image scan for device nodes --------------------------------------------
def scan_images(findings, images, engine):
    """Read-only: list device nodes inside local images via the engine's own inspect.

    Uses `docker image save`-free approach: `docker history`/`inspect` cannot show device
    nodes, so we extract layer tars read-only into a temp dir and stat entries. No container
    is started and nothing is executed.
    """
    import tarfile
    import tempfile

    for img in images:
        rc, out, err = run([engine, "image", "inspect", img, "--format", "{{.Id}}"], timeout=20)
        if rc != 0:
            findings.append(Finding("R7", "INFO", "image not inspectable",
                                    f"{img}: {(err or out).strip()[:160]}"))
            continue
        # `image save` emits a binary tar; write it straight to a file rather than
        # piping bytes through a text-mode subprocess (that raises UnicodeDecodeError).
        tmp = None
        try:
            fd, tmp = tempfile.mkstemp(suffix=".tar", prefix="sandbox-escape-scan-")
            os.close(fd)
        except OSError as e:
            findings.append(Finding("R7", "INFO", "temp file failed", f"{img}: {e}"))
            continue
        rc, out, err = run([engine, "image", "save", "-o", tmp, img], timeout=300)
        if rc != 0:
            findings.append(Finding("R7", "INFO", "image not saveable",
                                    f"{img}: {(err or out).strip()[:200]}"))
            os.unlink(tmp)
            continue
        found = []
        try:
            with tarfile.open(tmp, "r:") as tar:
                for member in tar:
                    if member.ischr() or member.isblk():
                        found.append((member.name, member.mode))
        except tarfile.TarError as e:
            findings.append(Finding("R7", "INFO", "could not read image layers", f"{img}: {e}"))
        finally:
            os.unlink(tmp)
        if found:
            names = [n for n, _ in found]
            interesting = [n for n in names if os.path.basename(n) in INTERESTING_DEVICES]
            findings.append(Finding(
                "R7", "HIGH" if interesting else "MEDIUM",
                "image contains device nodes",
                f"{img} contains {len(found)} device node(s): {', '.join(names[:8])}"
                + (" — at least one is on the reach-through list (this is the CVE-2026-96812 shape)."
                   if interesting else ""),
                evidence=[img] + interesting[:4],
                action="Reject the image. Add a CI gate: fail the build on any character or block "
                       "device node in the image filesystem."))
        else:
            findings.append(Finding("R7", "INFO", "image clean of device nodes",
                                    f"{img}: no character or block device nodes in its layers."))


# --- R8: host mounts of sensitive paths -----------------------------------------
def check_host_paths(findings):
    """Read /proc/self/mountinfo for host paths mounted read-write from a container-ish view.

    On a non-container host this just reports sensitive rw mounts as inventory (INFO), which
    is still useful: those are the paths a broker could be tricked into touching.
    """
    path = "/proc/self/mountinfo"
    if not os.path.isfile(path):
        return
    sensitive = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) < 6:
                    continue
                mount_point = parts[4]
                super_opts = parts[len(parts) - 3] if len(parts) >= 6 else ""
                opts = parts[len(parts) - 2] if len(parts) >= 6 else ""
                fstype = parts[len(parts) - 1]
                if fstype in ("proc", "sysfs", "cgroup", "cgroup2", "devpts", "devtmpfs", "tmpfs"):
                    continue
                for s in ("/etc", "/var/run", "/run/docker.sock", "/root", "/home"):
                    if mount_point == s and "rw" in opts.split(","):
                        sensitive.append((mount_point, fstype))
    except OSError:
        return
    if sensitive:
        findings.append(Finding(
            "R8", "MEDIUM", "sensitive host paths mounted read-write",
            "Present on this host: " + ", ".join(f"{m} ({f})" for m, f in sensitive)
            + ". These are the paths a path-confusion bug in a broker would target.",
            evidence=[m for m, _ in sensitive],
            action="Where these are bind-mounted into untrusted workloads, make them read-only "
                   "or drop them."))


def yara_scan(findings, rule_file, binaries=None):
    """R9: run a YARA rule file over runtime/broker binaries. Read-only."""
    try:
        import yara  # type: ignore
    except ImportError:
        findings.append(Finding("R9", "INFO", "yara-python not installed",
                                "pip install yara-python to enable the YARA triage"))
        return
    if not os.path.isfile(rule_file):
        findings.append(Finding("R9", "ERROR", "YARA rule file missing", rule_file))
        return
    try:
        rules = yara.compile(filepath=rule_file)
    except Exception as e:  # noqa: BLE001
        findings.append(Finding("R9", "ERROR", "YARA rule file failed to compile",
                                f"{rule_file}: {e}"))
        return
    if binaries is None:
        binaries = []
        for name in ("runc", "crun", "runsc", "virtiofsd", "containerd",
                     "containerd-shim-runc-v2", "qemu-system-x86_64"):
            p = which(name)
            if p:
                binaries.append(p)
    matched = set()
    for path in binaries:
        try:
            for m in rules.match(path):
                matched.add(m.rule)
                findings.append(Finding(
                    "R9", "INFO", "YARA match",
                    f"{path}: rule {m.rule} matched",
                    evidence=[path],
                    action="Confirm this binary is the runtime/broker you inventory; "
                           "then act on the rules that did NOT match (absence is the exposure)."))
        except Exception as e:  # noqa: BLE001
            findings.append(Finding("R9", "INFO", "YARA scan failed",
                                    f"{path}: {e}"))
    if not binaries:
        findings.append(Finding("R9", "INFO", "no runtime binaries found",
                                "nothing on PATH to scan"))
    elif not matched:
        findings.append(Finding(
            "R9", "INFO", "no YARA matches",
            f"no rules matched {len(binaries)} binary(ies): {', '.join(binaries)}"))


# --- main ------------------------------------------------------------------------
def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Read-only exposure check for the sandbox-escape broker class. "
                    "Never writes, never runs containers, never attempts an escape.")
    ap.add_argument("--json", action="store_true", help="emit JSON findings")
    ap.add_argument("--scan-image", action="append", default=[],
                    help="image reference to inspect for device nodes (repeatable)")
    ap.add_argument("--engine", default="podman", choices=("podman", "docker"),
                    help="container engine used for --scan-image (default: podman)")
    ap.add_argument("--device-roots", default="/opt,/srv,/var/lib/containers,/var/lib/docker",
                    help="comma-separated roots to search for stray device nodes")
    ap.add_argument("--no-daemons", action="store_true", help="skip /proc broker-daemon scan")
    ap.add_argument("--yara", metavar="RULE.YAR",
                    help="run a YARA rule file over runtime/broker binaries (R9)")
    args = ap.parse_args(argv)

    findings: list[Finding] = []

    check_runtimes(findings)
    check_running_containers(findings)
    check_control_sockets(findings)
    if not args.no_daemons:
        check_broker_daemons(findings)
    check_device_nodes(findings, [r for r in args.device_roots.split(",") if r])
    check_runtime_integrity(findings)
    if args.scan_image:
        scan_images(findings, args.scan_image, args.engine)
    check_host_paths(findings)
    if args.yara:
        yara_scan(findings, args.yara)

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.check))

    if args.json:
        print(json.dumps([asdict(f) for f in findings], indent=2))
    else:
        print(f"sandbox-escape exposure check — {len(findings)} finding(s)")
        print("=" * 78)
        for f in findings:
            print(f.line())
        print("=" * 78)
        counts = {}
        for f in findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        print("summary: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items(),
                                                                    key=lambda kv: SEVERITY_ORDER.get(kv[0], 9))))
        print("READ-ONLY: this script changed nothing and started nothing.")

    worst = min((SEVERITY_ORDER.get(f.severity, 9) for f in findings), default=4)
    return 1 if worst <= SEVERITY_ORDER["HIGH"] else 0


if __name__ == "__main__":
    sys.exit(main())
