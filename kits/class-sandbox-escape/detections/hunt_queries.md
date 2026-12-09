# Hunt queries — sandbox-escape broker class

These are **manual, read-only hunts**. They key on the *behaviour* described in
`FORESIGHT.md` (a host-side helper serving a sandboxed workload, with reach-through
primitives), not on a CVE id. None of them requires a SIEM; the SIEM-shaped versions are
the Sigma rules in this folder.

Conventions: run as a user that may read `/proc` and the container stores. Every command
below only reads. Where a query is SIEM-shaped, the field names are generic (adjust to
your parser: Elastic `process.name`/`file.path`, Splunk `process_name`/`file_path`,
Loki/auditd `key=`/`exe=`/`dir=`).

---

## H1 — Device nodes outside /dev (reach-through primitives, CVE-2026-96812 shape)

Anything that looks like a device node in a place a device node should never be is either
build debris or an image-baked passthrough primitive.

```sh
# Filesystem hunt (fast, read-only)
find /opt /srv /var/lib/docker /var/lib/containers /var/lib/kata \
     -xdev \( -type c -o -type b \) -printf '%M %u:%g %p\n' 2>/dev/null
```

Elastic EQL / KQL (file events):

```
file where (file.path : ("/var/lib/docker/*", "/var/lib/containers/*", "/opt/*", "/srv/*"))
  and file.target_path : null and process.name : ("dockerd", "containerd*", "podman", "crun", "runc")
```

Splunk (auditd, `type=DEVDEV`/`type=MKNOD`):

```
index=linux_audit (tagtype=DEVDEV OR type=MKNOD) (dir="/var/lib/docker" OR dir="/var/lib/containers")
| stats count values(exe) as exe by dir, key
```

**Triage:** a `c`/`b` node under a container store that came from an *image* is a finding.
Ask: which image, who pushed it, when did the layer land, and is CUSE (`/dev/cuse`) or
another passthrough device among them.

---

## H2 — Brokers running as root with their own containment off (Kata CVE-2026-47243 shape)

```sh
# Live processes (read-only)
ps -eo user:12,pid,args | grep -E 'virtiofsd|gofer|vhost-user|9p|qemu|shim' | grep -v grep
```

```
# Kernel command lines: look for the containment-disable options
sudo sh -c 'for p in /proc/[0-9]*; do tr "\0" " " < $p/cmdline 2>/dev/null | grep -E
  "(virtiofsd|gofer|vhost-user|qemu).*--sandbox[= ]none|--seccomp[= ]none"; done'
```

Elastic:

```
process where (process.name : ("virtiofsd", "runsc-gofer", "containerd-shim*", "qemu-system-*"))
  and user.id : 0
  and process.args : ("--sandbox=none", "--seccomp=none", "--sandbox", "--seccomp")
```

**Triage:** in a Kata runtime-rs standalone virtio-fs setup, `--sandbox none --seccomp none`
means guest root == host root. That is the whole escape in one command line.

---

## H3 — Sandboxed/CI workloads started with privilege-eroding flags

This is the single most predictive exposure signal in the class: teams working around
"sandbox friction".

Elastic (process_creation, container runtime):

```
process where process.name : ("runc", "crun", "runsc", "containerd-shim*", "podman", "docker")
  and process.args : ("--privileged", "--security-opt=seccomp:unconfined",
                      "--security-opt=apparmor:unconfined", "--cap-add=SYS_ADMIN",
                      "--pid=host", "--net=host", "--ipc=host", "/var/run/docker.sock")
```

auditd (already covered by `runtime_privilege_flags.yml`, keyed `sandbox_runtime_flags`):

```
index=linux_audit key=sandbox_runtime_flags | stats count by host, exe, container_id, key
```

**Inventory question:** for every workload that runs *other people's* code, which of these
flags is present, who added it, and what did it replace?

---

## H4 — Broker writes to absolute host paths (path-escape follow-on)

Once a host-side helper is tricked into acting on a guest-chosen path, the follow-on is
almost always a persistence or library-hijack write.

auditd (rules in `detections/README.md`, key `sandbox_broker_path`):

```
index=linux_audit key=sandbox_broker_path
  (file.path : ("/etc/cron.d/*", "/etc/cron.*/*", "/etc/ld.so.preload",
                "/usr/lib/systemd/system/*", "/etc/systemd/system/*",
                "/root/.ssh/*", "/root/.bashrc"))
| stats count values(exe) as exe, values(file.path) as written by host, user.name
```

Generic, no-auditd hunt (recent writes in the persistence locations by non-login users):

```sh
find /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/systemd/system /usr/lib/systemd/system \
     -xdev -newermt '-7 days' -printf '%T+ %u %p\n' 2>/dev/null | sort
ls -la /etc/ld.so.preload /root/.ssh/authorized_keys 2>/dev/null
```

---

## H5 — Runtime self-re-exec / cloned-binary marker missing (sub-pattern 3 regression)

runc's fix for the `/proc/self/exe` overwrite class (CVE-2019-5736, CVE-2024-21626) is a
cloned, sealed binary. If the marker is gone from a runtime you deploy, the mitigation is
gone with it.

```sh
for b in runc crun runsc containerd-shim-runc-v2; do
  p=$(command -v "$b" 2>/dev/null) || continue
  if grep -a -q -e 'runc_cloned:/proc/self/exe' -e memfd_create "$p"; then
    echo "$b ($p): marker PRESENT"
  else
    echo "$b ($p): marker MISSING -- investigate the build"
  fi
done
sha256sum /usr/bin/runc /usr/bin/crun /usr/local/bin/runsc 2>/dev/null
```

`checks/check_exposure.py` (R1/R5/R6) automates exactly this plus the rest.

---

## H6 — World-writable or user-writable control sockets

A docker/containerd socket writable by a non-admin account *is* root on the host; that is
not this class's bug, it is the class's best free win.

```sh
find /var/run /run -xdev -maxdepth 3 -type s -printf '%M %u:%g %p\n' 2>/dev/null
ls -l /var/run/docker.sock /run/containerd/containerd.sock /run/podman/podman.sock 2>/dev/null
sudo ss -xlp | grep -E 'docker|containerd|podman' 2>/dev/null
```

**Rule:** anything matching is either a bug in your deploy templates or an undocumented
"developer convenience" someone added. Both are findings.

---

## H7 — Version inventory across the fleet (negative-day: before the CVE)

Do this *before* the next advisory. For each host running untrusted code:

```sh
# Local, single host:
(podman --version || docker --version); (crun --version 2>/dev/null || runc --version 2>/dev/null)
runsc --version 2>/dev/null; containerd --version 2>/dev/null
rpm -q gVisor kata-runtime 2>/dev/null; dpkg -l | grep -Ei 'gvisor|kata|runc|containerd'
```

Compare against the fixed versions named in `FORESIGHT.md` §5.2. Anything you cannot
report, report as unknown — an unversioned boundary is the assumption you should not be
making.
