# Sandbox-escape broker class — class-wide detections

These rules key on the **behaviour of the host-side broker**, not on any CVE id. If a
new gVisor/Kata/runc escape lands, the observable behaviour is one of these shapes.

## Files

| File | Engine | Catches |
|---|---|---|
| `broker_path_escape_cron.yml` | Sigma (auditd) | A broker writing a symlink/file to an absolute host path (`/etc/cron.d`, `/etc/ld.so.preload`, `systemd/system`, `root/.ssh`) — the Kata CVE-2026-47243 shape |
| `device_node_in_container_store.yml` | Sigma (auditd) | A char/block device node appearing in a container-writable location — the gVisor CVE-2026-96812 shape (`/dev/cuse` passthrough) |
| `runtime_privilege_flags.yml` | Sigma (process_creation) | Containers started with `--privileged`, unconfined seccomp/apparmor, `CAP_SYS_ADMIN`, host namespaces, or a docker.sock bind mount |
| `broker_containment_disabled.yml` | Sigma (process_creation) | A broker daemon (virtiofsd/gofer/shim/9p/qemu) run as root with its own containment off |

## YARA

`broker_strings.yar` scans runtime/broker binaries for the marker that proves the
seal-and-re-exec mitigation is present (runc's `runc_cloned:/proc/self/exe`) and for
broker command-line option strings used in the confirm-bad configs above. It is a
binary-triage aid, not a malware detector.

## Deploy

Sigma rules need your log source and a converter. The kit ships a conversion check in
`tests/` (it validates the rules parse with the installed `sigma` CLI). Example for
auditd -> Sysmon-compatible pipeline via sigma cli:

```
# Splunk SPL (this box's installed backend):
sigma convert -t splunk --without-pipeline detections/broker_path_escape_cron.yml
# List the targets/pipelines your own sigma install has, then pick one:
#   sigma list targets ; sigma list pipelines
```

## Audit rule to feed the auditd-based rules

Add these auditd rules so the path/device detections have data (read-only, defensive):

```
# Broker writes to sensitive host paths
-w /etc/cron.d -p wa -k sandbox_broker_path
-w /etc/ld.so.preload -p wa -k sandbox_broker_path
-a always,exit -F arch=b64 -S symlinkat,linkat,mknod,mknodat -F exe=/usr/bin/virtiofsd -k sandbox_broker_path
# Device nodes created in container stores
-a always,exit -F arch=b64 -S mknod,mknodat -F dir=/var/lib/docker -k sandbox_devnode
-a always,exit -F arch=b64 -S mknod,mknodat -F dir=/var/lib/containers -k sandbox_devnode
```

## Hunt queries

`hunt_queries.md` has the manual hunt steps (find device nodes, find world-writable
control sockets, find brokers running as root, find privileged containers) that do not
require a SIEM.
