# Hunt queries -- artifact drift

All read-only. Every query answers one question: **does what is RUNNING / what is
RECORDED agree with what is ON DISK / UPSTREAM?** When they disagree, a patch may
exist that your estate has not actually loaded.

Two flavours are given for each hunt: SPL (Splunk) and EQL (Elastic). Adapt field
names to your pipeline. Nothing here requires attacker telemetry -- the sources are
your own package DB, container runtime and process start times.

---

## H1. Package installed AFTER the service started (patch not loaded)

The core hunt of this class: compare `dpkg` install time against process start
time. If the package was installed after the process started, the running code is
the OLD code, even though `apt list --upgradable` says nothing and the inventory
says the package is current.

**Splunk SPL** (sourcetype `linux_package_install` + `endpoint` process events):

```
# 1. build the install timeline
sourcetype=linux_package_install
| stats min(_time) AS pkg_install_time BY package
| convert ctime(pkg_install_time)

# 2. join to processes still running from packages updated since boot
| lookup running_processes AS process OUTPUT proc_start_time
| where proc_start_time < pkg_install_time
| eval gap_days = round((pkg_install_time - proc_start_time)/86400, 1)
| where gap_days > 1
| table package, pkg_install_time, proc_start_time, gap_days, process
```

**Elastic EQL** (needs `file` + `process` events; package history from your
inventory feed):

```
process where host.os.type == "linux" and process.start_event_type == "start"
```
then post-filter in the inventory: for each still-running service, is the owning
package's last-upgrade timestamp newer than the process start?

**No SIEM? One-liner on a Linux host (read-only):**

```
# processes older than the newest package update
awk '/^btrfs|^dpkg/ {next} {print}' /var/log/dpkg.log 2>/dev/null | tail -1
stat -c '%y %n' /var/log/dpkg.log
# oldest running process start time
ps -eo lstart= | sort | head -3
```

Triage: for each hit, ask "was this a SECURITY upgrade?" If yes, restart the
service in a change window. This is the single highest-yield query in the kit.

---

## H2. Image tag moved after we pulled (floating-tag drift)

A `:latest` (or `:3`, `:stable`, `:prod`) pull records the digest you got. The tag
keeps moving. Your running containers keep the old digest -- sometimes for weeks --
while every dashboard says "latest".

**Container runtime (read-only):**

```
# what digest is each container ACTUALLY running?
docker inspect --format '{{.Name}} {{.Image}} {{index .Config.Labels "org.opencontainers.image.version"}}' $(docker ps -q)

# compare against what the registry serves for that tag TODAY
for t in myapp:latest myapp:3; do
  docker manifest inspect "$t" | jq -r '.config.digest' | sed "s|^|$t -> |"
done
```

Anything where the registry digest != the running container's image digest is
drift. Note the direction: the drift may be OLD code (unpatched) or, if the tag
was poisoned, it is the supply-chain case.

**Kubernetes:**

```
kubectl get pods -A -o jsonpath='{range .items[*]}{.spec.containers[*].image}{"\n"}{end}' \
  | sort -u            # tags only -- this is the problem: tags hide digests
kubectl get pods -A -o jsonpath='{range .items[*]}{.status.containerStatuses[*].imageID}{"\n"}{end}' \
  | sort -u            # digests actually running
```

If your admission policy only ever validates the tag, you have no control at all
on this hunt.

---

## H3. Components with no package owner (inventory blind spot)

Installed software that NO package manager and NO lockfile knows about. Every
CVE feed keyed on package inventory is blind to it.

**Linux:**

```
# binaries in common paths that dpkg does not claim
find /usr/local/bin /opt -maxdepth 3 -type f -perm -u+x 2>/dev/null | while read f; do
  dpkg -S "$f" >/dev/null 2>&1 || echo "UNOWNED: $f"
done

# for each unowned binary, what did it link against at build time?
ldd /path/to/unowned-binary | grep -v 'linux-vdso\|ld-linux'
```

The `ldd` output is the drift surface: those `.so` files may be shared with
package-managed code, and updating the package changes bytes this tool loads
without any record.

**Python:**

```
pip list --format=freeze > /tmp/known.txt
# venvs not in any requirements file, and site-packages not in any lock
find / -name pyvenv.cfg -not -path '*/.venv/*' 2>/dev/null
python3 -c "import sys; print('\n'.join(sys.path))"
```

---

## H4. Single-file / script deployments with no lockfile at all

The worst case: a compiled service, a `.py` file, a Node app copied into
`/opt/app` with no package record. Nothing on the host tells you it exists, so
nothing tells you when to patch it.

```
# executables modified in the last 180 days outside package paths
find /opt /srv /usr/local -maxdepth 4 -type f -perm -u+x -mtime -180 \
  ! -path '/usr/local/lib/*' 2>/dev/null | head -50
```

For each hit: is there a source repo? A Dockerfile? A CI job? If the answer is
"someone rsync'd it in 2021", that asset is unpatchable by any tooling you have
and must be inventoried by hand or rebuilt as a package/image.

---

## H5. Upstream signal watch (negative-day half)

The wolfSSL client-cert bypasses were patched **with no CVE ids**, so a CVE-fed
vulnerability scanner never saw them. Watch the primary sources instead:

- `oss-security` list -- vendor patches often land there first, with no CVE.
- Vendor security pages / release notes, diffed week over week: a silent security
  fix in a changelog ("fixed an out-of-bounds write in ...") with no CVE number
  is exactly the signal.
- Git commits touching crypto/auth paths with messages like "fix", "bounds",
  "auth check" but no advisory.

Practical form: a weekly cron that diffs a saved copy of each vendor's changelog
URL and emails the delta. Cheap, and it is the only detection here that runs
BEFORE anything is exploited.
