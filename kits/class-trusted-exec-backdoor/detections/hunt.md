# Hunt queries — trusted-execution backdoor class

Behaviour-first: these catch the *shape* (root scheduler executing a job a local
user can write), not the single anacron hash. Adapt the table/column names to
your SIEM. `anacron`/`cron`/`atd` are the parents; the tell is a child whose
image lives in a user-writable path or is exactly 4096 bytes.

## 1. Splunk / ES — root scheduler spawns a job from a writable path

```spl
index=endpoint sourcetype=auditd OR sourcetype=winzone:linux
  (ParentProcess IN ("anacron","cron","crond","cronie","atd","systemd"))
  AND ( (TargetFile="/tmp/*" OR TargetFile="/var/tmp/*" OR TargetFile="/dev/shm/*")
        OR FileSize=4096 )
  AND User="root"
| stats count by ParentProcess, TargetFile, User, FileSize
| where FileSize=4096 OR like(TargetFile,"%/tmp/%")
```

## 2. EQL (Elastic) — same idea, process-event centric

```eql
process where parent.name in ("anacron","cron","crond","cronie","atd","systemd")
  and (
    process.executable.path like("/tmp/*") or
    process.executable.path like("/var/tmp/*") or
    process.executable.path like("/dev/shm/*") or
    process.ext.size : 4096
  )
```

## 3. Fleet / osquery — installed-binary sweep for the gate shape

```sql
-- find scheduler binaries, then run the YARA rule (anacron_gate_shape.yar)
-- over them; this query just locates the candidates.
SELECT path, sha256
FROM binary_files
WHERE path IN (
  '/usr/sbin/anacron','/usr/sbin/cron','/usr/sbin/crond',
  '/usr/sbin/atd','/usr/sbin/cronie'
);
```

## 4. auditd rule (load on the host, no agent rewrite)

```
-w /usr/sbin/anacron -p x -k trusted_exec
-w /usr/sbin/cron    -p x -k trusted_exec
-w /usr/sbin/crond   -p x -k trusted_exec
-w /etc/cron.d/      -p wa -k trusted_exec
-w /var/spool/cron/  -p wa -k trusted_exec
-w /etc/anacrontab   -p wa -k trusted_exec
```
Then hunt: `ausearch -k trusted_exec` for any EXECVE whose target is in a
writable dir, or any WRITE to the cron config dirs by a non-root uid.

## 5. Reproducible-build / tarball-diff gate (pre-CVE, the negative-day move)

For any scheduler you compile yourself, diff the new release against the last:

```bash
# alert if a "checking"/"verify"/"hash" source file is ADDED, or DEFAULT_SIZE appears
git diff --stat vPREV..vNEW | grep -Ei 'sha256|base64|check|verify|allow'
grep -RnE 'DEFAULT_SIZE|path_to_hash|hash_file_size|check_exists' ./ 2>/dev/null
```

A commit that ADDS a hashing file under a "check" banner in a scheduler is the
exact signal that preceded the anacron backdoor. Review the *implementation*,
not the changelog.
