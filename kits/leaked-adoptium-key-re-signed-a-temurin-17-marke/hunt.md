# Hunt queries — Adoptium / Eclipse Temurin CI compromise (24 Dec 2026)

Everything below hunts for the **indicators quoted in the public reporting**
(SafeDep, StepSecurity, Corgea, THN 25 Dec 2026). No hash of a confirmed-malicious
Temurin artifact is published, so the artifact checks are *integrity re-verification*,
not IOC matching. Nothing here touches a remote system: run these against your own
logs, repos and hosts.

Query syntax per block is stated. Field names differ by stack — rename `query`,
`DestinationIp`, `cs-uri`, `actor`, `repository` to whatever your pipeline emits.

---

## 1. Build hosts / endpoints talking to the probe infrastructure

The payloads referenced the probe domain `93ymtz.dnslog[.]cn` (path
`/probe957-cc47de5a0092`) and the host `78.47.239.97`, reached with a spoofed
`Host: ci.adoptium.net` header.

**Splunk SPL — DNS (Zeek/Windows DNS/Sourcestruck `dns` sourcetype):**
```
(index=dns OR sourcetype=bro:dns OR sourcetype=windows:dns)
  (query=*.dnslog.cn OR query="93ymtz.dnslog.cn")
| stats count min(_time) as first max(_time) as last
  by src_ip, query, user
| sort - count
```

**Splunk SPL — proxy / firewall:**
```
(index=proxy OR sourcetype=pan:traffic OR category=network)
  (dest_ip="78.47.239.97" OR dest_domain="*.dnslog.cn" OR url="*/probe957-cc47de5a0092*")
| table _time src_ip dest_ip dest_port url user agent action
```

**Microsoft 365 Defender / Sentinel KQL — device network:**
```
DeviceNetworkEvents
| where Timestamp > datetime(2026-12-24)
| where RemoteUrl has "dnslog.cn"
   or RemoteIP == "78.47.239.97"
   or RemoteUrl has "probe957-cc47de5a0092"
| project Timestamp, DeviceName, InitiatingProcessFileName,
          RemoteIP, RemoteUrl, LocalIP, ActionType
```

**Sentinel KQL — DNS:**
```
DnsEvents
| where Timestamp > datetime(2026-12-24)
| where Name has "dnslog.cn"
| summarize count() by Name, ClientIP, Computer
```

**grep / jq — raw Zeek DNS or a JSON log stream:**
```bash
# Zeek dns.log (TSV): host field is column 2
zgrep -hE 'dnslog\.cn|78\.47\.239\.97' /var/log/zeek/dns.log* 2>/dev/null

# generic JSON lines (e.g. fluent-bit / vector output)
find /var/log -name '*.json*' -mtime -3 -print0 \
  | xargs -0 -r jq -c 'select((.query? // "" | test("dnslog\\.cn")) or (.dest_ip? == "78.47.239.97"))' 2>/dev/null
```

---

## 2. Jenkins / code-signing machine access from an untrusted source

The reported payloads aimed at Jenkins `/scriptText` and the credentials API.

**Splunk SPL — Jenkins access log (`jenkins` sourcetype or `access.log`):**
```
 sourcetype=*jenkins* ("/scriptText" OR "/credentials/")
 | eval src=mvindex(split(clientip,"."),0).".".mvindex(split(clientip,"."),1).".".mvindex(split(clientip,"."),2).".".mvindex(split(clientip,"."),3)
 | stats count min(_time) as first max(_time) as last by src, uri, user, status
 | where NOT (src IN ("<ci-nat-range>", "<jumpbox-range>"))
```

**KQL — Jenkins on Linux via FileSource custom log:**
```
JenkinsAccessLog_CL
| where TimeGenerated > datetime(2026-12-24)
| where Url has_any ("/scriptText", "/credentials/")
| where CallerIpAddress != "<trusted-ci-ip>"
| project TimeGenerated, CallerIpAddress, Url, HttpStatusCode, UserAgent
```

**grep — Jenkins access log on the box itself (read-only):**
```bash
sudo grep -hE '(/scriptText|/credentials/)' /var/log/jenkins/access_log* 2>/dev/null \
  | awk '$0 !~ /10\.[0-9]+\.[0-9]+\.[0-9]+/ {print}' | head -50
```

**Sigma equivalent:** `detection/sigma/jenkins_scripttext_from_untrusted_source.yml`

---

## 3. CI secrets printed into logs (the actual root cause)

Bot-pushed workflow steps printed CI secrets into public logs between ~12:51 and
16:03 UTC on 24 Dec. Any *derived* value (base64, split, hex, reversed) is not
masked by GitHub.

**GitHub Actions — audit via `gh` CLI (read-only, your own orgs):**
```bash
# List workflow runs on the affected repos in the incident window. Read-only.
gh run list --repo adoptium/infrastructure --created '>=2026-12-24' --limit 100
gh api repos/adoptium/infrastructure/actions/runs \
  --paginate -q '.workflow_runs[] | [.id,.name,.head_branch,.created_at] | @tsv'
```

**Splunk SPL — CI logs into a SIEM (Jenkins console / GitHub Actions export):**
```
 sourcetype=ci:* ("TEMURIN_RSA_PRIVATE" OR "ADOPTIUM_" OR "GPG_PASSPHRASE"
                  OR "DOCKERHUB_" OR "AZURE_")
 | where NOT like(_raw, "%REDACTED%") AND NOT like(_raw, "%***%")
 | table _time host repo job step _raw
```

**grep — self-hosted runner workspaces and cached logs:**
```bash
# Secrets sometimes survive in the runner workspace or in step output files.
sudo grep -rIl --exclude-dir=.git \
  -e 'TEMURIN_RSA_PRIVATE' -e 'ADOPTIUM_' -e 'AZURE_CREDENTIALS' \
  /var/lib/*runner*/_work /home/*/actions-runner 2>/dev/null | head -20
```

**jq — GitHub API audit-log JSON you already exported:**
```bash
jq -c '.[] | select(.action=="repo.push" or .action=="workflow")
       | select(.actor.login|test("adoptium-bot|eclipse-temurin-bot"))
       | {ts:.@timestamp, actor:.actor.login, repo:.repo.name, action:.action}' \
   audit-export.json 2>/dev/null
```

**Sigma equivalent:** `detection/sigma/ci_job_printing_secrets.yml`,
`detection/sigma/release_repo_tampering_bot_actor.yml`

---

## 4. Repository / CI tampering by the bot accounts

Commits quoted in the reporting: `04da77a6` (marketplace link change),
`6b680e2e` (cron added to `jdk17u-linux-x64-temurin`), `f19c8331` / `1fe39765`
(Jenkins payloads in `ci-jenkins-pipelines`), `08c8e89` (revert). Docker tag
`probe654-test` on `adoptopenjdk/centos7_build_image`.

```bash
# Your own mirror of these repos: is the tampered history present?
for r in ci-jenkins-pipelines jdk17u-linux-x64-temurin infrastructure installer; do
  [ -d "$r/.git" ] || continue
  echo "== $r"
  git -C "$r" log --all --since=2026-12-24 --until=2026-12-25 \
      --pretty='%h %ad %an %s' --date=iso 2>/dev/null
  git -C "$r" log --all --pretty='%h %s' | grep -E '04da77a6|6b680e2e|f19c8331|1fe39765|08c8e89'
  git -C "$r" tag --contains 6b680e2e 2>/dev/null
done
```

**Splunk SPL — GitHub audit stream:**
```
 sourcetype=github:audit (actor:"adoptium-bot" OR actor:"eclipse-temurin-bot")
 | stats values(action) as actions values(repository.name) as repos by actor, _time
```

**Docker (local, read-only):**
```bash
# Is the tampered-tag image pulled onto this host?
docker images --format '{{.Repository}}:{{.Tag}} {{.ID}} {{.CreatedAt}}' 2>/dev/null \
  | grep -Ei 'adoptopenjdk|centos7_build_image'
docker image inspect adoptopenjdk/centos7_build_image:probe654-test >/dev/null 2>&1 \
  && echo "FOUND probe654-test tag locally - do not run, pin to a pre-incident digest" \
  || echo "probe654-test tag not present locally"
```

---

## 5. Temurin artifacts pulled on 24 Dec — integrity re-verification

No researcher reported a released Temurin file changing, and the marketplace
listing kept the **official** checksum, so a checksum-verifying client would have
rejected a swapped file. Still: anything pulled through the marketplace page/API
that day should be re-verified. The listing named
`OpenJDK17U-jdk_x64_linux_hotspot_17.0.21.1_2.tar.gz` (JDK 17.0.21.1+2, Linux x64).

```bash
# Files you already have. Re-download the .sha256sums.txt / .sig from the
# GitHub release (not from the marketplace listing) and compare.
sha256sum OpenJDK17U-jdk_x64_linux_hotspot_17.0.21.1_2.tar.gz
gpg --verify OpenJDK17U-jdk_x64_linux_hotspot_17.0.21.1_2.tar.gz.asc \
             OpenJDK17U-jdk_x64_linux_hotspot_17.0.21.1_2.tar.gz

# Installed JDKs on this host and where they came from:
for d in /usr/lib/jvm/* /opt/java/* /Library/Java/JavaVirtualMachines/*; do
  [ -d "$d" ] || continue
  echo "== $d"; "$d/bin/java" -version 2>&1 | head -2
done
```

**check_exposure.py** does exactly this for the local machine, read-only.

---

## 6. Priority order for a real hunt

1. DNS/proxy for `dnslog.cn` and `78.47.239.97` from build subnets (§1) — a hit
   means a runner executed the payload.
2. Jenkins `/scriptText` + `/credentials/` access outside CI ranges (§2) — a hit
   means the signing machine may be reachable.
3. CI log leak (§3) — confirms which secrets to rotate.
4. Repo/tag tampering (§4) — confirms what the bot accounts were made to do.
5. Artifact re-verification (§5) — closes the "was my JDK bad?" question.
