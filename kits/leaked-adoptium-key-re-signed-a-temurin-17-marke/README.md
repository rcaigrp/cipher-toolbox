# Adoptium / Temurin CI-compromise defensive kit

Incident: 2026-12-24. A leaked Adoptium CI credential / signing key was used to
touch Adoptium's release surfaces, and probe callbacks (`*.dnslog.cn`,
`78.47.239.97`) plus a tampered-looking Docker tag
(`adoptopenjdk/centos7_build_image:probe654-test`) were observed. This kit is
**detection + local hardening only**: rules, hunt queries, a read-only exposure
check for *this* machine, and a dry-run-by-default mitigation script.

Nothing here scans or touches any machine but the one you run it on. No
exploit code, no credential use, no downloads.

## Who is exposed

You may be exposed if any of these are true for you or your org:

- You pulled a Temurin JDK (especially `17.0.21.1+2` Linux x64) on **24 Dec
  2026** via the marketplace page/API — re-verify SHA-256 and the GPG signature
  out-of-band; the listing kept the *official* checksum, so a checksum-verifying
  client would have rejected a swapped file.
- You install from `packages.adoptium.net` (apt/yum/zypper). The **apt packages
  are not individually signed** and the upload login leaked, so keep those
  installs paused until Adoptium confirms credential rotation *and* a completed
  repository review. On rpm/zypper keep `gpgcheck=1` (and `pkg_gpgcheck=1`).
- You run Jenkins reachable from the internet (the payloads aimed at
  `/scriptText` and the credentials API) or you build with GitHub Actions using
  `setup-java` without `verify-signature`.
- You run CI jobs that store signing keys / GPG secrets, or bots with cloud +
  package-repo + Docker credentials.
- You have legacy `adoptopenjdk/*` images in use (the incident tag is on
  `adoptopenjdk/centos7_build_image`); prefer `eclipse-temurin`, which Docker
  builds outside the leaked login's reach.

Whether the day's activity was an authorized test or a genuine intrusion is
**not established** — see `iocs.md` §"Explicitly NOT established". Treat that
file as the source of truth for what is and is not confirmed.

## Files

| File | What it is |
| --- | --- |
| `iocs.md` | The indicators, with a confidence key and an explicit list of things that are **not** established. |
| `hunt.md` | Hunt queries: Splunk SPL, Microsoft KQL, Zeek, and plain grep/jq, in 6 sections ending with a priority order. |
| `FORESIGHT.md` | The bug class (CI secrets printed into public logs + long-lived signing key in CI), variants, and what to prepare before an all-clear exists. |
| `detection/sigma/*.yml` | 4 Sigma rules (log detections). |
| `detection/yara/adoptium_ci_probe_tools.yar` | 3 YARA rules for the probe payload shapes (files/memory). |
| `detection/suricata/adoptium_ci_compromise.rules` | Suricata/Snort network rules. |
| `check_exposure.py` | Read-only check of **this** machine. |
| `mitigate.sh` | Hardening steps, dry-run by default, `--apply` to change anything. |
| `tests/` | Fixture-based wiring tests for everything above. |

### `iocs.md`

Read this first. It lists the probe domain (`probe957-cc47de5a0092`,
`*.dnslog.cn`), the C2-ish host `78.47.239.97` (used with a spoofed
`Host: ci.adoptium.net` against Jenkins `/scriptText` and the creds API), the
Docker tag `probe654-test` (digest `sha256:a624241ad6cf...`), and the CI commits
`04da77a6`, `6b680e2e`, `f19c8331`, `1fe39765`, `08c8e89` — each with a
confidence note, plus the sources read directly. Use it to scope the hunt; do
not treat the low-confidence items as confirmed.

### `hunt.md`

Six sections: (1) hosts talking to the probe infrastructure, (2) Jenkins /
signing-machine access from an untrusted source, (3) CI secrets printed into
logs — the actual root cause, (4) repository / CI tampering by the bot accounts,
(5) artifact integrity re-verification for anything pulled on 24 Dec, (6) a
priority order for a real hunt. Each query gives SPL, KQL where it maps, and a
plain grep/jq/Zeek equivalent where one makes sense. All queries are read-only.

### `detection/sigma/` — `*.yml`

- `ci_job_printing_secrets.yml` — a CI job log line carrying a credential-ish
  assignment (`TOKEN=`, `GPG_PASSPHRASE=`, ...). This is the root-cause signal.
- `build_host_probe_c2_contact.yml` — a build host / runner resolving or
  contacting the probe callback domain or `78.47.239.97`.
- `jenkins_scripttext_from_untrusted_source.yml` — `/scriptText` or the
  credentials API hit from outside your CI range, or with a spoofed `Host:`.
- `release_repo_tampering_bot_actor.yml` — pushes/tags/uploads by the bot
  accounts in the incident window.

Convert with pySigma. `sigma-cli` 4.2.0 / pySigma 2.5.0 are installed in
`.venv`, but the installed processing pipelines only cover Windows/sysmon/ECS/
Zeek sources, so for these CI/web rules you must bypass the pipeline:

```
.venv/bin/sigma check detection/sigma/*.yml                          # -> 0 errors
.venv/bin/sigma convert --without-pipeline -t splunk detection/sigma/*.yml
```

The conversion emits one SPL `query=` line per rule (4/4). Note sigma-cli
prefixes only the first rule with `query=`; the rest are bare expressions on
their own lines — that is the tool's output format, not a parse failure.

Then map the field names (`image`, `process`, `url`, `src_ip`, ...) to your own
CI/Jenkins/proxy index. Without `--without-pipeline` sigma-cli exits 2 with
"add --without-pipeline ... to suppress this error" — that is expected here, not
a broken rule.

### `detection/yara/adoptium_ci_probe_tools.yar`

Three rules matching the *shape* of the probe payloads (callback-domain strings,
the Jenkins credential-exfil script shape, base64-piped-to-shell wrappers), for
files and memory. They are deliberately narrow string/shape matches on
indicator-bearing content, not generic shell heuristics — see the header
comments for what each rule does and does not claim. Compile and scan:

```
.venv/bin/python -c "import yara; yara.compile('detection/yara/adoptium_ci_probe_tools.yar')"
```

Do not point this at your whole disk expecting a clean bill: a no-match only
means these shapes are absent.

### `detection/suricata/adoptium_ci_compromise.rules`

Network alerts for: the probe callback domain, the probe path
`probe957-cc47de5a0092`, any traffic to `78.47.239.97`, a spoofed
`Host: ci.adoptium.net` toward an internal server, and `/scriptText` /
credentials-API requests. `$HOME_NET` must include your build/CI subnets. All
rules are passive (they alert on traffic that crosses the sensor). Syntax-check:

```
suricata -T -S detection/suricata/adoptium_ci_compromise.rules
```

### `check_exposure.py` — read-only, this machine only

Checks: local JDK installs (Temurin/AdoptOpenJDK) and their provenance; repos
pointing at `packages.adoptium.net` and whether package/rpm signature checking
is on; locally present Temurin/OpenJDK tarballs for offline SHA-256 comparison;
Docker images referencing `adoptopenjdk/*`; listeners on Jenkins-typical ports
(8080/50000/8443); GitHub Actions workflows that install Java without
`verify-signature`; and whether local DNS/hosts config already blocks
`dnslog.cn`. It makes **no network connections**, reads no credentials, changes
nothing, and does not need root (root-only sections are skipped and say so).

```
python3 check_exposure.py            # human-readable
python3 check_exposure.py --json     # machine-readable
python3 check_exposure.py --root /some/tree   # inspect another tree (used by tests)
```

Exit code: `0` = nothing noteworthy, `1` = at least one finding needing action,
`2` = could not run.

### `mitigate.sh` — dry-run by default

```
bash mitigate.sh                        # show what would change
bash mitigate.sh --apply                # apply the safe local changes
bash mitigate.sh --apply --only apt,rpm,egress
bash mitigate.sh --list                 # step ids
```

Steps: `apt` (disable `packages.adoptium.net` sources), `aptconf` (turn off
`APT::Get::AllowUnauthenticated`), `rpm` (`gpgcheck=1` / `pkg_gpgcheck=1`),
`verify` (print sha256 of local JDK tarballs), `egress` (print a hosts/dnsmasq
fragment for the probe domain), `ci` (print the `setup-java` hardening
snippet), `docker` (digest-pinning guidance), `report` (point at
`check_exposure.py`). Only files this user can write are touched; anything
needing root is printed as a command for you to run yourself. `ROOT=<tree>`
redirects every path for testing. No step restores trust in an artifact pulled
on 24 Dec — that has to be re-verified (`hunt.md` §5).

## Tests

From the kit folder:

```
.venv/bin/python tests/run_tests.py       # rules parse + match the fixtures (8 checks)
python3 tests/test_check_exposure.sh      # check_exposure.py against fakeroot + a clean root
python3 tests/mitigate_test.py            # mitigate.sh dry-run / --apply against a copy of fakeroot
```

These are **wiring tests**, not evasion or coverage tests: they prove the rules
parse, that each fixture really contains the indicator, and that the scripts
behave (exit codes, dry-run changes nothing, `--apply` changes exactly the
intended files, `fakeroot` is left intact). They write only inside `tests/`.

## Limits, stated plainly

- Adoptium's API restoration and the completed repository review are **not
  confirmed**, so the apt-pause guidance still stands.
- The YARA rules cover the payload *shapes* quoted in the reporting, not every
  variant; a no-match is not an all-clear.
- The Suricata rules alert on observed indicators only; they are not a
  behavioural detection for the underlying CI-secret leak.
- The unrelated open redirect on adoptium.net mentioned in the reporting is a
  separate vendor issue and is out of scope for this kit.
