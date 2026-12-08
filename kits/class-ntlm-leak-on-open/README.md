# class-ntlm-leak-on-open

Defence kit for one bug class, not one CVE: **a parser follows an attacker-controlled path
and the OS resolver leaks the user's NTLM authentication to a machine the attacker controls.**

Read `FORESIGHT.md` first — it has the pattern, the variant analysis, the early-warning signs
and what to do now. This README is only about deploying and verifying what is in the folder.

## What is here

```
FORESIGHT.md                       the analysis: pattern, why more is coming, what to do now
check_exposure.py                  read-only exposure check (defaults to the local host)
detections/
  ntlm_leak.yar                    YARA: shortcut / metafile / SVG / XML / repo lures
  sigma_ntlm_from_file_parse.yml   workstation -> SMB egress (Sysmon EID 5156 + firewall)
  sigma_ntlm_relay_followon.yml    office / mail / dev tools making outbound directory traffic
  sigma_parser_host_remote_path.yml parser host from an untrusted location + outbound SMB
  suricata_ntlm_445_egress.rules   egress and east-west SMB, 9 alert rules
  hunt_queries.md                  KQL / Splunk / EQL hunting for the primitive
tests/
  make_fixtures.sh                 builds the synthetic lures in test_files/
  run_tests.sh                     the whole harness; exit 0 only if every assertion passes
  lint_suricata.py                 structural lint for the Suricata rules
test_files/                        generated fixtures. Every host is TESTSMB01.invalid.
```

## Deploying

**YARA** — run against mail-gateway stores, web roots, download directories, ticket
attachments and repo checkouts. `yara -r detections/ntlm_leak.yar /path/to/store`.
Treat a hit as a lure: quarantine and check whether anyone opened it.

**Sigma** — three rules, all `status: stable`. They name no CVE. Convert with your own
backend and pipeline; the harness here converts them with `splunk_windows`:

```
sigma convert -t splunk -p splunk_windows --without-pipeline detections/<rule>.yml
```

Adjust the file-server allow-lists (`*fs01.*`, `*fileserver.*`, `10.0.*`) before enabling —
they are placeholders, and a wrong allow-list either floods you or hides real traffic.

**Suricata** — put the rules on the egress path and anywhere east-west SMB is visible.
Set `$HOME_NET` to your real user ranges. Do **not** run them with `$HOME_NET = any`.

## How it was tested, and how it was not

Run everything with:

```
bash tests/run_tests.sh; echo $?
```

On this host (Debian 12, YARA 4.2.3, sigma-cli installed) the run reports
**`PASS=27 FAIL=0`** and exit code `0`. That covers:

- fixture build;
- `ntlm_leak.yar` compiles;
- 7 positive assertions — one per rule, against a matching lure;
- 6 negative assertions — clean fixtures must **not** fire (this is the false-positive half);
- all three Sigma rules are valid YAML and convert to a Splunk query with exit 0;
- the Suricata rules pass the structural lint, **and** the linter is itself proven to fail on
  a known-bad rule containing the `clastype` typo — otherwise a passing lint would be
  meaningless;
- `check_exposure.py --version` runs, a local-host run completes, and a run over the fixture
  directory flags the remote-target symlink and exits 1 (finding present).

**Not tested:** the Suricata rules were never validated by the engine. `suricata` is not
installed and has no install candidate in this host's Debian 12 repositories (only
`suricata-update` is). `apt-get install suricata` returned exit 100, "Package suricata is not
available". So the rules carry a structural lint only, which checks parentheses, quotes,
required options, misspellings and PCRE compilation — it is not a substitute for
`suricata -T`. Run `suricata -T` on a real sensor before you trust them in production.

**Also not tested:** nothing in this kit was exercised against real attacker traffic or a real
Windows endpoint. This host is Linux; `check_exposure.py` says so explicitly and reports the
Windows-side behaviour as something it cannot see. The YARA fixtures are synthetic — the
`.LNK` is a hand-built header plus a UNC string, not a shell link produced by Windows, so
real-world LNKs with additional extra-data fields may need rule tuning.

## Safety notes

- `check_exposure.py` is read-only. It does not connect to network shares, does not resolve
  remote paths, and defaults to the local host only.
- Every remote path in the fixtures is fake: host `TESTSMB01.invalid`, a non-resolvable name
  by design. No fixture is ever opened by a parser or fetched.
- No exploit code anywhere in this kit. The rules detect lures and the network behaviour the
  class needs; they do not construct the attack.