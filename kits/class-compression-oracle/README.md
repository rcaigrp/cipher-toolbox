# class-compression-oracle

Defensive kit for one bug class: **stable per-session secrets rendered inside
compressed (gzip/brotli/deflate) responses that also echo attacker-controlled
input** — the BREACH / CRIME oracle. When a secret (CSRF token, session id,
anti-forgery field) is cached per session and the same response is compressed
while reflecting something the attacker can influence, the attacker measures
response lengths across many guesses and recovers the secret byte by byte.
It is not one CVE; it is a design mistake that recurs in every web framework
and web tier that turns on compression without excluding secret-bearing routes.

Anchors used in this kit, verified in NVD / oss-security (see FORESIGHT.md):
CVE-2026-15747 (Mojolicious < 9.48, cached per-session CSRF token in a
compressed response) and CVE-2026-160301 (Catalyst::Plugin::CSRFToken < 1.100,
stable CSRF token exposed to a BREACH compression oracle).

Everything here is read-only and defensive: no exploit code, no network
connections, no changes to the host.

## Contents

| File | What it is |
| --- | --- |
| `FORESIGHT.md` | The pattern, why more of it is coming, variant analysis, early-warning signs, what to do before the next CVE. |
| `check_exposure.py` | Read-only exposure check: web-tier compression config, source composition patterns, known-bad dependency versions. |
| `detection/breach-oracle.rules` | Suricata rules — oracle traffic shape plus the compression precondition. |
| `detection/breach-oracle.yml` | Sigma rule — repeated single-parameter variation against a secret-bearing route in web logs. |
| `detection/breach-oracle.yar` | YARA rule — source files that cache a session secret into a compressed response. |
| `hunt.md` | Hunt queries and the log fields to pull for a suspected oracle. |
| `tests/test_kit.py` | Test suite; builds its own fixtures in a temp dir and removes them. |

## check_exposure.py

```
./check_exposure.py                                  # defaults: --config-dir /etc, deps on
./check_exposure.py --config-dir /etc --path /srv/myapp --json
./check_exposure.py --path /srv/app --no-deps --quiet
```

Exit codes: `0` = no findings at all, `1` = at least one finding of any
severity (INFO/LOW/MEDIUM/HIGH), `2` = bad arguments or unreadable input.
Filter on `severity` (or `--json`) rather than on the exit code when you
only care about MEDIUM and above: a clean host still reports an INFO
note when the package database lists none of the affected packages, and
that INFO makes the exit code `1`, not `0`.

Checks:
1. **web-tier-compression** — nginx / Apache / HAProxy / Traefik / Envoy / Caddy
   configs where compression covers secret-bearing content types with no
   visible exemption for login/reset/token/admin routes. Config files are
   identified by name (nginx, apache2, httpd, haproxy, traefik, envoy, caddy);
   a bare `.conf` walk is deliberately not used, because that matched unrelated
   system files (`/etc/snmp/snmpd.conf`, `/etc/vconsole.conf`) in testing.
2. **dependency-versions** — the local package database against the confirmed
   affected Perl package versions listed in the script's `KNOWN_BAD` table.
   On a host with none of them installed the script says so plainly; it is not
   a clean bill of health for your other hosts.
3. **source-composition** — `--path` trees scanned for a token/session/API-key
   value assigned and then rendered, which is the precondition; whether the
   value is regenerated per request or cached per session is a human question
   the finding states rather than guesses at.

## Tests

```
python3 tests/test_kit.py      # 25 checks
```

Current result on this machine: **25 passed, 0 failed** (exit 0). Covered:
vulnerable and clean nginx/Apache fixtures, HAProxy, vulnerable and clean
source, fake dpkg output for both a flagged and a non-flagged version, distro
version suffixes, exit codes, argument errors, a false-positive regression for
unrelated `.conf`/`.yaml` files, a false-negative regression for `gzip off`
written on the same line as the `location` (the form recommended below), the
guard that `gzip off` on a non-secret route still leaves a secret route
reported MEDIUM, Sigma parses as YAML with a `detection` block, YARA matches
the vulnerable fixture and not the clean one, Suricata
`-T` loads the rules with no `E:` errors, the check script creates and destroys
no files, and it imports no network library.

## Deploying the rules

* Suricata: adjust `$HOME_NET`, then `suricata -T -c /etc/suricata/suricata.yaml -S detection/breach-oracle.rules`.
  Rule 2 (compressed response on a secret route) is a precondition signal, not
  an alert on its own — page on rule 1 combined with it.
* Sigma: map to your log source; the rule keys on repeated requests varying one
  parameter against a token/login route.
* YARA: source scanning only, for repos or host inventories — expect to tune
  the string matches to your frameworks.

## Known limits

* Config parsing is line-oriented regex, not a real parser: unusual includes,
  nested maps or templated configs can produce both misses and false positives.
  Treat MEDIUM as "look here", not "proof".
* The dependency table holds only the versions confirmed in the anchors. Every
  other framework is covered by the composition and compression checks, not by
  a version match.
* Nothing here measures whether compression actually covers a given route at
  runtime. The way to close that gap is a controlled request from your own test
  environment and a look at `Content-Encoding` — that is a task for your team,
  not something this kit does.
