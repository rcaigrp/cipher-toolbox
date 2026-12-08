# CVE-2026-147524 — yt-dlp-web-ui argument injection (unauthenticated, up to 4.0.0)

**Board status:** CRITICAL (9.3 CVSS per VulnCheck / NVD record; NVD status "Deferred").
**CWE:** 88 — argument injection.

## What it is

`yt-dlp-web-ui` through **4.0.0** has an argument-injection flaw in `PlaylistDetect`
(`server/playlist/playlist.go`). An **unauthenticated** attacker can send a crafted
POST to **`/api/v1/execPlaylist`** with injected options inside the `params` array,
bypassing the `argsSanitizer` allowlist, which can lead to **file writes and OS
command execution as the server user**.

Confirmed from the CVE record:
- Published **2026-12-08** (NVD).
- CVSS **9.3 CRITICAL**, vector from NVD record; VulnCheck advisory agrees (9.3 Critical).
- CWE-88 (argument injection).
- `known_exploited: false`, **not** in CISA KEV per the NVD record.
- References: the project repo, the v4.0.0 `playlist.go` and `container.go` source lines,
  and the VulnCheck advisory.

Not confirmed / unknown as of writing:
- Whether a fixed release exists. The supplied material says the repository was archived
  and read-only on 2026-10-06, which would mean **no vendor patch is expected**. Verify
  this yourself before relying on it either way.
- Any public standalone exploit or PoC (the CVE record links source code, not an exploit).
- Any specific payload strings, hashes or IOC beyond the endpoint/behaviour pattern below.

## Who is exposed

Anyone running `yt-dlp-web-ui` **<= 4.0.0** where the HTTP API is reachable by
untrusted parties (including LAN-only, shared hosting, or port-forwarded instances).
The service runs a `yt-dlp`/ffmpeg pipeline, so a successful injection runs with that
server user's privileges — treat the host as fully compromised after a hit.

## Files in this kit

| File | What it is |
| --- | --- |
| `rules/execplaylist-injection.yml` | Sigma rules: web/proxy log access to `/api/v1/execPlaylist` plus injected-option patterns in the request body, and the yt-dlp child-process behaviour that follows a successful injection. |
| `rules/yt-dlp-web-ui.yar` | YARA rules for host artefacts: vulnerable `yt-dlp-web-ui` binaries and the Go symbols/strings from the affected `playlist.go`/`container.go` code paths. |
| `rules/execplaylist.rules` | Suricata/Snort rules for the unauthenticated POST to `/api/v1/execPlaylist` and for injected yt-dlp option strings in HTTP bodies. |
| `hunt.md` | Splunk SPL, Microsoft Sentinel KQL, and plain grep/jq hunt queries for the endpoint, the injection patterns, and post-exploitation process/file artefacts. |
| `check_exposure.sh` | **Read-only** local check: installed `yt-dlp-web-ui` version, local listeners that could serve the API, and local config. Prints a clear verdict. Makes no changes. |
| `mitigate.sh` | **Dry-run by default** hardening/workaround script. Prints the steps it would take; only touches the system with `--apply`. |
| `test.sh` | Runs the whole kit's self-tests (see "Testing" below). |

## How to use each file

### Detection rules (`rules/`)
- **Sigma**: import into your SIEM. Three rules:
  1. *yt-dlp-web-ui unauthenticated access to /api/v1/execPlaylist* — endpoint access,
     the primary detection (webserver logs).
  2. *yt-dlp-web-ui execPlaylist injected yt-dlp options* — injected-option patterns in
     the request URI (webserver logs).
  3. *yt-dlp-web-ui server spawns unexpected child processes* — post-exploitation
     behaviour (process_creation logs).
- **YARA**: `yara -r rules/yt-dlp-web-ui.yar /path/to/binaries`. Use it to answer
  "which hosts have a vulnerable build", not as a malware scanner.
- **Suricata/Snort**: `suricata -T` to validate, then load. The rules are advisory-grade
  and written for the reported endpoint and option-injection pattern; tune before you
  alert-page on them, since legitimate local use of the web UI also hits that endpoint.

### `check_exposure.sh`
```sh
./check_exposure.sh            # read-only, prints verdict
./check_exposure.sh --help
```
Checks this host only: install paths, local file references, `/proc/*/comm` for a
running process, TCP listeners on common web-UI ports, a loopback probe of the
endpoint, and systemd/docker/podman references. It never contacts another machine
and changes nothing.

The endpoint probe uses **POST** with an empty JSON body (`{}`) — the affected
endpoint is POST-only, so a GET probe would report a vulnerable service as absent.
The body carries no injected options, so the probe cannot trigger a download.

Exit codes: `0` = no evidence of exposure on this host, `1` = potential exposure found,
`2` = check could not complete / unknown.

### `mitigate.sh`
```sh
./mitigate.sh                  # DRY-RUN (default): prints every step, changes nothing
./mitigate.sh --apply          # actually applies the steps it printed
./mitigate.sh --help
```

### `hunt.md`
Hunt queries for the endpoint, the injection pattern in request bodies, and the
post-exploitation artefacts (yt-dlp/ffmpeg spawned with unexpected arguments, new files
written by the server user).

## Priority order for a defending team

1. **Confirm whether you run `yt-dlp-web-ui` at all**, and at what version. If it is
   not needed, stop it (see mitigation step 1).
2. **Do not expose the API.** Bind to loopback or put it behind authenticated
   reverse-proxy auth. This is the vendor-facing guidance from the board.
3. **Alert on `/api/v1/execPlaylist`** now, even before you have the SIEM rules
   fully tuned — a single unauthenticated POST there is enough to warrant an incident.
4. **Assume compromise on a hit**: check for files written by the server user and for
   `yt-dlp`/`ffmpeg`/shell processes with arguments the app would never pass.

## Testing

`./test.sh` runs the kit self-tests on this machine. It uses the kit's own venv
(`.venv/`, created with `uv venv .venv` + `uv pip install pyyaml yara-python`) for
the YAML parse check; the YARA compile/match check uses the system `yara` binary and
the Suricata rules are linted with `toolbox/rule-linter` (no Suricata engine is
installed on this machine, so the rules were structurally checked, not run through
`suricata -T`). It:
- validates the Sigma YAML parses and has the required fields (`sigma`/`python3`+PyYAML),
- compiles the YARA rules and matches them against a synthetic benign fixture,
- syntax-checks the Suricata rules with the `rule-linter` tool from `toolbox/`,
- runs `check_exposure.sh` (must exit 0/1/2 and print a verdict) and
  `mitigate.sh` in dry-run (must print `DRY-RUN` and change nothing),
- runs `shellcheck` on both shell scripts.

Everything is defensive. No exploit or PoC code is in this kit, and nothing here
scans or touches a machine other than the one it runs on.
