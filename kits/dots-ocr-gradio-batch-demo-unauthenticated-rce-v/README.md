# Kit: dots.ocr batch Gradio demo — unauthenticated RCE (CVE-2026-160205)

Defensive kit for one specific, confirmed exposure: the `demo/demo_gradio_batch.py`
Gradio batch demo shipped with **dots.ocr**, where text submitted through the
"advanced script panel" reaches `exec()` behind a `_safe_builtins()` allow-list
that is escapable through Python object introspection, and the app is bound to
`0.0.0.0` with **no authentication**.

* **CVE:** CVE-2026-160205 (NVD record, status *Received*, published 2026-12-26,
  CWE-94). CVSS **9.3** per the NVD/VulnCheck record. The lead this kit was
  written from quoted 9.8; the official record says 9.3 — treat 9.3 as the
  number of record.
* **Affected:** dots.ocr through commit `36d7248`. VulnCheck gives the range as
  `06a4a1ba3ceae3ba1b9d59ec03986d2367d0f839` .. `36d7248878f181c6257dc1cbd799ae940970444f`.
* **Patch status: UNPATCHED.** The per-file history for `demo/demo_gradio_batch.py`
  on `master` has a single commit — "add demo_gradio_batch.py" (LuSrackhall,
  `06a4a1b`, 2025-08-26) — so the file has never changed since it was added and
  there is **no fixed version to upgrade to**. The Aeon advisory page lists the
  status as *Unpatched*; Aeon's page rates it HIGH and credits Aaron Elijah Mars
  of Aeon. No GitHub security advisory exists, per that page.
* **Exploitation:** none found. NVD's record shows `known_exploited: false`,
  the KEV field is empty, no public PoC, no Exploit-DB entry and no
  in-the-wild exploitation reporting was found. No IOCs have been published by
  anyone — every detection here is home-grown from the exposure/execution shape.
* **Upstream issue:** [studio-dots-ai/dots.ocr#295](https://github.com/studio-dots-ai/dots.ocr/issues/295)
  ("Batch demo runs visitors' Python code without a login", opened by
  `aeonframework`). Its body was truncated when it was read, so the reporter's
  methodology and any proposed fix are **unconfirmed**.

This kit is **defensive only**. It contains no exploit, no PoC and no
proof-of-concept attack code. The one Python sample in `samples/` is a *benign,
never-executed* code shape used to point YARA at the vulnerable pattern.

---

## Who is exposed

1. Anyone who runs `demo/demo_gradio_batch.py` from a dots.ocr checkout **and**
   leaves the Gradio `server_name` at `0.0.0.0` (the upstream default) on a
   shared network or the internet. Anyone who can reach that port can run Python
   as the demo's user — that is the whole precondition and the whole bug.
2. Anyone who runs a **look-alike**: any in-house Gradio/Streamlit/notebook
   panel that takes user-supplied code and `exec()`s it behind a filtered
   `__builtins__` dictionary. Same bug class, different product — hunt for the
   pattern, not just this file (see `hunt.md`).
3. Anyone who runs a dots.ocr **package build** that bundles the demo. Since
   there is no fixed release, "we installed dots.ocr" is not a safe answer.

Not exposed by this CVE alone: machines that never ran the demo, or that
rebound it to loopback and put it behind real authentication.

---

## Files in this kit

| Path | What it is |
| --- | --- |
| `check_exposure.py` | Read-only exposure check for THIS machine. |
| `mitigate.sh` | Hardening / workaround, DRY-RUN by default. |
| `MITIGATE.md` | What mitigation does and does not do, and why. |
| `hunt.md` | Splunk SPL, MS KQL, grep/jq hunts for the pattern and its abuse. |
| `detection/sigma/linux_python_demo_child_process_rce.yml` | Demo Python process spawning shells/downloaders. |
| `detection/sigma/linux_demo_credential_access.yml` | Demo/OCR service account touching key material. |
| `detection/sigma/linux_gradio_non_loopback_bind.yml` | A Gradio-style app bound to a non-loopback address. |
| `detection/yara/dots_ocr_gradio_batch.yar` | Identifies unpatched copies of the demo file. |
| `detection/suricata/cve-2026-160205.rules` | Network signatures for script-panel abuse. |
| `samples/restricted_builtins_pattern.py` | Benign pattern sample for the YARA rule. |
| `samples/demo_gradio_batch_unpatched_reference.py.txt` | Shape reference for the vulnerable file (`.txt`, not importable). |
| `tests/test_kit.py` | The kit's own tests (14 checks). |
| `tests/test_rules.sh` | Validates the Suricata rules with the local `suricata -T`. |

### `check_exposure.py` — read-only, this machine only

Finds copies of the demo file, reads them statically (**never imports or runs
them**), and reports per copy: `exec()` call sites, whether a
`_safe_builtins()`-style sandbox is defined, whether `pathlib.Path` is injected
into the user-script namespace, every `launch(server_name=...)` bind address,
whether `auth=` is passed, plus git HEAD/origin when the copy is a checkout. It
also lists local listening sockets from `ss -tulnp` (flagging non-loopback
listeners and anything on Gradio's default 7860), local processes whose command
line mentions the demo, and any installed `dots*ocr*` package.

It opens no socket, sends no packet, imports nothing from gradio/dots.ocr, and
writes nothing.

```sh
python3 check_exposure.py                     # human verdict
python3 check_exposure.py --json              # for tooling
python3 check_exposure.py --search-root /srv  # restrict the search
python3 check_exposure.py --deep              # no depth limit
```

Exit codes: `0` nothing suspicious, `1` at least one finding, `2` script error.
Verdict wording: a non-loopback bind is **CRITICAL**; an unauthenticated
`launch()` **plus** `exec()` sites is **HIGH**; an unauthenticated bind with no
`exec()` seen is **MEDIUM** (a weakness, not the RCE shape).

### `mitigate.sh` — DRY-RUN by default

Implements the vendor guidance (stop exposing the demo; set **both**
`server_name` values to `127.0.0.1`) plus compensating controls, and prints
exactly what it would change. Nothing is touched unless you pass `--apply`;
every edit is written to a timestamped backup first.

```sh
./mitigate.sh                                    # show the plan, change nothing
./mitigate.sh --list                             # list candidate copies only
./mitigate.sh --apply                            # do the safe changes
./mitigate.sh --file /path/to/demo_gradio_batch.py
./mitigate.sh --backup-dir /var/backups/dots-ocr
./mitigate.sh --no-patch                         # advice only, no source edits
./mitigate.sh --revert <backup-file> --target /path/to/demo_gradio_batch.py
```

`--revert` restores a backup (it keeps a `.pre-revert.<timestamp>` safety copy
of whatever it replaces). It never writes credentials, never installs packages
and never changes firewall rules by itself — the firewall, container and
proxy steps are printed as commands for you to run. Details and the limits of
what it can do: `MITIGATE.md`.

### `detection/sigma/*.yml` — log detection

* `linux_python_demo_child_process_rce.yml` — a python process whose command
  line mentions the demo/OCR batch app spawning a shell, downloader or
  credential tool. This is what "exec() as the demo user" looks like on the box.
  Filters out this kit's own checker.
* `linux_demo_credential_access.yml` — the demo/OCR service account reading key
  material or talking to cloud metadata. Assumes first-stage code execution
  already happened.
* `linux_gradio_non_loopback_bind.yml` — process/network evidence of a
  Gradio-style app bound to a non-loopback address: the precondition, caught
  before any abuse.

All three parse with pySigma and convert to Splunk SPL (verified in
`tests/test_kit.py`); adapt the field names to your own Sysmon/auditd/ECS
mapping before you deploy.

### `detection/yara/dots_ocr_gradio_batch.yar` — file and memory triage

Matches the *shape* of an unpatched copy: `launch(server_name=...)` bound to a
non-loopback address, a user-script namespace handed to `exec()`, and a
restricted-builtins allow-list with a class/module injected alongside it. It is
a triage rule for disk images and `strings`-dumped process memory, not a
malware rule — a hit means "this box is running the vulnerable demo", so treat
it as an exposure finding, not an infection. Use it to sweep hosts and
containers that have never been checked, and to confirm a mitigation actually
changed the bind address.

### `detection/suricata/cve-2026-160205.rules` — network

Five signatures (sid 20260205-20260209) on the exposure and its use: POSTs to
Gradio's `/run/<fn>` and `/queue/join` endpoints whose body carries Python
introspection markers (`__class__`, `__globals__`, `__builtins__`), an external
GET of the demo index on port 7860, a `/config` fetch (the UI's component
enumeration, also a reachability signal), and a response-side check that
confirms which hosts actually serve the Gradio demo UI. Tuned for HTTP traffic
you already inspect; the introspection markers are heuristic and legitimate use
of the script panel also posts Python, so expect tuning and false positives —
validate before you page anyone on it, and correlate with the Sigma rules.

### `hunt.md` — queries to run now

Splunk SPL, Microsoft KQL and plain grep/jq for: inbound script-panel POSTs
with introspection markers, child processes of the demo process, credential and
metadata access from the demo user, and — most usefully — an inventory of every
Gradio-style listener on a non-loopback address that you did not mean to
publish. Nothing in it queries a remote system.

### `tests/`

```sh
.venv/bin/python tests/test_kit.py          # 14 checks
bash tests/test_rules.sh                    # suricata -T on the .rules file
```

`test_kit.py` (14 checks) covers: YARA compile + match/no-match, Sigma parse + SPL
conversion + rule logic against synthetic events, `check_exposure.py` on a clean
root (exit 0) and on a planted vulnerable copy (exit 1, CRITICAL) with a
byte-for-byte "it changed nothing" assertion, the checker on this real machine, `tests/test_rules.sh`
(suricata -T),
`mitigate.sh` syntax / dry-run inertness / `--apply`+`--revert` round-trip, no
credentials in the kit, no chmod-000 leftovers, and that the docs only reference
files that exist. The samples are never imported or executed.

---

## What to do, in order

1. **Find out if you run it.** `python3 check_exposure.py` on every box, and in
   every container image. There is no fixed version, so the only question is
   whether the demo is present and reachable.
2. **Remove the precondition.** Take the demo offline, or set both
   `server_name` values to `127.0.0.1` (`./mitigate.sh --apply` does the
   rebind with a backup). Loopback-only kills remote reachability, which is the
   entire attack path.
3. **If it must stay reachable**, do all of: reverse-proxy authentication
   (SSO/basic) in front of it, a firewall allowlist to named hosts, a dedicated
   low-privilege user, a container with no host credentials, and monitoring of
   that process for outbound connections, file writes and new child processes
   (the Sigma rules). Code execution as the demo user is the *first* step of an
   intrusion, not the last.
4. **Hunt the class, not just this file.** Every in-house Gradio/Streamlit/
   notebook-style panel that lets a remote user submit code is the same design
   mistake. A filtered builtins dictionary is not a sandbox; the real fix is a
   separately sandboxed process with no host credentials, or no user-submitted
   code at all.
5. **Assume scanners will find the exposed port.** VulnCheck, Rapid7, Tenable,
   Vulners and Secure.com already carry the record. Inventory anything on 7860
   or any Gradio port you did not mean to publish, and expect research traffic
   against it even though no public exploit exists.

## Still unknown

* No maintainer statement from the dots.ocr team was found in the material.
* The body of GitHub issue #295 was truncated; its contents are unconfirmed.
* The exact line ranges cited in the NVD references (`demo_gradio_batch.py`
  L2760–L2777, L534–L565, L624–L660) were **not** verified against the source.
* No IOCs exist from any source, so nothing here is indicator-based.