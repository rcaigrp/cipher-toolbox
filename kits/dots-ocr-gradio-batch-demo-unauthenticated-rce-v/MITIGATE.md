# MITIGATE.md — CVE-2026-160205 mitigation, step by step
# (dots.ocr demo/demo_gradio_batch.py — unauthenticated code injection via the
#  "advanced script panel"; sandbox escape from the restricted-builtins
#  _safe_builtins() allow-list.)

## What the vendor-side guidance actually says

The Aeon advisory (founder of the report, per the advisory page) gives two
mitigations, and no patch exists upstream:

1. **Stop running the demo on a shared or public network.**
2. **Change both `server_name` values to `127.0.0.1`.**

"Both" matters: the file has two `app.launch(...)` blocks and both are hard-coded
to `server_name="0.0.0.0"` (verified in commit `36d7248`, lines 2765–2777).
Fixing one and leaving the other leaves the demo exposed.

## Order of operations

| # | Action | Risk | Reversible |
|---|--------|------|-----------|
| 1 | Take the demo down (stop the process) | none | yes — just restart it |
| 2 | Rebind `server_name` → `127.0.0.1` in **both** launch sites | none | yes — `mitigate.sh --revert` |
| 3 | Run as an unprivileged user, no host credentials | low | yes |
| 4 | Container: read-only rootfs, no host mounts except input dir | low | yes |
| 5 | Auth in front (SSO/basic) if it must stay reachable | low | yes |
| 6 | Host firewall: allow 7860 only from an admin net | low | yes |

Do 1–2 now. 3–6 if the demo genuinely has to stay up.

## `mitigate.sh`

```
./mitigate.sh              # dry run — prints every change, modifies nothing
./mitigate.sh --list       # only list candidate demo copies and listeners
./mitigate.sh --file /path/demo_gradio_batch.py --apply
./mitigate.sh --revert ./mitigate-backups/demo_gradio_batch.py.20261226-101500
```

What it does with `--apply`:

- backs the file up to `./mitigate-backups/` with a timestamp,
- rewrites only the literal `server_name="0.0.0.0"` / `'0.0.0.0'` arguments to
  `"127.0.0.1"` (one `sed -E`, nothing else in the file is touched),
- prints the before/after lines so you can diff them by eye.

What it deliberately does **not** do:

- It never writes credentials. If `launch()` has no `auth=`, it tells you to add
  one yourself rather than inventing a username/password in source.
- It never edits a firewall. It prints the `nft`/`ufw` rule shape and stops.
- It never restarts or kills a process. Stopping the service is a human decision.

## If you cannot rebind (demo must stay public)

Treat it as **already exploitable** and contain it:

- reverse proxy with SSO or basic auth in front, publish only the proxy;
- firewall allow-list to known operators;
- dedicated low-privilege account, container, no credentials on the box;
- run the detection content in `detection/` against the host and egress;
- assume the demo host's files and any secrets it can read are in scope for
  review, and rotate anything the demo user can reach.

## Class-wide note (why this is bigger than one CVE)

This is the *restricted-builtins* pattern: a dict of "safe" builtin names handed
to `exec()` while a few real module objects (`Path`, `io`, `json`, …) are
injected alongside it. Object introspection from any injected object walks back
to the real builtins, so the allow-list is cosmetic.

Audit in-house tools that accept a script from a remote user — Gradio `Blocks`,
Streamlit, Jupyter/nbformat panels, "custom post-processing" boxes, internal
notebook runners — for the same shape: `exec(user_code, {"__builtins__": ...})`.
The fix is not a better filter. It is a separate process with no host
credentials, no network, and a CPU/memory wall.
