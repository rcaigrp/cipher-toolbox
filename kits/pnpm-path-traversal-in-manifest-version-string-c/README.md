# pnpm Path Traversal in Manifest Version String (CVE-2026-145650)

This kit defends against a critical path traversal vulnerability in pnpm versions 12.0.0 through 12.9.9.

## What It Is
A path traversal flaw in pnpm's global virtual store where version strings from package manifests can contain directory traversal sequences, allowing malicious dependencies to write files outside the intended storage location (e.g., git hooks).

## Who Is Exposed
Systems running pnpm v12.x versions < 12.10.0 with `enable-global-virtual-store=true` or those performing fresh/resolving installs of untrusted dependencies.

## Files
- `check_exposure.sh` – Checks if this machine is exposed.
- `mitigate.sh` – Applies hardening/workarounds (dry-run by default).
- `detection/` – Sigma/YARA/Suricata rules and hunt queries for detection.