# Foresight: Compromised signed utility installers / update channels (supply chain)

## Pattern
A small, legitimate, often digitally signed utility is tampered with at the vendor's
distribution channel (website download page or update process). The trojanized installer
launches the real signed executable but downloads/deploys a Python RAT alongside it.
Persistence via scheduled task; anti-analysis/anti-EDR by enumerating active AV/EDR products
(the Q-Dir/DesktopOK sample listed 1,206 process name patterns for Korean and international
security products) and relaying that to C2.

This is a negative-day class: the flaw fires before any CVE exists; detection depends on
behavioral artifacts (scheduled tasks, Python + executable launches, network beacons), not signatures.

## Why more is coming
- Press reports enumerate the same pattern repeated (NIKKE launcher, cPGuard autoupdate,
  LiteLLM pipeline, Convertr analytics, Rank Math plugin, Q-Dir/DesktopOK). Motive: trusted
  signed channel = bypass of "unsigned/untrusted binary" controls; small tools lack code-signing hygiene.
- Per-release signed executables + update mechanisms are a consistent weak point: hash/signature
  checks of the embedded executable do NOT detect the side-loaded payload.

## Variant analysis (which products likely next)
- Small vendor utilities with update paths and no verifiable release pipeline (Windows utilities,
  icon/desktop tools, printer/icon converters). Confidence: high.
- Auto-update daemons and installer frameworks generally. Medium-high.
- Python-based tooling with embedded interpreters. High.

## Early-warning signs to watch
- SHA-256 mismatch vs official page; unknown executable launched from unusual path;
  scheduled task created by unexpected process; python.exe child of a signed utility;
  outbound connections shortly after install/update.

## What a team should do NOW
- Block/flag Python execution from non-Python-expected processes (signed utilities).
- Inventory installed utilities; verify SHA-256 against official download pages.
- Alert on new scheduled tasks/Registry Run entries + python.exe spawns by user-installed tools.
- Treat any recently updated small utility as untrusted until verified.
