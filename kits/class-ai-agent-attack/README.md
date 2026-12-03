# Class: Autonomous AI-agent intrusions

Read-only self-check for the class described in FORESIGHT.md and detections.md.

## Files
- detect.py — exposure self-check (secrets-like patterns, git-history presence, listening services, docker)
- FORESIGHT.md — class narrative
- detections.md — Sigma rules and hunt queries
- test_detect.py — small sample-data test

## Usage
    python3 detect.py [--root PATH] [--help]
    python3 test_detect.py

Exit code 0 always; findings printed as [SEVERITY] lines. Read-only, no network calls.
