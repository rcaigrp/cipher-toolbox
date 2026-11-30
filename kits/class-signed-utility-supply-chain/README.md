# Class: signed-utility / installer supply chain (Python RAT side-loading)

Defensive kit. Reads only. No exploit code.

- FORESIGHT.md — pattern, variant analysis, early warnings, NOW actions
- detection_rules/ — Sigma rules (signed utility launching python, scheduled-task-by-utility)
- check_exposure.py — read-only host exposure scan

Tested 2026-11-29 on this computer: `python3 check_exposure.py` ran clean (exit 0).
