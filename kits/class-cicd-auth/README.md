# CI/CD and backup-plane auth-bypass class kit

Read-only exposure check and one behavioral detection for the auth-bypass class
hitting CI/CD servers and backup/recovery planes.

- `check_exposure.py` — lists listeners on this host and flags wildcard/public binds.
  Run: `python3 check_exposure.py` (no network access).
- `detections/admin-plane-auth-probe.yml` — Sigma-like rule for auth-failure bursts on
  admin/agent/backup paths.

Tested: ran `check_exposure.py` on this machine; exited 0, reported 5 listeners (one wildcard :6080).
