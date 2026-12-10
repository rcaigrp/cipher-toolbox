# Project instructions for coding agents

This repository is a small Flask app with a React frontend.

## Conventions
- Use `pytest` for tests; run `pytest -q` before committing.
- Formatting: `ruff format .` on Python, `prettier` on TS.
- Keep functions small; add docstrings to public APIs.
- Never commit secrets; configuration lives in `.env` (git-ignored).

## Agent guidance
- Ask before adding new dependencies.
- Do not modify files under `migrations/` without discussion.
- Summarise changes in the PR description.