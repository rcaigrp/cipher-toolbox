# Tools
- ai-senior-officials-impersonation
- ai-voice-cloning-triage
- cisa-nvd-checker
- cve-sweep
- cve-to-detection
- cve-to-sigma
- file-parsing-tools
- host-hardening-check
- inventory-cve-checker
- ioc-hash-sweep
- ioc-sweep
- kev-nvd-checker
- kev-diff
- linux-hardening-checker
- listener-diff
- log-hunt
- try
- secret-sweep
- yara
- velociraptor
- kev-deadline-tracker
- syft
- hadolint
- rule-linter
- clamav
- lockfile-audit
- semgrep
- promptfoo
- eml-triage
- workflow-scan
  - **persistence-hunt** (2026-12-12): read-only stdlib-only audit of Linux persistence mechanisms (cron, systemd units, init/rc.local, shell profiles, ld.so.preload, udev RUN+=, apt Pre/Post-Invoke hooks, authorized_keys) for fetch-and-execute one-liners, reverse-shell patterns, execs from world-writable paths, group/world-writable persistence files, and permission footguns. `--root PREFIX` audits a mounted image/fixture; `--json` for pipelines; exit 0/1/2. 15/15 tests pass (`tests/run_tests.sh`, dirty+clean fixtures + real scan of /).

## workflow-scan learnings (2026-12-10)
- **PyYAML line numbers**: `yaml.safe_load` / `get_single_data()` return constructed
  Python objects with no source positions, and `add_multi_constructor` is NOT called for
  tags already in `yaml_constructors`. The working pattern for line-accurate findings:
  subclass `SafeLoader`, override `compose_node()` to stash `node.__line__ =
  node.start_mark.line + 1`, then call `loader.get_single_node()` (NOT get_single_data)
  and walk the MappingNode/SequenceNode/ScalarNode graph directly.
- **YAML 1.1 `on:` quirk**: GitHub workflows use `on:` which PyYAML parses as boolean
  `True` as a dict key. With the node-graph approach, `_scalar_text(k) == "on"` matches
  the scalar's textual value regardless, so the quirk disappears.
- **Fail closed**: any unreadable/unparseable workflow must exit 2, not 0 — a file that
  cannot be parsed could be hiding findings.
- Dogfooded on a local kernel-project checkout (20 workflows): found 11 HIGH (W2 x7, W3 x1,
  W5 x3); spot-checked W5 hits are real (secrets.GITHUB_TOKEN / signing key used in jobs of
  a pull_request-triggered workflow).
- Test venv deleted after testing (house rule): rebuild with `uv venv && uv pip install pyyaml`.
