# git-repo-audit

Read-only supply-chain / compromise audit of a **local** git repository or
bare mirror. Point it at a clone you are about to trust (feed to CI/CD, an
Argo CD repo-server, a build system, or a human reviewer) and it checks the
bug/artifact **classes** that have repeatedly enabled repository compromise:

| Severity | Rule | What it catches |
|----------|------|-----------------|
| HIGH | `GITCFG_EXEC_OPTION` | repo git config carries a command-executing option: `core.fsmonitor`, `core.sshCommand`, `core.pager`, `core.editor`, `core.gitProxy`, `credential.helper` starting with `!`, `filter.<name>.clean/.smudge/process`, `alias.*` starting with `!` — any of these make `git` itself run arbitrary commands |
| HIGH | `SYMLINK_INTO_GIT` | a tracked symlink (tree mode `120000`) whose target points into the repo's `.git` directory — the artefact class behind CVE-2026-159562 (repo-server follows committed symlinks into `.git` and lets a committed git config run commands on fetch) |
| HIGH | `REMOTE_URL_CRED` | a configured remote URL embeds credentials (`user:pass@`) or uses the `ext::` transport (credentials and `ext::` payloads are redacted in output) |
| HIGH | `GITMODULES_URL` | a committed `.gitmodules` entry uses `ext::` transport or embeds credentials |
| MEDIUM | `SYMLINK_META_FILE` | a tracked symlink targets `.gitmodules` / `.gitattributes` (hook/attribute injection staging) |
| MEDIUM | `HOOKS_DIR_EXEC` | an executable, non-`.sample` hook in `.git/hooks/` or the configured hooks dir |
| MEDIUM | `HOOKS_PATH_EXTERNAL` | `core.hooksPath` is set, so git loads hooks from somewhere other than the repo's own `.git/hooks/` (absolute path, path outside the repo, or a shared/team hooks dir) |
| MEDIUM | `COMMITTED_HOOK` | an executable hook is *committed* into the tree (works after clone with `core.hooksPath`, or via tooling that copies it) |
| MEDIUM | `UNSIGNED_COMMIT` | with `--require-signatures`, HEAD is not signed |
| INFO | `ALTERNATES` | an objects/info/alternates file is present (shared object store — check who owns it) |
| INFO | `UNSIGNED_COMMIT` | (default) HEAD is not signed — reported, never fails |

## Safety

- **Read-only.** It runs only `git rev-parse / ls-tree / cat-file / rev-list /
  config --list / remote -v / log`-class commands. No network, no checkout,
  no writes.
- Never executes what it audits: config *values* are printed as text only.
- Credentials in remote/submodule URLs are redacted (`[REDACTED]@`), `ext::`
  payloads masked.

## Install

Python 3 standard library only; needs `git` on PATH. No venv required:

```bash
python3 git_repo_audit.py --help
```

## Usage

```
git_repo_audit.py [--history] [--max-commits N] [--include-global]
                  [--require-signatures]
                  [--min-severity {INFO,MEDIUM,HIGH}]
                  [--fail-on {INFO,MEDIUM,HIGH}] [--json]
                  [repo]
```

- `repo` — path to the repository (default: cwd). A bare mirror works too.
- `--history` — walk **all commits** (`rev-list --all`, capped by
  `--max-commits`, default 5000) instead of HEAD only. Slower; use for
  forensics, not for fast CI gating.
- `--include-global` — also audit the user's global git config.
- `--min-severity` — lowest severity to *report* (default INFO).
- `--fail-on` — lowest severity that makes the exit code 1 (default MEDIUM;
  HIGH always fails).

## Exit codes

- `0` — no findings at/above `--fail-on` (or `--fail-on` not reached).
- `1` — at least one finding at/above `--fail-on`.
- `2` — usage error / not a git repository / repo unreadable.

## Examples

```bash
# Gate a fresh clone in CI (default INFO reporting, MEDIUM exit):
python3 git_repo_audit.py /srv/clone --json

# Fail on anything but INFO, full history, global config too:
python3 git_repo_audit.py --history --include-global --fail-on INFO repo

# Bare mirror used by a mirror sync job:
python3 git_repo_audit.py --min-severity MEDIUM /srv/mirrors/foo.git
```

Sample output:

```
git-repo-audit: /srv/clone
  HIGH   GITCFG_EXEC_OPTION     --local config carries exec option: core.sshcommand=sh -c id
  HIGH   REMOTE_URL_CRED        remote 'origin' URL embeds credentials: https://[REDACTED]@example.com/x.git at /srv/clone
  INFO   UNSIGNED_COMMIT        HEAD commit is not signed (git status 'N') at HEAD
  summary: 2 HIGH, 0 MEDIUM, 1 INFO
```

## Tests

```bash
python3 -m unittest discover -s tests
```

23 tests, all against fictional temp-dir fixtures (no network, no real
repositories): exec-config keys, credentialled and `ext::` remotes,
committed and working-tree symlinks into `.git`, `.gitmodules` injection,
committed hooks, `core.hooksPath` redirection (outside/inside), unsigned HEAD at every severity, JSON structure, bare
mirror, not-a-repo and missing-directory error paths.

## Known limits

- `SYMLINK_INTO_GIT` evaluates symlinks per revision's tree; it does not
  model symlink *chaining* (`a -> b`, `b -> .git/config` — mode-120000
  targets are single-hop). A committed chain would need two findings to
  resolve; treat multi-hop targets as suspicious on review.
- It audits config **values**, not git's config *semantics* (e.g. an
  `includeIf` indirection is not followed — a real git would resolve it).
  Review `.git/config` `include*` keys manually.
- Not a replacement for server-side protections (branch protection, signed
  commits enforced at push, CODEOWNERS review).