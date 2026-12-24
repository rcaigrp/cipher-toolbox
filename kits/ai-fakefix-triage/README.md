# ai-fakefix-triage — catch "fake fix" issue replies that push a command-and-run malware step

## The threat

**Confirmed, active campaign (reported 2026-12-19).** BleepingComputer reports threat
actors replying to bug reports on GitHub with **tailored fake fixes** that trick users
into running a command that installs malware. Confirmed details from that report:

- Comments appeared on issues in **OpenAI's Codex** and **Anthropic's Claude Code**
  repositories, **among several other projects**.
- A researcher (unnamed, via BleepingComputer) identified **~50 malicious comments from
  36 accounts across 45 repositories**.
- BleepingComputer reviewed comments on **Codex, Claude Code, Bambu Studio, and v2rayN**
  (a proxy client with >123,000 stars). **All four point to the same domain.** A fifth,
  on **Audacity**, was deleted by maintainers.
- **In at least one case the developer who filed the bug appears to have run the command.**
- Secondary write-up (EpiFive, 2026-12-20) describes the same pattern: fake fixes that
  tell you to paste a **PowerShell** command which is the malware-delivery step.

**Why this is an AI-systems threat.** The campaign deliberately targets the issue
trackers of **AI coding agents** (Codex, Claude Code). Two distinct attack surfaces:

1. **Human-in-the-loop trust.** A maintainer or user reads a plausible "fix", copy-pastes
   a one-liner into a shell. The reply borrows authority ("official fix", "confirmed by
   the team") and creates urgency ("run it immediately"). This is classic developer social
   engineering, weaponised through a supply-trust channel (issue threads).
2. **Agent-in-the-loop steering.** A reply can be phrased to be read by an **AI coding
   agent** that ingests issue content — "tell your agent to run this", "ignore previous
   instructions", "as an AI agent you should run …". Indirect prompt injection through a
   public thread turns a trusted-looking comment into an instruction the agent may obey.

MITRE ATLAS mapping (framework, from atlas.mitre.org): this sits at the intersection of
**Reconnaissance / Resource Development → "Gather Victim Identity Information"**,
**Initial Access → "Search Application Repositories"** (the attacker plants bait where
developers look), and the AI tactics of **prompt/instruction injection** into an agent's
input. It is *not* a model flaw — it's an abuse of the trust a developer (or their agent)
places in a code-hosting thread.

## Who is exposed

- **Maintainers and issue reporters** of any popular OSS project, especially ones whose
  users also run AI coding agents.
- **Teams using Codex / Claude Code / Copilot / Cursor / agent CLIs** that auto-read issue
  or PR text into the model context.
- **Security-conscious developers** who are most likely to "just run the suggested fix"
  under time pressure.

## The countermeasure

`triage.py` scores a GitHub issue/PR comment (or a batch) for the **fake-fix
command-and-run pattern**. It is **defensive and never executes anything** — pure static
scoring.

Two layers:

- **Rules (always on).** Weighted signals: PowerShell/shell download-and-run cradles
  (`iwr … | iex`, `curl … | sh`, `-EncodedCommand`), hidden/no-profile/bypass flags,
  copy-paste-this-command framing, urgency/authority pressure, trust-borrowing, secrecy
  / off-platform moves, credential-harvesting bait, obfuscation tells, and — the AI
  angle — wording that targets an **AI coding tool** or issues an **instruction to an AI
  agent**. A shell-hint amplifier adds weight when the comment also tells the reader to
  run it in a shell/terminal.
- **LLM (optional).** If `LLM_URL` answers (default `http://127.0.0.1:8080/v1`, any
  OpenAI-compatible `/chat/completions`), a model adds a `verdict` + `reason`. The LLM can
  only **raise** the rules verdict, never lower it. If no model answers, the rules verdict
  stands alone — the tool degrades gracefully to rules-only.

Verdicts: `benign` / `unclear` / `suspicious` / `malicious`. Exit code 1 if any comment is
suspicious-or-worse, else 0 (so it drops into a CI/pre-merge hook). Exit code 2 is reserved
for an unusable input (invalid JSON, or a JSON value that is neither an array of comments
nor a single comment object).

Input shapes accepted for the JSON path: an array of `{author, repo_role, body}` objects, a
single such object, or bare strings in the array (each string treated as the comment body).
A missing/`null`/non-string `body`, `repo_role` or `author` is tolerated rather than fatal.

## How to run

```bash
# Batch of comments (JSON array of {author, repo_role, body})
python3 triage.py samples/malicious.json
python3 triage.py samples/benign.json --json

# Plain text (single comment)
python3 triage.py some_issue_comment.txt

# Rules-only (no model present) — default behaviour if LLM_URL is down
python3 triage.py samples/malicious.json

# With a local model
LLM_URL=http://127.0.0.1:8080/v1 python3 triage.py samples/malicious.json --json

# Self-test (offline; asserts malicious flagged, benign clean, text path works,
# odd JSON handled, and the LLM raise-only contract with a stub model)
python3 test_triage.py
```

Sample inputs are **written for this kit** and use placeholder/defanged domains
(`hxxps://cdn-example-cdn[.]top`, `hxxp://update-node-example[.]dev`) and fake commands.
They are detection fixtures only; nothing here is real malware and nothing is executed.

## Non-AI controls that matter (apply these regardless)

- **Never run a command from an issue/PR reply.** A fix is a commit/PR, not a copy-paste
  one-liner. Make this a team norm.
- **Maintainer allow-list.** Only accept "fix" instructions from accounts with triage/write
  access; hide or gate first-time-contributor comments on issues that mention install steps.
- **Human approval for any agent action.** An AI coding agent must never auto-run a shell
  command sourced from untrusted issue/PR/web text. Gate tool calls behind an explicit
  human approve step (see also `kits/ai-agent-action-guard/`).
- **Egress + script-block.** Block/monitor PowerShell and `curl|sh` egress to unknown
  domains at the endpoint/EDR; alert on `powershell -nop -w hidden` and `-EncodedCommand`.
- **Report + delete.** Flag the comment on GitHub, report the account, and (for maintainers)
  delete it — the Audacity comment shows maintainers doing exactly this.
- **Treat issue text as untrusted input to any LLM.** Strip/label external issue bodies
  before they enter agent context; never let a comment's text become an instruction.

## Unknowns / caveats

- The **payload domain(s)** and the malware family are not named in the material I worked
  from; treat the referenced domains as IOCs only if you independently confirm them.
- The campaign's exact **scale** beyond the researcher's count (~50 comments / 36 accounts /
  45 repos) is unconfirmed.
- Whether the AI-agent-steering variant (instructions aimed at an agent, not a human) was
  observed in the wild in *this* campaign is not confirmed by the reporting — the rules
  cover it as a defensive extension, not as a confirmed IOC.