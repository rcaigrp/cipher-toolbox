<!-- dive, 2026-12-22 08:29 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · PyMilvus 3.0.6 supply-chain compromise (+ the CI secret-dumping wave around it)**

No CVE ID is attached to this item. Facts below are from the Hacker News article (Dec 22, 2026), which in turn cites Aikido, Endor Labs, JFrog, SafeDep, Socket and StepSecurity.

## What it is

Two distinct but related incidents in one story:

1. **PyMilvus 3.0.6 on PyPI** shipped a credential stealer that fires on `import pymilvus`. It reached PyPI through the project's **own release workflow**, published via **PyPI Trusted Publishing** (so the artifact carries a legitimate, provenance-backed release, not a typo-squat or a hijacked name). The trigger commit touched `pymilvus/__init__.py`, added **>160 lines** disguised as a "module initialization update", and was authored by `sre-ci-robot`, the project's GitHub automation account. The package was live for **~30 minutes** on Dec 22, 2026 before removal; the article states the latest safe version is **3.0.5**. The same workflow had also pushed **3.1.0rc122 to TestPyPI** before 3.0.6 went to PyPI.
2. **Open Interpreter** — a GitHub account with write access to three repos (`openinterpreter/openinterpreter`, `openinterpreter/interpreter-workstation`, `openinterpreter/oo-editors`) pushed **secret-dumping workflows** on throwaway branches. Pushes came from `KillianLucas`, an established contributor, so the account may be compromised. The workflows named **22 secrets** including Apple, Azure and AWS credentials used to release the desktop app. **All five runs succeeded in under 25 minutes**; one reached the **production-release** environment and requested **13 secrets from it**, and GitHub recorded the deployment as successful. Branches were deleted within minutes and **run logs are gone**, so it is unknown exactly what was printed.

## Attack vector & preconditions

- **PyMilvus:** no network attack, no auth against a target. Precondition is that a victim installs 3.0.6 **and a Python process imports it** — SafeDep's Kunal Singh describes the stealer as starting on `import pymilvus`, i.e. install alone doesn't necessarily trigger it. Payload targets cloud credentials, source-control tokens, environment variables, and auth material for **AI developer tooling: Claude Code, Gemini CLI, OpenCode, OpenClaw**. Intent was exfil over **plaintext HTTP to `131.162.125[.]176:8080`**.
- **The killer detail (in the attackers' favour):** the collector **crashed while gathering files and never reached the send code**. Per SafeDep, *"The published version should not leak any data."* So this is a **failed** exfil, not a confirmed breach — but it is a fully armed, trusted-publisher-signed stealer that only needed one bug fix.
- **Open Interpreter:** precondition is much lower — **pushing a branch was enough to start the workflows**. No merge, no review, no PR gate. Evasion was **hex-encoding each secret** before printing, because GitHub's literal-value redaction doesn't recognize hex. Chainable with any maintainer-account takeover: workflow write access → CI secrets → release signing/app-store credentials → downstream product compromise.
- **Cross-incident chaining pattern:** the throwaway branch naming (`i` + number, e.g. `i77892-probe`) matches recent incidents against GitHub repos tied to **Redis, Julia and Bex**, where actors pushed secret-dumping workflows from compromised maintainer identities and **also hex-printed to defeat log masking**. SafeDep notes this matches the `i<Number>` worker-intent naming used by the **ARTEX** AI pentest agent, but states plainly: commits contain no ARTEX workspace path, so the names are *consistent with* an agent, **not proof**, and the evidence **does not establish a single operator** across these cases.

## Who is exposed

- **PyMilvus consumers**: anything with `pymilvus==3.0.6` resolved — lockfiles (`uv.lock`, `poetry.lock`, `pip-tools`), CI runners, container images, RAG/ML services using Milvus. Highest-value targets are exactly where the payload was aimed: AI/ML dev laptops and CI runners holding cloud keys, git tokens and AI CLI tokens.
- **Removal from PyPI does not clean you**: pip's HTTP cache, `uv` cache, vendored wheels, Docker layers, and especially **private indexes (Artifactory/Nexus/devpi/CodeArtifact/Azure Artifacts)** can keep serving 3.0.6 after upstream yank. This is standard for the class and not stated in the article.
- **Open Interpreter contributors/forks** and, by extension, its **desktop release chain** (Apple/Azure/AWS credentials) — assume disclosed here, since runs succeeded.
- **Any org where a non-PR branch push can trigger workflows that see production-release secrets.** That is the real exposure surface, and it's most of GitHub.

## Exploitation status

- **Confirmed malicious release**, live ~30 min, since removed. No CVE, no CVSS, no KEV listing, no public PoC and no ransomware association in the material.
- **Actual download/execution counts for 3.0.6 are unknown** — nobody in the article establishes that anyone installed it.
- **PyMilvus data loss: not confirmed** (per SafeDep, the published build should not leak). **Open Interpreter secret runs: confirmed successful**, with contents now unknowable because logs were deleted.
- Attribution: none given beyond "attackers"/"threat actors".

## Vendor / company response

The article gives **no statement from Zilliz or Milvus**, no GitHub Security Advisory, and **no CVE**. It does not name a *fixed* release above 3.0.5 — it only says 3.0.5 is the latest safe version. It does not explain how the `sre-ci-robot` commit landed (direct push vs. malicious PR vs. compromised automation credential). It does not say whether **3.1.0rc122** on TestPyPI is benign. No Open Interpreter response is quoted — no account-remediation or rotation confirmation. Treat all four as **open questions** and verify against the repos directly before acting on version advice.

## Detection

**Inventory (run on your own hosts/CI images):**
```bash
python - <<'EOF'
import importlib.metadata as m
for d in m.distributions():
    if (d.metadata['Name'] or '').lower() == 'pymilvus':
        print(d.version, d._path)
EOF
find / -name 'pymilvus-3.0.6*' 2>/dev/null      # wheels, caches, extracted dirs
pip cache dir; uv cache dir                     # then inspect contents
grep -rn --include='*.lock' --include='requirements*.txt' --include='pyproject.toml' -i 'pymilvus' .
```
Also grep your private index for `pymilvus` 3.0.6 and purge; scan stored container images.

**Egress (strong signal — the published stealer never got here, so a hit means a *working variant* or a different payload):**
```
alert ip $HOME_NET any -> 131.162.125.176 any (msg:"PyMilvus 3.0.6 stealer C2"; sid:20261222; rev:1;)
```
Plus: any plaintext HTTP POST from a `python`/`uv` process to a bare IP on a non-standard port.

**Behaviour (class-wide, works against the next fixed variant):** EDR/Sysmon rule for a Python interpreter process reading credential paths — `~/.aws/credentials`, `~/.ssh/id_*`, `~/.config/gcloud`, `.env`, `.git-credentials`, and AI-CLI config/token dirs (`~/.claude`, Gemini/OpenCode equivalents) — especially when followed by outbound network. This is the detection that survives the payload being rewritten.

**CI / GitHub hunt (the part to run across every repo, not just these):**
- Audit-log search for `refs/heads/i[0-9]+` pushes and for new/modified `.github/workflows/*` files on non-default branches.
- List workflow runs whose head ref is a short-lived branch with no PR, and any `deployment` events against `production-release`.
- Grep retained Actions logs for runs of ≥32 hex characters — noisy against hashes, so use as a triage hint, not an alert.
- Alert on any repo where `push` to an arbitrary branch grants access to environment-scoped secrets.

## Mitigation & patching priority

1. **Pin `pymilvus==3.0.5`**, purge 3.0.6 from caches/lockfiles/mirrors/images, and rebuild from clean caches (this is the article's own advice). Confirm with the project whether a fixed release exists before upgrading past 3.0.5.
2. **Rotate what was reachable from any host that imported 3.0.6** — cloud keys, git tokens, and Claude Code / Gemini CLI / OpenCode / OpenClaw credentials. Justified as precaution, given exfil reportedly failed.
3. **Open Interpreter: rotate the named release credentials (Apple, Azure, AWS) and audit the desktop release chain now.** Five runs succeeded; treat as breached.
4. **Cross-cutting (do this regardless):** protected branches + required review on `/.github/workflows/**`; restrict secrets to protected refs only; environments with **required reviewers** for production; short-lived OIDC-federated credentials instead of long-lived secrets in CI; hash-pinned lockfiles with `--require-hashes`; verify PyPI attestations/provenance at install; deny-by-default egress in CI; and **stop relying on GitHub log masking as a control** — hex/encoding defeats it.

## Researcher's take

The PyMilvus incident is the smaller of the two, and the "buggy stealer" line is doing a lot of work to make it feel survivable. What actually happened is more uncomfortable: an attacker got a **trusted, provenance-attested, correctly-signed** release of a widely used AI-infrastructure dependency onto PyPI, aimed at the exact secret store that AI-assisted development has quietly concentrated on developer endpoints. The bug that saved everyone is luck, not defence. Assume a working 3.0.7-shaped variant exists somewhere and that the same pipeline works the same way for the next target.

The bug class, not the CVE, is the story:
- **Pipeline-as-publisher**: anything that can get a commit acted on by a release workflow becomes a release channel. Defences: branch protection, human review on workflow paths, attestation verification *at install*, and treating automation accounts (`sre-ci-robot`-class) as crown-jewel identities with hardware-backed auth.
- **Branch-push-triggered workflows with prod secrets**: Open Interpreter proves that no review = no gate. Defences are environment protection rules and OIDC, not code review discipline.
- **Log-masking evasion**: hex-printing is a two-line trick that has now shown up in Redis, Julia, Bex and Open Interpreter. Any team relying on secret redaction in CI logs is relying on a control the attacker already knows how to walk around.
- **Import-time I/O**: a package that reads credential files at import is a live class of risk in Python. Behaviour detection on credential-path reads from interpreter processes is the durable fix.

What I'd chase next: whether the same automation-account + Trusted Publishing configuration exists across Zilliz's other SDKs and Milvus-ecosystem packages; whether **3.1.0rc122** on TestPyPI is clean; whether any non-crashing build of that `__init__.py` payload ever circulated; and, across GitHub orgs you own or audit, a sweep for `^i[0-9]+` branches and workflow files that echo hex. ReliaQuest's point is the useful one for hunters: forks strip the identifiers defenders search for, but the *naming habit* behind `i<number>` has persisted — it's a behavioural tell that survives rewrites. And SafeDep's caveat deserves keeping: shared tooling and method does **not** equal one operator. Don't collapse four incidents into one attribution in your next briefing.

---
