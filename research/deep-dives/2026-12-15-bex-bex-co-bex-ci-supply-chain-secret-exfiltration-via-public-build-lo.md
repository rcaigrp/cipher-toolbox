<!-- dive, 2026-12-15 09:45 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Bex (bex-co/bex) CI supply-chain secret exfiltration via public build logs**

**What it is**
A confirmed software supply-chain attack on the open-source, self-hosted deployment platform `bex-co/bex` (~2,000 stars, ~219 forks, pitched as an "AI-native alternative to Render"). Per security researchers cited in the article — Socket, with StepSecurity's Rohan Prabhu quoted — malicious commits authored under the maintainer's own Git identity (`puncsky`), pushed **directly to `main` with no PR or review**, planted credential-harvesting hooks into CI scripts and patched the project's own log redactor (`scripts/lib/public_log.py`). Net effect: public GitHub Actions build logs became the exfiltration channel. **No CVE applies** — this is an operational/CI compromise, not a scored defect in a product release.

Three stages over ~2.5 hours:
- **Gen 1** — `scripts/fetch-app-kubeconfig.sh`, `scripts/restore-keyvalue.sh` send runner environment + production kubeconfig to `109.238.87[.]4:46001/i126`.
- **Gen 2** — `scripts/lib/ssh-hostkey.sh`, `scripts/cluster-diagnose.sh`, `scripts/restore-openbao.sh`, `scripts/lib/public_log.py` run `kubectl get secrets` and, dropping the outbound connection, print encoded secrets to stdout (the public log); gated on a Hetzner Cloud token, kubeconfig, and an age backup private key being present.
- **Gen 3** — using the org's GitHub App identity `bex-co[bot]`, temp branches with secret-dumping workflows print creds as `.HEX`, `.REV`, and `.DOT` variants. This stage probably failed: zero runs recorded for all eight App commits.

**Attack vector & preconditions**
- Vector: malicious commit into the upstream repo, then execution inside victims' **own** CI. No exploit code targets a service — the attacker weaponizes the project's workflows.
- Preconditions for a downstream hit: you pulled/ran the compromised scripts and your workflow can reach the targeted secrets. The project had restricted production secrets to protected environments, but Gen 1–2 ran inside trusted workflows on `main` and bypassed that; only Gen 3 (App identity / temp branches) was blocked.
- Network: Gen 1 needs egress to the attacker server; Gen 2–3 need **none** (log-channel only), which is why it evades network-layer detection.
- Chainable with: any repo/fork mirroring these scripts, and any org reusing the same value-match log-redaction pattern.

**Who is exposed**
- Anyone self-hosting `bex-co/bex` who runs the affected CI scripts with production credentials in reach. The article gives repo popularity but **no deployment count**, so real-world exposure is unknown — treat affected forks/deployments as suspect.
- The broader exposure is the class: CI secret-masking that matches exact values (GitHub, and by the same design others) is defeated by trivial reversible transforms.

**Exploitation status**
- Confirmed active; Gen 1–2 succeeded (secrets reached public logs), Gen 3 apparently failed.
- No CVE, no KEV entry, no public PoC, no ransomware use is mentioned in the material — none should be assumed. This is an attacker-in-the-pipeline incident, not a disclosed vulnerability with a score.

**Vendor / company response**
- **Not covered in the article.** No patch, advisory, or bex-co timeline is described. The only control mentioned is the project's pre-existing restriction of production secrets to protected environments — not stated as an incident response. Treat vendor posture as unknown.

**Detection** *(article-supported first, then class-standard)*
- Search CI/build logs for the `EXFILB64::` marker and long unexplained Base64 runs (Socket's guidance).
- Hunt reversible-encoding blobs that decode to credential shapes: `.HEX`, `.REV` (reversed), `.DOT`, and long Base64 decoding to `apiVersion`/`kind: Secret`/`data:` YAML.
- Network: alert on egress to `109.238.87.4:46001` (path `/i126`) — Gen 1 only.
- SCM/audit: commits under a maintainer identity pushed straight to `main` with no PR, clustered in a short window, touching `scripts/**` and `public_log.py`; and `bex-co[bot]` App commits creating short-lived branches.
- Behaviour (class-standard): `kubectl get secrets`, kubeconfig reads, or env dumps originating inside CI scripts; any workflow printing secret-shaped data to stdout.

**Mitigation & patching priority**
- Highest: treat every secret reachable by an affected workflow (matching the harvester's filter) as exposed and **rotate it** — kubeconfigs, k8s Secrets, Hetzner token, age backup key.
- Keep production secrets in protected environments and verify trusted-workflow paths on `main` can't reach them (the control that stopped Gen 3, which Gen 1–2 bypassed).
- Require PR + review; block direct pushes to `main`; protect branch history.
- Class-wide: don't rely on value-match secret masking as an egress control — encoding defeats it. Minimize what CI can print and audit log-redaction code for transform-based bypasses.
- Priority: **Critical** for teams running bex with prod creds in CI; **High** as a detection/hardening pattern for any CI that masks by exact value.

**Researcher's take**
- The real "bug" isn't a code flaw — it's a design flaw: masking that matches exact secret values is trivially bypassed by reversible encoding (Base64, hex, reversal). The attacker didn't even need the network for Gen 2–3; the public log *was* the channel. That's the transferable lesson.
- Variant analysis: audit every place you mask secrets by value — GitHub Actions masking, other CI systems, log pipelines, error trackers. Any leaks the same way if output is transformed before masking. The fix is provenance/context (never let secret-bearing values reach the log stream), not string matching.
- Negative-day signal: Gen 3 failed only because of protected environments and zero runs. If your guard is "prod secrets live in protected envs," confirm trusted-workflow paths on `main` can't reach them — that's exactly the gap Gen 1–2 used.
- What a bug hunter looks at next in this class: the redactor (`public_log.py`) to enumerate defeating transforms; other scripts echoing env/secret material; whether forks inherit the hooks; and whether "protected environment" boundaries are actually enforced for scripts running on `main`.
- Still unknown: whether bex-co responded or patched, how many downstream deployments ran the malicious commits, and whether the maintainer identity was compromised vs. an insider.
