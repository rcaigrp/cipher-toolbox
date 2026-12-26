<!-- dive, 2026-12-21 23:55 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · "Fewer approvals, not more attention" — agent identity & instruction-hijack risk (no CVE)**

**Classification caveat first:** this is an expert-opinion interview, not a vulnerability disclosure or threat report. It contains **no CVE, no affected product, no version, no CVSS, no incident data and no indicators**. Below I separate what the article actually says (attributed to Amper/Incode) from my own standard guidance for this bug class, which is clearly labelled.

## What it is

Help Net Security interviewed Ricardo Amper, CEO of Incode (identity/KYC vendor), on agentic AI security. The substance is a governance argument, in five claims:

1. **Approval theatre.** "Human in the loop" often means one person clicking Approve on ~400 requests a day. Amper says this "becomes theatre the moment clicking Approve is the default," that training does not fix automation bias, and that attackers already exploit the same psychology via **MFA fatigue** (flooding prompts until someone taps yes to stop it). His fix: **fewer approvals**, human sign-off reserved for a small set of genuinely critical decisions, plus periodic audit sampling of the rest.
2. **Rule-based where determinism matters.** Where a probabilistic answer is not good enough, plain rules-based automation is still better.
3. **Pre-accepted error budget.** For anything an agent decides alone, the business must accept upfront that some calls will be wrong, know the cost, and be able to reverse them.
4. **Real problem is access, not the task.** "What I see go wrong is rarely the task itself. It's the access the agent is given." Every agent should have its own identity, task-scoped permissions, an auditable record of actions, and periodic permission review as its role evolves.
5. **Instruction hijack is the agent-specific surface.** On agentic shopping/payments he'd protect **the agent's instructions first**, on the grounds that credentials, merchants and cardholders are already covered by established fraud controls. Agents "interpret information from multiple sources and may struggle to distinguish legitimate instructions from malicious content hidden in a webpage, email or document," so an attacker can get an agent to act "potentially using access and credentials that are perfectly legitimate." Countermeasures he names: bind every agent to a **verified individual**, keep an auditable record of what that person authorised (what it can buy, where, how much), never let an agent expand its own permissions from encountered content, and **regularly test how agents respond to untrusted external content**. He also says low-risk, verifiable/reversible read-only work (document sorting, invoice-to-PO matching, internal report retrieval, order-status queries) is the right place to start, while noting companies are over-cautious there.

Also of note: he says he **underestimated how fast** users moved from "AI finds info" to "AI acts for me," especially in shopping — which is what makes the permission question urgent rather than theoretical.

## Attack vector & preconditions

Nothing here is a new vector; the article describes existing classes in an agent context. Mapping to what is actually in the text plus the standard taxonomy for this class:

- **Indirect prompt injection / instruction hijack (the main one).** Untrusted content (webpage, email, document) that an agent reads carries attacker instructions. *Preconditions:* the agent has network or document access, and — critically — holds a credential valid for something the attacker wants. **No authentication against the attacker is needed; no user interaction beyond having handed over the task.** The article's key point is that the resulting abuse is *authorised*: valid credentials, valid session, valid consent context. That is exactly why classic fraud controls do not fire.
- **Permission sprawl / over-scoped delegation.** Agent given a narrow job, granted broad credentials. *Precondition:* internal misconfiguration at design time. No attacker needed — it converts any of the above into wide-reaching access. This is a design flaw, not a bug in a specific product.
- **Approval fatigue / consent-burnout (incl. MFA fatigue as the analogue).** *Precondition:* high approval volume concentrated on one human. Attacker needs only to trigger noise, then slip one real action through.
- **Accountability gap.** If you cannot establish *which* agent acted, *who* authorised it, and *what it could reach*, you cannot investigate or attribute. Amper calls this a serious accountability problem.

**Chainable with:** phishing (injected email is the delivery mechanism), any content-ingestion feature (support ticket triage, inbox summarisation, RAG over shared docs), and — where agents hold CI/repo tokens or cloud credentials — straight into data exfiltration or code change.

## Who is exposed

Not products or versions. The exposed population is **any deployment where an LLM interprets untrusted external content while holding a credential**: browser/computer-use shopping agents, email and calendar assistants with send authority, support copilots with refund or ticket-close authority, RAG assistants over customer-supplied documents, coding agents with repo and CI tokens. Amper's own framing puts payments and identity verification (his domain) front and centre, but the article does not name any vendor, product or affected deployment beyond that.

## Exploitation status

**Nothing reported.** No CVE, no in-the-wild exploitation claim, no public PoC, no KEV entry, no ransomware angle. The only concrete attacker behaviour named in the material is **MFA fatigue**, offered by Amper as an analogy for what approval spam does to a human, not as a campaign tied to agents. Treat any "agents are already being exploited at scale" claim about this item as unsupported.

## Vendor / company response

No vendor advisory, patch or timeline — there is no vendor and no flaw to patch. Context on sourcing: this is a **CEO interview for a vendor of identity and verification products**, and the article closes with a Sweet Security tag ("Proactive runtime security for cloud and AI"). Read it as informed marketing-adjacent thought leadership, not evidence. The technical claims are consistent with the mainstream security consensus on agent risk, so they are worth acting on — but they are opinions, and the payment-specific attack surface described (agent-to-merchant instruction channels, agentic checkout protocols) is asserted, not demonstrated. Minor housekeeping: the feed stamps this Dec 21 23:00 while the byline and URL path say December 22, 2026 — a feed/date discrepancy, not a content issue.

## Detection

Nothing in the article supports specific indicators, log sources or IOCs. What follows is **my standard guidance for this class**, written as a template you adapt to your own field names — not anything drawn from the material:

- **Scope-violation hunt.** Join agent/service-identity API calls against a declared scope allowlist per agent. Alert on any call by agent identity to a resource outside its declared set. This is the highest-yield control for the "access the agent is given" problem.
- **Identity fan-out.** Alert when one human principal is the authorising principal for an unusual number of agent tokens, or when a single agent token is used from many source IPs/regions.
- **Approval-decision telemetry.** Log latency and outcome distribution for every human approval event. Human approval with sub-second-to-few-seconds decision latency, or near-zero reject rate over hundreds of events per approver per day, is a direct measure of the theatre Amper describes. Count approvals per approver per day and alert on volume thresholds — this is also your MFA-fatigue detector.
- **Content-to-action correlation.** Where your agent platform logs both ingested external content and subsequent tool calls, look for write/state-changing actions (send, refund, transfer, delete, credential issuance, repo write) shortly after ingestion of content from an untrusted or newly-seen sender/domain. Low precision by itself; use it as a hunt trigger, not an auto-block.
- **Self-expansion attempts.** Alert on any tool call by an agent that requests a scope change, permission grant, new destination, or new spend limit — agents should have no such capability at all; the alert fires on a bug, not on intent.

## Mitigation & patching priority

No patch exists; this is design work. Priority order, based on the article plus standard practice:

1. **One identity per agent, least-privilege scope, no shared human credentials.** Highest value, lowest cost. Revocation must be per-agent, so a compromised agent is a single revocation, not a password reset.
2. **Hard policy outside the model.** Enforce spend limits, destination allowlists and action allowlists in a deterministic layer that the model cannot argue with. The article's "never expand their own permissions based on instructions they encounter" is only real if it is enforced in code, not in a system prompt.
3. **Shrink the approval surface.** Move to human sign-off for a small set of critical decisions; sample-audit the rest. Every approval you eliminate is one an attacker cannot burn down.
4. **Reversibility and error budget.** Amper's requirement that the business pre-accept which calls will be wrong and be able to reverse them — implement as refund/rollback paths and idempotency keys on agent-initiated actions.
5. **Bind agent to a verified individual, with a record of what that person authorised.** Needed for both abuse investigation and, soon, audit.
6. **Red-team untrusted-content handling on a schedule.** The article explicitly recommends testing how agents respond to external content. Make it recurring and automated, not a one-off.
7. **Start with read-only, reversible tasks** (his list: sorting, invoice-to-PO matching, report retrieval, order-status) with escalation paths, and review permissions on a cadence as agent roles evolve.

## Researcher's take

The governance advice is sound and I'd act on most of it — the strongest line in the piece is that **the failure mode is access, not the task**, and the second strongest is that an agent abuse can look entirely legitimate because the credentials and consent context are real. That is the part traditional fraud and IAM controls are least equipped for.

But it is worth being clear about what this is not. It is not evidence of an attack, and it names no vulnerable component. The bug classes it points at are known: indirect prompt injection remains unsolved in current architectures, and "put a policy layer outside the model" is the accepted mitigation, not a fix. Any vendor claiming to have solved agent instruction hijack with a detection rule is selling something.

What a bug hunter would look at next in this class, and where I'd expect variants:

- **Authorisation checked against model output instead of policy state.** Any agent framework that asks the model "is this action allowed?" rather than consulting a deterministic policy engine is the same bug class waiting to be found. Look for tool-call handlers that pass through an LLM judgement.
- **Token inheritance / confused deputy.** Where an agent borrows the user's full session token rather than a downscoped one, the "verified individual" binding the article asks for exists only on paper. Check whether the outbound credential carries the user's whole scope.
- **Missing binding between human authorisation and the executed action.** If there is no nonce or signed intent tying a specific human-approved action to a specific execution, replay and substitution of a similar-but-different action should be testable.
- **Tool-description and metadata poisoning** in MCP-style tool registries — instructions delivered *before* any untrusted content is read, which sidesteps most "watch the document" defences.
- **Redirect and destination handling in agentic checkout** — where the purchase destination is chosen from page content rather than a user-approved allowlist.
- **Approval channels themselves.** If approvals arrive as push notifications, the MFA-fatigue analogy Amper draws is not rhetorical: the approval channel is a DoS vector against your own control.

Negative-day angle: the control this piece argues for — per-agent identity with recorded authorisation — is also the control you need for **AI audit readiness**, and it is the kind of thing that is cheap now and expensive to retrofit once a dozen agents hold production credentials. Inventory your agents and the credentials they actually hold this quarter, not after the first incident report that starts with "we don't know which agent did it."

---
