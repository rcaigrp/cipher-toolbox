<!-- dive, 2026-12-07 13:09 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · ZDI-26-1200 (InfiniFlow RAGFlow Sandbox Executor Manager — unauthenticated RCE)**

**What it is**
A missing-authentication flaw in the Sandbox Executor Manager service of InfiniFlow RAGFlow. The ZDI assigns CVSS 7.3 (AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L). The advisory records no CVE ID; the record identifier is ZDI-CAN-32109. The reported flaw is a missing authentication check before the service will execute functionality, so a remote attacker can run code in the context of the service account.

**Attack vector & preconditions**
Remote, low complexity, no privileges and no user interaction required per the CVSS vector. Full precondition detail (exact endpoint, service port, request format) is not in the advisory. Code runs as the service account — the blast radius depends on what that service account can do on the host. Chainable with anything reachable from the RAGFlow host under the service account's privileges.

**Who is exposed**
RAGFlow (InfiniFlow) deployments where the sandbox executor manager is reachable. Affected versions are NOT stated in the advisory material — do not assume a version range; confirm against the fix PR before patching. Typical exposure: self-hosted RAGFlow with the sandbox executor reachable across networks or shared/untrusted segments.

**Exploitation status**
No CVE record and no exploitation telemetry in the material. No KEV listing provided, no public PoC confirmed, no in-the-wild reporting. Do not treat this as "unexploited, safe" — only as "no evidence yet"; a no-auth remote RCE class flaw with a published advisory should be treated as active-risk-now.

**Vendor / company response**
Reported 2026-06-26; advisory released 2026-12-07 (coordinated public release) and updated the same day. RAGFlow has issued a fix: https://github.com/infiniflow/ragflow/pull/18703. Credit: Taha Siddiqi (@_atomiz_), TrendAI Research.

**Detection**
The advisory provides no log format, endpoint path, or indicator of compromise. Standard class-level guidance a SOC can run: (a) verify and restrict network reachability of the executor manager; (b) audit service-account activity on hosts running RAGFlow for unexpected code execution under that account; (c) monitor for anomalous process spawning by the RAGFlow service; (d) watch for unexpected inbound connections to the executor manager. These are class-level guidance, not advisory-verified detections.

**Mitigation & patching priority**
High priority if any RAGFlow instance is network-reachable. Do not expose the sandbox executor manager to untrusted networks. Pull and apply the vendor fix (PR 18703) as soon as the build is available, and restrict service-account reach/egress. Verify with vendor release notes before assuming patch coverage. If the service is only internal-only and unreachable from outside, risk drops but does not zero.

**Researcher's take**
A 7.3 no-auth remote code execution in a service whose purpose is to execute code is a meaningful flaw even without a critical score — "critical" is not the same as "low risk." The real question for an RAGFlow operator is exposure and blast radius. The same bug class — executor/manager services that rely on network position as their only protection — likely lives in sibling sandbox/executor components (code-execution workers, agent sandboxes, CI runners, tool-runner services) across RAGFlow and similar products; hunt for missing-auth checks in all of them. Bug hunters should look next at: other service-to-service endpoints in the sandbox manager, the service account's permissions, and any other executor-like component reachable from the same trust boundary.
