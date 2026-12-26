<!-- dive, 2026-12-11 06:59 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Wiz Supply Chain Gateway (install-time npm/PyPI checkpoint)**

**Framing first:** this is a vendor product announcement, not a vulnerability. The supplied excerpt gives no CVE, affected-version list, or CVSS, and says nothing about a flaw in Wiz's own product. I can verify only the details included in the excerpt; it ends partway through the cooldown section.

## What it is

Wiz Supply Chain Gateway is in public preview. The excerpt describes it as a checkpoint between developer machines and public registries that evaluates package requests against team policy and Wiz threat intelligence before packages arrive. It starts with npm and PyPI and applies to requests made by developers or agents. Teams can point CI pipelines at the same gateway.

The excerpt specifies two checks:

- **Wiz threat intelligence:** when Wiz Research identifies a malicious package or version, the gateway blocks it for organizations protected by the gateway.
- **Cooldown policies:** teams can hold back newly published versions for a chosen window, giving Wiz Research and the security community time to flag a compromised release. The supplied text cuts off before the cooldown section is complete, so further details are unknown.

The excerpt also says teams can define custom policy for package downloads. It does not establish the additional product capabilities or settings described in the submitted answer.

## Attack vector & preconditions

The article frames the risk as malicious packages reaching developer machines and running install scripts with the developer's permissions. It says workstations may hold cloud credentials, GitHub tokens, SSH keys, package publishing tokens, and access to private repositories and pipelines; CI runners may hold publishing and deployment credentials.

The excerpt describes an AI agent choosing dependencies and installing them before a developer reads the generated code. It cites the August 2025 s1ngularity attack involving malicious Nx versions that harvested secrets and prompted locally installed AI assistants to search the filesystem, and a February 2026 Cline CLI release whose postinstall script installed OpenClaw. The excerpt also names postmark-mcp, Shai-Hulud, and the axios compromise, but does not include their details.

## Exploitation status

The excerpt says attackers have pursued this supply-chain path since 2025. It reports that the Cline release stayed live for about eight hours and that Wiz's analysis found roughly half of affected s1ngularity developers had at least one of the cited AI assistants installed. These are figures reported in the supplied article text, not independently verified here.

No CVE ID or CVSS score is provided. The excerpt does not provide enough information to verify the additional campaign statistics or product capabilities asserted in the submitted answer.
