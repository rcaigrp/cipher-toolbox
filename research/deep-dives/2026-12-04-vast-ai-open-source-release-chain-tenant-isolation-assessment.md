<!-- dive, 2026-12-04 08:38 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Vast.ai open source release chain & tenant isolation assessment**

---

### What it is

An external assessment submitted on 2026-10-19 covering Vast.ai’s open source release chain and tenant isolation: 276 catalogued entries, 111 independent root causes, and 17 rated Critical. The report says third-party packages claimed names corresponding to Vast.ai’s CLI and tooling; one asks users for their real platform API key. It also reports no build provenance across published artifacts: no PEP 740 attestations, signed images, or digest pinning on catalogue-referenced images. No CVE is identified, and the report provides no finding-level technical details.

### Attack vector & preconditions

- **Network/local**: Unknown; the report gives no reproduction details or finding mechanisms.
- **Authentication needed / user interaction**: Unknown. One package reportedly asks users to supply a real API key, but the report does not establish how it is used.
- **Chainable with what**: Unknown; the report does not document exploit chains.

### Who is exposed

- **Products**: The report discusses npm and PyPI packages carrying vendor tool names and container images referenced by the template catalogue.
- **Versions / deployments**: Not specified. The report does not establish affected versions or which deployments are vulnerable.

### Exploitation status

The report does not state whether exploitation is occurring, whether a public PoC exists, whether any issue is in KEV, or whether ransomware is involved.

### Vendor / company response

- **Patch**: As of publication on day 46, no fix had been confirmed to the reporter for any entry.
- **Triage and dispositions**: The vendor policy called for initial triage and severity rating within five business days, with a stated milestone of 2026-10-26. The first per-entry dispositions arrived 2026-11-20, covering the 17 Critical entries; all were assigned P4 or Duplicate, and none was validated at Critical. The reporter contested 14 on 2026-11-21; the letter had not been answered. On 2026-12-01, Vast.ai said the assessments remained unchanged, it had not agreed to proposed review or disclosure deadlines, and rewards were discretionary and not guaranteed. No date was given for the remaining 259 entries.
- **Public advisory**: Not specified in the report.

### Detection

The report provides no indicators, logs, or queries. It reports missing build provenance and a third-party package that asks users for a real API key, but gives no package names or finding-level details to support specific detection guidance.

### Mitigation & patching priority

The report documents missing attestations, signed images, and digest pinning, but does not specify affected artifacts or versions. Teams using relevant packages or catalogue-referenced images can check their dependencies and image references and verify provenance where available. The report does not provide a patch or confirmed remediation.

### Researcher's take

The assessment raises supply-chain and tenant-isolation concerns, but the published record does not include the technical details needed to judge exploitability or severity independently. The 17 Critical ratings were not accepted as Critical in the reported dispositions. The next useful research step is to review the underlying disclosure record and, when published, the entry-level details scheduled for 2027-01-17.

---
