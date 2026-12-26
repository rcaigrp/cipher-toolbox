<!-- dive, 2026-11-25 07:45 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · GeoServer XML injection and access-control bypass**

### What it is

CVE-2026-120705 is an XML injection flaw that reportedly allows unauthenticated file disclosure or server-side request forgery (SSRF). CVE-2026-129243 bypasses access controls for operations normally reserved for administrators.

### Attack vector & preconditions

A remote attacker needs network access to GeoServer. Researchers demonstrated unauthenticated remote code execution (RCE) by combining XML injection with other flaws. The article describes no user interaction in those demonstrations. The authentication requirements for CVE-2026-129243 in isolation are unspecified.

### Who is exposed

Prioritize internet-facing GeoServer deployments, including those operated by government agencies and utilities. Eye Security identified more than 3,000 internet-accessible instances. The article gives fixed releases but no complete affected-version ranges or count of vulnerable instances.

### Exploitation status

WatchTowr reported in-the-wild probes involving stored-query creation and invocation, apparently to identify vulnerable servers. The supplied report describes no confirmed attacker RCE. Rapid7 published proof-of-concept exploit code, and Eye Security demonstrated unauthenticated RCE on Linux and Windows. KEV status and ransomware involvement are unknown from the supplied material.

### Vendor / company response

Rapid7 reported its findings in early August, and Eye Security reported its findings in late September. SecurityWeek says GeoServer released fixes several weeks before its November 25 report and published advisories in the days leading up to it. The reported fixed releases are **3.0.2, 2.28.6, and 2.27.7**. [SecurityWeek report](https://www.securityweek.com/two-newly-disclosed-geoserver-vulnerabilities-under-attack/)

### Detection

Search retained GeoServer and reverse-proxy logs for unexpected stored-query creation followed by invocation, particularly from unauthenticated or unfamiliar clients and near application errors. Where host and network telemetry is available, correlate with unexpected child processes launched by GeoServer or outbound connections to internal destinations the service does not normally contact. A stored-query error alone cannot establish compromise.

### Mitigation & patching priority

Patch internet-facing instances first. If an upgrade must wait, restrict GeoServer access to required clients and review logs from the period of exposure. Limit outbound connectivity and the GeoServer service account’s access to files and secrets to reduce the impact of SSRF, file disclosure, or code execution.

### Researcher’s take

Treat this as urgent for exposed instances. Active probing and public exploit code justify patching before there is evidence of successful attacker RCE. In a defensive code review, check whether XML handling can access files or make network calls and whether stored-query operations enforce authorization consistently across entry points. Prepare now by inventorying reachable instances and confirming that logging captures stored-query operations for incident review.
