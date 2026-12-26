<!-- dive, 2026-11-25 05:49 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · GeoServer unauthenticated RCE chains**

### What it is

CVE-2026-120705 (CVSS 8.6) lets an unauthenticated caller read local text files accessible to GeoServer or induce outbound HTTP(S) requests through WFS. CVE-2026-129243 (8.8) lets unauthenticated callers invoke OWS operations protected by service security rules. The supplied article reports active probing and describes two researcher-reported paths to code execution.

### Attack vector & preconditions

The entry points are network-reachable WFS/OWS services. No user interaction or credentials are required for the initial flaws. The reported RCE paths combine file disclosure with predictable remember-me signing (CVE-2026-129245) to obtain an administrator session. Code execution then depends on vulnerable JDBC security functionality, through unsafe code generation (CVE-2026-120704) or deserialization (CVE-2026-129242). The longer path also uses a data-directory path disclosure (CVE-2026-129244) and the OWS authorization bypass. Code runs with the GeoServer process’s privileges.

### Who is exposed

Prioritize internet-facing GeoServer deployments with reachable WFS/OWS endpoints, then internal deployments reachable from untrusted networks. Check the actual runtime artifacts in bundled or customized deployments. The article lists fixed GeoServer versions **2.27.7, 2.28.6, and 3.0.2** and fixed GeoTools `gt-metadata` versions **33.7, 34.6, and 35.2** for CVE-2026-120705. Exact affected ranges are unspecified in the supplied material.

### Exploitation status

The article attributes reports of active exploitation of CVE-2026-120705 and CVE-2026-129243 to watchTowr, which observed error-based probes involving stored-query creation and invocation. Successful file theft, administrator takeover, and RCE in the wild remain unconfirmed in the supplied material. Public PoC availability, CISA KEV status, and ransomware use are also unknown.

### Vendor / company response

The article says patches shipped in October and early November 2026, followed by advisories on November 24. It credits Eye Security with reporting the file-read flaw and Rapid7 researcher Jonah Burgess with independently reporting the longer chain on August 2. [The Hacker News report](https://thehackernews.com/2026/11/hackers-exploit-two-geoserver-flaws-as.html)

### Detection

- Search proxy and GeoServer logs for WFS stored-query creation followed by invocation from the same client, especially from unauthenticated clients or alongside repeated errors. Review unusual OWS service-name forms. Expect some legitimate stored-query activity.
- Correlate suspicious requests with outbound HTTP(S) from GeoServer to new destinations, unexpected administrator activity, JDBC user or role service changes, and unusual Java child processes. These are hunt leads. Use host and network telemetry to assess whether activity progressed beyond probing.

### Mitigation & patching priority

Treat exposed, unpatched instances as urgent. Upgrade to a listed fixed release and verify the running artifacts after restart. Pending rollout, restrict WFS/OWS access to trusted clients where feasible and limit GeoServer egress. Preserve logs for the exposure window. Where evidence suggests file disclosure or administrator takeover, contain the host, invalidate administrator sessions and remember-me tokens, and rotate exposed credentials after patching. A signing-key change alone leaves risk while the key remains readable through the same flaw.

### Researcher’s take

A public GIS endpoint can lead to code execution with the service account’s permissions, which makes network reachability and service isolation the first triage questions. Review adjacent OWS handlers for inconsistent authorization and request normalization, XML processing for external resource access, and JDBC security components for unsafe handling of persisted data. Prepare regression checks for those boundaries, restrict service-account filesystem access, and baseline GeoServer egress and administrator activity before the next advisory.
