<!-- dive, 2026-11-20 17:04 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · nginx HTTP/2 RCE**

### What it is

The oss-security thread names CVE-2026-123633 and CVE-2026-123007 and describes remote code execution (RCE) via HTTP/2. The Nov 19 reply reports distribution package status. It gives no root cause, CVSS score, or explanation of whether either CVE permits code execution on its own. [Mailing-list reply](https://seclists.org/oss-sec/2026/q4/791)

### Attack vector & preconditions

The reported vector is network traffic reaching an affected nginx instance that processes HTTP/2. Trace the protocol on each hop. A CDN can accept HTTP/2 from clients and forward HTTP/1.1 to nginx, so the public endpoint’s protocol alone cannot establish origin exposure. Authentication requirements, user interaction, additional configuration prerequisites, and any exploit chain are unknown. The report does not establish root access.

### Who is exposed

The Nov 19 reply gives the following package status. Check the installed distribution package revision and enabled nginx stream against the relevant vendor advisory.

| Distribution | Status reported Nov 19 |
|---|---|
| Debian trixie | Fixed in `1.26.3-3+deb13u11` under DSA-6642-1 |
| Debian bookworm | Reported vulnerable |
| RHEL | RHEL 8 `nginx:1.24`, RHEL 9 default, `1.24`, and `1.26` streams, and RHEL 10 listed as affected. No fixed revisions supplied |
| AlmaLinux | Fixes reported under ALSA-2026-A024/A025. No fixed revisions supplied |
| CentOS 7/8 and Debian 8–11 | The author reports no distribution updates for these releases |

### Exploitation status

The supplied material establishes none of the following for either CVE: in-the-wild exploitation, public proof of concept, CISA KEV listing, or ransomware use. All four remain unknown.

### Vendor / company response

The original thread is dated Nov 18. On Nov 19, Jo Goossens summarized the distribution responses and disclosed that his company, Hosted Power, offers unofficial backports for older releases. The reply provides no upstream nginx advisory or patch timeline. Treat the backports as third-party packages requiring separate provenance and code review. [Mailing-list reply](https://seclists.org/oss-sec/2026/q4/791)

### Detection

Where nginx access logs record `$server_protocol`, group requests by host and protocol to identify instances actually serving HTTP/2. This measures exposure. For incident triage, review nginx error logs for unexpected worker exits and correlate their timestamps with endpoint records of unusual child processes launched by nginx workers. Neither signal is specific to these CVEs. The reply supplies no exploit signature.

### Mitigation & patching priority

Prioritize internet-facing nginx instances that process HTTP/2. Apply vendor-fixed packages where available, restart nginx, and verify the running service uses the updated binary. For affected systems awaiting a fix, test temporarily disabling HTTP/2 on reachable nginx listeners and verify fallback behavior. This reduces exposure to the reported vector. The source gives no vendor-confirmed workaround. For legacy releases, prioritize migration to a supported, patched package.

### Researcher’s take

This warrants high operational priority at an exposed edge, even while exploitability remains unclear. The next evidence to obtain is the upstream patch for each CVE and its regression tests. Those can establish which code paths are affected and whether the flaws interact. Prepare now by mapping every HTTP/2 termination point, including directly reachable origins, and assigning each affected package an owner.
