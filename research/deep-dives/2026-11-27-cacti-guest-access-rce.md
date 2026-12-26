<!-- dive, 2026-11-27 09:55 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Cacti guest-access RCE**

**What it is**

Cacti reportedly processes stored guest graph preferences as SQL. That lets an attacker alter commands executed by the real-time poller. The resulting code execution runs with the privileges of the affected Cacti processes. The researcher demonstrated root access in one setup, and production privileges depend on how the web server and poller run.

**Attack vector & preconditions**

A remote attacker needs HTTP access to Cacti and an enabled guest account. The reported chain requires no credentials, API key, or victim interaction. A compromised instance can become a foothold into monitored networks if stored device credentials or SNMP secrets are accessible to the compromised account.

**Who is exposed**

The researcher tested Cacti Core 1.2.31. Earlier versions remain unverified. Prioritize internet-facing instances and instances reachable from broad internal networks, especially where guest graphs are enabled or pollers run with elevated privileges.

**Exploitation status**

A public PoC and demonstration were reported. As of the Nov. 27 report, there were no reported attacks in the wild. KEV listing, ransomware use, and a CVE ID are unconfirmed in the supplied material.

**Vendor / company response**

The researcher said they published without notifying Cacti beforehand. The Nov. 27 article reported no available patch. A maintainer advisory, response, and fix timeline are unknown. [BleepingComputer report](https://www.bleepingcomputer.com/news/security/unpatched-cacti-zero-day-with-public-poc-gives-remote-code-execution/)

**Detection**

- Search Cacti application logs for warnings about non-numeric graph display settings. Correlate timestamps with web access logs and poller activity. Treat the warning as a lead.
- Compare poller commands against a known-good configuration. In endpoint telemetry, review Cacti web and poller process trees for unexpected shells or executables, and check for unusual outbound connections from the host. Correlate these signals before escalating.

**Mitigation & patching priority**

Disable guest access and restrict the web interface to trusted management networks now. Verify guest access is blocked from outside those networks. If you find evidence of command execution, isolate the instance, preserve evidence, and rotate credentials and SNMP secrets that the compromised account could access. Prioritize a maintainer-confirmed fix when available.

**Researcher's take**

Treat reachable, guest-enabled deployments as urgent. The public PoC lowers the barrier to initial access, and Cacti's access to management networks can amplify the impact. Review other guest-writable settings read by background jobs for the same trust-boundary failure. Prepare now by baselining poller commands, reviewing poller privileges and network reach, and checking that database-backed settings stay data through parameterized SQL and fixed, allowlisted command execution.
