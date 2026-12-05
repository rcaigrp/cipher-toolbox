# Class: Unauthenticated / weakly-authenticated flaws in PLC/ICS runtime online-service interfaces

## Pattern
Embedded/safety-critical runtimes (CODESYS Control, and by analogy other PLC/SCADA runtime stacks and their "online" protocol/engineering interfaces) parse network packets with memory-unsafe code (CWE-787 OOB write, improper length checking). A crafted packet from an unauthenticated remote peer achieves RCE on the controller, or authenticated attackers modify redundancy/safety config or cause DoS.

Signals this month: CVE-2026-127148 (CVSS 9.8, OOB write in CmpChannelMgr/CmpChannelMgrEmbedded, unauthenticated online-protocol RCE, CTF/exploit posted Dec 1, 2026), VDE-2026-169 (five online-service bugs), plus 40 CODESYS bugs (Millions of PLCs at risk). Zero-day exploits in PLC stacks repeat (PLC2Shell 2025, Veeam, Acronis) — PLCs are a chronic weak spot.

## Variant analysis — where else
- Other PLC runtime stacks with online-service/engineering protocols (similar packet parsers in the runtime, e.g. Modbus/HMI/gateway adapters).
- Engineering workstation / IDE runtimes that load and parse PLC programs/config.
- Any embedded controller with a network service speaking a binary protocol without strict length checks.
- Redundancy/safety-config writable via online channel — an authenticated-but-weak path; affects many vendors' controllers.

## Early-warning signs
- New CVE/advisory pattern: "online service", "runtime", "channel" terms; advisories with CVSS 9+ in CNA advisories (VDE/CERT).
- Public exploit code posted within days of disclosure (as with CVE-2026-127148).
- Release notes "silent fixes" in PLC/runtime builds.

## Do NOW (before a CVE)
- Inventory PLC/ICS assets and the software stack/version (CODESYS Control, IIoT runtime, engineering workstations).
- Segment: no directly internet-facing PLC online services; allowlist engineering ports; block unused channels.
- Require authentication + TLS on online-service interfaces; restrict writes to redundancy/safety config to dedicated authorized operators.
- Monitor for unusual online-protocol traffic and unexpected channel connections; alert on engineering sessions from unexpected hosts.
- Patch/upgrade to fixed builds; verify patch status per vendor advisory (some fixes not universal across builds).
