<!-- dive, 2026-12-10 15:49 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Exposed ransomware staging server — 238 compromised FortiGate firewalls (Contracon / The Gentlemen affiliate)**

*No CVE applies to this item; no official CVE records were supplied. This summary uses the provided BleepingComputer article text, which quotes SOCRadar. Where the material is silent, I say so rather than guess.*

## What it is
Not a vulnerability disclosure — an operator security failure. SOCRadar found an attacker's working directory exposed via an unauthenticated Python HTTP server. Files collected October 3–7, 2026 contained:

- Stolen administrator sessions for 238 FortiGate devices across 27 countries, plus 60 exported firewall configurations. Sener's quote separately says 34 of 59 configurations were exported with planted backdoor accounts; the article does not resolve the 59/60 discrepancy.
- Corporate credentials and stolen data.
- A FortiOS decryption script, stored on the same server, used to recover VPN, local-user and directory passwords from the exports.
- Contracon ransomware encryptors for Windows and VMware ESXi, assessed as modified versions of The Gentlemen's encryptors. They append `.t3zkep` and create `README-CONTRACON.txt` ransom notes.
- Krybit data-theft tooling prepared for an attack on Malaysia's Main Place Mall, which was subsequently listed on that operation's leak site.

## Attack vector & preconditions
**Initial access is unknown.** Sener said there was no exploit or brute-force tooling on the server. The backdoor account names matched names reported in public coverage of mass exploitation of CVE-2024-55591 and CVE-2025-24472; that similarity does not establish how these devices were compromised. The article does not identify the initial access method.

The documented activity after access includes logging into FortiGate management interfaces with administrator accounts, exporting configurations, planting rogue administrator accounts named `forticloud-sync`, and recovering VPN, local-user and directory passwords from the exports. Eighteen recovered configurations contained malicious FortiOS Automation Stitches. One variant restored a rogue account and password daily; another restored two rogue accounts and re-enabled external access to management services an hour after an administrator changed the configuration.

The actor then used VPN connections to infiltrate corporate networks, targeting Windows domains, VMware vCenter and backup infrastructure. The server contained tools for credential theft, vCenter access, Veeam exploitation and disabling endpoint security. SOCRadar also recovered preparation for a ransomware attack against 14 VMware ESXi hosts at a textile manufacturer.

## Who is exposed
The article gives no affected FortiGate/FortiOS versions. It reports 238 compromised devices across 27 countries. The specific organizations and how many remain compromised are not established in the provided text.

## Exploitation status
- **Campaign activity:** The article reports compromised firewalls, credential theft and ransomware preparation.
- **Public PoC and CISA KEV status:** Not established by the supplied material.
- **Ransomware:** Contracon encryptors were found, but SOCRadar had not found a dedicated Contracon leak site or victim list. It assesses this may be an affiliate side project or someone linked to The Gentlemen.
- **Attribution:** The article presents SOCRadar's assessment; it does not establish the operator's identity. The `forticloud-sync` name was also reported in a March 2025 Forescout report about Mora_001 attacks involving SuperBlack ransomware, but the article does not establish a link between the campaigns.
- **Unknown:** Whether the exposed server remains accessible, whether sessions were still valid, and how many organizations remain compromised are not stated.

## Vendor / company response
The provided article text does not state whether Fortinet was notified, whether it responded, or whether BleepingComputer contacted the company. The article says Fortinet patched CVE-2024-55591 in January 2025 and warned that it was being exploited as a zero-day to create rogue administrator accounts, modify firewall configurations and breach networks through SSL VPN. It says Fortinet disclosed CVE-2025-24472 in February 2025.

## Detection
Supported indicators in the supplied text include the rogue account name `forticloud-sync`, `.t3zkep`, and `README-CONTRACON.txt`. The article does not provide names for the malicious Automation Stitches, nor does it give IPs, hashes or domains.
