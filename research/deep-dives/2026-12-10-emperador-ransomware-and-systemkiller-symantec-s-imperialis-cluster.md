<!-- dive, 2026-12-10 09:14 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Emperador ransomware and SystemKiller (Symantec's Imperialis cluster)**

*Scope and provenance: This write-up uses the supplied Dark Reading article of 10 Dec 2026, which summarizes an investigation by the Symantec Threat Hunter Team. The article does not provide a CVE ID or discuss a vulnerability, so no CVE, CVSS, affected-version range, or KEV status is available.*

---

### What it is

Symantec described Emperador as a new ransomware operation run by a group it tracks as **Imperialis**. The article says the group has been active since at least August and claimed more than 60 victims worldwide by the end of November.

The incident involved a financial services firm in Asia and a high-tech manufacturer owned by the same corporate entity:

- Attackers gained access to the financial firm's network; the article says Symantec did not disclose how.
- They ran PowerShell scripts as scheduled tasks on two computers. The scripts tested connectivity to NetBird and Cloudflare tunneling services and helped establish remote access for reconnaissance and subcommands. Scripts were also deployed on three other computers.
- The attackers mapped the network, identified domain controllers and security products, and examined relationships between systems and domains.
- Four days before ransomware deployment, a script tested six usernames with one password against the manufacturer's GlobalProtect VPN portal, and five username/password pairs against its PAN-OS firewall web management login. Symantec said this suggested the attackers had obtained credentials at the financial firm and were testing them against the manufacturer.
- Remote-access and execution tools were planted in both environments. The article says the same malware tools appeared on hosts at both companies at roughly the same time, then SystemKiller and Emperador were deployed.

Symantec also uncovered **SystemKiller**, a previously undocumented tool used in several attacks. The article describes it as designed to disable security products, including EDR platforms from more than 30 vendors, using a range of techniques to terminate processes and operation. It does not specify those techniques.

Symantec assessed with low confidence that Imperialis may be operating from Russia or another CIS country, based largely on the malware configuration excluding systems in Russia, Ukraine, Tajikistan, Georgia, Moldova, and several other countries.

**The article does not establish** how the initial access occurred, the specific SystemKiller techniques, victim identities, or technical indicators such as hashes, filenames, and IP addresses.

---

### Attack sequence and defensive considerations

| Stage | What the article supports |
|---|---|
| Initial access | Unknown; Symantec did not disclose how the attackers entered the financial firm's network. |
| Execution | PowerShell scripts ran as scheduled tasks on two computers, with scripts also deployed on three others. |
| Remote access | Scripts tested NetBird and Cloudflare tunneling connectivity and supported reconnaissance and subcommands. |
| Reconnaissance | The attackers mapped the network and identified domain controllers, security products, and system/domain relationships. |
| Pivot | Credentials tested against the sister company's GlobalProtect portal and PAN-OS firewall login suggested credential reuse across the two companies. |
| Security-tool disruption | SystemKiller was used to disable security products; the article does not detail its methods. |
| Impact | Emperador ransomware was deployed in both networks at roughly the same time. |

The incident highlights the risk of shared credentials and remote-access infrastructure across affiliated organizations. Review whether identities and remote-access systems are separated between business units, monitor for unusual authentication attempts against VPN and firewall management portals, and investigate scheduled PowerShell tasks and unexpected use of tunneling services.
