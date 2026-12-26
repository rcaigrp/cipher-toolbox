<!-- dive, 2026-12-16 06:12 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · INC Ransom / NHS Dumfries and Galloway — VPN credential intrusion, no CVE**

## What it is

Not a vulnerability disclosure. It's a regulator penalty notice against a public health board for a 2024 ransomware intrusion, reported by The Record on 2026-12-16.

Per the article: the Information Commission (formerly the Information Commissioner's Office) fined **NHS Dumfries and Galloway £102,900 (~$131,344)** for “egregious” failings. The intrusion was carried out by the **INC Ransom** cyber extortion group. **At least 474,741 people** were affected — more than triple the region's population. The compromised backup covered up to 459,254 patients recorded by the board since 2004 or 2005, including 78,913 who had since died.

The hackers stole **4.7 TB** of data. After the board refused the extortion demand, INC Ransom published **7.1 million of more than 8.7 million stolen files** online. Listed data includes children's mental health records, psychological assessments, molecular genetics reports, sexual health information, passports and driving licences, National Insurance–related information, home addresses, and confidential workplace investigation records. The supplied article text also says the compromised drive held personnel records for about 12,487 current and former staff and applicants.

## Attack vector & preconditions

From the penalty notice as quoted in the article:

- **Entry:** In February 2024, via a VPN using valid credentials for an account that should not have had remote access. The article does not identify a CVE or say how those credentials were obtained.
- **Security failings:** Passwords as short as five characters were allowed; common passwords were not blocked; accounts locked for only one minute after five failed attempts; there was no MFA for remote access, and administrator accounts lacked MFA. Too many accounts had extensive access rights, and monitoring was inadequate to detect large-scale theft.
- **Second intrusion:** Intruders copied the Active Directory database on March 14. Investigators considered the files likely stolen to crack passwords offline. The regulator found no evidence that the same hackers carried out both attacks. The board said credentials stolen in the first intrusion likely enabled the second; this was the board's view, not a regulator conclusion.
- **Exfiltration and detection:** The attackers uploaded data to MEGA and covered their tracks. The National Crime Agency alerted the board two days after the initial breach, but malicious activity went undetected for over seven days. Security software purchased in February was installed later and detected the second attack.

## Exploitation status

- **In the wild:** Confirmed ransomware intrusion in 2024, attributed in the article to INC Ransom.
- **Public PoC / KEV / CVE:** No CVE is identified in this item; no vulnerability exploitation is described.
- The article provides no further INC Ransom technical detail beyond VPN credential use, Active Directory database copying, and MEGA upload.

## Response and impact

The board disclosed the attack in March, one day after the second breach. In May, chief executive Julie White said hackers were unlikely to have accessed entire patient records and that the whole patient base was probably not affected. The supplied text says that by June the board was advising every household in the region to assume some data had been copied and published.

The board admitted the violations and agreed not to appeal. The article says a national helpline operated for eight weeks and received about 95 calls; the board received four complaints from affected individuals, and the regulator received two.

The regulator said it fines public bodies only in the most serious cases. David Doodson, interim head of investigations, said the attack showed why basic cybersecurity measures cannot be treated as optional.

## Detection and defense

The article provides no hashes, IP addresses, or domains to use as indicators of compromise. Defensive priorities suggested by the reported failures:

- Remove remote access from accounts that do not need it and review VPN account permissions.
- Require MFA for remote access and administrator accounts; use strong password controls and sensible lockout protections.
- Limit account privileges and access to backups and directory services.
- Monitor VPN authentication, Active Directory access, unusual database copying, large file transfers, and uploads to file-hosting services.
- Ensure security monitoring software is installed, configured, and alerting before an incident; test the response process.
