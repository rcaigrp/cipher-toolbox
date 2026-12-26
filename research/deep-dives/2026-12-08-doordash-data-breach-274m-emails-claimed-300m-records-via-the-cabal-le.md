<!-- dive, 2026-12-08 01:08 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · DoorDash data breach — ~274M emails / claimed 300M+ records via “The Cabal” leak group**

What it is: Not a CVE — a data breach disclosure. DoorDash says hackers accessed systems between October 22 and November 25, 2026, in an AI-assisted intrusion. The group claims more than 300M records stolen and published a sample of roughly 6.9M records containing names, emails, email MD5 hashes, and phone numbers. HIBP reports receiving about 274M email addresses in a 281-million-row file that also contained internal DoorDash customer IDs; nearly half the addresses had not appeared in previous breaches. The claims have not been validated by DoorDash.

Attack vector & preconditions: The article gives no technical vector, CVE, or exploit class. “AI-assisted” is DoorDash’s description. The Cabal is described as an emerging hacking group with a Tor-based leak site. The article does not establish how the attackers gained access or what systems were affected beyond the reported contact information. No known CVE chain is identified.

Who is exposed: DoorDash users. Contact information accessed included names, email addresses, phone numbers, and delivery addresses; some delivery information was also compromised for Dashers. The article says no full bank account information, government IDs, driver’s license numbers, payment card details, or passwords were affected. DoorDash has 56M monthly active users, most in the US, but did not provide the number of people affected.

Exploitation status: No CVE, KEV listing, or public PoC applies to this breach. The article does not report ransomware or extortion activity.

Vendor/company response: DoorDash says it contained the intrusion after detection, patched affected systems, and notified the FBI. It did not name the threat actor, give an impacted-person count, or say whether hackers contacted it. DoorDash said most affected users had only an email address compromised and that it directly notified users; HIBP’s Troy Hunt said his wife and son were not directly notified despite their addresses being in the data.

Detection: The article provides no IOCs. It reports a published sample and HIBP’s receipt of the email-address collection. Monitor official DoorDash updates and relevant user notifications; the article does not provide specific detection rules or indicators.

Mitigation & priority: Users can watch for official breach notifications and be cautious with unexpected messages that use personal details. The article does not describe user-side remediation steps or confirm whether phishing campaigns have followed.

Researcher’s take: The reported scope is substantial, but DoorDash has not validated the leaked data claims or disclosed the number of affected people. The article distinguishes the 6.9M-record sample from HIBP’s 281M-row file; it does not establish that all records represent unique DoorDash users. The sample reportedly contains email MD5 hashes, but the article does not say whether they were salted. Monitor for further verified disclosures about the data and affected users.
