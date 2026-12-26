<!-- dive, 2026-12-07 04:56 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · NRG/Direct Energy LockBit data theft (no CVE)**

**What it is**
A customer-data incident at NRG Energy (Houston) filed with the SEC on December 4, 2026: hackers allegedly stole company data, including customers' and prospective customers' personal information (names, addresses, dates of birth). The LockBit ransomware group listed subsidiary Direct Energy on its leak site on November 30, threatening to publish data on December 15. LockBit listing has no data samples, file details, or proof of breach, and NRG's filing does not mention ransomware or Direct Energy — connection between the two is unconfirmed. NRG is not the only Texas energy company hit recently: CenterPoint Energy (Oct) notified Texas authorities of >1M individuals' data compromised.

**Attack vector & preconditions**
No technical detail is released. For LockBit-class actors: leverage of externally reachable / VPN / phished-access paths, privilege escalation into internal systems, exfiltration before encryption. Not confirmed here — do not assume it.

**Who is exposed**
~8M North America customers (Reliant, Direct Energy, Green Mountain Energy, Vivint brands). Exposed data class: names, addresses, dates of birth — PII, not financials (per NRG; "no evidence ... financial or other highly sensitive information"). Scale unknown — NRG has not disclosed affected count.

**Exploitation status**
LockBit claims a breach (Nov 30), threatens publication Dec 15. No confirmed technical details, no samples, no CVE, no KEV. Treat as unverified claim + SEC filing, not confirmed public data.

**Vendor / company response**
SEC filing (Dec 4); NRG said incident did not affect power generation facilities or ability to serve customers; has informed law enforcement and regulators; does not expect material impact; has not disclosed affected count. SecurityWeek has reached out; no company comment yet.

**Detection**
No indicators in the material. Standard-class monitoring only: abnormal external download/egress volume from subsidiary environments, unusual auth/VPN activity around Nov 30, and watch for data on LockBit leak site on Dec 15. No YARA/Sigma here — none supported.

**Mitigation & priority**
Priority for relevant orgs: not a patch event — risk is PII exposure. Customers/prospective customers: expect possible notification; do not self-report conflating "breached" vs "claimed." Watch Dec 15 for publication. For NRG: confirm scoping, count, and whether Direct Energy and the overall NRG incident are linked.

**Researcher's take**
Serious but not yet a "published data" event. Key open question: are the LockBit listing and NRG filing the same incident? Until Dec 15 resolves, treat as unverified. KVM of risk: PII (names/addresses/DOB) suits identity/fraud risk, not financial. Worth watching for a follow-on notification + count.
