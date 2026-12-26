<!-- dive, 2026-12-01 06:01 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · easyDNS breach (Nov 25, 2026)**

**What it is:** Disclosed data breach at Canadian domain registrar/DNS-web-hosting provider easyDNS. Attackers accessed an internal monitoring system, exfiltrated customer database tables and AWS API keys. No CVE id; this is a breach/incident report, not a software flaw.

**Attack vector & preconditions:** Initial access via internal monitoring system (likely path/credentials into monitoring/ops tooling), followed by database exfiltration and AWS API key theft. No user interaction needed on the victim side once access was gained; chainable with any customer-issued AWS keys, since easyDNS stored them for easyRoute53 integration. Legacy 6,413-account outbound SMTP passwords also in a file.

**Who is exposed:** Customers of easyDNS with easyRoute53 (~550 users initially alerted), easyMail customers (28,941 SHA256-unsalted password hashes), plus names, addresses, emails, phone/fax, limited billing data (last 4 digits, expiry, postal code, billing name/address/phone) for broader customer base. Not affected: control panel passwords, API key Argon2id hashes, DYN tokens, secret Q/A pairs, recovery codes. No full credit card numbers (company statement: Stripe/PayPal only).

**Exploitation status:** No public PoC, not a CVE, not in KEV. Notable because AWS keys were stolen — that class of data enables cloud-side abuse independent of easyDNS. Some customers reported unauthorized BYOK use.

**Vendor response:** Incident Nov 25, discovered Nov 26. ~550 easyRoute53 users alerted initially; integration temporarily disabled; users told to rotate AWS keys. Nov 27: scope expanded (BYOKs, PII, billing data, SMTP passwords, easyMail hashes). Weekend: easyMail passwords moved to SHA512-CRYPT with salts. Control panel password resets triggered. Cryptocurrency payments suspended. Domain/DNS/email/SSL/hosting operations reportedly unaffected.

**Detection:** Standard class guidance — watch for anomalous AWS API key use (new IPs/regions, unusual API calls) tied to customer keys, SMTP auth failures/abuse for the legacy password file, and cracking attempts against unsalted SHA256 hashes (offline). No vendor-specific indicators in the material.

**Mitigation & patching priority:** High for easyRoute53 users: rotate AWS keys immediately (keys are exposed); treat BYOKs as compromised; reset control panel passwords; SMTP users should rotate/invalidate any legacy SMTP credentials; easyMail users should change passwords (unsalted hashes are crackable). Regulatory/PII exposure (names, addresses, phones, partial billing) may require customer notification and breach-response steps.

**Researcher's take:** This is a classic secrets-hygiene failure: a monitoring system breach cascaded into customer PII and live AWS keys. The serious residual risk is the stolen AWS keys and unsalted hashes — those persist after easyDNS's internal fixes. Bug hunter look next: easyDNS's monitoring/ops tooling attack surface, secret storage design (keys stored in control panel), and legacy SMTP credential handling — the same pattern (central secret stores + weak hashing) is the bug class, worth auditing across registrar/hosting vendors.
