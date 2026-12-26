<!-- dive, 2026-12-11 04:31 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Avant — ~11M records via a third-party vendor's credentials, claimed by N0n**

No CVE in this item. Nothing here is a software flaw with a patch; what was reported is an identity/credential and data-handling failure. Treat every fact below as sourced from the SecurityWeek article unless marked *unconfirmed*.

## What it is

Avant, a Chicago-based online lender offering US personal loans and credit cards through partner banks, disclosed a breach affecting **10,986,148 people** per its Oregon Justice Department filing (≈1.2M of them Texas residents, per a Texas AG filing).

- **First access recorded:** April 8, 2026, using **a third-party vendor's credentials**.
- **Detected / "first signs of an intrusion":** October 27, 2026 → roughly **202 days** between the earliest recorded access and detection. Whether access was continuous over that window or episodic is *not stated*.
- **Publicly disclosed:** December 11, 2026.
- **Data categories** (varies by individual): names, dates of birth, SSNs, phone numbers, email addresses, postal addresses, government-issued IDs, and bank account and/or routing numbers. A "limited subset" additionally had Avant-branded credit card information exposed.
- **Attractor:** Avant's notice names no attacker. The **N0n** group listed Avant on its Tor leak site on **December 2**, claims Avant refused to pay a ransom, and has published data it says was stolen. Avant's own statement on the extortion demand is *not* in the reporting.

Context from the same article: N0n surfaced in **September 2026** and has since named hundreds of alleged victims; it recently took credit for leaks affecting **JPMorgan, Visa and Mastercard**, which those companies attributed to incidents at third-party providers. That is a claim-by-the-group plus attributions-by-the-companies, not a confirmed common intrusion point.

Scale ranking per SecurityWeek: behind DentaQuest (up to 29M), ahead of Aesto Health (9.5M).

## Attack vector & preconditions

What is supported: **valid third-party vendor credentials** were used to access data stored by Avant. That is the whole of the reported access mechanism.

Unknown and worth not guessing at:
- Whether the vendor credential was legitimately issued and then **stolen** (phishing, infostealer log, credential stuffing, resold), whether the **vendor itself was compromised**, or whether the credential was **over-scoped** relative to what the vendor needed.
- Whether there was an initial foothold inside Avant, or whether the vendor access path was the only entry.
- Whether MFA was in play on that credential path, and how an access path with those rights survived ~6.7 months of use without alerting.

Preconditions for this class (standard, not specific to Avant): the vendor account must have (a) a working authentication path reachable from the internet or from a partner network, (b) read scope broad enough to cover regulated data (SSN, bank routing), and (c) no egress/velocity control that makes bulk reads conspicuous.

Chainability: once a vendor credential is in hand, the usual follow-ons are lateral movement into the tenant's own SaaS/CI tooling, access to *other* customers of the same vendor, and reuse of any secrets found in the vendor's environment. Whether that happened here is *unconfirmed*.

## Who is exposed

- **Individuals:** up to 10,986,148 people, primarily US; the data set includes SSNs plus bank account/routing numbers — i.e. material for both **tax-identity fraud** and **bank-account takeover / ACH fraud**, which are effectively permanent until the underlying accounts and IDs are reissued. Government-issued ID data raises document-forgery and SIM/re-registration risk.
- **Partner banks** originating or servicing the loans and cards: they hold downstream exposure for their own customers' data, though the article does not say bank-held records were affected.
- **Avant's vendors and any company with similar standing third-party access**: the reported path is the generic one. Any org that grants a supplier long-lived credentials into stores of SSNs or payment data is in the same structural position.

## Exploitation status

- **In the wild:** yes — intrusion access recorded from April 8, 2026, disclosed after the fact.
- **Public exploit code / PoC:** not applicable and not reported; no vulnerability is described.
- **KEV:** no CVE, so no KEV entry.
- **Ransomware / extortion:** yes, extortion-then-leak. Data allegedly published by N0n on its leak site on/after December 2. **Whether the published dump is genuine, complete, or matches the notified population is unconfirmed.**
- **No patch is relevant.** The remediation currency here is identity, egress and detection controls.

## Vendor / company response

- Avant **investigated** after signs surfaced October 27 and notified via state regulators: Oregon Justice Department filing gives the 10,986,148 figure; Texas AG filing gives ~1.2M Texas residents.
- Disclosure timing: intrusion signs October 27 → regulatory filings/notice around the December 11 report. *The exact first-notification date to individuals and to other state AGs is not in the article.*
- **Communication:** the notice is careful about scope ("varies by individual", "limited subset" for credit card data) and does **not** attribute the attack — normal practice while attribution is unresolved, and the reason the group's naming is currently the only attribution signal available.
- **Ransom:** per N0n's claim, Avant did not pay. *No confirmation from Avant in the material.*
- No credit-monitoring offer, call centre, or dedicated incident page is mentioned in the article — *unknown whether these exist*.

## Detection

All of this is standard practice for the **stolen-vendor-credential + bulk-regulated-data-read** class; none of it is Avant-specific intelligence.

Identity logs are the primary source, not network IDS:
- **Vendor/service-principal baseline.** For every non-human account, keep a rolling 30-day baseline of source IPs, ASNs, geographies, user agents and calling hours. Alert on *first-seen* ASN or country, and on any privileged read from a path never used before.
- **Scope-creep detection.** Compare each service principal's actual object/table reads against the set it has ever been entitled to read. A vendor account touching tables outside its own integration's normal footprint is the single highest-signal query here.
- **Velocity / bulk-read alarms.** Rows or objects returned per session, and cumulative records per principal per day, at p99. SSN/DOB/routing-number tables should be instrumented separately from everything else.
- **Egress.** Bytes outbound to destinations not in the tenant's allowlist, especially long-lived low-and-slow transfers after a long quiet period.
- **Deception.** Honey records with clearly-marked synthetic SSNs and routing numbers planted in the data store: any use of a canary value is an unambiguous alert and costs nothing to run.
- **External signal.** Have a monitoring service watch N0n's leak site and paste/Tor channels for your domains, brand and record-format patterns. Do the same for *your customers'* data if you are a vendor — you may be the party that gets named before your customers do.

## Mitigation & patching priority

There is no patch. Priority order for the control class:

1. **Inventory and cut standing third-party access.** Every external credential with read rights over SSNs, IDs or bank data: is it still needed, and is it scoped to the minimum objects? Kill or shrink the rest. This is the control whose absence is implied by a 202-day dwell on a vendor account.
2. **Make vendor credentials non-replayable.** Conditional access with IP/mTLS allowlisting, certificate-bound or workload-identity credentials instead of long-lived keys/secrets, and no interactive-capable service accounts.
3. **Instrument regulated-data tables** for volume and frequency, with alerting owned by a human, not a dashboard nobody reads.
4. **DLP/egress on bulk export paths** from the stores that hold PII.
5. **Vendor onboarding and contract terms** that require the supplier's own credential hygiene, breach notification within a defined window, and the right to be told when *their* customer is hit.
6. **For the affected-individual side** (relevant if you are Avant, a partner bank, or an adviser): assume SSN + routing number exposure until proven otherwise — fraud alerts and credit freezes at the bureaus, bank-account monitoring for unrecognised ACH/debits, and scrutiny of any reissued ID documents.

## Researcher's take

**How bad this really is.** The individual-level impact is severe and durable: SSNs with bank account and routing numbers in one bundle is the combination that funds both tax fraud and direct account drainage, and it cannot be "changed" the way a password can. What is *not* established is how much of the notified population is in the published dump, or how much of the April–October window was actually exploited rather than merely available. SecurityWeek's own ranking framing (2nd-largest 2026 breach so far per this article) is about count, not severity — 11M records of loan-application data is not automatically worse than a smaller set of medical or credential data.

The part that should worry a security team is the **pattern, not the victim**. A vendor credential with broad read rights over SSNs and routing numbers, used for ~202 days before detection, says the detection gap is in *identity and data-access telemetry*, not in perimeter tooling. The article's own comparison set makes the concentration point: N0n's recent claimed victims (JPMorgan, Visa, Mastercard) were attributed by those companies to third-party providers. Same actor, same month-scale window, same underlying control weakness across firms that do not necessarily share anything — which is the signature of a broadly exploitable supplier-access model rather than a targeted campaign.

**What a bug hunter / red teamer would look at next in this class** (bug *classes* to test for in your own or authorised environments, not claims about Avant):
- **Object-level authorisation on record APIs.** If a vendor integration endpoint can be coaxed into reading records outside its assigned account or portfolio (IDOR/BOLA on loan- or applicant-record IDs), a single leaked credential becomes a whole-database read. Test authorisation on every identifier in the request, not just the session token.
- **Over-scoped service accounts and static secrets.** Service principals with wildcard or tenant-wide read on data stores; secrets that never rotate; the same credential reused across environments.
- **Missing rate limits and pagination abuse on bulk endpoints.** Endpoints that accept unbounded page sizes or offsets, letting a valid low-privilege caller enumerate the dataset.
- **No anomaly signal on regulated tables.** If reading an SSN table looks in telemetry exactly like reading a config table, detection for this class is impossible by construction.
- **The vendor's own environment as the pivot.** Supplier credential stores, CI systems with production data access, and support tooling that can impersonate customers — the usual reason a "small" supplier becomes 11M records.

**Still unknown, do not let anyone fill these in for you:** the exact initial access method for the credential; whether the vendor was itself breached; total exfiltration volume; whether the leak-site sample is authentic; whether other state filings and individual notices are complete; whether a ransom was actually demanded of and declined by Avant.

---
