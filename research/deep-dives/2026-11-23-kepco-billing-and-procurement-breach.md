<!-- dive, 2026-11-23 13:27 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · KEPCO billing and procurement breach**

**What it is**

KEPCO confirmed unauthorized access to its KEPCO ON billing platform and SRM procurement system on Nov 20. Reported exposure affects more than 1.5 million people. The disclosed scope concerns business IT and personal data. The material provides no evidence of power operations being affected.

**Attack vector & preconditions**

Initial access, network entry point, authentication requirements, user interaction, and any movement between systems are unknown. KEPCO blocked external IP access during containment. That action does not establish how the actor got in. KEPCO cited AI without explaining its role, so AI involvement remains unverified.

**Who is exposed**

- **650,487 KEPCO ON customers.** Names, ID information, contact and address details, bank account and card details, and electricity billing information.
- **426,827 company representatives.** Names, ID information, email addresses, and company addresses.
- **442,934 KEPCO employees.** Names, affiliations, employee IDs, email addresses, and mobile and work phone numbers.

No affected software versions or evidence of exposure at other deployments were reported.

**Exploitation status**

Unauthorized access occurred in the wild. South Korea’s Personal Information Protection Commission confirmed that KEPCO received a data-theft claim on Nov 19. The actor using the alias Noiem also claimed supplier records and bidding and contract documents. Attribution and the additional document claims remain unverified. No CVE, public proof of concept, KEV listing, or ransomware involvement was reported.

**Vendor / company response**

KEPCO confirmed the intrusion on Nov 20, blocked access from external IP addresses, and suspended the affected services. It announced the exposure on Nov 22, is notifying affected individuals, filed a report with data protection authorities, and is coordinating with government and financial authorities to prevent fraudulent transactions. No patch or restoration timeline was reported.

**Detection**

Preserve and correlate identity, application, database audit, and egress logs for both systems. Hunt backward from the Nov 19 theft claim. Group reads and exports by account, session, and source, then compare distinct records accessed and outbound bytes against historical baselines. Prioritize bulk access by accounts that rarely export data, unusual service-account activity, and sessions that accessed both platforms. No incident-specific indicators were published in the supplied material.

**Mitigation & patching priority**

High priority for organizations handling affected records or payments. Review suspicious sessions and credentials, restrict bulk exports, and require callbacks to known contacts for changes to payment details. KEPCO should verify that the access path is closed before restoring the services. Patch priority depends on identifying a vulnerable component.

**Researcher’s take**

Billing and payment details make utility impersonation credible, while supplier and employee details make fake procurement requests easier to personalize. The root cause is open. Review shared identity and service accounts across customer and supplier portals, server-side authorization for bulk reads and exports, and whether segmentation limits access from business IT to operational networks. Prepare export alerts and payment-change verification now.
