<!-- dive, 2026-12-21 04:39 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Eurostar supplier-app breach (no CVE)**

## What it is
Eurostar disclosed a customer-data breach involving an unnamed supplier app. The article says attackers hacked the app on 17 December 2026 and accessed customer data; the number affected and the data stolen are undisclosed. Eurostar said payment, passport and password information were not compromised. It said it contained the incident, began an investigation and informed impacted customers. No group has claimed responsibility and Eurostar has not attributed the breach.

The article also mentions Eurail’s separate breach, disclosed in April, involving more than 300,000 people. It does not establish a connection between the incidents.

## Attack vector & preconditions
The known route is the supplier app. How it was compromised, what access was required, whether user interaction was involved, and whether any vulnerability was exploited are unknown. Eurostar warned customers about possible phishing or scam messages referring to their journeys; this is a potential follow-on risk, not evidence that such campaigns have occurred.

## Who is exposed
Eurostar customers whose information was held in the affected supplier app. The number, data categories and affected deployments are unknown. No product versions are identified.

## Exploitation status
Customer data was accessed, according to the report. No CVE, public PoC, KEV listing, ransomware claim or attribution is identified. Whether the incident involved a software vulnerability or stolen credentials is unknown.

## Vendor / company response
Eurostar said it took immediate containment action, launched an investigation with its cybersecurity team and informed affected customers. It advised customers to avoid links or attachments in unexpected messages, check bookings through its official website or app, and contact their bank or relevant provider if they responded to a fraudulent request. The supplier, scope, specific data stolen and any supplier remediation have not been disclosed in the material.

## Detection
The article provides no indicators of compromise. For organizations using supplier applications, review identity and application audit logs for unusual sign-ins, new consent grants or tokens, unexpected locations, and atypical bulk data access. Tune alerts to the organization’s normal usage; these are general checks, not incident-specific indicators.

## Mitigation & patching priority
No patch or affected software version is identified. Follow Eurostar’s customer advice about unexpected messages. Organizations should review access to supplier apps and investigate anomalous activity; prioritize based on whether they share the affected supplier or integration, which is currently unknown.

## Researcher's take
This is a confirmed customer-data incident with important scope details still missing. The next useful disclosures would be the supplier identity, the data categories and number of customers affected, the compromise method, and whether related services were exposed. Avoid inferring a CVE or exploit chain from the available facts.
