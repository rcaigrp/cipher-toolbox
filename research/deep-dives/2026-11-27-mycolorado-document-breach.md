<!-- dive, 2026-11-27 02:20 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · myColorado document breach**

**What it is**

Colorado’s Office of Information Technology (OIT) says intruders accessed files in myColorado’s “myCards and Documents” section. The section holds user-uploaded PDFs and photos of documents such as government IDs, vehicle registrations, and insurance cards. OIT estimates approximately 100,000 people may be affected and says no payment information was accessed. The report does not establish how many files were copied or which document types were accessed for each user. [SecurityWeek](https://www.securityweek.com/100000-potentially-impacted-by-colorado-data-breach/)

**Attack vector & preconditions**

An automated alert in OIT’s AWS environment surfaced the activity. The entry point, network or local access requirements, authentication, user interaction, and any exploit chain remain undisclosed. The alert identifies where activity was detected. The underlying bug class remains unknown. [SecurityWeek](https://www.securityweek.com/100000-potentially-impacted-by-colorado-data-breach/)

**Who is exposed**

The reported scope is users whose uploads were accessed in the official myColorado app. The app has approximately 2.1 million users overall. OIT is still matching accessed documents to individuals. No affected client versions or additional deployments were identified. [SecurityWeek](https://www.securityweek.com/100000-potentially-impacted-by-colorado-data-breach/)

**Exploitation status**

Unauthorized document access occurred in the live service. The report establishes no CVE, public proof of concept, CISA KEV listing, ransomware involvement, or actor attribution. [SecurityWeek](https://www.securityweek.com/100000-potentially-impacted-by-colorado-data-breach/)

**Company response**

OIT took the app offline last week, began investigating, and expects direct notifications to start November 27. At publication, the app remained offline with no restoration date. OIT plans security enhancements before restoration, with no specific fix or patch details disclosed. [SecurityWeek](https://www.securityweek.com/100000-potentially-impacted-by-colorado-data-breach/)

**Detection**

No incident-specific indicators or alert details were published. For comparable document stores, start with object-access audit logs where enabled, then correlate anomalous reads with application and identity logs. Group reads by principal and time window. Flag unusually high distinct-object counts, access across many users’ records, and first-seen principals, then check against expected batch jobs. Preserve the raw logs and record any gaps in object-level coverage.

**Mitigation & patching priority**

High for operators of comparable identity-document stores. Review and narrow service-role read permissions, verify per-document authorization, and alert on cross-user read bursts. Make access-scope and logging checks part of restoration. Patch prioritization depends on identifying the affected component.

**Researcher’s take**

Identity documents can support impersonation and targeted fraud even without payment data. For defensive review, trace which application and support identities can read across accounts, including through exports and background jobs. Prepare document-to-user audit mapping and a notification workflow now so responders can establish scope quickly.
