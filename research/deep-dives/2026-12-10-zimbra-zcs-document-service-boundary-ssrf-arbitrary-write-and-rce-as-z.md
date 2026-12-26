<!-- dive, 2026-12-10 07:42 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Zimbra ZCS document-service boundary: SSRF, arbitrary write and RCE as `zimbra` (CVE-2026-93643, CVE-2026-93646, plus SSRF CVE-2026-93632 and CVE-2026-93644)**

Source: Rapid7 blog, “Breaking the Document-Service Boundary: SSRF and Remote Code Execution in Zimbra (Part 3),” dated 2026-12-10 05:13. Part 3 of four; the article says Part 4, about local privilege escalation from `zimbra` to root, is scheduled for December 17. Parts 1 and 2 covered account compromise, impersonation, mailbox access, calendar forgery, stored XSS and persistent mailbox delegation.

## What it is

Rapid7 says its assessment found more than 80 Zimbra Collaboration Suite (ZCS) vulnerabilities. This installment covers four findings in external-account and document-editing services: two SSRFs, arbitrary file writing and two independent routes to command execution as the `zimbra` OS account. Zimbra issues the editor token and decides document access; the bundled OnlyOffice DocumentServer handles conversion and editing.

| CVE | Finding | Rapid7 CVSS | Patch status stated in the article |
|---|---|---|---|
| CVE-2026-93632 | DataSource connection-test SSRF | 5.0 Medium | No public fix through 10.1.22 |
| CVE-2026-93644 | Response-readable OnlyOffice SSRF | 5.3 Medium | No public fix through 10.1.22 |
| CVE-2026-93643 | OnlyOffice arbitrary write and RCE | Anonymous: 9.8 Critical; authenticated: 8.8 High | 10.1.21 blocks the demonstrated library write; administrator-run `zmfixperms -e` restores vulnerable ownership |
| CVE-2026-93646 | Editor token accepted by DocBuilder | Anonymous: 9.8 Critical; authenticated: 8.8 High | ZCS 10.1.21 blocks the public proxy route |

## CVE-2026-93632 in detail

The connection test covers external IMAP, POP3, SMTP and CalDAV accounts. A user with normal account-options permission can supply a host, port and protocol and ask Zimbra to test the connection without saving it. The article says the handler checks that the user may modify their own options but does not restrict the destination; Zimbra connects from the mailbox server and returns success or the underlying connection error. This permits SSRF to external, private or loopback destinations. The supplied article excerpt ends during its technical discussion, so it does not establish further details about response leakage or any CalDAV redirect chain.

## Attack vector and preconditions

- The OnlyOffice flaws require an editor token. An ordinary mailbox account can obtain one for its own document; an existing public Briefcase Office document can provide a guest token without login.
- With that token, the article says an attacker can retrieve internal HTTP responses, write chosen files or run JavaScript through OnlyOffice DocBuilder. The two write paths lead to command execution as `zimbra`.
- Stored XSS can reach the same operations through a recipient’s signed-in browser.
- The public-document route depends on a public Office document already existing. The article does not say how common such shares are.

## Who is exposed

Rapid7 tested ZCS 10.1.16 and 10.1.22 Network Edition on Ubuntu 22.04. The article’s stated patch status says the two SSRFs have no public fix through 10.1.22; it does not provide full affected-version ranges. Do not infer that every version below 10.1.21 is affected from this excerpt alone.

## Exploitation status

The article says the live technical tracker contains complete analyses, PoCs and attack chains, but the tracker contents were not supplied here. The excerpt does not establish in-the-wild exploitation, CISA KEV status or ransomware activity.

## Vendor response and remaining unknowns

The stated fixes are that ZCS 10.1.21 blocks the demonstrated library write for CVE-2026-93643 and the public proxy route for CVE-2026-93646. The article says administrator-run `zmfixperms -e` restores vulnerable ownership for the former, and that neither SSRF has a public fix through 10.1.22. It does not provide a Zimbra statement, disclosure timeline, or full affected-version analysis.
