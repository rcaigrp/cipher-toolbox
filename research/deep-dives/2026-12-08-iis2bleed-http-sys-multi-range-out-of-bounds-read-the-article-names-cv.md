<!-- dive, 2026-12-08 23:32 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · IIS2Bleed — HTTP.sys multi-range out-of-bounds read (the article names CVE-2026-145705)**

*Sourcing: one source only — a The Hacker News article by Swati Khandelwal (byline Dec 09, 2026). No NVD/CVE.org record was supplied, so the CVE ID, 7.5 score, fixed-build details and exploitation status are reported by the article, not independently verified.*

## What it is

HTTP.sys is the Windows driver that answers web requests for IIS. The article says the bug occurs when it builds replies to multi-range requests over HTTP/2 or HTTP/3: if one range cannot be served, the driver drops it but keeps the old count, so the reply includes an extra part read from memory past the end of the file.

In the researchers' lab, the leaked memory included files such as `web.config`, which can contain an ASP.NET application's `machineKey`, and in one case a database password. A single request can also crash the server. The article says other Windows services using HTTP.sys to serve HTTP/2 or HTTP/3 may be affected too.

## Attack vector & preconditions

- The article describes an unauthenticated lab chain that ran commands as the site's application pool account in 39 requests in about one second.
- For that full chain, the researchers list these conditions: HTTP/2 or HTTP/3 enabled; an 8.3 short name for `web.config`; `runAllManagedModulesForAllRequests` not enabled; and a `machineKey` stored in the configuration. They describe these as default settings.
- The researchers say disabling HTTP/2 and HTTP/3 stops the over-read and crash. Blocking `~` in URLs or removing 8.3 short names closes only the `web.config` route.
- The article explains that ASP.NET uses a machineKey to protect data exchanged with browsers, including login state, and says an attacker with a valid key can forge that data and make the application run code.

## Who is exposed

- The article says the company advisory lists affected versions and fixed builds, and that installations below the fixed build for their version are affected. The table is not included in the supplied text, so the affected versions cannot be identified here.
- The Windows 11 24H2 package applies to Enterprise and Education editions. Windows Server 2016 and older releases are absent from the list; the researchers say missing versions were not examined, not cleared.
- The article does not name other affected Windows services.

## Exploitation status

- The article says Microsoft recorded no known attacks at release. The supplied text does not establish current CISA KEV status or whether researchers' exploit code is public.
- The article quotes SANS ISC describing the flaw as apparently trivially exploitable for obtaining secrets such as `web.config`, and advising administrators to patch it first.
- The researchers reported the flaw to Microsoft on November 21 and reached code execution in their lab on November 25. The article says the report was closed as a duplicate and the advisory credits six researchers with independently discovering the bug. Those details do not establish that public exploit code exists.

## Vendor response

- Microsoft fixed the flaw in security updates released the day before the article. The article does not give the explicit release date; its byline is Dec 09 and it says “yesterday.”
- Microsoft rates the information leak 7.5 out of 10 and recorded no known attacks at release. The researchers rate their full IIS attack chain 9.8.
- The researchers advise installing the update and restarting where required. If patching is not possible yet, they recommend disabling HTTP/2 and HTTP/3 in HTTP.sys, rebooting, and confirming clients fall back to HTTP/1.1. If the server was exposed before patching, they advise rotating the machineKey and passwords stored in `web.config` after closing the leak; where there are signs of exploitation, they say to treat the server as compromised and investigate.
- The article also cites earlier, unrelated attacks using publicly posted machineKeys and Microsoft's report of more than 3,000 keys exposed in public code. The supplied text says those attacks are not connected to IIS2Bleed.
