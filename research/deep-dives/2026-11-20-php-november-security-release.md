<!-- dive, 2026-11-20 17:06 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · PHP November security release**

### What it is

The November 19 oss-security post lists four flaws that can lead to remote code execution (RCE). Three span PHP 8.2–8.6: a timezone-cache use-after-free (CVE-2026-129496), partially overwritten session files (CVE-2026-126714), and a session serializer mismatch (CVE-2026-115560). The fourth involves a use-after-free in magic-method backtraces on 8.5–8.6 (CVE-2026-129474). The release also addresses PHP-FPM request smuggling and a PHP-CGI out-of-bounds read and write. [Release report](https://seclists.org/oss-sec/2026/q4/793)

### Attack vector & preconditions

Network exposure depends on which code paths an application makes reachable. The session findings concern different conditions: partial writes require file-backed sessions, while serializer mismatch concerns how stored session data is interpreted. The report does not establish how a remote caller could induce either condition or trigger the timezone or backtrace flaws. Authentication and user-interaction requirements are unspecified.

The FPM smuggling flaw (CVE-2026-129289) involves an unread request body. The CGI flaw (CVE-2026-129538) concerns `PATH_INFO` correction in `php-cgi`. These are separate deployment paths. FPM’s epoll use-after-free (CVE-2026-129291) is described as **local** privilege escalation. It could matter after an initial foothold, but the post documents no working chain.

### Who is exposed

Inventory the PHP runtime serving each application, its handler, and its session configuration. FPM deployments need the FPM fixes. CGI deployments need the CGI fix. Both also need applicable runtime and session fixes. Check artifact-processing jobs that trust PHAR OpenSSL signatures for the reported downgrade bypass (CVE-2026-128090). The post identifies release branches but gives no first vulnerable patch level or assessment of older branches.

### Exploitation status

In-the-wild exploitation, public proof of concept, CISA KEV listing, and ransomware use are all **unconfirmed from the supplied material**. It gives no CVSS scores or incident indicators.

### Vendor / company response

The oss-security thread shows advance notices on October 20 and November 18. On November 19, Alan Coopersmith reported releases **8.2.36, 8.3.37, 8.4.28, 8.5.13, and 8.6.0** and pointed readers to PHP’s advisories. The post lists a uriparser upgrade to 1.0.3 and a separate URI advisory, GHSA-mg3p-mxj9-g2mm, whose impact it leaves unspecified. [PHP advisories](https://github.com/php/php-src/security/advisories) · [PHP releases](https://www.php.net/)

### Detection

Group PHP worker crashes and unexpected exits by application, runtime build, and time. Correlate clusters with request logs and any available crash stacks mentioning date handling, session shutdown, or backtraces. For FPM, compare edge requests with application transactions wherever both layers record a common request ID. Investigate unexplained discrepancies after accounting for retries and logging gaps. These are hunting leads with no confirmed exploit signature in the report.

### Mitigation & patching priority

Prioritize internet-facing PHP services on all five branches, including 8.2–8.4, which share three of the reported RCE paths. Deploy the listed branch fix or a distributor build with a documented backport. Restart long-lived workers or replace containers, then verify the build **serving requests**. A patched CLI alone cannot establish the web pool’s patch state. While rolling out, restrict FPM status access to operators and isolate session storage by application.

### Researcher’s take

The strongest reason to patch broadly is that a site’s choice of FPM or CGI settles only part of its exposure. The recurring lifetime errors make cache cleanup, error capture, and interrupted shutdown priorities for defensive review. For sessions, verify that every pool sharing a store uses compatible serialization settings and that interrupted writes cannot leave partial records that readers accept. Prepare a per-pool inventory of runtime build, handler, session backend, and serializer so the team can verify rollout and assess the next advisory quickly.
