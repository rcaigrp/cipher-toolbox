<!-- dive, 2026-12-17 11:09 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · PHP, 17 Dec 2026 security release (15 fixes, 5 critical)**

## What it is
PHP shipped 8.2.37, 8.3.38, 8.4.29, 8.5.14 and 8.6.1 fixing 15 vulnerabilities: 5 critical, 3 high (DoS), 7 medium (XSS, memory disclosure, path-existence disclosure, crashes). Five criticals, from the article and PHP's own wording quoted there:

| CVE | CVSS | Bug |
|---|---|---|
| CVE-2026-151113 | 9.2 (score given for this pair; not broken out individually) | Use-after-free in the **apache2handler (mod_php) SAPI**: a second PHP request starts and shuts down while an earlier request is still active; the nested shutdown frees memory and request state the first request still uses → DoS or arbitrary code execution |
| CVE-2026-150630 | 9.2 | **Invalid state in mod_php**: script keeps executing after a script included via `virtual()` or SSI was aborted; aborted include leaves shared variables and the VM stack in an invalid state → memory corruption, process memory disclosure, or code execution |
| CVE-2026-151070 | 9.3 | **mysqlnd string-escaping bypass** → SQL injection. No auth, no user interaction; requires the **gb18030** character set in escaping operations. Can change the SQL statement the app runs, including bypassing SQL-level checks such as a login query |
| CVE-2026-128988 | 9.2 | **Shell-escaping bypass with legacy charsets** → unauthenticated arbitrary command execution as the PHP/web-server user. Triggered by apps passing request-controlled data to `mail()`'s **fifth argument**, or using `escapeshellcmd()` before a shell command. No user interaction |
| CVE-2026-150691 | 9.2 | **OPcache JIT memory corruption** → RCE. Preconditions: JIT enabled (off by default), multiple PHP processes sharing one OPcache instance, and a PHP process terminated mid-compilation — the attacker cannot cause the termination directly but can ride an unrelated crash |

PHP states command execution has been **demonstrated** for CVE-2026-151113 and CVE-2026-150630. The three high-severity bugs are DoS: disk-space/inode exhaustion, CPU consumption or hitting PHP's hard memory limit, and worker threads being removed from service one at a time. No CVE IDs, CVSS or component details for the highs and mediums are in the material.

## Attack vector & preconditions
- **151113 / 150630**: network-reachable, no auth implied, but *mod_php only*, and each needs specific runtime conditions (nested request shutdown; aborted `virtual()`/SSI include). mod_php is the declining SAPI — most modern stacks run PHP-FPM/CGI — but it is still the default on many LAMP images, cPanel/DirectAdmin-style hosts and shared hosting.
- **151070**: the cleanest remote path. Unauthenticated, no interaction, purely a data-flow precondition: app must use mysqlnd escaping **and** gb18030. Impact is attacker-chosen SQL, i.e. authentication bypass, data read/write.
- **128988**: unauthenticated RCE as the web user if the app has either of the two tainted call patterns. This is the one I'd worry about most in a fleet you can't inventory quickly.
- **150691**: worst preconditions (JIT off by default, plus shared OPcache plus a crash you don't control). Treat as low probability, not low severity.
- Chainability: 151070 → DB write access → app-level persistence is the obvious chain; 128988 → web-user shell → lateral movement/creds on disk is the classic webshell chain. Nothing in the material confirms chaining or a working exploit chain.

## Who is exposed
Everyone on PHP 8.2.36 and earlier in the 8.2–8.6 branches (the article lists fixes only for those five branches — nothing is said about older branches, so 7.x/8.0/8.1 deployments are unaddressed and should be assumed unfixed). Highest-risk subsets: mod_php hosts; apps using mysqlnd with gb18030; apps calling `mail()` with a request-controlled 5th arg or `escapeshellcmd()`; shared-OPcache JIT deployments. Separately: **PHP 8.2 reaches end of security support on 31 Dec 2026 — two weeks out.**

## Exploitation status
**Unknown, and the material says nothing about it.** No public PoC, no in-the-wild exploitation, no CISA KEV entry, no NVD/CVE.org record supplied with this item. WatchTowr's Jake Knott explicitly *predicts* fast exploitation — "attackers… outrageously fast to diff the patches and try their luck" — and warns about "unvalidated, vibe-coded proof-of-concept exploits". That is forecasting, not reporting. Do not treat it as confirmed activity, and do not treat it as safe: the patch diffs are public, which is the standard 24-hour-to-weaponisation setup for a batch this large.

## Vendor / company response
Standard PHP four-week release cycle, security release published 17 Dec 2026, fixed point releases in five branches simultaneously, with per-bug technical explanations in the PHP text quoted by the article. That is good practice: the descriptions here are specific enough to let you self-assess without waiting for a PoC. Advisory URLs, the exact release timeline and any CVE publication dates are not in the material.

## Detection (class-based, not confirmed indicators)
- **Crash telemetry as a proxy for the memory bugs** — mod_php UAF and JIT corruption both show up as dying workers before/instead of as compromise:
  ```
  grep -E "exit signal (Segmentation fault|Aborted)" /var/log/httpd/error_log \
    | awk '{print $1,$2,$3}' | sort | uniq -c | sort -rn | head
  ```
  A new spike in httpd/php-fpm child segfaults on patched-but-unattended hosts is worth an incident tick.
- **Web-user spawning a shell** (catches 128988 and any follow-on RCE):
  ```yaml
  # sigma-ish, execve source
  parent.image: ["/usr/sbin/apache2", "/usr/sbin/httpd", "php-fpm"]
  process.name: ["sh", "bash", "dash", "curl", "wget", "base64"]
  user.name in (www-data, apache, nginx)  # never a login shell, never an admin
  ```
- **gb18030 exposure sweep** (hypothesis, validate before tuning): inventory connections using gb18030 / `SET NAMES gb18030`, then alert on SQL structural anomalies on those code paths — new `OR <n>=<n>` shapes, unexpected UPDATE/DELETE on auth tables, successful logins with no matching credential store hit.
- **Config sweep**: `opcache.jit` != off/tracing, and whether OPcache SHM is shared across workers.
- Memory-disclosure bugs (150630, the mediums) are essentially undetectable at the host level; patch only.

## Mitigation & patching priority
1. Patch all PHP to 8.2.37 / 8.3.38 / 8.4.29 / 8.5.14 / 8.6.1. Internet-facing first, per Knott's advice and general practice.
2. Where patching lags: **stop running mod_php** (FPM/CGI removes the SAPI for 151113 and 150630) — architecture change, not a toggle, so schedule it.
3. Grep your code for the two named patterns and fix them regardless of patch state: request data into `mail()`'s 5th parameter, and `escapeshellcmd()` on anything user-influenced. Prefer argv-array execution APIs over shell strings; don't just swap in another escape function.
4. Move gb18030 code paths to utf8mb4 and prepared statements — the escaping layer is the bug, prepared statements remove the class.
5. Turn off OPcache JIT unless you have measured a need; avoid shared OPcache + JIT.
6. For the DoS highs: inode/disk quotas and monitoring on PHP temp and session dirs; alert on worker-count decay.
7. **Plan off 8.2 now** — EOL 31 Dec 2026 means the 8.2.x line stops receiving fixes.

## Researcher's take
The headline "five criticals" overstates exposure somewhat: two are mod_php-only with awkward preconditions, and one needs JIT plus a crash you don't control. But the two that matter are **128988 (unauthenticated RCE via two extremely common code patterns)** and **151070 (unauthenticated SQLi via a charset)**, and those need no exotic runtime state — just ordinary app code. Real risk is high, and the exploitation race Knott describes is plausible even though nothing is confirmed.

Where I'd hunt next, by bug class:
- **Charset/escaping-boundary mismatches** are the recurring PHP family. Same design mistake, other places: other legacy charsets beyond gb18030, `escapeshellarg()` and friends, other escaping/filter paths in the drivers and string layer. One confirmed bypass in mysqlnd is a strong prior that sibling code paths have the same class of bug.
- **VM/lifecycle state confusion around aborts.** 151113 and 150630 are the same idea from two directions: request state outliving its owner. The variant space is every other abort route — client disconnects, `max_execution_time`, exceptions inside includes, shutdown-function ordering — and possibly other SAPIs. That's a fuzzable surface, and it's where a bug bounty on PHP would pay.
- **The 3 highs are under-described in reporting.** Disk/inode exhaustion in PHP usually means temp-file or session-file handling; thread-by-thread worker loss suggests a resource leak with a slow exhaustion curve. Those are the bugs I'd expect someone to have already found and not reported — worth diffing.

Negative-day action for teams that can't patch this week: run the code-pattern greps and the `opcache.jit` sweep today, put mod_php hosts and any gb18030 app behind stricter WAF rules for SQLi/shell metacharacters, and raise web-worker crash alerting. Then diff the PHP commit range for these five CVEs the moment the technical notes land — the diff tells you the exact function names, which is more useful than any PoC.
