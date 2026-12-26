<!-- dive, 2026-12-09 07:33 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Unbound 1.26.3 — one release, eleven CVEs, two of them rated CRITICAL for code execution in the DNS-over-QUIC path (lead: CVE-2026-133557)**

## What it is

NLnet Labs shipped **Unbound 1.26.3** on 2026-12-09 as a security release fixing **eleven** advisories, announced on oss-security by Yorgos Thessalonikefs (email dated Wed, 9 Dec 2026 12:11:23 +0100) and linked to the vendor's advisory page. This is a **patched, same-day-disclosed** release — not a live unpatched zero-day.

Severities below are **NLnet Labs' own labels**, not CVSS. No CVSS score or vector for any of these appears in the material I have.

| CVE | Vendor severity | Short description (vendor wording) |
|---|---|---|
| CVE-2026-133557 | CRITICAL | Possible arbitrary code execution via the DoQ acknowledgment callback |
| CVE-2026-133569 | CRITICAL | Possible arbitrary code execution when jostling a DNS-over-QUIC stream |
| CVE-2026-129515 | HIGH | Crash on empty CNAME RRset on ANY and RRSIG queries |
| CVE-2026-131913 | HIGH | CONNECTION_CLOSE with empty reason crashes the DoQ logging path at verbosity 3+ |
| CVE-2026-129554 | MEDIUM | Heap use-after-free when a client query over a stream transport is jostled out |
| CVE-2026-133572 | MEDIUM | Leak of uninitialized heap memory on the cleartext error path of DNSCrypt processing |
| CVE-2026-134904 | MEDIUM | Crash combining fast_reload, respip and tags |
| CVE-2026-134909 | MEDIUM | Race condition on TCP outbound traffic → DoS |
| CVE-2026-134918 | MEDIUM | Crash combining fast_reload and logically malformed configuration |
| CVE-2026-137154 | MEDIUM | DoS with tcp-connection-limit |
| CVE-2026-134912 | LOW | Case-sensitive DNS64 PTR comparison can partially deny synthesis |

I have an **official CVE.org record only for CVE-2026-133557** (published 2026-12-09, NLnet Labs Unbound, not in NVD yet). The other ten are from the vendor's list; I can't confirm their record status or affected ranges from what I was given.

**CVE-2026-133557 mechanics (from the CVE record):** in **1.22.0 up to and including 1.26.2**, the DoQ **client answer buffer** is freed when Unbound acknowledges the buffer's content length, but Unbound doesn't account for **2 extra bytes (the 2-byte length prefix)** — so memory is freed too early. The DoQ library still references those last 2 bytes and may use them for **retransmission**. Retransmitting freed/reused heap memory can disclose **heap contents and process/library addresses**, which the record says enables arbitrary code execution.

## Attack vector & preconditions

- **Network-reachable, no credentials, no user interaction** — Unbound is a recursive resolver; queriers are anonymous by design. That framing is safe for the crash/DoS bugs (129515, 131913, 134909, 137154).
- **For the two CRITICALs, the reachability precondition is *not fully visible*.** The CVE record for 133557 ends mid-sentence: *"This vulnerability needs Unbound to be …"*. I won't guess the rest. What is clear is that the buggy buffer is on the **DoQ client** side — i.e. Unbound acting as a DoQ client — so exposure plausibly depends on whether DoQ client use is configured (e.g. DoQ upstreams) versus the feature simply being compiled in and unused. **Verify in your own config and read the full record before assuming worst case.**
- **Chaining:** 133572 (uninitialized heap memory disclosure on the DNSCrypt cleartext error path) is exactly the ASLR-defeating primitive you pair with a UAF/early-free bug. 133557 itself is described as leaking heap + library addresses, i.e. the infoleak and the code-exec step are in the same primitive. That's a realistic full-chain shape for a resolver RCE.
- **Config-triggered bugs** (134904, 134918) are operator-reachable, not attacker-reachable: `fast_reload` is common in production (reload-on-config-change), so these bite you during a normal reload.

## Who is exposed

- **Version range confirmed by the official record: 1.22.0 – 1.26.2** (for 133557). Fixed in **1.26.3**. Ranges for the other ten are not in my material; assume the same window until confirmed.
- Unbound is a validating, recursive, caching resolver widely used as the system/local resolver on Linux and BSD distros, inside DNS appliances and firewall/router stacks, and by organisations running private recursive infrastructure. Anything on 1.22.0+ is in scope; anything older is out of the stated range but unpatched for whatever else exists.
- **Feature gating is the key triage question:** DoQ client usage (133557, 133569, 131913), DNSCrypt (133572), stream transports/TCP (129554, 134909, 137154), `fast_reload`+respip/tags (134904, 134918), DNS64 (134912). Grep your `unbound.conf` for `doq`, `doip`, `doqt`, `dnscrypt`, `fast_reload`, `respip`, `tcp-connection-limit` to scope which of the eleven actually apply to you.

## Exploitation status

**Nothing in the supplied material indicates in-the-wild exploitation, a public PoC, a CISA KEV listing, or ransomware use.** Treat exploitation status as **unknown**, not as "safe". Note the disclosure was same-day-with-patch, so the exposure window for anyone who patches promptly is short; the real risk is distro/appliance packaging lag.

## Vendor / company response

Good hygiene, and worth copying:

- Single bundled **security release (1.26.3)** with all fixes, published **the same day** as the announcement (Dec 9).
- Public announcement on the NLnet Labs community forum, oss-security post **PGP-signed** by an NLnet Labs staff member, and a consolidated advisory page at `nlnetlabs.nl/projects/unbound/security-advisories/`.
- CVE records filed under the vendor's own CNA (NLnet Labs Unbound), so descriptions/severity come from the vendor. CVE.org record live 2026-12-09; NVD enrichment pending.
- **Not in the material:** researcher credits, whether any of these came from external reports or internal fuzzing, per-CVE advisory pages, CVSS scores, or any stated workaround. Don't cite workarounds as vendor guidance — the ones below are mine.

## Detection (class-standard for a memory-safety/DoS cluster in a resolver; nothing here is a vendor-supplied IOC)

- **Inventory first:** package/build version on every host running Unbound. Don't rely on remote banners — assume you can't fingerprint resolver versions from the wire, and sweep with your asset/SCCM/pkg tooling instead.
- **Crash telemetry, which is your best signal for nine of the eleven:** systemd unit restart counts (`systemctl show unbound -p NRestarts`), `journalctl -u unbound` for signal/abort lines, core-dump collectors, watchdog alerts, and abrupt drops in resolver availability or spikes in SERVFAIL/timeout rates from clients.
- **Log-level audit:** find any host running `log_level 3` or higher — 131913 only triggers at verbosity ≥3, and debug logging on an internet-facing resolver is also a DoS/IOC problem in its own right.
- **Transport audit:** any QUIC traffic to/from your resolvers when you don't use DoQ; any DNSCrypt usage you didn't knowingly enable.
- **Memory-abuse behaviour (generic, no Unbound-specific signatures):** in a hardened deployment, watch for the resolver process being restarted repeatedly by a single querier pattern, and for anomalous retransmission volume toward upstreams — 133557's primitive is literally "retransmit from freed memory".
- I'm **not** providing detection strings, YARA/Sigma rules or packet signatures for these: the material contains none, and I won't invent match patterns for a bug I only have a prose description of.

## Mitigation & patching priority

1. **Patch to 1.26.3 now.** For distro-packaged Unbound, track your distro's security tracker — upstream 1.26.3 landing does not mean your `unbound` package is patched. RHEL/Debian/Ubuntu/SUSE/opnsense-style appliances typically lag; that lag *is* your exposure window.
2. **Compensating control if you can't patch today (my inference from the described triggers, not vendor guidance):** disable DoQ client functionality (remove DoQ upstreams/listeners) to take the two CRITICALs off the table; keep `log_level` below 3 to avoid 131913; avoid `fast_reload` if you run respip+tags or hand-maintained configs.
3. **Restart after upgrade** — several of these are in long-lived stream/connection state; a config reload alone may not retire the old code path in a hot-restart setup.
4. **Class-wide hardening (applies regardless of this CVE set):** dedicated unprivileged user, chroot/jail, systemd sandboxing, seccomp filter, no unnecessary inbound listeners, and resolver isolation/segmentation so a compromised resolver isn't a trusted pivot into internal DNS. A resolver RCE hands an attacker an internal, often allow-listed DNS position — internal recon, cache poisoning, and bypass of DNS-based filtering all get easier from there.
5. **Post-patch verification:** confirm 1.26.3 on every host, and check restart counts for 48h to catch the pre-patch crashes you may have already absorbed.

## Researcher's take

Eleven CVEs in one release, spanning wire parsing, stream transports, DNSCrypt, TCP framing, reload paths, resource limits and DNS64 semantics, is the signature of **systematic coverage-guided fuzzing plus config-combination testing**, not a pile of one-off reports. The vendor found and fixed them itself and shipped same-day — that's the healthy version of this story and I'd rate it as a **patch-now, don't-panic** item, with priority driven entirely by whether you use DoQ client features.

What I'd look at next, in bug-class terms:

- **The "jostle"/cancel/evict path in stream transports.** Two of eleven (133569 CRITICAL, 129554 MEDIUM) sit there. Cancelling or displacing an in-flight query is where buffer ownership gets ambiguous, and the vendor had to rate the same code path two different severities — that reads like the fix wasn't uniformly obvious. Expect variants in DoT and any other multiplexed transport.
- **Two-byte length-prefix framing everywhere.** 133557 is an application/library lifetime mismatch over a length prefix. DNS wire framing over TCP, DNSCrypt frames, and DoQ all use length-prefixed messages. Any place Unbound truncates, re-frames, or hands a buffer to a third-party QUIC/DoQ library and then frees it on its own accounting is a candidate for the same off-by-prefix class.
- **Third-party library boundary ownership.** The CRITICALs both involve Unbound's buffer semantics vs. an external QUIC implementation's expectations. That boundary is where API contracts get assumed rather than verified — worth reading how the DoQ client manages buffer lifetimes post-fix.
- **Error and cleanup paths under resource limits.** 131913 (empty CONNECTION_CLOSE reason), 134909 (TCP outbound race), 137154 (tcp-connection-limit), 133572 (cleartext error path) are all "what happens on the failure branch" bugs. Fuzz the *error* injection paths, not just the happy path.
- **Config-combination matrix.** 134904 and 134918 are feature-interaction crashes. A hunter would enumerate flag combinations (`fast_reload` × `respip` × `tags` × malformed-but-parseable configs) and diff behaviour — cheap, high-yield, and it's the class most likely to still be sitting there.

**Negative-day note:** because NVD hasn't enriched yet and only one of eleven CVE records is confirmed in my material, expect scoring and range data to shift over the next days. Re-check the vendor advisory page and CVE.org before you publish internal risk ratings, and don't let anyone quote a CVSS for these until a scored record actually exists.
