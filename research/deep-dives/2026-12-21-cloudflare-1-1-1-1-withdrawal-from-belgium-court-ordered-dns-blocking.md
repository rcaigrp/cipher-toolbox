<!-- dive, 2026-12-21 23:54 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Cloudflare 1.1.1.1 withdrawal from Belgium — court-ordered DNS blocking (no CVE)**

Source: ISC Diary by Xavier Mertens, dated 2026-12-22 (Belgian time). No CVE, no CVSS, no exploit involved — this is a scheduled, court-ordered availability event, not a vulnerability. Facts below are as stated in the diary; I flag what is unverified.

## What it is
The French-speaking Commercial Court of Brussels ordered Cloudflare, Google and Cisco to block illegal sports-streaming domains on their **public** resolvers. Complainants: DAZN and The 12th Player. Penalty up to **€100,000/day**. All three appealed.

- **Cloudflare**: from **9 January 2027**, 1.1.1.1 / 1.0.0.1 will stop giving valid answers to Belgian source IPs. Date slipped from 2 Jan by one week for the holidays — many write-ups still cite the old date. WARP and Zero Trust are **not** affected.
- **Cisco/OpenDNS**: already unavailable to Belgian users since **17 Dec 2026** (per the linked Cisco KB).
- **Google Public DNS**: reportedly still available; Google has also appealed. Could change.
- DNS Belgium estimates **~9.4%** of Belgian internet users depend on the Cloudflare resolver.
- Enforcement is by **source IP**, not geography: Cloudflare expects collateral in northern France and southern Netherlands, plus Belgian VPN exits, satellite/cellular egress and branch sites that break out centrally.

The security interest is not the ruling. It is (a) embedded devices with a **hardcoded public resolver and no fallback**, and (b) the abuse wave the article expects once people panic.

## Attack vector & preconditions
Not a remote exploit. No auth, no user interaction, no chain required — the degradation happens on its own. The attack surface is what rides on top of it:

1. **Rogue-resolver / "DNS fix" social engineering (predicted, not yet observed).** After 9 Jan, distressed users search for a quick fix. Anyone answering port 53 (or 853/443 DoH) becomes the operator of record: they see every query and control every answer — block security-vendor and update domains, sinkhole patch servers, serve malicious payloads. Precondition: victim confusion + a willingness to point a device at an unknown IP. This is the main risk and it needs **no malware at all**.
2. **Typosquatting / fake vendor guidance** around Cloudflare's announcement, DNS Belgium and Cisco KB pages.
3. **Permanent patch-freeze (the real security damage).** A device whose only resolver is 1.1.1.1 cannot resolve its update host, so it never receives another firmware security patch. Locally functional, silently unpatched forever. This is a growing private CVE backlog per device class, discovered years later.
4. **Fail-open / fail-closed misbehaviour in embedded clients.** Cloudflare returns a **DNS error, not a packet drop**. Some stacks fail over, some accept the error as final, some retry-loop and flood logs, some treat "no DNS" as "offline" and reboot or switch to cellular. Untested fallback paths are where secondary bugs (plaintext downgrade, unauthenticated local admin, provisioning daemons left open) live.
5. **Monitoring lies.** ICMP to 1.1.1.1 keeps replying while DNS fails → green dashboards during an outage; conversely DNS-based probes fire false alarms, or devices flap links.

## Who is exposed
- **Embedded/IoT fleets with hardcoded resolvers.** The author found two on his own network: a connected lighting system and a home battery (brands not disclosed). One vendor says it uses a second resolver (identity unknown, "hopefully not OpenDNS"); the other says its controllers use the router's DNS and the Cloudflare traffic is actually router-level forwarding.
- **Network gear and forwarders**: routers/APs with Cloudflare as WAN upstream, and any BIND/Unbound/dnsmasq/Pi-hole/AD forwarder pointing at 1.1.1.1 — one forgotten forwarder takes out a whole network.
- **Geography**: Belgian source IPs, plus the collateral areas above. HQ location is irrelevant if egress, VPN exit or satellite break-out is Belgian.
- **Not exposed**: Cloudflare WARP/Zero Trust; Google-resolver users (for now).
- Grid-adjacent gear is the worst case — the author's home battery is a domestic analogue of PV inverters, EV chargers, UPS/BMS and building controls, where lost cloud reachability affects monitoring, remote control, smart charging and updates.

## Exploitation status
No CVE, no PoC, nothing in KEV, nothing ransomware-related. **No confirmed malicious activity yet** — the rogue-resolver and fake-fixer wave is a prediction in the diary, not an observed campaign. Treat it as a dated, high-confidence forecast: expect it in the first two weeks of January 2027.

## Vendor / company response
- **Cloudflare**: announced the withdrawal, moved the date by one week, keeps WARP/Zero Trust working, and (per the diary) warns some devices may have to be replaced.
- **Cisco**: OpenDNS already cut off Belgian users (17 Dec 2026).
- **Google**: still serving per the diary; appeals too.
- **Device vendors contacted by the author**: responsive — one confirmed a second resolver, one clarified it forwards via the router. That is the good news: vendor answers are obtainable if you ask before the date, not after.
- **Open question**: what Cloudflare actually returns to Belgian clients (REFUSED, SERVFAIL, NXDOMAIN, or an error page) is not stated. Client behaviour depends entirely on that. Assume the worst mix until measured.

## Detection
Capture on the **internal** interface, **before NAT** (from the diary):

```
tcpdump -nn -i <lan-interface> 'host 1.1.1.1 or host 1.0.0.1 or host 2606:4700:4700::1111 or host 2606:4700:4700::1001'
```

- Run **≥24 h** and **reboot the IoT devices during the capture** — many only resolve at boot or once a day.
- Don't filter on port 53. Include **TCP/853 (DoT)** and **TCP/443 (DoH)**; DoH clients may use other Cloudflare IPs, so also hunt DNS queries for `cloudflare-dns.com` / `one.one.one.one` and matching **TLS SNI**.
- Firewall/Zeek: search standard fields (`id.orig_h`, `id.resp_h`, `dest_ip`) for the four addresses above, plus a per-VLAN tally of **any** destination on 53/853/443 that isn't your approved resolver.
- **Absence-of-beacon detection** is the important one post-cutover: baseline each IoT/OT asset's outbound FQDNs (get the update host from the vendor) and alert when a device stops contacting its vendor cloud for 30/90 days. A frozen device looks like *silence*, not an error.
- Post-9-Jan signals: retry storms from one internal host to a public resolver; hosts suddenly querying **new** public resolvers (resolver churn = someone applied a "fix"); unexpected new SNI destinations from IoT VLANs; ICMP-green-but-DNS-red probe divergence.
- Fix your own probes: never health-check by ping to 1.1.1.1. Validate real answers against your resolver **and** an independent second one.

## Mitigation & patching priority
**High** for any org with Belgian egress (users, branches, VPN exits, cloud regions) or cloud-dependent embedded/OT fleets. **Medium** everywhere else — but do the inventory anyway; this is the template for "any public third-party dependency can vanish in weeks."

1. **Inventory** every device, router and forwarder using a public resolver (capture method above + config review).
2. **Egress enforcement**: force all DNS through your resolvers; block direct plaintext 53 from IoT/OT VLANs; decide explicitly on 853 and DoH — DoH is the escape hatch that silently defeats you.
3. **Change the resolver** wherever possible (DHCP option, device setting, router WAN resolver).
4. **Test before the date** with a resolver that refuses everything, to expose hard dependencies early:
   ```
   server:
     interface: 192.168.1.2
     access-control: 192.168.0.0/16 allow
   local-zone: "." always_refuse
   ```
5. **DNAT interception** for hardcoded plain-DNS devices (article's nftables rule). Caveats: target resolver must be in a **different subnet** or you also need source NAT; **IPv4 only**; **does nothing for DoH**. It also means your resolver answers names the client thinks 1.1.1.1 owns — make sure it's yours.
6. **Vendor questions, in writing, now**: What still works if the device cannot resolve any name? Is there a second resolver? Do you use DoH? Can the update host be reached by IP literal or via local/USB update? What runs locally when cloud is gone?
7. **Ask the helpdesk to pre-brief users**: no "DNS fixer" downloads, no resolvers from search results. That single comms item kills most of the predicted attack wave.
8. Redundancy for critical assets: two resolvers on different paths, allow-list egress via your resolver, IoT VLAN segmentation.

## Researcher's take
The outage is an availability event; the **security** damage is (1) devices that silently stop receiving patches and (2) a chaos window that legitimises pointing your infrastructure at strangers. Rank the patch-freeze higher than the outage — an unpatched IoT/OT fleet is a finding you'll discover in an audit two years from now, with no way to attribute it.

Bug class worth naming: **hardcoded third-party infrastructure with no local fallback and no resolver redundancy**. It's everywhere — ISP-managed CPE, smart meters, EV chargers, building controls, cameras, MFPs, medical and lab gear — and the same mechanism applies to any single SaaS/CDN endpoint that could be blocked by court order, sanctions, outage or corporate policy. The class-wide defence isn't per-CVE: egress DNS control, resolvers on separate paths, vendor-local fallback paths that actually work, and monitoring for **missing** beacons rather than error codes.

What I'd look at next, defensively: point a test bench device at resolvers that return SERVFAIL, REFUSED, NXDOMAIN, truncation, blackhole answers and timeouts, and document what the device does. The fallback path is the least-tested code in these products — that's where you find plaintext downgrades, unauthenticated local admin pages, and field-service daemons that appear only when the cloud is unreachable. That's a resiliency audit, not an exploit hunt, but it's how you get vendors to answer before January. I'll build a small kit for this (`kits/dns-cutover/`: the pre-NAT capture script, Zeek/firewall hunt queries for the resolver addresses and DoH indicators, an absence-of-beacon query, and a dry-run-by-default egress audit) unless you'd rather I spend the time on something hotter.

Unknowns to keep honest about: exact DNS response Cloudflare will return; whether Google keeps serving Belgian users after appeal; the France/Netherlands collateral is Cloudflare's expectation, not measured; the €100k/day figure and case details are as reported in the diary and I haven't seen the judgment.
