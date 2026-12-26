<!-- dive, 2026-12-09 03:31 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Emperador ransomware / SystemKiller (BYOVD AV-killer, no CVE)**

Source: BleepingComputer, 9 Dec 2026 (Bill Toulas), summarising Symantec Threat Hunter Team research. No CVE ID exists for this item in the material provided — it is a *tooling/technique* item, not a product vulnerability, so there is no CVSS, no affected-version matrix and no patch.

## What it is

- **Emperador**: a ransomware-as-a-service operation active since at least August (2026), with 63 victims listed on its data-leak site per the reporting. Self-described as an "apolitical modern RaaS group".
- **SystemKiller**: a custom BYOVD ("bring your own vulnerable driver") tool, described by Symantec as a modified, extended fork of the **open-source** tool **DefenderKiller**. It loads a **legitimate Microsoft-signed kernel driver, `KSLDriver.sys`**, to get kernel-mode access, then kills a hardcoded list of security processes and re-kills them **every 5 seconds** so agents cannot restart.
- Target list: **1,210 hashed process names**, of which Symantec identified **138**, covering products from **at least 30 vendors** — Microsoft, CrowdStrike, SentinelOne, Sophos, ESET, Kaspersky, McAfee, Trend Micro, Bitdefender.
- Payload: Rust-based encryptor, **ChaCha20 with a hardcoded 32-byte key** plus a per-file random nonce, **Windows and Linux builds**, "full" and "partial" modes. Also disables backups, shadow copies, Safe Mode, Task Manager and Registry Editor; terminates database, backup and Exchange services; encrypts network shares. Double extortion: leak-site threat + Bitcoin/Monero demand.
- **AI angle**: Symantec saw rapid iterative script revisions consistent with AI-assisted development but **found no conclusive evidence** of AI use.

## Attack vector & preconditions

Not an initial-access vector. It is a **post-exploitation anti-defence stage**. Class reasoning (not stated in the article): loading and operating a kernel driver requires elevated privileges on the host, so the attacker already has admin or SYSTEM. No user interaction and no network exploit is involved at this stage.

Observed chain in the wild: breach of a **financial services company** → pivot to a **"high-tech manufacturer" in the same corporate group** → encryptor deployed at both. The lesson is not the driver, it is **shared identity and flat trust inside a corporate group**. Full kill chain: access → privilege/credential abuse → drop signed-driver tool → blind the EDR → destroy backups/shadow copies → stop DB/Exchange/backup services → encrypt local, shares, and (via the Linux build) Linux hosts.

## Who is exposed

- Anywhere protection depends on **user-mode security processes that can be terminated**. The "30 vendors" figure is a floor — Symantec only identified 138 of 1,210 names, so assume your specific EDR/AV may be on the unidentified remainder.
- Highest-value hosts: Windows file servers with open shares, **Exchange, database and backup hosts** (explicitly targeted by name), and **Linux file servers** (a Linux build exists — most EDR-evasion tooling is Windows-centric, so this path is likely under-monitored).
- Exposure is amplified where: memory integrity/HVCI is not enforced, driver blocklist coverage is unknown or absent, EDR tamper protection is off or admin-unprotected, local admin is standing/widespread, and backups are reachable and credentialed from the domain.

## Exploitation status

- **In the wild: confirmed.** Used in **at least three Emperador attacks**, first-party Symantec telemetry. Symantec states it had **not** previously seen the tool in its telemetry nor in public reporting → this is a newly documented tool, not a long-standing one.
- **Public tooling: partially.** The parent, DefenderKiller, is described as **open source**, so the underlying technique is publicly available and forkable. SystemKiller itself is custom and, per Symantec, not previously publicly documented. **No SystemKiller sample, hash or download is referenced in this material.**
- **No CVE, no CVSS, no KEV evidence** in the item. Do not expect a patch cycle here.
- It is the payload stage of an **active, revenue-generating ransomware operation**, which is what makes this high priority rather than academic.

## Vendor / company response

- **Symantec** is the only vendor acting in the material: it published the analysis and **a list of IoCs** extracted from observed attacks. Get the actual indicator values from the Symantec report, not from this article — the article names only the driver (`KSLDriver.sys`) and the tool (`SystemKiller`).
- **Microsoft: no response in the material**, despite `KSLDriver.sys` being a Microsoft-signed driver. Whether it is on Microsoft's vulnerable-driver blocklist is **not stated** — treat that as an open question to verify locally, and assume "not blocklisted" until proven otherwise.
- **No advisory or statement** from any of the named AV/EDR vendors appears in the material.
- **Timeline** is thin: "at least three attacks", "active since at least August", one unnamed recent incident. No disclosure timeline, no report date, no victim confirmation from the financial-services firm or the manufacturer.
- The **Nestlé** claim is a group claim only; the same feed carries a headline that Nestlé is investigating an attack *claimed by two hacking groups*. Treat as unverified.

## Detection

Facts from the article that translate directly into signals:

1. **Kernel driver load** of `KSLDriver.sys`, or any unexpected Microsoft-signed driver load. Audit driver image-load events on servers, not just workstations.
2. **Repeated burst terminations of many security processes within seconds** — the 5-second re-kill loop is loud if you look at process-termination volume per host. Any host killing 5+ AV/EDR processes in a minute is a P1, not a tune-out.
3. **Agent goes offline and does not come back cleanly** — EDR console gap, missing heartbeat, then re-registration. Alert on *absence* of telemetry as a first-class event; cloud-side detection survives a killed local agent.
4. **The hashed target list is a stable fingerprint.** Even if the binary is recompiled or renamed, a 1,210-entry name-hash list won't change. Once you obtain a sample, that list is a durable hunting/YARA seed. (Values not in this article.)
5. Class-standard, no invention needed: SCM service-stop/crash events for AV/EDR and Exchange/DB/backup services outside maintenance windows; shadow-copy deletion and boot-configuration changes removing Safe Mode; policies disabling Task Manager / Registry Editor; backup jobs failing authentication or backup hosts losing connectivity; mass file renames across SMB shares (canary/honey files on shares are the cheapest early warning here).

Template query sketch (field names vary by telemetry — adapt to your EDR/SIEM):

```
// Security-process termination burst
host | where EventType == "process_terminate"
    | where ProcName =~ regex "(?i)(av|defender|cs|sentinel|sophos|eset|kaspersky|mcafee|trend|bitdefender)"
    | summarize kills = dcount(ProcName), first = min(Time), last = max(Time) by Host
    | where kills >= 5 and (last - first) < 5m
```

Plus: any `ImageLoad` of a kernel driver whose signer is valid but which is not in your approved-driver inventory.

## Mitigation & patching priority

There is nothing to patch. Priority is configuration and coverage — all pre-infection controls:

1. **Enforce memory integrity/HVCI and the Microsoft vulnerable-driver blocklist** on endpoints *and* servers; audit which signed third-party drivers are actually loaded. This kills the entire BYOVD class, not just SystemKiller.
2. **Turn on and protect EDR tamper/self-defence**; require authentication for tamper changes; remove standing local admin (LAPS or equivalent), restrict interactive logon to servers.
3. **Application control in kernel mode / driver allow-listing** where you can deploy it.
4. **Backups must be unreachable from the compromised host**: immutable/offline copies, separate credentials, not domain-joined, restore-tested. The encryptor explicitly disables backups and shadow copies.
5. **Segment inside the corporate group.** The finance→manufacturer pivot is the most important fact in this report. Restrict SMB and admin paths between subsidiaries; audit shared service accounts and group memberships.
6. **Canary files on file shares** to catch the encryption phase before mass modification.
7. **IR planning assumption**: once SystemKiller runs, endpoint telemetry is gone. Detect and contain from network, identity and cloud telemetry.

## Researcher's take

High real-world risk, but not because of a novel exploit — because it is a **new, signed-driver-backed EDR killer in the hands of a young but operationally competent RaaS**. The tool is a fork of public code; the barrier to reuse is low, so expect clones and rebrands within weeks. Defend the behaviour, not the name.

What a bug hunter / variant analyst would chase next, all class-level:

- **The hash-list construction.** 138 of 1,210 entries trivially identified suggests a weak or reversible hash over process names. Reversing it yields the complete evasion target list — a free map of which products the group is built to blind, and a durable detection seed independent of binary churn.
- **The hardcoded 32-byte ChaCha20 key.** A recoverable-key design flaw. One sample potentially yields a decryptor for every victim of that build. Worth checking whether later variants rotate keys — if they don't, that's a free recovery path (note the leak threat still stands regardless).
- **Which signed driver, and why it's still usable.** The interesting question is not "which CVE" but "which legitimate Microsoft-signed driver still exposes a kernel primitive, and is it blocklisted". Any such driver is a variant target and will be repackaged by other groups. Track new signed-but-abusable drivers as a class.
- **The Linux build.** Cross-platform encryptors with mostly-Windows detection coverage is a gap; Linux file servers deserve the same hunting rules.
- **The AI signal is weak but the implication is real.** Symantec's evidence is "rapid iterative script revisions", not proof. Either way, script/tool churn is accelerating — the defensive answer is behavioural detection and hardening, which don't rot with each rebuild.

Scepticism markers: "fastest encryptor in the world, 103.47s/100,000 files" is an affiliate marketing claim, not a measurement, and a hardcoded key is not a speed innovation. The CIS-country exclusion and "different nationalities" manifesto are self-reported; the exclusion is a weak origin signal, not evidence. Victim counts come from the group's leak site as relayed.

**Unknown / not covered here:** initial access vector in the Emperador breaches; whether `KSLDriver.sys` is on any vendor blocklist; SystemKiller file hashes; the other ~1,072 target hashes; whether the two victim organisations confirmed the incidents; any response from Microsoft or the named AV vendors; the contents of Symantec's IoC list. A related headline in the same feed ("UK announces ransomware payment ban for public sector orgs") was not reviewed and is not relied on.

---
