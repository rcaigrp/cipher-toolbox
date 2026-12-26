<!-- dive, 2026-12-17 07:25 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · NemesIIS — unauthenticated RCE in classic ASP.NET on IIS (article cites CVE-2026-142748)**

*Sourcing note up front: the CVE ID appears only in this sponsored ThreatLocker article. No NVD/CVE.org record was supplied with it, so I cannot confirm the ID mapping, a CVSS score, the affected-version list, KEV status, or whether a public PoC exists. Everything below attributed to "ThreatLocker" or "Huntress" is their reporting, not independently verified — and the piece is vendor content marketing for ThreatLocker's allowlisting/Ringfencing, so treat the conclusions as vendor telemetry, not neutral research.*

## What it is
Per the article: a **critical, unauthenticated RCE in classic ASP.NET on the .NET Framework when hosted on IIS**. An attacker runs code on the server **without signing in**. Microsoft shipped a fix **December 8**; ThreatLocker's first technical report was **December 9**. That is a very short vendor-to-public-report window, and the activity went from "recon" to "encryption attempt" inside about a day of first exposure.

The operationally novel part is not the RCE. It is the **ASP.NET machine key theft**. ASP.NET machine keys protect application data (viewstate MACs/encryption, forms auth tokens). Keys exfiltrated during the exposure window give an attacker a **way back in after the server is patched** — patching the entry point does not invalidate a stolen signing key. Microsoft guidance cited in the article calls for **replacing machine keys when compromise is suspected**.

## Attack vector & preconditions
- **Network:** remote, unauthenticated, against an IIS site running classic ASP.NET. No user interaction.
- **Precondition:** the app pool/site must be classic .NET Framework ASP.NET (not .NET Core/5+ isolated-mode), and reachable.
- **Chainable with:**
  - **Isolate-then-restore workflows** — Huntress (Dec 12) saw ransomware *after* hosts were isolated and later returned to service, on **Windows Server 2012 R2** boxes that were out of support and had no NemesIIS fix. Isolation was reverted, exposure was restored, the second entry succeeded.
  - **Machine key theft → post-patch persistence.** The cleanest "patch green, incident open" failure mode in this class.
  - **Backup/older-image restores** — re-imports the vulnerable build *and* potentially the stolen keys/config.
  - **Legacy out-of-support platforms** where no fix will ever ship; the exposure is permanent unless you take the box off the internet.

## Who is exposed
Classic ASP.NET on .NET Framework under IIS. The article's warning is the useful one: **old applications that don't appear in your public website inventory**, plus **hosting providers and MSPs** whose maintenance windows you assumed covered your app. Windows Server 2012 R2 is named as where ransomware followed exploitation. **Unknown from this material:** exact .NET Framework and IIS version ranges, and whether .NET Framework on supported Windows (2016/2019/2022) is affected — do not assume only EOL platforms are in scope.

## Exploitation status
- **In the wild: yes, per ThreatLocker and Huntress.** Escalation from reconnaissance (Dec 9 onward) to ransomware deployment is documented; also reported: attempts to steal ASP.NET machine keys and other secrets.
- One documented case: **~22 hours** from first exploitation signs to an attempted encryption of that server. Encryption did **not** spread laterally in that case — but on a customer portal or critical internal app, one machine is already a business outage.
- **Public PoC: not stated in the material. KEV listing: not stated. Attributed threat actors: none named.** Don't let anyone in your IR call this "no known exploits" — absence of evidence here is absence of reporting.
- Ransomware seen on a **limited number of cases**, per Huntress, on unpatched 2012 R2 hosts.

## Vendor / company response
- **Microsoft:** fix released **Dec 8** (per article). The article also names a **separate Dec 10 emergency (out-of-band) Windows update for another IIS flaw, CVE-2026-105519** — details, severity and mapping are not in the material; verify against MSRC before acting on it. Two IIS issues patched, one of them out-of-band, in three days, is itself a signal that IIS request-handling code is under active firefighting.
- **Microsoft guidance cited:** replace ASP.NET machine keys where compromise is suspected.
- **Sophos:** investigated and found **seven IIS servers with the NemesIIS update installed but not restarted** — patch present, fix not active. The article's line: a **full restart** is required, restarting IIS alone is not enough.
- **ThreatLocker:** published the first technical report Dec 9; CEO Danny Jenkins to The Register: *"If you're exploitable now, you may not see immediate damage"* — attackers can plant a return path without disrupting service.

## Detection
The article gives **no IOCs**. What follows is standard for unauthenticated RCE in a web app plus the machine-key twist. Treat as hypotheses to run, not indicators.

1. **Patch-state truth, not patch-state claims.** Inventory every IIS host: is the Dec 8 .NET Framework update installed **and** is a reboot pending? Windows surfaces this as pending-reboot/reboot-pending state; a compliance dashboard reading "installed" is exactly the Sophos failure. **Priority query: internet-facing IIS hosts with pending reboot after Dec 8.**
2. **Web tier → tooling.** Process telemetry for `w3wp.exe` (and any IIS worker) spawning `cmd.exe`, `powershell.exe`, `csc.exe`, `msbuild.exe`, `installutil.exe`, `rundll32.exe`, `regsvr32.exe`, `certutil.exe`, `bitsadmin.exe`, `schtasks.exe`, `net.exe`, `whoami`, `systeminfo`, `vssadmin`. Any of these from a worker process is anomalous.
3. **Exposure-window triage.** Pick the first suspicious request timestamp, then walk forward **24–72 hours** through IIS logs (`%SystemDrive%\inetpub\logs\LogFiles`), EDR and netflow. The article's 22-hour recon→encrypt gap means your hunt window should start at hour 0, not hour 30.
4. **IIS log patterns:** long/high-entropy query strings or POST bodies to `.aspx` endpoints, requests to endpoints not normally called, unusual user agents, 500s from one IP followed by 200s from another, repeated access to `web.config`-adjacent paths and to `/bin`.
5. **Filesystem drift (highest yield for this bug class):** new/modified files under `bin/`, new `.ashx`/`.aspx`/`.asmx`, changes to `Global.asax`, new virtual directories or app pools, and **`<machineKey>` changes in `web.config`** — an attacker-set key is persistence.
6. **Secret access:** any process reading `web.config`, appsettings, or connection-string stores from a web server; outbound from the web tier to unfamiliar destinations.

## Mitigation & patching priority
**P1 — today:**
1. Identify internet-facing IIS running classic ASP.NET. Include shadow apps and anything the website inventory doesn't list. **Get written confirmation from hosting providers/MSPs** that *your* app was updated — assume their window missed it.
2. Install the applicable **Dec 8 .NET Framework update, then fully reboot, then verify the fix is active.** Not `iisreset`. Not "SCCM reports success."
3. **Do not return isolated servers to the internet** if they still lack the fix. Huntress's ransomware cases were precisely these.
4. **Rotate ASP.NET machine keys** (and other app secrets) on any exposed host you cannot vouch for. A patched server is not a clean server.
5. Apply the same checks to hosts **restored from backups or older images**.

**P2:** where no fix exists, take the service off the public internet and migrate to a supported platform; if it's business-essential, stand up an alternate access path rather than re-exposing the box. Investigate the **Dec 10 emergency update for CVE-2026-105519** with MSRC as the authority.

**P3 — class-wide hardening:** application allowlisting plus execution/network restrictions on `w3wp.exe` (ThreatLocker Ringfencing is their pitch; the control is vendor-neutral). IIS needs to run *its* app, not launch every binary on the box or reach every subnet. This doesn't fix the RCE — it caps what a trusted-process compromise can do.

## Researcher's take
The RCE itself is routine: unauthenticated, worm-adjacent, ~22 hours to monetization. What makes this worth a team's afternoon is the **restoration and patch-activation gap**, not the exploit. Three failure modes compounded: patch installed but not rebooted (fix inert), host isolated then handed back to the internet (exposure restored), and secrets stolen during the window (patch irrelevant). Each one is a process defect that will recur on the next IIS bug — and the two out-of-band IIS patches in three days say the next one is likely.

The bug class to think in: **unauthenticated request-handling flaws in legacy Microsoft web stacks, where the framework's own cryptographic material becomes the persistence mechanism.** That combination — old code, out-of-support hosts, keys you never rotate — is why "we patched it" keeps being false.

What I'd look at next, as a hunter:
- **Machine key lifecycle as an attack surface.** Who rotates `<machineKey>`, when, and does rotation invalidate stolen tokens? Most orgs can't answer. If a stolen key lets an attacker forge valid authenticated sessions indefinitely, that's a design weakness independent of this CVE.
- **Variant analysis across the same deserialization/request-parsing surface.** Classic ASP.NET has had a long line of viewstate/handler flaws. Any similar parser-level bug elsewhere in IIS-adjacent Microsoft components is a plausible sibling.
- **Whether the exposure window is even logged.** If your IIS log retention is shorter than your patch-verification cycle, you cannot do the investigation ThreatLocker says is mandatory. That's a fixable negative-day gap.
- **Inventory truth for classic ASP.NET apps.** If shadow apps aren't in the inventory, the CVE scan will not flag them. The patch is only as good as the asset list.

**Still unknown:** CVSS score, precise affected versions, whether an exploit is public, KEV status, actor attribution, how many hosts are affected, and the details of CVE-2026-105519. Pull the MSRC/December Patch Tuesday advisory before briefing anyone on scores.
