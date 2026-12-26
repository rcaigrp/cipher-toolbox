<!-- dive, 2026-12-22 12:48 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · ZDI-CAN-39723 (VMware, unpatched local privilege / boundary-crossing bug, CVSS 8.8)**

## What it is
A ZDI "upcoming" listing — a bug TrendAI ZDI bought and reported to VMware, not yet publicly disclosed and (as of today, 2026-12-22) not patched. Known facts from the material only:

- ID: ZDI-CAN-39723. Vendor: **VMware** (no product, component, or version named anywhere in the listing or the page text).
- CVSS **8.8 — AV:L/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H**. The vector and score are internally consistent (that exact combination computes to 8.70 → rounds up to 8.8), so the listing isn't a typo.
- Researcher: Nicholas Zubrisky (@NZubrisky) of TrendAI Zero Day Initiative.
- Reported 2026-12-22 ("0 days ago"); vendor deadline **2027-04-21** (a straight 120-day window).
- **No CVE id exists yet in the material.** No description, no affected versions, no PoC.

What the vector tells us, and only that: local access + low privileges + **no user interaction** + **scope changed** + full CIA. "Scope changed" means the impact crosses a security boundary the bug is not supposed to cross. In a virtualisation vendor's portfolio, the classic boundary of that shape is guest→host (or tenant→platform, or user→management plane). That is an inference from the vector, **not** a confirmed product or bug class — the listing does not say "VM escape", and it could equally be a local service/IPC escalation inside a management component.

## Attack vector & preconditions
- **Network:** no direct remote entry. An attacker must first get code execution on the target system.
- **Auth:** a low-privileged account/session is required (PR:L) — a domain user, a guest OS user, a restricted console/management role.
- **UI:** none. No phishing, no click.
- **Chainable with:** almost certainly a *stepping stone*, not a first-stage weapon. Typical chain: phishing/web-shell/credential theft → low-priv foothold → this bug → boundary escape → host/tenant-wide control. This is exactly the shape ransomware and crypto-theft groups use against virtualisation estates; nothing in the material confirms that, but the preconditions match.
- **Not chainable as:** a wormable internet-facing RCE. Do not treat it as one.

## Who is exposed
**Unknown from the material.** The listing says only "VMware" — no product line (hypervisor, desktop hypervisor, management server, workspace/endpoint product), no affected versions, no fixed builds. Any statement about "ESXi x.y" or "vCenter z" here would be invention. Typical deployments at risk cannot be scoped until the product is named; the practical exposure set is "whatever VMware software runs where you have untrusted low-priv users or untrusted guest workloads".

## Exploitation status
- No CVE assigned in the material → therefore **no CISA KEV entry is possible yet** (KEV requires a CVE), and no NVD record, no CVSS from NVD, no exploitation report.
- No public PoC referenced. No in-the-wild exploitation reported in the supplied material.
- Absence of evidence, not evidence of absence: the bug is in ZDI's hands, ZDI's filters cover *their* customers ahead of disclosure (stated on the page), and the vendor has until 2027-04-21 — a long silent window in which private exploitation is possible and would simply not be visible to us.

## Vendor response
- VMware (now under Broadcom) has been notified; ZDI's table sets the coordination deadline at 2027-04-21. Vendors routinely ship earlier; nothing confirms that will happen here.
- ZDI's queue is **730 advisories pending public disclosure**, so the gap between "patch ready" and "public advisory" is itself uncertain — don't plan around a single date.
- No vendor advisory, no release note, no workaround published in the material.

## Detection (class-generic only — the material supports nothing product-specific)
Because the observable effect of any scope-changing local bug is *a low-priv context doing something only the higher-priv side should do*, hunt the boundary, not the bug:

1. **Host/management-plane side:** unexpected child processes of the virtualisation stack's host agents and services; processes running as a privileged service account whose parent is a guest/user-controlled process; new services, scheduled tasks, or driver loads on the host.
2. **Guest side:** guests reaching host management endpoints or host-local sockets/share paths they have no business touching; unusual outbound from guest workloads toward host IPs.
3. **File/registry integrity:** writes to hypervisor or management-plane binaries, configs, or agent directories by anything other than the vendor's updater.
4. **EDR privesc signals:** token/dup-token manipulation, impersonation into a higher-privilege process, unexpected privileged API calls from a normal user session.
5. **Log sources (contingent on the product being confirmed):** if it turns out to be an ESXi/vSphere component, the host agent logs and vCenter logs plus guest EDR telemetry are where a boundary crossing shows up. Do not build these detections as product-specific rules until the product is named.

Sigma/YARA/Suricata content is not defensible yet — there is no artefact, no file, no network signature. If the lab owner wants, I'll stand up a generic `kits/local-privesc-boundary/` hunt pack (EDR/auditd/Windows-security-log queries for the five behaviours above) that stays product-agnostic until the advisory lands.

## Mitigation & patching priority
No patch exists, so "patch now" is not available. Priority: **high on the watch-list, medium on immediate action.**

- **Inventory** every VMware product in the estate and who has low-priv local/console access to it — including service accounts and contractor accounts. This is the single highest-value action while the product is unknown.
- **Shrink PR:L:** remove unnecessary local logins, restrict guest-to-host channels, apply least privilege to management roles. AV:L/PR:L bugs are neutralised by access hygiene far better than by anything else.
- **Segment** guest networks from management networks; assume an escape attempt will try to pivot.
- If you are a **ZDI/TrendAI customer**, the page states your filters cover this ahead of disclosure — verify that coverage is actually deployed and current rather than assuming it.
- **Watch:** the vendor's advisory portal and release notes through Q1 2027 for a silent security fix; and watch the ZDI upcoming list for ZDI-CAN-39723 to move to the published column.

## Researcher's take
Real but conditional. An 8.8 with scope change and no user interaction is a serious bug *class* — but AV:L/PR:L means it is a second-stage tool, and until the product is named I can't tell a team whether this is "nuisance for desktop virtualisation users" or "the thing that ends your hypervisor trust boundary". Rank it high on the watch-list, not in this week's emergency patch window.

Two things in the same page text are more interesting than the single item:

- **ZDI-CAN-39728 (VMware, 8.8, same vector, same researcher, same day)** sits directly above it in the listing. Identical score and vector on the same day from the same submitter strongly suggests two instances of the same finding or the same component — an inference, not a fact, but it means the estate-relevant question is "is this one bug or a family in one component?"
- **Adjacent VMware cluster:** ZDI-CAN-39040 (7.8, Zubrisky, 2026-12-15), ZDI-CAN-37797 (5.7, 2026-12-19), and four 7.6s from Ankur Saini (@kernelm0de) on 2026-12-11 and 2026-12-15 (36919/36926/36928/36935). Multiple independent submitters hitting one vendor inside two weeks is a signal that someone is systematically fuzzing a specific VMware attack surface. Expect more filings before the deadline.

**What a bug hunter would look at next** (defensive framing, bug classes): the shared guest↔host channels and virtual device surfaces that historically produce scope-changing local bugs — clipboard/drag-and-drop/shared-folder style IPC, virtual device emulation, guest-agent-to-host-agent request handling, and any host-side service that parses guest-controlled input with elevated privileges. TOCTOU/descriptor-reuse patterns in host file access are the other common shape. The same design mistakes recur across hypervisors generally (KVM/QEMU device models, Xen grant tables, Hyper-V integration services, VirtualBox shared folders), so a fix pattern found here is worth auditing for across the whole virtualisation stack you run — that's the class-wide defence, not chasing one 8.8.

**Negative-day prep:** the useful window is now, before any CVE. Inventory, access review, guest-to-host segmentation, and EDR coverage on *host* (not just guest) systems. When the advisory lands, the patch decision will be minutes-of-work instead of a scramble.

Unknown and worth stating plainly: product, component, affected versions, root cause, whether a PoC exists privately, and whether anyone is exploiting it. None of that is in the material; I won't guess at it.
