<!-- dive, 2026-12-11 16:20 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · ZDI-CAN-37840 (NVIDIA, local privilege escalation, CVSS 7.8)**

## What it is
A single row on ZDI's *Upcoming Advisories* table: vendor **NVIDIA**, discovered by **Mat Powell of TrendAI Zero Day Initiative**, **CVSS 7.8, AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H**, reported to the vendor **2026-12-11**, fix deadline **2027-04-10**.

That is the entire factual content of the item. **No CVE id, no product name, no affected component, no version range, no patch reference, no NVD/CVE record.** ZDI's upcoming table never carries those fields, so their absence is expected — but it means almost nothing about *what* is broken can be established from this material.

Two things the material does support:

- **The deadline is reported-date + 120 days.** That arithmetic holds consistently across the whole listing (Dec 11 → 2027-04-10, Dec 10 → 2027-04-09, Dec 09 → 2027-04-08, Dec 03 → 2027-04-02). So NVIDIA has until 10 April 2027 before ZDI's disclosure clock forces the issue; ZDI says a public advisory will be coordinated once a patch exists and is tested.
- **It sits inside a cluster, not alone.** The same listing contains several further NVIDIA rows attributed to Mat Powell dated 2026-12-11 and 2026-12-09 carrying the same CVSS 7.8 profile, and other NVIDIA rows from different researchers on nearby dates. I am deliberately not enumerating those IDs: the pasted table is truncated mid-row, transcribing IDs from it is error-prone, and the analytical point does not depend on the exact roster.

ZDI states **672 advisories pending public disclosure** in total.

## Attack vector & preconditions
The CVSS vector is the informative part, since nothing else is published.

- **AV:L** — local access required. No remote, pre-auth path.
- **PR:N** — no privileges needed to trigger. Notable for a driver-adjacent bug: it suggests the trigger path runs in a context that doesn't require an authenticated session.
- **UI:R** — user interaction required. Someone has to open, run, load or accept something.
- **C:H/I:H/A:H, S:U** — full compromise of the victim's security context, scope unchanged.

Realistic chain: **something gets untrusted code onto a host → user interacts → execution at their privilege level → escalation.** The bug is the *second* stage, not the entry point. Chainable with phishing payloads, malicious downloads/documents, a compromised build agent, or an untrusted container entrypoint on a shared GPU host.

## Who is exposed
**Unknown.** The material names only the vendor. I will not guess a product or component — no version or affected-scope data exists in what I was given.

What *does* drive real-world risk here is deployment shape rather than product name, because it determines whether "local + user interaction" is a live risk:

- **Shared / multi-user hosts** (VDI, RDSH, kiosk, lab machines, shared ML compute) — highest concern: one unprivileged user reaches a GPU stack others use.
- **Multi-tenant GPU** (vGPU/Grid, cloud GPU, Kubernetes GPU nodes) — an LPE here is a noisy-neighbour and host-impact stepping stone.
- **Single-user workstations** — lower in isolation, but exactly where phishing-delivered droppers land.
- **Embedded / edge / automotive** — different threat model; unknown whether in scope.

## Exploitation status
Nothing in the material indicates exploitation. **No CVE id, no NVD record, no NVD-sourced CVSS, no public PoC, no CISA KEV listing, no ransomware link, no in-the-wild reporting.** Treat all of these as *unknown*, not confirmed absent — an upcoming-advisory row is by definition pre-disclosure, and silence there proves nothing.

One protection point that is in the material: ZDI says its customers are covered against these by security filters delivered ahead of public disclosure. That coverage is specific to ZDI/TrendAI customers.

## Vendor / company response
No NVIDIA response appears in the material — no advisory, no patch, no acknowledgement, no reserved CVE. Only the ZDI-side process: vendor contacted **2026-12-11**, deadline **2027-04-10**, coordinated public advisory after patching.

Plan against this as inference, not fact: vendors of this size typically bundle driver security fixes into a single bulletin published alongside a driver release, and a batch of same-vector submissions from one researcher is usually fixed together. Expect a **multi-CVE advisory** and expect CVE ids to appear before the fix ships. Verify against NVIDIA's own bulletin when it lands.

## Detection
No component-specific detection is possible. What is defensible is behaviour-based detection for the class (local memory-corruption LPE ending in code execution) plus inventory. Everything below is standard practice for this bug class, **not** derived from the ZDI row.

**Inventory first — the highest-value action:**
- Windows: hosts with NVIDIA display/GPU drivers, plus driver versions; flag shared and multi-user machines.
- Linux: `nvidia-smi` / installed `nvidia-*` packages; flag shared, kiosk, VDI and multi-tenant GPU nodes.
- Correlate with where untrusted local code can run (browsers, mail clients, build agents, unmanaged third-party apps).

**Behavioural signals (EDR / Sysmon / auditd):**
- Sysmon EID 1: a GPU-adjacent process or service spawning `cmd`, `powershell`, `wscript`, `mshta`, `rundll32`, `certutil`, or executing from a user-writable path.
- Sysmon EID 10: LSASS handle access from anything that isn't an EDR/credential tool.
- Sysmon EID 6/7: unsigned or newly-dropped kernel driver loaded, especially by a non-system process.
- Security 4624 (logon type 3/10 from an account that shouldn't be interactive), 4720/4732 (new local admin, privileged group add).
- auditd: `execve` from `/tmp`, `/dev/shm`, `/var/tmp` in a user session; `unshare`/`clone` with new user+net namespaces on a GPU node.
- journald/`dmesg`: repeated oops/BUG or repeated GPU-module crash and Xorg-restart loops on one host — often the noise a failed attempt leaves behind.
- Fleet-wide: rising crash volume from GPU driver components concentrated on specific driver versions.

Starting hunts, adapt to your stack:

```
# Windows / Sysmon: GPU-side process spawning a shell or script host
EventLog:Sysmon | where EventID == 1
| where ProcessName has_any ("nvidia", "nvcontainer", "nvxdsync", "nvprofile")
| where TargetFilename has_any ("cmd.exe", "powershell", "wscript", "mshta", "rundll32")
```

```
# Linux: untrusted-path execution on GPU hosts
service="auditd" | where type == "syscall" and exe startswith "/tmp/"
| stats count by host, exe, proctitle, auid
```

Tune before paging — GPU stacks produce legitimate crash and restart noise on busy desktops.

## Mitigation & patching priority
**Priority: medium now, high at disclosure.** Local access plus user interaction plus no published bug is not an emergency. But the clustered, same-vector shape of the surrounding submissions means the fix will likely be a batch, and the gap between CVE assignment and in-the-wild use can be short.

Do now:
1. **Inventory GPU hosts and driver versions.** Nothing else works if you can't see them.
2. **Shrink local execution surface**: AppLocker/WDAC on Windows, `noexec` on `/tmp` and `/dev/shm` on Linux, restrict software installation, enable ASR rules for office-app child-process abuse.
3. **Enable the behavioural detections above** in alert-only, then tune.
4. **Least privilege** — standard users over local admins is the single biggest reducer of LPE impact; it converts full compromise into containment.
5. **Segment multi-tenant GPU** so an LPE on one node can't reach data or neighbours.
6. **Pre-stage a driver-update ring** so you can push within days of the NVIDIA bulletin, not weeks.
7. **If you are a ZDI/TrendAI customer**, confirm your exploit-protection filters are current.

Do **not** blanket-disable or downgrade GPU drivers. On shared or compute hosts that is a self-inflicted availability incident and it doesn't remove the bug class from the rest of the fleet.

## Researcher's take
**How bad is it really?** The 7.8 is honest but reads scarier than the operational risk. `AV:L` + `UI:R` means an attacker needs a foothold *and* a human clicking. This is a privilege-escalation and boundary-crossing bug, not a wormable one. On a single-user, admin-less, well-segmented host it is a moderate annoyance. On a VDI pool, shared ML node, kiosk, or anywhere untrusted code runs beside a GPU driver, treat it as high the moment a CVE exists.

What actually raises my concern is the **shape of the cluster**, not this row. Several same-researcher, same-score, same-vector NVIDIA submissions across two days is the signature of automated or systematic variant analysis: one primitive found, then sprayed across sibling code paths until the submissions stop. If that is what happened, the important question is not which product -37840 lives in — it is **how many adjacent code paths share the flawed pattern and haven't been submitted yet.** Those are the ones that stay unpatched longest, because nobody is looking at them.

**Where a bug hunter or defender should look next** (aim your own review and detection coverage here, not an attack plan):
- **Same parser across platforms.** Windows and Linux drivers ship parallel user-mode components; a bug found on one frequently survives on the other. Check both.
- **Sibling product lines sharing the component** — consumer driver vs. enterprise vs. vGPU/Grid vs. container toolkit. Shared code, different trust boundaries, and the boundary is where impact changes.
- **Older driver branches and OEM-customised drivers.** Vendors patch current releases; EOL branches and the OEM builds shipping on laptops and appliances rarely get the vendor's own update. That is where the same bug persists for years — a variant-analysis target and an inventory problem at once.
- **Trust-boundary crossings rather than the parser itself**: ioctl surfaces, shared-memory rings, IPC between a privileged service and an unprivileged client. That is where "local bug" becomes "boundary crossing." The `S:U` here says the vendor scored it as *not* crossing a boundary — worth verifying when details publish, because if it does cross one, the real score is higher.
- **The class, not the CVE.** For each one: what validation is missing at the driver/user-mode boundary, and does a behaviour-based control (restrict driver loading, restrict what GPU-adjacent processes can spawn, least privilege) stop the whole family regardless of which parser bug is found next?

**Negative-day posture:** the useful signal is that these are *reported and unpatched*, with a hard 120-day clock. The preparation that pays off before any CVE exists — GPU inventory, AppLocker/noexec/least-privilege baseline, and the behavioural rules above — is worth having whether or not NVIDIA ships a fix inside this window, and those are the controls that stop the next one in the same batch.

---
