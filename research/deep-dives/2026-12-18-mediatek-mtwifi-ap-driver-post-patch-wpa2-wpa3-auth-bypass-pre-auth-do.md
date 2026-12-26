<!-- dive, 2026-12-18 18:23 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · MediaTek mt_wifi AP driver — post-patch WPA2/WPA3 auth bypass, pre-auth DoS, PMF-bypassing client deauth (no CVE)**

---

## What it is

Follow-up disclosure by Mohammed al-Ramadany on oss-security (post header: Sat, 19 Dec 2026 00:28:14 +0300), continuing his 12 December write-up on MediaTek's proprietary Wi-Fi AP driver `mt_wifi`. GL.iNet shipped firmware **4.11.5** on 18 December with fixes, but the driver is **still mt_wifi 7.6.7.1**, and most of the change set matches a patch published by the community OpenWrt fork **hanwckf's immortalwrt-mt798x** the day after the first write-up.

The researcher re-tested against his own **GL.iNet GL-MT6000** on 4.11.5, over the air from a device that does not know the Wi-Fi password; the rest in emulation. Findings that **still work**:

| # | Issue | Where | Status of 4.11.5 |
|---|---|---|---|
| 1 | **WPA2 auth bypass via the RSN AKM list.** `WPACheckAKM()` accepts an association if *any one* AKM in the RSN element is offered, but leaves *every* known AKM from that list set as a flag on the station entry. Later code skips the PMK copy for a station flagged SAE/OWE/DPP and runs the OWE path for a station flagged OWE. | MediaTek source, untouched by the fix | Still works |
| 1a | PSK + DPP → handshake completes with a **PMK of 32 zero bytes**. Needs DPP compiled in (it is in GL.iNet's build). | | |
| 1b | PSK + OWE with a valid DH element → AP runs a full OWE exchange on the password network and takes the PMK from it. Needs OWE compiled in. | | |
| 1c | PSK + OWE **without** a DH element → **only in 4.11.5**. The fix adds a NULL test to `build_owe_dh_ie()` that returns 0, the association is accepted anyway, handshake runs with a zero PMK. | 4.11.5 only (new) | |
| 2a | **Pre-auth DoS, endless kernel loop.** `while (peer_pub_point->y == NULL) ecc_point_find_by_x(...)` — an x not on the curve leaves y NULL forever. One association request with x = 7 on P-256: router stopped answering, did not recover in five minutes, needed a power cycle; beacons continued. | MediaTek source, OWE compiled in | Still works |
| 2b | **NULL deref in `WPABuildPairMsg1()`** — the 1c request with the MFPC bit set in RSN capabilities reboots the router. | **4.11.5 only (new)** | |
| 3 | **Stale SAE login reuse, again.** The fix deletes only the *first* SAE record per address. An SAE commit from the attacker during the victim's own 4-way handshake plants a second record in a lower slot; when the client leaves, the wrong one is deleted and the accepted record survives. Association from the client's address then completes with a zero PMK. Client must leave within ~12 s; combined with item 4 both login and departure can be forced — **23 s from first frame to session** against an already-connected phone on a WPA3-only, PMF-required network. | 4.11.5 only | |
| 4 | **Client deauth that bypasses PMF.** One association request carrying a connected client's address, sent to a *different BSS of the same AP*, deletes that client's station entry. No SA Query. | MediaTek source, no build option involved, untouched by the fix | Still works |
| 5 | Memory safety: four bugs still crash the 4.11.5 driver in emulation with the same inputs as the previous post; a fifth still overflows its field. **MediaTek 7.6.7.3 fixes four of the five** (per the researcher's reading). | | |

4.11.5 does fix items 1, 3, 7b and 8 of the *previous* post, replaces both weak RNGs with the kernel's, and fixes the two Authentication-frame forms of previous item 6a for PMF clients (emulation).

**A separate, more durable finding:** hostapd has the same class of cross-BSS client disconnect as item 4.
- **6a.** `ap_sta_add()` ends with `ap_sta_remove_in_other_bss()`, which disconnects a station with the same MAC on every other BSS of the interface — with no check of PMF and no check that the newcomer authenticated. One Open System Authentication frame with the client's address to the second BSS removed a PMF client. **Present since 2010 (commit `53f3d6f3e616`) and in current master.**
- **6b.** Cross-radio: fixed upstream in 2023 (`e978072baaca`, *"any STA can cause denial of service to connected stations in PMF case"*). **OpenWrt reverts that commit** because it broke roaming with mt7915 and other drivers; with the revert, an Authentication frame plus Association Request removed the client.

Tested from code and a test harness around hostapd (master and an OpenWrt-patched build), **not on a router**; the other BSS was WPA2-PSK. In 6a an SAE-only BSS refused the frame. **None of the authentication bypasses above apply to hostapd.**

### Evidence quality — read this before you act on any single line
The researcher is explicit about provenance, and it varies a lot:
- **Router-confirmed** on GL-MT6000 / 4.11.5: 2a, 2b (mixed WPA2/WPA3), 3, 4 (second BSS on the same radio), and the item 1 variants whose build options GL.iNet's firmware has.
- **Emulation only:** item 1 across bands, 2b on WPA2-only, item 5 memory-safety crashes, the Authentication-frame forms of previous 6a.
- **Code reading only:** every claim about MediaTek's own source — **7.6.6.1, 7.6.7.2 and 7.6.7.3 were read, not built or run.** Treat "also in MediaTek's source" as a strong lead, not a verified reproduction.

---

## Attack vector & preconditions

- **Remote, unauthenticated, no user interaction.** The researcher ran it "over the air from a device that does not know the Wi-Fi password." Item 1 is two frames plus a 4-way handshake "from any address," with nothing guessed and no legitimate client needed. Neither OWE nor DPP has to be enabled on the network — the attacker just lists them.
- **Only precondition is RF reachability.** Whatever range the AP transmits at is the attack surface.
- **Item 3 has a timing precondition** — the victim must leave within ~12 s — but item 4 lets the attacker force both the login and the departure, so that precondition dissolves in a chained attack.
- **Item 4 / hostapd 6a–6b require a second BSS on the same AP.** Multi-SSID and multi-band APs are the affected shape; a single-BSS AP is not.
- **Chainable:** 4 → 3 is a full session takeover of a WPA3-SAE, PMF-required client in ~23 s, with no password and no crypto. 1b/1a → session on any WPA2-PSK or mixed WPA2/WPA3 network. 2a is a one-shot, unrecoverable-without-power-cycle DoS.
- **What the material does *not* establish:** what the attacker can reach after obtaining the session (the researcher says only "a session"), whether these drivers log the anomalous associations at all, and whether the same patterns exist in other vendors' AP SDKs. Nothing here should be read as a statement about Realtek, Broadcom or anyone else.

---

## Who is exposed

Named or directly implied by the material:
- **GL.iNet** firmware **4.11.5 and earlier** on devices using mt_wifi. The researcher's device is the **GL-MT6000**, driver **7.6.7.1**. The material does not give a full affected-model list.
- **Builds tracking MediaTek's own mt_wifi source** — 7.6.6.1, 7.6.7.2, 7.6.7.3 were read and are said to contain items 1, 2a and 4, subject to OWE/DPP being compiled in. Items 1, 2a and 4 are described as *not* build-option-gated in a way that saves you (item 4 explicitly: "with no build option involved").
- **The hanwckf `immortalwrt-mt798x` fork and anything derived from it**, since GL.iNet's 4.11.5 changes largely match that fork's patch — meaning the fork's patch is the provenance of at least two of the new 4.11.5-only bugs.
- **Every hostapd deployment** for items 6a/6b — which includes OpenWrt, and by extension the researcher's own recommended migration target. Do not read "move to OpenWrt/mt76" as "safe from item 4."

Typical deployments that should worry most: anywhere an unknown party is inside RF range of an AP running mt_wifi — guest Wi-Fi, multi-tenant/hotel/MDU, retail and office floors, OT and factory floors, and home networks where the AP sits near the property line. The material gives no deployment data, so this is a risk judgement, not a measured exposure profile.

---

## Exploitation status

- **Public PoCs are published:** `https://git.sr.ht/~paravoid/mtpoc`. Written-up: `https://subjective.work/blog/piskuit/en.html`.
- **Disclosure was made without prior coordination.**
- **No CVE ID** exists for this item as of writing. No CVSS. No CISA KEV listing. No ransomware or in-the-wild exploitation is mentioned in the material — and equally, nothing in the material rules it out. Absence of reporting is not absence of use.
- Practical read: an item-1 chain is two frames plus a handshake, needs no credentials and no victim cooperation. That is trivially automatable against every SSID in range. Assume tooling appears quickly.

---

## Vendor / company response

- **GL.iNet:** firmware **4.11.5** released **18 December**, the same day the follow-up went out, with fixes; driver version unchanged at 7.6.7.1. The material does not state whether the release was coordinated with or prompted by the researcher — do not assume it was a response to the disclosure.
- **The 4.11.5 patch is a partial fix and a regression source.** Items 1, 2a, 3 and 4 still work. Two new pre-auth bugs (1c, 2b) are present *only* in 4.11.5. The `build_owe_dh_ie()` NULL check is a good illustration: a guard was added at the point of failure without revisiting the accept decision that let the malformed request through in the first place.
- **MediaTek:** no advisory, no CVE, no statement in the material. The only MediaTek-side data point is the researcher's *reading* that 7.6.7.3 fixes four of five memory-safety bugs.
- **hostapd / OpenWrt:** no advisory or CVE cited. The relevant facts are two commits (`53f3d6f3e616`, 2010; `e978072baaca`, 2023) and a **known OpenWrt revert** of the 2023 fix for roaming compatibility. This is an unpatched, deliberate trade-off, not an oversight.

---

## Detection

The material does not say what these drivers or GL.iNet firmware log, so treat everything below as "check whether your platform exposes this," not "this exists."

**Fleet inventory (do this first).** Find every device running mt_wifi and every GL.iNet device below 4.11.5. Separately, grep your OpenWrt/LEDE tree for a revert of `e978072baaca` — that tells you whether cross-radio PMF-bypass deauth is live on your APs.

**Radio-side indicators (Wi-Fi IDS / controller, monitoring mode):**
- An Association Request whose RSN element lists **more AKMs than the BSS is configured for** — specifically PSK plus OWE or DPP on a network that offers neither. This is the single most reliable tell for item 1 and it is present in the very first frame.
- An Association Request carrying an OWE DH element with an **x coordinate that is not a valid P-256 point** (e.g. a small integer). Item 2a and 1c both hinge on this.
- An SAE Commit or Association Request from a MAC that is **already associated on a different BSS of the same AP**, not preceded by a deauth from that client. Items 3 and 4.

**Controller/WLC behavioural indicators:**
- A client deauthenticated with **no SA Query** and no AP-initiated teardown, correlated with a new Authentication/Association for the same MAC on another BSS.
- Per-client key-management/AKM fields that contradict the SSID's configured security (a client associated as OWE or DPP on a PSK-only WLAN). Field names are vendor-specific.
- An associated client with **no DHCP/ARP history** immediately after a handshake it should not have been able to complete. Note the limit: on a WPA2-PSK network there is no RADIUS record for a legitimate client either, so RADIUS logs will not distinguish a bypassed PSK association.
- **Availability signal for 2a:** an AP that keeps beaconing but stops responding to new associations and stops passing traffic, and does not self-recover. That combination — beacons up, everything else dead, power cycle required — is the fingerprint. Alert on it; it is also how you will find out after the fact if you were not watching the air.

**Canary:** if you can place a monitored radio, an always-on logger that records every Association Request it decodes will catch item 1 and 2 traffic passively and without touching the target.

---

## Mitigation & patching

**Priority: act now on any mt_wifi device reachable by untrusted RF. Do not treat 4.11.5 as the fix.**

1. **Take mt_wifi APs off untrusted RF** until there is a firmware you can verify. Range is the attack surface: shut down the SSID/radio where guest or public access is not required, and reduce transmit power where it is. This is the only control the material supports as reliably removing the preconditions.
2. **Update GL.iNet to 4.11.5 anyway** — it does close previous-post items 1, 3, 7b, 8, both RNGs and the 6a Authentication-frame forms — but understand it introduces 1c and 2b and leaves 1, 2a, 3 and 4 working. Patching is necessary, not sufficient.
3. **WPA3-SAE-only (PMF required) networks:** the researcher reports "on my WPA3-only network the same lists were refused," so this configuration did reject the item 1 AKM lists. It is **not** protection against item 3 (which targeted exactly a WPA3-only, PMF-required network) or item 4 (which bypasses PMF). Do not sell PMF as a fix for this class.
4. **Turn off OWE and DPP where they are not needed**, on builds where that is a configuration choice. This narrows variants 1a, 1b and 2a. The material does not state whether disabling OWE closes 1c — verify on your own build.
5. **Remove the second BSS** on the same radio where you can, to close item 4 and hostapd 6a. On OpenWrt/hostapd fleets, decide explicitly whether you want `e978072baaca` applied (PMF protection, roaming regression) or reverted (roaming works, cross-radio deauth exposed). Right now most trees have it reverted by default — make that a recorded decision, not an accident.
6. **Have out-of-band power control or a hardware watchdog** for these APs. Item 2a does not recover on its own.
7. **Do not assume segmentation limits the blast radius.** The material does not establish what an attacker can reach post-bypass. If you rely on guest/IoT VLAN isolation, test it independently rather than reasoning about it from this disclosure.

---

## Researcher's take

**The headline is not the bypass, it is that a same-day "fixed" release is still fully bypassable and added two new pre-auth bugs.** Item 1's root cause is a clean architectural mistake: the driver derives per-AKM *flags* from an OR-acceptance rule, then lets downstream crypto code trust those flags to decide what to actually run. Acceptance logic and key-derivation state drifted apart. Any AP codebase that parses a list-valued information element into a set of booleans and later branches on those booleans has this bug class — RSN capabilities, group cipher, management cipher, MFP capability, and whatever multi-element parsing comes next.

Item 5's NULL-check-instead-of-accept-decision is the other lesson, and it cuts both ways. For defenders it means **patch-diff review is now a primary negative-day source**: a vendor release note or a public commit is a spec for what is *still* broken, and for 4.11.5 it directly told the researcher where the new bugs were. For vendors it means point-fixes shipped under time pressure create regressions that will be found in days.

**Item 4 / hostapd 6a is the finding that will still matter in three years.** It is sixteen years old, in current master, and OpenWrt has *deliberately reverted* the upstream fix to keep roaming working. That is not a typo — it is an unresolved design conflict: the station table is keyed by MAC address, but the security context is per-BSS. Isolate them and roaming breaks; share them and any unauthenticated party can tear down a PMF-protected session. Nobody has shipped a good answer. Teams running multi-SSID hostapd should treat "arbitrary client can deauth another client across BSSes" as a standing, accepted risk to be managed with RF hygiene and detection, not as a patch to wait for.

**What a bug hunter would look at next, in this product and class:**
- Every place mt_wifi keys a station table by address and mutates it across BSS or band boundaries. Item 4 is one instance; the family is the target.
- Every list-IE → flags → crypto-decision path, using item 1 as the template.
- Every pre-auth parser that feeds an untrusted scalar into ECC/DH arithmetic with an unchecked return value — curve membership, point-on-curve, key validity. Item 2a is "a loop whose exit condition depends on a lookup that can fail and whose failure is ignored." That pattern is rarely alone.
- Session/state cleanup that assumes at most one record per key (item 3).
- **Downstream forks of hostapd**: search distro trees for reverts or reorderings of PMF checks around `ap_sta_add()` / `ap_sta_remove_in_other_bss()`. A fix that a distro reverts for a functional reason is a known-vulnerable configuration with no CVE attached.
- Whether `ap_sta_remove_in_other_bss()` is reachable in OpenWrt + mt76 multi-BSS configurations — the material tested hostapd via a harness, not a router, so this is open.

**Negative-day posture:** there is no CVE, no CVSS and no vendor advisory, so nothing is going to notify you. The exposure is real, the PoC is public, the fix is incomplete, and the disclosure was uncoordinated. If you operate mt_wifi APs, the decision to make this week is whether those radios stay in untrusted space at all — not which firmware number to type in.

---
