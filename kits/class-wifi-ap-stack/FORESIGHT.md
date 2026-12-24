# Foresight — the Wi-Fi AP stack: in-kernel / vendor-walled 802.11 state machines

## The pattern

A class of products that implement **802.11 association state machines (WPA/WPA2 4-way handshake,
WPA3-SAE, WPS, management-frame handling) inside a vendor access-point driver or firmware**, outside
the audited open-source path (hostapd/wpa_supplicant/mac80211).

Concrete example in front of us (oss-security, 2026-12-12, confirmed on seclists.org):
**MediaTek `mt_wifi` AP driver** — proprietary, ships in stock firmware of many routers
(GL.iNet, ASUS, Xiaomi, TP-Link, Cudy and others). The disclosure (against the author's own
GL.iNet GL-MT6000, fw 4.11.4, mt_wifi 7.6.7.1) reports:

1. **Authentication bypass in WPA3 and WPA2** — unauthenticated radio-range bypass (details are cut
   off in the material we have; the headline says bypass + SAE key recovery).
2. **SAE key recovery** — password-material compromise against WPA3-Personal.
3. **Pre-auth denial of service.**
4. "and more" (full list in the oss-security post: https://seclists.org/oss-sec/2026/q4/1132).

Why this class exists: unlike `mt76` (open source), `mt_wifi` runs authentication, the 4-way
handshake, SAE and WPS **inside the kernel** with no hostapd. Vendor blobs mean:

- No public source review, no independent fuzzing, slow disclosure (this one is **uncoordinated**).
- Vendors patch by shipping new firmware — often years after the open drivers (mac80211/hostapd)
  already fixed the same issue classes. This is the "negative-day" trap: fixes exist upstream in
  the open stack, but your device runs the blob.
- One driver lineage = hundreds of router SKUs across vendors. One bug, massive blast radius.

## Past CVEs of the same class (verified against NVD/CVE.org)

| CVE | What it shows | Relevance to the class |
|---|---|---|
| CVE-2025-20674 | MediaTek wlan AP driver, packet injection from missing permission check, **CVSS 9.8** | Same vendor, same subsystem family; MediaTek issues monthly product-security bulletins with AP-driver bugs (Jun 2025 bulletin). |
| CVE-2024-20137 | MediaTek wlan driver remote DoS (improper exceptional-condition handling), CVSS 7.5 | Second MediaTek AP-driver flaw in two years — pattern, not anomaly. |
| CVE-2023-32831 | MediaTek wlan driver PIN crack via insufficiently random values (WPS-related) | WPS in-vendor state machines are a recurring weak spot; affected chips MT7612/MT7615/MT7622/MT76xx/MT79xx — a huge SKU list. |
| CVE-2019-9494 | SAE side-channel (timing/cache) in hostapd **and** wpa_supplicant → full password recovery | The SAE implementation itself keeps producing key-recovery class bugs — even in the open stack. Vendor blobs get the same design plus zero review. |
| CVE-2017-13077/78/80 | 4-way/group-key handshake replay → spoof/decrypt frames (Krack) | The 2017 wave hit every vendor's handshake code; vendors that rewrote handshake code in-kernel (like mt_wifi) inherited the same design mistakes years later. |
| CVE-2020-24586/24587 (+26139-41) | FragAttacks: 802.11 never required clearing decrypted fragments / validating A-MPDU ordering | Standard-level gaps that every driver (open and closed) had to fix late; in-kernel blobs fixed them latest, if at all. |

## Variant analysis — where else this pattern lives (and how sure I am)

- **High confidence** (MediaTek AP-driver lineage): every router SKU running stock `mt_wifi`
  firmware — GL.iNet, ASUS, Xiaomi, TP-Link, Cudy per the disclosure. MediaTek has published
  AP-driver security fixes in 2023–2025 bulletins, so this lineage is actively producing flaws.
- **High confidence** (same design, different vendor): Broadcom's closed WL/WHD AP stacks and
  Realtek's closed SDK drivers for consumer/AP gear — same architecture (802.11 state machine in
  closed firmware), same slow-disclosure economics. I have not seen a public advisory naming a
  specific Broadcom/Realtek blob flaw in this material — this is a design-risk inference, not a
  reported incident.
- **Medium confidence**: embedded/CPE Wi-Fi stacks from other SoC vendors (e.g. in-camera,
  in-industrial-GW firmware) that roll their own supplicant/apd instead of hostapd. Any product
  that "doesn't use hostapd" for its AP mode is a candidate for this exact bug class.
- **The class-wide rule**: *if the 802.11 association/auth state machine is in code you cannot read
  or fuzz, and it speaks unauthenticated management frames to strangers, expect a future CVE.*

## Early-warning signs to watch

1. **MediaTek product-security bulletins** (corp.mediatek.com) — monthly cadence, AP-driver IDs
   (WCNCR*/MSV-*). CVE-2025-20674 came through one.
2. **oss-security / openwall threads** about mt_wifi or "our vendor router firmware" (this class
   now has its first public researcher; copycat reports follow).
3. **ZDI upcoming** entries for AP/router products — watch for management-frame/DoS advisories.
4. **Vendor release notes with silent crypto/auth fixes** ("security fix" changelogs on GL.iNet /
   ASUS / Xiaomi firmware pages, mt_wifi version bumps in changelogs, e.g. 7.6.7.x → later).
5. **Firmware diffs by researchers** (binwalk-extracted mt_wifi version strings across SKUs) —
   shows which stock firmwares still carry the vulnerable driver.
6. **Talks**: Black Hat / DEF CON / troopers on "vendor Wi-Fi stack" and SAE attacks (SAE side
   channels were a talk-level topic since CVE-2019-9494).

## What to do NOW, before/without a patch

**Inventory (the #1 action):**
- Ask: *which APs/GWs run in-kernel vendor Wi-Fi stacks (mt_wifi, Broadcom WL, Realtek SDK) vs
  open stack (hostapd/mt76/mac80211)?* Check via `iw dev`, `lsmod` on Linux APs, vendor model
  pages, or just model→firmware datasheet. Log every MT76xx/MT79xx-based device still on stock fw.
- For each: what is the AP's *wired* consequence? (The mt_wifi bypass = attacker on Wi-Fi is inside
  your LAN segment.)

**Harden / mitigate:**
1. **Migrate MT76xx/MT79xx-class devices to OpenWrt + mt76** where supported — the disclosure's
   own recommended fix path; you get audited, fuzzable, quickly-patched code instead of the blob.
2. **WPA3-SAE is not a safe default on vulnerable APs**: the mt_wifi disclosure includes SAE key
   recovery. Until patched, prefer WPA2 with a strong PSK, or move devices off the blob, and
   **disable WPS everywhere** (historically the same drivers' weakest state machine — CVE-2023-32831).
3. **Segment the wireless edge**: APs on their own VLAN, client-isolation on, no bridging of Wi-Fi
   clients to servers/OT. Assume radio-range attacker ≠ inside the trusted zone.
4. **Disable remote management (WAN-side admin)** — the pre-auth DoS plus any bypass becomes
   remotely reachable the moment admin UI is exposed.
5. **PMF/802.11w required** where clients support it — limits some replay/injection classes
   (does not fix an auth bypass; do not oversell).

**Detect (this kit's detections):**
- Hunt queries for deauth floods / repeated auth-from-same-MAC (pre-auth DoS signature), EAPOL
  retransmit bursts (handshake-abuse signature), unexpected AP reboots (pre-auth crash → reboot).
- Sigma rules for Linux AP/gateway hosts: driver crash traces (`mt_wifi`, `mt76`, `ath10k`, `wil6210`),
  hostapd restarts, unexpected wireless interface re-association storms in journald/kmsg.
- A Suricata rule set for wireless IDS/monitor-mode sensors (airprop-capable) watching management
  frame anomalies, and generic AP-beacon-impersonation (deauth broadcast) detection on wired IDS at
  the segment edge where the DoS lands.

**Monitor for the next one:** subscribe to corp.mediatek.com bulletins + oss-security; diff mt_wifi
version strings in firmware releases; treat any "security fix" changelog on a router firmware as a
negative-day signal (fix shipped, patch path unknown for stock devices).

---
*Sources: oss-security post 2026-12-12 (seclists.org/oss-sec/2026/q4/1132) — read via browser;
NVD/CVE.org records for all CVEs listed above via the cve tool. The full technical detail of the
mt_wifi disclosure items 1–4 is truncated in our feed; only headline claims are used here.*