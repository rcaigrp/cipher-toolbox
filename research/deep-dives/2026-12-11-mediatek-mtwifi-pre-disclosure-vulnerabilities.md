<!-- dive, 2026-12-11 23:19 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · MediaTek mt_wifi pre-disclosure vulnerabilities**

### What it is
An uncoordinated report describes multiple serious flaws in MediaTek’s proprietary `mt_wifi` access point driver. The researcher says authentication, SAE, the 4-way handshake, and WPS run inside the kernel rather than through hostapd. Claims are based on over-the-air testing against one GL.iNet GL-MT6000 running firmware 4.11.4 with mt_wifi 7.6.7.1, plus emulation and binary analysis. No CVE is assigned to most findings; the report identifies the WPA2 plaintext-frame injection issue as CVE-2025-20674 and relates other findings to CVE-2023-32831 and CVE-2024-20137.

### Attack vector & preconditions
The reported attacks are over the air and generally require no Wi-Fi password or user interaction. The most consequential chains claim WPA2/WPA3 authentication bypass: a crafted association sequence can reach a handshake with a zero PMK, or a stale SAE station entry can be reused. The first chain requires a visible SSID; the stale-entry path requires a WPA3 client to have previously logged in and left. The report also claims passive WPA3 session-key recovery from captured SAE traffic, spoofed client disconnection despite PMF, action-frame PMF bypass, and pre-authentication router crashes using malformed association or EAPOL-Key frames. Some paths depend on specific driver state or configuration; the report does not establish how broadly they work across devices.

### Who is exposed
Potentially affected are routers shipping MediaTek’s proprietary `mt_wifi`; the post names GL.iNet, ASUS, Xiaomi, TP-Link, and Cudy as examples, but provides no affected-model or firmware inventory for those vendors. Confirmed test target in the material: GL-MT6000, firmware 4.11.4, mt_wifi 7.6.7.1. The researcher says examined 7.6.x firmware images lacked the cited 7.6.7.3 source fix for CVE-2025-20674, and that the examined images did not fix findings 1, 2, 4, 7, or 8. Treat other models and versions as unverified.

### Exploitation status
A public technical write-up is linked, and the report gives frame-level attack descriptions. The material does not establish independent reproduction, exploitation in the wild, CISA KEV status, ransomware use, or a CVSS score. This is a public disclosure without prior coordination, according to the author.

### Vendor / company response
No MediaTek response, advisory, patch timeline, or coordinated disclosure is included. The post says a fix for the plaintext-frame injection issue exists in MediaTek 7.6.7.3 source, but was absent from the firmware images examined. It does not identify available fixes for the other claims. The article’s assertions remain unconfirmed beyond the author’s reported testing and analysis.

### Detection
The material supplies no tested detection rules or log indicators. Review AP logs for unexpected association/handshake failures, client disconnects, and repeated reboots, but these are nonspecific and may not expose the claimed attacks. Network monitoring may flag malformed or unusual association, SAE, action, or EAPOL-Key frame patterns; validate any detections against normal device behavior. Monitor for firmware and vendor advisories for deployed models.

### Mitigation & patching priority
Prioritize internet-facing or business-critical APs and networks where nearby unauthenticated attackers are plausible. Inventory router models, firmware, and whether they use `mt_wifi`; ask vendors for affected versions and fixed builds, and apply verified updates promptly. Until vendor guidance is available, reduce exposure to untrusted nearby devices, segment wireless clients, and monitor AP availability and client churn. The author recommends moving to OpenWrt with the open source `mt76` driver as a practical fix for many devices; validate device support and operational impact before migration.

### Researcher's take
If the authentication bypass and SAE key recovery claims reproduce across shipped builds, this is a high-impact Wi-Fi driver flaw class: handshake state management, stale per-station authentication state, weak or predictable randomness, and frame validation before cryptographic state is established. The claimed kernel-side implementation also makes memory-safety and denial-of-service defects especially consequential. Next, independently verify each chain across models and firmware, compare shipped binaries with source fixes, and audit sibling paths for shared RNG use, stale station state, unchecked optional IEs, and PMF/category-bit handling. Teams should prepare device inventories and vendor escalation now, before reliable affected-version guidance exists.
