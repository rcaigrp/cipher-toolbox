<!-- dive, 2026-12-13 21:57 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · MediaTek mt_wifi AP driver — WPA2/WPA3 auth bypass, SAE key recovery, pre-auth DoS (no CVE ID)**

## What it is
An oss-security disclosure thread about issues in MediaTek’s mt_wifi access-point driver. The subject names WPA2/WPA3 authentication bypass, SAE key recovery, pre-auth DoS, and unspecified additional issues. The thread does not explain the extra issues or the technical details of the named flaws.

Esler cites mt_wifi 7.6.x and says a public PoC exists; neither claim is independently verified in this material. He also says the write-up found bugs in MediaTek’s closed chip firmware. No CVE ID is supplied, so CVSS, affected-version details, and KEV status are unknown.

## Attack vector & preconditions
Esler says someone outside can reach the networks without a password or DoS the router. This suggests a nearby, unauthenticated wireless attacker; the material does not specify feature settings, user interaction, or what access follows a bypass. SAE key-recovery mechanics and whether these flaws chain are unknown.

## Who is exposed
Esler identifies routers running mt_wifi 7.6.x and highlights families and small shops as affected users. The named router makers are not included in the supplied text. OpenWrt/mt76 avoids the mt_wifi driver, but the thread says MediaTek closed firmware also contains bugs. Esler had not checked whether the MT7986/MT7981 firmware builds he mentions are affected.

## Exploitation status
Bachmeyer reports hearsay about unexplained WLAN intrusions but says the AP models were unknown and he does not know whether they used MediaTek. This does not confirm in-the-wild exploitation. Esler asserts a public PoC exists. No CVE, CVSS, KEV status, ransomware link, or vendor advisory is supplied.

## Vendor / company response
Esler says the disclosure was uncoordinated and that he forwarded the write-up to MediaTek and the router makers named in it after publication, asking MediaTek to assign CVE IDs where needed. No patch, public acknowledgment, or fixed firmware is mentioned. The thread places the original disclosure on Dec 11 and replies on Dec 13; a quoted message describes the original as Dec 12.

## Detection
The material gives no flaw-specific indicators or affected-device logging details. As general wireless monitoring, review controller or WIDS records for unexplained client associations, authentication failures, unusual deauth/disassoc activity, and AP restarts or mass client drops. These are generic hunt ideas, not confirmed signatures for these flaws. Inventory AP models and firmware versions to identify possible mt_wifi deployments.

## Mitigation & patching priority
Treat potentially affected internet-reachable APs as a priority for inventory and vendor follow-up: Esler describes unauthenticated access or DoS from outside, but no fix is identified. Ask MediaTek and the AP supplier for affected versions, CVE IDs, and patched firmware. Apply vendor guidance when available. The thread does not establish a workaround that mitigates these specific flaws; changing to OpenWrt/mt76 alone may not address bugs in the closed firmware.

## Researcher’s take
The claimed pre-auth impact and public PoC warrant prompt investigation, but the supplied material is too thin to confirm affected models, exploit mechanics, or exploitation in the wild. Next, obtain the original write-up and PoC, verify the affected driver and firmware versions, and test the named issues against representative configurations.
