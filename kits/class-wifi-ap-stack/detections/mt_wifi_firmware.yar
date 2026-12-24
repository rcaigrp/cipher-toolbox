/*
YARA inventory helper: find stock firmware images containing the MediaTek
proprietary mt_wifi AP driver (the vulnerable lineage from the oss-sec post
seclists.org/oss-sec/2026/q4/1132). Defensive use only: run over extracted
firmware/rootfs of devices YOU own to answer which of our APs still ship the
vendor blob instead of mt76. Never use to modify or attack devices.
*/

rule mediatek_mt_wifi_ap_driver {
    meta:
        description = "Strings indicating MediaTek proprietary mt_wifi AP driver in firmware"
        reference = "seclists.org/oss-sec/2026/q4/1132"
        author = "cipher"
        date = "2026-12-13"
    strings:
        $m1 = "mt_wifi" ascii
        $m2 = "MEDIATEK" ascii nocase
        $s1 = "wlan_conf" ascii
        $s2 = "MgntInfo" ascii
        $s3 = "Dot11State" ascii
    condition:
        $m1 and ($m2 or $s1 or $s2 or $s3)
}
