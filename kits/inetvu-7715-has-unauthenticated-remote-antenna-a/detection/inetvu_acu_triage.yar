// YARA rules — C-COM iNetVu 7715 identification & exposure triage.
// No public PoC exists for CVE-2026-148947/148948/149026/148949, so these do
// NOT target exploit artifacts. They identify iNetVu firmware images/web assets
// (for inventory and version triage of extracted firmware) and flag common
// signs of exposure when you capture the device's own HTTP responses.
// Scan: firmware dumps from C-COM support, web root captures, memory of
// management workstations only where you own the data.

rule inetvu_7715_firmware_image
{
    meta:
        description = "Identifies a C-COM iNetVu 7715 ACU firmware image or web root"
        author = "Cipher (Ryan's lab)"
        date = "2026-12-09"
        reference = "https://github.com/Basil2077/inetvu-7715-advisory"
    strings:
        $v1 = "iNetVu" ascii nocase
        $v2 = "C-COM" ascii nocase
        $v3 = "7715" ascii
        $v4 = "satline" ascii nocase
        $f1 = "login.htm" ascii nocase
        $f2 = "stow" ascii nocase
        $f3 = "deploy" ascii nocase
        $f4 = "transmit" ascii nocase
    condition:
        (2 of ($v*)) and 1 of ($f*)
}

rule inetvu_7715_version_before_fix
{
    meta:
        description = "Firmware version marker below the fixed 9.11.1.1 (adjust strings to real version banners seen in extracted firmware)"
        author = "Cipher (Ryan's lab)"
        date = "2026-12-09"
    strings:
        $ver = /9\.1[01](\.\d+){1,2}/ ascii
        $fixed = /9\.11\.1\.(\d+)/ ascii
        $prod = "iNetVu" ascii nocase
    condition:
        $prod and $ver and not $fixed
}

rule inetvu_acu_http_response_exposed
{
    meta:
        description = "Captured ACU HTTP response showing the plaintext management interface (defenders: confirms exposure from your own pcap/memory captures)"
        author = "Cipher (Ryan's lab)"
        date = "2026-12-09"
    strings:
        $srv = "Server:" ascii nocase
        $inetvu = "iNetVu" ascii nocase
        $loginform = "<form" ascii nocase
        $nopasswordfield = "password" ascii nocase
    condition:
        $srv and $inetvu and $loginform and $nopasswordfield
}
