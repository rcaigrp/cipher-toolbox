// YARA rules - hunting artifacts for the CLASS of post-exploitation after an SMA 1000
// management API auth bypass (CVE-2026-152654).
//
// IMPORTANT: SonicWall's advisory (as available in the material reviewed) published NO
// vendor IoCs, and no public PoC exists in that material. These are GENERIC hunting rules
// for persistence/lateral artifacts a defender might find on or from a compromised
// appliance or a workstation that talked to it. Validate any hit manually; do not treat
// a match as confirmed compromise.
//
// Use against: disk images of the appliance (if the vendor supports forensic export),
// memory of admin workstations that manage the SMA, or proxy/egress captures.

rule SMA_Mgmt_Bypass_Generic_Webshell_String_Mashup
{
    meta:
        description = "Generic: obfuscated script strings commonly seen in webshells dropped after edge-device takeover. NOT a SMA-specific IoC."
        author = "cipher (defensive kit)"
        date = "2026-12-20"
        reference = "https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0024"
        cve = "CVE-2026-152654"
    strings:
        $s1 = "eval(base64_decode" nocase
        $s2 = "assert($_POST" nocase
        $s3 = "system($_GET" nocase
        $s4 = "shell_exec(" nocase
    condition:
        2 of ($s*) and filesize < 2MB
}

rule SMA_Mgmt_Bypass_Generic_New_Admin_Account_Hint
{
    meta:
        description = "Generic: text artifacts consistent with creation of an unexpected admin/local account on a Linux-ish appliance (e.g., passwd/shadow excerpts, 'useradd' traces in shell history). Validate manually."
        author = "cipher (defensive kit)"
        date = "2026-12-20"
        reference = "https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0024"
        cve = "CVE-2026-152654"
    strings:
        $h1 = "useradd" nocase
        $h2 = "passwd -d" nocase
        $h3 = "authorized_keys" nocase
        $h4 = "0.0.0.0/0"
    condition:
        all of ($h1, $h3) or (#h2 > 0 and #h4 > 0)
}

rule SMA_Mgmt_Bypass_Generic_Curl_Pipe_Shell
{
    meta:
        description = "Generic: 'curl ... | sh' download-and-execute pattern frequently used by post-exploitation loaders. Hunt in shell history and script files on hosts that manage or were managed by the SMA."
        author = "cipher (defensive kit)"
        date = "2026-12-20"
        reference = "https://psirt.global.sonicwall.com/vuln-detail/SNWLID-2026-0024"
        cve = "CVE-2026-152654"
    strings:
        $p1 = "curl " nocase
        $p2 = "| sh"
        $p3 = "|bash"
        $p4 = "wget -q -O -" nocase
    condition:
        any of ($p2, $p3, $p4) and $p1 and filesize < 512KB
}