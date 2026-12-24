/*
 * YARA — CVE-2026-151066 related file detection (D-Link DIR-820L)
 *
 * Use: scan disk images, firmware extracts, or suspicious files pulled from
 * a possibly-compromised device. Two rules:
 *   1. dir820l_ccp_filename_traversal — a captured HTTP request/log line where
 *      a multipart filename= carries ../ (evidence of an attempted exploit).
 *   2. dir820l_eol_banner — the D-Link EOL notice text / SAP10264 reference,
 *      useful to confirm a device family is unsupported during inventory.
 *
 * NOTE: this is NOT a rule to find the vulnerable firmware itself (no hash was
 * published with the CVE). It detects exploit-trace artifacts and EOL markers.
 */

rule dir820l_ccp_filename_traversal
{
    meta:
        description = "Multipart filename containing ../ or ..%2f targeted at DIR-820L CCP endpoints (CVE-2026-151066 exploit trace)"
        author = "Cipher (Ryan's lab)"
        date = "2026-12-13"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-151066"
        score = 70

    strings:
        $ccp1 = "cfg_op.ccp"   nocase
        $ccp2 = "fwupgrade.ccp" nocase
        $ccp3 = "lang_upgrade.ccp" nocase
        $trav_raw  = /\.\.[\/\\]/
        $trav_enc  = /\.\.(%2[fF]|%5[cC]|%252[fF])/
        $fname     = "filename=" nocase

    condition:
        any of ($ccp*) and $fname and ($trav_raw or $trav_enc)
}

rule dir820l_eol_marker
{
    meta:
        description = "D-Link L-series End-of-Life/EOS marker (SAP10264) — inventory aid"
        author = "Cipher (Ryan's lab)"
        date = "2026-12-13"
        reference = "https://supportannouncement.us.dlink.com/announcement/publication.aspx?name=SAP10264"
        score = 10

    strings:
        $sap = "SAP10264"
        $eol1 = "DIR-820L"
        $eol2 = "DIR-810L"
        $eol3 = "DIR-830L"
        $eol4 = "DIR-826L"
        $eol5 = "DIR-836L"
        $phrase = "End of Life" nocase

    condition:
        $sap or (2 of ($eol*) and $phrase)
}
