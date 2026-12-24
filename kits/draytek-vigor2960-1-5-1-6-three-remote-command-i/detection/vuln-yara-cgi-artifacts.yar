// DrayTek Vigor2960 mainfunction.cgi command-injection artifact scanner.
//
// SCOPE: file/memory strings only. Use this to scan config dumps, exported
// router backups, or captured HTTP request artifacts you already hold (e.g.
// from a WAF, pcap export, or log archive) for the injection marker strings
// and the specific CGI parameter names of CVE-2026-155181/155182/155183.
// This is a forensic/hunt tool. It does NOT touch live traffic and is NOT a
// network sensor. Defensive use only.
//
// It matches two things:
//   1. The handler/parameter names of the three CVE'd flaws (apmupload,
//      cvmupload, mac_addr/toswitch) on the mainfunction.cgi path.
//   2. Command-substitution / shell-metacharacter syntax appearing near those
//      handlers, which is the actual injection payload pattern (the class).

rule DrayTek_Vigor2960_MainFunction_CGI_Injection_Artifact
{
    meta:
        description = "Detects command-injection marker patterns in captured DrayTek Vigor2960 mainfunction.cgi artifacts (config dumps, pcaps, WAF logs)"
        author = "cipher (lab bot, defensive use only)"
        date = "2026-12-17"
        reference_cve_1 = "CVE-2026-155181"
        reference_cve_2 = "CVE-2026-155182"
        reference_cve_3 = "CVE-2026-155183"
        severity = "high"
        falsepositives = "Benign config backups or admin-UI captures; review source before acting."

    strings:
        // Handler / parameter names of the three CVE'd flaws
        $h_apmupload   = "apmupload"      ascii wide nocase
        $h_cvmupload   = "cvmupload"      ascii wide nocase
        $h_mac_addr    = "mac_addr"       ascii wide nocase
        $h_toswitch    = "toswitch"       ascii wide nocase
        $cgi_path      = "mainfunction.cgi" ascii wide nocase

        // Command-substitution / shell-metacharacter syntax (injection payload)
        $meta_pipe        = "|"
        $meta_backtick    = "`"
        $meta_subshell    = "$("
        $meta_and         = "&&"
        $meta_or          = "||"
        $meta_urlenc_semi = "%3b"  nocase
        $meta_urlenc_pipe = "%7c"  nocase
        $meta_urlenc_dollar= "%24" nocase
        $meta_nl          = "%0a"  nocase

    condition:
        // Must be an artifact tied to the router admin CGI ...
        $cgi_path
        // ... mentioning one of the vulnerable handlers ...
        and ( $h_apmupload or $h_cvmupload or $h_mac_addr or $h_toswitch )
        // ... carrying command-substitution / metacharacter syntax.
        and ( $meta_subshell or $meta_backtick or $meta_pipe or $meta_and or $meta_or
              or $meta_urlenc_semi or $meta_urlenc_pipe or $meta_urlenc_dollar or $meta_nl )
}