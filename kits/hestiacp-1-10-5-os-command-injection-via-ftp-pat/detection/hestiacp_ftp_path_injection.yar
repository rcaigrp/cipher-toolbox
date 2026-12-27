/*
  YARA rule: detect the vulnerable code pattern of HestiaCP CVE-2026-160185 on disk.

  Purpose: this is a defensive *presence* check, not a malware signature. It matches the
  pre-fix construction in bin/v-change-web-domain-ftp-path that GHSA-jhgf-cvhh-vr4x
  identifies as the sink - the attacker-derived $ftp_path_a interpolated into an
  unquoted sed BRE that rewrites /etc/passwd - combined with the unanchored substring
  grep that was the only validation before the fix.

  Use it to sweep a fleet/image for hosts that still carry the vulnerable script
  (e.g. before/after an upgrade, or inside container images and backups).
  It matches BOTH the vulnerable and the fixed script's filename-independent content,
  so confirm the version with check_exposure.py before acting on a hit.

  References:
    https://nvd.nist.gov/vuln/detail/CVE-2026-160185
    https://github.com/hestiacp/hestiacp/security/advisories/GHSA-jhgf-cvhh-vr4x
    https://github.com/hestiacp/hestiacp/commit/cd8970d37cf1d12584071ee057a186f68e42ee5f
*/

rule hestiacp_v_change_web_domain_ftp_path_unsafe_sed_passwd
{
    meta:
        description = "HestiaCP v-change-web-domain-ftp-path: attacker-controlled ftp_path interpolated into an unquoted sed expression that rewrites /etc/passwd (CVE-2026-160185)"
        author = "cipher (defensive, white-hat)"
        date = "2026-12-27"
        cve = "CVE-2026-160185"
        reference = "https://github.com/hestiacp/hestiacp/security/advisories/GHSA-jhgf-cvhh-vr4x"
        severity = "high"
        // Strings are taken from the upstream source (public vendor repo), not from any exploit.
    strings:
        // The sink described in the advisory: sed rewriting the passwd home field, variables unquoted.
        $sink_sed_passwd = /sed[ \t]+-i[ \t]+\"\$[A-Za-z_]+[ \t]+s%\$[A-Za-z_]+%\$[A-Za-z_]+%g\"[ \t]+\/etc\/passwd/
        // The pre-fix validation: unanchored substring grep against the domain web root.
        $weak_validation = /if[ \t]+\[[ \t]+-z[ \t]+\"\$\(echo[ \t]+\$ftp_path_a[ \t]+\|[ \t]+grep[ \t]+\$HOMEDIR\/\$user\/web\/\$domain\)\"[ \t]*\]/
        // Path derivation from the argument that reaches the sink.
        $path_derivation = /ftp_path_a=\$\(readlink[ \t]+-f[ \t]+\"\$HOMEDIR\/\$user\/web\/\$domain\/\$ftp_path\"\)/
        // Script identity.
        $script_hint = "v-change-web-domain-ftp-path" ascii nocase

    condition:
        $script_hint and $sink_sed_passwd and $weak_validation and $path_derivation
}

rule hestiacp_v_change_web_domain_ftp_path_patched
{
    meta:
        description = "HestiaCP v-change-web-domain-ftp-path: the fixed (>= 1.10.6) construction - home changed with usermod instead of sed on /etc/passwd"
        author = "cipher (defensive, white-hat)"
        date = "2026-12-27"
        cve = "CVE-2026-160185"
        reference = "https://github.com/hestiacp/hestiacp/commit/cd8970d37cf1d12584071ee057a186f68e42ee5f"
        severity = "informational"
    strings:
        $fix_usermod = /usermod[ \t]+-d[ \t]+\"\$ftp_path_a\"[ \t]+--[ \t]+\"\$ftp_user\"/
    condition:
        $fix_usermod
}
