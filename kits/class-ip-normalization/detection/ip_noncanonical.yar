// YARA: strings that indicate IP-normalization bypass probes or configs in
// code/config repos (non-canonical IPv4/IPv6 literals used in allow/deny logic).
// Defensive: scan repos, config management, and mail attachments.
// Validated with yara 4.5.2 (exit 0 on this file, findings on tests/fixtures).

rule ip_noncanonical_literal_in_code
{
    meta:
        description = "Non-canonical IP literals (leading-zero octets, hex IPv4, IPv4-mapped IPv6, NAT64, trailing-dot IPv4) in source/config text"
        author = "cipher (Ryan's lab)"
        date = "2026-12-25"
        reference_class = "Net::Netmask CVE-2021-4483 / CVE-2026-158691 family; ip-address CVE-2026-54272"
    strings:
        // leading-zero octet IPv4 like 010.000.000.001 (not a version string)
        $lz = /(^|[^0-9.])0[0-9]{1,2}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}([^0-9.]|$)/
        // hex IPv4 like 0x7f.0x0.0x0.0x1
        $hex = /0x[0-9a-fA-F]{1,2}(\.0x[0-9a-fA-F]{1,2}){3}/
        // IPv4-mapped IPv6 like ::ffff:127.0.0.1 (case-insensitive)
        $mapped = /::[fF]{2,4}:[0-9a-fA-F.]+/i
        // NAT64 well-known prefix
        $nat64 = /64:[fF]{3}[bB]:[0-9a-fA-F:]+/i
        // trailing-dot IPv4 like 10.0.0.1..
        $tdot = /(^|[^0-9])[0-9]{1,3}(\.[0-9]{1,3}){3}\.{2,}/
        // uppercase IPv6 hex groups (case-mismatch risk)
        $up6 = /[0-9a-f]{0,4}(:[0-9a-fA-F]{1,4}){2,}:[0-9a-fA-F]*[A-F][0-9a-fA-F]*/
    condition:
        filesize < 5MB and
        (2 of ($lz, $hex, $mapped, $nat64, $tdot, $up6))
}

rule ip_allowlist_denylist_decision_code
{
    meta:
        description = "Code comparing an IP string against an allow/deny set (the decision-key pattern this class targets)"
        author = "cipher (Ryan's lab)"
        date = "2026-12-25"
    strings:
        $fn = /allowed_hosts|allow_list|allowlist|deny_list|denylist|ip_whitelist|ip_allow|remote_addr|X_FORWARDED_FOR|X-Real-IP/i
        $cmp = /in (allow|deny|blocked|trusted)|contains? ?\( *(ip|addr|remote)|Net::Netmask|Netmask::new|ipaddress|netip\.ParseAddr/i
    condition:
        filesize < 2MB and $fn and $cmp
}
