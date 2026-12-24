// YARA: triage strings for the "restriction implemented as a filter" pattern.
// Use to sweep repos, installed MCP server packages, operator bundles and
// config trees for components that advertise a restriction whose enforcement
// is a code-level filter. Match = inventory it and test the restriction;
// a match is NOT a vulnerability by itself.
rule Restricted_Mode_Advertised
{
    meta:
        description = "Components advertising read-only / safe / restricted modes"
        author = "cipher"
        date = "2026-12-17"
    strings:
        $ro1 = "read-only" nocase ascii
        $ro2 = "read_only" nocase ascii
        $ro3 = "readonly" nocase ascii
        $safe1 = "safe mode" nocase ascii
        $safe2 = "safe_mode" nocase ascii
        $guard1 = "access control" nocase ascii
        $guard2 = "permission check" nocase ascii
        $guard3 = "authorization" nocase ascii
        $mcp1 = "mcp" nocase ascii
        $mcp2 = "model context protocol" nocase ascii
    condition:
        (2 of ($ro*) or 1 of ($safe*) or 2 of ($guard*)) and #mcp1 > 0 or
        (1 of ($ro*) and 1 of ($mcp*))
}

rule Restriction_Guard_Config
{
    meta:
        description = "Config markers of guard-style restrictions (filters in front of effects)"
        author = "cipher"
        date = "2026-12-17"
    strings:
        $deny1 = "deny" nocase ascii
        $deny2 = "blocklist" nocase ascii
        $deny3 = "blacklist" nocase ascii
        $allow1 = "allowlist" nocase ascii
        $ro_cfg = "read_only" nocase ascii
        $ro_cfg2 = "readOnly" ascii
        $tenant = "tenant" nocase ascii
        $scope = "scope" nocase ascii
    condition:
        1 of ($ro_cfg*) and (1 of ($deny*) or 1 of ($allow1*)) and ($tenant or $scope)
}
