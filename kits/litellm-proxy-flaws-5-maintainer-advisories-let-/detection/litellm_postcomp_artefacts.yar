// YARA rules — LiteLLM proxy post-compromise artefacts (defensive triage)
//
// Scope: find signs that a LiteLLM proxy process / container / dumped filesystem has
// been touched by the GHSA-w3rf-r5cc-8jcg-style chain:
//   spend-log injection -> proxy_admin user -> custom_code guardrail -> RCE.
//
// These are triage signatures, NOT malware-family detectors. The chain leaves
// filesystem/env artefacts, not a distinctive binary. Use against:
//   - core dumps / process memory of the proxy container (e.g. from gcore, CRIU,
//     or a crash dump),
//   - exported container layers or copied /app directories of a suspect proxy.
//
// Strings chosen are drawn from the advisory descriptions (custom_code guardrail
// registration, proxy_admin role, env harvesting of master key / DB URL). No exploit
// code is embedded.

rule LiteLLM_CustomCode_Guardrail_Artefact
{
    meta:
        description = "Strings typical of a custom_code guardrail registered at runtime on a LiteLLM proxy (GHSA-w3rf-r5cc-8jcg execution step)"
        author = "cipher (Ryan's lab)"
        date = "2026-12-19"
        reference = "https://thehackernews.com/2026/12/critical-litellm-proxy-flaws-enable.html"
        severity = "critical"

    strings:
        $g1 = "custom_code" ascii wide
        $g2 = "guardrail" ascii wide nocase
        $g3 = "register_guardrail" ascii wide
        // sandbox-escape-shaped python builtins commonly abused by escaped custom_code guardrails
        $e1 = "__subclasses__" ascii
        $e2 = "__globals__" ascii
        $e3 = "__builtins__" ascii
        $e4 = "importlib.import_module" ascii

    condition:
        $g1 and $g2 and ( (2 of ($g3, $e1, $e2, $e3, $e4)) or (#g1 > 20) )
}

rule LiteLLM_ProxyAdmin_Env_Harvest
{
    meta:
        description = "Memory/heap pattern: proxy_admin role string near LiteLLM env-harvest markers (master key, DB URL, salt)"
        author = "cipher (Ryan's lab)"
        date = "2026-12-19"
        reference = "https://thehackernews.com/2026-12/critical-litellm-proxy-flaws-enable.html"
        severity = "critical"

    strings:
        $role = "proxy_admin" ascii wide
        $env1 = "LITELLM_MASTER_KEY" ascii
        $env2 = "DATABASE_URL" ascii
        $env3 = "SALT_KEY" ascii
        $cmd  = "subprocess" ascii

    condition:
        $role and 1 of ($env1, $env2, $env3) and ($cmd or #role > 5)
}

rule LiteLLM_Proxy_Spends_Log_Table_Touched
{
    meta:
        description = "SQLite/DB file artefact: LiteLLM spend log tables plus injected-SQL markers (GHSA-pr9m-xfj5-j534 / GHSA-w3rf-r5cc-8jcg persistence in DB)"
        author = "cipher (Ryan's lab)"
        date = "2026-12-19"
        reference = "https://thehackernews.com/2026/12/critical-litellm-proxy-flaws-enable.html"
        severity = "high"

    strings:
        $t1 = "LiteLLM_SpendLogs" ascii wide
        $t2 = "SpendTracks" ascii wide
        $t3 = "VirtualKeyTable" ascii wide
        $inj1 = "union select" ascii wide nocase
        $inj2 = "information_schema" ascii wide
        $inj3 = "pg_sleep" ascii wide

    condition:
        1 of ($t*) and ( (2 of ($inj*)) or (#inj1 + #inj2 + #inj3 > 0 and filesize < 200MB) )
}