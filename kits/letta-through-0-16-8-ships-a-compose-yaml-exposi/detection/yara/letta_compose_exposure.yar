rule Letta_Compose_Exposed_Postgres_Superuser
{
    meta:
        description = "Detects Letta legacy compose/env files exposing the letta_db Postgres superuser: default letta/letta credentials, a published 5432, or the legacy EOL letta/letta image (CVE-2026-150649; missing LETTA_SERVER_SECURE = CVE-2026-77936)"
        author = "cipher (defensive kit for Ryan's lab)"
        date = "2026-12-12"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-150649"
        severity = "critical"

    strings:
        // default credential values, anchored with \b so rotated values that
        // merely start with "letta" (e.g. letta_app_x9f2) do NOT match
        $user_default   = /POSTGRES_USER\s*[:=]\s*["']?letta\b/i
        $pass_default   = /POSTGRES_PASSWORD\s*[:=]\s*["']?letta\b/i
        $uri_default    = "letta:letta@"
        // legacy image / published DB port context
        $image_legacy   = "letta/letta"
        $pg_published   = "5432:5432"
        $pg_port_var    = "LETTA_PG_PORT"
        $letta_db       = "letta_db"

    condition:
        // file references the legacy image / letta_db stack, AND shows the
        // default credentials or a published 5432 (the CVE-2026-150649 pattern)
        ($image_legacy or $pg_port_var or $letta_db) and
        ($user_default or $pass_default or $uri_default or $pg_published)
}

rule Letta_Env_Default_Creds_Exposed
{
    meta:
        description = "Detects .env / docker-compose env blocks that set the Letta Postgres credentials to the default letta/letta pair (either KEY=value or YAML 'KEY: value' form)"
        author = "cipher (defensive kit for Ryan's lab)"
        date = "2026-12-12"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2026-150649"
        severity = "critical"

    strings:
        $user_default_env  = /POSTGRES_USER\s*=\s*["']?letta\b/i
        $pass_default_env  = /POSTGRES_PASSWORD\s*=\s*["']?letta\b/i
        $user_default_yaml = /POSTGRES_USER\s*:\s*["']?letta\b/i
        $pass_default_yaml = /POSTGRES_PASSWORD\s*:\s*["']?letta\b/i

    condition:
        // both username AND password set to the shipped default value
        ($user_default_env or $user_default_yaml) and
        ($pass_default_env or $pass_default_yaml)
}
