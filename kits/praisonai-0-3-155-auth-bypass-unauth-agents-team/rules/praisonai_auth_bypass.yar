rule PraisonAI_AuthBypass_Indicators {
    meta:
        description = "Flags files (logs/configs/docs) that reference unprefixed PraisonAI routes together with AUTH_ENFORCE"
        author = "cipher"
        date = "2026-12-01"
    strings:
        $a1 = "/agents"
        $a2 = "/teams"
        $a3 = "/sessions"
        $a4 = "/run"
        $b = "AUTH_ENFORCE"
    condition:
        any of ($a1,$a2,$a3,$a4) and $b
}
